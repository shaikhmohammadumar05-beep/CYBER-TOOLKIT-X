"""CYBER TOOLKIT X 2.0.0 - Flask application factory.

Run directly (python3 app.py) or via run.sh / launcher.py. Binds to 127.0.0.1 only.
"""
import logging
import os
import platform
import secrets
import sys
from logging.handlers import RotatingFileHandler

from flask import Flask, abort, jsonify, render_template, request, session

from config import APP_NAME, APP_TAGLINE, APP_VERSION, Config
from core import db
from core.jobs import JobManager
from core.security import RateLimiter
from core.web import MODULES, api, cfg, jobs

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}


def _secret_key(instance_dir):
    """Persistent random key in instance/ (so sessions survive restarts), mode 600."""
    env = os.environ.get("CTX_SECRET_KEY")
    if env:
        return env
    path = os.path.join(instance_dir, "secret_key")
    if os.path.isfile(path):
        with open(path) as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key)
    return key


def _logging(app):
    os.makedirs(app.config["LOG_DIR"], exist_ok=True)
    h = RotatingFileHandler(os.path.join(app.config["LOG_DIR"], "app.log"), maxBytes=2_000_000, backupCount=3)
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger("ctx")
    if not any(isinstance(x, RotatingFileHandler) for x in root.handlers):
        root.addHandler(h)
    root.setLevel(logging.INFO)


def create_app(overrides=None):
    app = Flask(__name__, instance_relative_config=False)
    app.config.from_object(Config)
    app.config.update(overrides or {})
    for key in ("INSTANCE_DIR", "REPORT_DIR", "UPLOAD_DIR", "WORDLIST_DIR", "LOG_DIR", "RUN_DIR"):
        os.makedirs(app.config[key], exist_ok=True)
    os.makedirs(os.path.dirname(app.config["DB_PATH"]) or ".", exist_ok=True)
    app.config["SECRET_KEY"] = app.config.get("SECRET_KEY") or _secret_key(app.config["INSTANCE_DIR"])
    app.config["DEBUG"] = False
    db.init_db(app.config["DB_PATH"])
    _logging(app)
    app.extensions["ctx_jobs"] = JobManager(app.config["DB_PATH"], app.config["JOB_WORKERS"])
    limiter = RateLimiter(app.config["RATE_LIMIT_PER_MINUTE"])

    from modules.phishing_detection.routes import bp as b1
    from modules.email_phishing.routes import bp as b2
    from modules.port_scanner.routes import bp as b3
    from modules.wordlist_generator.routes import bp as b4
    from modules.password_strength.routes import bp as b5
    from modules.vulnerability_assessment.routes import bp as b6
    from modules.sql_injection_detector.routes import bp as b7
    from modules.website_security_checker.routes import bp as b8
    from modules.subdomain_scanner.routes import bp as b9
    from modules.scanning_report.routes import bp as b10
    for bp in (b1, b2, b3, b4, b5, b6, b7, b8, b9, b10):
        app.register_blueprint(bp)

    @app.context_processor
    def inject():
        session.setdefault("csrf", secrets.token_urlsafe(32))
        return {"MODULES": MODULES, "APP_NAME": APP_NAME, "APP_VERSION": APP_VERSION, "APP_TAGLINE": APP_TAGLINE,
                "csrf_token": session["csrf"]}

    @app.before_request
    def guard():
        # DNS-rebinding protection for the local dashboard itself
        host = (request.host or "").rsplit(":", 1)[0] if not (request.host or "").startswith("[") else \
            request.host.split("]")[0] + "]"
        if host not in ALLOWED_HOSTS:
            abort(400, "Invalid Host header")
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            tok = session.get("csrf")
            sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
            if not tok or not secrets.compare_digest(tok, sent):
                return jsonify(ok=False, error="Security token missing or expired - reload the page."), 403
            if not limiter.allow(request.remote_addr or "local"):
                return jsonify(ok=False, error="Too many requests - slow down."), 429

    @app.after_request
    def headers(r):
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["X-Frame-Options"] = "DENY"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        r.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        r.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self'; "
                                                "img-src 'self' data:; font-src 'self'; object-src 'none'; "
                                                "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        if request.path.startswith("/api/"):
            r.headers["Cache-Control"] = "no-store"
        return r

    @app.errorhandler(404)
    def nf(e):
        if request.path.startswith("/api/"):
            return jsonify(ok=False, error="Not found"), 404
        return render_template("error.html", code=404, message="Page not found"), 404

    @app.errorhandler(413)
    def too_big(e):
        return jsonify(ok=False, error="Upload too large"), 413

    @app.errorhandler(500)
    def err(e):
        logging.getLogger("ctx").error("Unhandled error on %s", request.path)
        if request.path.startswith("/api/"):
            return jsonify(ok=False, error="Internal error - see logs/app.log"), 500
        return render_template("error.html", code=500, message="Internal error - see logs/app.log"), 500

    @app.get("/")
    def dashboard():
        return render_template("dashboard.html", active="dashboard")

    @app.get("/api/stats")
    def stats():
        s = db.stats(cfg()["DB_PATH"])
        for key in ("phishing_detection", "port_scanner", "website_security_checker", "email_phishing"):
            l = db.latest(cfg()["DB_PATH"], key)
            s[f"latest_{key}"] = {k: l[k] for k in ("id", "target", "summary", "severity", "risk_score", "started_at")} \
                if l else None
        return jsonify(s)

    @app.get("/api/status")
    def status():
        from modules.port_scanner.engine import nmap_version
        return jsonify(app=APP_NAME, version=APP_VERSION, python=platform.python_version(),
                       platform=platform.platform(), nmap=nmap_version(), schema=db.schema_version(cfg()["DB_PATH"]),
                       modules=len(MODULES), bind=cfg()["HOST"], lab_networks=cfg()["LAB_NETWORKS"])

    @app.get("/api/jobs/<job_id>")
    @api
    def job_status(job_id):
        j = jobs().get(job_id)
        if not j:
            raise ValueError("Job not found")
        return {"job": j}

    @app.post("/api/jobs/<job_id>/cancel")
    @api
    def job_cancel(job_id):
        return {"cancelled": jobs().cancel(job_id)}

    @app.get("/api/history/<module>")
    @api
    def history(module):
        if module not in db.MODULE_KEYS:
            raise ValueError("Unknown module")
        return {"scans": db.list_scans(cfg()["DB_PATH"], module=module, limit=15)}

    return app


if __name__ == "__main__":
    application = create_app()
    host, port = application.config["HOST"], application.config["PORT"]
    if host not in ("127.0.0.1", "::1", "localhost") and os.environ.get("CTX_I_UNDERSTAND_EXPOSURE") != "1":
        sys.exit("Refusing to bind to a non-loopback address. Set CTX_I_UNDERSTAND_EXPOSURE=1 to override.")
    application.run(host=host, port=port, debug=False, threaded=True, use_reloader=False)
