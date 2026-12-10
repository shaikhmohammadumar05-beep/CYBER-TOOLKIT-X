"""Shared Flask helpers used by every module blueprint."""
import functools
import logging

from flask import current_app, jsonify, request

from core import db
from core.jobs import JobCancelled
from core.security import Policy, TargetError

log = logging.getLogger("ctx.web")

MODULES = [
    # key, url slug, label, icon (Font Awesome solid), short description
    ("phishing_detection", "phishing-detection", "Phishing Detection", "fa-link-slash",
     "Explainable risk scoring for suspicious URLs"),
    ("email_phishing", "email-phishing", "Email Phishing Detection", "fa-envelope-open-text",
     "Header, sender, link and attachment analysis"),
    ("port_scanner", "port-scanner", "Full Port Scanner", "fa-network-wired",
     "TCP connect scan 1-65535 with optional Nmap"),
    ("wordlist_generator", "wordlist-generator", "Advanced Wordlist Generator", "fa-list-ol",
     "Generate, analyse and clean audit wordlists"),
    ("password_strength", "password-strength", "Password Strength Checker", "fa-key",
     "Local entropy and pattern analysis"),
    ("vulnerability_assessment", "vulnerability-assessment", "Vulnerability Assessment", "fa-bug",
     "Map service versions to CVEs (offline + NVD/KEV)"),
    ("sql_injection_detector", "sql-injection-detector", "SQL Injection Vulnerability Detector", "fa-database",
     "Safe, non-destructive SQLi indicators"),
    ("website_security_checker", "website-security-checker", "Website Security Checker", "fa-shield-halved",
     "TLS, headers, cookies and disclosure checks"),
    ("subdomain_scanner", "subdomain-scanner", "Subdomain Scanner", "fa-sitemap",
     "CT logs + rate-limited DNS discovery"),
    ("scanning_report", "scanning-report", "Scanning Report", "fa-file-shield",
     "History, filters and PDF/CSV/JSON exports"),
]
assert len(MODULES) == 10


def cfg():
    return current_app.config


def policy():
    return Policy.from_config(current_app.config)


def jobs():
    return current_app.extensions["ctx_jobs"]


def body():
    if request.is_json:
        return request.get_json(silent=True) or {}
    return request.form.to_dict()


def require_authorization(data):
    v = data.get("authorized")
    if v not in (True, "true", "on", "1", 1):
        raise ValueError("Confirm that you own the target or have explicit written permission to test it.")


def api(fn):
    """Wrap a JSON API view: ValueError/TargetError -> 400 with a readable message."""
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        try:
            out = fn(*a, **kw)
            if isinstance(out, tuple) or not isinstance(out, dict):
                return out
            return jsonify(ok=True, **out)
        except (ValueError, TargetError) as e:
            return jsonify(ok=False, error=str(e)), 400
    return wrapper


def as_bool(v):
    return v in (True, "true", "on", "1", 1, "yes")


def scan_job(module, target, work, tool_info=""):
    """Return a job function that records its work as a scan in the database.

    `work(ctx, scan_id)` must return a dict with: summary, findings, result and optionally
    severity, risk_score, tool_info, ports, subdomains, status.
    """
    path = cfg()["DB_PATH"]

    def run(ctx):
        sid = db.create_scan(path, module, target, job_id=ctx.job["id"], tool_info=tool_info)
        ctx.set_scan(sid)
        try:
            out = work(ctx, sid)
        except JobCancelled:
            db.finish_scan(path, sid, "cancelled", "Cancelled by user before results were available")
            raise
        except (ValueError, TargetError) as e:
            db.finish_scan(path, sid, "failed", f"Failed: {e}")
            raise ValueError(str(e))
        except Exception as e:
            log.exception("scan job failed")
            db.finish_scan(path, sid, "failed", f"Failed: {type(e).__name__}")
            raise
        if out.get("ports"):
            db.add_port_results(path, sid, out["ports"])
        if out.get("subdomains"):
            db.add_subdomain_results(path, sid, out["subdomains"])
        status = out.get("status") or ("cancelled" if ctx.cancelled else "completed")
        db.finish_scan(path, sid, status, out["summary"], out.get("result"), out.get("findings"),
                       out.get("severity"), out.get("risk_score"), out.get("tool_info"))
        return {"scan_id": sid}
    return run
