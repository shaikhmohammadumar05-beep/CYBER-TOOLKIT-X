"""Flask startup, dashboard, routes, module inventory and application security controls."""
import os
import re
import subprocess

from conftest import ROOT

SLUGS = ["phishing-detection", "email-phishing", "port-scanner", "wordlist-generator", "password-strength",
         "vulnerability-assessment", "sql-injection-detector", "website-security-checker", "subdomain-scanner",
         "scanning-report"]


def test_exactly_ten_modules(client):
    from core.web import MODULES
    assert len(MODULES) == 10
    assert [m[1] for m in MODULES] == SLUGS
    html = client.get("/").get_data(as_text=True)
    assert html.count('class="card module-tile') == 10
    assert len(re.findall(r'data-module-link=', html)) == 10
    assert ">10<" in html  # "Total modules" stat card


def test_all_pages_render(client):
    assert client.get("/").status_code == 200
    for slug in SLUGS:
        r = client.get("/" + slug)
        assert r.status_code == 200, slug
        assert b"CYBER TOOLKIT X" in r.data


def test_removed_modules_are_gone():
    # module titles / identifiers (lower-case advice such as "use a password manager" is fine)
    banned = re.compile(r"Password Generator|password_generator|password-generator|File Integrity|file_integrity|"
                        r"file-integrity|Password Manager|password_manager|password-manager|/api/password/generate")
    hits = []
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in ("venv", "__pycache__", ".pytest_cache", "vendor", "tests", "docs")]
        for f in files:
            if f.endswith((".py", ".html", ".js", ".css", ".sh", ".txt", ".json")):
                with open(os.path.join(base, f), encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
                # the schema migration intentionally names the dropped phase-1 table/module
                if f == "db.py":
                    text = text.replace("Password Generator", "")
                if banned.search(text):
                    hits.append(os.path.relpath(os.path.join(base, f), ROOT))
    assert hits == []
    assert not os.path.exists(os.path.join(ROOT, "modules", "password_generator"))


def test_csrf_required(client):
    r = client.c.post("/api/password/check", json={"password": "x"})
    assert r.status_code == 403
    r = client.c.post("/api/password/check", json={"password": "x"}, headers={"X-CSRF-Token": "wrong"})
    assert r.status_code == 403


def test_host_header_rebinding_protection(client):
    assert client.c.get("/", headers={"Host": "attacker.example"}).status_code == 400
    assert client.c.get("/", headers={"Host": "127.0.0.1:5000"}).status_code == 200


def test_security_headers(client):
    h = client.get("/").headers
    assert h["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in h["Content-Security-Policy"] and "unsafe-inline" not in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff"


def test_no_cdn_dependencies():
    html = open(os.path.join(ROOT, "templates", "base.html")).read()
    assert "cdn." not in html and "https://" not in html


def test_api_404_and_stats(client):
    assert client.get("/api/does-not-exist").get_json()["ok"] is False
    s = client.get("/api/stats").get_json()
    assert s["total_modules"] == 10 and s["total_scans"] == 0
    st = client.get("/api/status").get_json()
    assert st["bind"] == "127.0.0.1" and st["modules"] == 10 and st["version"] == "2.0.0"


def test_rate_limit(app):
    from conftest import Client
    app.config["RATE_LIMIT_PER_MINUTE"] = 3
    from core.security import RateLimiter
    rl = RateLimiter(3)
    assert [rl.allow("a") for _ in range(4)] == [True, True, True, False]


def test_default_bind_is_localhost():
    from config import Config
    assert Config.HOST == "127.0.0.1"
    src = open(os.path.join(ROOT, "app.py")).read()
    assert "debug=False" in src and "shell=True" not in src


def test_no_shell_true_anywhere():
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in ("venv", "tests", "__pycache__")]
        for f in files:
            if f.endswith(".py"):
                assert "shell=True" not in open(os.path.join(base, f)).read(), f


def test_scripts_are_valid_bash():
    for s in ("install.sh", "run.sh", "stop.sh"):
        assert subprocess.run(["bash", "-n", os.path.join(ROOT, s)]).returncode == 0
