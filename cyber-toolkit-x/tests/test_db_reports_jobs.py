"""Database init/upgrade, report generation & download, background jobs."""
import json
import sqlite3
import threading
import time

import pytest

from core import db, reports
from core.jobs import JobManager


def test_init_is_idempotent(tmp_path):
    p = str(tmp_path / "x.db")
    assert db.init_db(p) == db.init_db(p) == len(db.MIGRATIONS)
    assert db.schema_version(p) == len(db.MIGRATIONS)


def test_upgrade_from_phase1_database(tmp_path):
    p = str(tmp_path / "old.db")
    c = sqlite3.connect(p)
    c.executescript(db.MIGRATIONS[0])
    c.execute("INSERT INTO scan_history(module,summary,created_at) VALUES('Password Strength Checker','Checked (Weak)','2026-01-01T00:00:00+00:00')")
    c.execute("INSERT INTO scan_history(module,summary,created_at) VALUES('Password Generator','Generated 1','2026-01-01T00:00:00+00:00')")
    c.commit(); c.close()
    db.init_db(p)
    with db.connect(p) as c:
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        rows = [dict(r) for r in c.execute("SELECT module, summary FROM scans")]
    assert "scan_history" not in tables and "generated_wordlists" not in tables
    assert rows == [{"module": "password_strength", "summary": "Checked (Weak)"}]


def test_findings_cascade_and_filters(tmp_path):
    p = str(tmp_path / "f.db"); db.init_db(p)
    sid = db.record_scan(p, "phishing_detection", "http://a.test", "sum", findings=[
        {"severity": "High", "title": "IP host"}, {"severity": "Low", "title": "long"}])
    db.record_scan(p, "port_scanner", "127.0.0.1", "ports", findings=[{"severity": "Informational", "title": "x"}])
    assert db.get_scan(p, sid)["severity"] == "High"
    assert [s["id"] for s in db.list_scans(p, module="phishing_detection")] == [sid]
    assert [s["id"] for s in db.list_scans(p, severity="High")] == [sid]
    assert len(db.list_scans(p, q="IP host")) == 1
    today = db.now()[:10]
    assert len(db.list_scans(p, date_from=today, date_to=today)) == 2
    assert db.delete_scans(p, [sid]) == 1
    with db.connect(p) as c:
        assert c.execute("SELECT COUNT(*) FROM findings WHERE scan_id=?", (sid,)).fetchone()[0] == 0


def test_report_formats(tmp_path):
    p = str(tmp_path / "r.db"); db.init_db(p)
    sid = db.record_scan(p, "website_security_checker", "https://lab.test", "Score 70",
                         result={"score": 70, "recommendations": ["Add HSTS"]},
                         findings=[{"severity": "Medium", "title": "Missing CSP", "recommendation": "Add CSP",
                                    "evidence": "=HYPERLINK(\"x\")"}], risk_score=70)
    s = db.get_scan(p, sid)
    pdf = reports.to_pdf(s)
    assert pdf.startswith(b"%PDF") and len(pdf) > 1500
    csv_text = reports.to_csv(s)
    assert "Missing CSP" in csv_text and "'=HYPERLINK" in csv_text  # formula injection neutralised
    j = json.loads(reports.to_json(s))
    assert j["generator"].startswith("CYBER TOOLKIT X") and j["findings"][0]["title"] == "Missing CSP"


def test_report_api(client):
    p = client.app.config["DB_PATH"]
    sid = db.record_scan(p, "port_scanner", "127.0.0.1", "1 open", findings=[{"severity": "Low", "title": "Port 21 open"}])
    db.add_port_results(p, sid, [{"port": 21, "state": "open", "service": "FTP", "banner": "220 vsFTPd 2.3.4"}])
    lst = client.get("/api/reports?module=port_scanner").get_json()["scans"]
    assert lst[0]["id"] == sid and lst[0]["finding_count"] == 1
    for fmt, magic in (("pdf", b"%PDF"), ("csv", b"CYBER TOOLKIT X"), ("json", b"{")):
        r = client.get(f"/api/reports/{sid}/download/{fmt}")
        assert r.status_code == 200 and r.data.startswith(magic)
        assert "attachment" in r.headers["Content-Disposition"]
    assert client.get(f"/api/reports/{sid}/download/exe").status_code == 404
    assert client.get("/api/reports/export.csv").status_code == 200
    assert client.get(f"/scanning-report/{sid}").status_code == 200
    assert client.post("/api/reports/delete", json={"ids": [sid]}).status_code == 400  # needs confirm
    assert client.post("/api/reports/delete", json={"ids": [sid], "confirm": True}).get_json()["deleted"] == 1
    assert client.get(f"/api/reports/{sid}").status_code == 400


def test_job_manager_cancel_and_duplicates(tmp_path):
    p = str(tmp_path / "j.db"); db.init_db(p)
    jm = JobManager(p, workers=2)
    started = threading.Event()

    def slow(ctx):
        started.set()
        for i in range(200):
            ctx.check()
            ctx.progress(i / 200, f"step {i}")
            time.sleep(0.01)
        return "done"

    j = jm.submit("port_scanner", "127.0.0.1", slow)
    started.wait(2)
    with pytest.raises(ValueError):
        jm.submit("port_scanner", "127.0.0.1", slow)  # duplicate heavy job blocked
    assert jm.cancel(j["id"])
    assert jm.wait(j["id"], 5)["status"] == "cancelled"
    j2 = jm.submit("x", "t", lambda ctx: 42)
    assert jm.wait(j2["id"], 5)["status"] == "completed" and jm.result(j2["id"]) == 42
    j3 = jm.submit("x", "t2", lambda ctx: (_ for _ in ()).throw(ValueError("bad input")))
    done = jm.wait(j3["id"], 5)
    assert done["status"] == "failed" and done["error"] == "bad input"
    assert db.job_get(p, j3["id"])["status"] == "failed"
    jm.pool.shutdown(wait=True)
