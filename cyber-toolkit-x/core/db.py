"""SQLite persistence with versioned schema upgrades.

Plain sqlite3 is used (no ORM) so the toolkit has no heavy dependencies; every query is
parameterised. Passwords, uploaded email bodies and other secrets are never written here.
"""
import json
import sqlite3
import threading
from datetime import datetime, timezone

SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # lower = worse

MODULE_KEYS = {
    "phishing_detection": "Phishing Detection",
    "email_phishing": "Email Phishing Detection",
    "port_scanner": "Full Port Scanner",
    "wordlist_generator": "Advanced Wordlist Generator",
    "password_strength": "Password Strength Checker",
    "vulnerability_assessment": "Vulnerability Assessment",
    "sql_injection_detector": "SQL Injection Vulnerability Detector",
    "website_security_checker": "Website Security Checker",
    "subdomain_scanner": "Subdomain Scanner",
    "scanning_report": "Scanning Report",
}
REPORT_TITLES = {
    "phishing_detection": "Phishing Detection Report",
    "email_phishing": "Email Phishing Analysis Report",
    "port_scanner": "Port Scanning Report",
    "wordlist_generator": "Wordlist Generation Report",
    "password_strength": "Password Strength Analysis Summary",
    "vulnerability_assessment": "Vulnerability Assessment Report",
    "sql_injection_detector": "SQL Injection Assessment Report",
    "website_security_checker": "Website Security Assessment Report",
    "subdomain_scanner": "Subdomain Discovery Report",
}

_lock = threading.Lock()

MIGRATIONS = [
    # v1 - the original phase-1 schema (kept so old databases upgrade cleanly)
    """CREATE TABLE IF NOT EXISTS scan_history(
        id INTEGER PRIMARY KEY AUTOINCREMENT, module TEXT NOT NULL, summary TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'success', created_at TEXT NOT NULL);
       CREATE TABLE IF NOT EXISTS generated_wordlists(
        id TEXT PRIMARY KEY, line_count INTEGER NOT NULL, size_bytes INTEGER NOT NULL, created_at TEXT NOT NULL);""",
    # v2 - CYBER TOOLKIT X 2.0.0 schema
    """CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        module TEXT NOT NULL, target TEXT NOT NULL, status TEXT NOT NULL,
        severity TEXT, risk_score INTEGER, summary TEXT NOT NULL DEFAULT '',
        result_json TEXT NOT NULL DEFAULT '{}', tool_info TEXT NOT NULL DEFAULT '',
        job_id TEXT, started_at TEXT NOT NULL, finished_at TEXT, duration REAL);
       CREATE INDEX IF NOT EXISTS ix_scans_module ON scans(module);
       CREATE INDEX IF NOT EXISTS ix_scans_started ON scans(started_at);
       CREATE TABLE IF NOT EXISTS findings(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
        evidence TEXT NOT NULL DEFAULT '', recommendation TEXT NOT NULL DEFAULT '',
        category TEXT NOT NULL DEFAULT '');
       CREATE INDEX IF NOT EXISTS ix_findings_scan ON findings(scan_id);
       CREATE TABLE IF NOT EXISTS port_results(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        port INTEGER NOT NULL, protocol TEXT NOT NULL DEFAULT 'tcp', state TEXT NOT NULL,
        service TEXT NOT NULL DEFAULT '', banner TEXT NOT NULL DEFAULT '');
       CREATE TABLE IF NOT EXISTS subdomain_results(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        hostname TEXT NOT NULL, record_type TEXT NOT NULL, value TEXT NOT NULL,
        source TEXT NOT NULL DEFAULT '', http_status TEXT NOT NULL DEFAULT '', https_status TEXT NOT NULL DEFAULT '');
       CREATE TABLE IF NOT EXISTS jobs(
        id TEXT PRIMARY KEY, module TEXT NOT NULL, target TEXT NOT NULL,
        status TEXT NOT NULL, progress REAL NOT NULL DEFAULT 0, message TEXT NOT NULL DEFAULT '',
        error TEXT NOT NULL DEFAULT '', scan_id INTEGER, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
       CREATE TABLE IF NOT EXISTS wordlists(
        id TEXT PRIMARY KEY, name TEXT NOT NULL, source TEXT NOT NULL,
        entries INTEGER NOT NULL DEFAULT 0, size_bytes INTEGER NOT NULL DEFAULT 0,
        settings_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL);
       CREATE TABLE IF NOT EXISTS wordlist_presets(
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
        settings_json TEXT NOT NULL, created_at TEXT NOT NULL);""",
    # v3 - carry forward phase-1 history for modules that still exist, then drop the
    #      obsolete tables (Password Generator / old wordlist index are removed modules).
    """INSERT INTO scans(module,target,status,severity,summary,started_at,finished_at,duration)
         SELECT CASE module WHEN 'Password Strength Checker' THEN 'password_strength'
                            ELSE 'wordlist_generator' END,
                '[legacy record]', 'completed', 'Informational', summary, created_at, created_at, 0
         FROM scan_history WHERE module IN ('Password Strength Checker','Wordlist Generator');
       DROP TABLE IF EXISTS scan_history;
       DROP TABLE IF EXISTS generated_wordlists;""",
]


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path):
    c = sqlite3.connect(path, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c


def init_db(path):
    """Create or upgrade the database. Safe to run repeatedly."""
    with _lock, connect(path) as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("CREATE TABLE IF NOT EXISTS schema_version(version INTEGER NOT NULL)")
        row = c.execute("SELECT version FROM schema_version").fetchone()
        current = row[0] if row else 0
        if row is None:
            # brand-new DB, or a phase-1 DB that never had version tracking
            has_old = c.execute("SELECT 1 FROM sqlite_master WHERE name='scan_history'").fetchone()
            current = 1 if has_old else 0
            c.execute("INSERT INTO schema_version VALUES(?)", (current,))
        for v in range(current, len(MIGRATIONS)):
            c.executescript(MIGRATIONS[v])
            c.execute("UPDATE schema_version SET version=?", (v + 1,))
        # Jobs that were running when the app stopped can never finish - mark them.
        c.execute("UPDATE jobs SET status='failed', error='Application restarted during job', updated_at=? "
                  "WHERE status IN ('queued','running')", (now(),))
        c.execute("UPDATE scans SET status='failed', summary='Interrupted by application restart' "
                  "WHERE status IN ('queued','running')")
    return len(MIGRATIONS)


def schema_version(path):
    with connect(path) as c:
        return c.execute("SELECT version FROM schema_version").fetchone()[0]


def worst(severities):
    sev = [s for s in severities if s in SEV_RANK]
    return min(sev, key=SEV_RANK.get) if sev else None


# ---------------------------------------------------------------- scans --------
def create_scan(path, module, target, status="running", job_id=None, tool_info=""):
    with _lock, connect(path) as c:
        cur = c.execute("INSERT INTO scans(module,target,status,job_id,tool_info,started_at) VALUES(?,?,?,?,?,?)",
                        (module, str(target)[:500], status, job_id, tool_info, now()))
        return cur.lastrowid


def finish_scan(path, scan_id, status, summary, result=None, findings=None, severity=None,
                risk_score=None, tool_info=None):
    findings = findings or []
    sev = severity or worst([f.get("severity") for f in findings]) or "Informational"
    with _lock, connect(path) as c:
        started = c.execute("SELECT started_at FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not started:
            return
        dur = (datetime.now(timezone.utc) - datetime.fromisoformat(started[0])).total_seconds()
        c.execute("UPDATE scans SET status=?, summary=?, result_json=?, severity=?, risk_score=?, finished_at=?, "
                  "duration=?, tool_info=COALESCE(?, tool_info) WHERE id=?",
                  (status, summary[:1000], json.dumps(result or {}, default=str), sev, risk_score, now(),
                   round(dur, 2), tool_info, scan_id))
        c.executemany("INSERT INTO findings(scan_id,severity,title,detail,evidence,recommendation,category) "
                      "VALUES(?,?,?,?,?,?,?)",
                      [(scan_id, f.get("severity", "Informational"), str(f.get("title", ""))[:300],
                        str(f.get("detail", ""))[:4000], str(f.get("evidence", ""))[:2000],
                        str(f.get("recommendation", ""))[:2000], str(f.get("category", ""))[:100])
                       for f in findings])


def record_scan(path, module, target, summary, result=None, findings=None, severity=None, risk_score=None,
                tool_info="", status="completed"):
    """Create + finish in one go (for fast, synchronous analyses)."""
    sid = create_scan(path, module, target, tool_info=tool_info)
    finish_scan(path, sid, status, summary, result, findings, severity, risk_score)
    return sid


def add_port_results(path, scan_id, rows):
    with _lock, connect(path) as c:
        c.executemany("INSERT INTO port_results(scan_id,port,protocol,state,service,banner) VALUES(?,?,?,?,?,?)",
                      [(scan_id, r["port"], r.get("protocol", "tcp"), r["state"], r.get("service", ""),
                        (r.get("banner") or "")[:300]) for r in rows])


def add_subdomain_results(path, scan_id, rows):
    with _lock, connect(path) as c:
        c.executemany("INSERT INTO subdomain_results(scan_id,hostname,record_type,value,source,http_status,https_status)"
                      " VALUES(?,?,?,?,?,?,?)",
                      [(scan_id, r["hostname"], r["type"], r["value"], r.get("source", ""),
                        str(r.get("http", "")), str(r.get("https", ""))) for r in rows])


def _scan_dict(row):
    d = dict(row)
    d["result"] = json.loads(d.pop("result_json") or "{}")
    d["module_name"] = MODULE_KEYS.get(d["module"], d["module"])
    d["report_title"] = REPORT_TITLES.get(d["module"], "Scan Report")
    return d


def get_scan(path, scan_id):
    with connect(path) as c:
        row = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not row:
            return None
        d = _scan_dict(row)
        d["findings"] = [dict(r) for r in c.execute(
            "SELECT severity,title,detail,evidence,recommendation,category FROM findings WHERE scan_id=? ORDER BY id",
            (scan_id,))]
        d["findings"].sort(key=lambda f: SEV_RANK.get(f["severity"], 9))
        d["ports"] = [dict(r) for r in c.execute(
            "SELECT port,protocol,state,service,banner FROM port_results WHERE scan_id=? ORDER BY port", (scan_id,))]
        d["subdomains"] = [dict(r) for r in c.execute(
            "SELECT hostname,record_type,value,source,http_status,https_status FROM subdomain_results "
            "WHERE scan_id=? ORDER BY hostname, record_type", (scan_id,))]
        return d


def list_scans(path, module=None, target=None, severity=None, date_from=None, date_to=None, q=None,
               status=None, limit=200, offset=0):
    sql, args = ["SELECT * FROM scans WHERE 1=1"], []
    if module:
        sql.append("AND module=?"); args.append(module)
    if target:
        sql.append("AND target LIKE ?"); args.append(f"%{target}%")
    if severity:
        sql.append("AND severity=?"); args.append(severity)
    if status:
        sql.append("AND status=?"); args.append(status)
    if date_from:
        sql.append("AND started_at >= ?"); args.append(date_from)
    if date_to:
        sql.append("AND started_at < ?"); args.append(date_to + "~" if len(date_to) == 10 else date_to)  # "~" sorts after any time suffix
    if q:
        sql.append("AND (target LIKE ? OR summary LIKE ? OR id IN (SELECT scan_id FROM findings WHERE title LIKE ?))")
        args += [f"%{q}%"] * 3
    sql.append("ORDER BY id DESC LIMIT ? OFFSET ?")
    args += [max(1, min(int(limit), 1000)), max(0, int(offset))]
    with connect(path) as c:
        rows = [_scan_dict(r) for r in c.execute(" ".join(sql), args)]
        for r in rows:
            r["finding_count"] = c.execute("SELECT COUNT(*) FROM findings WHERE scan_id=?", (r["id"],)).fetchone()[0]
            r.pop("result", None)
        return rows


def delete_scans(path, ids):
    ids = [int(i) for i in ids][:1000]
    if not ids:
        return 0
    with _lock, connect(path) as c:
        q = ",".join("?" * len(ids))
        return c.execute(f"DELETE FROM scans WHERE id IN ({q})", ids).rowcount


def latest(path, module):
    with connect(path) as c:
        r = c.execute("SELECT * FROM scans WHERE module=? AND status='completed' ORDER BY id DESC LIMIT 1",
                      (module,)).fetchone()
        return _scan_dict(r) if r else None


def stats(path):
    with connect(path) as c:
        total = c.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        by_status = {r[0]: r[1] for r in c.execute("SELECT status, COUNT(*) FROM scans GROUP BY status")}
        by_module = {r[0]: r[1] for r in c.execute("SELECT module, COUNT(*) FROM scans GROUP BY module")}
        sev = {s: 0 for s in SEVERITIES}
        for r in c.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity"):
            if r[0] in sev:
                sev[r[0]] = r[1]
        recent = [dict(r) for r in c.execute(
            "SELECT id,module,target,status,severity,summary,started_at,duration FROM scans ORDER BY id DESC LIMIT 8")]
        findings = [dict(r) for r in c.execute(
            "SELECT f.scan_id, f.severity, f.title, s.module, s.target FROM findings f JOIN scans s ON s.id=f.scan_id "
            "WHERE f.severity IN ('Critical','High','Medium') ORDER BY f.id DESC LIMIT 8")]
        running = c.execute("SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running')").fetchone()[0]
        wl = c.execute("SELECT COUNT(*) FROM wordlists").fetchone()[0]
    for r in recent + findings:
        r["module_name"] = MODULE_KEYS.get(r["module"], r["module"])
    return {"total_modules": 10, "total_scans": total, "by_status": by_status, "by_module": by_module,
            "severity": sev, "recent": recent, "recent_findings": findings, "running_jobs": running,
            "wordlists": wl}


# ---------------------------------------------------------------- jobs ---------
def job_upsert(path, job):
    with _lock, connect(path) as c:
        c.execute("INSERT INTO jobs(id,module,target,status,progress,message,error,scan_id,created_at,updated_at) "
                  "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status, "
                  "progress=excluded.progress, message=excluded.message, error=excluded.error, "
                  "scan_id=excluded.scan_id, updated_at=excluded.updated_at",
                  (job["id"], job["module"], job["target"][:500], job["status"], job["progress"],
                   job["message"][:500], job["error"][:1000], job.get("scan_id"), job["created_at"], now()))


def job_get(path, job_id):
    with connect(path) as c:
        r = c.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        return dict(r) if r else None
