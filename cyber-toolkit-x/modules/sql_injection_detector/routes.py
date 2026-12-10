from urllib.parse import urlsplit

from flask import Blueprint, render_template

from core.security import normalize_url
from core.web import api, body, cfg, jobs, policy, require_authorization, scan_job
from modules.sql_injection_detector import engine

bp = Blueprint("sql_injection_detector", __name__)


@bp.get("/sql-injection-detector")
def page():
    return render_template("modules/sql_injection_detector.html", active="sql_injection_detector",
                           policy=policy().describe())


@bp.post("/api/sqli/start")
@api
def start():
    d = body()
    require_authorization(d)
    url = normalize_url(str(d.get("url", "")), default_scheme="http")
    pol = policy()
    pol.active_target(urlsplit(url).hostname)  # fail fast before queuing
    c = cfg()

    def work(ctx, sid):
        res = engine.assess(url, pol, ctx=ctx, max_params=c["SQLI_MAX_PARAMS"], max_requests=c["SQLI_MAX_REQUESTS"],
                            timeout=min(10.0, c["HTTP_TIMEOUT"]))
        findings = res.pop("findings")
        hits = [f for f in findings if f["category"].startswith("sqli")]
        summary = (f"{len(hits)} SQL injection indicator(s) across {len(res['parameters_tested'])} tested "
                   f"parameter(s); {res['requests_sent']} request(s) sent"
                   + (f"; stopped early: {res['stop_reason']}" if res["stop_reason"] else ""))
        return {"summary": summary, "findings": findings, "result": res}

    job = jobs().submit("sql_injection_detector", url,
                        scan_job("sql_injection_detector", url, work, "Safe SQLi indicator detector (read-only GET probes)"))
    return {"job": job["id"]}
