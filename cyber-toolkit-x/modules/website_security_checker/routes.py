from flask import Blueprint, render_template

from core.web import api, as_bool, body, cfg, jobs, policy, require_authorization, scan_job
from modules.website_security_checker import engine

bp = Blueprint("website_security_checker", __name__)


@bp.get("/website-security-checker")
def page():
    return render_template("modules/website_security_checker.html", active="website_security_checker",
                           policy=policy().describe())


@bp.post("/api/website/start")
@api
def start():
    d = body()
    require_authorization(d)
    target = str(d.get("target", "")).strip()
    if not target or len(target) > 2048:
        raise ValueError("Enter a website URL or hostname")
    lab = as_bool(d.get("lab"))
    pol, c = policy(), cfg()

    def work(ctx, sid):
        res = engine.assess(target, pol, allow_lab=lab, ctx=ctx, timeout=c["HTTP_TIMEOUT"],
                            max_bytes=c["HTTP_MAX_BYTES"])
        findings = res.pop("findings")
        summary = (f"Security score {res['score']}/100 (grade {res['grade']}) for {res['host']}; "
                   f"{sum(f['severity'] != 'Informational' for f in findings)} issue(s)")
        return {"summary": summary, "findings": findings, "result": res, "risk_score": res["score"]}

    job = jobs().submit("website_security_checker", target,
                        scan_job("website_security_checker", target, work, "Passive HTTP/TLS configuration checks"))
    return {"job": job["id"]}
