import os

from flask import Blueprint, render_template

from core import db
from core.web import api, as_bool, body, cfg
from modules.password_strength import engine

bp = Blueprint("password_strength", __name__)


@bp.get("/password-strength")
def page():
    big = cfg()["PASSWORD_DICTIONARY"]
    return render_template("modules/password_strength.html", active="password_strength",
                           large_dict=big if big and os.path.isfile(big) else None)


@bp.post("/api/password/check")
@api
def check():
    d = body()
    pw = d.get("password")
    large = cfg()["PASSWORD_DICTIONARY"] if as_bool(d.get("deep")) else None
    try:
        res = engine.analyze(pw, os.path.join(cfg()["DATA_DIR"], "common_passwords.txt"), large)
    finally:
        pw = None  # drop our reference immediately
        d.pop("password", None)
    if as_bool(d.get("record", True)):
        s = engine.summary_for_storage(res)
        sev = {"Very Weak": "High", "Weak": "Medium", "Medium": "Low", "Strong": "Informational",
               "Very Strong": "Informational"}[res["level"]]
        findings = [{"severity": sev, "title": i, "detail": "", "recommendation": "", "category": "password"}
                    for i in res["issues"]]
        db.record_scan(cfg()["DB_PATH"], "password_strength", "[password not stored]",
                       f"Password rated {res['level']} (score {res['score']}/100, ~{res['entropy_bits']} bits); "
                       f"{len(res['issues'])} issue(s)", result=s, findings=findings, severity=sev,
                       risk_score=res["score"], tool_info="Local heuristic checker (no network)")
    return {"result": res}
