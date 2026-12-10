import os

from flask import Blueprint, render_template, request

from core import db
from core.web import api, cfg
from modules.email_phishing import engine

bp = Blueprint("email_phishing", __name__)
ALLOWED_EXT = {".eml", ".txt", ".msg_source"}


@bp.get("/email-phishing")
def page():
    return render_template("modules/email_phishing.html", active="email_phishing")


@bp.post("/api/email/analyze")
@api
def analyze():
    f = request.files.get("eml")
    if f and f.filename:
        ext = os.path.splitext(f.filename.lower())[1]
        if ext not in ALLOWED_EXT:
            raise ValueError("Only .eml or .txt files are accepted")
        data = f.stream.read(engine.MAX_EMAIL_BYTES + 1)  # parsed in memory, never saved
        source = "uploaded file"
    else:
        raw = request.form.get("raw") if not request.is_json else (request.get_json(silent=True) or {}).get("raw")
        data = (raw or "").encode("utf-8", "replace")
        source = "pasted text"
    res = engine.analyze(data)
    findings = [{"severity": i["severity"], "title": i["title"], "detail": f"{i['detail']} (weight +{i['weight']})",
                 "evidence": i["evidence"], "recommendation": "", "category": i["category"]} for i in res["indicators"]]
    subject = res["subject"] or "(no subject)"
    summary = f"Email phishing risk {res['risk']} ({res['score']}/100): \"{subject[:80]}\" from {res['from_domain'] or 'unknown sender'}"
    stored = {k: v for k, v in res.items() if k not in ("indicators", "body_preview")}  # no message body in the DB
    stored["source"] = source
    sid = db.record_scan(cfg()["DB_PATH"], "email_phishing", f"{subject[:120]} <{res['from_domain']}>", summary,
                         result=stored, findings=findings, severity=res["risk"], risk_score=res["score"],
                         tool_info="Python email parser + heuristic analyser (offline, no third-party services)")
    return {"result": res, "scan_id": sid}
