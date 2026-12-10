from flask import Blueprint, render_template

from core import db
from core.web import api, as_bool, body, cfg, policy
from modules.phishing_detection import engine

bp = Blueprint("phishing_detection", __name__)


@bp.get("/phishing-detection")
def page():
    return render_template("modules/phishing_detection.html", active="phishing_detection")


@bp.post("/api/phishing/analyze")
@api
def analyze():
    d = body()
    online = as_bool(d.get("online"))
    res = engine.analyze(str(d.get("url", "")), policy(), online=online, timeout=min(cfg()["HTTP_TIMEOUT"], 8))
    findings = [{"severity": i["severity"], "title": i["title"],
                 "detail": f"{i['detail']} (weight +{i['weight']})", "evidence": i["evidence"],
                 "recommendation": "", "category": i["category"]} for i in res["indicators"]]
    summary = (f"Phishing risk {res['risk']} ({res['score']}/100) for {res.get('hostname') or 'URL'}; "
               f"{len(findings)} indicator(s)" + ("; online checks performed" if res["online"]["performed"] else ""))
    sid = db.record_scan(cfg()["DB_PATH"], "phishing_detection", res["url"][:500], summary,
                         result={k: v for k, v in res.items() if k != "indicators"}, findings=findings,
                         severity={"Low": "Low", "Medium": "Medium", "High": "High", "Critical": "Critical"}[res["risk"]],
                         risk_score=res["score"], tool_info="Heuristic URL analyser" + (" + live redirect/HTTPS check"
                                                                                        if online else " (offline)"))
    return {"result": res, "scan_id": sid}
