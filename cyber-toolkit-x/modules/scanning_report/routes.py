import json

from flask import Blueprint, Response, abort, render_template, request

from core import db, reports
from core.security import safe_filename_component
from core.web import api, body, cfg

bp = Blueprint("scanning_report", __name__)


def _filters():
    a = request.args
    sev = a.get("severity") or None
    if sev and sev not in db.SEVERITIES:
        sev = None
    module = a.get("module") or None
    if module and module not in db.MODULE_KEYS:
        module = None
    return dict(module=module, target=(a.get("target") or "")[:200] or None, severity=sev,
                date_from=(a.get("from") or "")[:25] or None, date_to=(a.get("to") or "")[:25] or None,
                q=(a.get("q") or "")[:200] or None, status=(a.get("status") or None))


@bp.get("/scanning-report")
def page():
    return render_template("modules/scanning_report.html", active="scanning_report",
                           modules={k: v for k, v in db.MODULE_KEYS.items() if k != "scanning_report"},
                           severities=db.SEVERITIES)


@bp.get("/scanning-report/<int:scan_id>")
def detail_page(scan_id):
    if not db.get_scan(cfg()["DB_PATH"], scan_id):
        abort(404)
    return render_template("modules/report_detail.html", active="scanning_report", scan_id=scan_id)


@bp.get("/api/reports")
@api
def listing():
    try:
        limit = int(request.args.get("limit", 200))
    except ValueError:
        limit = 200
    return {"scans": db.list_scans(cfg()["DB_PATH"], limit=limit, **_filters())}


@bp.get("/api/reports/<int:scan_id>")
@api
def detail(scan_id):
    s = db.get_scan(cfg()["DB_PATH"], scan_id)
    if not s:
        raise ValueError("Report not found")
    return {"scan": s}


@bp.get("/api/reports/<int:scan_id>/download/<fmt>")
def download(scan_id, fmt):
    s = db.get_scan(cfg()["DB_PATH"], scan_id)
    if not s or fmt not in ("pdf", "csv", "json"):
        abort(404)
    base = f"CTX-{scan_id:06d}_{safe_filename_component(s['module'])}"
    if fmt == "pdf":
        data, mime = reports.to_pdf(s), "application/pdf"
    elif fmt == "csv":
        data, mime = reports.to_csv(s), "text/csv"
    else:
        data, mime = reports.to_json(s), "application/json"
    return Response(data, mimetype=mime, headers={"Content-Disposition": f"attachment; filename={base}.{fmt}"})


@bp.get("/api/reports/export.<fmt>")
def export(fmt):
    if fmt not in ("csv", "json"):
        abort(404)
    rows = db.list_scans(cfg()["DB_PATH"], limit=1000, **_filters())
    if fmt == "csv":
        return Response(reports.list_to_csv(rows), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=ctx_scan_history.csv"})
    return Response(json.dumps({"generator": "CYBER TOOLKIT X 2.0.0", "scans": rows}, indent=2, default=str),
                    mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=ctx_scan_history.json"})


@bp.post("/api/reports/delete")
@api
def delete():
    d = body()
    if d.get("confirm") is not True:
        raise ValueError("Deletion must be confirmed")
    ids = d.get("ids") or []
    if not isinstance(ids, list) or not ids:
        raise ValueError("Select at least one report")
    try:
        ids = [int(i) for i in ids]
    except (TypeError, ValueError):
        raise ValueError("Invalid report id")
    return {"deleted": db.delete_scans(cfg()["DB_PATH"], ids)}
