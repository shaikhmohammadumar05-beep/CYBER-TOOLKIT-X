import csv
import io
import json
import os
import re

from flask import Blueprint, Response, abort, render_template, request, send_file

from core import db
from core.security import safe_filename_component
from core.web import api, body, cfg, jobs, scan_job
from modules.wordlist_generator import engine

bp = Blueprint("wordlist_generator", __name__)


def _dir():
    d = cfg()["WORDLIST_DIR"]
    os.makedirs(d, exist_ok=True)
    return d


def _clean_name(name, fallback):
    name = re.sub(r"[^\w .\-()]+", "", str(name or "")).strip()[:80]
    return name or fallback


def _get(wid):
    with db.connect(cfg()["DB_PATH"]) as c:
        r = c.execute("SELECT * FROM wordlists WHERE id=?", (wid,)).fetchone()
    if not r:
        raise ValueError("Wordlist not found")
    return dict(r)


def _register(wid, name, source, stats, settings, db_path=None):
    with db.connect(db_path or cfg()["DB_PATH"]) as c:
        c.execute("INSERT INTO wordlists(id,name,source,entries,size_bytes,settings_json,created_at) VALUES(?,?,?,?,?,?,?)",
                  (wid, name, source, stats["entries"], stats["size_bytes"], json.dumps(settings)[:5000], db.now()))


@bp.get("/wordlist-generator")
def page():
    return render_template("modules/wordlist_generator.html", active="wordlist_generator",
                           presets=engine.PRESETS, case_modes=engine.CASE_MODES,
                           max_entries=cfg()["WORDLIST_MAX_ENTRIES"])


def _limits(d):
    try:
        max_entries = int(d.get("max_entries") or 100000)
        lo, hi = int(d.get("min_len") or 1), int(d.get("max_len") or 64)
    except (TypeError, ValueError):
        raise ValueError("Limits must be numbers")
    if not 1 <= max_entries <= cfg()["WORDLIST_MAX_ENTRIES"]:
        raise ValueError(f"Max entries must be 1-{cfg()['WORDLIST_MAX_ENTRIES']:,}")
    if not 1 <= lo <= hi <= 256:
        raise ValueError("Invalid length range (1-256)")
    return max_entries, lo, hi


def _opts(d):
    mode = d.get("mode", "custom")
    opts = dict(d)
    if mode == "preset" and str(d.get("preset", "")).startswith("custom:"):
        pid = str(d["preset"]).split(":", 1)[1]
        with db.connect(cfg()["DB_PATH"]) as c:
            r = c.execute("SELECT settings_json FROM wordlist_presets WHERE id=?", (pid,)).fetchone()
        if not r:
            raise ValueError("Preset not found")
        opts["preset_settings"] = json.loads(r[0])
    return mode, opts


@bp.post("/api/wordlist/estimate")
@api
def estimate():
    mode, opts = _opts(body())
    est = engine.estimate(mode, opts)
    return {"estimate": est}


@bp.post("/api/wordlist/generate")
@api
def generate():
    d = body()
    mode, opts = _opts(d)
    max_entries, lo, hi = _limits(d)
    _, est = engine.build_candidates(mode, opts)  # validates input before queuing
    name = _clean_name(d.get("name"), f"{mode}-wordlist")
    out_dir, max_bytes, db_path = _dir(), cfg()["WORDLIST_MAX_BYTES"], cfg()["DB_PATH"]
    settings = {k: v for k, v in d.items() if k not in ("csrf_token",)}

    def work(ctx, sid):
        cands, est2 = engine.build_candidates(mode, opts)
        wid = engine.new_id()
        path = engine.wordlist_path(out_dir, wid)
        try:
            st = engine.write_stream(cands, path, lo, hi, max_entries, max_bytes, ctx, est2)
        except Exception:
            if os.path.exists(path):
                os.remove(path)
            raise
        _register(wid, name, "generated", st, settings, db_path)
        findings = []
        if st["truncated"]:
            findings.append({"severity": "Informational", "title": "Output truncated at the configured limit",
                             "detail": f"Estimated {est2:,} candidates; stopped at {st['entries']:,} entries / "
                                       f"{st['size_bytes']:,} bytes.", "category": "limits"})
        return {"summary": f"Generated '{name}' ({mode}): {st['entries']:,} unique entries, {st['size_bytes']:,} bytes"
                           + (" (truncated at limit)" if st["truncated"] else ""),
                "findings": findings, "severity": "Informational",
                "result": {"wordlist_id": wid, "name": name, "mode": mode, "estimate": est2, **st,
                           "min_len": lo, "max_len": hi, "preview": engine.preview(path)}}

    job = jobs().submit("wordlist_generator", f"generate:{name}",
                        scan_job("wordlist_generator", f"Wordlist: {name}", work, "CYBER TOOLKIT X wordlist engine"))
    return {"job": job["id"], "estimate": est}


@bp.get("/api/wordlist/list")
@api
def listing():
    q = request.args.get("q", "").strip()
    with db.connect(cfg()["DB_PATH"]) as c:
        rows = [dict(r) for r in c.execute(
            "SELECT id,name,source,entries,size_bytes,created_at FROM wordlists WHERE name LIKE ? "
            "ORDER BY created_at DESC LIMIT 500", (f"%{q}%",))]
    return {"wordlists": rows}


@bp.post("/api/wordlist/<wid>/rename")
@api
def rename(wid):
    _get(wid)
    name = _clean_name(body().get("name"), "")
    if not name:
        raise ValueError("Enter a new name")
    with db.connect(cfg()["DB_PATH"]) as c:
        c.execute("UPDATE wordlists SET name=? WHERE id=?", (name, wid))
    return {"name": name}


@bp.post("/api/wordlist/<wid>/delete")
@api
def delete(wid):
    _get(wid)
    path = engine.wordlist_path(_dir(), wid)
    if os.path.isfile(path):
        os.remove(path)
    with db.connect(cfg()["DB_PATH"]) as c:
        c.execute("DELETE FROM wordlists WHERE id=?", (wid,))
    return {"deleted": wid}


@bp.get("/api/wordlist/<wid>/download")
def download(wid):
    try:
        w = _get(wid)
        path = engine.wordlist_path(_dir(), wid)
    except ValueError:
        abort(404)
    if not os.path.isfile(path):
        abort(404)
    return send_file(path, as_attachment=True, mimetype="text/plain",
                     download_name=safe_filename_component(w["name"], "wordlist") + ".txt")


@bp.get("/api/wordlist/<wid>/preview")
@api
def preview(wid):
    _get(wid)
    return {"lines": engine.preview(engine.wordlist_path(_dir(), wid), 50)}


@bp.get("/api/wordlist/export.csv")
def export_csv():
    with db.connect(cfg()["DB_PATH"]) as c:
        rows = [dict(r) for r in c.execute("SELECT id,name,source,entries,size_bytes,created_at,settings_json "
                                           "FROM wordlists ORDER BY created_at DESC")]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "name", "source", "entries", "size_bytes", "created_at", "settings"])
    for r in rows:
        w.writerow([("'" + str(v)) if str(v)[:1] in "=+-@" else v for v in r.values()])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=wordlists_metadata.csv"})


@bp.post("/api/wordlist/upload")
@api
def upload():
    f = request.files.get("file")
    if not f or not f.filename:
        raise ValueError("Choose a .txt wordlist to upload")
    if not f.filename.lower().endswith((".txt", ".lst", ".dic")):
        raise ValueError("Only .txt, .lst or .dic wordlists are accepted")
    wid = engine.new_id()
    path = engine.wordlist_path(_dir(), wid)
    limit = cfg()["WORDLIST_UPLOAD_MAX"]
    size = 0
    with open(path, "wb") as out:
        while True:
            chunk = f.stream.read(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > limit or b"\x00" in chunk:
                out.close()
                os.remove(path)
                raise ValueError("File too large (max 20 MB)" if size > limit else "File does not look like text")
            out.write(chunk)
    with open(path, "rb") as fh:
        entries = sum(1 for _ in fh)
    name = _clean_name(os.path.splitext(f.filename)[0], "uploaded")
    _register(wid, name, "uploaded", {"entries": entries, "size_bytes": size}, {"original_filename": name})
    return {"id": wid, "name": name, "entries": entries}


@bp.post("/api/wordlist/<wid>/analyze")
@api
def analyze(wid):
    w = _get(wid)
    path = engine.wordlist_path(_dir(), wid)

    def work(ctx, sid):
        st = engine.analyze_file(path, ctx)
        return {"summary": f"Analysed '{w['name']}': {st['total_entries']:,} entries, {st['unique_entries']:,} unique, "
                           f"{st['duplicate_count']:,} duplicates, lengths {st['min_length']}-{st['max_length']}",
                "findings": [], "severity": "Informational", "result": {"analysis_of": w["name"], **st}}

    job = jobs().submit("wordlist_generator", f"analyze:{wid}",
                        scan_job("wordlist_generator", f"Wordlist analysis: {w['name']}", work, "Wordlist analyzer"))
    return {"job": job["id"]}


@bp.post("/api/wordlist/<wid>/clean")
@api
def clean(wid):
    w = _get(wid)
    d = body()
    src = engine.wordlist_path(_dir(), wid)
    name = _clean_name(d.get("name"), f"{w['name']}-cleaned")
    if d.get("char_filter", "any") not in engine.CHAR_FILTERS:
        raise ValueError("Unknown character filter")
    max_entries, out_dir, db_path = cfg()["WORDLIST_MAX_ENTRIES"], _dir(), cfg()["DB_PATH"]

    def work(ctx, sid):
        nid = engine.new_id()
        dst = engine.wordlist_path(out_dir, nid)
        try:
            st = engine.clean_file(src, dst, d, ctx, max_entries)
        except Exception:
            if os.path.exists(dst):
                os.remove(dst)
            raise
        _register(nid, name, "cleaned", {"entries": st["output"], "size_bytes": st["size_bytes"]},
                  {"cleaned_from": w["name"], **{k: d.get(k) for k in ("dedupe", "remove_empty", "sort", "min_len",
                                                                      "max_len", "char_filter", "lowercase")}},
                  db_path)
        return {"summary": f"Cleaned '{w['name']}' -> '{name}': {st['input']:,} in, {st['output']:,} out",
                "findings": [], "severity": "Informational",
                "result": {"wordlist_id": nid, "name": name, **st, "preview": engine.preview(dst)}}

    job = jobs().submit("wordlist_generator", f"clean:{wid}",
                        scan_job("wordlist_generator", f"Wordlist cleaning: {w['name']}", work, "Wordlist cleaner"))
    return {"job": job["id"]}


@bp.get("/api/wordlist/presets")
@api
def presets():
    with db.connect(cfg()["DB_PATH"]) as c:
        custom = [dict(r) for r in c.execute("SELECT id,name,settings_json,created_at FROM wordlist_presets ORDER BY name")]
    for p in custom:
        p["settings"] = json.loads(p.pop("settings_json"))
    return {"builtin": engine.PRESETS, "custom": custom}


@bp.post("/api/wordlist/presets")
@api
def save_preset():
    d = body()
    name = _clean_name(d.get("name"), "")
    if not name:
        raise ValueError("Enter a preset name")
    settings = d.get("settings") or {}
    if not isinstance(settings, dict):
        raise ValueError("Invalid preset settings")
    allowed = {"cases", "numbers", "specials", "prefixes", "suffixes", "separators", "leet"}
    settings = {k: v for k, v in settings.items() if k in allowed}
    engine.custom_candidates({**settings, "keywords": "test"})  # validate
    with db.connect(cfg()["DB_PATH"]) as c:
        try:
            c.execute("INSERT INTO wordlist_presets(name,settings_json,created_at) VALUES(?,?,?)",
                      (name, json.dumps(settings), db.now()))
        except Exception:
            raise ValueError("A preset with that name already exists")
    return {"saved": name}


@bp.post("/api/wordlist/presets/<int:pid>/delete")
@api
def delete_preset(pid):
    with db.connect(cfg()["DB_PATH"]) as c:
        c.execute("DELETE FROM wordlist_presets WHERE id=?", (pid,))
    return {"deleted": pid}
