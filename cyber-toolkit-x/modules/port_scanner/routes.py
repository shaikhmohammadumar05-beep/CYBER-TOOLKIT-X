import time

from flask import Blueprint, render_template

from core.web import api, as_bool, body, cfg, jobs, policy, require_authorization, scan_job
from modules.port_scanner import engine

bp = Blueprint("port_scanner", __name__)
MAX_FILTERED_ROWS = 500


@bp.get("/port-scanner")
def page():
    return render_template("modules/port_scanner.html", active="port_scanner", nmap=engine.nmap_version(),
                           policy=policy().describe(), common=engine.COMMON_PORTS)


@bp.post("/api/portscan/start")
@api
def start():
    d = body()
    require_authorization(d)
    host, ips = policy().active_target(str(d.get("target", "")))
    ip = ips[0]
    mode = d.get("mode", "common")
    if mode not in ("common", "top100", "full", "range", "custom"):
        raise ValueError("Unknown scan mode")
    ports = engine.parse_ports(d.get("ports", ""), mode)
    use_nmap = d.get("engine") == "nmap"
    if use_nmap and not engine.nmap_path():
        raise ValueError("Nmap is not installed. Install it with: sudo apt install nmap - or use the Python engine.")
    try:
        timeout = min(5.0, max(0.2, float(d.get("timeout") or cfg()["PORTSCAN_TIMEOUT"])))
        workers = min(cfg()["PORTSCAN_MAX_WORKERS"], max(1, int(d.get("workers") or 100)))
    except (TypeError, ValueError):
        raise ValueError("Timeout and concurrency must be numbers")
    banner = as_bool(d.get("banner", True))
    target_label = f"{host} ({ip})" if host != ip else ip
    tool = engine.nmap_version() if use_nmap else "Python TCP connect scanner"

    def work(ctx, sid):
        t0 = time.monotonic()
        if use_nmap:
            results, scanned = engine.nmap_scan(ip, ports, ctx, version_detection=banner)
        else:
            results, scanned = engine.tcp_scan(ip, ports, ctx, timeout=timeout, workers=workers, grab_banner=banner)
        dur = round(time.monotonic() - t0, 2)
        open_ = [r for r in results if r["state"] == "open"]
        filtered = [r for r in results if r["state"] == "filtered"]
        stored = open_ + filtered[:MAX_FILTERED_ROWS]
        closed = scanned - len(open_) - len(filtered)
        findings = engine.findings_for(open_)
        if not open_:
            findings.append({"severity": "Informational", "title": "No open TCP ports found in the scanned range",
                             "detail": f"{scanned} port(s) scanned.", "category": "summary"})
        summary = (f"{len(open_)} open, {len(filtered)} filtered/no-response, {closed} closed of {scanned} scanned "
                   f"port(s) on {target_label} in {dur}s" + (" (cancelled - partial)" if ctx.cancelled else ""))
        return {"summary": summary, "findings": findings, "ports": stored, "tool_info": tool,
                "result": {"host": host, "ip": ip, "mode": mode, "ports_requested": len(ports),
                           "ports_scanned": scanned, "open_count": len(open_), "filtered_count": len(filtered),
                           "closed_count": closed, "engine": "nmap" if use_nmap else "python",
                           "timeout_s": timeout, "concurrency": workers, "scan_seconds": dur,
                           "filtered_rows_truncated": len(filtered) > MAX_FILTERED_ROWS}}

    job = jobs().submit("port_scanner", target_label, scan_job("port_scanner", target_label, work, tool))
    return {"job": job["id"], "ports": len(ports), "target": target_label,
            "warning": "Full 65,535-port scans can take several minutes." if len(ports) > 10000 else None}
