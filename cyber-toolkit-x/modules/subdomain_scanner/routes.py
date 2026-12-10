import os

from flask import Blueprint, render_template

from core import db
from core.dnsclient import Resolver
from core.security import validate_domain
from core.web import api, as_bool, body, cfg, jobs, policy, require_authorization, scan_job
from modules.subdomain_scanner import engine
from modules.wordlist_generator.engine import wordlist_path

bp = Blueprint("subdomain_scanner", __name__)


@bp.get("/subdomain-scanner")
def page():
    with db.connect(cfg()["DB_PATH"]) as c:
        wls = [dict(r) for r in c.execute("SELECT id,name,entries FROM wordlists ORDER BY created_at DESC LIMIT 50")]
    builtin = engine.load_words(os.path.join(cfg()["DATA_DIR"], "subdomains.txt"), 10000)
    return render_template("modules/subdomain_scanner.html", active="subdomain_scanner", wordlists=wls,
                           builtin_count=len(builtin), qps=cfg()["DNS_QPS"])


@bp.post("/api/subdomain/start")
@api
def start():
    d = body()
    require_authorization(d)
    domain = validate_domain(str(d.get("domain", "")))
    c = cfg()
    limit = c["SUBDOMAIN_MAX_WORDS"]
    source = d.get("wordlist", "builtin")
    if source == "builtin":
        words = engine.load_words(os.path.join(c["DATA_DIR"], "subdomains.txt"), limit)
    elif source == "custom":
        words = [w.strip().lower() for w in str(d.get("custom", "")).splitlines()
                 if w.strip() and len(w.strip()) <= 63 and all(ch.isalnum() or ch in "-_." for ch in w.strip())][:limit]
    elif source == "none":
        words = []
    else:
        path = wordlist_path(c["WORDLIST_DIR"], source)
        if not os.path.isfile(path):
            raise ValueError("Saved wordlist not found")
        words = engine.load_words(path, limit)
    use_ct = as_bool(d.get("ct"))
    if not words and not use_ct:
        raise ValueError("Choose a wordlist or enable Certificate Transparency lookup")
    http_check = as_bool(d.get("http"))
    resolver = Resolver(c["DNS_SERVER"] or None, timeout=c["DNS_TIMEOUT"])
    pol = policy()

    def work(ctx, sid):
        res = engine.scan(domain, words, resolver, ctx=ctx, qps=c["DNS_QPS"], use_ct=use_ct, ct_url=c["CRTSH_URL"],
                          http_check=http_check, policy=pol)
        rows = res.pop("records")
        found = res["subdomains_found"]
        findings = []
        for name in found:
            vals = [r["value"] for r in rows if r["hostname"] == name]
            h = res["http"].get(name, {})
            findings.append({"severity": "Informational", "title": f"Subdomain discovered: {name}",
                             "detail": ", ".join(vals)[:500] + (f" | HTTP {h.get('http', '-')}, HTTPS {h.get('https', '-')}"
                                                              if h else ""),
                             "evidence": next((r["source"] for r in rows if r["hostname"] == name), ""),
                             "recommendation": "Confirm the host is owned, maintained and still needed; remove stale "
                                               "DNS records to prevent subdomain takeover.", "category": "subdomain"})
        for name in found:
            cn = [r["value"] for r in rows if r["hostname"] == name and r["type"] == "CNAME"]
            if cn and not any(r["type"] in ("A", "AAAA") for r in rows if r["hostname"] == name):
                findings.append({"severity": "Medium", "title": f"Dangling CNAME candidate: {name}",
                                 "detail": f"{name} is a CNAME to {cn[0]} which did not resolve to an address. "
                                           "Unclaimed cloud resources behind dangling CNAMEs can be taken over.",
                                 "recommendation": "Remove the record or reclaim the target resource.",
                                 "category": "takeover"})
        spf = [t for t in res["root_records"].get("TXT", []) if t.lower().startswith("v=spf1")]
        if not spf:
            findings.append({"severity": "Low", "title": f"No SPF record on {domain}",
                             "detail": "Without SPF anyone can more easily spoof mail from this domain.",
                             "recommendation": "Publish an SPF record (and DMARC).", "category": "dns"})
        summary = (f"{len(found)} subdomain(s) found for {domain} from {res['candidates_tested']} candidate(s)"
                   + ("; wildcard DNS present" if res["wildcard_ips"] else "")
                   + (" (cancelled - partial)" if ctx.cancelled else ""))
        return {"summary": summary, "findings": findings, "result": res, "subdomains": rows,
                "tool_info": f"Built-in DNS resolver via {resolver.server}" + ("; crt.sh CT logs" if use_ct else "")}

    job = jobs().submit("subdomain_scanner", domain, scan_job("subdomain_scanner", domain, work))
    return {"job": job["id"], "candidates": len(words)}
