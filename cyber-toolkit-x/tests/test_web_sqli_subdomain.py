"""Modules 7, 8, 9: SQLi detector safety, website checker SSRF rules, subdomain scanner."""
import re
from urllib.parse import unquote_plus

import pytest

from core.dnsclient import Resolver, build_query, parse_response
from core.security import Policy, TargetError, safe_request
from modules.sql_injection_detector import engine as sq
from modules.subdomain_scanner import engine as sd
from modules.website_security_checker import engine as ws

LAB = Policy(["127.0.0.0/8"], [])
FORBIDDEN = re.compile(r"union|select|sleep|benchmark|waitfor|drop|delete|insert|update|exec|xp_|--|/\*|or\s+1=1|pg_sleep", re.I)


def test_sqli_detects_lab_indicators_safely(lab_http):
    base, handler = lab_http
    res = sq.assess(base + "/item?id=1", LAB, delay=0)
    cats = {f["category"] for f in res["findings"]}
    assert "sqli-error" in cats and "sqli-boolean" in cats
    err = next(f for f in res["findings"] if f["category"] == "sqli-error")
    assert "MySQL" in err["evidence"] and "not proof" in err["detail"]
    sent = [unquote_plus(p) for p in handler.seen]
    assert len(sent) == res["requests_sent"] <= 80
    assert not any(FORBIDDEN.search(p) for p in sent), sent
    assert not any(p.startswith("/login") for p in sent)  # POST form never submitted


def test_sqli_clean_endpoint_and_forms(lab_http):
    base, handler = lab_http
    res = sq.assess(base + "/safe?id=1", LAB, delay=0)
    assert [f["category"] for f in res["findings"]] == ["coverage"]
    res = sq.assess(base + "/", LAB, delay=0)
    assert "q" in res["parameters_tested"]  # GET form field tested
    assert any("POST form" in n for n in res["notes"])


def test_sqli_stops_on_rate_limit(lab_http):
    base, _ = lab_http
    res = sq.assess(base + "/ratelimit?id=1", LAB, delay=0)
    assert res["stop_reason"] and "429" in res["stop_reason"]


def test_sqli_restrictions(client, lab_http):
    with pytest.raises(TargetError):
        sq.assess("http://8.8.8.8/?id=1", LAB)
    assert client.post("/api/sqli/start", json={"url": lab_http[0] + "/item?id=1"}).status_code == 400  # authz
    r = client.post("/api/sqli/start", json={"url": "http://203.0.113.9/?id=1", "authorized": True})
    assert r.status_code == 400
    scan = client.run("/api/sqli/start", {"url": lab_http[0] + "/item?id=1", "authorized": True})
    assert scan["severity"] == "High" and scan["result"]["requests_sent"] <= 80


def test_ssrf_rules(lab_http):
    base, handler = lab_http
    open_pol = Policy(["127.0.0.0/8"], [])
    with pytest.raises(TargetError):
        safe_request(base + "/", open_pol, allow_lab=False)           # loopback blocked by default
    with pytest.raises(TargetError):
        safe_request("http://169.254.169.254/latest/", open_pol, allow_lab=True)  # metadata always blocked
    with pytest.raises(TargetError):
        safe_request("http://10.0.0.5/", open_pol, allow_lab=True)    # private but not in LAB_NETWORKS
    with pytest.raises(TargetError):
        safe_request(base + "/redirect-private", open_pol, allow_lab=True)  # redirect re-validated
    with pytest.raises(TargetError):
        safe_request("file:///etc/passwd", open_pol, allow_lab=True)
    with pytest.raises(TargetError):
        safe_request("http://user:pw@127.0.0.1/", open_pol, allow_lab=True)
    r = safe_request(base + "/redirect-home", open_pol, allow_lab=True, max_bytes=50)
    assert [h["status"] for h in r["chain"]] == [301, 200] and r["truncated"] and len(r["body"]) == 50


def test_dns_pinning(monkeypatch, lab_http):
    """The connection must go to the IP that was validated, even if DNS would answer differently later."""
    import core.security as s
    base, _ = lab_http
    port = base.rsplit(":", 1)[1]
    answers = iter([["127.0.0.1"], ["169.254.169.254"]])
    monkeypatch.setattr(s, "resolve", lambda host, timeout=5.0: next(answers))
    r = safe_request(f"http://rebind.lab.test:{port}/safe", Policy(["127.0.0.0/8"], []), allow_lab=True)
    assert r["final"]["ip"] == "127.0.0.1" and r["final"]["status"] == 200


def test_website_checker_lab(lab_http):
    base, _ = lab_http
    res = ws.assess(base + "/", LAB, allow_lab=True)
    titles = " | ".join(f["title"] for f in res["findings"])
    assert "Missing Content-Security-Policy" in titles and "Missing X-Frame-Options" in titles
    assert "Cookie 'PHPSESSID' missing" in titles and "Server header discloses software version" in titles
    assert "Site is served over plain HTTP only" in titles and "HTTPS not available" not in titles
    assert 0 <= res["score"] < 100 and res["grade"] in "ABCDF" and "does NOT mean" in res["note"]
    dl = ws.assess(base + "/files/", LAB, allow_lab=True)
    assert any("Directory listing" in f["title"] for f in dl["findings"])
    with pytest.raises(TargetError):
        ws.assess(base + "/", LAB, allow_lab=False)


def test_website_api(client, lab_http):
    r = client.post("/api/website/start", json={"target": lab_http[0], "authorized": True})
    j = client.wait_job(r.get_json()["job"])
    assert j["status"] == "failed" and "private" in j["error"].lower()  # lab flag not set
    scan = client.run("/api/website/start", {"target": lab_http[0] + "/", "authorized": True, "lab": True})
    assert scan["risk_score"] == scan["result"]["score"]


def test_dns_client_roundtrip(lab_dns):
    port, _ = lab_dns
    r = Resolver("127.0.0.1", port=port, timeout=2)
    assert r.records("lab.test", "MX")[1] == ["10 mail.lab.test"]
    assert r.records("lab.test", "TXT")[1] == ["v=spf1 -all"]
    assert r.records("api.lab.test", "AAAA")[1] == ["fd00::3"]
    assert r.query("nope.lab.test", "A")["rcode"] == "NXDOMAIN"
    qid, pkt = build_query("www.lab.test", "A", qid=7)
    assert parse_response(pkt[:2] + b"\x81\x80" + pkt[4:], 7)["answers"] == []


def test_subdomain_scan(lab_dns):
    port, state = lab_dns
    r = Resolver("127.0.0.1", port=port, timeout=2)
    res = sd.scan("lab.test", ["www", "api", "dev", "missing", "mail"], r, qps=500)
    assert set(res["subdomains_found"]) == {"www.lab.test", "api.lab.test", "dev.lab.test"}
    vals = {(x["hostname"], x["type"], x["value"]) for x in res["records"]}
    assert ("api.lab.test", "AAAA", "fd00::3") in vals and ("lab.test", "NS", "ns1.lab.test") in vals
    state["wildcard"] = "10.9.9.9"
    res = sd.scan("lab.test", ["www", "random1", "random2"], r, qps=500)
    assert res["wildcard_ips"] == ["10.9.9.9"] and "random1.lab.test" not in res["subdomains_found"]
    assert "www.lab.test" in res["subdomains_found"]


def test_subdomain_rate_limit():
    import time
    b = sd.TokenBucket(20)
    t0 = time.monotonic()
    for _ in range(11):
        b.wait()
    assert time.monotonic() - t0 >= 0.45


def test_subdomain_api(client, lab_dns):
    port, _ = lab_dns
    client.app.config["DNS_SERVER"] = "127.0.0.1"
    import core.dnsclient as dc
    orig = dc.Resolver.__init__
    dc.Resolver.__init__ = lambda self, server=None, port_=53, timeout=3.0: orig(self, "127.0.0.1", port, timeout)
    try:
        assert client.post("/api/subdomain/start", json={"domain": "lab.test", "wordlist": "builtin"}).status_code == 400
        assert client.post("/api/subdomain/start", json={"domain": "not a domain", "authorized": True}).status_code == 400
        assert client.post("/api/subdomain/start", json={"domain": "lab.test", "wordlist": "../../etc/passwd",
                                                         "authorized": True}).status_code == 400
        scan = client.run("/api/subdomain/start", {"domain": "lab.test", "wordlist": "custom", "custom": "www\napi\ndev\nzzz",
                                                   "authorized": True})
    finally:
        dc.Resolver.__init__ = orig
    titles = [f["title"] for f in scan["findings"]]
    assert "Subdomain discovered: www.lab.test" in titles
    assert any("Dangling CNAME" in t for t in titles)
    assert {s["hostname"] for s in scan["subdomains"]} >= {"lab.test", "www.lab.test", "api.lab.test"}
    for fmt in ("csv", "json", "pdf"):
        assert client.get(f"/api/reports/{scan['id']}/download/{fmt}").status_code == 200
