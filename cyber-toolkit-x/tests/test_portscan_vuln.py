"""Modules 3 & 6: port scanner restrictions/behaviour and vulnerability assessment."""
import pytest

from conftest import free_port
from core.security import Policy, TargetError
from modules.port_scanner import engine as ps
from modules.vulnerability_assessment import engine as va


def test_parse_ports():
    assert ps.parse_ports("22,80,1000-1002", "custom") == [22, 80, 1000, 1001, 1002]
    assert len(ps.parse_ports("", "full")) == 65535
    assert 3306 in ps.parse_ports("", "common")
    for bad in ("0", "70000", "a-b", "10-5", ""):
        with pytest.raises(ValueError):
            ps.parse_ports(bad, "custom")
    assert ps.compress_ports([1, 2, 3, 5, 7, 8]) == "1-3,5,7-8"


def test_target_authorization_policy():
    pol = Policy(["127.0.0.0/8", "192.168.0.0/16"], ["203.0.113.0/28", "scanme.lab.example"])
    assert pol.active_target("127.0.0.1")[1] == ["127.0.0.1"]
    assert pol.active_target("192.168.56.10")
    assert pol.active_target("203.0.113.5")
    for bad in ("8.8.8.8", "169.254.169.254", "0.0.0.0", "224.0.0.1", "10.1.1.1", "203.0.113.200"):
        with pytest.raises(TargetError):
            pol.active_target(bad)
    with pytest.raises(TargetError):
        pol.active_target("bad host;rm -rf /")


def test_tcp_scan_open_closed_banner(tcp_service):
    closed = free_port()
    res, scanned = ps.tcp_scan("127.0.0.1", [tcp_service, closed], timeout=0.5, workers=4)
    assert scanned == 2
    assert [r["port"] for r in res] == [tcp_service]
    assert res[0]["state"] == "open" and res[0]["service"] == "SSH" and "OpenSSH_8.9p1" in res[0]["banner"]


def test_nmap_args_are_safe_and_xml_parses():
    args = ps.build_nmap_args("127.0.0.1", [22, 80, 81])
    assert args[-1] == "127.0.0.1" and "-sT" in args and "22,80-81" in args
    assert not any(a in args for a in ("-sS", "-f", "-D", "--spoof-mac", "-S", "--script"))
    with pytest.raises(ValueError):
        ps.build_nmap_args("127.0.0.1; id", [22])
    xml = """<nmaprun><host><ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1"/></port>
      <port protocol="tcp" portid="23"><state state="closed"/></port>
      <port protocol="tcp" portid="25"><state state="filtered"/></port></ports></host></nmaprun>"""
    r = ps.parse_nmap_xml(xml)
    assert [(x["port"], x["state"]) for x in r] == [(22, "open"), (25, "filtered")]
    assert r[0]["banner"] == "OpenSSH 8.9p1"


def test_portscan_api_flow(client, tcp_service):
    assert client.post("/api/portscan/start", json={"target": "127.0.0.1", "mode": "common"}).status_code == 400  # no authz
    r = client.post("/api/portscan/start", json={"target": "8.8.8.8", "mode": "common", "authorized": True})
    assert r.status_code == 400 and "not an authorized target" in r.get_json()["error"]
    scan = client.run("/api/portscan/start", {"target": "127.0.0.1", "mode": "custom", "ports": f"{tcp_service},{free_port()}",
                                              "authorized": True, "timeout": 0.5})
    assert scan["result"]["open_count"] == 1 and scan["ports"][0]["port"] == tcp_service
    assert scan["status"] == "completed" and "open" in scan["summary"]


def test_portscan_cancellation(client):
    r = client.post("/api/portscan/start", json={"target": "127.0.0.1", "mode": "full", "authorized": True,
                                                  "workers": 2, "timeout": 0.3})
    job = r.get_json()["job"]
    assert r.get_json()["warning"]
    client.post(f"/api/jobs/{job}/cancel")
    j = client.wait_job(job, 30)
    assert j["status"] == "cancelled"


def test_version_compare_and_offline_matches():
    assert va.version_key("8.9p1") < va.version_key("9.8p1") < va.version_key("9.8p2")
    assert va.version_key("1.0.1f") < va.version_key("1.0.1g") < va.version_key("1.0.2")
    data = va.load_offline("data/vuln_db.json")
    m = va.offline_matches(data, "vsftpd", "2.3.4")
    assert m[0]["cve"] == "CVE-2011-2523" and m[0]["confidence"].startswith("Likely")
    assert va.offline_matches(data, "vsftpd", "3.0.5") == []
    distro = va.offline_matches(data, "OpenSSH", "8.9p1", banner="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")
    assert {x["cve"] for x in distro} >= {"CVE-2024-6387"}
    assert all(x["confidence"].startswith("Possible") for x in distro)  # backports => never "Likely"
    assert va.offline_matches(data, "openssh", "9.8p1") == []
    svc = va.services_from_banner("220 (vsFTPd 2.3.4)", 21)[0]
    assert (svc["product"], svc["version"]) == ("vsftpd", "2.3.4")
    with pytest.raises(ValueError):
        va.validate_service("ssh; rm -rf /", "1")


def test_vuln_online_mocked(monkeypatch, tmp_path):
    calls = []

    def fake(url, params=None, headers=None, timeout=15, max_bytes=0):
        calls.append(url)
        if "kev" in url or "cisa" in url:
            return {"vulnerabilities": [{"cveID": "CVE-2021-41773"}, {"cveID": "CVE-2099-0001"}]}
        return {"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2099-0001", "descriptions": [{"lang": "en", "value": "Test"}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.1, "baseSeverity": "CRITICAL"}}]}, "references": []}}]}
    monkeypatch.setattr(va, "_get_json", fake)
    monkeypatch.setattr(va.time, "sleep", lambda s: None)
    data = va.load_offline("data/vuln_db.json")
    cfg = {"NVD_API": "https://nvd.test/api", "NVD_API_KEY": "", "CISA_KEV_URL": "https://cisa.test/kev.json",
           "INSTANCE_DIR": str(tmp_path)}
    res = va.assess([{"product": "apache httpd", "version": "2.4.49"}], data, online=True, cfg=cfg)
    by = {v["cve"]: v for v in res["vulnerabilities"]}
    assert by["CVE-2021-41773"]["kev"] is True and by["CVE-2099-0001"]["source"] == "NVD"
    assert by["CVE-2099-0001"]["confidence"].startswith("Possible") and by["CVE-2099-0001"]["severity"] == "Critical"
    assert any("NVD" in s["name"] for s in res["sources"]) and all(s["retrieved"] for s in res["sources"])


def test_vuln_api_offline(client):
    scan = client.run("/api/vuln/assess", {"services": [{"product": "Apache httpd", "version": "2.4.49", "port": "80"}],
                                           "authorized": True})
    assert any("CVE-2021-42013" in f["title"] for f in scan["findings"])
    assert "offline" in scan["tool_info"].lower()
    assert client.post("/api/vuln/assess", json={"services": [], "authorized": True}).status_code == 400
