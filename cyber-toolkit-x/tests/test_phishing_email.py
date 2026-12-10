"""Modules 1 & 2: URL and email phishing detection."""
import io

from core import db
from core.security import Policy
from modules.email_phishing import engine as em
from modules.phishing_detection import engine as ph


def test_url_indicators():
    assert ph.analyze("https://www.google.com/search?q=kali")["risk"] == "Low"
    r = ph.analyze("http://paypa1-secure-login.xyz/verify/account")
    titles = " ".join(i["title"] for i in r["indicators"])
    assert r["risk"] in ("High", "Critical") and "impersonation of paypal" in titles
    assert "IP address" in " ".join(i["title"] for i in ph.analyze("http://192.168.1.5/login")["indicators"])
    assert ph.analyze("https://xn--pple-43d.com/")["risk"] in ("High", "Critical")
    assert ph.analyze("data:text/html,<script>x</script>")["risk"] == "Critical"
    assert any("shortening" in i["title"] for i in ph.analyze("https://bit.ly/3abc")["indicators"])
    assert any("'@'" in i["title"] for i in ph.analyze("http://paypal.com@evil.example/")["indicators"])
    assert ph.analyze("https://applebees.com")["risk"] == "Low"  # no false brand match
    for bad in ("", "ftp://x.test", "x" * 5000):
        try:
            ph.analyze(bad)
            assert False, bad
        except ValueError:
            pass


def test_url_online_never_fetches_private(lab_http):
    base, handler = lab_http
    pol = Policy(["127.0.0.0/8"], [])
    r = ph.analyze(base + "/", pol, online=True)
    assert handler.seen == []  # loopback target blocked for the phishing module
    assert any("skipped" in n for n in r["online"]["notes"])


def test_phishing_api_records_history(client):
    r = client.post("/api/phishing/analyze", json={"url": "http://login-paypal.example.tk/a"}).get_json()
    assert r["ok"] and r["result"]["score"] > 0
    s = db.get_scan(client.app.config["DB_PATH"], r["scan_id"])
    assert s["module"] == "phishing_detection" and s["findings"]
    assert client.post("/api/phishing/analyze", json={"url": ""}).status_code == 400


PHISH = b"""From: "PayPal Security" <service@paypa1-alerts.xyz>
Reply-To: helpdesk@another-domain.example
Return-Path: <bounce@mailer.example>
To: victim@lab.test
Subject: URGENT: Your account will be suspended - verify now
Authentication-Results: mx.lab.test; spf=fail smtp.mailfrom=paypa1-alerts.xyz; dkim=none; dmarc=fail
Received: from x by y
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/html; charset=utf-8

<html><script>alert(1)</script><p>Unusual activity detected. Verify your password within 24 hours.</p>
<a href="http://paypa1-login.xyz/verify">https://www.paypal.com/signin</a></html>
--b1
Content-Type: application/octet-stream; name="invoice.pdf.exe"
Content-Disposition: attachment; filename="invoice.pdf.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAA
--b1--
"""


def test_email_analysis_detects_indicators():
    r = em.analyze(PHISH)
    t = " | ".join(i["title"] for i in r["indicators"])
    assert r["risk"] == "Critical"
    assert "Reply-To domain differs" in t and "SPF failed" in t and "DMARC failed" in t
    assert "Link text shows a different domain" in t
    assert "Executable/script attachment" in t and "Double file extension" in t
    assert r["authentication"]["dkim"] == "none"
    assert "<script>" not in r["body_preview"] and "alert(1)" not in r["body_preview"]
    assert r["attachments"][0]["filename"] == "invoice.pdf.exe"


def test_missing_auth_is_not_failure():
    msg = b"From: a@lab.test\nTo: b@lab.test\nSubject: Lunch\nReceived: from x\n\nSee you at noon."
    r = em.analyze(msg)
    assert all(v == "no evidence in headers" for v in r["authentication"].values())
    assert not any("failed" in i["title"] for i in r["indicators"])
    assert r["risk"] == "Low"
    assert "cannot prove" in r["note"].lower()


def test_email_upload_restrictions_and_no_body_storage(client):
    ok = client.post("/api/email/analyze", data={"eml": (io.BytesIO(PHISH), "msg.eml")}).get_json()
    assert ok["ok"] and ok["result"]["risk"] == "Critical"
    stored = db.get_scan(client.app.config["DB_PATH"], ok["scan_id"])
    assert "body_preview" not in stored["result"] and "Unusual activity" not in str(stored)
    bad = client.post("/api/email/analyze", data={"eml": (io.BytesIO(b"MZ"), "evil.exe")})
    assert bad.status_code == 400
    big = client.post("/api/email/analyze", data={"eml": (io.BytesIO(b"a" * (em.MAX_EMAIL_BYTES + 10)), "big.eml")})
    assert big.status_code == 400
    assert client.post("/api/email/analyze", data={"raw": ""}).status_code == 400
