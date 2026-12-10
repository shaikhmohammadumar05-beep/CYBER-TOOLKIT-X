"""Shared fixtures: isolated app instance + local lab servers (HTTP, DNS, TCP).

No test touches a real third-party system; everything runs on 127.0.0.1.
"""
import os
import re
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


@pytest.fixture
def app(tmp_path):
    from app import create_app
    a = create_app({"DB_PATH": str(tmp_path / "t.db"), "WORDLIST_DIR": str(tmp_path / "wl"),
                    "LOG_DIR": str(tmp_path / "logs"), "INSTANCE_DIR": str(tmp_path / "inst"),
                    "SECRET_KEY": "test", "TESTING": True, "RATE_LIMIT_PER_MINUTE": 10_000})
    yield a
    a.extensions["ctx_jobs"].pool.shutdown(wait=True, cancel_futures=True)


class Client:
    def __init__(self, app):
        self.app = app
        self.c = app.test_client()
        html = self.c.get("/").get_data(as_text=True)
        self.tok = re.search(r'name="csrf" content="([^"]+)"', html).group(1)

    def get(self, url, **kw):
        return self.c.get(url, **kw)

    def post(self, url, json=None, data=None, **kw):
        headers = kw.pop("headers", {})
        headers.setdefault("X-CSRF-Token", self.tok)
        if data is not None:
            return self.c.post(url, data=data, headers=headers, content_type="multipart/form-data", **kw)
        return self.c.post(url, json=json if json is not None else {}, headers=headers, **kw)

    def wait_job(self, job_id, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            j = self.get(f"/api/jobs/{job_id}").get_json()["job"]
            if j["status"] not in ("queued", "running"):
                return j
            time.sleep(0.05)
        raise AssertionError("job did not finish")

    def run(self, url, payload):
        r = self.post(url, json=payload)
        assert r.status_code == 200, r.get_data(as_text=True)
        j = self.wait_job(r.get_json()["job"])
        assert j["status"] == "completed", j
        return self.get(f"/api/reports/{j['scan_id']}").get_json()["scan"]


@pytest.fixture
def client(app):
    return Client(app)


# ---------------------------------------------------------------- lab HTTP server --
class LabHandler(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        LabHandler.seen.append(self.path)
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        if u.path == "/":
            self._send(200, "<html><title>Lab</title><body>Welcome <form method='get' action='/search'>"
                            "<input name='q' value='x'></form><form method='post' action='/login'>"
                            "<input name='user'><input type='password' name='pw'></form></body></html>",
                       [("Server", "Apache/2.4.49 (Unix)"), ("X-Powered-By", "PHP/8.1.2"),
                        ("Set-Cookie", "PHPSESSID=abc; Path=/"), ("Set-Cookie", "theme=dark; HttpOnly; SameSite=Lax")])
        elif u.path == "/item":  # deliberately "vulnerable" simulation
            v = q.get("id", "")
            if v.count("'") % 2 == 1:
                self._send(500, "<b>Fatal</b>: You have an error in your SQL syntax; check the manual that "
                                "corresponds to your MySQL server version near ''' at line 1")
            elif "1=2" in v:
                self._send(200, "<html><body>No item found</body></html>")
            else:
                self._send(200, "<html><body>" + ("Item details: widget, price 10. " * 20) + "</body></html>")
        elif u.path in ("/safe", "/search"):
            self._send(200, "<html><body>" + ("Static content. " * 30) + "</body></html>")
        elif u.path == "/files/":
            self._send(200, "<html><title>Index of /files</title><h1>Index of /files</h1></html>")
        elif u.path == "/redirect-private":
            self._send(302, "", [("Location", "http://169.254.169.254/latest/meta-data/")])
        elif u.path == "/redirect-home":
            self._send(301, "", [("Location", "/")])
        elif u.path == "/ratelimit":
            self._send(429, "slow down")
        else:
            self._send(404, "not found")


@pytest.fixture
def lab_http():
    LabHandler.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", LabHandler
    srv.shutdown()
    srv.server_close()


# ---------------------------------------------------------------- lab DNS server ---
ZONE = {
    ("lab.test", "A"): ["10.0.0.1"], ("lab.test", "MX"): [(10, "mail.lab.test")],
    ("lab.test", "NS"): ["ns1.lab.test"], ("lab.test", "TXT"): ["v=spf1 -all"],
    ("www.lab.test", "A"): ["10.0.0.2"], ("api.lab.test", "A"): ["10.0.0.3"],
    ("api.lab.test", "AAAA"): ["fd00::3"], ("dev.lab.test", "CNAME"): ["ghost.cloud.test"],
}


def _encode_name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\0"


def dns_answer(data, zone, wildcard=None):
    from core.dnsclient import TYPES, TYPE_NAMES
    qid = struct.unpack(">H", data[:2])[0]
    off, labels = 12, []
    while data[off]:
        ln = data[off]
        labels.append(data[off + 1:off + 1 + ln].decode())
        off += 1 + ln
    qtype = struct.unpack(">H", data[off + 1:off + 3])[0]
    question = data[12:off + 5]
    name, t = ".".join(labels).lower(), TYPE_NAMES.get(qtype)
    answers = []
    exists = any(k[0] == name for k in zone)
    if (name, "CNAME") in zone:
        for v in zone[(name, "CNAME")]:
            answers.append((5, _encode_name(v)))
    for v in zone.get((name, t), []):
        if t == "A":
            answers.append((1, socket.inet_aton(v)))
        elif t == "AAAA":
            answers.append((28, socket.inet_pton(socket.AF_INET6, v)))
        elif t == "MX":
            answers.append((15, struct.pack(">H", v[0]) + _encode_name(v[1])))
        elif t == "NS":
            answers.append((2, _encode_name(v)))
        elif t == "TXT":
            answers.append((16, bytes([len(v)]) + v.encode()))
    if wildcard and not exists and name.endswith(".lab.test") and t == "A":
        answers.append((1, socket.inet_aton(wildcard)))
        exists = True
    rcode = 0 if exists else 3
    hdr = struct.pack(">HHHHHH", qid, 0x8180 | rcode, 1, len(answers), 0, 0)
    body = b""
    for typ, rdata in answers:
        body += b"\xc0\x0c" + struct.pack(">HHIH", typ, 1, 60, len(rdata)) + rdata
    return hdr + question + body


@pytest.fixture
def lab_dns():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    state = {"wildcard": None, "queries": 0, "stop": False}

    def loop():
        sock.settimeout(0.2)
        while not state["stop"]:
            try:
                data, addr = sock.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                break
            state["queries"] += 1
            sock.sendto(dns_answer(data, ZONE, state["wildcard"]), addr)

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    yield sock.getsockname()[1], state
    state["stop"] = True
    t.join(1)
    sock.close()


# ---------------------------------------------------------------- TCP listener -----
@pytest.fixture
def tcp_service():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(20)
    stop = {"v": False}

    def loop():
        srv.settimeout(0.2)
        while not stop["v"]:
            try:
                c, _ = srv.accept()
            except (socket.timeout, OSError):
                continue
            try:
                c.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
            finally:
                c.close()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    yield srv.getsockname()[1]
    stop["v"] = True
    t.join(1)
    srv.close()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p
