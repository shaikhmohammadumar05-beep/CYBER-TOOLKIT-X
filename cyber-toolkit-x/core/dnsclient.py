"""Minimal, dependency-free DNS stub resolver (A, AAAA, CNAME, MX, NS, TXT, SOA).

Queries go to the system nameserver (/etc/resolv.conf) or CTX_DNS_SERVER. UDP first,
TCP fallback when the answer is truncated. Only read-only queries are ever sent.
"""
import random
import socket
import struct
import ipaddress

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}
TYPE_NAMES = {v: k for k, v in TYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


class DNSError(Exception):
    pass


def system_nameserver():
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1].split("%")[0]
    except OSError:
        pass
    return "127.0.0.53"


def build_query(name, qtype, qid=None):
    qid = random.randint(0, 0xFFFF) if qid is None else qid
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if label else b""
        if not 0 < len(raw) < 64:
            raise DNSError(f"Invalid DNS label in {name!r}")
        q += bytes([len(raw)]) + raw
    q += b"\x00" + struct.pack(">HH", TYPES[qtype], 1)
    return qid, header + q


def _read_name(msg, off, depth=0):
    labels, jumped, end = [], False, off
    while True:
        if off >= len(msg) or depth > 20:
            raise DNSError("Malformed DNS name")
        n = msg[off]
        if n & 0xC0 == 0xC0:
            ptr = struct.unpack(">H", msg[off:off + 2])[0] & 0x3FFF
            if not jumped:
                end = off + 2
            jumped, off, depth = True, ptr, depth + 1
            continue
        if n == 0:
            if not jumped:
                end = off + 1
            break
        labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(labels), end


def parse_response(msg, qid=None):
    if len(msg) < 12:
        raise DNSError("Short DNS response")
    rid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", msg[:12])
    if qid is not None and rid != qid:
        raise DNSError("DNS response ID mismatch")
    off = 12
    for _ in range(qd):
        _, off = _read_name(msg, off)
        off += 4
    answers = []
    for _ in range(an):
        name, off = _read_name(msg, off)
        rtype, _cls, ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        rdata = msg[off:off + rdlen]
        t = TYPE_NAMES.get(rtype)
        value = None
        if t == "A" and rdlen == 4:
            value = str(ipaddress.IPv4Address(rdata))
        elif t == "AAAA" and rdlen == 16:
            value = str(ipaddress.IPv6Address(rdata))
        elif t in ("CNAME", "NS"):
            value = _read_name(msg, off)[0]
        elif t == "MX":
            pref = struct.unpack(">H", rdata[:2])[0]
            value = f"{pref} {_read_name(msg, off + 2)[0]}"
        elif t == "TXT":
            parts, i = [], 0
            while i < len(rdata):
                ln = rdata[i]
                parts.append(rdata[i + 1:i + 1 + ln].decode("utf-8", "replace"))
                i += 1 + ln
            value = "".join(parts)
        elif t == "SOA":
            mname, o2 = _read_name(msg, off)
            rname, _ = _read_name(msg, o2)
            value = f"{mname} {rname}"
        if t and value is not None:
            answers.append({"name": name.lower(), "type": t, "value": value, "ttl": ttl})
        off += rdlen
    return {"rcode": RCODES.get(flags & 0xF, str(flags & 0xF)), "truncated": bool(flags & 0x0200),
            "answers": answers}


class Resolver:
    def __init__(self, server=None, port=53, timeout=3.0):
        self.server = server or system_nameserver()
        self.port = port
        self.timeout = timeout

    def _udp(self, packet):
        fam = socket.AF_INET6 if ":" in self.server else socket.AF_INET
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(self.timeout)
            s.sendto(packet, (self.server, self.port))
            data, _ = s.recvfrom(4096)
            return data

    def _tcp(self, packet):
        with socket.create_connection((self.server, self.port), timeout=self.timeout) as s:
            s.sendall(struct.pack(">H", len(packet)) + packet)
            ln = struct.unpack(">H", self._recv_exact(s, 2))[0]
            return self._recv_exact(s, ln)

    @staticmethod
    def _recv_exact(s, n):
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise DNSError("Connection closed")
            buf += chunk
        return buf

    def query(self, name, qtype="A", retries=1):
        qid, packet = build_query(name, qtype)
        last = None
        for _ in range(retries + 1):
            try:
                res = parse_response(self._udp(packet), qid)
                if res["truncated"]:
                    res = parse_response(self._tcp(packet), qid)
                return res
            except (socket.timeout, OSError, DNSError) as e:
                last = e
        raise DNSError(f"DNS query for {name} ({qtype}) failed: {last}")

    def records(self, name, qtype):
        """Return the values of records of qtype for name (CNAME chain values excluded)."""
        res = self.query(name, qtype)
        return res["rcode"], [a["value"] for a in res["answers"] if a["type"] == qtype], \
            [a["value"] for a in res["answers"] if a["type"] == "CNAME"]
