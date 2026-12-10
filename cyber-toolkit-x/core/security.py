"""Target validation, authorization policy and an SSRF-safe HTTP client.

Design rules
------------
* Every outbound HTTP request resolves the hostname ONCE, validates every resolved IP,
  then connects to that exact IP (DNS pinning) so a rebinding DNS server cannot switch
  the destination between the check and the connection.
* Each redirect hop is re-validated with the same rules; redirects are capped.
* Link-local (169.254.0.0/16, fe80::/10 - cloud metadata), multicast, unspecified and
  reserved ranges are never reachable. Private and loopback addresses are reachable only
  when the caller opts into "local lab" mode AND the address is inside LAB_NETWORKS.
* Response bodies are capped and nothing downloaded is ever executed or written to disk.
"""
import http.client
import ipaddress
import re
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z0-9-]{2,63}$")
HOST_LABEL_RE = re.compile(r"^[a-z0-9_-]{1,63}$")


class TargetError(ValueError):
    """Raised when a target is malformed or not authorized."""


# ---------------------------------------------------------------- helpers ------
def parse_ip(value):
    try:
        return ipaddress.ip_address(str(value).strip().strip("[]"))
    except ValueError:
        return None


def ip_category(ip):
    ip = ipaddress.ip_address(ip)
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private:
        return "private"
    if ip.is_reserved:
        return "reserved"
    if ip.is_global:
        return "global"
    return "reserved"


NEVER_ALLOWED = {"unspecified", "link_local", "multicast", "reserved"}


def normalize_hostname(host):
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        raise TargetError("A host or IP address is required")
    if parse_ip(host):
        return str(parse_ip(host))
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise TargetError("Invalid internationalized hostname")
    if ascii_host == "localhost":
        return ascii_host
    labels = ascii_host.split(".")
    if len(ascii_host) > 253 or not all(HOST_LABEL_RE.match(l) and not l.startswith("-") and not l.endswith("-")
                                        for l in labels):
        raise TargetError("Invalid hostname")
    return ascii_host


def validate_domain(domain):
    d = normalize_hostname(domain)
    if parse_ip(d) or not DOMAIN_RE.match(d):
        raise TargetError("Enter a registrable domain name such as example.com")
    return d


def resolve(host, timeout=5.0):
    """Resolve a hostname to a de-duplicated list of IP strings."""
    ip = parse_ip(host)
    if ip:
        return [str(ip)]
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise TargetError(f"Could not resolve {host}: {e.strerror or e}")
    finally:
        socket.setdefaulttimeout(old)
    out = []
    for info in infos:
        a = info[4][0].split("%")[0]
        if a not in out:
            out.append(a)
    if not out:
        raise TargetError(f"Could not resolve {host}")
    return out


# ---------------------------------------------------------------- policy -------
class Policy:
    def __init__(self, lab_networks, authorized_targets):
        self.lab = [ipaddress.ip_network(n, strict=False) for n in lab_networks]
        self.auth_nets, self.auth_hosts = [], []
        for t in authorized_targets:
            t = t.strip().lower()
            try:
                self.auth_nets.append(ipaddress.ip_network(t, strict=False))
            except ValueError:
                if t:
                    self.auth_hosts.append(t.lstrip("*."))

    @classmethod
    def from_config(cls, cfg):
        return cls(cfg.get("LAB_NETWORKS", []), cfg.get("AUTHORIZED_TARGETS", []))

    def in_lab(self, ip):
        ip = ipaddress.ip_address(ip)
        return any(ip in n for n in self.lab if n.version == ip.version)

    def in_authorized_net(self, ip):
        ip = ipaddress.ip_address(ip)
        return any(ip in n for n in self.auth_nets if n.version == ip.version)

    def host_authorized(self, host):
        return any(host == h or host.endswith("." + h) for h in self.auth_hosts)

    def describe(self):
        return {"lab_networks": [str(n) for n in self.lab],
                "authorized_targets": [str(n) for n in self.auth_nets] + self.auth_hosts}

    def active_target(self, target):
        """Validate a target for ACTIVE testing (port scan, SQLi checks).

        Allowed: addresses inside LAB_NETWORKS, or hosts/networks explicitly listed in
        AUTHORIZED_TARGETS. Returns (hostname, [ips]).
        """
        host = normalize_hostname(target)
        ips = resolve(host)
        named_ok = self.host_authorized(host)
        for ip in ips:
            cat = ip_category(ip)
            if cat in NEVER_ALLOWED:
                raise TargetError(f"{ip} is a {cat.replace('_', '-')} address and can never be scanned")
            if not (named_ok or self.in_lab(ip) or self.in_authorized_net(ip)):
                raise TargetError(
                    f"{host} ({ip}) is not an authorized target. Active scans are limited to your lab networks "
                    f"({', '.join(str(n) for n in self.lab)}) and hosts listed in AUTHORIZED_TARGETS. "
                    "If you have written permission to test it, add it to CTX_AUTHORIZED_TARGETS.")
        return host, ips

    def check_fetch_ip(self, ip, allow_lab):
        """Validate a single resolved IP for an outbound HTTP request."""
        cat = ip_category(ip)
        if cat in NEVER_ALLOWED:
            raise TargetError(f"Blocked destination {ip} ({cat.replace('_', '-')})")
        if cat in ("private", "loopback"):
            if not allow_lab:
                raise TargetError(f"Blocked private/internal destination {ip}. Enable 'local lab target' "
                                  "to assess a system on your own lab network.")
            if not self.in_lab(ip):
                raise TargetError(f"{ip} is not inside a configured lab network")
        return True


# ---------------------------------------------------------------- HTTP client --
class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, ip, port, timeout):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, ip, port, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def normalize_url(url, default_scheme="https"):
    url = (url or "").strip()
    if not url:
        raise TargetError("A URL is required")
    if len(url) > 2048:
        raise TargetError("URL is too long (max 2048 characters)")
    if "://" not in url:
        url = f"{default_scheme}://{url}"
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise TargetError("Only http:// and https:// URLs are supported")
    if not parts.hostname:
        raise TargetError("URL has no hostname")
    if parts.username or parts.password:
        raise TargetError("URLs with embedded credentials are not fetched")
    return url


class HttpResult(dict):
    """Dict with keys: chain (list of hops), final (last hop), body (bytes), truncated, error."""


def safe_request(url, policy, allow_lab=False, method="GET", timeout=8.0, max_bytes=2 * 1024 * 1024,
                 max_redirects=5, follow_redirects=True, verify_tls=True, headers=None, user_agent="CyberToolkitX/2.0"):
    url = normalize_url(url)
    chain, body, truncated = [], b"", False
    for _ in range(max_redirects + 1):
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = normalize_hostname(parts.hostname)
        port = parts.port or (443 if scheme == "https" else 80)
        ips = resolve(host, timeout)
        for ip in ips:
            policy.check_fetch_ip(ip, allow_lab)
        ip = ips[0]
        path = urlunsplit(("", "", parts.path or "/", parts.query, ""))
        hdrs = {"User-Agent": user_agent, "Accept": "*/*", "Connection": "close"}
        hdrs.update(headers or {})
        hop = {"url": url, "ip": ip, "status": None, "headers": [], "tls": None, "elapsed": None}
        if scheme == "https":
            ctx = ssl.create_default_context()
            if not verify_tls:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            conn = _PinnedHTTPS(host, ip, port, timeout, ctx)
        else:
            conn = _PinnedHTTP(host, ip, port, timeout)
        t0 = time.monotonic()
        try:
            conn.request(method, path, headers=hdrs)
            if scheme == "https" and conn.sock is not None:
                s = conn.sock
                hop["tls"] = {"version": s.version(), "cipher": (s.cipher() or [None])[0],
                              "verified": verify_tls, "cert": s.getpeercert() if verify_tls else None}
            resp = conn.getresponse()
            hop["status"] = resp.status
            hop["reason"] = resp.reason
            hop["headers"] = resp.getheaders()
            body = resp.read(max_bytes + 1) if method != "HEAD" else b""
            hop["elapsed"] = round(time.monotonic() - t0, 3)
            truncated = len(body) > max_bytes
            body = body[:max_bytes]
        finally:
            conn.close()
        chain.append(hop)
        loc = dict((k.lower(), v) for k, v in hop["headers"]).get("location")
        if follow_redirects and hop["status"] in (301, 302, 303, 307, 308) and loc:
            nxt = urljoin(url, loc)
            if urlsplit(nxt).scheme.lower() not in ("http", "https"):
                raise TargetError(f"Redirect to unsupported scheme blocked: {nxt[:200]}")
            url = nxt
            if hop["status"] == 303:
                method = "GET"
            continue
        break
    else:
        return HttpResult(chain=chain, final=chain[-1], body=b"", truncated=False,
                          error=f"Stopped after {max_redirects} redirects")
    return HttpResult(chain=chain, final=chain[-1], body=body, truncated=truncated, error=None)


def header(hop, name):
    name = name.lower()
    for k, v in hop.get("headers", []):
        if k.lower() == name:
            return v
    return None


def headers_all(hop, name):
    name = name.lower()
    return [v for k, v in hop.get("headers", []) if k.lower() == name]


# ---------------------------------------------------------------- rate limit ---
class RateLimiter:
    """Simple in-memory sliding-window limiter (the app is single-user, localhost)."""

    def __init__(self, per_minute):
        self.per_minute = per_minute
        self.hits = {}

    def allow(self, key):
        now = time.monotonic()
        window = [t for t in self.hits.get(key, []) if now - t < 60]
        if len(window) >= self.per_minute:
            self.hits[key] = window
            return False
        window.append(now)
        self.hits[key] = window
        return True


def safe_filename_component(value, fallback="report"):
    v = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or ""))[:60].strip("._")
    return v or fallback
