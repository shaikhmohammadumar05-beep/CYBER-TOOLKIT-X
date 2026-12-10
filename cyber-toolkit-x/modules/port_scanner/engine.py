"""TCP connect port scanner (authorized targets only) with optional Nmap integration.

* Pure-Python engine: full TCP connect() - the same as a normal client connection, no raw
  packets, no stealth/evasion. Concurrency and timeouts are bounded.
* Nmap engine: `nmap -sT -sV` run via subprocess with an argument list (never a shell),
  only against an already-validated IP literal, output parsed from XML.
"""
import errno
import shutil
import socket
import subprocess
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, FIRST_COMPLETED, wait

SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 69: "TFTP", 80: "HTTP",
    88: "Kerberos", 110: "POP3", 111: "RPCbind", 119: "NNTP", 123: "NTP", 135: "MS-RPC", 137: "NetBIOS-NS",
    139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP", 179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 514: "Syslog", 515: "LPD", 548: "AFP", 587: "SMTP Submission", 631: "IPP", 636: "LDAPS",
    873: "rsync", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL", 1521: "Oracle",
    1723: "PPTP", 1883: "MQTT", 2049: "NFS", 2375: "Docker API", 2376: "Docker TLS", 3000: "Dev HTTP",
    3128: "Squid Proxy", 3306: "MySQL", 3389: "RDP", 4444: "Metasploit/Alt", 5000: "Flask/UPnP", 5060: "SIP",
    5432: "PostgreSQL", 5601: "Kibana", 5672: "AMQP", 5900: "VNC", 5985: "WinRM HTTP", 5986: "WinRM HTTPS",
    6379: "Redis", 6443: "Kubernetes API", 6667: "IRC", 7001: "WebLogic", 8000: "HTTP Alt", 8008: "HTTP Alt",
    8080: "HTTP Alternative", 8081: "HTTP Alt", 8443: "HTTPS Alt", 8888: "HTTP Alt", 9000: "PHP-FPM/Alt",
    9090: "Web Console", 9200: "Elasticsearch", 9300: "Elasticsearch", 9418: "Git", 10000: "Webmin",
    11211: "Memcached", 27017: "MongoDB", 50000: "SAP/Alt",
}
COMMON_PORTS = sorted(SERVICES)
TOP_100 = sorted(set(COMMON_PORTS + [26, 37, 49, 79, 81, 106, 113, 144, 199, 427, 444, 497, 512, 513, 543, 544,
                                     554, 990, 1025, 1026, 1027, 1110, 1720, 1755, 1900, 2000, 2001, 2121, 2717,
                                     3986, 4899, 5009, 5051, 5101, 5190, 5357, 5631, 5666, 5800, 6000, 6001, 6646,
                                     7070, 8009, 9100, 9999, 32768, 49152, 49153, 49154, 49155, 49156, 49157]))
RISKY = {21: ("Medium", "FTP transmits credentials in clear text; prefer SFTP/FTPS."),
         23: ("High", "Telnet is unencrypted; replace with SSH."),
         445: ("Medium", "SMB should never be exposed beyond trusted networks."),
         3389: ("Medium", "RDP is a frequent brute-force/ransomware entry point; restrict with VPN + NLA + MFA."),
         5900: ("Medium", "VNC is often weakly authenticated; restrict access."),
         6379: ("High", "Redis is often deployed without authentication; bind to localhost or require auth."),
         9200: ("High", "Elasticsearch exposed without auth can leak data."),
         11211: ("Medium", "Memcached should not be network-exposed."),
         27017: ("High", "MongoDB exposed without auth can leak data."),
         2375: ("Critical", "Unauthenticated Docker API gives full host control."),
         1433: ("Medium", "Database ports should only be reachable from application servers."),
         3306: ("Medium", "Database ports should only be reachable from application servers."),
         5432: ("Medium", "Database ports should only be reachable from application servers.")}
MAX_PORTS = 65535


def parse_ports(spec, mode="common"):
    """Return a sorted list of ports for a mode: common | top100 | full | range | custom."""
    if mode == "common":
        return list(COMMON_PORTS)
    if mode == "top100":
        return list(TOP_100)
    if mode == "full":
        return list(range(1, 65536))
    spec = (spec or "").replace(" ", "")
    if not spec:
        raise ValueError("Enter ports, e.g. 22,80,443 or 1-1024")
    if len(spec) > 2000:
        raise ValueError("Port specification too long")
    ports = set()
    for part in spec.split(","):
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            if not (a.isdigit() and b.isdigit()):
                raise ValueError(f"Invalid port range '{part}'")
            a, b = int(a), int(b)
            if not 1 <= a <= b <= 65535:
                raise ValueError(f"Port range '{part}' must be within 1-65535")
            ports.update(range(a, b + 1))
        else:
            if not part.isdigit() or not 1 <= int(part) <= 65535:
                raise ValueError(f"Invalid port '{part}'")
            ports.add(int(part))
    if not ports:
        raise ValueError("No ports selected")
    return sorted(ports)


def probe(ip, port, timeout=0.8, grab_banner=True):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        code = s.connect_ex((ip, port))
        if code == 0:
            banner = ""
            if grab_banner:
                # Passive: only read what the service volunteers (SSH, FTP, SMTP...). Nothing is sent.
                try:
                    s.settimeout(min(1.0, timeout + 0.5))
                    banner = s.recv(256).decode("utf-8", "replace").strip()
                except (socket.timeout, OSError):
                    pass
            return "open", banner
        if code in (errno.ECONNREFUSED,):
            return "closed", ""
        if code in (errno.EHOSTUNREACH, errno.ENETUNREACH):
            return "filtered", ""
        return "filtered", ""
    except socket.timeout:
        return "filtered", ""
    except OSError as e:
        return ("closed", "") if e.errno == errno.ECONNREFUSED else ("filtered", "")
    finally:
        s.close()


def guess_service(port, banner):
    b = banner.lower()
    for key, name in (("ssh-", "SSH"), ("ftp", "FTP"), ("smtp", "SMTP"), ("esmtp", "SMTP"), ("imap", "IMAP"),
                      ("pop3", "POP3"), ("+ok", "POP3"), ("mysql", "MySQL"), ("redis", "Redis"),
                      ("http/", "HTTP"), ("vnc", "VNC"), ("rfb ", "VNC")):
        if key in b:
            return name
    return SERVICES.get(port, "unknown")


def tcp_scan(ip, ports, ctx=None, timeout=0.8, workers=200, grab_banner=True):
    results, done = [], 0
    total = len(ports)
    workers = max(1, min(int(workers), 500, total))
    it = iter(ports)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        pending = {}
        for _ in range(workers * 2):
            p = next(it, None)
            if p is None:
                break
            pending[ex.submit(probe, ip, p, timeout, grab_banner)] = p
        while pending:
            finished, _ = wait(pending, timeout=1, return_when=FIRST_COMPLETED)
            for f in finished:
                port = pending.pop(f)
                state, banner = f.result()
                done += 1
                if state != "closed":
                    results.append({"port": port, "protocol": "tcp", "state": state,
                                    "service": guess_service(port, banner) if state == "open" else SERVICES.get(port, ""),
                                    "banner": banner})
                if ctx is not None and (ctx.cancelled):
                    continue
                nxt = next(it, None)
                if nxt is not None:
                    pending[ex.submit(probe, ip, nxt, timeout, grab_banner)] = nxt
            if ctx is not None:
                ctx.progress(done / total, f"Scanned {done}/{total} ports, {sum(r['state'] == 'open' for r in results)} open")
                if ctx.cancelled:
                    for f in list(pending):
                        f.cancel()
                    break
    return sorted(results, key=lambda r: r["port"]), done


# ---------------------------------------------------------------- Nmap -----------
def nmap_path():
    return shutil.which("nmap")


def nmap_version():
    p = nmap_path()
    if not p:
        return None
    try:
        out = subprocess.run([p, "--version"], capture_output=True, text=True, timeout=10).stdout
        return out.splitlines()[0].strip() if out else "nmap"
    except (OSError, subprocess.SubprocessError):
        return None


def build_nmap_args(ip, ports, version_detection=True):
    """Argument list for a safe, non-stealth TCP connect scan. `ip` must be a validated IP literal."""
    import ipaddress
    ipaddress.ip_address(ip)  # raises if not an IP literal - never pass hostnames/flags through
    port_arg = compress_ports(ports)
    args = [nmap_path() or "nmap", "-sT", "-Pn", "-n", "--max-retries", "2", "--host-timeout", "30m",
            "-p", port_arg, "-oX", "-"]
    if version_detection:
        args[2:2] = ["-sV", "--version-light"]
    if ":" in ip:
        args.append("-6")
    args.append(ip)
    return args


def compress_ports(ports):
    ports = sorted(set(ports))
    out, start, prev = [], None, None
    for p in ports:
        if start is None:
            start = prev = p
        elif p == prev + 1:
            prev = p
        else:
            out.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = p
    if start is not None:
        out.append(f"{start}-{prev}" if start != prev else str(start))
    return ",".join(out)


def parse_nmap_xml(xml_text):
    root = ET.fromstring(xml_text)
    results = []
    for port in root.iter("port"):
        st = port.find("state")
        state = st.get("state", "unknown") if st is not None else "unknown"
        if state == "closed":
            continue
        svc = port.find("service")
        name, banner = "", ""
        if svc is not None:
            name = svc.get("name", "")
            banner = " ".join(x for x in (svc.get("product", ""), svc.get("version", ""), svc.get("extrainfo", "")) if x)
        results.append({"port": int(port.get("portid")), "protocol": port.get("protocol", "tcp"),
                        "state": "filtered" if state.startswith("filtered") or state == "open|filtered" else state,
                        "service": name or SERVICES.get(int(port.get("portid")), "unknown"), "banner": banner})
    return sorted(results, key=lambda r: r["port"])


def nmap_scan(ip, ports, ctx=None, version_detection=True, timeout=3600):
    args = build_nmap_args(ip, ports, version_detection)
    if ctx is not None:
        ctx.progress(0.05, "Nmap running (progress is reported when it finishes)...")
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, shell=False)
    start = time.monotonic()
    while proc.poll() is None:
        if ctx is not None and ctx.cancelled:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
            return [], 0
        if time.monotonic() - start > timeout:
            proc.kill()
            raise ValueError("Nmap scan timed out")
        time.sleep(0.3)
    out, err = proc.communicate()
    if proc.returncode != 0:
        raise ValueError(f"Nmap failed: {(err or '').strip()[:300]}")
    return parse_nmap_xml(out), len(ports)


def findings_for(results):
    f = []
    for r in results:
        if r["state"] != "open":
            continue
        sev, why = RISKY.get(r["port"], ("Informational", "Confirm this service is required and patched."))
        f.append({"severity": sev, "title": f"Port {r['port']}/tcp open ({r['service']})",
                  "detail": why, "evidence": r.get("banner", "")[:200],
                  "recommendation": "Close the port or restrict it with a firewall if the service is not needed; "
                                    "keep the service patched.", "category": "open-port"})
    return f
