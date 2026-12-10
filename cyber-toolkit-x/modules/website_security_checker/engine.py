"""Website security configuration assessment (passive, read-only GET/HEAD requests).

Checks HTTPS/TLS, certificate validity, HTTP->HTTPS redirect, security headers, cookie
attributes, information disclosure and directory-listing indicators. Scoring is
transparent: start at 100 and subtract a fixed amount per finding severity.
"""
import re
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

from core.security import TargetError, header, headers_all, normalize_hostname, safe_request

PENALTY = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3, "Informational": 0}
SEC_HEADERS = {
    "content-security-policy": ("Content-Security-Policy", "Medium",
                                "Mitigates XSS and data injection by restricting where scripts/styles may load from.",
                                "Define a CSP, starting with default-src 'self' and tightening per page."),
    "strict-transport-security": ("Strict-Transport-Security", "Medium",
                                  "Forces browsers to use HTTPS on future visits (prevents SSL stripping).",
                                  "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    "x-content-type-options": ("X-Content-Type-Options", "Low", "Stops MIME-type sniffing.",
                               "Add: X-Content-Type-Options: nosniff"),
    "x-frame-options": ("X-Frame-Options", "Low", "Prevents clickjacking via framing (or use CSP frame-ancestors).",
                        "Add: X-Frame-Options: DENY (or CSP frame-ancestors 'none')"),
    "referrer-policy": ("Referrer-Policy", "Low", "Controls how much URL information is leaked in the Referer header.",
                        "Add: Referrer-Policy: strict-origin-when-cross-origin"),
    "permissions-policy": ("Permissions-Policy", "Low", "Restricts powerful browser features (camera, geolocation...).",
                           "Add a Permissions-Policy that disables unused features, e.g. camera=(), microphone=()"),
}


def _cert_dates(cert):
    try:
        na = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        nb = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), timezone.utc)
        return nb, na
    except Exception:
        return None, None


def _name(cert, field):
    for rdn in cert.get(field, ()):
        for k, v in rdn:
            if k in ("commonName", "organizationName"):
                return v
    return ""


def parse_cookie(raw):
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0] if parts else ""
    attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True) for p in parts[1:] if p}
    return {"name": name[:80], "secure": "secure" in attrs, "httponly": "httponly" in attrs,
            "samesite": str(attrs.get("samesite", "")) or None}


def assess(target, policy, allow_lab=False, ctx=None, timeout=8.0, max_bytes=1024 * 1024):
    target = (target or "").strip()
    if not target:
        raise ValueError("Enter a website URL or hostname")
    parts = urlsplit(target if "://" in target else "https://" + target)
    if parts.scheme not in ("http", "https"):
        raise ValueError("Only http/https targets are supported")
    host = normalize_hostname(parts.hostname)
    port_suffix = f":{parts.port}" if parts.port else ""
    path = parts.path or "/"
    findings, info = [], {"host": host, "checks": {}}

    def add(sev, title, detail, rec="", evidence="", cat="config"):
        findings.append({"severity": sev, "title": title, "detail": detail, "recommendation": rec,
                         "evidence": str(evidence)[:300], "category": cat})

    def step(frac, msg):
        if ctx is not None:
            ctx.check()
            ctx.progress(frac, msg)

    # ---- HTTPS
    step(0.1, "Checking HTTPS and certificate")
    https_url = f"https://{host}{port_suffix if parts.scheme == 'https' else ''}{path}"
    https, tls_err = None, None
    try:
        https = safe_request(https_url, policy, allow_lab=allow_lab, timeout=timeout, max_bytes=max_bytes,
                             max_redirects=5)
    except TargetError:
        raise
    except ssl.SSLCertVerificationError as e:
        tls_err = e
    except (ssl.SSLError, OSError) as e:
        tls_err = e
    if tls_err is not None and isinstance(tls_err, ssl.SSLCertVerificationError):
        msg = getattr(tls_err, "verify_message", "") or str(tls_err)
        low = msg.lower()
        if "expired" in low:
            add("High", "TLS certificate has expired", "Browsers will show a security error.", "Renew the certificate "
                "(e.g. automate renewal with certbot/ACME).", msg, "tls")
        elif "hostname" in low or "mismatch" in low or "doesn't match" in low:
            add("High", "Certificate hostname mismatch", "The certificate is not valid for this hostname.",
                "Issue a certificate whose SAN list includes this hostname.", msg, "tls")
        elif "self" in low:
            add("Medium" if allow_lab else "High", "Self-signed certificate",
                "Clients cannot verify the server identity (acceptable only in an isolated lab).",
                "Use a certificate from a trusted CA (e.g. Let's Encrypt).", msg, "tls")
        else:
            add("High", "TLS certificate could not be verified", msg, "Install a complete, valid certificate chain.",
                msg, "tls")
        info["checks"]["certificate_valid"] = False
        try:  # still collect headers over the (unverified) connection
            https = safe_request(https_url, policy, allow_lab=allow_lab, timeout=timeout, max_bytes=max_bytes,
                                 max_redirects=5, verify_tls=False)
        except Exception:
            https = None
    elif tls_err is not None:
        info["checks"]["https"] = False
        add("High" if not allow_lab else "Medium", "HTTPS not available",
            f"Could not establish an HTTPS connection: {type(tls_err).__name__}: {str(tls_err)[:150]}",
            "Serve the site over HTTPS with a valid certificate.", cat="tls")
    if https is not None:
        info["checks"]["https"] = True
        first = https["chain"][0]
        tls = first.get("tls") or {}
        info["tls"] = {"version": tls.get("version"), "cipher": tls.get("cipher")}
        if tls.get("version") in ("TLSv1", "TLSv1.1", "SSLv3"):
            add("High", f"Outdated protocol negotiated ({tls['version']})", "TLS 1.0/1.1 are deprecated.",
                "Allow only TLS 1.2 and TLS 1.3.", tls["version"], "tls")
        cert = tls.get("cert")
        if cert:
            info["checks"]["certificate_valid"] = True
            nb, na = _cert_dates(cert)
            sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
            info["certificate"] = {"subject": _name(cert, "subject"), "issuer": _name(cert, "issuer"),
                                   "not_before": nb.isoformat() if nb else None,
                                   "not_after": na.isoformat() if na else None, "san": sans[:20]}
            if na:
                days = (na - datetime.now(timezone.utc)).days
                info["certificate"]["days_remaining"] = days
                if days < 0:
                    add("High", "TLS certificate has expired", "", "Renew the certificate.", f"expired {na:%Y-%m-%d}", "tls")
                elif days < 14:
                    add("Medium", f"Certificate expires in {days} days", "Short remaining validity.",
                        "Renew now and automate renewal.", f"not after {na:%Y-%m-%d}", "tls")
                elif days < 30:
                    add("Low", f"Certificate expires in {days} days", "", "Plan renewal / confirm auto-renewal works.",
                        f"not after {na:%Y-%m-%d}", "tls")

    # ---- HTTP -> HTTPS redirect
    step(0.35, "Checking HTTP to HTTPS redirect")
    h = None
    if not parts.port or parts.scheme == "http":
        http_url = f"http://{host}{port_suffix if parts.scheme == 'http' else ''}{path}"
        try:
            h = safe_request(http_url, policy, allow_lab=allow_lab, timeout=timeout, max_bytes=65536,
                             follow_redirects=False)
            st = h["final"]["status"]
            loc = header(h["final"], "location") or ""
            info["checks"]["http_status"] = st
            if st in (301, 302, 303, 307, 308) and loc.lower().startswith("https://"):
                info["checks"]["http_redirects_to_https"] = True
                if st in (302, 303, 307):
                    add("Low", "HTTP to HTTPS redirect is temporary", f"Uses HTTP {st} instead of 301/308.",
                        "Use a permanent (301/308) redirect.", loc, "transport")
            elif https is not None:
                info["checks"]["http_redirects_to_https"] = False
                add("Medium", "HTTP does not redirect to HTTPS",
                    f"Plain HTTP returned {st} without redirecting to HTTPS, so users can stay on an unencrypted "
                    "connection.", "Redirect all HTTP requests to HTTPS with a 301 and enable HSTS.", f"HTTP {st}",
                    "transport")
            else:
                # replaces the generic "HTTPS not available" finding so the score is not penalised twice
                findings[:] = [f for f in findings if f["title"] != "HTTPS not available"]
                add("High", "Site is served over plain HTTP only", "Traffic (including any credentials) is unencrypted; "
                    "no HTTPS service answered on this host.", "Deploy HTTPS with a valid certificate and redirect "
                    "HTTP to it.", f"HTTP {st}", "transport")
        except TargetError:
            raise
        except Exception as e:
            info["checks"]["http"] = f"unreachable ({type(e).__name__})"

    main = https or h
    if main is None:
        raise ValueError("The website could not be reached over HTTP or HTTPS")
    final = main["final"]
    info["final_url"] = final["url"]
    info["status"] = final["status"]
    info["redirect_chain"] = [{"url": x["url"], "status": x["status"]} for x in main["chain"]]
    info["headers"] = [[k, v[:300]] for k, v in final["headers"]][:60]

    # ---- security headers
    step(0.6, "Analysing security headers and cookies")
    present = {}
    for key, (label, sev, why, rec) in SEC_HEADERS.items():
        val = header(final, key)
        present[label] = val
        if key == "strict-transport-security" and not final["url"].startswith("https://"):
            continue
        if not val:
            if key == "x-frame-options" and "frame-ancestors" in (header(final, "content-security-policy") or ""):
                continue
            add(sev, f"Missing {label} header", why, rec, cat="headers")
        elif key == "strict-transport-security":
            m = re.search(r"max-age=(\d+)", val)
            if not m or int(m.group(1)) < 15552000:
                add("Low", "HSTS max-age is short", "Less than 180 days.", "Use max-age=31536000 or more.", val, "headers")
        elif key == "content-security-policy" and re.search(r"'unsafe-inline'|'unsafe-eval'|\*", val):
            add("Low", "Content-Security-Policy allows unsafe sources",
                "unsafe-inline/unsafe-eval or wildcards weaken XSS protection.", "Remove unsafe keywords; use nonces "
                "or hashes.", val[:200], "headers")
        elif key == "x-content-type-options" and val.strip().lower() != "nosniff":
            add("Low", "X-Content-Type-Options has an unexpected value", "", "Set it to 'nosniff'.", val, "headers")
    info["security_headers"] = present

    # ---- cookies
    cookies = [parse_cookie(c) for c in headers_all(final, "set-cookie")][:30]
    info["cookies"] = cookies
    for c in cookies:
        miss = []
        if final["url"].startswith("https://") and not c["secure"]:
            miss.append("Secure")
        if not c["httponly"]:
            miss.append("HttpOnly")
        if not c["samesite"]:
            miss.append("SameSite")
        elif str(c["samesite"]).lower() == "none" and not c["secure"]:
            miss.append("Secure (required with SameSite=None)")
        if miss:
            sess = bool(re.search(r"sess|auth|token|sid|jwt|login", c["name"], re.I))
            add("Medium" if sess and ("HttpOnly" in miss or "Secure" in miss) else "Low",
                f"Cookie '{c['name']}' missing {', '.join(miss)}",
                "Cookie attributes protect against theft via XSS (HttpOnly), network sniffing (Secure) and CSRF "
                "(SameSite).", "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.", cat="cookies")

    # ---- information disclosure
    for hname in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        val = header(final, hname)
        if val:
            versioned = bool(re.search(r"\d", val))
            add("Low" if versioned else "Informational", f"{hname.title()} header discloses software"
                + (" version" if versioned else ""),
                "Version details help attackers pick exploits.", "Remove or genericise the header "
                "(e.g. ServerTokens Prod, expose_php Off).", f"{hname}: {val}", "disclosure")

    body = main["body"].decode("utf-8", "replace")
    if re.search(r"<title>\s*Index of /|Directory listing for /|<h1>Index of /", body, re.I):
        add("Medium", "Directory listing appears to be enabled",
            "The server returns an automatic file index, exposing file names.",
            "Disable auto-indexing (Options -Indexes / autoindex off).", final["url"], "disclosure")
    for rx, what in ((r"(Traceback \(most recent call last\)|Werkzeug Debugger)", "Python debug traceback"),
                     (r"(Fatal error|Warning):\s.*\son line \d+", "PHP error message"),
                     (r"(Whitelabel Error Page|at org\.springframework)", "Java stack trace / Spring error page"),
                     (r"(Server Error in '/' Application|ASP\.NET is configured to show verbose)", "ASP.NET error")):
        if re.search(rx, body):
            add("Medium", f"Verbose error output ({what})", "Detailed errors leak implementation details.",
                "Disable debug mode and show generic error pages.", cat="disclosure")
    if final["url"].startswith("https://") and re.search(r"""<(script|iframe|img|link)[^>]+(src|href)=["']http://""",
                                                         body, re.I):
        add("Low", "Mixed content", "The HTTPS page loads resources over plain HTTP.",
            "Load every resource over HTTPS.", cat="transport")
    if re.search(r"<form[^>]+action=[\"']http://", body, re.I):
        add("Medium", "Form submits over plain HTTP", "Form data would be sent unencrypted.",
            "Use HTTPS form actions.", cat="transport")
    step(0.9, "Scoring")
    score = max(0, 100 - sum(PENALTY[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"
    info.update(score=score, grade=grade,
                scoring_method="Score starts at 100; each finding subtracts Critical 25, High 15, Medium 8, Low 3, "
                               "Informational 0 (minimum 0). Grade: A>=90, B>=80, C>=65, D>=50, else F.",
                note="These checks cover configuration only; a good score does NOT mean the website is secure.",
                recommendations=sorted({f["recommendation"] for f in findings if f["recommendation"]})[:15])
    if not findings:
        findings.append({"severity": "Informational", "title": "No configuration issues detected by these checks",
                         "detail": info["note"], "recommendation": "", "evidence": "", "category": "coverage"})
    info["findings"] = findings
    return info
