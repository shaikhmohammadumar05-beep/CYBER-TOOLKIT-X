"""URL phishing detection with explainable, weighted indicators.

Offline analysis is always performed. Online checks (HTTPS availability, redirect chain,
landing-page form inspection) run only when requested, through the SSRF-safe client,
and never toward private/internal addresses.
"""
import re
import unicodedata
from urllib.parse import parse_qsl, unquote, urlsplit

from core.security import TargetError, parse_ip, safe_request, header

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "bl.ink", "lnkd.in", "trib.al", "v.gd",
              "qr.ae", "adf.ly", "shorte.st", "bitly.com", "short.io", "tinu.be"}
SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "country", "kim",
                   "loan", "men", "party", "review", "stream", "download", "racing", "win", "bid", "rest", "cam",
                   "monster", "quest", "sbs", "cfd", "icu", "buzz", "support", "live"}
MULTI_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in", "net.in", "org.in",
                  "gov.in", "ac.in", "co.jp", "co.nz", "com.br", "com.cn", "com.mx", "co.za", "com.sg", "com.my",
                  "co.id", "com.tr", "com.pk", "com.bd", "com.ng", "co.kr", "com.ar", "com.hk", "github.io",
                  "herokuapp.com", "web.app", "firebaseapp.com", "blogspot.com", "netlify.app", "vercel.app",
                  "pages.dev", "workers.dev", "azurewebsites.net", "appspot.com", "000webhostapp.com"}
FREE_HOSTING = {"github.io", "herokuapp.com", "web.app", "firebaseapp.com", "blogspot.com", "netlify.app",
                "vercel.app", "pages.dev", "workers.dev", "azurewebsites.net", "appspot.com", "000webhostapp.com",
                "weebly.com", "wixsite.com", "glitch.me", "repl.co", "ngrok.io", "ngrok-free.app", "trycloudflare.com"}
BRANDS = {
    "paypal": ["paypal.com"], "apple": ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com", "office365.com"],
    "office365": ["office.com", "office365.com", "microsoft.com"], "outlook": ["outlook.com", "live.com"],
    "google": ["google.com", "gmail.com", "youtube.com", "google.co.in", "googleusercontent.com", "googleapis.com"], "gmail": ["gmail.com", "google.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com"],
    "netflix": ["netflix.com"], "facebook": ["facebook.com", "fb.com"], "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"], "linkedin": ["linkedin.com"], "dropbox": ["dropbox.com"],
    "docusign": ["docusign.com", "docusign.net"], "adobe": ["adobe.com"], "github": ["github.com"],
    "sbi": ["onlinesbi.sbi", "sbi.co.in"], "hdfc": ["hdfcbank.com"], "icici": ["icicibank.com"],
    "paytm": ["paytm.com"], "chase": ["chase.com"], "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"], "dhl": ["dhl.com"], "fedex": ["fedex.com"],
    "steam": ["steampowered.com", "steamcommunity.com"], "coinbase": ["coinbase.com"], "binance": ["binance.com"],
}
KEYWORDS = ["login", "signin", "sign-in", "verify", "verification", "account", "update", "secure", "security",
            "banking", "password", "wallet", "confirm", "unlock", "suspend", "billing", "invoice", "webscr",
            "authenticate", "recover", "reset", "kyc", "refund", "prize", "free", "gift"]
RISKY_EXT = (".exe", ".scr", ".apk", ".msi", ".bat", ".cmd", ".js", ".vbs", ".hta", ".jar", ".zip", ".rar", ".iso",
             ".img", ".lnk", ".ps1")
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a",
                            "$": "s", "!": "i", "|": "l"})


CONFUSABLES = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
                             "у": "y", "х": "x", "і": "i", "ј": "j", "ԁ": "d",
                             "ɡ": "g", "ӏ": "l", "ο": "o", "α": "a", "ν": "v",
                             "ı": "i", "í": "i", "é": "e", "ó": "o", "á": "a"})


def to_unicode(host):
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return host


def skeleton(label):
    """Map look-alike characters to their ASCII 'skeleton' for comparison."""
    return label.lower().translate(CONFUSABLES).translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")


def registrable_domain(host):
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def levenshtein(a, b):
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def scripts_in(text):
    out = set()
    for ch in text:
        if ch.isalpha() and ord(ch) > 127:
            name = unicodedata.name(ch, "")
            out.add(name.split(" ")[0] if name else "UNKNOWN")
        elif ch.isalpha():
            out.add("LATIN")
    return out


def lookalike_brand(host):
    """Return (brand, legit_domain, reason) if host looks like a brand without being it."""
    reg = registrable_domain(host)
    legit_all = {d for ds in BRANDS.values() for d in ds}
    if reg in legit_all:
        return None
    reg_label = to_unicode(reg).split(".")[0]
    normalized = skeleton(reg_label)
    for brand, domains in BRANDS.items():
        for d in domains:
            label = d.split(".")[0]
            if len(label) < 4:
                continue
            if normalized == label and reg_label != label:
                return brand, d, f"'{reg}' uses look-alike characters to imitate '{d}'"
            dist = levenshtein(normalized, label)
            if 0 < dist <= (1 if len(label) <= 5 else 2):
                return brand, d, f"'{reg}' is {dist} character edit(s) away from '{d}' (possible typosquat)"
            if reg_label != label and label in normalized and (
                    "-" in normalized or any(k in normalized.replace(label, "") for k in KEYWORDS)):
                return brand, d, f"'{reg}' embeds the brand name '{label}' but is not an official {brand} domain"
    labels = host.split(".")[:-len(reg.split("."))]
    for brand, domains in BRANDS.items():
        if len(brand) >= 4 and any(brand in l for l in labels):
            return brand, domains[0], f"Brand '{brand}' appears in the subdomain while the real domain is '{reg}'"
    return None


def _sev(weight):
    return "Critical" if weight >= 40 else "High" if weight >= 25 else "Medium" if weight >= 10 else "Low"


def category(score):
    return "Low" if score < 20 else "Medium" if score < 45 else "High" if score < 70 else "Critical"


RECOMMENDATIONS = {
    "Low": ["No strong phishing indicators were found, but this is not a guarantee of safety.",
            "Still verify the sender/context before entering credentials or payment details."],
    "Medium": ["Do not enter credentials; navigate to the organisation's site by typing its address yourself.",
               "Verify the link through an independent channel (official app, known phone number)."],
    "High": ["Treat this URL as likely phishing - do not open it on a production machine.",
             "Report it to your security team / the impersonated brand's abuse contact.",
             "If credentials were entered, change the password immediately and enable MFA."],
    "Critical": ["Strong phishing indicators - block the URL at the proxy/DNS filter and report it.",
                 "If anyone interacted with it, reset affected credentials, revoke sessions and review account "
                 "activity.", "Analyse further only in an isolated sandbox VM."],
}


def analyze_offline(raw_url):
    raw_url = (raw_url or "").strip()
    if not raw_url:
        raise ValueError("Enter a URL to analyse")
    if len(raw_url) > 4096:
        raise ValueError("URL is too long (max 4096 characters)")
    ind = []

    def add(weight, title, detail, evidence=""):
        ind.append({"weight": weight, "severity": _sev(weight), "title": title, "detail": detail,
                    "evidence": evidence[:300], "category": "indicator"})

    scheme_m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", raw_url)
    if scheme_m and scheme_m.group(1).lower() in ("data", "javascript", "vbscript", "file"):
        add(75, f"Dangerous '{scheme_m.group(1).lower()}:' URL scheme",
            "This scheme can embed or execute content directly and is commonly used to disguise phishing pages.",
            raw_url[:120])
        score = min(100, sum(i["weight"] for i in ind))
        return {"url": raw_url, "hostname": None, "registrable_domain": None, "score": score,
                "risk": category(score), "indicators": ind, "valid": False}

    url = raw_url if "://" in raw_url else "http://" + raw_url
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http/https URLs can be analysed")
    netloc = parts.netloc
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise ValueError("The URL has no hostname")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("The URL contains an invalid port")
    if not re.match(r"^[\w.\-\[\]:%\u0080-￿]+$", host):
        raise ValueError("The hostname contains invalid characters")

    if "@" in netloc:
        add(25, "Credentials/'@' in the URL authority",
            "Everything before '@' is ignored by the browser, so the visible start of the link is not the real "
            "destination.", netloc)
    ip = parse_ip(host)
    if ip:
        add(25, "IP address used instead of a domain name",
            "Legitimate services rarely ask users to log in on a bare IP address.", host)
        reg = host
    else:
        unicode_host = host
        try:
            unicode_host = host.encode("idna").decode("ascii").encode("ascii").decode("idna")
        except UnicodeError:
            pass
        if any(l.startswith("xn--") for l in host.split(".")) or any(ord(c) > 127 for c in host):
            add(20, "Internationalised (punycode/IDN) hostname",
                "Unicode characters can make a domain look identical to a trusted one.",
                f"{host} -> {unicode_host}")
            sc = scripts_in(unicode_host.replace(".", ""))
            if len(sc) > 1:
                add(25, "Mixed character scripts in hostname",
                    "Mixing alphabets (e.g. Latin with Cyrillic) is a classic homograph attack.", ", ".join(sorted(sc)))
        reg = registrable_domain(host)
        sub_labels = host.split(".")[:-len(reg.split("."))]
        if len(sub_labels) >= 4:
            add(15, "Excessive subdomains", f"{len(sub_labels)} subdomain levels can push the real domain out of "
                "view on small screens.", host)
        elif len(sub_labels) == 3:
            add(8, "Many subdomains", "Three subdomain levels before the registered domain.", host)
        if sum(l.count("-") for l in host.split(".") if not l.startswith("xn--")) >= 3:
            add(10, "Many hyphens in hostname", "Long hyphenated hostnames often imitate brand + keyword combos.", host)
        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            add(10, f"Frequently abused top-level domain '.{tld}'",
                "This TLD is cheap and disproportionately used in phishing campaigns (indicator, not proof).")
        if host in SHORTENERS or reg in SHORTENERS:
            add(15, "URL shortening service", "The real destination is hidden behind a shortener.", host)
        if reg in FREE_HOSTING or any(host.endswith("." + f) for f in FREE_HOSTING):
            add(10, "Free hosting / tunnelling domain",
                "Free hosting and tunnel domains are often used for short-lived phishing pages.", reg)
        look = lookalike_brand(host)
        if look:
            brand, legit, reason = look
            add(35, f"Possible impersonation of {brand}", reason + ".", f"legitimate example: {legit}")
        if len(host) > 60:
            add(5, "Very long hostname", f"Hostname is {len(host)} characters long.")

    if parts.scheme.lower() == "http":
        add(10, "No HTTPS in the URL", "Data sent to this link would not be encrypted in transit.")
    if port and port not in (80, 443):
        add(10, "Non-standard port", f"The URL uses port {port}.", str(port))
    if len(url) > 200:
        add(10, "Very long URL", f"URL length is {len(url)} characters; long URLs hide the real destination.")
    elif len(url) > 100:
        add(5, "Long URL", f"URL length is {len(url)} characters.")
    low = unquote(url.lower())
    path_q = unquote((parts.path + "?" + parts.query).lower())
    hits = [k for k in KEYWORDS if k in path_q or k in host.split(".")[0]]
    if hits:
        add(min(15, 5 * len(hits)), "Sensitive keywords in the URL",
            "Phishing links commonly include words that suggest login or account action.", ", ".join(hits[:8]))
    if "//" in parts.path:
        add(10, "Double slash inside the path", "Can indicate an embedded redirect.", parts.path[:120])
    embedded = [v for _, v in parse_qsl(parts.query) if re.match(r"^(https?:)?//", v.strip(), re.I)]
    if embedded:
        add(10, "Embedded URL in query string (open-redirect pattern)",
            "The link may bounce through a trusted site to a malicious one.", embedded[0][:150])
    if len(re.findall(r"%[0-9a-fA-F]{2}", url)) > 10:
        add(5, "Heavy percent-encoding", "Large amounts of encoding are used to obscure URLs.")
    if any(parts.path.lower().endswith(e) for e in RISKY_EXT):
        add(15, "Link points directly to an executable/archive download",
            "Phishing frequently delivers malware this way. The toolkit never downloads or runs it.", parts.path[-60:])
    if low.count("http") > 1 and not embedded:
        add(5, "Multiple 'http' strings in URL", "May indicate URL obfuscation or redirect chaining.")

    score = min(100, sum(i["weight"] for i in ind))
    return {"url": raw_url, "normalized_url": url, "hostname": host, "registrable_domain": reg,
            "port": port, "scheme": parts.scheme.lower(), "score": score, "risk": category(score),
            "indicators": ind, "valid": True}


FORM_RE = re.compile(r"<form\b[^>]*>", re.I)
ACTION_RE = re.compile(r"action\s*=\s*[\"']?([^\"'\s>]+)", re.I)
PASSWORD_RE = re.compile(r"<input\b[^>]*type\s*=\s*[\"']?password", re.I)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def analyze_online(result, policy, timeout=6.0, max_bytes=1024 * 1024):
    """Follow redirects and inspect the landing page. Never fetches private addresses."""
    extra, notes = [], []
    host = result["hostname"]
    online = {"performed": True, "hops": [], "https_available": None}

    def add(weight, title, detail, evidence=""):
        extra.append({"weight": weight, "severity": _sev(weight), "title": title, "detail": detail,
                      "evidence": evidence[:300], "category": "online"})

    try:
        r = safe_request(result["normalized_url"], policy, allow_lab=False, timeout=timeout, max_bytes=max_bytes,
                         max_redirects=5)
        online["hops"] = [{"url": h["url"], "status": h["status"], "ip": h["ip"]} for h in r["chain"]]
        if r.get("error"):
            add(10, "Excessive redirects", r["error"])
        final = r["final"]
        final_host = urlsplit(final["url"]).hostname or ""
        if final_host and registrable_domain(final_host) != result["registrable_domain"]:
            add(10, "Redirects to a different domain",
                f"The link lands on {final_host}, not {host}.", " -> ".join(h["url"] for h in r["chain"])[:300])
            look = lookalike_brand(final_host)
            if look:
                add(30, f"Landing page imitates {look[0]}", look[2])
        if final["url"].startswith("http://"):
            add(5, "Landing page served without HTTPS", final["url"][:200])
        body = r["body"].decode("utf-8", "replace")
        m = TITLE_RE.search(body)
        online["title"] = (m.group(1).strip()[:150] if m else "")
        if PASSWORD_RE.search(body):
            online["password_form"] = True
            weight = 20 if result["indicators"] else 8
            add(weight, "Landing page contains a password field",
                "A login form on a suspicious URL is the core of a credential-phishing page.")
            for fm in FORM_RE.findall(body):
                am = ACTION_RE.search(fm)
                if am and am.group(1).startswith("http"):
                    ah = urlsplit(am.group(1)).hostname or ""
                    if ah and registrable_domain(ah) != registrable_domain(final_host):
                        add(15, "Form submits to another domain", f"Form action posts to {ah}.", am.group(1)[:200])
        ctype = header(final, "content-type") or ""
        online["content_type"] = ctype[:100]
    except TargetError as e:
        notes.append(f"Online check skipped: {e}")
    except Exception as e:
        notes.append(f"Online check failed: {type(e).__name__}: {e}"[:300])

    if result["scheme"] == "http" and not parse_ip(host):
        try:
            safe_request("https://" + host + "/", policy, allow_lab=False, method="HEAD", timeout=timeout,
                         follow_redirects=False)
            online["https_available"] = True
        except TargetError as e:
            notes.append(f"HTTPS check skipped: {e}")
        except Exception as e:
            online["https_available"] = False
            add(5, "HTTPS not available or certificate invalid", f"{type(e).__name__}: {e}"[:250])
    elif result["scheme"] == "https":
        online["https_available"] = bool(online["hops"])
    online["notes"] = notes
    return extra, online


def analyze(raw_url, policy=None, online=False, timeout=6.0):
    res = analyze_offline(raw_url)
    res["online"] = {"performed": False}
    if online and res.get("valid") and policy is not None:
        extra, info = analyze_online(res, policy, timeout=timeout)
        res["indicators"] += extra
        res["online"] = info
        res["score"] = min(100, sum(i["weight"] for i in res["indicators"]))
        res["risk"] = category(res["score"])
    res["recommendations"] = RECOMMENDATIONS[res["risk"]]
    res["scoring_method"] = ("Each indicator adds a fixed weight (shown per finding); the total is capped at 100. "
                             "0-19 Low, 20-44 Medium, 45-69 High, 70-100 Critical.")
    return res
