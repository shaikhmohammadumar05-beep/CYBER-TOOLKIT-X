"""Defensive email phishing analysis.

The message is parsed entirely in memory with Python's `email` package. Attachments are
inspected by filename / declared type / size only - never written to disk or executed.
Links are analysed offline (never opened). HTML bodies are reduced to plain text, so no
email markup is ever rendered in the browser. Nothing is sent to third-party services.
"""
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

from modules.phishing_detection import engine as url_engine

MAX_EMAIL_BYTES = 5 * 1024 * 1024
MAX_LINKS = 40

URGENCY = ["urgent", "immediately", "within 24 hours", "within 48 hours", "action required", "act now",
           "account will be", "suspended", "locked", "unusual activity", "unauthorized", "verify your",
           "confirm your", "final notice", "last warning", "expire", "deadline", "limited time", "failure to",
           "legal action", "penalty", "your password", "update your payment", "payment failed", "click here",
           "click below", "kyc", "reactivate"]
IMPERSONATION = ["it department", "helpdesk", "help desk", "security team", "support team", "administrator",
                 "ceo", "director", "hr department", "payroll", "bank", "tax department", "income tax", "irs",
                 "microsoft", "office 365", "paypal", "amazon", "apple", "netflix", "dhl", "fedex", "courier"]
SUBJECT_PATTERNS = [r"\b(urgent|important|action required|immediate)\b", r"\b(verify|confirm|validate)\b",
                    r"\b(suspend|locked|disabled|deactivat)", r"\b(invoice|payment|refund|wire|transfer)\b",
                    r"\b(password|login|sign[- ]?in|account)\b", r"\b(won|winner|prize|lottery|gift card)\b",
                    r"\b(delivery|parcel|package|shipment)\b"]
DANGEROUS_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta",
                 ".jar", ".ps1", ".msi", ".lnk", ".iso", ".img", ".vhd", ".cpl", ".reg", ".dll", ".apk", ".xll"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".xlsb"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".gz", ".ace", ".cab", ".tar"}
HTML_EXT = {".html", ".htm", ".shtml", ".svg", ".xhtml"}
FREEMAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com", "proton.me",
            "protonmail.com", "icloud.com", "gmx.com", "mail.com", "yandex.com", "zoho.com", "rediffmail.com"}


class _TextExtractor(HTMLParser):
    """Collects visible text and (href, anchor text) pairs; drops scripts/styles."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.links, self._skip, self._href, self._anchor = [], [], 0, None, []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head", "title"):
            self._skip += 1
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._anchor = []
        if tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head", "title") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._anchor).strip()))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._anchor.append(data)


def html_to_text(html):
    p = _TextExtractor()
    try:
        p.feed(html)
        p.close()
    except Exception:
        pass
    text = re.sub(r"[ \t\r\f\v]+", " ", "".join(p.text))
    return re.sub(r"\n\s*\n+", "\n\n", text).strip(), p.links


def _domain(addr):
    return addr.rsplit("@", 1)[-1].lower().strip(">").strip() if "@" in (addr or "") else ""


def parse_auth_results(msg):
    """Extract SPF/DKIM/DMARC verdicts from Authentication-Results / Received-SPF headers.

    Returns {"spf": verdict|None, ...}. None means *no evidence present*, which is
    different from an explicit failure.
    """
    out = {"spf": None, "dkim": None, "dmarc": None}
    raw = " ".join(str(h) for h in (msg.get_all("Authentication-Results") or []) +
                   (msg.get_all("ARC-Authentication-Results") or []))
    for mech in out:
        m = re.search(rf"\b{mech}\s*=\s*([a-zA-Z]+)", raw, re.I)
        if m:
            out[mech] = m.group(1).lower()
    if out["spf"] is None:
        rs = msg.get("Received-SPF")
        if rs:
            m = re.match(r"\s*([a-zA-Z]+)", str(rs))
            if m:
                out["spf"] = m.group(1).lower()
    return out


def parse_message(data):
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    if not data or not data.strip():
        raise ValueError("Paste an email (including headers) or upload a .eml file")
    if len(data) > MAX_EMAIL_BYTES:
        raise ValueError("Email is larger than the 5 MB analysis limit")
    return BytesParser(policy=policy.default).parsebytes(data)


def analyze(data):
    msg = parse_message(data)
    ind = []

    def add(weight, title, detail, evidence="", cat="header"):
        ind.append({"weight": weight, "severity": url_engine._sev(weight), "title": title, "detail": detail,
                    "evidence": str(evidence)[:300], "category": cat})

    hdr = lambda k: str(msg.get(k, "") or "").strip()
    from_raw, reply_raw, return_raw, subject = hdr("From"), hdr("Reply-To"), hdr("Return-Path"), hdr("Subject")
    if not from_raw and not subject and not msg.get("Received"):
        add(5, "Few or no email headers found",
            "Only the body was supplied, so sender and authentication checks could not run. Paste the full source "
            "(\"Show original\" / \"View source\") for a complete analysis.", cat="header")
    from_name, from_addr = parseaddr(from_raw)
    from_dom = _domain(from_addr)
    reply_dom = _domain(parseaddr(reply_raw)[1]) if reply_raw else ""
    return_dom = _domain(parseaddr(return_raw)[1]) if return_raw else ""

    # ---- sender checks
    if from_raw and not from_addr:
        add(15, "Malformed From header", "The sender address could not be parsed.", from_raw)
    if reply_dom and from_dom and url_engine.registrable_domain(reply_dom) != url_engine.registrable_domain(from_dom):
        add(20, "Reply-To domain differs from sender",
            "Replies would go to a different organisation than the apparent sender.", f"From: {from_dom} / Reply-To: {reply_dom}")
    if return_dom and from_dom and url_engine.registrable_domain(return_dom) != url_engine.registrable_domain(from_dom):
        add(8, "Return-Path (envelope sender) differs from From domain",
            "Common for mailing services, but also a sign of spoofing when combined with other indicators.",
            f"From: {from_dom} / Return-Path: {return_dom}")
    if from_name:
        embedded = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", from_name)
        if embedded and _domain(embedded.group(0)) != from_dom:
            add(25, "Display name contains a different email address",
                "The visible name shows one address while the message actually comes from another.",
                f"{from_name} <{from_addr}>")
        low_name = from_name.lower()
        for brand, domains in url_engine.BRANDS.items():
            if len(brand) >= 4 and brand in low_name.replace(" ", "") and from_dom and \
                    url_engine.registrable_domain(from_dom) not in domains:
                add(25, f"Display name claims to be {brand} but sender domain is {from_dom}",
                    "Brand impersonation via the display name.", f"{from_name} <{from_addr}>")
                break
        if from_dom in FREEMAIL and any(k in low_name for k in ("bank", "support", "security", "admin", "service",
                                                                "team", "department", "official")):
            add(15, "Organisational display name sent from a free webmail account",
                "Organisations normally send from their own domain.", f"{from_name} <{from_addr}>")
    if from_dom:
        look = url_engine.lookalike_brand(from_dom)
        if look:
            add(30, f"Sender domain looks like {look[0]}", look[2], from_dom)
        if any(l.startswith("xn--") for l in from_dom.split(".")) or any(ord(c) > 127 for c in from_dom):
            add(20, "Internationalised (Unicode) sender domain", "May be a homograph of a trusted domain.", from_dom)
        if from_dom.rsplit(".", 1)[-1] in url_engine.SUSPICIOUS_TLDS:
            add(8, "Sender uses a frequently abused TLD", "", from_dom)

    # ---- authentication results
    auth = parse_auth_results(msg)
    auth_view = {}
    for mech, verdict in auth.items():
        if verdict is None:
            auth_view[mech] = "no evidence in headers"
        else:
            auth_view[mech] = verdict
            if verdict in ("fail", "hardfail"):
                add(25 if mech != "spf" else 20, f"{mech.upper()} failed",
                    f"The receiving server recorded {mech.upper()}={verdict}. The message may be spoofed.", mech + "=" + verdict, "authentication")
            elif verdict in ("softfail", "neutral", "temperror", "permerror", "none"):
                add(8, f"{mech.upper()} did not pass ({verdict})",
                    f"{mech.upper()}={verdict} gives no assurance the sender is genuine.", mech + "=" + verdict, "authentication")
    if all(v is None for v in auth.values()) and msg.get("Received"):
        add(3, "No SPF/DKIM/DMARC results in the supplied headers",
            "This is missing evidence, not a failure: the headers may have been trimmed or the receiving server did "
            "not record results.", cat="authentication")

    # ---- subject
    subj_hits = [p for p in SUBJECT_PATTERNS if re.search(p, subject, re.I)]
    if subj_hits:
        add(min(15, 5 * len(subj_hits)), "Suspicious subject wording",
            "Subject uses pressure, account or payment language typical of phishing.", subject, "content")
    if subject.lower().startswith(("re:", "fwd:", "fw:")) and not msg.get("In-Reply-To") and not msg.get("References"):
        add(8, "Fake reply/forward subject", "Subject starts with RE:/FWD: but the message has no thread headers.",
            subject, "content")

    # ---- body and links
    text_parts, html_links = [], []
    attachments = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = (part.get_content_disposition() or "").lower()
        fname = part.get_filename()
        ctype = part.get_content_type()
        if disp == "attachment" or (fname and disp != "inline") or (fname and not ctype.startswith("text/")):
            try:
                size = len(part.get_payload(decode=True) or b"")
            except Exception:
                size = 0
            attachments.append({"filename": (fname or "(unnamed)")[:200], "content_type": ctype, "size": size})
            continue
        if ctype in ("text/plain", "text/html"):
            try:
                content = part.get_content()
            except Exception:
                content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
            if ctype == "text/html":
                t, links = html_to_text(content[:2_000_000])
                text_parts.append(t)
                html_links.extend(links)
            else:
                text_parts.append(content[:2_000_000])
    body_text = "\n".join(text_parts)
    low_body = (subject + "\n" + body_text).lower()

    urg = sorted({u for u in URGENCY if u in low_body})
    if urg:
        add(min(20, 4 * len(urg)), "Urgency / pressure language",
            "Phishing creates time pressure to stop the reader thinking.", ", ".join(urg[:10]), "content")
    imp = sorted({u for u in IMPERSONATION if re.search(r"\b" + re.escape(u) + r"\b", low_body)})
    if imp and (urg or subj_hits):
        add(min(15, 4 * len(imp)), "Authority or brand references combined with pressure",
            "Impersonating a trusted party alongside urgency is a common phishing pattern.", ", ".join(imp[:10]), "content")
    if re.search(r"(password|passcode|otp|one[- ]time|pin|cvv|card number|bank details|login details)", low_body) and \
            re.search(r"(enter|provide|send|confirm|verify|update|reply with)", low_body):
        add(15, "Requests credentials or financial details",
            "Legitimate organisations do not ask for passwords, OTPs or card data by email.", cat="content")

    urls = []
    for href, anchor in html_links:
        if href and href.strip().lower().startswith(("http://", "https://", "data:", "javascript:")):
            urls.append((href.strip(), anchor))
    for m in re.finditer(r"https?://[^\s<>\"')\]]+", body_text):
        if m.group(0) not in [u for u, _ in urls]:
            urls.append((m.group(0).rstrip(".,;"), ""))
    link_results = []
    for href, anchor in urls[:MAX_LINKS]:
        try:
            r = url_engine.analyze_offline(href)
        except ValueError:
            continue
        entry = {"url": href[:300], "anchor": anchor[:120], "score": r["score"], "risk": r["risk"],
                 "domain": r.get("registrable_domain"), "reasons": [i["title"] for i in r["indicators"]][:6]}
        shown = re.search(r"((?:https?://)?(?:[\w-]+\.)+[a-z]{2,})", anchor or "", re.I)
        if shown and r.get("hostname"):
            shown_host = re.sub(r"^https?://", "", shown.group(1).lower())
            if url_engine.registrable_domain(shown_host) != r["registrable_domain"]:
                entry["mismatch"] = True
                add(25, "Link text shows a different domain than the real target",
                    "The visible link text and the actual destination do not match.",
                    f"shows {shown_host} -> goes to {r['hostname']}", "links")
        link_results.append(entry)
    risky_links = [l for l in link_results if l["risk"] in ("High", "Critical")]
    if risky_links:
        add(min(35, 20 + 5 * (len(risky_links) - 1)), f"{len(risky_links)} high-risk link(s)",
            "Links in the message match phishing URL indicators.", "; ".join(l["url"] for l in risky_links[:3]), "links")
    elif any(l["risk"] == "Medium" for l in link_results):
        add(10, "Medium-risk link(s) present", "", "; ".join(l["url"] for l in link_results if l["risk"] == "Medium")[:300], "links")
    if len(urls) > MAX_LINKS:
        add(3, "Large number of links", f"{len(urls)} links found; first {MAX_LINKS} analysed.", cat="links")

    # ---- attachments (metadata only)
    for a in attachments:
        name = a["filename"].lower()
        exts = re.findall(r"\.[a-z0-9]{1,5}", name)
        last = exts[-1] if exts else ""
        reasons = []
        if last in DANGEROUS_EXT:
            add(35, f"Executable/script attachment: {a['filename']}",
                "This file type can run code when opened. Do not open it.", a["content_type"], "attachment")
            reasons.append("executable")
        elif last in MACRO_EXT:
            add(25, f"Macro-enabled Office attachment: {a['filename']}",
                "Macros are a common malware delivery method.", a["content_type"], "attachment")
            reasons.append("macro")
        elif last in HTML_EXT:
            add(20, f"HTML/SVG attachment: {a['filename']}",
                "HTML attachments are used to show local fake login pages.", a["content_type"], "attachment")
            reasons.append("html")
        elif last in ARCHIVE_EXT:
            add(12, f"Archive attachment: {a['filename']}", "Archives can hide executables from mail filters.",
                a["content_type"], "attachment")
            reasons.append("archive")
        if len(exts) >= 2 and exts[-2] in (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt") \
                and last in DANGEROUS_EXT | ARCHIVE_EXT | HTML_EXT:
            add(20, f"Double file extension: {a['filename']}",
                "A harmless-looking extension hides the real file type.", cat="attachment")
            reasons.append("double extension")
        if re.search(r"[‮‏‎]", a["filename"]):
            add(30, "Right-to-left override character in attachment name",
                "Used to disguise the real file extension.", cat="attachment")
            reasons.append("RTLO")
        a["flags"] = reasons

    score = min(100, sum(i["weight"] for i in ind))
    risk = url_engine.category(score)
    recs = {
        "Low": ["No strong phishing indicators were found. This is NOT a guarantee the email is safe - stay alert.",
                "Verify unexpected requests through a known, independent contact method."],
        "Medium": ["Do not click links or open attachments until the sender is verified out-of-band.",
                   "Report the message to your security team using your mail client's report button."],
        "High": ["Treat as phishing: do not reply, click links, or open attachments.",
                 "Report it to your security team and delete it.",
                 "If you interacted with it, change affected passwords and enable MFA."],
        "Critical": ["Strong phishing indicators: report to your security team immediately and quarantine the message.",
                     "Block the sender domain and listed URLs at the mail gateway / web proxy.",
                     "If an attachment was opened, disconnect the device and start incident response."],
    }[risk]
    preview = body_text[:3000]
    return {
        "subject": subject[:300], "from": from_raw[:300], "from_domain": from_dom, "reply_to": reply_raw[:300],
        "return_path": return_raw[:300], "to": ", ".join(a for _, a in getaddresses([hdr("To")]))[:300],
        "date": hdr("Date")[:100], "message_id": hdr("Message-ID")[:200],
        "authentication": auth_view, "links": link_results, "attachments": attachments,
        "body_preview": preview, "body_truncated": len(body_text) > 3000,
        "score": score, "risk": risk, "indicators": ind, "recommendations": recs,
        "scoring_method": "Weighted indicators summed and capped at 100: 0-19 Low, 20-44 Medium, 45-69 High, 70+ Critical.",
        "note": "Automated analysis cannot prove an email is safe; a Low score only means no strong indicators were found.",
    }
