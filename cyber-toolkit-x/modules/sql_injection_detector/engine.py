"""Defensive, non-destructive SQL injection *indicator* detection for authorized targets.

What it does
  * Sends a small, fixed set of read-only GET probes per parameter (a lone quote, an
    escaped quote, and a true/false boolean pair) and compares the responses to a baseline.
  * Looks for database error signatures and for consistent true/false behavioural
    differences.

What it never does
  * No UNION/stacked queries, no data extraction or enumeration, no time-delay/sleep
    payloads, no authentication bypass strings, no INSERT/UPDATE/DELETE/DROP, no POST
    submissions, no crawling. Requests are capped and the run stops on rate limiting,
    server errors storms or connection failures.
Black-box indicators are NOT proof of a vulnerability; every finding must be validated.
"""
import re
import time
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from core.security import TargetError, normalize_url, safe_request

ERROR_SIGNATURES = [
    ("MySQL/MariaDB", r"you have an error in your sql syntax|check the manual that corresponds to your (mysql|mariadb)"
                      r"|warning: mysqli?_|mysqlexception|mysql_fetch_"),
    ("PostgreSQL", r"pg::syntaxerror|pg_query\(\)|unterminated quoted string at or near|psqlexception"
                   r"|syntax error at or near \""),
    ("Microsoft SQL Server", r"unclosed quotation mark after the character string|microsoft ole db provider for sql"
                             r"|incorrect syntax near|system\.data\.sqlclient\.sqlexception"),
    ("Oracle", r"\bora-\d{5}\b|quoted string not properly terminated"),
    ("SQLite", r"sqlite3::|sqlite3\.operationalerror|sqlite_error|unrecognized token:|near \"[^\"]{0,40}\": syntax error"),
    ("Generic SQL", r"sqlstate\[|odbc (driver|sql server)|jdbc[a-z.]*exception|hibernate.*exception"
                    r"|sql syntax.{0,40}error|unterminated string|syntax error.{0,30}sql"),
]
_SIG = [(db, re.compile(p, re.I)) for db, p in ERROR_SIGNATURES]

REMEDIATION = [
    "Use parameterised queries / prepared statements for every database call (never build SQL with string "
    "concatenation).",
    "Use the ORM's query builder safely - avoid raw SQL fragments built from request data.",
    "Validate input on the server side (type, length, allow-lists) as defence in depth.",
    "Run the application with a least-privilege database account (no DDL, no access to other schemas).",
    "Return generic error pages; log detailed database errors server-side only.",
]


def find_errors(text):
    out = []
    for db, rx in _SIG:
        m = rx.search(text)
        if m:
            s = max(0, m.start() - 40)
            out.append({"dbms": db, "snippet": re.sub(r"\s+", " ", text[s:m.end() + 60])[:160]})
    return out


class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms, self._cur = [], None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = {"action": a.get("action") or "", "method": (a.get("method") or "get").lower(), "fields": []}
            self.forms.append(self._cur)
        elif tag in ("input", "select", "textarea") and self._cur is not None and a.get("name"):
            if (a.get("type") or "").lower() not in ("submit", "button", "image", "file", "reset"):
                self._cur["fields"].append({"name": a["name"][:80], "type": (a.get("type") or tag).lower(),
                                            "value": (a.get("value") or "")[:80]})

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def parse_forms(html, base_url):
    p = _FormParser()
    try:
        p.feed(html[:500_000])
    except Exception:
        pass
    for f in p.forms:
        f["action_url"] = urljoin(base_url, f["action"]) if f["action"] else base_url
    return p.forms[:10]


def with_param(url, name, value):
    parts = urlsplit(url)
    q = parse_qsl(parts.query, keep_blank_values=True)
    q = [(k, value if k == name else v) for k, v in q]
    if name not in [k for k, _ in q]:
        q.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), ""))


def _similar(a, b, tol=0.02):
    la, lb = len(a["body"]), len(b["body"])
    return a["status"] == b["status"] and abs(la - lb) <= max(20, tol * max(la, lb, 1))


def _differs(a, b, tol=0.10):
    la, lb = len(a["body"]), len(b["body"])
    return a["status"] != b["status"] or abs(la - lb) > max(50, tol * max(la, lb, 1))


class Runner:
    def __init__(self, policy, ctx=None, timeout=8.0, max_requests=80, delay=0.2, max_bytes=1024 * 1024):
        self.policy, self.ctx, self.timeout = policy, ctx, timeout
        self.max_requests, self.delay, self.max_bytes = max_requests, delay, max_bytes
        self.count, self.errors, self.log = 0, 0, []

    def get(self, url, label):
        if self.ctx is not None:
            self.ctx.check()
        if self.count >= self.max_requests:
            raise StopIteration("request budget reached")
        if self.count:
            time.sleep(self.delay)
        self.count += 1
        t0 = time.monotonic()
        try:
            r = safe_request(url, self.policy, allow_lab=True, timeout=self.timeout, max_bytes=self.max_bytes,
                             follow_redirects=False)
        except TargetError:
            raise
        except Exception as e:
            self.errors += 1
            self.log.append({"label": label, "error": f"{type(e).__name__}"})
            if self.errors >= 5:
                raise StopIteration("too many connection errors")
            return None
        elapsed = round(time.monotonic() - t0, 3)
        resp = {"status": r["final"]["status"], "body": r["body"].decode("utf-8", "replace"), "elapsed": elapsed}
        self.log.append({"label": label, "status": resp["status"], "length": len(resp["body"]), "elapsed": elapsed})
        if resp["status"] in (429, 503):
            raise StopIteration(f"target returned HTTP {resp['status']} (rate limiting / overloaded)")
        return resp


def assess(url, policy, ctx=None, max_params=10, max_requests=80, timeout=8.0, delay=0.2):
    url = normalize_url(url, default_scheme="http")
    host = urlsplit(url).hostname
    policy.active_target(host)  # raises TargetError when not lab/authorized
    run = Runner(policy, ctx, timeout=timeout, max_requests=max_requests, delay=delay)
    findings, tests, notes = [], [], []
    stop_reason = None
    try:
        b1 = run.get(url, "baseline #1")
        if b1 is None:
            raise ValueError("Baseline request failed - the target is unreachable")
        b2 = run.get(url, "baseline #2") or b1
        stable = _similar(b1, b2, tol=0.05)
        if not stable:
            notes.append("The page changes between identical requests (dynamic content); boolean comparisons are "
                         "unreliable and were skipped.")
        base_errors = {e["dbms"] for e in find_errors(b1["body"])}
        if base_errors:
            notes.append("The baseline page already contains database error text: " + ", ".join(base_errors))
        params = [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
        forms = parse_forms(b1["body"], url)
        targets = [(url, p, dict(parse_qsl(urlsplit(url).query, keep_blank_values=True)).get(p, "")) for p in params]
        for f in forms:
            if f["method"] == "get":
                f_url = f["action_url"]
                try:
                    policy.active_target(urlsplit(f_url).hostname)
                except TargetError:
                    notes.append(f"Form action {f_url[:100]} is outside the authorized scope - skipped.")
                    continue
                base_q = urlencode([(x["name"], x["value"] or "1") for x in f["fields"]])
                f_full = urlunsplit(urlsplit(f_url)._replace(query=base_q, fragment=""))
                for x in f["fields"]:
                    if x["type"] not in ("hidden", "password", "checkbox", "radio"):
                        targets.append((f_full, x["name"], x["value"] or "1"))
            else:
                notes.append(f"POST form ({f['action_url'][:80]}) listed but not submitted - POST probes could "
                             "change data, so they are out of scope for this safe detector.")
        seen, uniq = set(), []
        for t in targets:
            if (t[0].split("?")[0], t[1]) not in seen:
                seen.add((t[0].split("?")[0], t[1]))
                uniq.append(t)
        targets = uniq[:max_params]
        if not targets:
            notes.append("No GET parameters found. Supply a URL with query parameters, e.g. "
                         "http://127.0.0.1:8080/item.php?id=1")
        base_max = max(b1["elapsed"], b2["elapsed"])
        for i, (t_url, name, value) in enumerate(targets):
            if ctx is not None:
                ctx.progress(0.1 + 0.85 * i / max(1, len(targets)), f"Testing parameter '{name}'")
            pbase = run.get(t_url, f"{name}: baseline") if t_url != url else b1
            if pbase is None:
                continue
            numeric = value.strip().lstrip("-").isdigit()
            rec = {"url": t_url.split("?")[0], "parameter": name, "numeric": numeric, "checks": []}
            q1 = run.get(with_param(t_url, name, value + "'"), f"{name}: single quote")
            q2 = run.get(with_param(t_url, name, value + "''"), f"{name}: escaped quote")
            err_hits = [e for e in find_errors(q1["body"]) if e["dbms"] not in base_errors] if q1 else []
            status_jump = bool(q1 and q1["status"] >= 500 and pbase["status"] < 500)
            escaped_ok = bool(q2 and _similar(q2, pbase, tol=0.05) and not find_errors(q2["body"]))
            rec["checks"].append({"check": "single quote", "status": q1 and q1["status"],
                                  "length": q1 and len(q1["body"]), "db_errors": [e["dbms"] for e in err_hits]})
            rec["checks"].append({"check": "escaped quote", "status": q2 and q2["status"], "normal": escaped_ok})
            if err_hits or status_jump:
                conf = "strong" if (err_hits and escaped_ok) else "moderate"
                ev = f"Baseline HTTP {pbase['status']} -> with quote HTTP {q1['status']}"
                if err_hits:
                    ev += f"; {err_hits[0]['dbms']} error text: \"{err_hits[0]['snippet']}\""
                if escaped_ok:
                    ev += "; an escaped quote ('') restored normal behaviour"
                findings.append({
                    "severity": "High" if err_hits else "Medium",
                    "title": f"Possible SQL injection ({'error-based' if err_hits else 'server error'} indicator) "
                             f"in parameter '{name}'",
                    "detail": f"Adding a single quote to '{name}' changed the response in a way consistent with the "
                              f"input reaching an SQL query unescaped ({conf} indicator). This is a black-box "
                              "indicator, not proof - confirm by code review or with the developers.",
                    "evidence": ev, "recommendation": " ".join(REMEDIATION[:2]), "category": "sqli-error"})
            if stable:
                if numeric:
                    t_true, t_false = f"{value} AND 1=1", f"{value} AND 1=2"
                else:
                    t_true, t_false = f"{value}' AND '1'='1", f"{value}' AND '1'='2"
                rt = run.get(with_param(t_url, name, t_true), f"{name}: boolean true")
                rf = run.get(with_param(t_url, name, t_false), f"{name}: boolean false")
                if rt and rf:
                    hit = _similar(rt, pbase) and _differs(rf, pbase)
                    rec["checks"].append({"check": "boolean pair", "true_status": rt["status"],
                                          "false_status": rf["status"], "true_len": len(rt["body"]),
                                          "false_len": len(rf["body"]), "indicator": hit})
                    if hit:
                        rt2 = run.get(with_param(t_url, name, t_true), f"{name}: boolean true (repeat)")
                        if rt2 and _similar(rt2, pbase):
                            findings.append({
                                "severity": "High",
                                "title": f"Possible SQL injection (boolean-based indicator) in parameter '{name}'",
                                "detail": "An always-true condition returned the normal page while an always-false "
                                          "condition changed it, and the result repeated. This suggests the value is "
                                          "evaluated as SQL. Validate manually - application logic can produce "
                                          "similar behaviour.",
                                "evidence": f"true: HTTP {rt['status']} / {len(rt['body'])} bytes; false: HTTP "
                                            f"{rf['status']} / {len(rf['body'])} bytes; baseline {len(pbase['body'])} bytes",
                                "recommendation": " ".join(REMEDIATION[:2]), "category": "sqli-boolean"})
            slow = [c for c in (q1, q2) if c and c["elapsed"] > base_max * 3 + 2]
            if slow:
                rec["checks"].append({"check": "timing", "note": "slower than baseline"})
                findings.append({"severity": "Informational", "title": f"Response-time anomaly for '{name}'",
                                 "detail": "A probe was markedly slower than the baseline. No time-delay payloads are "
                                           "used by this tool, so this is only a weak signal (could be load or "
                                           "an error path).", "evidence": f"baseline max {base_max}s",
                                 "category": "timing"})
            tests.append(rec)
    except StopIteration as e:
        stop_reason = str(e)
        notes.append(f"Assessment stopped early: {e}.")
    if not any(f["category"].startswith("sqli") for f in findings):
        findings.append({"severity": "Informational", "title": "No SQL injection indicators observed",
                         "detail": "The tested parameters showed no error-based or boolean-based indicators. This does "
                                   "not prove the application is free of SQL injection (e.g. POST bodies, headers, "
                                   "cookies and blind time-based cases were not tested).",
                         "recommendation": " ".join(REMEDIATION), "category": "coverage"})
    return {"url": url, "parameters_tested": [t["parameter"] for t in tests], "tests": tests,
            "forms": [{"method": f["method"], "action": f["action_url"][:200], "fields": [x["name"] for x in f["fields"]]}
                      for f in (locals().get("forms") or [])],
            "requests_sent": run.count, "request_log": run.log[-120:], "notes": notes, "stop_reason": stop_reason,
            "recommendations": REMEDIATION, "findings": findings,
            "disclaimer": "Black-box indicators are not proof of a vulnerability; findings require validation."}
