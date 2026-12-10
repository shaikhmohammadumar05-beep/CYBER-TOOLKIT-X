"""Subdomain discovery and DNS analysis for an authorized domain.

Sources: optional passive Certificate Transparency lookup (crt.sh) and rate-limited
wordlist DNS resolution. Wildcard DNS is detected and filtered. Optional HTTP/HTTPS
availability checks use the SSRF-safe client and skip private addresses.
"""
import json
import random
import string
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from core.dnsclient import DNSError, Resolver
from core.security import TargetError, safe_request

ROOT_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT"]


class TokenBucket:
    def __init__(self, rate):
        self.rate = max(0.5, float(rate))
        self.lock = threading.Lock()
        self.next = time.monotonic()

    def wait(self):
        with self.lock:
            now = time.monotonic()
            t = max(now, self.next)
            self.next = t + 1.0 / self.rate
        delay = t - time.monotonic()
        if delay > 0:
            time.sleep(delay)


def load_words(path, limit):
    words = []
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip().lower()
            if w and not w.startswith("#") and len(w) <= 63 and all(c.isalnum() or c in "-_." for c in w):
                words.append(w.strip("."))
                if len(words) >= limit:
                    break
    return list(dict.fromkeys(words))


def crtsh_lookup(domain, url, timeout=25, max_bytes=15 * 1024 * 1024):
    import requests
    with requests.get(url, params={"q": f"%.{domain}", "output": "json"}, timeout=timeout, stream=True,
                      headers={"User-Agent": "CyberToolkitX/2.0"}) as r:
        r.raise_for_status()
        data = b""
        for chunk in r.iter_content(65536):
            data += chunk
            if len(data) > max_bytes:
                break
    try:
        items = json.loads(data)
    except ValueError:
        raise ValueError("crt.sh returned an unexpected response")
    names = set()
    for it in items:
        for n in str(it.get("name_value", "")).splitlines():
            n = n.strip().lower().lstrip("*.")
            if n == domain or n.endswith("." + domain):
                names.add(n)
    return sorted(names)


def scan(domain, words, resolver, ctx=None, qps=25, workers=10, use_ct=False, ct_url=None, http_check=False,
         policy=None, http_timeout=5.0, max_http=100):
    notes, rows, sources = [], [], {}
    bucket = TokenBucket(qps)

    def q(name, t):
        bucket.wait()
        return resolver.query(name, t)

    def step(frac, msg):
        if ctx is not None:
            ctx.check()
            ctx.progress(frac, msg)

    # ---- root domain records
    step(0.02, "Querying root DNS records")
    root = {}
    for t in ROOT_TYPES:
        try:
            res = q(domain, t)
            root[t] = [a["value"] for a in res["answers"] if a["type"] == t]
            if res["rcode"] == "NXDOMAIN":
                raise ValueError(f"{domain} does not exist (NXDOMAIN)")
        except DNSError as e:
            root[t] = []
            notes.append(str(e))
    for t, vals in root.items():
        for v in vals:
            rows.append({"hostname": domain, "type": t, "value": v, "source": "root"})

    # ---- wildcard detection
    wildcard = set()
    for _ in range(2):
        label = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
        try:
            res = q(f"{label}.{domain}", "A")
            wildcard.update(a["value"] for a in res["answers"] if a["type"] == "A")
        except DNSError:
            pass
    if wildcard:
        notes.append("Wildcard DNS detected (random names resolve to " + ", ".join(sorted(wildcard)) +
                     "); results pointing only to those addresses are filtered out.")

    # ---- candidates
    candidates = {}
    if use_ct:
        step(0.05, "Querying Certificate Transparency logs (crt.sh)")
        try:
            for n in crtsh_lookup(domain, ct_url):
                if n != domain:
                    candidates.setdefault(n, set()).add("certificate-transparency")
        except Exception as e:
            notes.append(f"Certificate Transparency lookup failed ({type(e).__name__}: {str(e)[:120]}); "
                         "continuing with wordlist only.")
    for w in words:
        candidates.setdefault(f"{w}.{domain}", set()).add("wordlist")
    total = len(candidates)
    found = {}
    lock = threading.Lock()
    done = [0]

    def resolve_one(name):
        if ctx is not None and ctx.cancelled:
            return
        recs = []
        try:
            for t in ("A", "AAAA"):
                res = q(name, t)
                if res["rcode"] == "NXDOMAIN":
                    break
                for a in res["answers"]:
                    if a["type"] in ("A", "AAAA", "CNAME"):
                        recs.append((a["type"], a["value"]))
        except DNSError:
            pass
        recs = list(dict.fromkeys(recs))
        ips = {v for t, v in recs if t == "A"}
        if recs and not (wildcard and ips and ips <= wildcard and not any(t == "CNAME" for t, _ in recs)):
            with lock:
                found[name] = recs
        with lock:
            done[0] += 1

    step(0.1, f"Resolving {total} candidate names at <= {qps:g} queries/second")
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 20))) as ex:
        futures = [ex.submit(resolve_one, n) for n in sorted(candidates)]
        while any(not f.done() for f in futures):
            time.sleep(0.5)
            if ctx is not None:
                ctx.progress(0.1 + 0.75 * done[0] / max(1, total), f"Resolved {done[0]}/{total}, found {len(found)}")
                if ctx.cancelled:
                    for f in futures:
                        f.cancel()
                    break
    for name, recs in sorted(found.items()):
        src = ",".join(sorted(candidates.get(name, {"wordlist"})))
        for t, v in recs:
            rows.append({"hostname": name, "type": t, "value": v, "source": src})
        sources[name] = src

    # ---- HTTP/HTTPS availability
    http = {}
    if http_check and found and not (ctx is not None and ctx.cancelled):
        names = sorted(found)[:max_http]
        if len(found) > max_http:
            notes.append(f"HTTP checks limited to the first {max_http} hosts.")
        for i, name in enumerate(names):
            step(0.86 + 0.13 * i / len(names), f"HTTP check {name}")
            http[name] = {}
            for scheme in ("http", "https"):
                try:
                    r = safe_request(f"{scheme}://{name}/", policy, allow_lab=False, method="HEAD",
                                     timeout=http_timeout, follow_redirects=False, verify_tls=False)
                    http[name][scheme] = str(r["final"]["status"])
                except TargetError:
                    http[name][scheme] = "skipped (private/blocked IP)"
                except Exception as e:
                    http[name][scheme] = "no response"
                time.sleep(0.1)
        for r in rows:
            if r["hostname"] in http:
                r["http"] = http[r["hostname"]].get("http", "")
                r["https"] = http[r["hostname"]].get("https", "")
    return {"domain": domain, "root_records": root, "wildcard_ips": sorted(wildcard),
            "subdomains_found": sorted(found), "candidates_tested": total, "records": rows,
            "http": http, "notes": notes, "resolver": resolver.server}
