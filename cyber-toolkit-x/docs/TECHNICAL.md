# CYBER TOOLKIT X 2.0.0 — Technical documentation

## 1. Request flow
1. `app.create_app()` loads `config.Config`, creates the folders, loads or creates `instance/secret_key` (mode 600), runs
   DB migrations, starts the `JobManager` and registers 10 blueprints.
2. `before_request`: the Host header must be `127.0.0.1`, `localhost` or `[::1]` (protects against DNS rebinding of
   the dashboard). Every POST must carry the session CSRF token (`X-CSRF-Token` header or `csrf_token` form field)
   and pass the per-client rate limit (120/min).
3. `after_request`: CSP `default-src 'self'` with no inline script or style, `X-Frame-Options: DENY`, `nosniff`,
   `Referrer-Policy: no-referrer`, a Permissions-Policy, COOP, and `Cache-Control: no-store` on APIs.
4. Fast modules (phishing, email, password) respond synchronously and call `db.record_scan`.
   Slow modules submit a job: `core.web.scan_job()` creates the scan row, runs the engine with a `JobContext`
   and finishes the row as completed, cancelled or failed. The browser polls `/api/jobs/<id>`, then loads `/api/reports/<scan_id>`.

## 2. Database schema (SQLite, `instance/cyber_toolkit.db`)
| Table | Purpose |
|---|---|
| `schema_version` | Current migration level (3) |
| `scans` | One row per analysis: module, target, status, severity, risk_score, summary, result_json, tool_info, job_id, timestamps, duration |
| `findings` | severity, title, detail, evidence, recommendation, category (FK → scans, cascade delete) |
| `port_results` | port, protocol, state, service, banner (FK → scans) |
| `subdomain_results` | hostname, record_type, value, source, http/https status (FK → scans) |
| `jobs` | background job status/progress/error (mirrors the in-memory job) |
| `wordlists` | saved wordlist metadata (the file lives in `wordlists/<uuid>.txt`) |
| `wordlist_presets` | user-saved generator presets |

Migrations live in `core/db.py::MIGRATIONS` and are applied in order. v3 upgrades a phase-1 database: it copies
history for modules that still exist and drops the obsolete `scan_history` and `generated_wordlists` tables.
On every start, jobs that were left in `queued`/`running` are marked `failed`.

Rules for what is stored: no passwords (only rating, score and issue labels), no email bodies, no attachment
content, and no wordlist contents (they stay in files).

## 3. Authorization and SSRF policy (`core/security.py`)
- `Policy.active_target(host)`: used by the port scanner and the SQLi detector. The target is resolved and **every** IP must be
  in `LAB_NETWORKS` or `AUTHORIZED_TARGETS` (or the hostname must be listed). Link-local, multicast, unspecified
  and reserved addresses are rejected unconditionally.
- `safe_request()`: the only outbound HTTP client for user-supplied URLs.
  - Allows only the http and https schemes, with no embedded credentials and a URL of at most 2048 characters.
  - Resolves once, checks every IP with `check_fetch_ip`, then connects to that exact IP using custom
    `HTTPConnection` / `HTTPSConnection` subclasses. SNI and the Host header keep the hostname, so a DNS answer that
    changes between the check and the connection has no effect (covered by `test_dns_pinning`).
  - Follows redirects manually (default limit 5) and re-validates each hop.
  - Applies timeouts and a response-size cap. Bodies are never written to disk or executed.
- Fixed third-party endpoints (NVD, CISA KEV, crt.sh) are fetched with `requests`, with timeouts and size caps,
  and only when the user enables online lookups.

## 4. Module engines
| Module | Key implementation points |
|---|---|
| Phishing | Weighted indicators. Look-alike detection maps Unicode confusables and leetspeak to a skeleton, then checks Levenshtein distance against brand domains. Registrable domain via a multi-part-suffix list. Score capped at 100 (0–19 Low, 20–44 Medium, 45–69 High, 70+ Critical). |
| Email | `email.parser.BytesParser(policy=default)`. Authentication-Results/Received-SPF parsing (absent → "no evidence"). HTMLParser strips script/style and extracts href/anchor pairs. Attachments are classified by extension, double extension and RTLO character. |
| Port scanner | `connect_ex` with a bounded `ThreadPoolExecutor` and sliding submission (≤ 2×workers in flight). ECONNREFUSED → closed, timeout → filtered. Passive `recv` banner. Nmap via `subprocess.Popen([...], shell=False)` with an IP-literal check and XML parsing. At most 500 filtered rows are stored. |
| Wordlists | Generators are lazy; `write_stream` de-duplicates with 64-bit hashes and caps entries and bytes. Masks (`?l ?u ?d ?s ?a ?h ?c`). Analyzer and cleaner stream the file. Upload: .txt/.lst/.dic, ≤ 20 MB, NUL bytes rejected. IDs are uuid hex (regex-checked → no path traversal). |
| Password | Pool-entropy minus pattern penalties (dictionary word after leet reversal, sequences, repeats, years, dates, Word+digits structure). Common list membership forces Very Weak. Optional streamed search of a large dictionary. `summary_for_storage()` drops the length and all characters. |
| Vulnerability | `version_key()` tokenises versions (`8.9p1`, `1.0.1f`). Ranges are inclusive–exclusive. A distribution marker in the banner, or a conditional entry, downgrades a match to *Possible*. NVD keyword hits are always *Possible*. KEV is cached for 24 h in `instance/kev_cache.json`. |
| SQLi | Two baselines (stability check), then per parameter: `'`, `''`, a true/false pair (numeric `AND 1=1/2` or string `' AND '1'='1/2`) and one confirming repeat. DB error regexes cover MySQL, PostgreSQL, MSSQL, Oracle and SQLite. Budget of 80 requests, 0.2 s spacing, stop on 429/503 or 5 errors. |
| Website | HTTPS (verified, then an unverified retry to still read headers), certificate dates and SAN, TLS version, HTTP→HTTPS redirect, headers, `Set-Cookie` attributes, disclosure headers, body patterns. Score = 100 − Σ penalty. |
| Subdomains | `core/dnsclient.py` builds and parses DNS packets (name compression, TC→TCP fallback). Token-bucket rate limit, wildcard detection with random labels, CT via crt.sh JSON. |

## 5. Background jobs (`core/jobs.py`)
- A `ThreadPoolExecutor` with `JOB_WORKERS` (default 3) threads.
- Duplicate heavy jobs (same module and target while one is running) are refused.
- `JobContext.check()` raises `JobCancelled`, and `progress()` is throttled when written to the DB.
- The port and subdomain engines return partial results on cancel, and the scan is stored with status `cancelled`.

## 6. Launcher and process management (`launcher.py`)
- `start`: refuses non-loopback hosts, checks the port by binding to it and checks dependencies. It then spawns
  `python app.py` in its own session (logs to `logs/server.log`), writes `run/ctx.pid` atomically (mode 600) as
  `{pid, start_ticks, cmd, url, started}`, waits for `/api/status` and opens the browser through `xdg-open` when a display exists.
- `stop`: reads the record and checks `/proc/<pid>/stat` starttime and `/proc/<pid>/cmdline` (which must contain this
  project's `app.py`). It sends SIGTERM only if both match, waits up to 5 s and then sends SIGKILL. A stale record is deleted
  without signalling anything.
- `diagnose`: runs the dependency check, directory write checks, DB init, renders all 10 pages through the test client, and checks the
  bind address and port.

## 7. API reference
| Method | Path | Notes |
|---|---|---|
| GET | `/api/stats`, `/api/status` | Dashboard data / health |
| GET/POST | `/api/jobs/<id>`, `/api/jobs/<id>/cancel` | Job polling / cancel |
| GET | `/api/history/<module>` | Last 15 scans of a module |
| POST | `/api/phishing/analyze` | `{url, online}` |
| POST | `/api/email/analyze` | multipart `eml` or `raw` |
| POST | `/api/portscan/start` | `{target, mode, ports, engine, timeout, workers, banner, authorized}` → job |
| POST | `/api/wordlist/estimate`, `/api/wordlist/generate` | generation options → estimate / job |
| GET | `/api/wordlist/list?q=`, `/api/wordlist/<id>/download`, `/api/wordlist/<id>/preview`, `/api/wordlist/export.csv` | management |
| POST | `/api/wordlist/upload`, `/api/wordlist/<id>/rename`, `/delete`, `/analyze`, `/clean` | management / jobs |
| GET/POST | `/api/wordlist/presets`, `/api/wordlist/presets/<id>/delete` | presets |
| POST | `/api/password/check` | `{password, deep, record}` |
| GET/POST | `/api/vuln/from-scan/<scan_id>`, `/api/vuln/assess` | `{services[], target, online, authorized}` → job |
| POST | `/api/sqli/start` | `{url, authorized}` → job |
| POST | `/api/website/start` | `{target, lab, authorized}` → job |
| POST | `/api/subdomain/start` | `{domain, wordlist, custom, ct, http, authorized}` → job |
| GET | `/api/reports`, `/api/reports/<id>`, `/api/reports/<id>/download/{pdf,csv,json}`, `/api/reports/export.{csv,json}` | filters: module, target, severity, from, to, q, status |
| POST | `/api/reports/delete` | `{ids[], confirm: true}` |

## 8. Verification log (this build)
- `pytest`: 59 passed (Python 3.13, Flask 3.1).
- `install.sh` was executed end to end in a clean copy. PyPI was unreachable in the build sandbox, so the system-package fallback
  path was exercised. `run.sh` started the server, a second `run.sh` detected it was already running, and `launcher.py status` and
  the menu worked. `stop.sh` with a forged PID file left an unrelated Python process alive, and `stop.sh` with the real PID file stopped
  the server and removed the file.
- All ten modules were driven in Chrome against local lab services (simulated vulnerable HTTP app, DNS stub, SSH/FTP
  banners) with zero browser console errors. See `docs/screenshots/`.
- Not verified in this sandbox: the Nmap engine (Nmap is not installed here; argument building and XML parsing are unit
  tested) and live NVD/KEV/crt.sh calls (no internet; covered by mocked tests).
