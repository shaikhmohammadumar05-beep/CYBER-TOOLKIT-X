# CYBER TOOLKIT X — v2.0.0
### Ethical Hacking & Web Security Toolkit for Kali Linux

| | |
|---|---|
| **Student** | Mohammad Umar Naeemullah Shaikh — B.Sc. Information Technology |
| **Institute / Course** | IT Vedant — Cyber Security and Ethical Hacking with AI |
| **Subject** | Ethical Hacking |
| **Platform** | Kali Linux (any Debian-based Linux works) |
| **Stack** | Python 3 · Flask · SQLite · HTML5/CSS3/JavaScript · Bootstrap 5 (bundled locally) |
| **URL** | http://127.0.0.1:5000 (localhost only, no login) |

> **Authorized use only.** Every module is defensive or assessment-oriented. Use it only on systems,
> domains and applications you own or have explicit written permission to test.

---

## 1. Introduction
CYBER TOOLKIT X brings ten security modules together in one local web dashboard, started from a
Kali terminal. Every result is stored in a local SQLite database and can be exported as a PDF, CSV or
JSON report.

## 2. Objectives
- One place for common authorized security checks, with a terminal launcher that is simple to install and start.
- Explainable results: every score shows the indicators and weights behind it.
- Safe by design: localhost-only binding, SSRF protection, authorization gates, rate limits and no exploitation.
- Professional reports built only from real scan results.

## 3. The ten modules
| # | Module | What it does |
|---|---|---|
| 01 | **Phishing Detection** | URL validation, IP/punycode/look-alike/typosquat detection, shorteners, risky TLDs, keywords; optional safe online check (redirect chain, HTTPS, login form on the landing page). Weighted score → Low / Medium / High / Critical. |
| 02 | **Email Phishing Detection** | Paste source or upload `.eml`. Checks headers, From/Reply-To/Return-Path mismatches, display-name spoofing, SPF/DKIM/DMARC (*missing evidence* is reported separately from *failure*), urgency language, link-text mismatches and risky attachments (metadata only). |
| 03 | **Full Port Scanner** | TCP connect scan: common, top ~100, range, custom or full 1–65535. Open / closed / filtered states, service names, passive banners, progress, cancel, duration. Optional Nmap (`-sT -sV`) engine. |
| 04 | **Advanced Wordlist Generator** | Custom (keywords, prefixes, suffixes, separators, number ranges, specials, case changes, leet substitution), combinations of 2–3 groups, masks/patterns, presets (built-in + your own), analyzer, cleaner, saved-list management, TXT download, CSV metadata. |
| 05 | **Password Strength Checker** | Local entropy estimate, character classes, repeats, sequences/keyboard walks, years/dates, bundled common-password list, optional large local dictionary (e.g. rockyou). The password is **never** stored, logged or sent anywhere. |
| 06 | **Vulnerability Assessment** | Service + version (typed or imported from a port scan) → CVEs with CVSS, severity, impact, remediation and references. Works offline with a small bundled sample; optional live NIST NVD + CISA KEV lookup. Labels matches *Likely* or *Possible* and accounts for distribution back-ports. |
| 07 | **SQL Injection Vulnerability Detector** | Baseline vs safe probes (quote / escaped quote / true-false pair) on GET parameters and GET forms. Error-signature and behavioural indicators, evidence and remediation. No extraction, no time-delay payloads, no POST, ≤ 80 requests. |
| 08 | **Website Security Checker** | HTTPS availability, certificate validity/expiry/hostname, TLS version, HTTP→HTTPS redirect, six security headers, cookie flags, server/version disclosure, directory listing, verbose errors, mixed content. Transparent 0–100 score and A–F grade. |
| 09 | **Subdomain Scanner** | Root A/AAAA/CNAME/MX/NS/TXT records, optional Certificate Transparency (crt.sh), rate-limited wordlist DNS discovery, wildcard filtering, dangling-CNAME hints, optional HTTP/HTTPS check. CSV/JSON/PDF export. |
| 10 | **Scanning Report** | All history from modules 1–9: filter by module, target, date and severity; search; view details; download PDF/CSV/JSON; export the filtered list; delete selected records (with a confirmation step). |

## 4. Technology stack
Python 3.9+ · Flask 3 · SQLite (stdlib `sqlite3`, versioned migrations) · ReportLab (PDF) · requests
(NVD/KEV/crt.sh only) · colorama (terminal colours) · Bootstrap 5.3 + Font Awesome 6 (**bundled in
`static/vendor`, so the UI works offline**) · pytest. Port scanning, DNS and HTTP are written in pure Python;
Nmap is optional.

## 5. Architecture
```
Browser (127.0.0.1:5000) ──► Flask app (app.py)
                              ├─ CSRF · Host-header check · rate limit · CSP/security headers
                              ├─ 10 blueprints  modules/<name>/routes.py ──► modules/<name>/engine.py
                              ├─ core/jobs.py     bounded background thread pool (progress, cancel)
                              ├─ core/security.py target policy + SSRF-safe pinned HTTP client
                              ├─ core/dnsclient.py dependency-free DNS resolver
                              ├─ core/reports.py  PDF / CSV / JSON
                              └─ core/db.py       SQLite (scans, findings, port_results, subdomain_results,
                                                  jobs, wordlists, wordlist_presets)
launcher.py ◄── run.sh / stop.sh / install.sh      (terminal menu, PID management, diagnostics)
```
More detail: [`docs/TECHNICAL.md`](docs/TECHNICAL.md).

## 6. Folder structure
```
cyber-toolkit-x/
├── app.py  launcher.py  config.py  requirements.txt  README.md
├── install.sh  run.sh  stop.sh
├── core/        db.py jobs.py security.py dnsclient.py reports.py web.py
├── modules/     phishing_detection/ email_phishing/ port_scanner/ wordlist_generator/
│                password_strength/ vulnerability_assessment/ sql_injection_detector/
│                website_security_checker/ subdomain_scanner/ scanning_report/
│                (each has engine.py + routes.py)
├── templates/   base.html dashboard.html error.html _macros.html modules/*.html
├── static/      css/app.css js/app.js images/ vendor/(bootstrap, fontawesome)
├── data/        common_passwords.txt subdomains.txt vuln_db.json
├── instance/    cyber_toolkit.db, secret_key (created at install)
├── logs/ reports/ uploads/ wordlists/ run/
├── tests/       pytest suite with local lab servers
└── docs/        TECHNICAL.md screenshots/
```

## 7. Installation on Kali Linux
```bash
cd ~/Downloads                     # wherever you extracted the ZIP
unzip cyber-toolkit-x-v2.0.0.zip
cd cyber-toolkit-x
bash install.sh                    # one time
```
`install.sh` detects Kali/Debian, checks Python ≥ 3.9, venv, pip, Nmap and optional tools, creates `./venv`,
installs `requirements.txt`, creates the folders, initialises the database, verifies imports and runs
diagnostics. It never calls `sudo`; if something is missing it prints the exact command, e.g.:
```bash
sudo apt update && sudo apt install python3-venv nmap
```
**Offline install:** if PyPI is unreachable, the installer falls back to Kali's own packages
(`sudo apt install python3-flask python3-requests python3-reportlab python3-colorama python3-pytest`)
through a `--system-site-packages` venv.

## 8. Launching
| Action | Command |
|---|---|
| Start (opens the browser) | `bash run.sh` |
| Start without a browser | `bash run.sh --no-browser` |
| Stop | `bash stop.sh` |
| Interactive menu | `venv/bin/python launcher.py` (or `python3 launcher.py` with the venv active) |
| Other commands | `launcher.py start / stop / status / deps / init-db / diagnose` |
| Different port | `CTX_PORT=5050 bash run.sh` |

The menu shows the banner, Python version, dependency status, Nmap status and URL, with these options:
`1 Start Web Dashboard · 2 Check Dependencies · 3 Initialize Database · 4 Run System Diagnostics ·
5 View Application Status · 6 Stop Application · 7 Exit`.

`stop.sh` only stops the server this toolkit started: the PID file records the process start time and
command line, and both are checked against `/proc` before any signal is sent.

## 9. Browser access
Open **http://127.0.0.1:5000**. The server binds to `127.0.0.1` only and refuses other bind addresses unless
you set `CTX_I_UNDERSTAND_EXPOSURE=1`. You don't need a public IP, port forwarding, ngrok or tunnels.

## 10. Using each module
1. **Phishing Detection:** paste a URL and click *Analyse*. Tick *Online checks* to follow redirects
   (public addresses only). The link is shown as text and never made clickable.
2. **Email Phishing:** in Gmail use *Show original*, in Thunderbird *View Source*, and paste the whole thing,
   or upload the `.eml`. Review the authentication chips, the indicators, the links table and the attachments.
3. **Port Scanner:** enter a lab IP (default `127.0.0.1`), choose the ports, tick the authorization box and
   start. Use *Cancel* to stop a long scan and keep partial results.
4. **Wordlist Generator:** pick a mode, click *Estimate*, then *Generate*. Manage, download, rename and delete
   lists on *Saved wordlists*. Analyse or clean a list on *Analyse & clean*. Save your custom settings on *Presets*.
5. **Password Strength:** type a password and click *Analyse*. The field is cleared afterwards by default.
6. **Vulnerability Assessment:** add services (`OpenSSH 8.9p1`, `Apache httpd 2.4.49`…) or *Import* a port
   scan, optionally enable online NVD/KEV, then *Assess*.
7. **SQL Injection Detector:** enter a lab URL with parameters, e.g. `http://192.168.56.20/dvwa/vulnerabilities/sqli/?id=1`.
   For DVWA, log in first in your browser; the detector only tests pages that need no login.
8. **Website Security Checker:** enter a URL. For a VM or container on your own network, tick *local lab target*.
9. **Subdomain Scanner:** enter your domain and choose a wordlist (built-in, custom or a saved list from
   module 4), optionally with CT lookup and HTTP checks.
10. **Scanning Report:** filter, open details, download, or select records and delete them.

## 11. Report generation
Every analysis is saved as a scan record with its findings. Download any record as:
- **PDF:** CYBER TOOLKIT X branding, report title, module, target, date/time (UTC), status, duration, overall
  severity, score, tool/data sources, summary, findings table, finding details (evidence + recommendation),
  port/DNS tables, recommendations and a disclaimer.
- **CSV:** metadata, findings and tables. Cells that start with `=`, `+`, `-` or `@` are neutralised against
  spreadsheet formula injection.
- **JSON:** the complete structured result.

Password reports contain only the rating and issue list. Email reports never contain the message body.

## 12. Configuration (environment variables)
| Variable | Default | Purpose |
|---|---|---|
| `CTX_PORT` / `CTX_HOST` | 5000 / 127.0.0.1 | Listening address |
| `CTX_LAB_NETWORKS` | 127.0.0.0/8, ::1/128, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 | Networks treated as your lab |
| `CTX_AUTHORIZED_TARGETS` | *(empty)* | Extra hosts, CIDRs or domains you are permitted to test actively, e.g. `scanme.nmap.org` |
| `CTX_DNS_SERVER` | first nameserver in /etc/resolv.conf | Resolver for the subdomain scanner |
| `CTX_DNS_QPS` | 25 | DNS queries per second |
| `CTX_NVD_API_KEY` | *(empty)* | Optional NVD API key (higher rate limits) |
| `CTX_PASSWORD_DICTIONARY` | /usr/share/wordlists/rockyou.txt | Large dictionary for deep password checks |
| `CTX_WORDLIST_MAX_ENTRIES` | 2,000,000 | Maximum entries per generated wordlist |
| `CTX_PORTSCAN_MAX_WORKERS` | 200 | Maximum concurrent connections |

## 13. Security restrictions (what the toolkit will **not** do)
- No phishing-page creation or hosting, credential harvesting, fake login pages or password collection.
- No login attempts, brute force or credential stuffing. Wordlists are files only.
- No SQL injection exploitation, data extraction, UNION/stacked/time-delay payloads, auth-bypass strings, POST submissions or data modification.
- No stealth/SYN/decoy/fragmentation scanning, evasion or exploits. Nmap runs as `-sT -Pn -n -sV --version-light`, built from an argument list (never a shell).
- Active modules (port scan, SQLi) accept only targets inside `LAB_NETWORKS` or `AUTHORIZED_TARGETS`, and only after the authorization box is ticked.
- Outbound HTTP pins the validated IP (blocks DNS rebinding) and re-validates every redirect. Link-local/cloud-metadata (169.254.0.0/16, fe80::/10), multicast and reserved ranges are always blocked. Private/loopback addresses are blocked unless you opt into lab mode.
- App hardening: localhost binding, Host-header allow-list, CSRF tokens, strict CSP (no inline script), rate limiting, upload type/size limits, path-traversal-safe IDs, parameterised SQL, debug mode off, and logs that contain no request bodies or passwords.

## 14. Testing
```bash
venv/bin/python -m pytest -q
```
There are 59 tests across all ten modules. They cover startup, routes, CSRF and Host checks, DB init and upgrade,
reports, jobs and cancellation, phishing and email parsing, port-scanner restrictions and scanning, Nmap argument
safety, wordlist limits and management, password non-storage, vulnerability matching (online lookups mocked),
SQLi safety (payloads are audited), SSRF and DNS pinning, website checks, the DNS client, subdomain discovery and
wildcards, upload restrictions and launcher PID safety. All of them run against **local** lab servers (HTTP, DNS
and TCP fixtures on 127.0.0.1).

## 15. Troubleshooting
| Problem | Fix |
|---|---|
| `Port 5000 ... already in use` | Run `bash stop.sh`, or start on another port with `CTX_PORT=5050 bash run.sh` |
| `Missing dependencies` | Run `bash install.sh` again |
| `venv module is missing` | `sudo apt install python3-venv` |
| Nmap option greyed out | `sudo apt install nmap`, then restart |
| "not an authorized target" | Use a lab IP, or add the permitted host to `CTX_AUTHORIZED_TARGETS` |
| "Blocked private/internal destination" (website checker) | Tick *local lab target* |
| Browser doesn't open | Open http://127.0.0.1:5000 manually (no `DISPLAY` / `xdg-open`) |
| NVD / crt.sh errors | They need internet access; the app falls back to offline data |
| "Security token missing or expired" | Reload the page |
| Logs | `logs/server.log`, `logs/app.log` |

## 16. Known limitations
- The offline CVE dataset is a small curated sample (12 well-known CVEs), not a full database. Use online mode for current data. Version matching cannot see vendor back-ports, so distribution packages are labelled *Possible*.
- Phishing and email scores are heuristic: a *Low* result is not proof of safety.
- The SQLi detector only tests GET parameters with error and boolean indicators. Blind time-based, POST, header and cookie injection are deliberately out of scope.
- TLS checks report the negotiated protocol and cipher only; they don't enumerate every supported cipher.
- The port scanner is TCP only (no UDP). Python-engine service names come from the port number and passive banners.
- The Flask development server is used because the app is single-user and localhost-only.
- Background jobs run in-process; restarting the app marks running jobs as failed.

## 17. Future scope
UDP and service-probe scanning · authenticated web assessment with session cookies · local CVE feed sync
(NVD JSON mirror) · DMARC/SPF record analysis for domains · scheduled scans · multi-target campaigns ·
an AI-assisted report summary running on a local model.

---
© 2026 Mohammad Umar Naeemullah Shaikh — educational project, IT Vedant.
