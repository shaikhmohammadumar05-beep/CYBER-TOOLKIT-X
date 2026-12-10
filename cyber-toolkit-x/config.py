"""CYBER TOOLKIT X - central configuration.

Every value can be overridden with an environment variable of the same name prefixed
with CTX_ (for example CTX_PORT=5050). Lists are comma separated.
"""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

APP_NAME = "CYBER TOOLKIT X"
APP_VERSION = "2.0.0"
APP_TAGLINE = "ETHICAL HACKING & WEB SECURITY TOOLKIT"


def _env(name, default):
    return os.environ.get("CTX_" + name, default)


def _env_list(name, default):
    raw = os.environ.get("CTX_" + name)
    if raw is None:
        return list(default)
    return [x.strip() for x in raw.split(",") if x.strip()]


class Config:
    HOST = _env("HOST", "127.0.0.1")          # never bind publicly by default
    PORT = int(_env("PORT", "5000"))

    INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
    DB_PATH = _env("DB_PATH", os.path.join(INSTANCE_DIR, "cyber_toolkit.db"))
    REPORT_DIR = os.path.join(BASE_DIR, "reports")
    UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
    WORDLIST_DIR = os.path.join(BASE_DIR, "wordlists")
    LOG_DIR = os.path.join(BASE_DIR, "logs")
    RUN_DIR = os.path.join(BASE_DIR, "run")
    DATA_DIR = os.path.join(BASE_DIR, "data")

    MAX_CONTENT_LENGTH = 25 * 1024 * 1024     # hard cap for any request body (uploads)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Strict"

    # ---- Authorization policy -------------------------------------------------
    # Networks that count as your own local lab. Active modules (port scanner,
    # SQL injection detector) only accept targets inside these networks or listed
    # in AUTHORIZED_TARGETS. Link-local / cloud metadata ranges are never allowed.
    LAB_NETWORKS = _env_list("LAB_NETWORKS", [
        "127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    ])
    # Public hosts / CIDRs / domains you have written permission to test.
    # Example: CTX_AUTHORIZED_TARGETS="scanme.nmap.org,203.0.113.0/28"
    AUTHORIZED_TARGETS = _env_list("AUTHORIZED_TARGETS", [])

    # ---- Network limits ------------------------------------------------------
    HTTP_TIMEOUT = float(_env("HTTP_TIMEOUT", "8"))
    HTTP_MAX_BYTES = int(_env("HTTP_MAX_BYTES", str(2 * 1024 * 1024)))
    HTTP_MAX_REDIRECTS = int(_env("HTTP_MAX_REDIRECTS", "5"))
    USER_AGENT = "CyberToolkitX/2.0 (authorized security assessment)"

    PORTSCAN_MAX_WORKERS = int(_env("PORTSCAN_MAX_WORKERS", "200"))
    PORTSCAN_TIMEOUT = float(_env("PORTSCAN_TIMEOUT", "0.8"))
    DNS_SERVER = _env("DNS_SERVER", "")       # empty = first nameserver in /etc/resolv.conf
    DNS_TIMEOUT = float(_env("DNS_TIMEOUT", "3"))
    DNS_QPS = float(_env("DNS_QPS", "25"))     # DNS queries per second (subdomain scanner)
    SUBDOMAIN_MAX_WORDS = int(_env("SUBDOMAIN_MAX_WORDS", "5000"))

    SQLI_MAX_PARAMS = 10
    SQLI_MAX_REQUESTS = 80

    # ---- Wordlists -----------------------------------------------------------
    WORDLIST_MAX_ENTRIES = int(_env("WORDLIST_MAX_ENTRIES", "2000000"))
    WORDLIST_MAX_BYTES = int(_env("WORDLIST_MAX_BYTES", str(100 * 1024 * 1024)))
    WORDLIST_UPLOAD_MAX = 20 * 1024 * 1024

    # Optional large local dictionary for the password checker (e.g. rockyou.txt).
    PASSWORD_DICTIONARY = _env("PASSWORD_DICTIONARY", "/usr/share/wordlists/rockyou.txt")

    # ---- Background jobs -----------------------------------------------------
    JOB_WORKERS = int(_env("JOB_WORKERS", "3"))

    # ---- Online data sources (used only when you enable online lookups) -------
    NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_API_KEY = _env("NVD_API_KEY", "")
    CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    CRTSH_URL = "https://crt.sh/"

    RATE_LIMIT_PER_MINUTE = int(_env("RATE_LIMIT_PER_MINUTE", "120"))
