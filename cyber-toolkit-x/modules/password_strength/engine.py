"""Local password strength assessment.

The password exists only in memory for the duration of `analyze()`. It is never logged,
stored, written to a report or sent anywhere. Only the resulting category/score/issue
list (which contain no password characters) may be persisted.
"""
import math
import os
import re

SEQS = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx3edc",
        "qazwsxedc", "!@#$%^&*()"]
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i",
                      "8": "b", "9": "g"})
WORDS = {"password", "admin", "welcome", "login", "qwerty", "letmein", "master", "dragon", "monkey", "summer",
         "winter", "spring", "autumn", "football", "cricket", "india", "princess", "sunshine", "shadow", "superman",
         "batman", "iloveyou", "secret", "access", "trustno", "hello", "freedom", "whatever", "computer", "internet",
         "server", "root", "user", "guest", "test", "default", "changeme", "company", "office", "kali", "linux"}
_common_cache = {}


def load_common(path):
    if path in _common_cache:
        return _common_cache[path]
    words = set()
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = line.strip()
                if w and not w.startswith("#"):
                    words.add(w.lower())
    except OSError:
        pass
    _common_cache[path] = words
    return words


def in_large_dictionary(pw, path, max_bytes=300 * 1024 * 1024):
    """Stream a large local wordlist (e.g. rockyou.txt). Returns True/False/None (unavailable)."""
    if not path or not os.path.isfile(path) or os.path.getsize(path) > max_bytes:
        return None
    target = pw.encode("utf-8", "ignore")
    with open(path, "rb") as f:
        for line in f:
            if line.rstrip(b"\r\n") == target:
                return True
    return False


def _sequence_len(pw):
    low, best = pw.lower(), 0
    for s in SEQS:
        for src in (s, s[::-1]):
            for n in range(len(src), 2, -1):
                if n <= best:
                    break
                if any(src[i:i + n] in low for i in range(len(src) - n + 1)):
                    best = n
                    break
    return best


def crack_time(bits, guesses_per_second):
    secs = (2 ** bits) / 2 / guesses_per_second
    for unit, n in (("centuries", 3153600000), ("years", 31536000), ("days", 86400), ("hours", 3600),
                    ("minutes", 60), ("seconds", 1)):
        if secs >= n:
            v = secs / n
            return "more than 1,000 centuries" if unit == "centuries" and v > 1000 else f"{v:,.0f} {unit}"
    return "less than a second"


def analyze(pw, common_path=None, large_dictionary=None):
    if not isinstance(pw, str) or not pw:
        raise ValueError("Password is required")
    if len(pw) > 256:
        raise ValueError("Password too long to analyse (max 256 characters)")
    has = {"uppercase": bool(re.search(r"[A-Z]", pw)), "lowercase": bool(re.search(r"[a-z]", pw)),
           "numbers": bool(re.search(r"\d", pw)), "special": bool(re.search(r"[^A-Za-z0-9]", pw))}
    pool = (26 if has["uppercase"] else 0) + (26 if has["lowercase"] else 0) + (10 if has["numbers"] else 0) + \
        (33 if has["special"] else 0)
    if any(ord(c) > 127 for c in pw):
        pool += 100
    raw_entropy = len(pw) * math.log2(pool) if pool else 0.0
    entropy = raw_entropy
    issues, tips = [], []
    low = pw.lower()
    norm = low.translate(LEET)

    if len(pw) < 8:
        issues.append("Very short (fewer than 8 characters)")
    elif len(pw) < 12:
        issues.append("Shorter than the recommended 12 characters")
    if len(pw) < 14:
        tips.append("Use 14+ characters - a passphrase of 4+ random words is easy to remember and strong")
    for k, label in (("uppercase", "uppercase letters"), ("lowercase", "lowercase letters"), ("numbers", "numbers"),
                     ("special", "special characters")):
        if not has[k]:
            tips.append(f"Add {label}")

    common = load_common(common_path) if common_path else set()
    dictionary_hit = False
    if low in common or norm in common:
        issues.append("Found in the local list of very common passwords")
        entropy = min(entropy, 10)
        dictionary_hit = True
    else:
        found = [w for w in WORDS | {c for c in common if len(c) >= 5 and c.isalpha()} if w in norm]
        if found:
            longest = max(found, key=len)
            issues.append("Contains a common dictionary word or pattern" + (" (after undoing l33t substitutions)"
                                                                            if longest not in low else ""))
            entropy -= len(longest) * math.log2(pool or 1) * 0.75
    large = None
    if large_dictionary:
        large = in_large_dictionary(pw, large_dictionary)
        if large:
            issues.append("Found in the local breach-derived dictionary")
            entropy = min(entropy, 12)
            dictionary_hit = True
    rep = re.findall(r"(.)\1{2,}", pw)
    if rep:
        issues.append("Repeated characters (e.g. 'aaa')")
        entropy *= 0.8
    if re.fullmatch(r"(.{1,4})\1+", pw):
        issues.append("Made of a short repeated chunk")
        entropy = min(entropy, len(pw) * 1.5)
    seq = _sequence_len(pw)
    if seq >= 4:
        issues.append("Sequential or keyboard pattern (e.g. 'abcd', '1234', 'qwerty')")
        entropy -= seq * math.log2(pool or 1) * 0.7
    if re.search(r"(19[5-9]\d|20[0-4]\d)", pw):
        issues.append("Contains what looks like a year")
        entropy -= 6
    if re.search(r"\b(0?[1-9]|[12]\d|3[01])[./-]?(0?[1-9]|1[0-2])[./-]?(\d{2}|\d{4})\b", pw):
        issues.append("Contains what looks like a date")
        entropy -= 6
    if re.fullmatch(r"[A-Z][a-z]+\d+[^A-Za-z0-9]?", pw):
        issues.append("Predictable structure: Capitalised word + digits (+ symbol)")
        entropy *= 0.7
    entropy = round(max(0.0, entropy), 1)
    level = "Very Weak" if entropy < 28 else "Weak" if entropy < 40 else "Medium" if entropy < 60 else \
        "Strong" if entropy < 80 else "Very Strong"
    if dictionary_hit:
        level = "Very Weak"
    if not issues and level in ("Strong", "Very Strong"):
        tips.append("Store it in a password manager and enable multi-factor authentication")
    return {
        "level": level, "score": min(100, int(entropy * 100 / 90)), "entropy_bits": entropy,
        "raw_entropy_bits": round(raw_entropy, 1), "length": len(pw), "checks": has,
        "issues": issues, "suggestions": tips,
        "large_dictionary_checked": large is not None,
        "crack_time_offline_fast": crack_time(entropy, 1e10),
        "crack_time_online_throttled": crack_time(entropy, 100 / 3600),
        "note": "Estimate from local heuristics only. The password was not stored, logged or sent anywhere.",
    }


def summary_for_storage(result):
    """What may be persisted: no password, no length, no characters."""
    return {"level": result["level"], "score": result["score"], "entropy_bits": result["entropy_bits"],
            "issues": result["issues"], "checks": result["checks"]}
