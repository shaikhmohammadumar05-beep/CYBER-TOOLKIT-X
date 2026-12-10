"""Advanced wordlist generation, analysis and cleaning.

All generators are lazy iterators streamed to disk line by line, with hard caps on entry
count and file size. De-duplication keeps a set of 64-bit hashes rather than the strings
themselves to bound memory. This module only produces files for offline, authorized audit
preparation - it performs no login attempts of any kind.
"""
import itertools
import math
import os
import re
import string
import uuid
from collections import Counter

LEET_MAP = {"a": ["@", "4"], "e": ["3"], "i": ["1", "!"], "o": ["0"], "s": ["$", "5"], "t": ["7"], "l": ["1"],
            "g": ["9"], "b": ["8"]}
CASE_MODES = ["original", "lower", "upper", "capitalize", "swapcase", "title", "alternating"]
MASK_SETS = {"l": string.ascii_lowercase, "u": string.ascii_uppercase, "d": string.digits,
             "s": "!@#$%^&*()-_=+[]{};:'\",.<>/?\\|`~ ", "a": None, "h": "0123456789abcdef"}
MASK_SETS["a"] = MASK_SETS["l"] + MASK_SETS["u"] + MASK_SETS["d"] + MASK_SETS["s"]
MAX_INPUT_ITEMS = 500
MAX_ITEM_LEN = 64

PRESETS = {
    "audit_training": {"label": "General security-audit training",
                       "description": "Common human patterns: case changes, years, short numbers, a trailing symbol.",
                       "settings": {"cases": ["original", "lower", "capitalize"], "numbers": "0-9,00-99,2020-2026",
                                    "specials": "!,@,#", "leet": "basic", "separators": ""}},
    "numeric_suffix": {"label": "Numeric suffix patterns",
                       "description": "Keyword followed by 0-999 and years 1990-2030.",
                       "settings": {"cases": ["original"], "numbers": "0-999,1990-2030", "specials": "",
                                    "leet": "none", "separators": ""}},
    "special_chars": {"label": "Special-character patterns",
                      "description": "Keyword with special characters as prefix and suffix.",
                      "settings": {"cases": ["original", "capitalize"], "numbers": "", "specials": "!,@,#,$,%,&,*,?",
                                   "prefixes": "!,@,#", "leet": "none", "separators": ""}},
    "capitalization": {"label": "Capitalization patterns",
                       "description": "Every supported capitalisation of each keyword.",
                       "settings": {"cases": CASE_MODES, "numbers": "", "specials": "", "leet": "none",
                                    "separators": ""}},
}


# ---------------------------------------------------------------- input parsing --
def split_items(value, limit=MAX_INPUT_ITEMS):
    """Accept a list or a comma/newline separated string. Keeps '' out, trims, caps."""
    if isinstance(value, list):
        items = value
    else:
        items = re.split(r"[\n,]", str(value or ""))
    out = []
    for i in items:
        if not isinstance(i, str):
            continue
        i = i.strip("\r\n")
        i = i.strip()
        if i and len(i) <= MAX_ITEM_LEN and i not in out:
            out.append(i)
    return out[:limit]


def parse_separators(value):
    """Separators keep a literal empty string option; 'space' maps to ' '."""
    seps = []
    for s in (value if isinstance(value, list) else str(value or "").split(",")):
        s = str(s)
        if s.strip().lower() == "space":
            s = " "
        elif s.strip().lower() in ("none", "empty"):
            s = ""
        else:
            s = s.strip()
        if len(s) <= 5 and s not in seps:
            seps.append(s)
    return seps or [""]


def expand_numbers(value, limit=200_000):
    """'1,2,0-99,1990-2025' -> list of strings; zero-padding kept when the start has a leading 0."""
    out = []
    for part in split_items(value, 200):
        m = re.fullmatch(r"(\d{1,9})-(\d{1,9})", part)
        if m:
            a, b = m.group(1), m.group(2)
            if int(a) > int(b):
                raise ValueError(f"Invalid number range '{part}'")
            width = len(a) if a.startswith("0") and len(a) > 1 else 0
            for n in range(int(a), int(b) + 1):
                out.append(str(n).zfill(width))
                if len(out) > limit:
                    raise ValueError(f"Number ranges expand to more than {limit:,} values")
        elif part.isdigit():
            out.append(part)
        else:
            raise ValueError(f"'{part}' is not a number or range")
    seen, res = set(), []
    for n in out:
        if n not in seen:
            seen.add(n)
            res.append(n)
    return res


# ---------------------------------------------------------------- transforms -----
def case_variants(word, modes):
    out = []
    for m in modes or ["original"]:
        if m == "original":
            v = word
        elif m == "lower":
            v = word.lower()
        elif m == "upper":
            v = word.upper()
        elif m == "capitalize":
            v = word[:1].upper() + word[1:].lower()
        elif m == "swapcase":
            v = word.swapcase()
        elif m == "title":
            v = word.title()
        elif m == "alternating":
            v = "".join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(word))
        else:
            continue
        if v not in out:
            out.append(v)
    return out


def leet_variants(word, level="none", cap=64):
    if level == "none":
        return [word]
    if level == "basic":
        full = "".join(LEET_MAP.get(c.lower(), [c])[0] for c in word)
        return [word] if full == word else [word, full]
    # "all": every combination of substitutions, capped
    options = [[c] + LEET_MAP.get(c.lower(), []) for c in word]
    out = []
    for combo in itertools.product(*options):
        out.append("".join(combo))
        if len(out) >= cap:
            break
    return out


def word_variants(word, cases, leet):
    out = []
    for c in case_variants(word, cases):
        for v in leet_variants(c, leet):
            if v not in out:
                out.append(v)
    return out


# ---------------------------------------------------------------- generators -----
def custom_candidates(opts):
    keywords = split_items(opts.get("keywords"))
    if not keywords:
        raise ValueError("Enter at least one keyword")
    prefixes = [""] + split_items(opts.get("prefixes"))
    suffixes = [""] + split_items(opts.get("suffixes"))
    numbers = [""] + expand_numbers(opts.get("numbers", ""))
    specials = [""] + split_items(opts.get("specials"))
    seps = parse_separators(opts.get("separators", ""))
    cases = [c for c in (opts.get("cases") or ["original"]) if c in CASE_MODES] or ["original"]
    leet = opts.get("leet", "none") if opts.get("leet") in ("none", "basic", "all") else "none"
    variants = {k: word_variants(k, cases, leet) for k in keywords}
    estimate = sum(len(v) for v in variants.values()) * len(prefixes) * len(suffixes) * len(numbers) * \
        len(specials) * len(seps)

    def gen():
        for k in keywords:
            for v in variants[k]:
                for p in prefixes:
                    for n in numbers:
                        for sp in specials:
                            for x in suffixes:
                                tail = n + sp + x
                                for sep in seps:
                                    if sep and not tail:
                                        continue
                                    yield p + v + (sep + tail if tail else "")
    return gen(), estimate


def combination_candidates(opts):
    groups = [split_items(g) for g in (opts.get("groups") or []) if split_items(g)]
    if not 2 <= len(groups) <= 3:
        raise ValueError("Provide two or three non-empty keyword groups")
    seps = parse_separators(opts.get("separators", ""))
    cases = [c for c in (opts.get("cases") or ["original"]) if c in CASE_MODES] or ["original"]
    both_orders = bool(opts.get("permute"))
    groups = [[v for w in g for v in case_variants(w, cases)] for g in groups]
    orders = list(itertools.permutations(range(len(groups)))) if both_orders else [tuple(range(len(groups)))]
    estimate = math.prod(len(g) for g in groups) * len(seps) * len(orders)

    def gen():
        for order in orders:
            for combo in itertools.product(*[groups[i] for i in order]):
                for sep in seps:
                    yield sep.join(combo)
    return gen(), estimate


def parse_mask(mask, custom_charset=""):
    if not mask or len(mask) > 64:
        raise ValueError("Enter a mask such as ?u?l?l?l?d?d (max 64 characters)")
    sets, i = [], 0
    while i < len(mask):
        c = mask[i]
        if c == "?" and i + 1 < len(mask):
            k = mask[i + 1]
            if k == "?":
                sets.append("?")
            elif k == "c":
                if not custom_charset:
                    raise ValueError("?c used but no custom charset given")
                sets.append("".join(dict.fromkeys(custom_charset)))
            elif k in MASK_SETS:
                sets.append(MASK_SETS[k])
            else:
                raise ValueError(f"Unknown mask token ?{k}")
            i += 2
        else:
            sets.append(c)
            i += 1
    if len(sets) > 32:
        raise ValueError("Mask is longer than 32 positions")
    return sets


def pattern_candidates(opts):
    kind = opts.get("pattern_type", "mask")
    custom = str(opts.get("custom_charset", ""))[:100]
    if kind == "mask":
        masks = [parse_mask(str(opts.get("mask", "")), custom)]
    else:
        charset = {"alpha": string.ascii_lowercase, "numeric": string.digits,
                   "mixed": string.ascii_lowercase + string.digits, "custom": custom}.get(kind)
        if not charset:
            raise ValueError("Choose alpha, numeric, mixed, or custom pattern type (custom needs a charset)")
        try:
            lo, hi = int(opts.get("pattern_min") or 1), int(opts.get("pattern_max") or 4)
        except (TypeError, ValueError):
            raise ValueError("Length must be a number")
        if not 1 <= lo <= hi <= 12:
            raise ValueError("Pattern length must be within 1-12")
        masks = [[charset] * n for n in range(lo, hi + 1)]
    estimate = sum(math.prod(len(s) for s in m) for m in masks)

    def gen():
        for m in masks:
            for combo in itertools.product(*m):
                yield "".join(combo)
    return gen(), estimate


def build_candidates(mode, opts):
    if mode == "custom":
        return custom_candidates(opts)
    if mode == "combination":
        return combination_candidates(opts)
    if mode == "pattern":
        return pattern_candidates(opts)
    if mode == "preset":
        key = opts.get("preset")
        preset = opts.get("preset_settings") or (PRESETS.get(key) or {}).get("settings")
        if not preset:
            raise ValueError("Unknown preset")
        merged = dict(preset)
        merged["keywords"] = opts.get("keywords")
        return custom_candidates(merged)
    raise ValueError("Unknown generation mode")


def estimate(mode, opts):
    _, est = build_candidates(mode, opts)
    return est


def write_stream(candidates, path, min_len=1, max_len=64, max_entries=100_000, max_bytes=100 * 1024 * 1024,
                 ctx=None, estimate_total=None):
    seen = set()
    entries = size = processed = 0
    truncated = False
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for c in candidates:
            processed += 1
            if processed % 20000 == 0 and ctx is not None:
                ctx.check()
                frac = min(0.99, entries / max_entries) if not estimate_total else \
                    min(0.99, max(entries / max_entries, processed / max(1, estimate_total)))
                ctx.progress(frac, f"{entries:,} entries written")
            if not (min_len <= len(c) <= max_len) or "\n" in c or "\r" in c:
                continue
            h = hash(c)
            if h in seen:
                continue
            b = len(c.encode("utf-8")) + 1
            if entries >= max_entries or size + b > max_bytes:
                truncated = True
                break
            seen.add(h)
            f.write(c + "\n")
            entries += 1
            size += b
    return {"entries": entries, "size_bytes": size, "truncated": truncated, "processed": processed}


def new_id():
    return uuid.uuid4().hex


def wordlist_path(directory, wid):
    if not re.fullmatch(r"[0-9a-f]{32}", wid or ""):
        raise ValueError("Invalid wordlist id")
    return os.path.join(directory, wid + ".txt")


def preview(path, n=25):
    with open(path, encoding="utf-8", errors="replace") as f:
        return [line.rstrip("\n") for line in itertools.islice(f, n)]


# ---------------------------------------------------------------- analyzer -------
def classify(entry):
    if entry.isdigit():
        return "numeric"
    if entry.isalpha():
        return "alphabetic"
    if entry.isalnum():
        return "alphanumeric"
    return "special"


def analyze_file(path, ctx=None):
    total = empty = 0
    lengths = []
    minl, maxl, suml = None, 0, 0
    seen = set()
    dup = 0
    types = Counter()
    chars = Counter()
    length_hist = Counter()
    size = os.path.getsize(path)
    with open(path, encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f):
            if ctx is not None and i % 50000 == 0 and i:
                ctx.check()
                ctx.progress(min(0.99, f.tell() / max(1, size)) if hasattr(f, "tell") else 0.5, f"{i:,} lines")
            e = line.rstrip("\r\n")
            total += 1
            if not e.strip():
                empty += 1
                continue
            h = hash(e)
            if h in seen:
                dup += 1
            else:
                seen.add(h)
            n = len(e)
            minl = n if minl is None else min(minl, n)
            maxl = max(maxl, n)
            suml += n
            length_hist[min(n, 32)] += 1
            types[classify(e)] += 1
            for ch in e:
                if ch.islower():
                    chars["lowercase"] += 1
                elif ch.isupper():
                    chars["uppercase"] += 1
                elif ch.isdigit():
                    chars["digits"] += 1
                else:
                    chars["special"] += 1
    nonempty = total - empty
    return {"total_entries": total, "unique_entries": len(seen), "duplicate_count": dup, "empty_lines": empty,
            "min_length": minl or 0, "max_length": maxl, "avg_length": round(suml / nonempty, 2) if nonempty else 0,
            "numeric_only": types["numeric"], "alphabetic_only": types["alphabetic"],
            "alphanumeric": types["alphanumeric"], "with_special": types["special"],
            "char_distribution": dict(chars), "length_histogram": {str(k): v for k, v in sorted(length_hist.items())},
            "file_size": size}


# ---------------------------------------------------------------- cleaner --------
CHAR_FILTERS = {
    "any": lambda e: True,
    "alphabetic": str.isalpha,
    "numeric": str.isdigit,
    "alphanumeric": str.isalnum,
    "has_special": lambda e: not e.isalnum(),
    "no_special": str.isalnum,
}


def clean_file(src, dst, opts, ctx=None, max_entries=2_000_000):
    dedupe = bool(opts.get("dedupe", True))
    drop_empty = bool(opts.get("remove_empty", True))
    do_sort = opts.get("sort", "none")
    lower = bool(opts.get("lowercase"))
    try:
        lo, hi = int(opts.get("min_len") or 0), int(opts.get("max_len") or 10_000)
    except (TypeError, ValueError):
        raise ValueError("Length filters must be numbers")
    filt = CHAR_FILTERS.get(opts.get("char_filter", "any"))
    if filt is None:
        raise ValueError("Unknown character filter")
    seen, kept, out_lines = set(), 0, []
    stats = {"input": 0, "removed_duplicates": 0, "removed_empty": 0, "removed_length": 0, "removed_type": 0}
    size = max(1, os.path.getsize(src))
    with open(src, encoding="utf-8", errors="replace") as f, \
            open(dst, "w", encoding="utf-8", newline="\n") as out:
        for i, line in enumerate(f):
            if ctx is not None and i % 50000 == 0 and i:
                ctx.check()
                ctx.progress(min(0.95, f.tell() / size), f"{i:,} lines processed")
            e = line.rstrip("\r\n")
            stats["input"] += 1
            if lower:
                e = e.lower()
            if not e.strip():
                if drop_empty:
                    stats["removed_empty"] += 1
                    continue
            elif not lo <= len(e) <= hi:
                stats["removed_length"] += 1
                continue
            elif not filt(e):
                stats["removed_type"] += 1
                continue
            if dedupe:
                h = hash(e)
                if h in seen:
                    stats["removed_duplicates"] += 1
                    continue
                seen.add(h)
            if kept >= max_entries:
                raise ValueError(f"Cleaned list would exceed {max_entries:,} entries")
            if do_sort in ("alpha", "length", "alpha_desc"):
                out_lines.append(e)
            else:
                out.write(e + "\n")
            kept += 1
        if out_lines:
            if do_sort == "alpha":
                out_lines.sort()
            elif do_sort == "alpha_desc":
                out_lines.sort(reverse=True)
            else:
                out_lines.sort(key=lambda x: (len(x), x))
            out.writelines(e + "\n" for e in out_lines)
    stats["output"] = kept
    stats["size_bytes"] = os.path.getsize(dst)
    return stats
