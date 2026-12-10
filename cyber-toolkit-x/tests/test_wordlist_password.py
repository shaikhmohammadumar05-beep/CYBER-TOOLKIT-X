"""Modules 4 & 5: wordlist generation limits/management and password handling."""
import io
import os

import pytest

from core import db
from modules.password_strength import engine as pw
from modules.wordlist_generator import engine as wl


def _gen(cands, tmp_path, **kw):
    p = tmp_path / "o.txt"
    st = wl.write_stream(cands, str(p), **kw)
    return st, p.read_text().splitlines()


def test_custom_generation(tmp_path):
    cands, est = wl.custom_candidates({"keywords": "lab", "numbers": "1,2", "specials": "!", "cases": ["original", "upper"],
                                       "separators": "none,_"})
    st, lines = _gen(cands, tmp_path)
    assert "lab" in lines and "LAB_1!" in lines and "lab2" in lines
    assert len(lines) == len(set(lines)) == st["entries"] <= est


def test_number_ranges_leet_and_errors():
    assert wl.expand_numbers("00-03,7") == ["00", "01", "02", "03", "7"]
    assert "p@$$w0rd" in wl.leet_variants("password", "basic")
    assert len(wl.leet_variants("password", "all")) == 54  # 1*3*3*3*1*2*1*1
    assert len(wl.leet_variants("passwordsecret", "all")) == 64  # capped
    with pytest.raises(ValueError):
        wl.expand_numbers("0-999999999")
    with pytest.raises(ValueError):
        wl.custom_candidates({"keywords": ""})


def test_combination_and_pattern(tmp_path):
    cands, est = wl.combination_candidates({"groups": ["a,b", "1,2", "!"], "separators": "none"})
    st, lines = _gen(cands, tmp_path)
    assert est == 4 and sorted(lines) == ["a1!", "a2!", "b1!", "b2!"]
    cands, est = wl.pattern_candidates({"pattern_type": "mask", "mask": "L?d?d"})
    assert est == 100
    cands, est = wl.pattern_candidates({"pattern_type": "numeric", "pattern_min": 1, "pattern_max": 3})
    assert est == 1110
    with pytest.raises(ValueError):
        wl.parse_mask("?z")
    with pytest.raises(ValueError):
        wl.pattern_candidates({"pattern_type": "alpha", "pattern_min": 1, "pattern_max": 13})


def test_limits_truncate(tmp_path):
    cands, est = wl.pattern_candidates({"pattern_type": "mask", "mask": "?a?a?a?a"})
    st, lines = _gen(cands, tmp_path, max_entries=500)
    assert st["truncated"] and len(lines) == 500 and est > 10_000_000
    cands, _ = wl.pattern_candidates({"pattern_type": "mask", "mask": "?l?l?l"})
    st, _ = _gen(cands, tmp_path, max_entries=10**6, max_bytes=100)
    assert st["truncated"] and st["size_bytes"] <= 100


def test_analyzer_and_cleaner(tmp_path):
    src = tmp_path / "in.txt"
    src.write_text("abc\nabc\n\n123\nP@ss\nzz\nlongerword\n")
    a = wl.analyze_file(str(src))
    assert (a["total_entries"], a["unique_entries"], a["duplicate_count"], a["empty_lines"]) == (7, 5, 1, 1)
    assert a["numeric_only"] == 1 and a["with_special"] == 1 and a["min_length"] == 2 and a["max_length"] == 10
    dst = tmp_path / "out.txt"
    st = wl.clean_file(str(src), str(dst), {"dedupe": True, "remove_empty": True, "sort": "alpha", "min_len": 3,
                                            "max_len": 8, "char_filter": "alphanumeric"})
    assert dst.read_text().splitlines() == ["123", "abc"]
    assert st["removed_duplicates"] == 1 and st["removed_length"] == 2 and st["removed_type"] == 1


def test_wordlist_api_management(client):
    with pytest.raises(AssertionError):
        client.run("/api/wordlist/generate", {"mode": "custom", "keywords": "", "max_entries": 10})
    scan = client.run("/api/wordlist/generate", {"mode": "custom", "keywords": "kali", "numbers": "0-99",
                                                 "cases": ["original"], "max_entries": 50, "name": "lab list"})
    r = scan["result"]
    assert r["entries"] == 50 and r["truncated"] is True
    wid = r["wordlist_id"]
    d = client.get(f"/api/wordlist/{wid}/download")
    assert d.status_code == 200 and d.data.decode().splitlines()[0] == "kali"
    assert client.get("/api/wordlist/../../etc/passwd/download").status_code == 404
    assert client.get("/api/wordlist/" + "0" * 32 + "/download").status_code == 404
    assert client.post(f"/api/wordlist/{wid}/rename", json={"name": "renamed<script>"}).get_json()["name"] == "renamedscript"
    assert client.get("/api/wordlist/list?q=renamed").get_json()["wordlists"][0]["id"] == wid
    assert b"renamedscript" in client.get("/api/wordlist/export.csv").data
    an = client.run(f"/api/wordlist/{wid}/analyze", {})
    assert an["result"]["total_entries"] == 50
    cl = client.run(f"/api/wordlist/{wid}/clean", {"sort": "length", "max_len": 5, "char_filter": "any"})
    assert cl["result"]["output"] == 11  # kali + kali0..kali9
    assert client.post(f"/api/wordlist/{wid}/delete").get_json()["ok"]
    assert client.get(f"/api/wordlist/{wid}/download").status_code == 404


def test_wordlist_upload_restrictions_and_presets(client):
    up = client.post("/api/wordlist/upload", data={"file": (io.BytesIO(b"a\nb\nc\n"), "mine.txt")}).get_json()
    assert up["ok"] and up["entries"] == 3
    assert client.post("/api/wordlist/upload", data={"file": (io.BytesIO(b"MZ"), "x.exe")}).status_code == 400
    assert client.post("/api/wordlist/upload", data={"file": (io.BytesIO(b"a\x00b"), "bin.txt")}).status_code == 400
    assert client.post("/api/wordlist/presets", json={"name": "mine", "settings": {"numbers": "1-3", "evil": "x"}}).get_json()["ok"]
    p = client.get("/api/wordlist/presets").get_json()
    assert p["custom"][0]["settings"] == {"numbers": "1-3"} and "audit_training" in p["builtin"]
    scan = client.run("/api/wordlist/generate", {"mode": "preset", "preset": f"custom:{p['custom'][0]['id']}",
                                                 "keywords": "x", "max_entries": 100})
    assert scan["result"]["entries"] == 4
    est = client.post("/api/wordlist/estimate", json={"mode": "preset", "preset": "numeric_suffix", "keywords": "a"}).get_json()
    assert est["estimate"] == 1 + 1000 + 41


def test_password_engine():
    assert pw.analyze("password", "data/common_passwords.txt")["level"] == "Very Weak"
    assert pw.analyze("P@ssw0rd", "data/common_passwords.txt")["level"] == "Very Weak"
    strong = pw.analyze("correct-Horse-battery-staple-91!", "data/common_passwords.txt")
    assert strong["level"] in ("Strong", "Very Strong")
    assert any("Sequential" in i for i in pw.analyze("Abcd1234xyzQ!")["issues"])
    assert any("year" in i for i in pw.analyze("Summer2024!x")["issues"])
    for bad in ("", None, "x" * 300):
        with pytest.raises(ValueError):
            pw.analyze(bad)
    assert set(pw.summary_for_storage(strong)) == {"level", "score", "entropy_bits", "issues", "checks"}


def test_large_dictionary(tmp_path):
    d = tmp_path / "rock.txt"
    d.write_bytes(b"foo\nTr0ub4dor&3\nbar\n")
    r = pw.analyze("Tr0ub4dor&3", None, str(d))
    assert r["level"] == "Very Weak" and r["large_dictionary_checked"]


def test_password_never_stored_or_logged(client, app):
    secret = "Zq9!unique-Secret-Value-7781"
    r = client.post("/api/password/check", json={"password": secret, "record": True}).get_json()
    assert r["ok"] and "password" not in r["result"]
    with open(app.config["DB_PATH"], "rb") as f:
        raw = f.read()
    for suffix in ("-wal", "-shm"):
        if os.path.exists(app.config["DB_PATH"] + suffix):
            raw += open(app.config["DB_PATH"] + suffix, "rb").read()
    assert secret.encode() not in raw
    logdir = app.config["LOG_DIR"]
    for f in os.listdir(logdir):
        assert secret not in open(os.path.join(logdir, f), errors="ignore").read()
    scans = db.list_scans(app.config["DB_PATH"], module="password_strength")
    assert scans[0]["target"] == "[password not stored]"
    for fmt in ("csv", "json", "pdf"):
        assert secret.encode() not in client.get(f"/api/reports/{scans[0]['id']}/download/{fmt}").data
    client.post("/api/password/check", json={"password": "abc", "record": False})
    assert len(db.list_scans(app.config["DB_PATH"], module="password_strength")) == 1
