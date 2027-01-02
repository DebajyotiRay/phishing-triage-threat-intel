"""Tests for scripts/real_corpus.py (Phase 2c, Tier B).

Every archive here is a small stand-in built from invented messages in a
temporary folder. No real corpus is needed or touched. The hostile archives
check that the ingest script reads bytes only: it never extracts, never writes
outside its one manifest, never prints message content or member names, and
stops on anything that looks like a bomb.
"""
from __future__ import annotations

import ast
import bz2
import hashlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "real_corpus.py"
_spec = importlib.util.spec_from_file_location("real_corpus", SCRIPT)
rc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rc)

HAM_GROUPS = {"easy_ham": 30, "easy_ham_2": 10, "hard_ham": 6}


# ---------------------------------------------------------------- builders

def msg(i: int, domain: str, year: int = 2003, subject: str = "hello") -> bytes:
    return (f"From: Person {i} <p{i}@{domain}>\r\nTo: rcpt@example.net\r\n"
            f"Date: Mon, 03 Mar {year} 10:00:00 +0000\r\nSubject: {subject} {i}\r\n"
            f"Message-ID: <{i}@{domain}>\r\n"
            f"Received: from mx.example.org by mx2.example.net; Mon, 03 Mar {year}\r\n"
            f"\r\nbody {i}\r\n").encode("ascii")


def write_zip(path: Path, members: dict, method=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, "w", method) as zf:
        for name, data in members.items():
            zf.writestr(name, data)


def write_tar_bz2(path: Path, members: dict, extra=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for make in (extra or []):
            make(tf)
    path.write_bytes(bz2.compress(buf.getvalue()))


def sa_name(n: int, data: bytes) -> str:
    return f"{n:04d}.{hashlib.md5(data).hexdigest()}"


def make_root(tmp_path: Path, pot=None, ham=None, gitignore="data/raw/\n*.zip\n") -> Path:
    root = tmp_path / "proj"
    (root / "data" / "raw" / "phishing_pot").mkdir(parents=True)
    (root / "data" / "raw" / "spamassassin_ham").mkdir(parents=True)
    (root / ".gitignore").write_text(gitignore, encoding="utf-8")
    if pot is None:
        pot = {f"repo-main/email/sample-{i}.eml": msg(i, f"potdomain{i // 2}.example", 2024, "urgent")
               for i in range(20)}
        pot["repo-main/img/banner.png"] = b"\x89PNG not an email"
        pot["repo-main/README.md"] = b"readme"
    write_zip(root / "data" / "raw" / "phishing_pot" / "pot.zip", pot)
    if ham is None:
        ham = {}
        n = 0
        for group, count in HAM_GROUPS.items():
            members = {}
            for k in range(count):
                n += 1
                data = msg(1000 + n, f"hamdomain{n // 2}.example", 2002, "list")
                members[f"{group}/{sa_name(k + 1, data)}"] = data
            members[f"{group}/cmds"] = b"not a message"
            ham[group] = members
    for group, members in ham.items():
        write_tar_bz2(root / "data" / "raw" / "spamassassin_ham" / f"20030228_{group}.tar.bz2", members)
    return root


def tree(root: Path):
    return sorted((str(p.relative_to(root)), p.stat().st_size, p.stat().st_mtime_ns) for p in root.rglob("*"))


def run(root: Path, *args):
    return rc.main([*args, "--root", str(root)])


@pytest.fixture
def good_root(tmp_path):
    return make_root(tmp_path)


# ---------------------------------------------------------------- happy path

def test_counts_and_skips(good_root):
    res = rc.build(good_root)
    pot, ham = res["sources"]["phishing_pot"], res["sources"]["spamassassin_ham"]
    assert pot["unique_messages"] == 20 and pot["label"] == "malicious"
    assert ham["unique_messages"] == 46 and ham["label"] == "benign"
    by_name = {a["name"]: a["stats"] for a in res["archives"]}
    assert by_name["pot.zip"]["name_not_accepted"] == 2          # png and readme
    assert by_name["20030228_easy_ham.tar.bz2"]["name_not_accepted"] == 1   # cmds
    for source in (pot, ham):
        assert source["dev"] + source["test"] == source["unique_messages"]


def test_filename_checksum_is_counted_not_gated(tmp_path):
    root = make_root(tmp_path)
    data = msg(5000, "oddname.example")
    write_tar_bz2(root / "data" / "raw" / "spamassassin_ham" / "20030228_hard_ham.tar.bz2",
                  {"hard_ham/0001." + "0" * 32: data})
    a = next(x for x in rc.build(root)["archives"] if x["group"] == "hard_ham")
    assert a["stats"]["md5_checked"] == 1 and a["stats"]["md5_matched"] == 0
    full = next(x for x in rc.build(make_root(tmp_path / "ok"))["archives"] if x["group"] == "easy_ham")
    assert full["stats"]["md5_checked"] == full["stats"]["md5_matched"] == 30


def test_duplicates_and_label_conflicts_are_removed(tmp_path):
    shared = msg(9001, "both.example")
    pot = {"r/email/a.eml": msg(1, "a.example"), "r/email/b.eml": msg(1, "a.example"),
           "r/email/c.eml": shared}
    ham = {"easy_ham": {"easy_ham/" + sa_name(1, shared): shared,
                        "easy_ham/" + sa_name(2, msg(2, "h.example")): msg(2, "h.example")},
           "easy_ham_2": {}, "hard_ham": {}}
    res = rc.build(make_root(tmp_path, pot=pot, ham=ham))
    p, h = res["sources"]["phishing_pot"], res["sources"]["spamassassin_ham"]
    assert p["duplicates_removed"] == 1 and p["unique_messages"] == 1
    assert p["label_conflicts_removed"] == h["label_conflicts_removed"] == 1
    assert h["unique_messages"] == 1
    assert hashlib.sha256(shared).hexdigest() not in {e["sha256"] for e in res["entries"]}


def test_groups_never_straddle_and_halves_are_balanced(good_root):
    res = rc.build(good_root)
    sides = {}
    for e in res["entries"]:
        sides.setdefault((e["source"], e["group"]), set()).add(e["split"])
    assert all(len(s) == 1 for s in sides.values())
    for source, info in res["sources"].items():
        assert abs(info["dev"] - info["test"]) <= max(info["largest_groups"])


def test_result_is_deterministic_and_order_independent(tmp_path):
    a = rc.build(make_root(tmp_path / "a"))
    pot = {f"repo-main/email/sample-{i}.eml": msg(i, f"potdomain{i // 2}.example", 2024, "urgent")
           for i in reversed(range(20))}
    b = rc.build(make_root(tmp_path / "b", pot=pot))
    assert a["entries"] == rc.build(make_root(tmp_path / "c"))["entries"]
    pot_a = [e for e in a["entries"] if e["source"] == "phishing_pot"]
    pot_b = [e for e in b["entries"] if e["source"] == "phishing_pot"]
    assert pot_a == pot_b


def test_inventory_writes_nothing(good_root, capsys):
    before = tree(good_root)
    assert run(good_root, "inventory") == 0
    assert tree(good_root) == before
    assert not (good_root / "data" / "raw" / rc.MANIFEST_NAME).exists()
    assert "Nothing was extracted" in capsys.readouterr().out


def test_runs_under_isolated_mode_as_the_user_will(good_root):
    done = subprocess.run([sys.executable, "-I", str(SCRIPT), "inventory", "--root", str(good_root)],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.startswith("Tier B inventory")


# ---------------------------------------------------------------- freeze and verify

def test_freeze_needs_confirm_and_writes_only_the_manifest(good_root):
    assert run(good_root, "freeze") == 2
    assert not (good_root / "data" / "raw" / rc.MANIFEST_NAME).exists()
    before = {p for p in good_root.rglob("*")}
    assert run(good_root, "freeze", "--confirm") == 0
    after = {p for p in good_root.rglob("*")}
    assert after - before == {good_root / "data" / "raw" / rc.MANIFEST_NAME}
    manifest = json.loads((good_root / "data" / "raw" / rc.MANIFEST_NAME).read_text(encoding="utf-8"))
    assert set(manifest["entries"][0]) == {"sha256", "source", "split", "group"}
    test = sorted(e["sha256"] for e in manifest["entries"] if e["split"] == "test")
    assert manifest["test_digest"] == hashlib.sha256(("\n".join(test) + "\n").encode()).hexdigest()


def test_freeze_never_overwrites_and_verify_passes(good_root):
    assert run(good_root, "freeze", "--confirm") == 0
    path = good_root / "data" / "raw" / rc.MANIFEST_NAME
    first = path.read_bytes()
    assert run(good_root, "freeze", "--confirm") == 2
    assert path.read_bytes() == first
    assert run(good_root, "verify") == 0


def test_verify_fails_when_an_archive_changes(tmp_path):
    root = make_root(tmp_path)
    assert run(root, "freeze", "--confirm") == 0
    pot = {f"repo-main/email/sample-{i}.eml": msg(i, f"potdomain{i // 2}.example", 2024, "urgent")
           for i in range(20)}
    pot["repo-main/email/sample-3.eml"] = msg(3, "potdomain1.example", 2024, "urgent") + b"edited\r\n"
    write_zip(root / "data" / "raw" / "phishing_pot" / "pot.zip", pot)
    assert run(root, "verify") == 2


def test_verify_fails_without_a_manifest(good_root):
    assert run(good_root, "verify") == 2


# ---------------------------------------------------------------- hostile input

def test_unsafe_member_names_are_skipped_and_nothing_is_written(tmp_path, capsys):
    evil = msg(1, "evilname.example")
    pot = {"../../escape.eml": evil, "/abs/email/x.eml": evil, "C:\\win\\email\\y.eml": evil,
           "repo/email/../../z.eml": evil, "repo/email/ok.eml": msg(2, "fine.example")}
    root = make_root(tmp_path, pot=pot)
    before = tree(root)
    res = rc.build(root)
    stats = next(a for a in res["archives"] if a["name"] == "pot.zip")["stats"]
    assert stats["unsafe_name"] == 4 and stats["accepted"] == 1
    assert tree(root) == before
    assert not list(tmp_path.rglob("escape.eml")) and not list(tmp_path.rglob("z.eml"))
    assert run(root, "inventory") == 0
    assert "escape" not in capsys.readouterr().out


def test_tar_links_devices_and_directories_are_never_followed(tmp_path):
    good = msg(7, "linkless.example")

    def extras(tf):
        sym = tarfile.TarInfo("easy_ham/0002." + "a" * 32)
        sym.type, sym.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tf.addfile(sym)
        hard = tarfile.TarInfo("easy_ham/0003." + "b" * 32)
        hard.type, hard.linkname = tarfile.LNKTYPE, "easy_ham/" + sa_name(1, good)
        tf.addfile(hard)
        dev = tarfile.TarInfo("easy_ham/0004." + "c" * 32)
        dev.type = tarfile.CHRTYPE
        tf.addfile(dev)
        d = tarfile.TarInfo("easy_ham/subdir")
        d.type = tarfile.DIRTYPE
        tf.addfile(d)
        esc = tarfile.TarInfo("../../escape." + "d" * 32)
        esc.size = len(good)
        tf.addfile(esc, io.BytesIO(good))

    root = make_root(tmp_path)
    write_tar_bz2(root / "data" / "raw" / "spamassassin_ham" / "20030228_easy_ham.tar.bz2",
                  {"easy_ham/" + sa_name(1, good): good}, extra=[extras])
    before = tree(root)
    stats = next(a for a in rc.build(root)["archives"] if a["group"] == "easy_ham")["stats"]
    assert stats["accepted"] == 1
    assert stats["not_regular"] == 3 and stats["directory"] == 1
    assert stats["name_not_accepted"] + stats["unsafe_name"] >= 1
    assert tree(root) == before
    assert not list(tmp_path.rglob("escape.*"))


def test_members_that_are_not_email_are_not_accepted(tmp_path):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("deep.eml", msg(1, "nested.example"))
    pot = {"r/email/exe.eml": b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 200,
           "r/email/nested.eml": inner.getvalue(),
           "r/email/real.eml": msg(3, "real.example")}
    stats = next(a for a in rc.build(make_root(tmp_path, pot=pot))["archives"] if a["name"] == "pot.zip")["stats"]
    assert stats["not_an_email"] == 2 and stats["accepted"] == 1


def test_oversized_member_is_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(rc, "MAX_MEMBER_BYTES", 300)
    pot = {"r/email/big.eml": msg(1, "big.example") + b"x" * 1000, "r/email/small.eml": msg(2, "small.example")}
    stats = next(a for a in rc.build(make_root(tmp_path, pot=pot))["archives"] if a["name"] == "pot.zip")["stats"]
    assert stats["too_large"] == 1 and stats["accepted"] == 1


def test_zip_bomb_is_refused(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rc, "MAX_RATIO", 50)
    root = make_root(tmp_path, pot={"r/email/bomb.eml": b"\x00" * (2 * 1024 * 1024)})
    assert run(root, "inventory") == 2
    assert "compression ratio" in capsys.readouterr().err


def test_zip_that_declares_more_than_the_cap_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(rc, "MAX_ZIP_TOTAL_BYTES", 1000)
    root = make_root(tmp_path, pot={"r/email/a.eml": msg(1, "a.example") * 20})
    assert run(root, "inventory") == 2


def test_bz2_bomb_is_refused(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rc, "MAX_TOTAL_BYTES", 1_000_000)
    root = make_root(tmp_path)
    write_tar_bz2(root / "data" / "raw" / "spamassassin_ham" / "20030228_hard_ham.tar.bz2",
                  {"hard_ham/0001." + "e" * 32: b"\x00" * (3 * 1024 * 1024)})
    assert run(root, "inventory") == 2
    assert "size cap" in capsys.readouterr().err


def test_bz2_bomb_hidden_in_a_skipped_member_is_still_stopped(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rc, "MAX_TOTAL_BYTES", 1_000_000)
    root = make_root(tmp_path)
    write_tar_bz2(root / "data" / "raw" / "spamassassin_ham" / "20030228_hard_ham.tar.bz2",
                  {"hard_ham/cmds": b"\x00" * (3 * 1024 * 1024)})      # name is not accepted, so it is never read
    assert run(root, "inventory") == 2
    assert "size cap" in capsys.readouterr().err


def test_a_member_that_is_larger_than_it_declared_stops_the_run():
    stats, records = rc._new_stats(), []
    with pytest.raises(rc.Refused):
        rc._consider("r/email/a.eml", False, True, 10, lambda: b"x" * (rc.MAX_MEMBER_BYTES + 1),
                     rc._accept_phishing_pot, stats, records, "pot.zip", False)
    assert records == []


def test_encrypted_zip_members_are_skipped_not_opened(tmp_path):
    root = make_root(tmp_path, pot={"r/email/secret.eml": msg(1, "locked.example"),
                                    "r/email/open.eml": msg(2, "open.example")})
    path = root / "data" / "raw" / "phishing_pot" / "pot.zip"
    raw = bytearray(path.read_bytes())
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):          # general-purpose flag, bit 0 = encrypted
        start = 0
        while True:
            i = raw.find(sig, start)
            if i < 0:
                break
            if b"secret" in bytes(raw[i + (30 if sig == b"PK\x03\x04" else 46):i + 60]):
                raw[i + off] |= 0x01
            start = i + 4
    path.write_bytes(bytes(raw))
    stats = next(a for a in rc.build(root)["archives"] if a["name"] == "pot.zip")["stats"]
    assert stats["encrypted"] == 1 and stats["accepted"] == 1


def test_too_many_entries_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(rc, "MAX_MEMBERS", 5)
    assert run(make_root(tmp_path), "inventory") == 2


def test_corrupt_archive_is_refused_not_crashed(tmp_path, capsys):
    root = make_root(tmp_path)
    (root / "data" / "raw" / "phishing_pot" / "pot.zip").write_bytes(b"this is not a zip")
    assert run(root, "inventory") == 2
    assert "could not be read" in capsys.readouterr().err


def test_unexpected_files_in_the_source_folders_stop_the_run(tmp_path):
    root = make_root(tmp_path)
    ham = root / "data" / "raw" / "spamassassin_ham"
    write_tar_bz2(ham / "20030228_spam.tar.bz2", {"spam/0001." + "f" * 32: msg(1, "s.example")})
    assert run(root, "inventory") == 2          # a spam archive must never be labelled benign
    (ham / "20030228_spam.tar.bz2").unlink()
    (ham / "20030228_hard_ham.tar.bz2").unlink()
    assert run(root, "inventory") == 2          # one of the three is missing
    root2 = make_root(tmp_path / "second")
    write_zip(root2 / "data" / "raw" / "phishing_pot" / "second.zip", {"r/email/a.eml": msg(1, "a.example")})
    assert run(root2, "inventory") == 2         # two zips


def test_missing_gitignore_entry_stops_the_run(tmp_path):
    assert run(make_root(tmp_path, gitignore="*.pyc\n"), "inventory") == 2


def test_linked_folder_is_refused(tmp_path):
    root = make_root(tmp_path)
    target = tmp_path / "elsewhere"
    target.mkdir()
    link = root / "data" / "raw" / "phishing_pot"
    for p in link.iterdir():
        p.unlink()
    link.rmdir()
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    assert run(root, "inventory") == 2


# ---------------------------------------------------------------- per-message hook

def test_the_hook_sees_each_accepted_message_once_and_nothing_else(good_root):
    seen = []
    res = rc.build(good_root, on_message=lambda sha, data: seen.append((sha, data)))
    assert len(seen) == 20 + 46                                   # every accepted message, duplicates included
    assert all(hashlib.sha256(data).hexdigest() == sha for sha, data in seen)
    assert all(data.startswith(b"From: ") for _sha, data in seen)  # the two non-email members never reach it
    assert {sha for sha, _d in seen} == {e["sha256"] for e in res["entries"]}


def test_the_hook_is_not_called_for_skipped_members(tmp_path, monkeypatch):
    monkeypatch.setattr(rc, "MAX_MEMBER_BYTES", 2000)
    pot = {"r/email/ok.eml": msg(1, "a.example"), "r/email/empty.eml": b"", "r/email/plain.eml": b"just some text",
           "r/email/big.eml": bytes(range(256)) * 8 + b"x", "r/other/notes.eml": msg(2, "b.example")}
    seen = []
    rc.build(make_root(tmp_path, pot=pot), on_message=lambda sha, data: seen.append(sha))
    assert len(seen) == 1 + 46                                    # ok.eml and the default ham only


def test_an_error_in_the_hook_is_not_swallowed(good_root):
    def boom(sha, data):
        raise RuntimeError("hook failed")
    with pytest.raises(rc.HookFailed) as info:
        rc.build(good_root, on_message=boom)
    assert str(info.value) == "RuntimeError" and "hook failed" not in str(info.value)   # the class name only


def test_the_build_is_the_same_with_or_without_a_hook(good_root):
    plain = rc.build(good_root)
    hooked = rc.build(good_root, on_message=lambda sha, data: None)
    assert plain["test_digest"] == hooked["test_digest"] and plain["entries"] == hooked["entries"]


# ---------------------------------------------------------------- size report

def pot_zip(root: Path) -> Path:
    return root / "data" / "raw" / "phishing_pot" / "pot.zip"


def test_size_report_counts(good_root, capsys):
    assert run(good_root, "size-report") == 0
    out = capsys.readouterr().out
    size = pot_zip(good_root).stat().st_size
    assert out.startswith("Tier B size report")
    assert f"pot.zip: {size} bytes, sha256 {hashlib.sha256(pot_zip(good_root).read_bytes()).hexdigest()}" in out
    assert "entries 22: directories 0, encrypted 0, unsafe names 0, email-named files 20, other files 2" in out
    declared = sum(len(msg(i, f"potdomain{i // 2}.example", 2024, "urgent")) for i in range(20))
    assert f"email-named files: declared {declared} bytes" in out
    assert "under 64 KiB: 20" in out and "over 25 MiB: 0" in out
    assert f"the inventory would read: 20 ({declared} bytes" in out
    assert "too large and skipped: 0" in out
    assert ".png 1 files 17 bytes" in out and ".md 1 files 6 bytes" in out
    assert "no member is over 1 MiB" in out
    assert "inventory would stop for: nothing here" in out


def test_size_report_counts_directories_encrypted_and_unsafe_names(tmp_path, capsys):
    pot = {"r/email/": b"", "r/email/secret.eml": msg(1, "locked.example"),
           "r/email/open.eml": msg(2, "open.example"), "../../escape.eml": msg(3, "evil.example"),
           "r/email/big.eml": b"x" * 100, "r/notes.txt": b"hello"}
    root = make_root(tmp_path, pot=pot)
    path = pot_zip(root)
    raw = bytearray(path.read_bytes())
    for sig, off, skip in ((b"PK\x03\x04", 6, 30), (b"PK\x01\x02", 8, 46)):
        start = 0
        while True:
            i = raw.find(sig, start)
            if i < 0:
                break
            if b"secret" in bytes(raw[i + skip:i + skip + 30]):
                raw[i + off] |= 0x01
            start = i + 4
    path.write_bytes(bytes(raw))
    assert run(root, "size-report") == 0
    out = capsys.readouterr().out
    assert "entries 6: directories 1, encrypted 1, unsafe names 1, email-named files 2, other files 1" in out
    assert ".txt 1 files 5 bytes" in out


def test_size_report_reads_only_the_directory_and_writes_nothing(good_root, monkeypatch, capsys):
    def refuse(*_a, **_k):
        raise AssertionError("a member was opened")
    monkeypatch.setattr(zipfile.ZipFile, "open", refuse)
    monkeypatch.setattr(zipfile.ZipFile, "read", refuse)
    monkeypatch.setattr(zipfile.ZipFile, "extract", refuse)
    monkeypatch.setattr(zipfile.ZipFile, "testzip", refuse)
    before = tree(good_root)
    assert run(good_root, "size-report") == 0
    assert tree(good_root) == before
    assert not (good_root / "data" / "raw" / rc.MANIFEST_NAME).exists()
    assert "no message was opened" in capsys.readouterr().out


def test_size_report_works_on_an_archive_that_inventory_refuses_for_size(good_root, monkeypatch, capsys):
    monkeypatch.setattr(rc, "MAX_ZIP_FILE_BYTES", 100)
    assert run(good_root, "inventory") == 2                 # the cap still stops the real run
    assert "larger than the size cap" in capsys.readouterr().err
    assert run(good_root, "size-report") == 0
    assert "inventory would stop for: archive file size" in capsys.readouterr().out


def test_size_report_names_the_limits_that_would_stop_inventory(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rc, "MAX_ZIP_TOTAL_BYTES", 1000)
    monkeypatch.setattr(rc, "MAX_RATIO", 50)
    root = make_root(tmp_path, pot={"r/email/bomb.eml": b"\x00" * (2 * 1024 * 1024),
                                    "r/email/a.eml": msg(1, "a.example") * 20})
    assert run(root, "size-report") == 0
    out = capsys.readouterr().out
    assert "inventory would stop for: declared size of everything inside, compression ratio" in out
    assert "members over the cap: 1" in out and "1 to 5 MiB: 1" in out


def test_size_report_sorts_email_sizes_and_flags_oversize_members(tmp_path, capsys):
    pot = {"r/email/s.eml": b"s" * 10, "r/email/m.eml": b"m" * (100 * 1024),
           "r/email/l.eml": b"l" * (2 * 1024 * 1024), "r/email/xl.eml": b"x" * (10 * 1024 * 1024),
           "r/email/huge.eml": b"h" * (26 * 1024 * 1024), "r/email/empty.eml": b""}
    root = make_root(tmp_path, pot=pot)
    assert run(root, "size-report") == 0
    out = capsys.readouterr().out
    assert ("under 64 KiB: 2; 64 KiB to 1 MiB: 1; 1 to 5 MiB: 1; 5 to 25 MiB: 1; over 25 MiB: 1") in out
    assert f"largest {26 * 1024 * 1024} bytes; empty 1" in out
    assert "the inventory would read: 4 " in out and "too large and skipped: 1" in out


# The real Phishing Pot zip, measured by `size-report` on 2027-01-02 (numbers only, no content).
MEASURED_ZIP_FILE = 1_356_662_193
MEASURED_ZIP_DECLARED = 2_062_282_435
MEASURED_ZIP_READ = 1_999_656_088


def test_zip_limits_fit_the_measured_download_and_stay_bounded():
    assert MEASURED_ZIP_FILE < rc.MAX_ZIP_FILE_BYTES <= 2 * MEASURED_ZIP_FILE
    assert MEASURED_ZIP_DECLARED < rc.MAX_ZIP_TOTAL_BYTES <= 2 * MEASURED_ZIP_DECLARED
    assert MEASURED_ZIP_READ < rc.MAX_ZIP_TOTAL_BYTES
    assert rc.MAX_ZIP_FILE_BYTES < rc.MAX_ZIP_TOTAL_BYTES                # the zip cannot be bigger than its cap
    assert rc.MAX_RATIO == 1000 and rc.MAX_MEMBER_BYTES == 25 * 1024 * 1024   # the bomb guards did not loosen


def test_ham_archives_keep_their_own_tight_limits(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rc, "MAX_ARCHIVE_FILE_BYTES", 100)
    assert run(make_root(tmp_path / "a"), "inventory") == 2
    assert "data/raw/spamassassin_ham" in capsys.readouterr().err          # the zip is not what stopped it
    monkeypatch.setattr(rc, "MAX_ARCHIVE_FILE_BYTES", 1024 ** 3)
    monkeypatch.setattr(rc, "MAX_ZIP_TOTAL_BYTES", 10 ** 12)                # a loose zip limit must not loosen the ham cap
    monkeypatch.setattr(rc, "MAX_TOTAL_BYTES", 1_000_000)
    root = make_root(tmp_path / "b")
    write_tar_bz2(root / "data" / "raw" / "spamassassin_ham" / "20030228_easy_ham.tar.bz2",
                  {"easy_ham/notamessage": b"\x00" * 3_000_000})
    assert run(root, "inventory") == 2
    assert "size cap" in capsys.readouterr().err


def test_zip_read_cap_uses_the_zip_limit_not_the_ham_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(rc, "MAX_TOTAL_BYTES", 10)                          # would stop the zip if it were still used
    root = make_root(tmp_path, pot={"r/email/a.eml": msg(1, "a.example") * 20})
    rc._scan_zip(pot_zip(root), rc._accept_phishing_pot, rc._new_stats(), [])   # no refusal
    monkeypatch.setattr(rc, "MAX_ZIP_TOTAL_BYTES", 10)
    with pytest.raises(rc.Refused):
        rc._scan_zip(pot_zip(root), rc._accept_phishing_pot, rc._new_stats(), [])


def test_size_report_size_boundaries_match_what_inventory_reads(tmp_path, monkeypatch, capsys):
    assert rc._size_bucket(64 * 1024) == "under 64 KiB" and rc._size_bucket(64 * 1024 + 1) == "64 KiB to 1 MiB"
    assert rc._size_bucket(25 * 1024 * 1024) == "5 to 25 MiB"
    assert rc._size_bucket(25 * 1024 * 1024 + 1) == "over 25 MiB"
    assert rc.SIZE_BUCKETS[-1][1] == rc.MAX_MEMBER_BYTES                 # the last bucket is the per-message cap
    monkeypatch.setattr(rc, "MAX_MEMBER_BYTES", 100)
    pot = {"r/email/at_cap.eml": b"a" * 100, "r/email/over_cap.eml": b"b" * 101}
    assert run(make_root(tmp_path, pot=pot), "size-report") == 0
    out = capsys.readouterr().out
    assert "the inventory would read: 1 (100 bytes" in out and "too large and skipped: 1" in out


def test_size_report_refuses_what_inventory_refuses_except_size(tmp_path, capsys):
    assert run(make_root(tmp_path / "a", gitignore="*.pyc\n"), "size-report") == 2
    root = make_root(tmp_path / "b")
    write_zip(root / "data" / "raw" / "phishing_pot" / "second.zip", {"r/email/a.eml": msg(1, "a.example")})
    assert run(root, "size-report") == 2                       # two zips
    root = make_root(tmp_path / "c")
    pot_zip(root).unlink()
    assert run(root, "size-report") == 2                       # no zip
    root = make_root(tmp_path / "d")
    (root / "data" / "raw" / "phishing_pot" / "stray.bin").write_bytes(b"x")
    assert run(root, "size-report") == 2                       # a stray file
    root = make_root(tmp_path / "e")
    pot_zip(root).write_bytes(b"this is not a zip")
    capsys.readouterr()
    assert run(root, "size-report") == 2
    assert "could not be read" in capsys.readouterr().err


def test_size_report_too_many_entries_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(rc, "MAX_MEMBERS", 5)
    assert run(make_root(tmp_path), "size-report") == 2


def test_size_report_never_prints_names_contents_or_unlisted_file_types(tmp_path, capsys):
    pot = {"canarymember/email/a.eml": msg(1, "canarydomain.example", 2024, "CANARYSUBJECT"),
           "../../canaryescape.eml": msg(2, "canaryother.example"),
           "canarydir/canary.canary": b"x" * 50, "canarydir/canary.zzz": b"y" * 30,
           "canarydir/.canary": b"z", "canarydir/canaryfile": b"w"}
    root = make_root(tmp_path, pot=pot)
    assert run(root, "size-report") == 0
    captured = capsys.readouterr()
    text = (captured.out + captured.err).lower()
    assert "canary" not in text and "@" not in text
    assert "(other) 2 files 80 bytes" in text and "(none) 2 files 2 bytes" in text


def test_size_report_runs_under_isolated_mode_as_the_user_will(good_root):
    done = subprocess.run([sys.executable, "-I", str(SCRIPT), "size-report", "--root", str(good_root)],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.startswith("Tier B size report")


# ---------------------------------------------------------------- output and code hygiene

def test_output_never_contains_message_content_or_member_names(tmp_path, capsys):
    pot = {"canarymember/email/a.eml": msg(1, "canarydomain.example", 2024, "CANARYSUBJECT"),
           "../../canaryescape.eml": msg(2, "canaryother.example")}
    root = make_root(tmp_path, pot=pot)
    for args in (("inventory",), ("freeze", "--confirm"), ("verify",)):
        run(root, *args)
    captured = capsys.readouterr()
    text = (captured.out + captured.err).lower()
    assert "canary" not in text
    manifest = (root / "data" / "raw" / rc.MANIFEST_NAME).read_text(encoding="utf-8").lower()
    assert "canary" not in manifest and "@" not in manifest


def test_script_source_has_no_way_to_extract_run_or_reach_the_network():
    src = SCRIPT.read_text(encoding="utf-8")
    code = "\n".join(line for line in src.splitlines() if not line.lstrip().startswith("#"))
    tree_ = ast.parse(src)
    imported = set()
    for node in ast.walk(tree_):
        if isinstance(node, ast.Import):
            imported |= {n.name.split(".")[0] for n in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    allowed = {"__future__", "argparse", "bz2", "hashlib", "json", "re", "sys", "tarfile", "zipfile",
               "collections", "email", "pathlib"}
    assert imported <= allowed, imported - allowed
    for banned in ("subprocess", "socket", "urllib", "http", "requests", "webbrowser", "ctypes", "pickle",
                   "marshal", "shutil", "os.system", "os.popen", "importlib", "eval(", "exec(",
                   "extractall", ".extract(", "write_text", "write_bytes", "__import__", "src.dataset",
                   "labels_v", "split_v"):
        assert banned not in code, banned
    opens = re.findall(r"open\([^)]*\)", code)
    modes = [m for m in opens if re.search(r"""['"][wax]\+?b?['"]""", m)]
    assert len(modes) == 1 and '"x"' in modes[0]          # the single, exclusive-create manifest write


def test_script_limits_are_the_documented_ones():
    assert rc.MAX_MEMBER_BYTES == 25 * 1024 * 1024 and rc.MAX_TOTAL_BYTES == 1024 ** 3
    assert rc.MAX_ARCHIVE_FILE_BYTES == 1024 ** 3                       # the ham (tar.bz2) files keep 1 GiB
    assert rc.MAX_ZIP_FILE_BYTES == 2 * 1024 ** 3 and rc.MAX_ZIP_TOTAL_BYTES == 3 * 1024 ** 3
    assert rc.MAX_MEMBERS == 100_000 and rc.MAX_RATIO == 1000
    assert set(rc.SOURCES) == {"phishing_pot", "spamassassin_ham"}
    assert rc.SOURCES["phishing_pot"]["label"] == "malicious" and rc.SOURCES["spamassassin_ham"]["label"] == "benign"
