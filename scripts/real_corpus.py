#!/usr/bin/env python3
"""Read-only ingest of public real-mail archives (Phase 2c, Tier B).

What it does: reads two kinds of downloaded archive, counts what is inside,
removes exact duplicates, splits the messages into a dev half and a test half
by sender domain, and freezes the test half by hash.

What it never does:
  - extract, unpack, open, render or run anything. Archive members are read as
    plain bytes in memory and only hashed and header-parsed;
  - use the network, start another program, or import anything outside the
    Python standard library;
  - print message text, subjects, senders, recipients, URLs, addresses or
    member names. Output is counts, sizes, archive hashes and years only;
  - write anywhere except one new file, data/raw/manifest_real_v1.json, and only
    with the `freeze` command. It will not overwrite an existing manifest.

Expected folders (both git-ignored; the script refuses to run if .gitignore
does not ignore data/raw/):
  data/raw/phishing_pot/        exactly one .zip (the repository download)
  data/raw/spamassassin_ham/    the three files 20030228_easy_ham.tar.bz2,
                                20030228_easy_ham_2.tar.bz2 and
                                20030228_hard_ham.tar.bz2
Any other file in those folders (except .txt notes) makes the script stop.

Commands (run with `python -I`, which ignores user site-packages and the
current directory):
  python -I scripts/real_corpus.py inventory     dry run, writes nothing
  python -I scripts/real_corpus.py freeze --confirm
  python -I scripts/real_corpus.py verify

Labels are by SOURCE: every Phishing Pot message counts as malicious and every
SpamAssassin ham message as benign. Nobody checked each message. Phishing Pot
may contain some ordinary spam, and the two sources come from different years,
so a result on this data is a screen against the source and era shortcut, not
proof of accuracy.

The manifest holds one hash per message, so it stays local (policy: no hashes of
individual messages are published). Only its aggregate test digest may go in
documents.

Standard library only.
"""
from __future__ import annotations

import argparse
import bz2
import hashlib
import json
import re
import sys
import tarfile
import zipfile
from collections import Counter
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr, parsedate_tz
from pathlib import Path

MANIFEST_ID = "real_v1"
MANIFEST_NAME = "manifest_real_v1.json"
SALT = "real_v1:"

# Safety limits. The script stops (it does not skip) when an archive breaks them.
MAX_MEMBER_BYTES = 25 * 1024 * 1024       # one message
MAX_TOTAL_BYTES = 1024 ** 3               # everything read from one archive
MAX_MEMBERS = 100_000                     # entries in one archive
MAX_ARCHIVE_FILE_BYTES = 1024 ** 3        # the downloaded file itself
MAX_RATIO = 1000                          # declared size / stored size, members over 1 MiB
HEADER_BYTES = 65536                      # how much of a message is header-parsed

SPAMASSASSIN_NAME = re.compile(r"^20030228_(easy_ham|easy_ham_2|hard_ham)\.tar\.bz2$")
SPAMASSASSIN_MEMBER = re.compile(r"^\d{3,6}\.([0-9a-f]{32})$")
README_COUNTS = {"easy_ham": 2500, "easy_ham_2": 1400, "hard_ham": 250}  # from the corpus readme
CORE_HEADERS = {"from", "to", "date", "subject", "received", "message-id",
                "return-path", "delivered-to", "mime-version", "content-type"}

SOURCES = {
    "phishing_pot": {"label": "malicious"},
    "spamassassin_ham": {"label": "benign"},
}
SKIP_REASONS = ("directory", "not_regular", "unsafe_name", "name_not_accepted", "encrypted",
                "empty", "too_large", "not_an_email")


class Refused(Exception):
    """The archive or folder broke a safety rule. Nothing is read further."""


# ---------------------------------------------------------------- helpers

def _safe_name(name: str) -> bool:
    n = name.replace("\\", "/")
    if not n or len(n) > 300 or "\x00" in n:
        return False
    if n.startswith("/") or re.match(r"^[A-Za-z]:", n):
        return False
    return ".." not in n.split("/")


def _accept_phishing_pot(name: str) -> bool:
    parts = name.replace("\\", "/").lower().split("/")
    return parts[-1].endswith(".eml") and "email" in parts[:-1]


def _accept_spamassassin(name: str) -> bool:
    return bool(SPAMASSASSIN_MEMBER.match(name.replace("\\", "/").split("/")[-1]))


def _parse_head(data: bytes):
    """Return (sender_domain, year) if the bytes look like an email, else None."""
    try:
        msg = BytesParser(policy=policy.compat32).parsebytes(data[:HEADER_BYTES], headersonly=True)
        names = {str(k).lower() for k in msg.keys()}
    except Exception:
        return None
    if len(names & CORE_HEADERS) < 3 or not ({"from", "received"} & names):
        return None
    domain = ""
    raw_from = msg.get("from")
    if raw_from is not None:
        addr = parseaddr(str(raw_from))[1]
        if "@" in addr:
            domain = addr.rsplit("@", 1)[1].strip().strip(">").lower()[:253]
    year = None
    raw_date = msg.get("date")
    if raw_date is not None:
        try:
            parsed = parsedate_tz(str(raw_date))
            year = parsed[0] if parsed else None
        except Exception:
            year = None
    if year is not None and not (1990 <= year <= 2100):
        year = None
    return domain, year


class _Capped:
    """Wrap a stream and stop when more than `limit` bytes have come out of it."""

    def __init__(self, raw, limit):
        self.raw, self.limit, self.n = raw, limit, 0

    def read(self, size=-1):
        data = self.raw.read(size)
        self.n += len(data)
        if self.n > self.limit:
            raise Refused("archive expands beyond the size cap")
        return data


def _file_sha256(path: Path):
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            h.update(chunk)
    return size, h.hexdigest()


# ---------------------------------------------------------------- scanning

def _consider(name, is_dir, is_reg, declared, read, accept, stats, records, archive, md5_from_name):
    stats["seen"] += 1
    if stats["seen"] > MAX_MEMBERS:
        raise Refused("archive has too many entries")
    if is_dir:
        stats["directory"] += 1
        return
    if not is_reg:
        stats["not_regular"] += 1
        return
    if not _safe_name(name):
        stats["unsafe_name"] += 1
        return
    if not accept(name):
        stats["name_not_accepted"] += 1
        return
    if declared == 0:
        stats["empty"] += 1
        return
    if declared > MAX_MEMBER_BYTES:
        stats["too_large"] += 1
        return
    data = read()
    if len(data) > MAX_MEMBER_BYTES:
        raise Refused("a member is larger than it declared")
    stats["bytes_read"] += len(data)
    if stats["bytes_read"] > MAX_TOTAL_BYTES:
        raise Refused("archive expands beyond the size cap")
    parsed = _parse_head(data)
    if parsed is None:
        stats["not_an_email"] += 1
        return
    domain, year = parsed
    sha = hashlib.sha256(data).hexdigest()
    if md5_from_name:
        stats["md5_checked"] += 1
        m = SPAMASSASSIN_MEMBER.match(name.replace("\\", "/").split("/")[-1])
        if hashlib.md5(data, usedforsecurity=False).hexdigest() == m.group(1):
            stats["md5_matched"] += 1
    records.append({"sha": sha, "domain": domain, "year": year, "archive": archive})
    stats["accepted"] += 1


def _scan_zip(path: Path, accept, stats, records):
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_MEMBERS:
                raise Refused("archive has too many entries")
            if sum(i.file_size for i in infos) > MAX_TOTAL_BYTES:
                raise Refused("archive declares more than the size cap")
            for info in infos:
                if info.file_size > 1024 * 1024 and (
                        info.compress_size == 0 or info.file_size / info.compress_size > MAX_RATIO):
                    raise Refused("archive has an extreme compression ratio")
            for info in infos:
                if info.flag_bits & 0x1:
                    stats["seen"] += 1
                    stats["encrypted"] += 1
                    continue

                def read(info=info):
                    with zf.open(info) as fh:
                        return fh.read(MAX_MEMBER_BYTES + 1)

                _consider(info.filename, info.is_dir(), not info.is_dir(), info.file_size,
                          read, accept, stats, records, path.name, False)
    except Refused:
        raise
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, EOFError, ValueError):
        raise Refused("archive could not be read") from None


def _scan_tar_bz2(path: Path, accept, stats, records):
    try:
        with bz2.open(path, "rb") as raw:
            capped = _Capped(raw, MAX_TOTAL_BYTES)
            with tarfile.open(fileobj=capped, mode="r|") as tf:
                for m in tf:
                    def read(m=m):
                        fh = tf.extractfile(m)  # reads this member into memory only
                        return fh.read(MAX_MEMBER_BYTES + 1) if fh is not None else b""

                    _consider(m.name, m.isdir(), m.isreg(), m.size,
                              read, accept, stats, records, path.name, True)
    except Refused:
        raise
    except (tarfile.TarError, OSError, EOFError, ValueError):
        raise Refused("archive could not be read") from None


def _new_stats():
    s = Counter()
    for key in ("seen", "accepted", "bytes_read", "md5_checked", "md5_matched") + SKIP_REASONS:
        s[key] += 0
    return s


def _check_gitignore(root: Path):
    try:
        lines = (root / ".gitignore").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        raise Refused(".gitignore is missing, so data/raw/ is not known to be ignored") from None
    if "data/raw/" not in {ln.strip() for ln in lines}:
        raise Refused(".gitignore does not ignore data/raw/")


def _source_files(root: Path, source: str):
    folder = root / "data" / "raw" / source
    if folder.is_symlink() or not folder.is_dir():
        raise Refused(f"folder data/raw/{source} is missing or is a link")
    files = []
    for p in sorted(folder.iterdir(), key=lambda q: q.name):
        if p.is_symlink() or not p.is_file():
            raise Refused(f"data/raw/{source} holds something that is not a plain file")
        if p.suffix.lower() == ".txt":
            continue
        if p.stat().st_size > MAX_ARCHIVE_FILE_BYTES:
            raise Refused(f"an archive in data/raw/{source} is larger than the size cap")
        files.append(p)
    if source == "phishing_pot":
        if len(files) != 1 or files[0].suffix.lower() != ".zip":
            raise Refused("data/raw/phishing_pot must hold exactly one .zip file (and optional .txt notes)")
    else:
        names = sorted(p.name for p in files)
        if len(names) != 3 or not all(SPAMASSASSIN_NAME.match(n) for n in names) \
                or len({SPAMASSASSIN_NAME.match(n).group(1) for n in names}) != 3:
            raise Refused("data/raw/spamassassin_ham must hold exactly 20030228_easy_ham.tar.bz2, "
                          "20030228_easy_ham_2.tar.bz2 and 20030228_hard_ham.tar.bz2")
    return files


# ---------------------------------------------------------------- build

def assign_splits(items):
    """items: dicts with 'sha' and 'group'. Whole groups go to one side; balanced by size."""
    groups = {}
    for it in items:
        groups.setdefault(it["group"], []).append(it)
    counts = {"dev": 0, "test": 0}
    for gid, members in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        side = "dev" if counts["dev"] <= counts["test"] else "test"
        counts[side] += len(members)
        for it in members:
            it["split"] = side
    return groups


def build(root: Path):
    _check_gitignore(root)
    archives, per_source, all_entries = [], {}, []
    for source, spec in SOURCES.items():
        recs, src_stats = [], _new_stats()
        for path in _source_files(root, source):
            stats = _new_stats()
            size, digest = _file_sha256(path)
            if source == "phishing_pot":
                _scan_zip(path, _accept_phishing_pot, stats, recs)
            else:
                _scan_tar_bz2(path, _accept_spamassassin, stats, recs)
            group_name = SPAMASSASSIN_NAME.match(path.name).group(1) if source == "spamassassin_ham" else ""
            archives.append({"source": source, "name": path.name, "bytes": size, "sha256": digest,
                             "group": group_name, "stats": dict(stats)})
            src_stats.update(stats)
        per_source[source] = {"stats": src_stats, "records": recs, "label": spec["label"]}

    # exact duplicates inside a source, and identical bytes under both labels
    unique = {}
    for source, info in per_source.items():
        seen, dups = {}, 0
        for r in info["records"]:
            if r["sha"] in seen:
                dups += 1
            else:
                seen[r["sha"]] = r
        unique[source] = seen
        info["duplicates"] = dups
    conflict = set(unique["phishing_pot"]) & set(unique["spamassassin_ham"])
    for source, seen in unique.items():
        per_source[source]["label_conflicts"] = len(conflict)
        for sha in conflict:
            seen.pop(sha, None)

    report_sources = {}
    for source, seen in unique.items():
        items = []
        for sha, r in seen.items():
            key = r["domain"] if r["domain"] else "nofrom|" + sha
            gid = hashlib.sha256((SALT + source + "|" + key).encode("utf-8")).hexdigest()[:16]
            items.append({"sha256": sha, "source": source, "group": gid, "year": r["year"]})
        groups = assign_splits(items)
        all_entries.extend(items)
        sizes = sorted((len(v) for v in groups.values()), reverse=True)
        years = Counter("unknown" if it["year"] is None else str(it["year"]) for it in items)
        split_counts = Counter(it["split"] for it in items)
        report_sources[source] = {
            "label": per_source[source]["label"],
            "accepted_before_dedupe": per_source[source]["stats"]["accepted"],
            "duplicates_removed": per_source[source]["duplicates"],
            "label_conflicts_removed": per_source[source]["label_conflicts"],
            "unique_messages": len(items),
            "dev": split_counts["dev"], "test": split_counts["test"],
            "groups": len(groups), "largest_groups": sizes[:5],
            "years": dict(sorted(years.items())),
        }
    entries = sorted(({"sha256": e["sha256"], "source": e["source"], "split": e["split"],
                       "group": e["group"]} for e in all_entries), key=lambda e: e["sha256"])
    test_shas = sorted(e["sha256"] for e in entries if e["split"] == "test")
    digest = hashlib.sha256(("\n".join(test_shas) + "\n").encode("ascii")).hexdigest()
    return {"manifest_id": MANIFEST_ID, "archives": archives, "sources": report_sources,
            "entries": entries, "test_digest": digest, "test_count": len(test_shas)}


# ---------------------------------------------------------------- output

def render(result) -> str:
    out = ["Tier B inventory: offline and read-only. Nothing was extracted, opened or written.",
           "Output holds counts and archive hashes only."]
    for a in result["archives"]:
        s = a["stats"]
        skipped = ", ".join(f"{k}={s[k]}" for k in SKIP_REASONS if s.get(k))
        line = [f"[{a['source']}] {a['name']}: {a['bytes']} bytes, sha256 {a['sha256']}",
                f"    entries seen {s['seen']}; accepted as email {s['accepted']}; skipped: {skipped or 'none'}"]
        if a["group"]:
            line.append(f"    corpus readme says {README_COUNTS[a['group']]} messages for {a['group']} (information, not a gate)")
        if s.get("md5_checked"):
            line.append(f"    filename checksum matched content for {s['md5_matched']} of {s['md5_checked']} messages (information)")
        out.extend(line)
    for source, r in result["sources"].items():
        out.append(f"[{source}] label by source: {r['label']}")
        out.append(f"    accepted {r['accepted_before_dedupe']}; exact duplicates removed {r['duplicates_removed']}; "
                   f"label conflicts removed {r['label_conflicts_removed']}; unique {r['unique_messages']}")
        out.append(f"    split by sender domain: dev {r['dev']}, test {r['test']}; "
                   f"{r['groups']} groups; largest group sizes {r['largest_groups']}")
        out.append("    message years: " + ", ".join(f"{k}:{v}" for k, v in r["years"].items()))
    out.append(f"test half: {result['test_count']} messages; digest {result['test_digest']}")
    return "\n".join(out)


def _manifest_path(root: Path) -> Path:
    return root / "data" / "raw" / MANIFEST_NAME


def _manifest_json(result) -> str:
    doc = {
        "manifest_id": result["manifest_id"], "schema": 1, "label_basis": "source",
        "group_by": "sender_domain", "salt": SALT,
        "archives": [{k: a[k] for k in ("source", "name", "bytes", "sha256")} for a in result["archives"]],
        "counts": {s: {k: r[k] for k in ("unique_messages", "dev", "test")} for s, r in result["sources"].items()},
        "test_digest": result["test_digest"], "entries": result["entries"],
    }
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


def cmd_freeze(root: Path) -> str:
    path = _manifest_path(root)
    if path.exists():
        raise FileExistsError
    result = build(root)
    with open(path, "x", encoding="utf-8", newline="\n") as fh:  # refuses to overwrite
        fh.write(_manifest_json(result))
    return render(result) + f"\nfrozen: wrote data/raw/{MANIFEST_NAME} (local only, never commit it)"


def cmd_verify(root: Path) -> str:
    path = _manifest_path(root)
    try:
        saved = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise Refused(f"cannot read data/raw/{MANIFEST_NAME}") from None
    result = build(root)
    now = json.loads(_manifest_json(result))
    for key in ("archives", "counts", "test_digest", "entries"):
        if saved.get(key) != now[key]:
            raise Refused(f"verification failed: {key} differs from the frozen manifest")
    return f"ok: {len(saved['entries'])} messages, test digest {saved['test_digest']}"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Read-only ingest of public real-mail archives (Tier B).")
    ap.add_argument("command", choices=("inventory", "freeze", "verify"))
    ap.add_argument("--confirm", action="store_true", help="required for freeze")
    ap.add_argument("--root", default=None, help="project folder (default: the folder above scripts/)")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent
    try:
        if args.command == "inventory":
            text = render(build(root))
        elif args.command == "freeze":
            if not args.confirm:
                raise Refused("freeze needs --confirm after you have read the inventory")
            text = cmd_freeze(root)
        else:
            text = cmd_verify(root)
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except FileExistsError:
        print(f"refused: data/raw/{MANIFEST_NAME} already exists; a changed test set needs a new manifest id",
              file=sys.stderr)
        return 2
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
