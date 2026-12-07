"""Preserve Windows SQLite migration checksums without changing SQL semantics.

Only the 75 pinned upstream SQL migration files are converted from LF to CRLF.
No database, migration record, Rust source, credential or application setting is
read or changed. The manifest is public build-input evidence.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

UPSTREAM = "740e5af33c71225640e0c1c1555c514c2c93ab74"
COUNTS = {"migrations": 59, "goals_migrations": 2, "logs_migrations": 2,
          "memory_migrations": 2, "queue_migrations": 2, "thread_history_migrations": 8}

def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

def prepare(root, entries):
    require(len(entries) == sum(COUNTS.values()), "unexpected_migration_count")
    paths = {e["path"] for e in entries}
    require(len(paths) == len(entries), "duplicate_source_path")
    plan = []
    for directory, count in COUNTS.items():
        base = root / "codex-rs" / "state" / directory
        require(not base.is_symlink() and base.is_dir(), "invalid_migration_directory")
        actual = list(base.iterdir())
        require(len(actual) == count and all(p.is_file() and not p.is_symlink() for p in actual),
                "unexpected_migration_members")
        require({p.relative_to(root).as_posix() for p in actual} ==
                {p for p in paths if p.startswith(f"codex-rs/state/{directory}/")}, "migration_path_set")
    for entry in sorted(entries, key=lambda e: e["path"]):
        relative = entry["path"]
        path = root / relative
        require(re.fullmatch(r"codex-rs/state/[a-z_]+/[0-9]{4}_[a-z0-9_]+\.sql", relative),
                "unexpected_source_name")
        require(not path.is_symlink() and path.is_file(), "invalid_source")
        for parent in (path, *path.parents):
            require(not getattr(parent.lstat(), "st_file_attributes", 0) & 0x400,
                    "reparse_source_refused")
            if parent == root:
                break
        with path.open("rb") as f:
            before = f.read(1024 * 1024 + 1)
        require(0 < len(before) <= 1024 * 1024 and b"\r" not in before and
                not before.startswith(b"\xef\xbb\xbf"), "canonical_lf_source_required")
        before.decode("utf-8")
        blob = hashlib.sha1(b"blob " + str(len(before)).encode() + b"\0" + before).hexdigest()
        require(blob == entry["blob_sha"], "pinned_git_blob_mismatch")
        after = before.replace(b"\n", b"\r\n")
        require(after.replace(b"\r\n", b"\n") == before, "non_line_ending_change")
        plan.append((path, before, after, {"path": relative, "git_blob_sha": blob,
                    "lf_bytes": len(before), "crlf_bytes": len(after),
                    "lf_sha256": hashlib.sha256(before).hexdigest(),
                    "crlf_sha256": hashlib.sha256(after).hexdigest(),
                    "lf_sha384": hashlib.sha384(before).hexdigest(),
                    "crlf_sha384": hashlib.sha384(after).hexdigest()}))
    require(sum(len(x[1]) for x in plan) <= 5 * 1024 * 1024, "source_total_bound")
    return plan

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    root = Path(args.root).resolve(strict=True)
    output = Path(args.output)
    require(not output.exists(), "fresh_manifest_required")
    require(git(root, "rev-parse", "HEAD").decode().strip() == UPSTREAM, "wrong_upstream")
    bases = [f"codex-rs/state/{name}" for name in COUNTS]
    raw = git(root, "ls-tree", "-rz", "HEAD", "--", *bases)
    require(len(raw) <= 128 * 1024, "tree_listing_bound")
    entries = []
    for item in raw.split(b"\0"):
        if not item:
            continue
        metadata, relative = item.decode().split("\t", 1)
        mode, kind, digest = metadata.split()
        require(mode == "100644" and kind == "blob", "nonregular_source_entry")
        entries.append({"path": relative, "blob_sha": digest})
    plan = prepare(root, entries)
    for path, before, after, _ in plan:
        require(path.read_bytes() == before, "source_changed_before_write")
        with path.open("wb") as f:
            f.write(after)
        require(path.read_bytes() == after, "conversion_readback_failed")
    result = {"status": "WINDOWS_SQL_MIGRATION_BYTES_NORMALIZED", "upstream_commit": UPSTREAM,
              "file_count": len(plan), "families": COUNTS, "conversion": "LF_TO_CRLF_ONLY",
              "database_or_migration_record_modified": False, "files": [x[3] for x in plan]}
    with output.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print("WINDOWS_SQL_MIGRATION_BYTES_NORMALIZED files=75 database_changes=0")

if __name__ == "__main__":
    main()
