"""Verify and split one existing public GitHub build artifact; never execute it."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

ARCHIVE_BYTES = 886680203
ARCHIVE_SHA256 = "c7895ed3d12d867f2d5cb7c1be5237fd7ee5582cbf07ee45def68ec58dcb1ea8"
SOURCE_RUN = 47897726534
SOURCE_ARTIFACT = 16105612133
SOURCE_COMMIT = "c762b455c21aee1cc13bf32f883a0ee16ef6c5e5"
CHUNK_BYTES = 250 * 1024**2

def require(value, code):
    if not value:
        raise RuntimeError(code)

def bound_zip_metadata(stream):
    """Bound allocation-driving directory metadata before ZipFile parses it."""
    size = os.fstat(stream.fileno()).st_size
    require(size == ARCHIVE_BYTES and size >= 22, "stored_archive_size")
    tail_size = min(size, 65557)
    stream.seek(size - tail_size); tail = stream.read(tail_size)
    at = tail.rfind(b"PK\x05\x06")
    require(at >= 0 and at + 22 <= len(tail), "zip_end_record_missing")
    _, disk, directory_disk, disk_entries, entries, cd_size, cd_offset, comment = \
        struct.unpack("<4s4H2LH", tail[at:at + 22])
    require(at + 22 + comment == len(tail) and disk == 0 and directory_disk == 0,
            "zip_end_or_multidisk_refused")
    end_offset = size - tail_size + at
    directory_end_bound = end_offset
    locator = b""
    if end_offset >= 20:
        stream.seek(end_offset - 20); locator = stream.read(20)
    if locator.startswith(b"PK\x06\x07"):
        _, locator_disk, record_offset, disks = struct.unpack("<4sLQL", locator)
        require(locator_disk == 0 and disks == 1 and record_offset + 56 <= end_offset - 20,
                "zip64_locator_refused")
        stream.seek(record_offset); record = stream.read(56)
        require(len(record) == 56, "zip64_record_truncated")
        signature, record_size, _, _, d1, d2, e1, e2, s64, o64 = struct.unpack("<4sQ2H2L4Q", record)
        require(signature == b"PK\x06\x06" and record_size == 44 and
                record_offset + 12 + record_size == end_offset - 20 and d1 == 0 and d2 == 0 and
                e1 == e2 and disk_entries in (65535, e1) and entries in (65535, e2) and
                cd_size in (4294967295, s64) and cd_offset in (4294967295, o64),
                "zip64_record_refused")
        entries, cd_size, cd_offset = e2, s64, o64
        directory_end_bound = record_offset
    else:
        require(disk_entries == entries and entries != 65535 and
                cd_size != 4294967295 and cd_offset != 4294967295, "zip64_locator_missing")
    require(1 <= entries <= 256 and 0 < cd_size <= 1024**2 and
            0 <= cd_offset and cd_offset + cd_size == directory_end_bound,
            "zip_directory_allocation_bound")
    stream.seek(0)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None

def main():
    require(ARCHIVE_BYTES > 0 and SOURCE_ARTIFACT > 0 and len(ARCHIVE_SHA256) == 64, "completed_artifact_pins_required")
    require(os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            os.environ.get("GITHUB_REPOSITORY") == "dmsbhvd1-max/codex-windows-repair" and
            os.environ.get("GITHUB_REF") == "refs/heads/recovery-20261207" and
            len(sys.argv) == 2, "wrong_disposable_run")
    root = Path(sys.argv[1])
    require(not root.exists() and root.parent.resolve() == Path(os.environ["RUNNER_TEMP"]).resolve(),
            "fresh_runner_directory_required")
    token = os.environ["GH_TOKEN"]
    require(bool(token), "missing_artifact_read_token")
    root.mkdir(); (root / "metadata").mkdir(); (root / "unpacked").mkdir()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    api = "https://api.github.com/repos/dmsbhvd1-max/codex-windows-repair/actions/artifacts/" + str(SOURCE_ARTIFACT)
    headers = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "verified-artifact-transfer"}
    with opener.open(urllib.request.Request(api, headers=headers), timeout=30) as response:
        data = response.read(65537)
        require(response.status == 200 and len(data) <= 65536, "metadata_read_failed")
    meta = json.loads(data)
    require(meta["id"] == SOURCE_ARTIFACT and meta["name"] == "windows-capture-repair-47897726534-1" and
            meta["size_in_bytes"] == ARCHIVE_BYTES and meta["digest"] == "sha256:" + ARCHIVE_SHA256 and
            meta["expired"] is False and meta["workflow_run"]["id"] == SOURCE_RUN and
            meta["workflow_run"]["head_sha"] == SOURCE_COMMIT, "source_artifact_identity_changed")
    try:
        response = opener.open(urllib.request.Request(api + "/zip", headers=headers), timeout=30)
    except urllib.error.HTTPError as error:
        try:
            require(error.code == 302, "artifact_redirect_required")
            download_url = error.headers.get("Location")
        finally:
            error.close()
    else:
        response.close()
        raise RuntimeError("artifact_redirect_required")
    parsed = urllib.parse.urlsplit(download_url)
    require(parsed.scheme == "https" and parsed.hostname and
            parsed.hostname.endswith(".blob.core.windows.net") and
            not parsed.username and not parsed.password and parsed.port in (None, 443),
            "artifact_storage_origin_refused")
    # The API token is deliberately not sent to the storage endpoint.
    archive_path = root / "original.zip"
    deadline = time.monotonic() + 600
    digest = hashlib.sha256(); remaining = ARCHIVE_BYTES
    with opener.open(urllib.request.Request(download_url, headers={"Accept-Encoding": "identity"}),
                     timeout=30) as response, archive_path.open("xb") as output:
        require(response.status == 200, "archive_response_failed")
        while remaining:
            require(time.monotonic() < deadline, "archive_download_deadline")
            block = response.read(min(1024**2, remaining))
            require(bool(block), "archive_truncated")
            output.write(block); digest.update(block); remaining -= len(block)
        require(not response.read(1), "archive_oversize")
        output.flush(); os.fsync(output.fileno())
    require(digest.hexdigest() == ARCHIVE_SHA256, "archive_digest_mismatch")
    with archive_path.open("rb") as source:
        persisted = hashlib.file_digest(source, "sha256").hexdigest()
        require(persisted == ARCHIVE_SHA256, "archive_disk_readback_mismatch")
        bound_zip_metadata(source)
        with zipfile.ZipFile(source) as archive:
            members = archive.infolist()
            require(len(members) <= 64 and len({m.filename for m in members}) == len(members),
                    "archive_members_refused")
            require(sum(m.file_size for m in members) <= 8 * 1024**3, "uncompressed_archive_bound")
            for member in members:
                parts = member.filename.split("/")
                require(not member.is_dir() and member.file_size <= 4 * 1024**3 and
                        len(parts) <= 2 and all(part and part not in (".", "..") for part in parts) and
                        not any(c in member.filename for c in ("\\", ":", "\0")) and
                        (len(parts) == 1 or parts[0] == "binaries"), "unsafe_archive_member")
                target = root / "unpacked" / member.filename
                target.parent.mkdir(exist_ok=True)
                remaining = member.file_size
                with archive.open(member) as input_stream, target.open("xb") as output:
                    while remaining:
                        block = input_stream.read(min(1024**2, remaining))
                        require(bool(block), "member_truncated")
                        output.write(block); remaining -= len(block)
                    require(not input_stream.read(1), "member_oversize")
    receipt_path = root / "unpacked" / "build-receipt.json"
    require(receipt_path.stat().st_size <= 65536, "build_receipt_bound")
    receipt_bytes = receipt_path.read_bytes(); build = json.loads(receipt_bytes)
    require(build["status"] == "BUILT_WITH_RETAINED_HELPER_TESTS" and
            build["input_commit"] == SOURCE_COMMIT and
            build["upstream_commit"] == "740e5af33c71225640e0c1c1555c514c2c93ab74" and
            build["patch_sha256"] == "3ac741b73cd7740708f69d8ca56aa4d15e32f100950c6752a99c6e9c954dfdcf" and
            build["helper_build_receipt_sha256"] == "1fd94b0a02f9e11cec95b71be7732fb39330069aab26eb1de0494717ec802e27",
            "full_build_provenance_refused")
    sql_path = root / "unpacked" / "windows-sql-migrations.json"
    compat_path = root / "unpacked" / "windows-sql-startup-compatibility.json"
    require(sql_path.stat().st_size <= 65536 and compat_path.stat().st_size <= 65536, "sql_receipt_bound")
    sql_bytes = sql_path.read_bytes()
    sql = json.loads(sql_bytes)
    compat_bytes = compat_path.read_bytes()
    compat = json.loads(compat_bytes)
    require(hashlib.sha256(sql_bytes).hexdigest() == build["sql_migration_manifest_sha256"] and
            sql["status"] == "WINDOWS_SQL_MIGRATION_BYTES_NORMALIZED" and
            sql["upstream_commit"] == build["upstream_commit"] and sql["file_count"] == 75 and
            len(sql["files"]) == 75, "sql_manifest_binding")
    cli = next(e for e in build["files"] if e["name"] == "codex.exe")
    # Preserve this exact failed synthetic check as evidence. This data-only
    # transfer neither executes the candidate nor qualifies installation.
    require(compat["status"] == "NOT_PASSED" and
            compat.get("failure_type") == "RuntimeError" and
            compat.get("failure_code") == "synthetic_policy_response" and
            compat["executable_sha256"] == cli["sha256"] and
            compat["migration_manifest_sha256"] == build["sql_migration_manifest_sha256"] and
            compat["synthetic_profile"] is True and compat["seeded_databases"] == 6 and
            compat["seeded_migrations"] == 75 and compat["original_host_tested"] is False and
            compat["credentials_supplied"] is False and compat["model_or_command_requests"] == 0,
            "retained_sql_failure_identity")
    helper_path = root / "unpacked" / "helper-build-receipt.json"
    require(helper_path.stat().st_size <= 65536, "helper_receipt_bound")
    helper_bytes = helper_path.read_bytes()
    require(hashlib.sha256(helper_bytes).hexdigest() ==
            "1fd94b0a02f9e11cec95b71be7732fb39330069aab26eb1de0494717ec802e27",
            "frozen_helper_receipt_changed")
    helpers = json.loads(helper_bytes)
    require(len(helpers["files"]) == 4 and all(
        sum(entry == frozen for entry in build["files"]) == 1 for frozen in helpers["files"]),
        "four_frozen_helper_entries_changed")

    for name in ("build-receipt.json", "helper-build-receipt.json", "codex-version.txt",
                 "windows-sql-migrations.json", "windows-sql-startup-compatibility.json",
                 "inputs.json", "rustc.txt", "retained-helper-tests.json"):
        p = root / "unpacked" / name
        require(p.stat().st_size <= 65536, "metadata_copy_bound")
        shutil.copyfile(p, root / "metadata" / name)
    pieces = []
    with archive_path.open("rb") as source:
        index = 0; remaining = ARCHIVE_BYTES
        while remaining:
            count = min(CHUNK_BYTES, remaining); folder = root / ("part-" + str(index)); folder.mkdir()
            target = folder / ("original.zip.part" + str(index)); piece_hash = hashlib.sha256(); left = count
            with target.open("xb") as output:
                while left:
                    block = source.read(min(1024**2, left)); require(bool(block), "split_source_truncated")
                    output.write(block); piece_hash.update(block); left -= len(block)
            pieces.append({"index": index, "name": target.name, "bytes": count, "sha256": piece_hash.hexdigest()})
            remaining -= count; index += 1
        require(not source.read(1) and index == 4, "split_source_changed")
    manifest = {"status": "ORIGINAL_ARCHIVE_VERIFIED_AND_SPLIT", "source_run": SOURCE_RUN,
                "source_artifact": SOURCE_ARTIFACT, "source_commit": SOURCE_COMMIT,
                "archive_bytes": ARCHIVE_BYTES, "archive_sha256": ARCHIVE_SHA256,
                "build_receipt_sha256": hashlib.sha256(receipt_bytes).hexdigest(), "pieces": pieces,
                "transfer_run": os.environ["GITHUB_RUN_ID"], "transfer_commit": os.environ["GITHUB_SHA"],
                "candidate_executed": False, "compiled_or_retested": False,
                "sql_migration_manifest_sha256": build["sql_migration_manifest_sha256"],
                "sql_compatibility_receipt_sha256": hashlib.sha256(compat_bytes).hexdigest(),
                "sql_compatibility_status": compat["status"],
                "sql_compatibility_failure_code": compat["failure_code"],
                "sql_startup_qualified": False, "installation_qualified": False,
                "retained_failure_preserved": True}
    (root / "metadata" / "split-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({"status": manifest["status"], "archive_sha256": ARCHIVE_SHA256,
                      "build_receipt_sha256": manifest["build_receipt_sha256"], "pieces": len(pieces)}))

if __name__ == "__main__":
    try:
        main()
    except BaseException as error:
        # Do not let urllib exceptions disclose short-lived signed URLs or tokens.
        print("ARTIFACT_TRANSFER_FAILED " + type(error).__name__)
        if type(error) is RuntimeError:
            print(str(error))
        raise SystemExit(1)

