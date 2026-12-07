"""Corrected synthetic CRLF-migration compatibility check for retained build 5.

Reuses the accepted bounded protocol/owned-process engine. Seeds empty databases
from public migrations; never copies a real user profile, history or credential.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
import types

UPSTREAM = "740e5af33c71225640e0c1c1555c514c2c93ab74"
SOURCE_BUILD_COMMIT = "c762b455c21aee1cc13bf32f883a0ee16ef6c5e5"
SOURCE_BUILD_RUN = "47897726534"
ENGINE_SHA256 = "559795b8acccdb504eadaa297b19fb7520b7f0fdcb5db6454cc29ee011f27012"
DATABASES = {"migrations": ("state_5.sqlite", 59), "goals_migrations": ("goals_1.sqlite", 2),
             "logs_migrations": ("logs_2.sqlite", 2), "memory_migrations": ("memories_1.sqlite", 2),
             "queue_migrations": ("queue_1.sqlite", 2),
             "thread_history_migrations": ("thread_history_1.sqlite", 8)}

def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def file_hash(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        while block := f.read(1024 * 1024):
            h.update(block)
    return h.hexdigest()

def seed(source, manifest, home):
    require(manifest["status"] == "WINDOWS_SQL_MIGRATION_BYTES_NORMALIZED" and
            manifest["upstream_commit"] == UPSTREAM and manifest["file_count"] == 75 and
            len(manifest["files"]) == 75, "migration_manifest_binding")
    expected = {}
    for family, (name, count) in DATABASES.items():
        entries = sorted((e for e in manifest["files"] if e["path"].startswith(f"codex-rs/state/{family}/")),
                         key=lambda e: e["path"])
        require(len(entries) == count, "family_count")
        path = home / name
        require(not path.exists(), "fresh_synthetic_database_required")
        db = sqlite3.connect(path)
        try:
            db.execute("CREATE TABLE _sqlx_migrations (version BIGINT PRIMARY KEY, description TEXT NOT NULL, "
                       "installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, success BOOLEAN NOT NULL, "
                       "checksum BLOB NOT NULL, execution_time BIGINT NOT NULL)")
            rows = []
            for e in entries:
                require(re.fullmatch(r"codex-rs/state/[a-z_]+/[0-9]{4}_[a-z0-9_]+\.sql", e["path"]), "source_path")
                sql_path = source / e["path"]
                require(not sql_path.is_symlink() and sql_path.stat().st_size == e["crlf_bytes"], "sql_size")
                sql = sql_path.read_bytes()
                require(hashlib.sha256(sql).hexdigest() == e["crlf_sha256"] and
                        hashlib.sha384(sql).hexdigest() == e["crlf_sha384"] and
                        b"\r\n" in sql and b"\n" not in sql.replace(b"\r\n", b""), "crlf_sql_pin")
                version_text, description = sql_path.stem.split("_", 1)
                version = int(version_text)
                db.executescript(sql.decode())
                db.execute("INSERT INTO _sqlx_migrations(version,description,success,checksum,execution_time) "
                           "VALUES(?,?,1,?,0)", (version, description.replace("_", " "), bytes.fromhex(e["crlf_sha384"])))
                db.commit()
                rows.append((version, e["crlf_sha384"]))
            require(db.execute("PRAGMA quick_check(1)").fetchall() == [("ok",)], "synthetic_seed_integrity")
            expected[name] = rows
        finally:
            db.close()
    return expected

def verify_databases(home, expected):
    for name, rows in expected.items():
        db = sqlite3.connect((home / name).as_uri() + "?mode=ro", uri=True)
        try:
            db.execute("PRAGMA query_only=ON")
            actual = db.execute("SELECT version,lower(hex(checksum)) FROM _sqlx_migrations ORDER BY version").fetchall()
            require(actual == rows, "existing_synthetic_migration_checksum_changed")
            require(db.execute("PRAGMA quick_check(1)").fetchall() == [("ok",)], "post_startup_integrity")
        finally:
            db.close()

def run(args):
    require(sys.platform == "win32" and os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("GITHUB_REPOSITORY") == "dmsbhvd1-max/codex-windows-repair", "hosted_public_repository_required")
    source = Path(args.source).resolve(strict=True)
    root = Path(args.fixture).resolve()
    result_path = Path(args.result)
    require(not root.exists() and not result_path.exists(), "fresh_fixture_and_receipt_required")
    build = json.loads(Path(args.build_receipt).read_text(encoding="utf-8-sig"))
    require(build["status"] == "BUILT_WITH_RETAINED_HELPER_TESTS" and
            build["input_commit"] == SOURCE_BUILD_COMMIT and build["upstream_commit"] == UPSTREAM and
            build["patch_sha256"] == "3ac741b73cd7740708f69d8ca56aa4d15e32f100950c6752a99c6e9c954dfdcf", "build_binding")
    cli_entry = next(e for e in build["files"] if e["name"] == "codex.exe")
    executable = Path(args.executable).resolve(strict=True)
    require(executable.stat().st_size == cli_entry["bytes"] and file_hash(executable) == cli_entry["sha256"], "cli_identity")
    engine_path = Path(args.engine)
    engine_bytes = engine_path.read_bytes()
    require(len(engine_bytes) <= 32768 and hashlib.sha256(engine_bytes).hexdigest() == ENGINE_SHA256, "engine_identity")
    engine = types.ModuleType("accepted_protocol_engine")
    engine.__file__ = str(engine_path)
    exec(compile(engine_bytes, str(engine_path), "exec"), engine.__dict__)
    root.mkdir()
    for child in ("codex-profile", "workspace", "user-profile", "local-appdata", "appdata", "temp"):
        (root / child).mkdir()
    home = root / "codex-profile"
    config = (b'approval_policy = "never"\nsandbox_mode = "read-only"\n'
              b'check_for_update_on_startup = false\ncli_auth_credentials_store = "ephemeral"\n'
              b'[analytics]\nenabled = false\n[feedback]\nenabled = false\n')
    (home / "config.toml").write_bytes(config)
    require(file_hash(Path(args.manifest)) == build["sql_migration_manifest_sha256"], "manifest_build_binding")
    manifest = json.loads(Path(args.manifest).read_text())
    expected = {}
    record = {"status": "NOT_PASSED", "qualification_revision": 2,
              "retained_build_run": SOURCE_BUILD_RUN, "retained_build_commit": SOURCE_BUILD_COMMIT,
              "qualification_run": os.environ["GITHUB_RUN_ID"], "qualification_commit": os.environ["GITHUB_SHA"],
              "previous_failure_reclassified": False, "synthetic_profile": True, "seeded_databases": 0,
              "seeded_migrations": 0, "original_host_tested": False, "credentials_supplied": False,
              "runtime_schema_coverage": "startup_only", "lazy_thread_history_open_exercised": False,
              "model_or_command_requests": 0, "historical_crash_resolved": False,
              "executable_sha256": cli_entry["sha256"], "migration_manifest_sha256": file_hash(Path(args.manifest))}
    process = None
    job = None
    readers = []
    try:
        expected = seed(source, manifest, home)
        record["seeded_databases"] = len(expected)
        record["seeded_migrations"] = sum(len(rows) for rows in expected.values())
        env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "ComSpec", "ProgramData") if k in os.environ}
        env.update({"PATH": str(Path(os.environ["SystemRoot"]) / "System32"), "CODEX_HOME": str(home),
                    "USERPROFILE": str(root / "user-profile"), "LOCALAPPDATA": str(root / "local-appdata"),
                    "APPDATA": str(root / "appdata"), "TEMP": str(root / "temp"), "TMP": str(root / "temp")})
        require(not any("TOKEN" in k or "KEY" in k or "SECRET" in k for k in env), "credential_environment")
        job = engine.OwnedJob()
        process = subprocess.Popen([str(executable), "-c", "features.code_mode_host=true", "app-server",
                                    "--analytics-default-enabled"], cwd=root / "workspace", env=env,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   bufsize=0, creationflags=subprocess.CREATE_NO_WINDOW, close_fds=True)
        job.assign(process)
        out = engine.BoundedReader(process.stdout, True)
        err = engine.BoundedReader(process.stderr, False)
        readers = [out, err]
        for reader in readers:
            reader.start()
        init = engine.exchange(process, out, err, {"id": "compat2-init", "method": "initialize", "params": {
            "clientInfo": {"name": "codex_desktop", "title": "Synthetic compatibility fixture", "version": "26.1007.21434"},
            "capabilities": {"experimentalApi": True}}})
        require(isinstance(init, dict) and Path(init["codexHome"]).resolve() == home and
                "0.162.0-alpha.17.2" in init["userAgent"], "initialize_identity")
        engine.exchange(process, out, err, {"method": "initialized"})
        requirements = engine.exchange(process, out, err, {"id": "compat2-requirements", "method": "configRequirements/read", "params": {}})
        # Pinned server protocol returns this capability even when policy is null.
        require(requirements == {"requirements": None, "supportsIndependentSpeedModes": True} and
                type(requirements["supportsIndependentSpeedModes"]) is bool,
                "synthetic_policy_response")
        record["null_synthetic_requirements_verified"] = True
        record["independent_speed_modes_capability_verified"] = True
        cfg = engine.exchange(process, out, err, {"id": "compat2-config", "method": "config/read", "params": {"includeLayers": False}})
        require(isinstance(cfg, dict) and isinstance(cfg.get("config"), dict), "configuration_response")
        process.stdin.close()
        require(process.wait(timeout=15) == 0, "graceful_exit")
        record["status"] = "WINDOWS_SQL_MIGRATION_STARTUP_COMPATIBILITY_PASSED"
        record["read_requests_replied"] = 3
    except Exception as error:
        record["failure_type"] = type(error).__name__
        if isinstance(error, RuntimeError): record["failure_code"] = str(error)
        raise
    finally:
        issues = []
        root_exited = process is None
        job_empty = job is None
        if process is not None:
            if process.stdin is not None and not process.stdin.closed:
                try: process.stdin.close()
                except Exception: issues.append("stdin_close_failed")
            if record["status"] != "WINDOWS_SQL_MIGRATION_STARTUP_COMPATIBILITY_PASSED":
                if job is not None:
                    try: job.terminate()
                    except Exception: issues.append("owned_job_terminate_failed")
                try:
                    if process.poll() is None: process.kill()
                except Exception: issues.append("owned_root_terminate_failed")
            try: process.wait(timeout=5)
            except Exception: issues.append("owned_root_exit_unobserved")
            try:
                record["exit_code"] = process.poll()
                root_exited = record["exit_code"] is not None
            except Exception: issues.append("owned_root_poll_failed")
        if job is not None:
            try:
                deadline = time.monotonic() + 5
                while job.active() and time.monotonic() < deadline: time.sleep(0.05)
                job_empty = job.active() == 0
                if not job_empty: issues.append("assigned_job_not_empty")
            except Exception: issues.append("assigned_job_state_unobserved")
            try: job.close()
            except Exception: issues.append("owned_job_close_failed")
        for reader in readers:
            try:
                reader.join(timeout=2)
                if reader.is_alive() or reader.failure: issues.append("capture_not_settled")
            except Exception:
                issues.append("reader_join_failed")
                if reader.ident is None:
                    try: reader.stream.close()
                    except Exception: issues.append("unstarted_reader_pipe_close_failed")
        if readers:
            record.update({"stdout_bytes": out.total, "stdout_sha256": out.digest.hexdigest(),
                           "stderr_bytes": err.total, "stderr_sha256": err.digest.hexdigest()})
        elif process is not None:
            for pipe in (process.stdout, process.stderr):
                try:
                    if pipe is not None: pipe.close()
                except Exception: issues.append("unread_pipe_close_failed")
        record["owned_root_exit_verified"] = root_exited
        record["assigned_job_active_zero_verified"] = job_empty
        if root_exited and job_empty and not issues and expected:
            try:
                verify_databases(home, expected)
                require((home / "config.toml").read_bytes() == config, "synthetic_configuration_changed")
                record["migration_checksums_and_database_integrity_preserved"] = True
            except Exception:
                issues.append("synthetic_database_or_config_changed")
        else:
            record["migration_checksums_and_database_integrity_preserved"] = False
        record["cleanup_issues"] = issues
        record["cleanup_verified"] = root_exited and job_empty and not issues
        if not record["cleanup_verified"]: record["status"] = "NOT_PASSED"
        with result_path.open("x", encoding="utf-8") as f:
            json.dump(record, f, indent=2); f.write("\n")
        require(record["cleanup_verified"], "fixture_cleanup_or_integrity_failed")
    print(record["status"])

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("source", "manifest", "executable", "build-receipt", "engine", "fixture", "result"):
        parser.add_argument("--" + name, required=True)
    run(parser.parse_args())
