"""Finite credential-free stdio startup checks on a disposable hosted Windows VM.

This is a protocol smoke fixture, not an original-host isolation controller or
proof of desktop feature equivalence, tunnel recovery, or historical OOM repair.
"""
from __future__ import annotations
import ctypes
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time

MAX_OUTPUT = 512 * 1024
MAX_LINE = 64 * 1024

class BasicLimits(ctypes.Structure):
    _fields_ = [("per_process", ctypes.c_longlong), ("per_job", ctypes.c_longlong),
                ("flags", w.DWORD), ("min_ws", ctypes.c_size_t), ("max_ws", ctypes.c_size_t),
                ("active_limit", w.DWORD), ("affinity", ctypes.c_size_t),
                ("priority", w.DWORD), ("scheduling", w.DWORD)]
class IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in
                ("read_ops", "write_ops", "other_ops", "read_bytes", "write_bytes", "other_bytes")]
class ExtendedLimits(ctypes.Structure):
    _fields_ = [("basic", BasicLimits), ("io", IoCounters),
                ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
                ("peak_process_memory", ctypes.c_size_t), ("peak_job_memory", ctypes.c_size_t)]
class Accounting(ctypes.Structure):
    _fields_ = [(name, ctypes.c_longlong) for name in
                ("user", "kernel", "period_user", "period_kernel")] + [
                (name, w.DWORD) for name in ("faults", "total", "active", "terminated")]

class OwnedJob:
    def __init__(self):
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        signatures = {
            "CreateJobObjectW": ([ctypes.c_void_p, w.LPCWSTR], w.HANDLE),
            "SetInformationJobObject": ([w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD], w.BOOL),
            "AssignProcessToJobObject": ([w.HANDLE, w.HANDLE], w.BOOL),
            "QueryInformationJobObject": ([w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.c_void_p], w.BOOL),
            "TerminateJobObject": ([w.HANDLE, w.UINT], w.BOOL),
            "CloseHandle": ([w.HANDLE], w.BOOL),
        }
        for name, (args, result) in signatures.items():
            fn = getattr(self.api, name); fn.argtypes = args; fn.restype = result
        self.handle = self.api.CreateJobObjectW(None, None)
        if not self.handle: raise RuntimeError("job_create_failed")
        limits = ExtendedLimits(); limits.basic.flags = 0x2000  # KILL_ON_JOB_CLOSE only.
        if not self.api.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            self.close(); raise RuntimeError("job_limits_failed")
    def assign(self, process):
        # Exact native process handle retained by CPython's Windows Popen.
        # Assignment occurs after spawn; this is not an atomic custody claim.
        if not self.api.AssignProcessToJobObject(self.handle, w.HANDLE(int(process._handle))):
            raise RuntimeError("job_assign_failed")
    def active(self):
        info = Accounting()
        if not self.api.QueryInformationJobObject(self.handle, 1, ctypes.byref(info), ctypes.sizeof(info), None):
            raise RuntimeError("job_query_failed")
        return info.active
    def terminate(self):
        if self.handle and not self.api.TerminateJobObject(self.handle, 97):
            raise RuntimeError("job_terminate_failed")
    def close(self):
        if self.handle:
            h, self.handle = self.handle, None
            if not self.api.CloseHandle(h): raise RuntimeError("job_close_failed")

class BoundedReader(threading.Thread):
    def __init__(self, stream, parse_lines):
        super().__init__(daemon=True)
        self.stream, self.parse_lines = stream, parse_lines
        self.messages = queue.Queue(maxsize=32)
        self.total = 0; self.message_count = 0; self.digest = hashlib.sha256(); self.failure = None
    def run(self):
        pending = bytearray()
        try:
            while True:
                chunk = self.stream.read(4096)
                if not chunk: break
                self.total += len(chunk); self.digest.update(chunk)
                if self.total > MAX_OUTPUT:
                    self.failure = "stream_budget_exceeded"; continue
                if self.parse_lines:
                    pending.extend(chunk)
                    if len(pending) > MAX_LINE:
                        self.failure = "line_budget_exceeded"; pending.clear(); continue
                    while b"\n" in pending:
                        line, _, rest = pending.partition(b"\n"); pending = bytearray(rest)
                        if line.strip():
                            try:
                                self.message_count += 1
                                if self.message_count > 32: raise queue.Full
                                self.messages.put_nowait(json.loads(line))
                            except (ValueError, queue.Full): self.failure = "invalid_or_excess_messages"
            if pending: self.failure = "unterminated_json_line"
        except Exception:
            self.failure = "stream_read_failed"
        finally:
            self.stream.close()

def require(value, code):
    if not value: raise RuntimeError(code)

def exchange(process, out, err, request):
    process.stdin.write(json.dumps(request, separators=(",", ":")).encode() + b"\n")
    process.stdin.flush()
    if "id" not in request: return None
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        require(not out.failure and not err.failure, "capture_failed")
        try: message = out.messages.get(timeout=0.05)
        except queue.Empty:
            require(process.poll() is None, "server_exited_before_response"); continue
        require(isinstance(message, dict), "response_not_object")
        if message.get("id") == request["id"]:
            require("result" in message and "error" not in message and "method" not in message, "request_failed")
            return message["result"]
        require("id" not in message and isinstance(message.get("method"), str) and "result" not in message and "error" not in message, "unexpected_server_request_or_response")
    raise RuntimeError("response_deadline_exceeded")

def one_cycle(executable, fixture_root, record):
    home = fixture_root / "codex-profile"
    cwd = fixture_root / "workspace"
    env = {key: os.environ[key] for key in ("SystemRoot", "WINDIR", "ComSpec") if key in os.environ}
    env.update({"PATH": str(Path(os.environ["SystemRoot"]) / "System32"),
                "CODEX_HOME": str(home), "USERPROFILE": str(fixture_root / "user-profile"),
                "LOCALAPPDATA": str(fixture_root / "local-appdata"), "APPDATA": str(fixture_root / "appdata"),
                "TEMP": str(fixture_root / "temp"), "TMP": str(fixture_root / "temp")})
    require(not any("TOKEN" in k or "KEY" in k or "SECRET" in k for k in env), "credential_env_forbidden")
    job = OwnedJob(); process = None; readers = []; completed = False
    record["status"] = "STARTED"
    start = time.monotonic()
    try:
        process = subprocess.Popen([str(executable), "app-server"], cwd=cwd, env=env,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   bufsize=0, creationflags=subprocess.CREATE_NO_WINDOW, close_fds=True)
        job.assign(process)
        out, err = BoundedReader(process.stdout, True), BoundedReader(process.stderr, False)
        readers = [out, err]
        for reader in readers: reader.start()
        result = exchange(process, out, err, {"id": "fixture_initialize", "method": "initialize", "params": {
            "clientInfo": {"name": "codex_recovery_fixture", "title": "Recovery protocol fixture", "version": "1"},
            "capabilities": {"experimentalApi": True, "explicitGatewayOauth": True,
                             "requestAttestation": False, "mcpServerOpenaiFormElicitation": False,
                             "optOutNotificationMethods": ["turn/diff/updated"], "extensions": {}}}})
        require(isinstance(result, dict), "initialize_shape")
        require(all(isinstance(result.get(k), str) for k in ("userAgent", "codexHome", "platformFamily", "platformOs")), "initialize_fields")
        require(result["platformFamily"] == "windows" and result["platformOs"] == "windows", "platform_mismatch")
        require(Path(result["codexHome"]).resolve() == home.resolve(), "profile_mismatch")
        require("0.162.0-alpha.17.2" in result["userAgent"], "server_version_mismatch")
        exchange(process, out, err, {"method": "initialized"})
        config = exchange(process, out, err, {"id": "fixture_config", "method": "config/read", "params": {"includeLayers": False, "cwd": str(cwd)}})
        require(isinstance(config, dict) and isinstance(config.get("config"), dict) and isinstance(config.get("origins"), dict), "config_response_shape")
        require(config.get("layers") is None, "unexpected_config_layers")
        # Observe a finite idle interval, then a second read-only request.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            require(process.poll() is None and not out.failure and not err.failure, "idle_stability_failed")
            time.sleep(0.1)
        second = exchange(process, out, err, {"id": "fixture_config_after_idle", "method": "config/read", "params": {"includeLayers": False, "cwd": str(cwd)}})
        require(isinstance(second, dict) and isinstance(second.get("config"), dict) and isinstance(second.get("origins"), dict), "second_config_shape")
        process.stdin.close()
        require(process.wait(timeout=15) == 0, "nonzero_graceful_exit")
        deadline = time.monotonic() + 5
        while job.active() and time.monotonic() < deadline: time.sleep(0.05)
        require(job.active() == 0, "assigned_job_not_empty")
        for reader in readers: reader.join(timeout=2)
        require(all(not r.is_alive() and not r.failure for r in readers), "capture_not_settled")
        while not out.messages.empty():
            message = out.messages.get_nowait()
            require(isinstance(message, dict) and "id" not in message and isinstance(message.get("method"), str)
                    and "result" not in message and "error" not in message, "late_unexpected_message")
        completed = True
        record.update({"initialize_passed": True, "config_reads_passed": 2,
                "idle_seconds": 10, "exit_code": 0, "assigned_job_active_zero": True,
                "stdout_bytes": out.total, "stdout_sha256": out.digest.hexdigest(),
                "stderr_bytes": err.total, "stderr_sha256": err.digest.hexdigest(),
                "elapsed_seconds": round(time.monotonic() - start, 3)})
    except Exception as error:
        record["failure_type"] = type(error).__name__
        if isinstance(error, RuntimeError): record["failure_code"] = str(error)
        raise
    finally:
        cleanup_issues = []
        if process is not None and process.stdin is not None and not process.stdin.closed:
            try: process.stdin.close()
            except Exception: cleanup_issues.append("stdin_close_failed")
        if not completed and process is not None:
            try: job.terminate()
            except Exception: cleanup_issues.append("job_terminate_failed")
            try:
                if process.poll() is None: process.kill()
            except Exception: cleanup_issues.append("root_terminate_failed")
            try: process.wait(timeout=5)
            except Exception: cleanup_issues.append("root_exit_unobserved")
        try:
            if job.active() != 0: cleanup_issues.append("assigned_job_nonempty")
        except Exception: cleanup_issues.append("assigned_job_exit_unobserved")
        try: job.close()
        except Exception: cleanup_issues.append("job_close_failed")
        for reader in readers:
            try:
                reader.join(timeout=2)
                if reader.is_alive(): cleanup_issues.append("reader_unsettled")
            except Exception: cleanup_issues.append("reader_join_failed")
        # Popen can fail before readers acquire its pipe handles.
        if process is not None and not readers:
            for stream in (process.stdout, process.stderr):
                try:
                    if stream is not None: stream.close()
                except Exception: cleanup_issues.append("unread_pipe_close_failed")
        record["cleanup_issues"] = cleanup_issues
        record["cleanup_verified"] = not cleanup_issues
        if cleanup_issues: raise RuntimeError("cleanup_uncertain") from None
    record["status"] = "PASSED"


def main():
    require(sys.platform == "win32" and sys.version_info >= (3, 11), "windows_python_required")
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("GITHUB_REPOSITORY") == "dmsbhvd1-max/codex-windows-repair"
            and os.environ.get("GITHUB_REF") == "refs/heads/recovery-20261207", "disposable_recovery_runner_required")
    require(ctypes.sizeof(w.HANDLE) == 8 and ctypes.sizeof(ExtendedLimits) == 144, "win64_layout_required")
    require(len(sys.argv) == 4, "argument_count")
    executable, fixture_root, receipt = (Path(arg).resolve() for arg in sys.argv[1:])
    require(executable.is_file() and not fixture_root.exists() and not receipt.exists(), "fresh_paths_required")
    fixture_root.mkdir()
    for name in ("codex-profile", "workspace", "user-profile", "local-appdata", "appdata", "temp"):
        (fixture_root / name).mkdir()
    config = fixture_root / "codex-profile" / "config.toml"
    config_bytes = b'approval_policy = "never"\nsandbox_mode = "read-only"\ncheck_for_update_on_startup = false\ncli_auth_credentials_store = "ephemeral"\n[analytics]\nenabled = false\n[feedback]\nenabled = false\n'
    config.write_bytes(config_bytes)
    result = {"status": "STARTUP_NOT_PASSED", "executable_sha256": hashlib.file_digest(executable.open("rb"), "sha256").hexdigest(),
              "cycles": [], "model_or_command_requests": 0, "user_credentials_provided": False,
              "atomic_process_custody_claimed": False, "desktop_feature_equivalence": False,
              "original_host_tested": False, "historical_crash_resolved": False, "tunnel_recovery_tested": False}
    try:
        for index in (1, 2):
            cycle = {"cycle": index, "status": "NOT_STARTED"}
            result["cycles"].append(cycle)
            one_cycle(executable, fixture_root, cycle)
            with config.open("rb") as config_read:
                require(config_read.read(len(config_bytes) + 1) == config_bytes, "fixture_config_changed")
        result["status"] = "HOSTED_STDIO_STARTUP_RESTART_SMOKE_PASSED"
    except Exception as error:
        # Failure type only; never dump application configuration or raw stderr.
        result["failure_type"] = type(error).__name__
        if isinstance(error, RuntimeError): result["failure_code"] = str(error)
        raise
    finally:
        with receipt.open("x", encoding="utf-8") as output:
            output.write(json.dumps(result, indent=2) + "\n")
    print("HOSTED_STDIO_STARTUP_RESTART_SMOKE_PASSED cycles=2 config_reads=4")

if __name__ == "__main__": main()
