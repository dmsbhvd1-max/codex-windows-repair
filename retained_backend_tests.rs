//! Finite capture regressions for an ephemeral GitHub-hosted Windows runner.
//! No test state, credentials or arbitrary sandbox logs are artifact inputs.

use crate::CaptureResult;
use crate::ElevatedSandboxProfileCaptureRequest;
use crate::WindowsSandboxCancellationToken;
use codex_protocol::models::PermissionProfile;
use codex_utils_absolute_path::AbsolutePathBuf;
use codex_windows_sandbox_test_support::WindowsSandboxAccountTestGuard;
use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use std::time::Instant;

const EMITTED: usize = 262_144;
const CAP: usize = 4_096;

#[derive(Clone, Copy, Debug)]
enum Backend {
    Legacy,
    Elevated,
}

#[derive(Clone, Copy, Debug)]
enum Case {
    Prefix,
    Zero,
    Uncapped,
    Compatibility,
    Timeout,
    Cancellation,
}

fn require_disposable_runner() {
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(std::env::var("RUNNER_ENVIRONMENT").as_deref(), Ok("github-hosted"));
    assert_eq!(
        std::env::var("GITHUB_REPOSITORY").as_deref(),
        Ok("dmsbhvd1-max/codex-windows-repair")
    );
    assert!(
        !crate::registered_core_requested(),
        "registered application/service tests are outside this fixture"
    );
}

fn pwsh_path() -> PathBuf {
    let path = PathBuf::from(std::env::var_os("ProgramFiles").expect("ProgramFiles"))
        .join("PowerShell/7/pwsh.exe");
    assert!(path.is_file(), "required PowerShell 7 must exist; do not skip");
    path
}

fn require_staged_helpers() {
    let executable = std::env::current_exe().expect("test executable");
    let resources = executable.parent().expect("test directory").join("codex-resources");
    for name in ["codex-windows-sandbox-setup.exe", "codex-command-runner.exe"] {
        assert!(resources.join(name).is_file(), "verified helper missing");
    }
}

fn child_command(pwsh: &Path, ready: &Path, linger: bool) -> Vec<String> {
    let ready = ready.to_string_lossy().replace('\'', "''");
    let pause = if linger { "[Threading.Thread]::Sleep(15000);" } else { "" };
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         [byte[]]$outBytes=0..255; [byte[]]$errBytes=255..0; \
         $outStream=[Console]::OpenStandardOutput(); \
         $errStream=[Console]::OpenStandardError(); \
         for($i=0;$i -lt 1024;$i++){{ \
           $outStream.Write($outBytes,0,256); $errStream.Write($errBytes,0,256); \
         }}; \
         $outStream.Flush(); $errStream.Flush(); \
         [IO.File]::WriteAllText('{ready}','ready'); {pause} exit 23"
    );
    vec![
        pwsh.to_string_lossy().into_owned(),
        "-NoLogo".into(),
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-Command".into(),
        script,
    ]
}

fn invoke(
    backend: Backend,
    case: Case,
    fixture_home: &Path,
    workspace: &Path,
    pwsh: &Path,
) -> CaptureResult {
    let root = AbsolutePathBuf::from_absolute_path(workspace).expect("absolute workspace");
    let roots = vec![root];
    let profile = PermissionProfile::workspace_write()
        .materialize_project_roots_with_workspace_roots(&roots);
    let ready = workspace.join(format!("ready-{case:?}"));
    assert!(!ready.exists(), "fresh case marker");
    let linger = matches!(case, Case::Timeout | Case::Cancellation);
    let command = child_command(pwsh, &ready, linger);
    let cancellation = matches!(case, Case::Cancellation).then(|| {
        let marker = ready.clone();
        WindowsSandboxCancellationToken::new(move || marker.is_file())
    });
    let cap = match case {
        Case::Zero => Some(0),
        Case::Uncapped | Case::Compatibility => None,
        _ => Some(CAP),
    };
    let timeout_ms = Some(if matches!(case, Case::Timeout) { 5_000 } else { 30_000 });
    let started = Instant::now();
    let result = match backend {
        Backend::Legacy if matches!(case, Case::Compatibility) => {
            crate::run_windows_sandbox_capture_with_filesystem_overrides(
                &profile, &roots, fixture_home, command, workspace, HashMap::new(),
                timeout_ms, cancellation, &[], &[],
            )
        }
        Backend::Legacy => crate::run_windows_sandbox_capture_with_filesystem_overrides_capped(
            &profile, &roots, fixture_home, command, workspace, HashMap::new(),
            timeout_ms, cancellation, &[], &[], cap,
        ),
        Backend::Elevated => {
            let request = ElevatedSandboxProfileCaptureRequest {
                permission_profile: &profile,
                workspace_roots: &roots,
                codex_home: fixture_home,
                command,
                cwd: workspace,
                env_map: HashMap::new(),
                timeout_ms,
                cancellation,
                proxy_enforced: false,
                network_proxy_restricting_sid: None,
                read_roots_override: None,
                read_roots_include_platform_defaults: true,
                write_roots_override: None,
                deny_read_paths_override: &[],
                deny_write_paths_override: &[],
            };
            if matches!(case, Case::Compatibility) {
                crate::run_windows_sandbox_capture_for_permission_profile_elevated(request)
            } else {
                crate::run_windows_sandbox_capture_for_permission_profile_elevated_capped(request, cap)
            }
        }
    };
    // Do not emit account state or arbitrary setup diagnostics into public CI logs.
    assert!(result.is_ok(), "{backend:?}/{case:?}: capture failed; no fallback attempted");
    let result = result.unwrap_or_else(|_| unreachable!());
    assert!(ready.is_file(), "finite output must drain before the readiness marker");
    assert!(started.elapsed() < Duration::from_secs(60), "capture exceeded case budget");
    let expected_len = cap.unwrap_or(EMITTED);
    assert_eq!(result.stdout.len(), expected_len, "stdout retention");
    assert_eq!(result.stderr.len(), expected_len, "stderr retention");
    assert!(result.stdout.iter().enumerate().all(|(i, b)| *b == (i % 256) as u8), "stdout binary prefix");
    assert!(result.stderr.iter().enumerate().all(|(i, b)| *b == 255 - (i % 256) as u8), "stderr binary prefix");
    match case {
        Case::Timeout => {
            assert!(result.timed_out, "native timeout must be reported");
            assert_ne!(result.exit_code, 0);
        }
        Case::Cancellation => {
            assert!(!result.timed_out, "cancellation is not a timeout");
            assert_ne!(result.exit_code, 0);
            assert_ne!(result.exit_code, 23, "cancellation must precede normal completion");
            assert!(started.elapsed() < Duration::from_secs(15), "cancellation was not prompt");
        }
        _ => {
            assert!(!result.timed_out);
            assert_eq!(result.exit_code, 23, "late nonzero exit must survive saturation");
        }
    }
    println!("FINITE_CAPTURE_PASS backend={backend:?} case={case:?} emitted_per_stream={EMITTED} retained_per_stream={expected_len}");
    result
}

fn run_backend(backend: Backend) {
    require_disposable_runner();
    let pwsh = pwsh_path();
    require_staged_helpers();
    // The lock remains held through temporary directory cleanup.
    let _account_guard = WindowsSandboxAccountTestGuard::acquire().expect("sandbox account lock");
    let fixture_home = tempfile::tempdir().expect("fresh fixture home");
    let workspace = tempfile::tempdir().expect("fresh fixture workspace");
    let workspace_path = dunce::canonicalize(workspace.path()).expect("workspace identity");
    for case in [Case::Prefix, Case::Zero, Case::Uncapped, Case::Compatibility, Case::Timeout, Case::Cancellation] {
        invoke(backend, case, fixture_home.path(), &workspace_path, &pwsh);
    }
    workspace.close().expect("workspace cleanup");
    fixture_home.close().expect("fixture home cleanup");
}

#[test]
fn legacy_finite_capture_matrix() {
    run_backend(Backend::Legacy);
}

#[test]
fn elevated_finite_capture_matrix() {
    run_backend(Backend::Elevated);
}
