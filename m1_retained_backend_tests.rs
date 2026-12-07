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

fn require_staged_helpers() {
    let executable = std::env::current_exe().expect("test executable");
    let resources = executable.parent().expect("test directory").join("codex-resources");
    for name in ["codex-windows-sandbox-setup.exe", "codex-command-runner.exe"] {
        assert!(resources.join(name).is_file(), "verified helper missing");
    }
}

fn stage_native_fixture(workspace: &Path) -> PathBuf {
    let exe = std::env::current_exe().expect("test executable");
    let source = exe.parent().unwrap().join("codex-resources/finite-capture-child.exe");
    assert!(source.is_file(), "pinned native fixture must exist");
    let target = workspace.join("finite-capture-child.exe");
    std::fs::copy(source, &target).expect("stage native finite fixture");
    target
}

fn child_command(child: &Path, workspace: &Path, linger: bool) -> Vec<String> {
    vec![child.to_string_lossy().into_owned(), "capture".into(),
        workspace.to_string_lossy().into_owned(),
        if linger { "linger".into() } else { "exit".into() }]
}

fn invoke(
    backend: Backend,
    case: Case,
    fixture_home: &Path,
    workspace: &Path,
    child: &Path,
) -> CaptureResult {
    let root = AbsolutePathBuf::from_absolute_path(workspace).expect("absolute workspace");
    let roots = vec![root];
    let profile = PermissionProfile::workspace_write()
        .materialize_project_roots_with_workspace_roots(&roots);
    let case_root = workspace.join(format!("case-{case:?}"));
    std::fs::create_dir(&case_root).expect("fresh case root");
    let ready = case_root.join("output-ready");
    assert!(!ready.exists(), "fresh case marker");
    let linger = matches!(case, Case::Timeout | Case::Cancellation);
    let command = child_command(child, &case_root, linger);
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
    require_staged_helpers();
    // The lock remains held through temporary directory cleanup.
    let _account_guard = WindowsSandboxAccountTestGuard::acquire().expect("sandbox account lock");
    let fixture_home = tempfile::tempdir().expect("fresh fixture home");
    let workspace = tempfile::tempdir().expect("fresh fixture workspace");
    let workspace_path = dunce::canonicalize(workspace.path()).expect("workspace identity");
    let child = stage_native_fixture(&workspace_path);
    for case in [Case::Prefix, Case::Zero, Case::Uncapped, Case::Compatibility, Case::Timeout, Case::Cancellation] {
        invoke(backend, case, fixture_home.path(), &workspace_path, &child);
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

#[test]
fn legacy_native_descendant_survives_normal_exit() {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject};
    require_disposable_runner();
    require_staged_helpers();
    let _account_guard = WindowsSandboxAccountTestGuard::acquire().expect("sandbox account lock");
    let fixture_home = tempfile::tempdir().expect("fresh fixture home");
    let workspace = tempfile::tempdir().expect("fresh fixture workspace");
    let root = dunce::canonicalize(workspace.path()).expect("workspace identity");
    let child = stage_native_fixture(&root);
    let roots = vec![AbsolutePathBuf::from_absolute_path(&root).unwrap()];
    let profile = PermissionProfile::workspace_write()
        .materialize_project_roots_with_workspace_roots(&roots);
    let started = Instant::now();
    let capture = crate::run_windows_sandbox_capture_with_filesystem_overrides_capped(
        &profile, &roots, fixture_home.path(),
        vec![child.to_string_lossy().into_owned(), "normal-parent".into(), root.to_string_lossy().into_owned(), "bounded".into()],
        &root, HashMap::new(), Some(10_000), None, &[], &[], Some(CAP),
    );
    let elapsed = started.elapsed();
    // Nothing below can panic before the unconditional release and bounded wait.
    let pid = std::fs::read_to_string(root.join("descendant-ready"))
        .ok().and_then(|text| text.parse::<u32>().ok());
    let handle = pid.and_then(|pid| {
        let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if raw.is_null() { None } else { Some(unsafe { OwnedHandle::from_raw_handle(raw as _) }) }
    });
    let released = std::fs::write(root.join("descendant-release"), b"release").is_ok();
    let wait = handle.as_ref().map(|h| unsafe { WaitForSingleObject(h.as_raw_handle() as _, 25_000) });
    let survived = root.join("descendant-survived").is_file();
    let child_exit_observed = wait == Some(WAIT_OBJECT_0);
    drop(handle);
    // Do not delete directories under an unobserved child. The disposable CI
    // machine owns their eventual destruction; no original-host files exist here.
    let cleaned = if child_exit_observed {
        let workspace_cleaned = workspace.close().is_ok();
        let home_cleaned = fixture_home.close().is_ok();
        workspace_cleaned && home_cleaned
    } else {
        let _ = workspace.keep();
        let _ = fixture_home.keep();
        false
    };
    assert!(released, "descendant release failed; fixture retained");
    assert!(child_exit_observed, "descendant exit not observed; fixture retained (timeout={WAIT_TIMEOUT})");
    assert!(cleaned, "native fixture cleanup incomplete");
    assert!(capture.is_ok(), "native normal capture failed; diagnostics withheld");
    let result = capture.unwrap_or_else(|_| unreachable!());
    assert!(survived, "descendant must survive normal root exit");
    assert_eq!(result.exit_code, 0);
    assert!(!result.timed_out);
    assert_eq!(result.stdout, b"NATIVE-NORMAL-PARENT\n");
    assert!(result.stderr.is_empty());
    assert!(elapsed < Duration::from_secs(10), "capture must return before descendant release");
    println!("NATIVE_NORMAL_EXIT_PASS direct_native_console_check=true bounded_descendant=true");
}

#[path = "m1_case.rs"]
mod m1_case;
