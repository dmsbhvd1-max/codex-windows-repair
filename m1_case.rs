//! Inactive M1-only natural-settlement case V9. Include as a child module of retained_backend_tests.
//! Preserve disposable directories if capture unwinds or Job settlement is unknown.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use crate::m1_capture_observation as obs;

#[test]
fn legacy_m1_simultaneous_capture_attribution_v9() {
    require_disposable_runner();
    require_staged_helpers();
    let _account_guard = WindowsSandboxAccountTestGuard::acquire().expect("sandbox account lock");
    let home = tempfile::tempdir().expect("fresh home");
    let workspace = tempfile::tempdir().expect("fresh workspace");
    let root = dunce::canonicalize(workspace.path()).expect("workspace");
    let exe = std::env::current_exe().expect("test exe");
    let child = root.join("m1-capture-child.exe");
    std::fs::copy(exe.parent().unwrap().join("codex-resources/m1-capture-child.exe"), &child)
        .expect("verified staged M1 child");
    let roots = vec![AbsolutePathBuf::from_absolute_path(&root).unwrap()];
    let profile = PermissionProfile::workspace_write().materialize_project_roots_with_workspace_roots(&roots);
    // Disarm implicit TempDir deletion before the child can be launched. Explicit
    // deletion below is allowed only after the held Job reports settled.
    let home = home.keep();
    let workspace = workspace.keep();
    let done = AtomicBool::new(false);
    let (tx, rx) = sync_channel(1);
    let ((capture, slots, settlement), (baseline, peak, active_peak, during, failures)) = std::thread::scope(|scope| {
        let done_ref = &done;
        let sample_root = &root;
        let sampler = scope.spawn(move || {
            let baseline = obs::host_private_commit().ok();
            let mut peak = baseline.unwrap_or(0);
            let mut active_peak: Option<usize> = None;
            let mut during = 0u32;
            let mut failures = u32::from(baseline.is_none());
            let _ = tx.send(());
            for _ in 0..300 {
                if done_ref.load(Ordering::Acquire) { break; }
                let active_before = sample_root.join("m1-start").is_file() && !sample_root.join("m1-ready").is_file();
                match obs::host_private_commit() {
                    Ok(n) => {
                        peak = peak.max(n);
                        let active_after = sample_root.join("m1-start").is_file() && !sample_root.join("m1-ready").is_file();
                        if active_before && active_after {
                            during += 1;
                            active_peak = Some(active_peak.map_or(n, |old| old.max(n)));
                        }
                    }
                    Err(_) => failures += 1,
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            (baseline, peak, active_peak, during, failures)
        });
        rx.recv_timeout(Duration::from_secs(5)).expect("sampler baseline");
        let value = obs::with_observation(|| crate::run_windows_sandbox_capture_with_filesystem_overrides_capped(
            &profile, &roots, &home,
            vec![child.to_string_lossy().into_owned(), "m1-simultaneous".into(), root.to_string_lossy().into_owned()],
            &root, HashMap::new(), Some(20_000), None, &[], &[], Some(65_536),
        ));
        done.store(true, Ordering::Release);
        (value, sampler.join().expect("sampler"))
    });
    let after = obs::host_private_commit().ok();
    let ready = root.join("m1-ready").is_file();
    // Do not claim cleanup if held-Job accounting is missing or nonzero.
    let immediate_settled = slots[0].as_ref().and_then(|r| r.as_ref().ok()).is_some_and(|s| s.root_is_member == Some(true))
        && slots[2].as_ref().and_then(|r| r.as_ref().ok()).is_some_and(|s| s.active_processes == 0);
    // Report settlement before assertions, but keep evidence until ALL checks pass.
    println!("M1_PRECHECK held_job_settled={immediate_settled} ready={ready} cleanup_not_attempted=true");
    // Emit only structural status, even if an assertion subsequently fails.
    // No paths, command data, or raw process output are published.
    println!("M1_OBSERVATION_STATUS before={} exit={} drained={} baseline={} after={} active={} active_samples={} failures={}",
        slots[0].as_ref().is_some_and(|r| r.is_ok()),
        slots[1].as_ref().is_some_and(|r| r.is_ok()),
        slots[2].as_ref().is_some_and(|r| r.is_ok()),
        baseline.is_some(), after.is_some(), active_peak.is_some(), during, failures);
    // Preserve the immediate structural boundary, even if later settlement succeeds.
    // No path, output payload, identity token, or process command is emitted.
    println!("M1_BOUNDARY initial_root={:?} exit_root={:?} drained_active={:?} host_before={:?} host_exit={:?} host_drained={:?}",
        slots[0].as_ref().and_then(|r| r.as_ref().ok()).and_then(|s| s.root_is_member),
        slots[1].as_ref().and_then(|r| r.as_ref().ok()).and_then(|s| s.root_is_member),
        slots[2].as_ref().and_then(|r| r.as_ref().ok()).map(|s| s.active_processes),
        slots[0].as_ref().and_then(|r| r.as_ref().ok()).map(|s| s.capture_host_is_member),
        slots[1].as_ref().and_then(|r| r.as_ref().ok()).map(|s| s.capture_host_is_member),
        slots[2].as_ref().and_then(|r| r.as_ref().ok()).map(|s| s.capture_host_is_member));
    if let (Some(Ok(a)), Some(Ok(b)), Some(Ok(c))) = (&slots[0], &slots[1], &slots[2]) {
        println!("M1_ROOT_STATUS before_known={} exit_known={} before_wait={:?} exit_wait={:?} exit_wait_error={:?} exit_query={:?} exit_code={:?} exit_error={:?}",
            a.root_id_known, b.root_id_known, a.root_wait_status, b.root_wait_status,
            b.root_wait_error, b.root_exit_query_ok, b.root_exit_code, b.root_exit_error);
        println!("M1_JOB_COUNTS before_total={} exit_total={} drained_total={}",
            a.total_processes, b.total_processes, c.total_processes);
        if let Some(m) = &c.members {
            println!("M1_JOB_LIST query_ok={} query_error={:?} returned_bytes={} assigned={} listed={} complete={} root_id_known={} root_pid_matches={} host_pid_matches={} other_pid_count={}",
                m.query_ok, m.query_error, m.returned_bytes, m.assigned, m.listed, m.complete, m.root_id_known,
                m.root_pid_matches, m.host_pid_matches, m.other_pid_count);
            if let Some(other) = &m.other_observation {
                println!("M1_MEMBER_STATUS observation={other:?}");
            }
        }
    }
    // Retain finite capture measurements even if natural settlement later refuses.
    // Their presence does not promote this test or its cleanup to a pass.
    let observed = capture.as_ref().ok();
    println!("M1_CAPTURE_STATUS result_ok={} exit_code={:?} timed_out={:?} stdout_bytes={:?} stderr_bytes={:?} stdout_prefix={:?} stderr_prefix={:?}",
        observed.is_some(), observed.map(|v| v.exit_code), observed.map(|v| v.timed_out),
        observed.map(|v| v.stdout.len()), observed.map(|v| v.stderr.len()),
        observed.map(|v| v.stdout.iter().enumerate().all(|(i,b)| *b == (i%256) as u8)),
        observed.map(|v| v.stderr.iter().enumerate().all(|(i,b)| *b == 255-(i%256) as u8)));
    println!("M1_HOST_MEMORY baseline={baseline:?} sampled_peak={peak} active_interval_sampled_peak={active_peak:?} after={after:?} active_samples={during} failures={failures}");
    // V9 is a new eventual-settlement contract. V8 and its immediate failure
    // remain retained. These checks cannot manufacture an immediate-zero result.
    if let Some(later) = &settlement { println!("M1_SETTLEMENT observation={later:?}"); }
    let later = settlement.as_ref();
    let within_budget = later.is_some_and(|s| s.budget_ms == 5_000 && s.elapsed_ms <= 5_000);
    let sample_count_bounded = later.is_some_and(|s| s.maximum_samples == 101 && s.interval_ms == 50 && s.samples > 0 && s.samples <= 101);
    let observations_valid = later.is_some_and(|s| !s.observation_failed && s.error_code.is_none() && s.root_id_known);
    let complete_empty_list = later.is_some_and(|s| s.final_list_complete && s.final_assigned == Some(0) && s.final_listed == Some(0));
    let capture_host_outside = later.is_some_and(|s| s.final_host_member == Some(false));
    let reached_empty = later.is_some_and(|s| s.reached_empty && s.final_active == Some(0));
    println!("M1_SETTLEMENT_STATUS reached_empty={reached_empty} within_budget={within_budget} observations_valid={observations_valid} complete_empty_list={complete_empty_list} capture_host_outside={capture_host_outside} sample_count_bounded={sample_count_bounded}");
    let settled = reached_empty && within_budget && observations_valid && complete_empty_list && capture_host_outside && sample_count_bounded;
    assert!(settled && ready, "M1 bounded natural settlement or producer marker missing");
    assert!(capture.is_ok(), "M1 capture failed; diagnostics withheld");
    let capture = capture.unwrap_or_else(|_| unreachable!());
    assert_eq!(capture.exit_code, 23);
    assert!(!capture.timed_out);
    assert_eq!(capture.stdout.len(), 65_536);
    assert_eq!(capture.stderr.len(), 65_536);
    assert!(capture.stdout.iter().enumerate().all(|(i,b)| *b == (i%256) as u8));
    assert!(capture.stderr.iter().enumerate().all(|(i,b)| *b == 255-(i%256) as u8));
    assert!(baseline.is_some() && after.is_some() && active_peak.is_some() && during > 0 && failures == 0, "M1 host observation incomplete");
    let [a,b,c] = slots.map(|s| s.and_then(|r| r.ok()).expect("M1 held job observation unavailable"));
    // A capture-host sample cannot be attributed outside this Job unless all
    // three observations explicitly establish nonmembership.
    let outside_job = !a.capture_host_is_member && !b.capture_host_is_member && !c.capture_host_is_member;
    println!("M1_ATTRIBUTION capture_host_outside_held_job={outside_job}");
    assert!(outside_job, "M1 outside-Job host attribution unestablished");
    assert_eq!(a.root_is_member, Some(true));
    assert_eq!(b.root_is_member, Some(true));
    assert_eq!(b.root_wait_status, Some(0));
    assert_eq!(b.root_exit_query_ok, Some(true));
    assert_eq!(b.root_exit_code, Some(23));
    let members = c.members.as_ref().expect("M1 member snapshot missing");
    assert!(members.query_ok && members.complete && members.root_id_known);
    assert_eq!(c.root_is_member, None);
    let later = settlement.as_ref().expect("M1 bounded settlement missing");
    // Lifetime totals may include exited system helpers. They must not regress;
    // they are not substituted for final active=0 and a complete empty list.
    let nondecreasing = a.total_processes > 0 && a.total_processes <= b.total_processes
        && b.total_processes <= c.total_processes && later.lifetime_totals_nondecreasing
        && later.final_total.is_some_and(|total| total >= c.total_processes);
    println!("M1_LIFETIME_TOTALS nondecreasing={nondecreasing}");
    assert!(nondecreasing, "M1 lifetime accounting inconsistent");
    assert_eq!(later.final_active, Some(0));
    assert_eq!(later.final_assigned, Some(0));
    assert_eq!(later.final_listed, Some(0));
    println!("M1_MEASUREMENT baseline={} sampled_peak={} active_interval_sampled_peak={} after={} active_interval_samples={} before={a:?} exit={b:?} drained={c:?} settlement={later:?}",
        baseline.unwrap(), peak, active_peak.unwrap(), after.unwrap(), during);
    // Only a fully qualified observation may remove these two fixture-owned trees.
    // A failing assertion above leaves both paths available for failure collection.
    let w = std::fs::remove_dir_all(&workspace).is_ok();
    let h = std::fs::remove_dir_all(&home).is_ok();
    println!("M1_DISPOSITION held_job_settled={settled} directories_removed={} ready={ready}", w && h);
    assert!(w && h, "M1 owned directory cleanup failed");
}
