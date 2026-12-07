//! INACTIVE, REVIEW REQUIRED. Proposed cfg(test) legacy capture observation seam.
//! Not compiled, imported, or executed. No process/job mutation.
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    QueryInformationJobObject, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
};

#[derive(Debug)]
pub(crate) struct JobObservation {
    pub limit_flags: u32,
    pub job_memory_limit: usize,
    pub peak_job_memory_used: usize,
    pub active_processes: u32,
    pub total_processes: u32,
    pub root_id_known: bool,
    pub root_wait_status: Option<u32>,
    pub root_wait_error: Option<u32>,
    pub root_exit_query_ok: Option<bool>,
    pub root_exit_code: Option<u32>,
    pub root_exit_error: Option<u32>,
    pub members: Option<MemberSnapshot>,
    pub root_is_member: Option<bool>,
    pub capture_host_is_member: bool,
    pub capture_host_private_commit: usize,
}

#[repr(C)]
struct ProcessMemoryCountersEx {
    cb: u32,
    page_fault_count: u32,
    peak_working_set: usize,
    working_set: usize,
    quota_peak_paged_pool: usize,
    quota_paged_pool: usize,
    quota_peak_nonpaged_pool: usize,
    quota_nonpaged_pool: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_usage: usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> HANDLE;
    fn GetCurrentProcessId() -> u32;
    fn GetProcessId(process: HANDLE) -> u32;
    fn WaitForSingleObject(process: HANDLE, milliseconds: u32) -> u32;
    fn GetExitCodeProcess(process: HANDLE, code: *mut u32) -> i32;
    fn GetLastError() -> u32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> HANDLE;
    fn CloseHandle(handle: HANDLE) -> i32;
    fn GetProcessTimes(process: HANDLE, created: *mut FILETIME, exited: *mut FILETIME,
        kernel: *mut FILETIME, user: *mut FILETIME) -> i32;
    fn QueryFullProcessImageNameW(process: HANDLE, flags: u32, name: *mut u16, size: *mut u32) -> i32;
    fn IsProcessInJob(process: HANDLE, job: HANDLE, result: *mut i32) -> i32;
    fn K32GetProcessMemoryInfo(process: HANDLE, counters: *mut c_void, size: u32) -> i32;
}

fn membership(process: HANDLE, job: HANDLE) -> std::io::Result<bool> {
    let mut member = 0i32;
    if unsafe { IsProcessInJob(process, job, &mut member) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(member != 0)
}

// Caller must hold both handles alive for the duration of this call. This
// function borrows only; it never duplicates, closes, assigns or terminates.
pub(crate) unsafe fn observe_held_job(
    job: HANDLE,
    root: Option<HANDLE>,
    known_root_id: Option<u32>,
) -> std::io::Result<JobObservation> {
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
    if unsafe { QueryInformationJobObject(job, JobObjectExtendedLimitInformation,
        (&mut limits as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
        size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32, std::ptr::null_mut()) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { QueryInformationJobObject(job, JobObjectBasicAccountingInformation,
        (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
        size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32, std::ptr::null_mut()) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let host = unsafe { GetCurrentProcess() };
    let (root_wait_status, root_wait_error) = match root {
        Some(handle) => {
            let status = unsafe { WaitForSingleObject(handle, 0) };
            let error = if status == u32::MAX { Some(unsafe { GetLastError() }) } else { None };
            (Some(status), error)
        }
        None => (None, None),
    };
    let (root_exit_query_ok, root_exit_code, root_exit_error) = match root {
        Some(handle) => {
            let mut code = 0u32;
            let ok = unsafe { GetExitCodeProcess(handle, &mut code) } != 0;
            (Some(ok), ok.then_some(code), if ok { None } else { Some(unsafe { GetLastError() }) })
        }
        None => (None, None, None),
    };
    let members = if root.is_none() { Some(unsafe { member_snapshot(job, known_root_id, true) }) } else { None };
    Ok(JobObservation {
        limit_flags: limits.BasicLimitInformation.LimitFlags,
        job_memory_limit: limits.JobMemoryLimit,
        peak_job_memory_used: limits.PeakJobMemoryUsed,
        active_processes: accounting.ActiveProcesses,
        total_processes: accounting.TotalProcesses,
        root_id_known: known_root_id.is_some(),
        root_wait_status,
        root_wait_error,
        root_exit_query_ok,
        root_exit_code,
        root_exit_error,
        members,
        root_is_member: root.map(|process| membership(process, job)).transpose()?,
        capture_host_is_member: membership(host, job)?,
        capture_host_private_commit: host_private_commit()?,
    })
}

pub(crate) fn host_private_commit() -> std::io::Result<usize> {
    let mut memory: ProcessMemoryCountersEx = unsafe { zeroed() };
    memory.cb = size_of::<ProcessMemoryCountersEx>() as u32;
    let host = unsafe { GetCurrentProcess() };
    let cb = memory.cb;
    if unsafe { K32GetProcessMemoryInfo(host, (&mut memory as *mut ProcessMemoryCountersEx).cast(), cb) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(memory.private_usage)
}

#[derive(Debug, Default)]
pub(crate) struct SettlementObservation {
    pub budget_ms: u64,
    pub interval_ms: u64,
    pub maximum_samples: u32,
    pub samples: u32,
    pub elapsed_ms: u128,
    pub reached_empty: bool,
    pub observation_failed: bool,
    pub error_code: Option<u32>,
    pub final_active: Option<u32>,
    pub final_total: Option<u32>,
    pub final_assigned: Option<u32>,
    pub final_listed: Option<u32>,
    pub final_list_complete: bool,
    pub root_id_known: bool,
    pub final_host_member: Option<bool>,
    pub lifetime_totals_nondecreasing: bool,
}

// Test-only natural-settlement observation on the SAME borrowed Job. The caller
// must first release every process-query handle opened by the immediate sample.
// No process handle is opened here. No kill, limit, membership or launch changes.
// Query calls are synchronous; the monotonic budget is checked before/after
// each snapshot. It bounds acceptance, not an uninterruptible OS call's latency.
pub(crate) unsafe fn observe_settlement(
    job: HANDLE, root_id: Option<u32>, previous_total: u32,
) -> SettlementObservation {
    use std::time::{Duration, Instant};
    let budget = Duration::from_millis(5_000);
    let interval = Duration::from_millis(50);
    let start = Instant::now();
    let mut prior_total = previous_total;
    let mut result = SettlementObservation {
        budget_ms: 5_000, interval_ms: 50, maximum_samples: 101,
        lifetime_totals_nondecreasing: true, ..Default::default()
    };
    while result.samples < result.maximum_samples && start.elapsed() < budget {
        result.samples += 1;
        let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
        if unsafe { QueryInformationJobObject(job, JobObjectBasicAccountingInformation,
            (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
            size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32, std::ptr::null_mut()) } == 0 {
            result.error_code = Some(unsafe { GetLastError() });
            result.observation_failed = true;
            break;
        }
        result.final_active = Some(accounting.ActiveProcesses);
        result.final_total = Some(accounting.TotalProcesses);
        if accounting.TotalProcesses < prior_total {
            result.lifetime_totals_nondecreasing = false;
            result.observation_failed = true;
            break;
        }
        prior_total = accounting.TotalProcesses;
        // false is essential: this path does NOT reopen a listed process.
        let members = unsafe { member_snapshot(job, root_id, false) };
        result.final_assigned = Some(members.assigned);
        result.final_listed = Some(members.listed);
        result.final_list_complete = members.complete;
        result.root_id_known = members.root_id_known;
        if !members.query_ok || !members.complete || !members.root_id_known {
            result.error_code = members.query_error;
            result.observation_failed = true;
            break;
        }
        match membership(unsafe { GetCurrentProcess() }, job) {
            Ok(member) => result.final_host_member = Some(member),
            Err(error) => {
                result.error_code = error.raw_os_error().map(|e| e as u32);
                result.observation_failed = true;
                break;
            }
        }
        if start.elapsed() <= budget && accounting.ActiveProcesses == 0
            && members.assigned == 0 && members.listed == 0
            && result.final_host_member == Some(false) {
            result.reached_empty = true;
            break;
        }
        if result.samples >= result.maximum_samples { break; }
        let remaining = budget.saturating_sub(start.elapsed());
        if remaining.is_zero() { break; }
        std::thread::sleep(interval.min(remaining));
    }
    result.elapsed_ms = start.elapsed().as_millis();
    result
}

// One fixed-capacity query. PID comparisons are numeric classifications only;
// they do not claim a held identity for a listed member after root-handle close.
#[repr(C)]
struct ProcessIdBuffer {
    assigned: u32,
    listed: u32,
    ids: [usize; 16],
}
#[derive(Debug)]
pub(crate) struct MemberSnapshot {
    pub query_ok: bool,
    pub query_error: Option<u32>,
    pub returned_bytes: u32,
    pub assigned: u32,
    pub listed: u32,
    pub complete: bool,
    pub root_id_known: bool,
    pub root_pid_matches: u32,
    pub host_pid_matches: u32,
    pub other_pid_count: u32,
    pub other_observation: Option<OpenedMemberObservation>,
}
pub(crate) unsafe fn process_id(process: HANDLE) -> Option<u32> {
    let id = unsafe { GetProcessId(process) };
    (id != 0).then_some(id)
}
unsafe fn member_snapshot(job: HANDLE, root_id: Option<u32>, classify_other: bool) -> MemberSnapshot {
    let mut buffer: ProcessIdBuffer = unsafe { zeroed() };
    let mut returned_bytes = 0u32;
    let ok = unsafe { QueryInformationJobObject(job,
        windows_sys::Win32::System::JobObjects::JobObjectBasicProcessIdList,
        (&mut buffer as *mut ProcessIdBuffer).cast(), size_of::<ProcessIdBuffer>() as u32,
        &mut returned_bytes) } != 0;
    let error = if ok { None } else { Some(unsafe { GetLastError() }) };
    let header_bytes = std::mem::offset_of!(ProcessIdBuffer, ids);
    let complete = ok && buffer.listed <= 16 && buffer.assigned == buffer.listed
        && (returned_bytes as usize) <= size_of::<ProcessIdBuffer>()
        && (returned_bytes as usize) >= header_bytes + (buffer.listed as usize) * size_of::<usize>();
    let host_id = unsafe { GetCurrentProcessId() } as usize;
    let mut root_matches = 0u32;
    let mut host_matches = 0u32;
    let mut other = 0u32;
    let mut other_id = None;
    if complete {
        for id in &buffer.ids[..buffer.listed as usize] {
            if root_id.is_some_and(|root| *id == root as usize) { root_matches += 1; }
            else if *id == host_id { host_matches += 1; }
            else { other += 1; other_id = Some(*id); }
        }
    }
    // The original accounting/list values above are never replaced. Opening a
    // process itself retains a reference, so no later settlement is inferred.
    let other_observation = if classify_other && complete && root_id.is_some() && other == 1 {
        other_id.map(|id| unsafe { observe_one_member(job, id) })
    } else { None };
    MemberSnapshot { query_ok: ok, query_error: error, returned_bytes, assigned: buffer.assigned,
        listed: buffer.listed, complete, root_id_known: root_id.is_some(),
        root_pid_matches: root_matches, host_pid_matches: host_matches, other_pid_count: other,
        other_observation }
}

#[derive(Debug)]
pub(crate) enum ImagePathClass {
    ConhostSystem32,
    OpenConsoleSystem32,
    WerFaultSystem32,
    WerFaultSysWow64,
    WerMgrSystem32,
    Unlisted,
}
#[derive(Debug, Default)]
pub(crate) struct OpenedMemberObservation {
    pub pid_in_dword_range: bool,
    pub open_attempted: bool,
    pub open_ok: bool,
    pub open_error: Option<u32>,
    pub pid_matches: bool,
    pub pid_error: Option<u32>,
    pub member_before: Option<bool>,
    pub member_before_error: Option<u32>,
    pub member_after: Option<bool>,
    pub member_after_error: Option<u32>,
    pub creation_before_ok: bool,
    pub creation_before_error: Option<u32>,
    pub creation_after_ok: bool,
    pub creation_after_error: Option<u32>,
    pub creation_consistent: bool,
    pub held_identity_checks_passed: bool,
    pub wait_status: Option<u32>,
    pub wait_error: Option<u32>,
    pub exit_query_ok: Option<bool>,
    pub exit_code: Option<u32>,
    pub exit_error: Option<u32>,
    pub image_query_ok: Option<bool>,
    pub image_error: Option<u32>,
    pub image_buffer_valid: Option<bool>,
    pub image_path_class: Option<ImagePathClass>,
    pub close_ok: Option<bool>,
    pub close_error: Option<u32>,
}
struct OwnedQueryHandle(Option<HANDLE>);
impl OwnedQueryHandle {
    fn close_once(&mut self) -> (bool, Option<u32>) {
        let handle = self.0.take().expect("owned query handle");
        let ok = unsafe { CloseHandle(handle) } != 0;
        let error = if ok { None } else { Some(unsafe { GetLastError() }) };
        (ok, error)
    }
}
impl Drop for OwnedQueryHandle {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() { unsafe { CloseHandle(handle); } }
    }
}
unsafe fn member_check(process: HANDLE, job: HANDLE) -> (Option<bool>, Option<u32>) {
    let mut value = 0i32;
    if unsafe { IsProcessInJob(process, job, &mut value) } == 0 {
        (None, Some(unsafe { GetLastError() }))
    } else { (Some(value != 0), None) }
}
unsafe fn creation_time(process: HANDLE) -> (Option<u64>, Option<u32>) {
    let (mut created, mut exited, mut kernel, mut user): (FILETIME, FILETIME, FILETIME, FILETIME)
        = unsafe { zeroed() };
    if unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        (None, Some(unsafe { GetLastError() }))
    } else {
        (Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime)), None)
    }
}
// Exact path labels only, never provenance/signature acceptance. The raw path,
// PID and timestamps stay private to this one call and are never printed.
fn path_class(path: &str) -> ImagePathClass {
    if path.eq_ignore_ascii_case(r"C:\Windows\System32\conhost.exe") { ImagePathClass::ConhostSystem32 }
    else if path.eq_ignore_ascii_case(r"C:\Windows\System32\OpenConsole.exe") { ImagePathClass::OpenConsoleSystem32 }
    else if path.eq_ignore_ascii_case(r"C:\Windows\System32\WerFault.exe") { ImagePathClass::WerFaultSystem32 }
    else if path.eq_ignore_ascii_case(r"C:\Windows\SysWOW64\WerFault.exe") { ImagePathClass::WerFaultSysWow64 }
    else if path.eq_ignore_ascii_case(r"C:\Windows\System32\wermgr.exe") { ImagePathClass::WerMgrSystem32 }
    else { ImagePathClass::Unlisted }
}
// One listed other member only. No enumeration, retries, sleeps, termination,
// handle inheritance, privilege adjustment or additional Job accounting query.
// A held identity does not make the earlier list-to-open interval atomic.
unsafe fn observe_one_member(job: HANDLE, listed_id: usize) -> OpenedMemberObservation {
    let mut result = OpenedMemberObservation::default();
    let Ok(pid) = u32::try_from(listed_id) else { return result; };
    if pid == 0 { return result; }
    result.pid_in_dword_range = true;
    result.open_attempted = true;
    let handle = unsafe { OpenProcess(0x0010_0000 | 0x1000, 0, pid) };
    if handle.is_null() {
        result.open_error = Some(unsafe { GetLastError() });
        return result;
    }
    let mut owned = OwnedQueryHandle(Some(handle));
    result.open_ok = true;
    let held_pid = unsafe { GetProcessId(handle) };
    result.pid_error = if held_pid == 0 { Some(unsafe { GetLastError() }) } else { None };
    result.pid_matches = held_pid == pid;
    (result.member_before, result.member_before_error) = unsafe { member_check(handle, job) };
    let (before, before_error) = unsafe { creation_time(handle) };
    result.creation_before_ok = before.is_some();
    result.creation_before_error = before_error;
    let mut candidate_class = None;
    if result.pid_matches && result.member_before == Some(true) && before.is_some() {
        let wait = unsafe { WaitForSingleObject(handle, 0) };
        result.wait_error = if wait == u32::MAX { Some(unsafe { GetLastError() }) } else { None };
        result.wait_status = Some(wait);
        let mut code = 0u32;
        let exit_ok = unsafe { GetExitCodeProcess(handle, &mut code) } != 0;
        result.exit_error = if exit_ok { None } else { Some(unsafe { GetLastError() }) };
        result.exit_query_ok = Some(exit_ok);
        result.exit_code = exit_ok.then_some(code);
        let mut name = [0u16; 512];
        let mut size = name.len() as u32;
        let image_ok = unsafe { QueryFullProcessImageNameW(handle, 0, name.as_mut_ptr(), &mut size) } != 0;
        result.image_error = if image_ok { None } else { Some(unsafe { GetLastError() }) };
        result.image_query_ok = Some(image_ok);
        if image_ok {
            let bounded = size > 0 && (size as usize) < name.len() && name[size as usize] == 0;
            if bounded {
                let decoded = String::from_utf16(&name[..size as usize]).ok();
                result.image_buffer_valid = Some(decoded.is_some());
                candidate_class = decoded.as_deref().map(path_class);
            } else { result.image_buffer_valid = Some(false); }
        }
    }
    (result.member_after, result.member_after_error) = unsafe { member_check(handle, job) };
    let (after, after_error) = unsafe { creation_time(handle) };
    result.creation_after_ok = after.is_some();
    result.creation_after_error = after_error;
    result.creation_consistent = before.is_some() && before == after;
    result.held_identity_checks_passed = result.pid_matches && result.creation_consistent
        && result.member_before == Some(true) && result.member_after == Some(true);
    if result.held_identity_checks_passed { result.image_path_class = candidate_class; }
    let (close_ok, close_error) = owned.close_once();
    result.close_ok = Some(close_ok);
    result.close_error = close_error;
    result
}
