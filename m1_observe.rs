//! INACTIVE, REVIEW REQUIRED. Proposed cfg(test) legacy capture observation seam.
//! Not compiled, imported, or executed. No process/job mutation.
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use windows_sys::Win32::Foundation::HANDLE;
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
    let members = if root.is_none() { Some(unsafe { member_snapshot(job, known_root_id) }) } else { None };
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
}
pub(crate) unsafe fn process_id(process: HANDLE) -> Option<u32> {
    let id = unsafe { GetProcessId(process) };
    (id != 0).then_some(id)
}
unsafe fn member_snapshot(job: HANDLE, root_id: Option<u32>) -> MemberSnapshot {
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
    if complete {
        for id in &buffer.ids[..buffer.listed as usize] {
            if root_id.is_some_and(|root| *id == root as usize) { root_matches += 1; }
            else if *id == host_id { host_matches += 1; }
            else { other += 1; }
        }
    }
    MemberSnapshot { query_ok: ok, query_error: error, returned_bytes, assigned: buffer.assigned,
        listed: buffer.listed, complete, root_id_known: root_id.is_some(),
        root_pid_matches: root_matches, host_pid_matches: host_matches, other_pid_count: other }
}
