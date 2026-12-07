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
    Ok(JobObservation {
        limit_flags: limits.BasicLimitInformation.LimitFlags,
        job_memory_limit: limits.JobMemoryLimit,
        peak_job_memory_used: limits.PeakJobMemoryUsed,
        active_processes: accounting.ActiveProcesses,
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
