//! Bounded native fixture; used only by disposable hosted Windows tests.
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::os::windows::process::CommandExt;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetConsoleWindow() -> *mut core::ffi::c_void;
    fn GetStdHandle(kind: u32) -> *mut core::ffi::c_void;
    fn SetHandleInformation(handle: *mut core::ffi::c_void, mask: u32, flags: u32) -> i32;
    fn GetHandleInformation(handle: *mut core::ffi::c_void, flags: *mut u32) -> i32;
}

// The descendant uses its own NUL streams. Prevent it from retaining the
// parent's otherwise-inheritable capture pipes as additional, unused handles.
// This changes only handles owned by this disposable fixture process.
fn exclude_parent_standard_handles_from_inheritance() -> io::Result<()> {
    for kind in [-10_i32, -11, -12] {
        let handle = unsafe { GetStdHandle(kind as u32) };
        if handle.is_null() || handle as isize == -1 {
            if kind == -10 { continue; }
            return Err(io::Error::other("required fixture output handle absent"));
        }
        if unsafe { SetHandleInformation(handle, 1, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut flags = 0_u32;
        if unsafe { GetHandleInformation(handle, &mut flags) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & 1 != 0 {
            return Err(io::Error::other("fixture handle remains inheritable"));
        }
    }
    Ok(())
}

fn await_file(path: &Path, seconds: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while !path.is_file() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    path.is_file()
}

fn run() -> io::Result<i32> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 4 { return Ok(91); }
    let mode = args[1].to_str().unwrap_or("");
    let workspace = Path::new(&args[2]);
    if !workspace.is_absolute() || !workspace.is_dir() { return Ok(92); }
    // The sandbox is expected to create piped processes without a console.
    if !unsafe { GetConsoleWindow() }.is_null() { return Ok(93); }
    match mode {
        "capture" => {
            let linger = match args[3].to_str() { Some("exit") => false, Some("linger") => true, _ => return Ok(94) };
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            let out: Vec<u8> = (0..=255).collect();
            let err: Vec<u8> = (0..=255).rev().collect();
            for _ in 0..1024 {
                stdout.write_all(&out)?;
                stderr.write_all(&err)?;
            }
            stdout.flush()?;
            stderr.flush()?;
            std::fs::write(workspace.join("output-ready"), b"ready")?;
            if linger { std::thread::sleep(Duration::from_secs(15)); }
            Ok(23)
        }
        "normal-parent" => {
            if args[3] != "bounded" { return Ok(94); }
            exclude_parent_standard_handles_from_inheritance()?;
            let child = Command::new(std::env::current_exe()?)
                .arg("normal-descendant").arg(workspace).arg("bounded")
                .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
                .creation_flags(0x0800_0000) // CREATE_NO_WINDOW; no sandbox policy change.
                .spawn()?;
            // Dropping Child does not terminate it. It remains in the inherited Job.
            drop(child);
            if !await_file(&workspace.join("descendant-ready"), 5) { return Ok(95); }
            io::stdout().write_all(b"NATIVE-NORMAL-PARENT\n")?;
            io::stdout().flush()?;
            Ok(0)
        }
        "normal-descendant" => {
            if args[3] != "bounded" { return Ok(94); }
            std::fs::write(workspace.join("descendant-ready"), std::process::id().to_string())?;
            if !await_file(&workspace.join("descendant-release"), 20) { return Ok(96); }
            std::fs::write(workspace.join("descendant-survived"), b"survived")?;
            Ok(0)
        }
        _ => Ok(94),
    }
}

fn main() {
    // No arbitrary paths, environment or exception diagnostics in public logs.
    std::process::exit(run().unwrap_or(97));
}
