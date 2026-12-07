//! Bounded native fixture; used only by disposable hosted Windows tests.
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::os::windows::process::CommandExt;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetConsoleWindow() -> *mut core::ffi::c_void;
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
