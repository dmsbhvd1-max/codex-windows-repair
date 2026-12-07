//! Inactive M1-only native child; never used for the historical task.
use std::{io::{self, Write}, path::Path, time::Duration};
fn run() -> io::Result<i32> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 3 || args[1] != "m1-simultaneous" { return Ok(91); }
    let root = Path::new(&args[2]);
    if !root.is_absolute() || !root.is_dir() { return Ok(92); }
    std::fs::write(root.join("m1-start"), b"start")?;
    std::thread::scope(|scope| -> io::Result<()> {
        let a = scope.spawn(|| -> io::Result<()> {
            let mut s = io::stdout().lock();
            let b: [u8;8192] = std::array::from_fn(|i| (i % 256) as u8);
            for _ in 0..256 { s.write_all(&b)?; std::thread::sleep(Duration::from_millis(4)); }
            s.flush()
        });
        let b = scope.spawn(|| -> io::Result<()> {
            let mut s = io::stderr().lock();
            let b: [u8;8192] = std::array::from_fn(|i| 255 - (i % 256) as u8);
            for _ in 0..256 { s.write_all(&b)?; std::thread::sleep(Duration::from_millis(4)); }
            s.flush()
        });
        let ra = a.join().map_err(|_| io::Error::other("producer failed"))?;
        let rb = b.join().map_err(|_| io::Error::other("producer failed"))?;
        ra?; rb
    })?;
    std::fs::write(root.join("m1-ready"), b"ready")?;
    Ok(23)
}
fn main() { std::process::exit(run().unwrap_or(97)); }
