//! Time a cat to the foreground virtual console. Run only by name.
use std::fs::{self, File};
use std::io::Write;
use std::process::Command;
use std::time::Instant;

fn main() {
    if !std::path::Path::new("/dev/tty0").exists() {
        cases::skip("no virtual consoles");
    }
    let path = "/tmp/console-text";
    let mut text = File::create(path).unwrap();
    let block = vec![b'x'; 1_000_000];
    for _ in 0..100 {
        text.write_all(&block).unwrap();
    }
    drop(text);
    let output = File::options().write(true).open("/dev/tty0").unwrap();
    let start = Instant::now();
    let status = Command::new("/bin/cat")
        .arg(path)
        .stdout(output)
        .status()
        .unwrap();
    let elapsed = start.elapsed();
    fs::remove_file(path).unwrap();
    assert!(status.success());
    let mut console = File::options().write(true).open("/dev/console").unwrap();
    writeln!(console, "bench vt_cat_100mb {} ms", elapsed.as_millis()).unwrap();
}
