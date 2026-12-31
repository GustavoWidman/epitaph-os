//! The harness builds this with `-Cprofile-generate`, so that each process
//! adds how often it ran each function to a file when it ends.

use std::hint::black_box;
use std::process::Command;
use std::{env, fs};

const CALLS: u64 = 123_457;
const PROCESSES: u64 = 8;
const FILES: &str = "/tmp/counts";

#[inline(never)]
fn called(call: u64) -> u64 {
    black_box(call)
}

fn main() {
    if env::args().len() > 1 {
        for call in 0..CALLS {
            called(call);
        }
        return;
    }

    // With `%m`, all processes of a program add to one file, which they lock
    // and map.
    let program = env::current_exe().unwrap();
    let mut processes = Vec::new();
    for _ in 0..PROCESSES {
        let process = Command::new(&program)
            .arg("call")
            .env("LLVM_PROFILE_FILE", format!("{FILES}/%m.profraw"))
            .spawn();
        processes.push(process.unwrap());
    }
    for mut process in processes {
        assert!(process.wait().unwrap().success());
    }

    let mut files = fs::read_dir(FILES).unwrap();
    let file = files.next().unwrap().unwrap().path();
    assert!(files.next().is_none());
    let counts = fs::read(file).unwrap();
    assert_eq!(counts[..8], *b"\x81rforpl\xff");
    let (words, _) = counts.as_chunks();
    assert!(words.contains(&(CALLS * PROCESSES).to_le_bytes()));
}
