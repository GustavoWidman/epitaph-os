//! Concurrent writers, corrupted snapshots, and mapping invalidation.
use cases::trace;
use cases::translator::{
    cache_counts, installed_once, logged_counts, make_cache_dir, snapshot_name, snapshots, CACHE,
    FOREIGN, LOG,
};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::FileExt,
    path::PathBuf,
    process::{Command, Stdio},
};
epitaph::native!();

const DIR: &str = "/tmp/translations-integrity";
const TRUE: &str = "/nix/profile/bin/true";
const SMALL_ARG: &str = "123456789012345";

fn counts(path: &str, args: &[&str]) -> (usize, usize, usize) {
    cache_counts(DIR, path, args)
}

fn image(result: u32) -> Vec<u8> {
    let mut file = vec![0; 8192];
    let code = if FOREIGN == "x86_64" {
        // LEA RAX,[RIP+0] / MOV ECX,[RDX] / MOV EAX,imm32 / RET
        vec![
            0x48,
            0x8d,
            0x05,
            0,
            0,
            0,
            0,
            0x8b,
            0x0a,
            0xb8,
            result as u8,
            0,
            0,
            0,
            0xc3,
        ]
    } else {
        // ADR X0,. / LDR W1,[X2] / MOV W0,imm / RET
        [
            0x10000000,
            0xb9400041,
            0x52800000 | (result << 5),
            0xd65f03c0,
        ]
        .map(u32::to_le_bytes)
        .concat()
    };
    file[4088..4088 + code.len()].copy_from_slice(&code);
    file
}

fn concurrent() {
    make_cache_dir(DIR, 0o700);
    let children: Vec<_> = (0..4)
        .map(|_| Command::new(TRUE).env(CACHE, DIR).spawn().unwrap())
        .collect();
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }
    let warm = counts(TRUE, &[]);
    assert!(warm.1 > 100 && warm.0 < warm.1 / 10, "{warm:?}");
    assert_eq!(fs::read_dir(DIR).unwrap().count(), snapshots(DIR).len());
}

/// Changes the constant from outside, as a debugger does with a breakpoint.
/// The program may not write to that page and nothing tells it.
fn debugged(program: &str, path: &str) -> (usize, usize, usize) {
    let mut child = Command::new(program)
        .args([path, "debugger", "2"])
        .env(CACHE, DIR)
        .env(LOG, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut place = [0; 8];
    let mut output = child.stdout.take().unwrap();
    output.read_exact(&mut place).unwrap();
    let pid = child.id() as i32;
    trace::ptrace(trace::SEIZE, pid, 0, 0).unwrap();
    let memory = fs::OpenOptions::new()
        .write(true)
        .open(format!("/proc/{pid}/mem"))
        .unwrap();
    let byte = if FOREIGN == "x86_64" { 2 } else { 2 << 5 };
    memory
        .write_all_at(&[byte], u64::from_ne_bytes(place))
        .unwrap();
    child.stdin.take().unwrap().write_all(&[0]).unwrap();
    logged_counts(&child.wait_with_output().unwrap(), "debugged")
}

/// A library whose code is not what its file has runs as it is in memory,
/// and the file's translations stay those of the file.
fn patched() {
    const PATH: &str = "/tmp/constant.text";
    let program = format!("/bin/mapped-{FOREIGN}");
    let run = |how: &str, result: &str| counts(&program, &[PATH, how, result]);
    let mut page = vec![0; 4096];
    let code: &[u32] = if FOREIGN == "x86_64" {
        &[0x0000_01b8, 0x0000_c300] // MOV EAX,1; RET
    } else {
        &[0x5280_0020, 0xd65f_03c0] // MOV W0,1; RET
    };
    for (word, bytes) in code.iter().zip(page.chunks_mut(4)) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    fs::write(PATH, page).unwrap();

    make_cache_dir(DIR, 0o700);
    let cold = run("nothing", "1");
    assert!(cold.0 > 0 && cold.1 == 0, "{cold:?}");
    // One file for the program and one for what it maps.
    assert_eq!(snapshots(DIR).len(), 2);
    let warm = run("nothing", "1");
    assert!(warm.0 == 0 && warm.1 > 0, "{warm:?}");
    type Change<'a> = (&'a str, &'a dyn Fn() -> (usize, usize, usize));
    let changes: [Change; 2] = [
        ("write", &|| run("write", "2")),
        ("debugger", &|| debugged(&program, PATH)),
    ];
    for (how, change) in changes {
        for _ in 0..2 {
            assert!(change().1 > 0, "{how}");
        }
        assert_eq!(run("nothing", "1").0, 0, "after {how}");
        // The same where the changed code is the first to be saved. The
        // library has a single function, so its file is the smaller one.
        let size = |path: &PathBuf| fs::metadata(path).unwrap().len();
        let library = snapshots(DIR).into_iter().min_by_key(size).unwrap();
        fs::remove_file(&library).unwrap();
        change();
        assert!(run("nothing", "1").0 > 0, "after {how} without a file");
        assert!(library.exists());
        assert_eq!(run("nothing", "1").0, 0, "after {how} with a new file");
    }

    // Without a number for its descriptor, or with another thread that could
    // take it, the translator reads no file while the program runs.
    for how in ["limit", "thread"] {
        run(how, "1");
        let found = run(how, "1");
        assert!(found.0 > 0 && found.1 > 0, "{how}: {found:?}");
    }
    fs::remove_file(PATH).unwrap();
}

fn corruption() {
    let small = format!("/bin/c-{FOREIGN}");
    let file = format!("{DIR}/{}", snapshot_name(&small, &[SMALL_ARG]));
    make_cache_dir(DIR, 0o700);
    let cold = counts(&small, &[SMALL_ARG]);
    assert!(cold.0 > 0 && cold.1 == 0, "{cold:?}");
    let valid = fs::read(&file).unwrap();
    assert!(valid.len() >= 9, "snapshot too short: {}", valid.len());
    for bit in 0..8 {
        let mut corrupt = valid.clone();
        corrupt[valid.len() * (bit + 1) / 9] ^= 1 << bit;
        fs::write(&file, corrupt).unwrap();
        assert_eq!(counts(&small, &[SMALL_ARG]).1, 0, "bit {bit} flip loaded");
    }
    fs::write(&file, &valid[..valid.len() / 2]).unwrap();
    assert_eq!(
        counts(&small, &[SMALL_ARG]).1,
        0,
        "truncated snapshot loaded"
    );
    fs::write(&file, fs::read(&small).unwrap()).unwrap();
    assert_eq!(counts(&small, &[SMALL_ARG]).1, 0, "ELF snapshot loaded");
}

fn library() {
    const PATH: &str = "/tmp/fixture.text";
    let program = format!("/bin/library-{FOREIGN}");
    make_cache_dir(DIR, 0o700);
    fs::write(PATH, image(1)).unwrap();
    for address in ["a", "b"] {
        assert!(Command::new(&program)
            .args([address, "1"])
            .env_remove(CACHE)
            .status()
            .unwrap()
            .success());
    }
    let cold = counts(&program, &["a", "1"]);
    let warm = counts(&program, &["b", "1"]);
    assert!(warm.2 > 0 && warm.0 < cold.0, "{cold:?} {warm:?}");
    // The same instructions at the same address must miss when mapped
    // writable first, including an anonymous copy sealed with mprotect.
    for mapping in ["c", "d"] {
        let run = || counts(&program, &[mapping, "1"]);
        run();
        let again = run();
        assert!(again.0 >= 2 && again.1 > 0, "{mapping} {again:?}");
    }
    let mut file = fs::OpenOptions::new().write(true).open(PATH).unwrap();
    let before = file.metadata().unwrap();
    file.write_all(&image(2)).unwrap();
    file.set_times(
        fs::FileTimes::new()
            .set_accessed(before.accessed().unwrap())
            .set_modified(before.modified().unwrap()),
    )
    .unwrap();
    assert_eq!(
        file.metadata().unwrap().modified().unwrap(),
        before.modified().unwrap()
    );
    drop(file);
    let rewritten = counts(&program, &["b", "2"]);
    assert!(
        rewritten.1 > 0 && rewritten.0 >= 1,
        "rewritten {rewritten:?}"
    );
    fs::write("/tmp/new.text", image(3)).unwrap();
    fs::rename("/tmp/new.text", PATH).unwrap();
    let renamed = counts(&program, &["a", "3"]);
    assert!(renamed.1 > 0 && renamed.0 >= 1, "renamed {renamed:?}");
    fs::write(PATH, &image(4)[..4104]).unwrap();
    let truncated = counts(&program, &["b", "4"]);
    assert!(
        truncated.1 > 0 && truncated.0 >= 1,
        "truncated {truncated:?}"
    );
    fs::remove_file(PATH).unwrap();
}

fn main() {
    installed_once(|| {
        concurrent();
        corruption();
        library();
        patched();
        fs::remove_dir_all(DIR).unwrap();
    });
}
