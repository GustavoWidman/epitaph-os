//! Concurrent writers, corrupted snapshots, and mapping invalidation.
use cases::translator::{cache_counts, installed_once, make_cache_dir, CACHE, FOREIGN, STEM};
use std::{fs, io::Write, process::Command};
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
    assert_eq!(fs::read_dir(DIR).unwrap().count(), 1);
}

fn corruption() {
    let small = format!("/bin/c-{FOREIGN}");
    let file = format!("{DIR}/{STEM}");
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
        fs::remove_dir_all(DIR).unwrap();
    });
}
