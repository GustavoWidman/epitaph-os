//! Reuse translations across exec, including the interpreter and libc.
use cases::translator::{installed_once, FOREIGN};
use std::{fs, io::Write, process::Command};
epitaph::native!();

const DIR: &str = "/tmp/translations";
const CACHE: &str = "EPITAPH_TRANSLATOR_CACHE";
const TRUE: &str = "/nix/profile/bin/true";

fn counts(path: &str, args: &[&str]) -> (usize, usize, usize) {
    let output = Command::new(path)
        .args(args)
        .env(CACHE, DIR)
        .env("EPITAPH_TRANSLATE_LOG", "1")
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{path} {} {log}", output.status);
    let field = |name: &str| {
        log.rsplit_once(name)
            .unwrap_or_else(|| panic!("{path} {log}"))
            .1
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap()
    };
    assert!(log.contains("dirty=false"), "{path} {args:?} {log:?}");
    (field("generated="), field("restored="), field("relocated="))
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

fn library() {
    const PATH: &str = "/tmp/fixture.text";
    let program = format!("/bin/library-{FOREIGN}");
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
    counts(&program, &["b", "2"]);
    fs::write("/tmp/new.text", image(3)).unwrap();
    fs::rename("/tmp/new.text", PATH).unwrap();
    counts(&program, &["a", "3"]);
    fs::write(PATH, &image(4)[..4104]).unwrap();
    counts(&program, &["b", "4"]);
    fs::remove_file(PATH).unwrap();
}

fn main() {
    installed_once(|| {
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700)
            .create(DIR)
            .unwrap();
        let cold = counts(TRUE, &[]);
        let warm = counts(TRUE, &[]);

        writeln!(
            fs::File::create("/dev/console").unwrap(),
            "true (generated, restored, relocated) cold {cold:?} warm {warm:?}"
        )
        .unwrap();
        assert!(
            cold.0 > 100 && cold.1 == 0 && warm.1 > cold.0 * 9 / 10 && warm.0 < cold.0 / 10,
            "{cold:?} {warm:?}"
        );
        let file = fs::read_dir(DIR).unwrap().next().unwrap().unwrap().path();
        let valid = fs::read(&file).unwrap();
        let off = Command::new(TRUE)
            .env_remove(CACHE)
            .env("EPITAPH_TRANSLATE_LOG", "1")
            .output()
            .unwrap();
        assert!(off.status.success() && off.stderr.is_empty());
        assert_eq!(fs::read(&file).unwrap(), valid);
        for bit in 0..8 {
            let mut corrupt = valid.clone();
            corrupt[valid.len() * (bit + 1) / 9] ^= 1 << bit;
            fs::write(&file, corrupt).unwrap();
            assert_eq!(counts(TRUE, &[]).1, 0);
        }
        fs::write(&file, &valid[..valid.len() / 2]).unwrap();
        assert_eq!(counts(TRUE, &[]).1, 0);
        fs::write(&file, fs::read(TRUE).unwrap()).unwrap();
        assert_eq!(counts(TRUE, &[]).1, 0);
        assert!(counts("/nix/profile/bin/bash", &["--norc", "-c", "true"]).1 > 100);
        fs::remove_file(&file).unwrap();
        let children: Vec<_> = (0..4)
            .map(|_| Command::new(TRUE).env(CACHE, DIR).spawn().unwrap())
            .collect();
        for mut child in children {
            assert!(child.wait().unwrap().success());
        }
        assert!(counts(TRUE, &[]).1 > cold.0 * 9 / 10);
        assert_eq!(fs::read_dir(DIR).unwrap().count(), 1);
        counts(
            "/nix/profile/bin/bash",
            &[
                "--norc",
                "-ec",
                "(/nix/profile/bin/true); exec /nix/profile/bin/true",
            ],
        );
        fs::remove_file(&file).unwrap();
        library();
        fs::remove_dir_all(DIR).unwrap();
    });
}
