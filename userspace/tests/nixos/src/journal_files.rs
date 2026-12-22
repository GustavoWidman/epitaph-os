//! Write a compact journal on the guest disk, then query it with systemd.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};

use journal::hash::keyed;
use journal::{Mapping, Writer};
use unit::journal::{native, Id, Identity};
use unit::manager::Clock;

mod storage;

const LIMIT: u64 = 1 << 20;
const BINARY: &[u8] = b"\xff\0first\nsecond";

fn run(reader: &str, args: &[&str]) -> Vec<u8> {
    let result = Command::new(reader).args(args).output().unwrap();
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}

fn append(writer: &mut Writer<Mapping>, identity: &Identity, i: u64, collision: &str) -> String {
    let mut packet = format!(
        "MESSAGE=item-{i}\nKIND=common\nKIND=group-{}\nDUP=same\nDUP=same\n{collision}\nBLOB\n",
        i % 2
    )
    .into_bytes();
    packet.extend((BINARY.len() as u64).to_le_bytes());
    packet.extend(BINARY);
    packet.push(b'\n');
    let (mut record, rest) = native(&packet).unwrap();
    assert!(rest.is_empty());
    record.entry.unit = Some("fixture.service".into());
    let mut fields = Vec::new();
    record.fields(identity, |key, value| {
        fields.push([key.as_bytes(), b"=", value].concat())
    });
    fields.push([b"LARGE=".as_slice(), &[0xff; 4096]].concat());
    let clock = Clock {
        realtime: 1_800_000_000_000_000 + i,
        monotonic: 1000 + i,
    };
    writer
        .append(i * 2, clock, fields.iter().map(Vec::as_slice))
        .unwrap()
        .to_string()
}

// An inherited descriptor can keep an epoll registration alive after
// PID 1 has dropped the source. A reused file number alone is not a match.
fn check_watches() {
    use std::collections::BTreeSet;
    fn stale() -> BTreeSet<(u64, u64)> {
        let mut bad = BTreeSet::new();
        let mut count = 0;
        for entry in fs::read_dir("/proc/1/fdinfo").unwrap() {
            let Ok(info) = fs::read_to_string(entry.unwrap().path()) else {
                continue;
            };
            for row in info.lines().filter(|line| line.starts_with("tfd:")) {
                let words: Vec<_> = row.split_whitespace().collect();
                let ino = words.iter().find_map(|s| s.strip_prefix("ino:")).unwrap();
                let ino = u64::from_str_radix(ino, 16).unwrap();
                let token = u64::from_str_radix(words[5], 16).unwrap();
                count += 1;
                let current = fs::read_to_string(format!("/proc/1/fdinfo/{}", words[1]))
                    .ok()
                    .and_then(|s| {
                        s.lines()
                            .find_map(|s| s.strip_prefix("ino:")?.trim().parse::<u64>().ok())
                    });
                if current != Some(ino) {
                    bad.insert((token, ino));
                }
            }
        }
        assert!(count > 0);
        bad
    }
    let before = stale();
    if !before.is_empty() {
        // Allow PID 1 to finish handling any concurrent service exits.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let left = &before & &stale();
        assert!(left.is_empty(), "stale epoll registrations: {left:?}");
    }
}

/// Sends a packet to the journal, which looks at the process while it stays.
fn say(packet: &str) {
    let socket = std::os::unix::net::UnixDatagram::unbound().unwrap();
    socket.connect("/run/systemd/journal/socket").unwrap();
    socket
        .send(format!("{}\n", packet.trim_end()).as_bytes())
        .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args[1] == "say" {
        return say(&args[2]);
    }
    let (dir, reader) = (&args[1], &args[2]);
    assert!(run(reader, &["--version"]).starts_with(b"systemd 262 "));
    let identity = Identity {
        boot: Id::uuid(
            fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .unwrap()
                .trim(),
        )
        .unwrap(),
        machine: Id::parse(fs::read_to_string("/etc/machine-id").unwrap().trim()).unwrap(),
        hostname: "fixture".into(),
        stable: true,
    };
    let directory = File::open(dir).unwrap();
    if args.get(3).is_some_and(|mode| mode == "storage") {
        if Path::new("/etc/epitaph/journalctl").exists() {
            check_watches();
        }
        storage::test(Path::new(dir), reader, &identity);
        return;
    }
    if args.get(3).is_some_and(|mode| mode == "history") {
        history(Path::new(dir), reader, &identity);
        let pressure = Path::new(dir).join("pressure");
        fs::create_dir(&pressure).unwrap();
        vacuum(&pressure, &identity);
        return;
    }
    let path = Path::new(dir).join("system.journal");
    let file = format!("--file={}", path.display());
    let create = || {
        Writer::create(
            &directory,
            "system.journal",
            identity.machine,
            identity.boot,
            LIMIT,
        )
    };
    let mut writer = create().unwrap();
    assert!(create().is_err());
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
    let mut header = [0; 40];
    File::open(&path).unwrap().read_exact(&mut header).unwrap();
    assert_eq!(header[16], 0);
    let key = Id::from_bytes(header[24..].try_into().unwrap()).unwrap();
    let bucket = |field: &str| keyed(key, field.as_bytes()) % 2047;
    let first = "COLLISION=0";
    let second = (1..1_000_000)
        .map(|i| format!("COLLISION={i}"))
        .find(|s| bucket(s) == bucket(first))
        .unwrap();
    let mut cursors = Vec::new();
    for i in 1..=69 {
        cursors.push(append(
            &mut writer,
            &identity,
            i,
            if i % 2 == 0 { first } else { &second },
        ));
        if i == 35 {
            writer.offline().unwrap();
            assert_eq!(fs::read(&path).unwrap()[16], 0);
            run(reader, &[&file, "--verify"]);
        }
    }
    writer.post_change().unwrap();
    assert_eq!(fs::read(&path).unwrap()[16], 1);
    let mut child = Command::new(reader)
        .args([&file, "-f", "-n1", "-o", "cat"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    assert_eq!(lines.next().unwrap().unwrap(), "item-69");
    cursors.push(append(&mut writer, &identity, 70, first));
    writer.post_change().unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "item-70");
    child.kill().unwrap();
    child.wait().unwrap();
    writer.offline().unwrap();
    drop(writer);
    assert_eq!(fs::read(&path).unwrap()[16], 0);
    let all: String = (1..=70).map(|i| format!("item-{i}\n")).collect();
    assert_eq!(run(reader, &[&file, "-o", "cat"]), all.as_bytes());
    run(reader, &[&file, "--verify"]);
    assert_eq!(
        run(
            reader,
            &["--directory", dir, "-u", "fixture.service", "-o", "cat"]
        ),
        all.as_bytes()
    );
    let reverse: String = (1..=35)
        .rev()
        .map(|i| format!("item-{}\n", 2 * i))
        .collect();
    assert_eq!(
        run(reader, &[&file, "-r", "-o", "cat", first]),
        reverse.as_bytes()
    );
    let values = String::from_utf8(run(reader, &[&file, "-F", "KIND"])).unwrap();
    let mut values: Vec<_> = values.lines().collect();
    values.sort_unstable();
    assert_eq!(values, ["common", "group-0", "group-1"]);
    assert_eq!(
        run(
            reader,
            &[&file, "--after-cursor", &cursors[67], "-o", "cat"]
        ),
        b"item-69\nitem-70\n"
    );
    let export = run(reader, &[&file, "--cursor", &cursors[69], "-o", "export"]);
    let mut blob = b"BLOB\n".to_vec();
    blob.extend((BINARY.len() as u64).to_le_bytes());
    blob.extend(BINARY);
    blob.push(b'\n');
    let mut large = b"LARGE\n".to_vec();
    large.extend(4096u64.to_le_bytes());
    large.extend([0xff; 4096]);
    large.push(b'\n');
    for field in [
        large,
        blob,
        format!("__CURSOR={}\n", cursors[69]).into_bytes(),
        b"KIND=common\n".to_vec(),
        b"KIND=group-0\n".to_vec(),
        b"MESSAGE=item-70\n".to_vec(),
        b"__SEQNUM=140\n".to_vec(),
        b"DUP=same\n".to_vec(),
    ] {
        assert_eq!(
            export.windows(field.len()).filter(|b| *b == field).count(),
            1,
            "missing or repeated {field:?} in {}",
            String::from_utf8_lossy(&export)
        );
    }
}

fn history(dir: &Path, reader: &str, identity: &Identity) {
    use journal::directory::{Directory, Target};
    use std::os::unix::fs::{symlink, MetadataExt};
    let active = dir.join("system.journal");
    let machine = identity.machine;
    let fd = File::open(dir).unwrap();
    let directory = Directory::new(fd.try_clone().unwrap(), machine).unwrap();
    let create = |target: Target| {
        Writer::create(&fd, &target.name(), machine, identity.boot, LIMIT).unwrap()
    };
    let inspect = |path: &Path| {
        let file = format!("--file={}", path.display());
        assert_eq!(run(reader, &[&file, "-o", "cat"]), b"from-systemd\n");
        run(reader, &[&file, "--verify"]);
    };
    inspect(&active);
    let before = fs::read(&active).unwrap();
    assert_eq!(before[16], 0);
    assert_ne!(before[12] & 11, 0);
    let ino = active.metadata().unwrap().ino();
    let domain = Id::from_bytes(before[72..88].try_into().unwrap()).unwrap();
    let number = |at| u64::from_le_bytes(before[at..at + 8].try_into().unwrap());
    let old = dir.join(format!(
        "system@{domain}-{:016x}-{:016x}.journal",
        number(168),
        number(184)
    ));
    fs::write(&old, b"conflict").unwrap();
    assert_eq!(
        directory.take_over(10).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&old).unwrap(), b"conflict");
    fs::remove_file(&old).unwrap();
    let mut abandoned = create(Target::User(1000));
    append(&mut abandoned, identity, 1, "KEY=test");
    drop(abandoned);
    let orphan = fs::read(dir.join("user-1000.journal")).unwrap();
    drop(create(Target::User(1001)));
    fs::write(dir.join("user-1002.journal"), &before[..100]).unwrap();
    directory.take_over(10).unwrap();
    assert_eq!(fs::read(&old).unwrap(), before);
    assert_eq!(old.metadata().unwrap().ino(), ino);
    inspect(&old);
    let mut found = 0;
    for e in fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path == old {
            continue;
        }
        assert_eq!(path.extension().unwrap(), "journal~");
        let bytes = fs::read(&path).unwrap();
        if path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("user-1000@")
        {
            assert_eq!(bytes, orphan);
        } else {
            assert_eq!(bytes, &before[..100]);
        }
        found += 1;
    }
    assert_eq!(found, 2);
    for at in [12, 40] {
        let mut unknown = before.clone();
        unknown[at] ^= 128;
        fs::write(&active, &unknown).unwrap();
        let ino = active.metadata().unwrap().ino();
        directory.take_over(12).unwrap();
        assert!(!active.exists());
        let saved = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap())
            .find(|e| e.metadata().unwrap().ino() == ino)
            .unwrap()
            .path();
        assert_eq!(saved.extension().unwrap(), "journal~");
        assert_eq!(fs::read(saved).unwrap(), unknown);
    }
    symlink(&old, &active).unwrap();
    assert!(directory.take_over(14).is_err());
    fs::remove_file(&active).unwrap();
    fs::hard_link(&old, &active).unwrap();
    assert!(directory.take_over(14).is_err());
    fs::remove_file(&active).unwrap();
    let mut writer = create(Target::System);
    append(&mut writer, identity, 2, "KEY=test");
    directory.rotate(Target::System, writer, 16).unwrap();
    let rotated = dir.join(format!(
        "system@{}-{:016x}-{:016x}.journal",
        identity.boot, 4, 1_800_000_000_000_002u64
    ));
    assert_eq!(fs::read(&rotated).unwrap()[16], 2);
    let file = format!("--file={}", rotated.display());
    assert_eq!(run(reader, &[&file, "-o", "cat"]), b"item-2\n");
    run(reader, &[&file, "--verify"]);
    // A completed rename alone says nothing about the data fence.
    // Keep an interrupted tail byte-for-byte, but outside clean archives.
    let mut torn = fs::read(&rotated).unwrap();
    torn[16] = 1;
    torn[4096..].fill(0);
    let suffix = rotated
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .strip_prefix("system")
        .unwrap();
    let pending = dir.join(format!("user-1003{suffix}"));
    let other = dir.join(format!(
        "user-1004{}",
        suffix.replace("-0000000000000004-", "-0000000000000005-")
    ));
    fs::write(&pending, &torn).unwrap();
    fs::write(&other, &torn).unwrap();
    let ino = pending.metadata().unwrap().ino();
    directory.take_over(17).unwrap();
    assert!(!pending.exists());
    let saved = fs::read_dir(dir)
        .unwrap()
        .map(Result::unwrap)
        .find(|e| e.metadata().unwrap().ino() == ino)
        .unwrap()
        .path();
    assert_eq!(saved.extension().unwrap(), "journal~");
    assert_eq!(fs::read(saved).unwrap(), torn);
    assert_eq!(fs::read(other).unwrap(), torn);
    assert_eq!(fs::read(rotated).unwrap()[16], 2);
    assert_eq!(fs::read(old).unwrap(), before);
}

fn vacuum(dir: &Path, identity: &Identity) {
    use journal::config::Limits;
    use journal::directory::{Directory, Target};
    use journal::vacuum::{filesystem, page_size};
    use std::os::unix::fs::MetadataExt;
    let fd = File::open(dir).unwrap();
    let directory = Directory::new(fd.try_clone().unwrap(), identity.machine).unwrap();
    let (total, available) = filesystem(&fd).unwrap();
    assert!(total >= available && available > LIMIT);
    let mut metrics = Limits {
        max_files: Some(2),
        max_size: Some(LIMIT),
        ..Limits::default()
    }
    .resolve(total, 0, page_size().unwrap());
    let create = || {
        Writer::create_with(
            &fd,
            "system.journal",
            identity.machine,
            identity.boot,
            journal::FileOptions {
                limit: LIMIT,
                metrics: Some(metrics),
                compress: None,
            },
            |_| Ok(()),
        )
        .unwrap()
    };
    let archive = |n, t| {
        dir.join(format!(
            "system@{}-{n:016x}-{t:016x}.journal",
            identity.boot
        ))
    };
    for (n, t) in [(1, 12), (2, 10), (3, 11)] {
        let mut file = create();
        file.append(
            n,
            Clock {
                realtime: t,
                monotonic: n,
            },
            [b"MESSAGE=x".as_slice()],
        )
        .unwrap();
        assert!(!file.needs_rotation(t + 5, 5));
        assert!(file.needs_rotation(t + 6, 5));
        directory.rotate(Target::System, file, t).unwrap();
    }
    let active = create();
    let bytes: u64 = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap().blocks() * 512)
        .sum();
    assert_eq!(directory.usage().unwrap().used, bytes);
    assert!(bytes > 0);
    let first = archive(1, 12);
    let second = archive(2, 10);
    let third = archive(3, 11);
    let usage = directory
        .vacuum(&metrics, 12, 10, |name| first.file_name().unwrap() == name)
        .unwrap();
    assert_eq!(usage.files, 2);
    assert!(first.exists() && !second.exists() && !third.exists());
    assert_eq!(
        directory
            .vacuum(&metrics, 12, 10, |_| false)
            .unwrap()
            .next_expiry,
        Some(23)
    );
    assert_eq!(
        directory.vacuum(&metrics, 23, 10, |_| false).unwrap().files,
        1
    );
    assert!(!first.exists());
    drop(active);
    let active = dir.join("system.journal");
    fs::write(dir.join("unrecognized.journal"), b"keep").unwrap();
    metrics.max_files = 1;
    assert_eq!(
        directory.vacuum(&metrics, 100, 1, |_| false).unwrap().files,
        2
    );
    assert!(active.exists());
}
