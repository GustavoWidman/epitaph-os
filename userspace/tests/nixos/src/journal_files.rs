//! Write a compact journal on the guest disk, then query it with systemd.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};

use journal::hash::keyed;
use journal::{Mapping, Writer};
use unit::journal::{native, Id, Identity};
use unit::manager::Clock;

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
    let clock = Clock {
        realtime: 1_800_000_000_000_000 + i,
        monotonic: 1000 + i,
    };
    writer
        .append(i * 2, clock, fields.iter().map(Vec::as_slice))
        .unwrap()
        .to_string()
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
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
    for field in [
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
