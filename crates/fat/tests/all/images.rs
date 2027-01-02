use fat::{BlockDevice, Error, Filesystem, Result, ShortName};
use std::{cell::RefCell, fs, process::Command};

struct Memory(RefCell<Vec<u8>>);
impl BlockDevice for &Memory {
    fn bytes(&self) -> u64 {
        self.0.borrow().len() as u64
    }
    fn read(&self, at: u64, data: &mut [u8]) -> Result<()> {
        data.copy_from_slice(&self.0.borrow()[at as usize..at as usize + data.len()]);
        Ok(())
    }
    fn write(&self, at: u64, data: &[u8]) -> Result<()> {
        self.0.borrow_mut()[at as usize..at as usize + data.len()].copy_from_slice(data);
        Ok(())
    }
    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

impl Memory {
    fn check_state(&self, bits: &str, dirty: bool, free: u32) {
        let data = self.0.borrow();
        let word = |i: usize| u16::from_le_bytes(data[i..i + 2].try_into().unwrap()) as usize;
        let long = |i: usize| u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
        let sector = word(11);
        let start = word(14) * sector;
        assert_eq!(data[if bits == "32" { 65 } else { 37 }] & 1 != 0, dirty);
        if bits == "32" {
            assert_eq!(long(start + 4) & 0x0800_0000 == 0, dirty);
            let info = word(48) * sector;
            assert_eq!(long(info + 488), free);
            let hint = long(info + 492);
            if free == 0 {
                assert_eq!(hint, u32::MAX);
            } else {
                assert!(hint >= 2);
                assert_eq!(long(start + 4 * hint as usize) & 0x0fff_ffff, 0);
            }
        } else if bits == "16" {
            assert_eq!(word(start + 2) & 0x8000 == 0, dirty);
        }
    }
}

#[test]
fn rejects_bad_geometry() {
    for size in [0, 511, 512, 4096] {
        let data = Memory(RefCell::new(vec![0; size]));
        assert!(matches!(
            Filesystem::mount(&data, true, ShortName::Mixed),
            Err(Error::Invalid)
        ));
    }
}

/// Moves directories in the volume `data` of `fs`, which has "nested" in the
/// root and in each "nested" down to the directory `low`.
fn never_below_itself(data: &Memory, fs: &mut Filesystem<&Memory>, low: u32) {
    let root = fs.root();
    let first = fs.lookup(root, "nested").unwrap();
    let second = fs.open(&first).unwrap().directory().unwrap();
    for (from, to) in [(root, low), (second, low), (root, second)] {
        for replace in [false, true] {
            let moved = fs.rename(from, "nested", to, "new", replace);
            assert!(matches!(moved, Err(Error::Invalid)));
        }
    }
    fs.create(low, "leaf", true, false, 0).unwrap();
    fs.rename(low, "leaf", root, "leaf", false).unwrap();
    fs.rename(root, "leaf", second, "leaf", false).unwrap();

    // The first entry after `.` and `..` is the next "nested".
    let next = fs.lookup(second, "nested").unwrap().position as usize;
    let above = next - 32..next;
    let mut damaged = data.0.borrow()[above.clone()].to_vec();
    assert_eq!(&damaged[..3], b".. ");
    damaged[26..28].copy_from_slice(&(low as u16).to_le_bytes());
    let intact = data.0.borrow()[above.clone()].to_vec();
    data.0.borrow_mut()[above.clone()].copy_from_slice(&damaged);
    let moved = fs.rename(second, "leaf", low, "leaf", false);
    assert!(matches!(moved, Err(Error::Corrupt)));
    data.0.borrow_mut()[above].copy_from_slice(&intact);

    let leaf = fs.remove(second, "leaf", true).unwrap();
    fs.release(fs.open(&leaf).unwrap()).unwrap();
}

#[test]
fn interchange() {
    for tool in ["mkfs.fat", "mcopy", "mdir", "fsck.fat"] {
        if Command::new(tool).arg("--help").output().is_err() {
            eprintln!("skipped: missing {tool}");
            return;
        }
    }
    let temp = std::env::temp_dir().join(format!("fat-{}", std::process::id()));
    fs::create_dir_all(&temp).unwrap();
    let run = |command: &str, args: &[&str]| {
        let out = Command::new(command)
            .current_dir(&temp)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{command} {args:?}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    for (bits, mib) in [("12", 2), ("16", 16), ("32", 64)] {
        let image = temp.join("disk");
        fs::File::create(&image)
            .unwrap()
            .set_len(mib << 20)
            .unwrap();
        run("mkfs.fat", &["-F", bits, "disk"]);
        fs::write(temp.join("seed"), b"seed").unwrap();
        for name in ["lower.txt", "Long name one.conf", "Long name two.conf"] {
            run("mcopy", &["-i", "disk", "seed", &format!("::{name}")]);
        }
        let data = Memory(RefCell::new(fs::read(&image).unwrap()));
        let mut fs = Filesystem::mount(&data, true, ShortName::Mixed).unwrap();
        data.check_state(bits, true, fs.stats().free);
        let root = fs.root();
        assert_eq!(fs.lookup(root, "LOWER.TXT").unwrap().name, "lower.txt");
        let entry = fs.lookup(root, "long name TWO.conf").unwrap();
        assert!(entry.alias.contains("~2"));
        let mut buf = [0; 4];
        fs.read(&fs.open(&entry).unwrap(), 0, &mut buf).unwrap();
        assert_eq!(&buf, b"seed");
        let now = 1700000001;
        let mut parent = root;
        for _ in 0..10 {
            let e = fs.create(parent, "nested", true, false, now).unwrap();
            parent = fs.open(&e).unwrap().directory().unwrap();
        }
        let free = fs.stats().free;
        never_below_itself(&data, &mut fs, parent);
        assert_eq!(fs.stats().free, free);
        for i in 0..64 {
            let e = fs
                .create(
                    parent,
                    &format!("Version number {i}.conf"),
                    false,
                    false,
                    now,
                )
                .unwrap();
            assert!(e.alias.contains('~'));
        }
        assert!(fs.stats().free < free);
        for i in 0..64 {
            let e = fs
                .remove(parent, &format!("Version number {i}.conf"), false)
                .unwrap();
            fs.release(fs.open(&e).unwrap()).unwrap();
        }
        assert_eq!(fs.stats().free, free);
        let e = fs.create(parent, "boot.efi", false, false, now).unwrap();
        assert_eq!(data.0.borrow()[e.position as usize + 12], 24);
        let mut file = fs.open(&e).unwrap();
        assert_eq!(file.mtime(), now - 1);
        let payload: Vec<_> = (0..if bits == "12" { 1 << 20 } else { 5 << 20 })
            .map(|i| i as u8)
            .collect();
        fs.write(&mut file, 0, &payload, now).unwrap();
        fs.remount(false).unwrap();
        assert!(!fs.writable());
        data.check_state(bits, false, fs.stats().free);
        assert_eq!(fs.write(&mut file, 0, b"x", now), Err(Error::ReadOnly));
        fs.remount(true).unwrap();
        assert!(fs.writable());
        data.check_state(bits, true, fs.stats().free);
        fs.truncate(&mut file, 1000, now).unwrap();
        fs.write(&mut file, 2048, &payload[2048..], now).unwrap();
        let name = "Épitaph generation 🚀.efi";
        fs.create(root, name, false, false, now).unwrap();
        assert!(matches!(
            fs.rename(parent, "boot.efi", root, name, false),
            Err(Error::Exists)
        ));
        let (_, to, victim) = fs.rename(parent, "boot.efi", root, name, true).unwrap();
        file.moved(&to);
        fs.release(fs.open(&victim.unwrap()).unwrap()).unwrap();
        assert_eq!(
            fs.lookup(root, "éPITAPH GENERATION 🚀.EFI")
                .unwrap()
                .position,
            to.position
        );
        let e = fs.create(root, "fill", false, false, now).unwrap();
        let mut fill = fs.open(&e).unwrap();
        let available = u64::from(fs.stats().free) * u64::from(fs.stats().cluster_bytes);
        fs.truncate(&mut fill, available, now).unwrap();
        assert_eq!(fs.stats().free, 0);
        data.check_state(bits, true, 0);
        assert_eq!(
            fs.write(&mut fill, available, &[1], now),
            Err(Error::NoSpace)
        );
        let cluster = u64::from(fs.stats().cluster_bytes);
        let old = available - cluster - 8;
        fs.write(&mut fill, old, &[9; 8], now).unwrap();
        fs.truncate(&mut fill, old, now).unwrap();
        assert_eq!(
            fs.truncate(&mut fill, available + 1, now),
            Err(Error::NoSpace)
        );
        assert_eq!(
            fs.write(&mut fill, available, &[1], now),
            Err(Error::NoSpace)
        );
        assert_eq!(fill.size(), old);
        assert_eq!(fs.stats().free, 1);
        let n = fs.write(&mut fill, available - 4, b"abcdef", now).unwrap();
        assert_eq!(n, 4);
        assert_eq!(fill.size(), available);
        assert_eq!(fs.stats().free, 0);
        data.check_state(bits, true, 0);
        assert_eq!(
            fs.write(&mut fill, available, &[1], now),
            Err(Error::NoSpace)
        );
        let saved = fs.open(&fs.lookup(root, "fill").unwrap()).unwrap();
        let mut tail = vec![1; (available - old) as usize];
        assert_eq!(fs.read(&saved, old, &mut tail).unwrap(), tail.len());
        assert!(tail[..tail.len() - 4].iter().all(|&b| b == 0));
        assert_eq!(&tail[tail.len() - 4..], b"abcd");
        fs.remove(root, "fill", false).unwrap();
        fs.release(fill).unwrap();
        fs.unmount().unwrap();
        data.check_state(bits, false, fs.stats().free);
        assert_eq!(fs.truncate(&mut file, 0, now), Err(Error::ReadOnly));
        let mut expected = payload;
        expected[1000..2048].fill(0);
        let fs = Filesystem::mount(&data, false, ShortName::Mixed).unwrap();
        let entry = fs.lookup(root, name).unwrap();
        let mut actual = vec![0; expected.len()];
        fs.read(&fs.open(&entry).unwrap(), 0, &mut actual).unwrap();
        assert_eq!(actual, expected);
        fs::write(&image, &*data.0.borrow()).unwrap();
        run("fsck.fat", &["-n", "disk"]);
        let tree = run("mdir", &["-i", "disk", "-b", "-s", "::/"]);
        let tree = String::from_utf8_lossy(&tree);
        assert!(
            tree.contains("nested/nested")
                && tree.contains("generation")
                && !tree.contains("Version number"),
            "{tree}"
        );
        run(
            "mcopy",
            &["-o", "-i", "disk", &format!("::{}", entry.alias), "out"],
        );
        assert_eq!(fs::read(temp.join("out")).unwrap(), expected);
        // A volume found dirty stays marked for fsck after a clean unmount.
        data.0.borrow_mut()[if bits == "32" { 65 } else { 37 }] |= 1;
        let mut fs = Filesystem::mount(&data, true, ShortName::Mixed).unwrap();
        fs.remount(false).unwrap();
        data.check_state(bits, true, fs.stats().free);
        fs.remount(true).unwrap();
        fs.unmount().unwrap();
        data.check_state(bits, true, fs.stats().free);
    }
    fs::remove_dir_all(temp).unwrap();
}

#[test]
fn identity_follows_the_fat32_root_instead_of_the_boot_label() {
    let mut boot = [0; 512];
    boot[11..13].copy_from_slice(&512u16.to_le_bytes());
    boot[13] = 1;
    boot[14] = 1;
    boot[16] = 1;
    boot[19] = 8;
    boot[21] = 0xf8;
    boot[36] = 1;
    boot[44] = 2;
    boot[66] = 0x29;
    boot[67..71].copy_from_slice(&0x1234abcdu32.to_le_bytes());
    boot[71..82].copy_from_slice(b"OLD NAME   ");
    boot[510..].copy_from_slice(&[0x55, 0xaa]);
    let mut image = vec![0; 4096];
    image[520] = 4;
    image[1024..1536].fill(0xe5);
    image[2048..2060].copy_from_slice(b"NEW NAME   \x08");
    let data = Memory(RefCell::new(image));
    let probe = || fat::identity(&boot, (&data).bytes(), 512, |at, buf| (&data).read(at, buf));
    assert_eq!(probe(), Ok((0x1234abcd, *b"NEW NAME   ")));
    data.0.borrow_mut()[2048] = 0;
    assert_eq!(probe(), Ok((0x1234abcd, [0; 11])));
}
