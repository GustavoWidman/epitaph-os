//! Volumes at rest, and going on with them on the same disk. The device keeps
//! what was written since the last flush apart, as that may be lost.

use fat::{BlockDevice, Error, Filesystem, NoResume, Rest, Result, ShortName};
use std::{
    cell::{Cell, RefCell},
    process::Command,
};

const NOW: i64 = 1_700_000_000;

#[derive(Clone, Debug, PartialEq)]
enum Step {
    Write(u64, Vec<u8>),
    Flush,
}

struct Memory {
    bytes: RefCell<Vec<u8>>,
    steps: RefCell<Vec<Step>>,
    /// How many more steps succeed.
    left: Cell<usize>,
}

impl Memory {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes: RefCell::new(bytes),
            steps: RefCell::default(),
            left: Cell::new(usize::MAX),
        }
    }

    fn step(&self, step: Step) -> Result<()> {
        let left = self.left.get().checked_sub(1).ok_or(Error::Io)?;
        self.left.set(left);
        self.steps.borrow_mut().push(step);
        Ok(())
    }

    fn image(&self) -> Vec<u8> {
        self.bytes.borrow().clone()
    }
}

impl BlockDevice for &Memory {
    fn bytes(&self) -> u64 {
        self.bytes.borrow().len() as u64
    }
    fn read(&self, at: u64, data: &mut [u8]) -> Result<()> {
        data.copy_from_slice(&self.bytes.borrow()[at as usize..][..data.len()]);
        Ok(())
    }
    fn write(&self, at: u64, data: &[u8]) -> Result<()> {
        self.step(Step::Write(at, data.to_vec()))?;
        self.bytes.borrow_mut()[at as usize..][..data.len()].copy_from_slice(data);
        Ok(())
    }
    fn flush(&self) -> Result<()> {
        self.step(Step::Flush)
    }
}

/// An empty volume with tables of 12, 16 and 32 bits, or none without mkfs.fat.
fn volumes() -> Vec<Vec<u8>> {
    let make = |(bits, mib): (&str, usize)| {
        let thread = std::thread::current().id();
        let name = format!("fat-rest-{}-{thread:?}-{bits}", std::process::id());
        let file = std::env::temp_dir().join(name);
        std::fs::write(&file, vec![0; mib << 20]).unwrap();
        let made = Command::new("mkfs.fat")
            .args(["-F", bits])
            .arg(&file)
            .output();
        let bytes = std::fs::read(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        let Ok(made) = made else {
            eprintln!("skipped: missing mkfs.fat");
            return None;
        };
        assert!(made.status.success());
        Some(bytes)
    };
    let kinds = [("12", 2), ("16", 16), ("32", 34)];
    kinds.into_iter().filter_map(make).collect()
}

fn word(image: &[u8], at: usize) -> usize {
    u16::from_le_bytes([image[at], image[at + 1]]).into()
}

/// Where the boot sector says that the volume is in use.
fn mark_at(image: &[u8]) -> usize {
    // The length of a table of less than 32 bits.
    match word(image, 22) {
        0 => 65,
        _ => 37,
    }
}

/// Whether the volume is marked as unmounted, in the boot sector and in the
/// table if that has a mark. They always say the same.
fn is_clean(image: &[u8]) -> bool {
    let table = word(image, 14) * word(image, 11);
    let of_boot = image[mark_at(image)] & 1 == 0;
    let of_table = match (mark_at(image), image.len() >> 20) {
        (65, _) => image[table + 7] & 0x08 != 0,
        (_, 16) => image[table + 3] & 0x80 != 0,
        _ => of_boot,
    };
    assert_eq!(of_boot, of_table);
    of_boot
}

fn mount(memory: &Memory) -> Filesystem<&Memory> {
    Filesystem::mount(memory, true, ShortName::Mixed).unwrap()
}

fn resume(memory: &Memory, rest: Rest) -> core::result::Result<Filesystem<&Memory>, NoResume> {
    Filesystem::resume(memory, true, ShortName::Mixed, rest)
}

fn write(fs: &mut Filesystem<&Memory>, name: &str, data: &[u8]) -> Result<()> {
    let entry = fs.create(fs.root(), name, false, false, NOW)?;
    let mut file = fs.open(&entry)?;
    fs.write(&mut file, 0, data, NOW).map(drop)
}

fn holds(fs: &Filesystem<&Memory>, name: &str, data: &[u8]) {
    let file = fs.open(&fs.lookup(fs.root(), name).unwrap()).unwrap();
    let mut found = vec![0; data.len() + 1];
    assert_eq!(fs.read(&file, 0, &mut found), Ok(data.len()));
    assert_eq!(&found[..data.len()], data);
}

#[test]
fn a_volume_at_rest_is_as_after_an_unmount() {
    for image in volumes() {
        let memory = Memory::new(image);
        let mut fs = mount(&memory);
        write(&mut fs, "a file.txt", &[7; 9000]).unwrap();
        assert!(!is_clean(&memory.image()));
        let rest = fs.rest().unwrap();
        let at_rest = memory.image();
        assert!(is_clean(&at_rest));
        assert_eq!(memory.steps.borrow().last(), Some(&Step::Flush));
        // It stays so, whatever only reads.
        holds(&fs, "a file.txt", &[7; 9000]);
        assert_eq!(fs.rest(), Ok(rest));
        fs.sync().unwrap();
        assert_eq!(memory.image(), at_rest);
        fs.unmount().unwrap();
        assert_eq!(memory.image(), at_rest);
    }
}

#[test]
fn the_next_owner_writes_nothing_before_the_first_change() {
    for image in volumes() {
        let memory = Memory::new(image);
        let mut fs = mount(&memory);
        write(&mut fs, "before", b"one").unwrap();
        let rest = fs.rest().unwrap();
        drop(fs);
        let at_rest = memory.image();
        memory.steps.borrow_mut().clear();

        let mut fs = resume(&memory, rest).unwrap();
        assert!(fs.writable());
        holds(&fs, "before", b"one");
        assert_eq!(*memory.steps.borrow(), []);
        write(&mut fs, "after", &[3; 5000]).unwrap();
        holds(&fs, "before", b"one");
        holds(&fs, "after", &[3; 5000]);

        // The mark is on the disk before anything else is on its way there.
        let steps = memory.steps.take();
        let mark = steps.iter().position(|step| *step == Step::Flush);
        let mut image = at_rest.clone();
        for step in &steps[..mark.unwrap()] {
            let Step::Write(at, data) = step else {
                unreachable!()
            };
            image[*at as usize..][..data.len()].copy_from_slice(data);
        }
        assert!(!is_clean(&image));
        let changed = image.iter().zip(&at_rest).filter(|(one, two)| one != two);
        assert!(changed.count() <= 3, "more than the marks");
        assert!(steps.len() > mark.unwrap() + 1);
        assert!(!is_clean(&memory.image()));

        fs.rest().unwrap();
        assert!(is_clean(&memory.image()));
    }
}

/// The machine loses power after each write on the way to rest, and after each
/// from there to the mark of the first change. Whoever mounts the disk then
/// finds what was synced, and once the volume is at rest also what was not.
#[test]
fn a_loss_of_power_takes_nothing_that_was_at_rest() {
    let holds_all = |image: &[u8], names: &[(&str, &[u8])]| {
        let memory = Memory::new(image.to_vec());
        let fs = Filesystem::mount(&memory, false, ShortName::Mixed).unwrap();
        for (name, data) in names {
            holds(&fs, name, data);
        }
    };
    let (synced, unsynced) = ([5; 7000], [6; 6000]);
    let files: [(&str, &[u8]); 2] = [("synced", &synced), ("not synced", &unsynced)];
    for image in volumes() {
        let memory = Memory::new(image);
        let mut fs = mount(&memory);
        write(&mut fs, "synced", &synced).unwrap();
        fs.sync().unwrap();
        write(&mut fs, "not synced", &unsynced).unwrap();
        let mut image = memory.image();
        let boot_mark = mark_at(&image) as u64;
        let is_mark = |step: &Step| matches!(step, Step::Write(at, _) if *at == boot_mark);
        memory.steps.borrow_mut().clear();
        let rest = fs.rest().unwrap();
        drop(fs);
        let mut go_through = |steps: &[Step], files: &[(&str, &[u8])]| {
            for step in steps {
                if let Step::Write(at, data) = step {
                    image[*at as usize..][..data.len()].copy_from_slice(data);
                    holds_all(&image, files);
                }
            }
        };
        let steps = memory.steps.take();
        let mark = steps.iter().position(is_mark).unwrap();
        assert!(steps[..mark].contains(&Step::Flush), "a mark comes first");
        go_through(&steps, &files[..1]);
        let mut fs = resume(&memory, rest).unwrap();
        write(&mut fs, "later", &[8; 3000]).unwrap();
        let steps = memory.steps.take();
        let mark = steps.iter().position(|step| *step == Step::Flush);
        go_through(&steps[..mark.unwrap()], &files);
        assert!(!is_clean(&image));
    }
}

/// Every call that changes something ends the rest, whichever comes first.
#[test]
fn any_change_marks_the_volume_again() {
    type Change = fn(&mut Filesystem<&Memory>) -> Result<()>;
    let changes: [Change; 7] = [
        |fs| fs.create(fs.root(), "new", false, false, NOW).map(drop),
        |fs| fs.create(fs.root(), "new", true, false, NOW).map(drop),
        |fs| fs.remove(fs.root(), "file", false).map(drop),
        |fs| {
            let root = fs.root();
            fs.rename(root, "file", root, "other", false).map(drop)
        },
        |fs| {
            let mut file = fs.open(&fs.lookup(fs.root(), "file")?)?;
            fs.write(&mut file, 0, b"x", NOW).map(drop)
        },
        |fs| {
            let mut file = fs.open(&fs.lookup(fs.root(), "file")?)?;
            fs.truncate(&mut file, 0, NOW)
        },
        |fs| {
            let mut file = fs.open(&fs.lookup(fs.root(), "file")?)?;
            fs.setattr(&mut file, Some(0), None, None)
        },
    ];
    for image in volumes() {
        for change in changes {
            let memory = Memory::new(image.clone());
            let mut fs = mount(&memory);
            write(&mut fs, "file", &[1; 3000]).unwrap();
            fs.rest().unwrap();
            change(&mut fs).unwrap();
            assert!(!is_clean(&memory.image()));
            fs.unmount().unwrap();
            assert!(is_clean(&memory.image()));
        }
    }
}

#[test]
fn a_volume_that_was_used_since_is_refused() {
    for image in volumes() {
        let memory = Memory::new(image);
        let mut fs = mount(&memory);
        write(&mut fs, "file", b"one").unwrap();
        let rest = fs.rest().unwrap();
        let at_rest = memory.image();
        write(&mut fs, "other", b"two").unwrap();
        let refused = |memory: &Memory| resume(memory, rest).err().unwrap();
        assert_eq!(refused(&memory), NoResume::Changed);
        // Also after an unmount.
        fs.unmount().unwrap();
        assert_eq!(refused(&memory), NoResume::Changed);

        let mut other = at_rest.clone();
        // The serial number, as another volume has.
        let serial = mark_at(&other) + 2;
        other[serial] ^= 1;
        assert_eq!(refused(&Memory::new(other)), NoResume::Changed);
        let none = Memory::new(vec![0; at_rest.len()]);
        assert_eq!(refused(&none), NoResume::Unusable(Error::Invalid));
        assert!(resume(&Memory::new(at_rest), rest).is_ok());
    }
}

/// One that was found damaged stays marked for a check, under each owner.
#[test]
fn a_damaged_volume_stays_marked() {
    for mut image in volumes() {
        let mark = mark_at(&image);
        image[mark] |= 1;
        let memory = Memory::new(image);
        let mut rest = mount(&memory).rest().unwrap();
        for n in 0..3 {
            let mut fs = resume(&memory, rest).unwrap();
            write(&mut fs, &format!("file {n}"), b"x").unwrap();
            rest = fs.rest().unwrap();
            assert_eq!(memory.bytes.borrow()[mark] & 1, 1);
        }
    }
}

#[test]
fn a_volume_to_read_is_never_written() {
    for image in volumes() {
        let memory = Memory::new(image.clone());
        let mut fs = Filesystem::mount(&memory, false, ShortName::Mixed).unwrap();
        let rest = fs.rest().unwrap();
        let mut fs = Filesystem::resume(&memory, false, ShortName::Mixed, rest).unwrap();
        assert_eq!(write(&mut fs, "file", b"x"), Err(Error::ReadOnly));
        assert!(!fs.writable());
        assert_eq!(memory.image(), image);
        fs.remount(true).unwrap();
        write(&mut fs, "file", b"x").unwrap();
        assert!(!is_clean(&memory.image()));
    }
}

/// Wherever the disk fails, the volume does not count as at rest, and takes
/// changes once the disk does.
#[test]
fn a_disk_that_fails_brings_nothing_to_rest() {
    for image in volumes() {
        let mut steps = 0;
        loop {
            let memory = Memory::new(image.clone());
            let mut fs = mount(&memory);
            write(&mut fs, "file", b"one").unwrap();
            memory.left.set(steps);
            let is_at_rest = fs.rest().is_ok();
            memory.left.set(usize::MAX);
            if is_at_rest {
                break;
            }
            write(&mut fs, "later", b"two").unwrap();
            assert!(!is_clean(&memory.image()));
            let rest = fs.rest().unwrap();
            let fs = resume(&memory, rest).unwrap();
            holds(&fs, "file", b"one");
            holds(&fs, "later", b"two");
            steps += 1;
        }
        assert!(steps > 1);
    }
}

/// If the disk fails as the first change marks the volume, the next change does.
#[test]
fn a_mark_that_failed_is_made_again() {
    for image in volumes() {
        let mut steps = 0;
        loop {
            let memory = Memory::new(image.clone());
            let mut fs = mount(&memory);
            fs.rest().unwrap();
            memory.left.set(steps);
            let is_written = write(&mut fs, "first", b"one").is_ok();
            memory.left.set(usize::MAX);
            write(&mut fs, "second", b"two").unwrap();
            assert!(!is_clean(&memory.image()));
            if is_written {
                break;
            }
            steps += 1;
        }
        assert!(steps > 1);
    }
}

/// Whoever leaves the volume to another kernel looks whether it is at rest.
#[test]
fn only_a_volume_at_rest_says_what_it_is_known_by() {
    for image in volumes() {
        let memory = Memory::new(image);
        let mut fs = mount(&memory);
        assert_eq!(fs.check_rest(), Err(Error::Invalid));
        let rest = fs.rest().unwrap();
        memory.steps.borrow_mut().clear();
        assert_eq!(fs.check_rest(), Ok(rest));
        assert_eq!(*memory.steps.borrow(), []);
        // The disk says something else.
        let mark = mark_at(&memory.image());
        memory.bytes.borrow_mut()[mark] ^= 1;
        assert_eq!(fs.check_rest(), Err(Error::Invalid));
        memory.bytes.borrow_mut()[mark] ^= 1;
        write(&mut fs, "file", b"x").unwrap();
        assert_eq!(fs.check_rest(), Err(Error::Invalid));

        // One that was found damaged says so, and is at rest nevertheless.
        fs.unmount().unwrap();
        memory.bytes.borrow_mut()[mark] |= 1;
        let mut fs = mount(&memory);
        assert_eq!(fs.check_rest(), Err(Error::Invalid));
        let rest = fs.rest().unwrap();
        assert_eq!(fs.check_rest(), Ok(rest));
    }
}
