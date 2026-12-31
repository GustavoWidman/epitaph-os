//! What the disk tests share: the content of `/fixtures/random`, which
//! xtask writes from the same words, and the hash xtask checks written
//! files with.

pub mod apart;
pub mod automounts;
pub mod changes;
pub mod clocks;
pub mod consoles;
pub mod daemons;
pub mod disciplines;
pub mod ends;
pub mod layers;
pub mod manager;
pub mod many;
pub mod next;
pub mod objects;
pub mod paths;
pub mod settings;
pub mod stay;
pub mod steering;
pub mod together;
pub mod tracked;

/// The length of `/fixtures/random`.
pub const RANDOM_BYTES: u64 = 100 * 1024 * 1024;
pub const RANDOM_PATH: &str = "/fixtures/random";

const RANDOM_SEED: u64 = 0x6570_6974_6170_6800;

/// The byte of `/fixtures/random` at `offset`: the file is the little-endian
/// words `splitmix64(seed + index)`.
pub fn random_byte(offset: u64) -> u8 {
    splitmix64(RANDOM_SEED.wrapping_add(offset / 8)).to_le_bytes()[(offset % 8) as usize]
}

fn splitmix64(seed: u64) -> u64 {
    let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The device and the filesystem type of the root, from `/proc/mounts`.
pub fn root() -> (String, String) {
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let root = mounts.lines().find_map(|line| {
        let mut fields = line.split(' ');
        let (device, at, fstype) = (fields.next()?, fields.next()?, fields.next()?);
        (at == "/").then(|| (device.to_string(), fstype.to_string()))
    });
    root.unwrap_or_else(|| cases::fail("/proc/mounts names no device for /"))
}

/// Whether the root is a Cairn volume, which cannot allocate blocks before
/// they are written and has no limit of inodes.
pub fn is_on_cairn() -> bool {
    root().1 == "cairn"
}

/// The 64-bit FNV-1a hash of `data`, which xtask computes the same way to
/// check what the tests wrote.
pub fn fnv64(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// What the tests that write share: a model of the files they leave under
/// `/written/<test>`, checked against the files and written out as
/// `/written/<test>/MANIFEST`, one `hash size path` line a file, `hash` the
/// 64-bit FNV-1a of its contents in hex, for xtask to check on the host
/// once the machine is off.
pub mod written {
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::io;
    use std::os::unix::fs::FileExt;

    use cases::fail;

    use super::fnv64;

    pub const PAGE: usize = 4096;

    /// A splitmix64 stream, so every run writes the same bytes.
    pub struct Rng(pub u64);

    impl Rng {
        pub fn word(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        pub fn below(&mut self, n: usize) -> usize {
            (self.word() % n as u64) as usize
        }

        pub fn bytes(&mut self, len: usize) -> Vec<u8> {
            let mut out = Vec::with_capacity(len + 8);
            while out.len() < len {
                out.extend_from_slice(&self.word().to_le_bytes());
            }
            out.truncate(len);
            out
        }
    }

    /// Every file a test leaves, by path, with what it must hold.
    pub type Model = BTreeMap<String, Vec<u8>>;

    pub fn must<T>(result: io::Result<T>, what: &str) -> T {
        result.unwrap_or_else(|err| fail(format!("{what} failed: {err}")))
    }

    pub fn write_new(model: &mut Model, path: String, data: Vec<u8>) {
        must(fs::write(&path, &data), &format!("writing {path}"));
        model.insert(path, data);
    }

    pub fn write_at(model: &mut Model, file: &File, path: &str, offset: usize, data: &[u8]) {
        must(
            file.write_all_at(data, offset as u64),
            &format!("writing {path}"),
        );
        let content = model.get_mut(path).expect("modelled file");
        if content.len() < offset + data.len() {
            content.resize(offset + data.len(), 0);
        }
        content[offset..offset + data.len()].copy_from_slice(data);
    }

    pub fn set_len(model: &mut Model, file: &File, path: &str, len: usize) {
        must(file.set_len(len as u64), &format!("truncating {path}"));
        model.get_mut(path).expect("modelled file").resize(len, 0);
    }

    fn verify(model: &Model, when: &str) {
        for (path, want) in model {
            let got = must(fs::read(path), &format!("reading {path} {when}"));
            if &got != want {
                let at = got.iter().zip(want).position(|(a, b)| a != b);
                fail(format!(
                    "{path} {when}: {} bytes, {} expected, first difference at {at:?}",
                    got.len(),
                    want.len()
                ));
            }
        }
    }

    extern "C" {
        fn sync();
    }

    /// Checks every file of `model` from the page cache, writes it all
    /// out, checks again from the disk, and leaves the manifest in `dir`.
    pub fn finish(model: &Model, dir: &str) {
        verify(model, "from the page cache");
        // SAFETY: a plain call.
        unsafe { sync() };
        must(
            fs::write("/proc/sys/vm/drop_caches", "3"),
            "dropping caches",
        );
        verify(model, "after dropping the cache");
        let mut manifest = String::new();
        for (path, data) in model {
            manifest += &format!("{:016x} {} {}\n", fnv64(data), data.len(), path);
        }
        let path = format!("{dir}/MANIFEST");
        let file = must(File::create(&path), "creating the manifest");
        must(
            file.write_all_at(manifest.as_bytes(), 0),
            "writing the manifest",
        );
        must(file.sync_all(), "fsync of the manifest");
    }
}

/// Marks in the log of a `log-writes` disk of the device mapper.
pub mod log {
    use std::ffi::c_ulong;
    use std::fs::{File, OpenOptions};
    use std::io::Error;
    use std::os::fd::AsRawFd;
    use std::sync::OnceLock;

    use cases::fail;

    use super::written::must;

    extern "C" {
        fn ioctl(fd: i32, request: c_ulong, ...) -> i32;
    }

    /// Puts `text`, a single word, in the log of `disk`.
    pub fn mark(disk: &str, text: &str) {
        /// `struct dm_ioctl`, and where what the call is about starts.
        const HEADER: usize = 312;
        const NAME: usize = 48;
        const DM_TARGET_MSG: c_ulong = 0xc138_fd0e;
        static CONTROL: OnceLock<File> = OnceLock::new();
        let control = CONTROL.get_or_init(|| {
            let mut options = OpenOptions::new();
            let control = options.read(true).write(true).open("/dev/mapper/control");
            must(control, "opening the device mapper")
        });
        // The sector of the target follows the header, and then the message.
        let mut call = vec![0; HEADER + 8];
        call.extend_from_slice(format!("mark {text}\0").as_bytes());
        let len = call.len() as u32;
        for (at, field) in [(0, 4), (12, len), (16, HEADER as u32)] {
            call[at..at + 4].copy_from_slice(&u32::to_ne_bytes(field));
        }
        call[NAME..NAME + disk.len()].copy_from_slice(disk.as_bytes());
        // SAFETY: the call reads and writes the bytes that it says it has.
        if unsafe { ioctl(control.as_raw_fd(), DM_TARGET_MSG, call.as_mut_ptr()) } != 0 {
            let error = Error::last_os_error();
            fail(format!("marking the log of {disk}: {error}"));
        }
    }
}

/// What the tests that count the disk's requests share: the counters of
/// the device a path lives on, from `/proc/diskstats`, and memory aligned
/// to the page for `O_DIRECT`.
pub mod device {
    use std::alloc::{alloc_zeroed, dealloc, Layout};
    use std::fs::{self, OpenOptions};
    use std::ops::{Deref, DerefMut};
    use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use cases::fail;

    use super::written::{must, PAGE};
    use super::{RANDOM_BYTES, RANDOM_PATH};

    #[cfg(target_arch = "x86_64")]
    pub const O_DIRECT: i32 = 0o40000;
    #[cfg(target_arch = "aarch64")]
    pub const O_DIRECT: i32 = 0o200000;

    /// The request counters of one device, in 512-byte sectors.
    #[derive(Clone, Copy, Debug)]
    pub struct Counters {
        pub reads: u64,
        pub read_sectors: u64,
        pub writes: u64,
        pub write_sectors: u64,
        pub discard_sectors: u64,
        pub flushes: u64,
    }

    /// Runs `test` while others keep the disk of the root busy, so that what
    /// the test asks of it is not there at once.
    pub fn while_busy(test: impl FnOnce()) {
        const PIECE: usize = 1 << 20;
        let over = AtomicBool::new(false);
        let read = |from: u64| {
            let mut options = OpenOptions::new();
            let options = options.read(true).custom_flags(O_DIRECT);
            let file = must(options.open(RANDOM_PATH), "open with O_DIRECT");
            let mut piece = Aligned::new(PIECE);
            let pieces = RANDOM_BYTES / PIECE as u64;
            for at in (from..).take_while(|_| !over.load(Ordering::Relaxed)) {
                let offset = at % pieces * PIECE as u64;
                must(file.read_exact_at(&mut piece, offset), "O_DIRECT");
            }
        };
        thread::scope(|scope| {
            for from in [0, 50] {
                scope.spawn(move || read(from));
            }
            test();
            over.store(true, Ordering::Relaxed);
        });
    }

    /// The device that holds `path`, as its `(major, minor)`.
    pub fn of(path: &str) -> (u64, u64) {
        let dev = must(fs::metadata(path), &format!("stat of {path}")).dev();
        let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
        let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
        (major, minor)
    }

    /// The whole disk the first partition `device` is on, which flushes
    /// count for.
    pub fn whole(device: (u64, u64)) -> (u64, u64) {
        let partition = name(device);
        let disk = partition.trim_end_matches('1');
        // A disk whose own name ends in a digit has a `p` before the
        // partition's number.
        let disk = match disk.strip_suffix('p') {
            Some(disk) if disk.ends_with(|last: char| last.is_ascii_digit()) => disk,
            _ => disk,
        };
        let line = line(|fields| fields[2] == disk);
        (number(&line, 0), number(&line, 1))
    }

    /// The name of `device`.
    pub fn name(device: (u64, u64)) -> String {
        line_of(device).swap_remove(2)
    }

    /// The bytes of the logical block xtask gave the disk.
    pub fn logical_block() -> usize {
        let text = must(
            fs::read_to_string("/etc/logical-block"),
            "reading /etc/logical-block",
        );
        text.trim()
            .parse()
            .unwrap_or_else(|_| fail(format!("/etc/logical-block holds {text:?}")))
    }

    /// The counters `/proc/diskstats` shows for `device` now.
    pub fn counters(device: (u64, u64)) -> Counters {
        let line = line_of(device);
        Counters {
            reads: number(&line, 3),
            read_sectors: number(&line, 5),
            writes: number(&line, 7),
            write_sectors: number(&line, 9),
            discard_sectors: number(&line, 16),
            flushes: number(&line, 18),
        }
    }

    fn line_of(device: (u64, u64)) -> Vec<String> {
        line(|fields| (number(fields, 0), number(fields, 1)) == device)
    }

    /// The fields of the line of `/proc/diskstats` that `is` picks.
    fn line(is: impl Fn(&[String]) -> bool) -> Vec<String> {
        let text = must(
            fs::read_to_string("/proc/diskstats"),
            "reading /proc/diskstats",
        );
        text.lines()
            .map(|line| line.split_whitespace().map(str::to_string).collect())
            .find(|fields: &Vec<String>| is(fields))
            .unwrap_or_else(|| fail(format!("a disk is missing in /proc/diskstats: {text}")))
    }

    fn number(fields: &[String], at: usize) -> u64 {
        let number = fields.get(at).and_then(|field| field.parse().ok());
        number.unwrap_or_else(|| fail(format!("a bad line in /proc/diskstats: {fields:?}")))
    }

    /// Zeroed memory that starts on a page, as `O_DIRECT` asks of a buffer.
    pub struct Aligned {
        ptr: *mut u8,
        layout: Layout,
    }

    impl Aligned {
        pub fn new(len: usize) -> Self {
            let layout = Layout::from_size_align(len.max(1), PAGE).expect("a valid layout");
            // SAFETY: the layout has a non-zero size.
            let ptr = unsafe { alloc_zeroed(layout) };
            if ptr.is_null() {
                fail("no memory for an aligned buffer");
            }
            Self { ptr, layout }
        }

        pub fn from(bytes: &[u8]) -> Self {
            let mut aligned = Self::new(bytes.len());
            aligned.copy_from_slice(bytes);
            aligned
        }
    }

    impl Deref for Aligned {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            // SAFETY: the allocation holds `layout.size()` initialized bytes.
            unsafe { std::slice::from_raw_parts(self.ptr, self.layout.size()) }
        }
    }

    impl DerefMut for Aligned {
        fn deref_mut(&mut self) -> &mut [u8] {
            // SAFETY: as above, and `&mut self` makes the borrow unique.
            unsafe { std::slice::from_raw_parts_mut(self.ptr, self.layout.size()) }
        }
    }

    impl Drop for Aligned {
        fn drop(&mut self) {
            // SAFETY: allocated in `new` with this layout.
            unsafe { dealloc(self.ptr, self.layout) };
        }
    }
}

/// How one kernel starts the next.
pub mod kexec {
    use std::ffi::{c_ulong, CString};
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;

    use cases::raw::{call, Sys};

    pub const CMD_KEXEC: u64 = 0x4558_4543;
    /// Epitaph's own: programs go on under the next kernel.
    pub const KEEP_PROGRAMS: c_ulong = 1 << 31;

    /// Loads `kernel`, which gets `initramfs` and the command line `line`.
    pub fn load(kernel: &File, initramfs: &File, line: &str, flags: c_ulong) -> io::Result<()> {
        let line = CString::new(line).expect("a command line has no zero");
        let args = [
            kernel.as_raw_fd() as u64,
            initramfs.as_raw_fd() as u64,
            line.as_bytes_with_nul().len() as u64,
            line.as_ptr() as u64,
            flags,
        ];
        let loaded = call(Sys::kexec_file_load, args);
        loaded.map(drop).map_err(io::Error::from_raw_os_error)
    }
}
