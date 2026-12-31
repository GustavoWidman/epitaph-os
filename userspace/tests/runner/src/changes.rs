//! Has another kernel take over while a test runs. A boot with
//! `epitaph.handover=suite:SEED` asks for that and has two builds of the kernel
//! in its root, which take turns. Whoever gives the same seed gets the same
//! moments.
//!
//! The kernel refuses without a word to the caller, but it logs what stands in
//! the way. That is in [`SURVEY`] as well, which the runner reads only between
//! two tests: whoever reads it holds what others have open for a moment, and
//! then a port is not free yet though its socket was closed.
//!
//! What a test leaves behind ends before the next one, for which no kernel
//! could take over otherwise: processes, mounts, and objects of System V and
//! message queues. So do control groups, whose names the next one may want.
//! [`LAST`] has the tests whose traces cannot be undone.

use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, c_int, c_long, c_ulong, c_void, CStr, CString, OsStr};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

use crate::{left, COMMAND_LINE_PATH};

const OPTION: &str = "epitaph.handover=suite:";
/// Where the runner has a sysfs, as `/sys` is for the tests to mount.
const SYSFS: &CStr = c"/.runner-sys";
const SURVEY: &str = "/.runner-sys/kernel/epitaph_handover";
const IS_LOADED: &str = "/.runner-sys/kernel/kexec_loaded";
/// The build that the machine starts with is the first.
const BUILDS: [&str; 2] = ["/kernel", "/other-kernel"];
const LINUX_REBOOT_CMD_KEXEC: c_int = 0x4558_4543;
const EBUSY: i32 = 16;
const MNT_DETACH: c_int = 2;
/// What the kernel's log has before each thing that stands in the way.
const REFUSED: &str = "Epitaph cannot leave its programs: ";
const SYSLOG_ACTION_READ_ALL: c_int = 3;
/// More than the log holds.
const LOG_SIZE: usize = 256 << 10;
/// Where the message queues of `mq_open` are to be seen while they are
/// removed.
const QUEUES: &CStr = c"/.runner-mqueue";
/// The same for control groups.
const GROUPS: &CStr = c"/.runner-cgroup";
const IPC_RMID: c_int = 0;
/// What `reboot` says if no kernel is loaded.
const EINVAL: i32 = 22;
/// What it says if a thread does not come to rest for its tracer, which rests.
const EAGAIN: i32 = 11;
#[cfg(target_arch = "x86_64")]
const SYS_KEXEC_FILE_LOAD: c_long = 320;
#[cfg(target_arch = "aarch64")]
const SYS_KEXEC_FILE_LOAD: c_long = 294;
/// `KEXEC_FILE_NO_INITRAMFS`, as the files of the root go on.
const NO_INITRAMFS: c_ulong = 4;
/// Epitaph's own: programs go on under the next kernel.
const KEEP_PROGRAMS: c_ulong = 1 << 31;
/// How long after a test starts, or after the last try, the next one is at
/// most.
const WITHIN: Duration = Duration::from_millis(30);
/// How many tries a test sees.
const TRIES: u32 = 3;
/// How often a test starts again that ends before the first try.
const AGAIN: u32 = 5;

extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
    fn klogctl(action: c_int, buffer: *mut c_char, len: c_int) -> c_int;
    fn umount2(target: *const c_char, flags: c_int) -> c_int;
    fn msgctl(id: c_int, command: c_int, data: *mut c_void) -> c_int;
    fn semctl(id: c_int, number: c_int, command: c_int, ...) -> c_int;
    fn shmctl(id: c_int, command: c_int, data: *mut c_void) -> c_int;
}

pub struct Changes {
    seed: u64,
    line: String,
    /// How many kernels took over.
    number: usize,
    /// Where something is mounted before the first test.
    mounts: Vec<Vec<u8>>,
    /// What stands in the way before the first test.
    start: HashSet<String>,
    /// What does since, with the test that left it.
    left: HashMap<String, String>,
    /// The test that ran last.
    last: String,
}

impl Changes {
    /// Loads the next kernel, if the command line asks for changes.
    pub fn start() -> Result<Option<Self>, String> {
        let line = fs::read_to_string(COMMAND_LINE_PATH).unwrap_or_default();
        let mut options = line.split_whitespace();
        let Some(seed) = options.find_map(|option| option.strip_prefix(OPTION)) else {
            return Ok(None);
        };
        let seed = seed.parse();
        let mut changes = Self {
            seed: seed.map_err(|_| format!("{OPTION} takes a number"))?,
            line: line.trim().to_string(),
            number: 0,
            mounts: Vec::new(),
            start: HashSet::new(),
            left: HashMap::new(),
            last: String::new(),
        };
        let _ = fs::create_dir(OsStr::from_bytes(SYSFS.to_bytes()));
        crate::try_mount(c"sysfs", SYSFS, c"sysfs");
        fs::read_to_string(SURVEY).map_err(|why| format!("{SURVEY}: {why}"))?;
        changes.load()?;
        changes.mounts = mounts();
        changes.start = survey().lines().map(what).collect();
        Ok(Some(changes))
    }

    fn load(&self) -> Result<(), String> {
        let path = BUILDS[(self.number + 1) % BUILDS.len()];
        let fails = |why: io::Error| format!("{path} does not load: {why}");
        let kernel = File::open(path).map_err(fails)?;
        let line = CString::new(&*self.line).map_err(|_| "a zero in the command line")?;
        // SAFETY: the line has as many bytes as the call is told, and both live
        // until it returns.
        let loaded = unsafe {
            syscall(
                SYS_KEXEC_FILE_LOAD,
                c_long::from(kernel.as_raw_fd()),
                -1 as c_long,
                line.as_bytes_with_nul().len(),
                line.as_ptr(),
                NO_INITRAMFS | KEEP_PROGRAMS,
            )
        };
        match loaded {
            0 => Ok(()),
            _ => Err(fails(io::Error::last_os_error())),
        }
    }

    /// Ends what tests left behind.
    fn clear(&self) {
        left::end();
        self.unmount();
        remove_queues();
        remove_groups();
        remove_objects();
    }

    fn unmount(&self) {
        let mut own = self.mounts.clone();
        let mut others = mounts();
        others.retain(|place| match own.iter().position(|it| it == place) {
            Some(at) => {
                own.remove(at);
                false
            }
            None => true,
        });
        // The last one may lie on one before it.
        for place in others.into_iter().rev() {
            let Ok(place) = CString::new(place) else {
                continue;
            };
            // SAFETY: the path is a NUL-terminated string that outlives the
            // call.
            unsafe { umount2(place.as_ptr(), MNT_DETACH) };
        }
    }

    /// The tries for `test`. The last one may have unloaded the kernel.
    pub fn under(&mut self, test: &str) -> Result<Tries<'_>, String> {
        if fs::read_to_string(IS_LOADED).is_ok_and(|text| text == "0\n") {
            self.load()?;
        }
        // FNV-1a, so that a test has the same moments whatever else runs.
        let name = test.bytes().fold(0xcbf2_9ce4_8422_2325, |hash: u64, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
        });
        Ok(Tries {
            test: test.to_string(),
            state: self.seed ^ name,
            changes: self,
            starts: 0,
            left: TRIES,
            next: None,
            before: HashSet::new(),
            went_on: 0,
            refused: 0,
            still: Duration::ZERO,
            own: None,
            others: None,
        })
    }
}

/// The changes of the kernel that one test sees.
pub struct Tries<'a> {
    changes: &'a mut Changes,
    test: String,
    state: u64,
    starts: u32,
    left: u32,
    next: Option<Instant>,
    /// What stood in the way before the test started.
    before: HashSet<String>,
    went_on: u32,
    refused: u32,
    still: Duration,
    /// The first thing of the test's that stood in the way.
    own: Option<String>,
    /// The first that it did not bring.
    others: Option<String>,
}

impl Tries<'_> {
    /// Before each start of the test.
    pub fn prepare(&mut self) {
        self.starts += 1;
        self.changes.clear();
        let changes = &mut *self.changes;
        self.before = survey().lines().map(str::to_string).collect();
        for line in &self.before {
            let what = what(line);
            if !changes.start.contains(&what) {
                changes.left.entry(what).or_insert(changes.last.clone());
            }
        }
        changes.last.clone_from(&self.test);
    }

    /// Ends what the test left behind.
    pub fn clear(&self) {
        self.changes.clear();
    }

    /// Whether another kernel took over or refused, for which all programs come
    /// to rest as well.
    pub fn has_tried(&self) -> bool {
        self.went_on + self.refused > 0
    }

    /// Once the test runs.
    pub fn begin(&mut self) {
        self.next = Some(Instant::now() + self.moment());
    }

    /// Half as late at most with each start, as the test ended too soon.
    fn moment(&mut self) -> Duration {
        // SplitMix64.
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^= mixed >> 31;
        let within = WITHIN / (1 << (self.starts - 1));
        Duration::from_micros(mixed % within.as_micros() as u64)
    }

    /// How long it is until the next try.
    pub fn wait(&self) -> Option<Duration> {
        let next = self.next?;
        Some(next.saturating_duration_since(Instant::now()))
    }

    /// How long the machine stood still, which no test can help.
    pub fn still(&self) -> Duration {
        self.still
    }

    /// Asks for the next kernel, if it is time.
    pub fn look(&mut self) {
        if self.wait() != Some(Duration::ZERO) {
            return;
        }
        let before = messages();
        let asked = Instant::now();
        // SAFETY: it takes no pointer. With programs kept it returns 0 under
        // the next kernel.
        let result = unsafe { crate::reboot(LINUX_REBOOT_CMD_KEXEC) };
        let error = io::Error::last_os_error();
        self.still += asked.elapsed();
        if result == 0 {
            self.went_on += 1;
            self.changes.number += 1;
            self.load();
        } else if error.raw_os_error() == Some(EINVAL) {
            // The test unloaded it.
            self.load();
        } else {
            self.refused += 1;
            let why = refusals(&before, &messages());
            // The test may have emptied the log.
            if !self.blame(&why, &error) {
                self.blame(&survey(), &error);
            }
        }
        self.left -= 1;
        self.next = (self.left > 0).then(|| Instant::now() + self.moment());
    }

    fn load(&mut self) {
        if let Err(why) = self.changes.load() {
            self.own.get_or_insert(why);
        }
    }

    /// Whether it finds what stood in the way.
    fn blame(&mut self, lines: &str, error: &io::Error) -> bool {
        let why = match error.raw_os_error() {
            Some(EBUSY) => None,
            Some(EAGAIN) => Some("it stands still for a tracer".into()),
            _ => {
                let why = lines.lines().next_back().map(what).unwrap_or_default();
                Some(format!("reboot says {error}: {why}"))
            }
        };
        if let Some(why) = why {
            self.own.get_or_insert(why);
            return true;
        }
        let mut is_found = false;
        for line in lines.lines() {
            let what = what(line);
            is_found = true;
            if !self.before.contains(line) {
                self.own.get_or_insert(what);
            } else if self.others.is_none() {
                self.others = Some(match self.changes.left.get(&what) {
                    Some(test) => format!("left by {test}: {what}"),
                    None => format!("not its own: {what}"),
                });
            }
        }
        is_found
    }

    /// Whether the test, which passed, ended before any try and may start
    /// again.
    pub fn is_too_short(&self) -> bool {
        !self.has_tried() && self.starts <= AGAIN
    }

    /// Whether it is the fault of the start itself that the test did not pass:
    /// it did before, which may have left something, and there was no try since,
    /// or it does not pass without one either. The tries do not count then.
    pub fn is_start_too_many(&mut self, fails_alone: bool) -> bool {
        let is_so = self.starts > 1 && (!self.has_tried() || fails_alone);
        if is_so {
            (self.went_on, self.refused) = (0, 0);
            (self.own, self.others) = (None, None);
        }
        is_so
    }

    /// The fields for the record of the test, and why no kernel took over.
    pub fn fields(&self) -> (String, Option<String>) {
        let fields = format!(" kernels={} refused={}", self.went_on, self.refused);
        let reason = self
            .own
            .clone()
            .or_else(|| self.others.clone())
            .or_else(|| (self.refused > 0).then(|| "the kernel does not say why".to_string()));
        (fields, reason.filter(|_| self.went_on == 0))
    }
}

/// Removes the message queues of `mq_open`.
fn remove_queues() {
    let place = OsStr::from_bytes(QUEUES.to_bytes());
    let _ = fs::create_dir(place);
    crate::try_mount(c"mqueue", QUEUES, c"mqueue");
    for queue in fs::read_dir(place).into_iter().flatten().flatten() {
        let _ = fs::remove_file(queue.path());
    }
    // SAFETY: the path is a NUL-terminated string that outlives the call.
    unsafe { umount2(QUEUES.as_ptr(), MNT_DETACH) };
}

/// Removes all control groups, in which nobody is any more, and takes back
/// the controllers that the first one gave them.
fn remove_groups() {
    let place = Path::new(OsStr::from_bytes(GROUPS.to_bytes()));
    let _ = fs::create_dir(place);
    crate::try_mount(c"cgroup2", GROUPS, c"cgroup2");
    remove_below(place);
    let given = place.join("cgroup.subtree_control");
    let controllers = fs::read_to_string(&given).unwrap_or_default();
    for controller in controllers.split_whitespace() {
        let _ = fs::write(&given, format!("-{controller}"));
    }
    // SAFETY: the path is a NUL-terminated string that outlives the call.
    unsafe { umount2(GROUPS.as_ptr(), MNT_DETACH) };
}

fn remove_below(group: &Path) {
    for entry in fs::read_dir(group).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            remove_below(&entry.path());
            let _ = fs::remove_dir(entry.path());
        }
    }
}

/// Removes the message queues, semaphores and shared memory of System V.
fn remove_objects() {
    type Remove = fn(c_int) -> c_int;
    // SAFETY: with `IPC_RMID` none of them looks at a further argument.
    let kinds: [(&str, Remove); 3] = [
        ("msg", |id| unsafe { msgctl(id, IPC_RMID, ptr::null_mut()) }),
        ("sem", |id| unsafe { semctl(id, 0, IPC_RMID) }),
        ("shm", |id| unsafe { shmctl(id, IPC_RMID, ptr::null_mut()) }),
    ];
    for (kind, remove) in kinds {
        let table = fs::read_to_string(format!("/proc/sysvipc/{kind}")).unwrap_or_default();
        // The key stands before the number.
        let numbers = table
            .lines()
            .filter_map(|line| line.split_whitespace().nth(1));
        for number in numbers.filter_map(|number| number.parse().ok()) {
            remove(number);
        }
    }
}

/// The place of each mount, in the order in which they came.
fn mounts() -> Vec<Vec<u8>> {
    let table = fs::read("/proc/mounts").unwrap_or_default();
    let places = table
        .split(|&byte| byte == b'\n')
        .filter_map(|line| line.split(|&byte| byte == b' ').nth(1));
    places.map(unescape).collect()
}

/// A field of the table without the octal numbers of its odd bytes.
fn unescape(field: &[u8]) -> Vec<u8> {
    let mut path = Vec::new();
    let mut rest = field;
    while let [byte, tail @ ..] = rest {
        let (byte, tail) = match (byte, tail) {
            (b'\\', [a @ b'0'..=b'3', b @ b'0'..=b'7', c @ b'0'..=b'7', tail @ ..]) => {
                ((a - b'0') * 64 + (b - b'0') * 8 + (c - b'0'), tail)
            }
            _ => (*byte, tail),
        };
        path.push(byte);
        rest = tail;
    }
    path
}

fn survey() -> String {
    fs::read_to_string(SURVEY).unwrap_or_else(|why| format!("no survey: {why}\n"))
}

/// The end of the kernel's log.
fn messages() -> String {
    let mut text = vec![0; LOG_SIZE];
    // SAFETY: the buffer has as many bytes as the call is told.
    let len = unsafe {
        klogctl(
            SYSLOG_ACTION_READ_ALL,
            text.as_mut_ptr().cast(),
            LOG_SIZE as c_int,
        )
    };
    text.truncate(usize::try_from(len).unwrap_or(0));
    String::from_utf8_lossy(&text).into_owned()
}

/// What `after` has of refusals that `before`, an earlier state of the log, does
/// not have, a line for each reason.
fn refusals(before: &str, after: &str) -> String {
    // A line has the time of its message, so none comes twice.
    let last = before.lines().next_back().unwrap_or_default();
    let new = after.rsplit_once(last).map_or("", |(_, new)| new);
    let reasons = new.lines().filter_map(|line| line.split_once(REFUSED));
    reasons.map(|(_, why)| format!("{why}\n")).collect()
}

/// A line of the survey without the number and the name of the process or
/// thread that it is about.
fn what(line: &str) -> String {
    let what = match line.split_once(": ") {
        Some((_, what)) if line.starts_with(|c: char| c.is_ascii_digit()) => what,
        _ => line,
    };
    what.to_string()
}
