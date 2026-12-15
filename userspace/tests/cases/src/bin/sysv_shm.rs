//! System V shared memory: segments by key and by id, what counts as an
//! attachment, segments that go with their last one, the flags of `shmat`,
//! permissions, limits, and the lists of segments.

use std::fs;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use cases::identity::{become_user, expect, isolated, must, GROUP, USER};
use cases::ipc::*;
use cases::raw::{call, Sys, EACCES, EEXIST, EIDRM, EINVAL, ENOENT, ENOSPC, EPERM, KEEP};
use cases::sys::{self, SIGSEGV};
use cases::{fail, skip};

const KEY: i32 = 0x4550_0001;
const PAGE: u64 = 4096;

const SHM_RDONLY: u64 = 0o10000;
const SHM_RND: u64 = 0o20000;
const SHM_REMAP: u64 = 0o40000;
const SHM_EXEC: u64 = 0o100000;
const SHM_LOCK: u64 = 11;
const SHM_UNLOCK: u64 = 12;
const SHM_STAT: u64 = 13;
const SHM_INFO: u64 = 14;
const SHM_STAT_ANY: u64 = 15;
const SHM_DEST: u32 = 0o1000;
const SHM_LOCKED: u32 = 0o2000;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;

/// `struct shmid64_ds`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Segment {
    perm: Perm,
    size: u64,
    attached_at: i64,
    detached_at: i64,
    changed_at: i64,
    creator: i32,
    last: i32,
    attached: u64,
    unused: [u64; 2],
}

/// `struct shm_info`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Info {
    used: i32,
    total: u64,
    resident: u64,
    rest: [u64; 3],
}

fn get(key: i32, size: u64, flags: u64) -> Result<i32, i32> {
    call(Sys::shmget, [key as u64, size, flags]).map(|id| id as i32)
}

fn create(size: u64) -> i32 {
    must(get(IPC_PRIVATE, size, 0o600), "shmget")
}

fn attach_at(id: i32, at: u64, flags: u64) -> Result<u64, i32> {
    call(Sys::shmat, [id as u64, at, flags])
}

fn attach(id: i32) -> u64 {
    must(attach_at(id, 0, 0), "shmat")
}

fn detach(at: u64) -> Result<u64, i32> {
    call(Sys::shmdt, [at])
}

fn control(id: i32, command: u64, buf: u64) -> Result<u64, i32> {
    call(Sys::shmctl, [id as u64, command, buf])
}

fn stat(id: i32) -> Result<Segment, i32> {
    let mut segment = Segment::default();
    control(id, IPC_STAT, &raw mut segment as u64).map(|_| segment)
}

fn attached(id: i32) -> u64 {
    must(stat(id), "IPC_STAT").attached
}

fn remove(id: i32) {
    must(control(id, IPC_RMID, 0), "IPC_RMID");
}

fn read(at: u64) -> u64 {
    // SAFETY: the callers pass an address in a segment they have attached.
    unsafe { (at as *const u64).read_volatile() }
}

fn write(at: u64, value: u64) {
    // SAFETY: as above.
    unsafe { (at as *mut u64).write_volatile(value) }
}

/// The permissions `/proc/self/maps` shows of the mapping at `at`, and its
/// name.
fn mapping(at: u64) -> (String, String) {
    let maps = fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let line = maps
        .lines()
        .find(|line| line.starts_with(&format!("{at:08x}-")));
    let line = line.unwrap_or_else(|| fail(format!("no mapping at {at:x} in\n{maps}")));
    let mut fields = line.split_whitespace();
    let rights = fields.nth(1).unwrap_or_default().to_string();
    (rights, fields.skip(3).collect::<Vec<_>>().join(" "))
}

fn keys_name_segments() {
    expect(get(KEY, PAGE, 0o600), Err(ENOENT), "a key nobody has");
    let sizes = [0, u64::MAX];
    for size in sizes {
        expect(get(KEY, size, IPC_CREAT | 0o600), Err(EINVAL), "a size");
    }
    let id = must(get(KEY, 100, IPC_CREAT | 0o640), "shmget");
    expect(get(KEY, 0, 0), Ok(id), "the segment by its key");
    expect(
        get(KEY, 100, IPC_CREAT | 0o600),
        Ok(id),
        "a segment there is",
    );
    expect(get(KEY, 101, 0), Err(EINVAL), "more than it has");
    let exclusive = get(KEY, 100, IPC_CREAT | IPC_EXCL);
    expect(exclusive, Err(EEXIST), "a new segment by its key");
    let (one, other) = (create(1), create(1));
    if one == other {
        fail("two private segments have one id");
    }

    let segment = must(stat(id), "IPC_STAT");
    let perm = segment.perm;
    expect((perm.key, perm.mode), (KEY, 0o640), "the key and mode");
    expect((segment.size, segment.attached), (100, 0), "the size");
    expect(segment.creator, std::process::id() as i32, "the creator");
    expect(
        (segment.last, segment.attached_at),
        (0, 0),
        "the last to attach",
    );
    if segment.changed_at == 0 {
        fail("the segment was made at no time");
    }
    for id in [id, one, other] {
        remove(id);
    }
    expect(
        get(KEY, 0, 0),
        Err(ENOENT),
        "the key of a segment that is gone",
    );
    expect(stat(id), Err(EINVAL), "the id of a segment that is gone");
}

fn memory_is_shared_and_attachments_counted() {
    let id = create(3 * PAGE);
    let (first, second) = (attach(id), attach(id));
    expect(attached(id), 2, "two attachments");
    expect(read(first), 0, "new memory");
    write(first + PAGE, 7);
    expect(read(second + PAGE), 7, "a write through the other");
    let name = format!("/SYSV{:08x} (deleted)", IPC_PRIVATE);
    expect(mapping(first), ("rw-s".into(), name), "the mapping");

    let child = sys::spawn(|| {
        expect(attached(id), 4, "attachments after a fork");
        expect(read(second + PAGE), 7, "what the parent wrote");
        write(second, 8);
        must(detach(first), "shmdt");
        expect(attached(id), 3, "attachments after a child detached one");
        0
    });
    expect_success(child, "a child with segments");
    expect((read(first), attached(id)), (8, 2), "after the child");
    let segment = must(stat(id), "IPC_STAT");
    expect(segment.last, child, "the last to detach");
    if segment.attached_at == 0 || segment.detached_at == 0 {
        fail(format!("there is no time in {segment:?}"));
    }

    // A hole in the middle leaves two mappings of it.
    must(call(Sys::munmap, [first + PAGE, PAGE]), "munmap");
    expect(attached(id), 3, "an attachment in two parts");
    expect(detach(first + PAGE), Err(EINVAL), "shmdt of a part");
    must(detach(first), "shmdt of both parts");
    expect(attached(id), 1, "after both parts went");
    expect(detach(first), Err(EINVAL), "shmdt twice");
    expect(detach(second + 1), Err(EINVAL), "shmdt of no page");
    must(detach(second), "shmdt");
    expect(attached(id), 0, "with nothing attached");
    expect(read(attach(id)), 8, "what was there, attached again");
    remove(id);
}

/// The child keeps the write end of the pipe it runs `cat` on, so the
/// program is there for as long as it takes to look.
fn a_program_starts_with_nothing_attached() {
    let id = create(PAGE);
    attach(id);
    let (read, write) = sys::pipe_pair();
    let child = sys::spawn(|| {
        // SAFETY: both are descriptors of this process.
        unsafe {
            extern "C" {
                fn dup2(old: i32, new: i32) -> i32;
            }
            dup2(read, 0);
            sys::close(read);
            sys::close(write);
        }
        let failed = Command::new("/bin/busybox")
            .arg("cat")
            .stdout(Stdio::null())
            .exec();
        fail(format!("cannot run cat: {failed}"));
    });
    until("the new program letting go", || attached(id) == 1);
    let mut status = 0;
    // SAFETY: `status` is a valid out pointer.
    let ended = unsafe { sys::waitpid(child, &mut status, sys::WNOHANG) };
    expect(ended, 0, "the program, which waits for its input");
    // SAFETY: nothing else uses them.
    unsafe { (sys::close(write), sys::close(read)) };
    expect_success(child, "cat");
    remove(id);
}

fn a_removed_segment_goes_with_its_last_attachment() {
    let id = must(get(KEY, PAGE, IPC_CREAT | 0o600), "shmget");
    let at = attach(id);
    write(at, 5);
    remove(id);
    expect(get(KEY, 0, 0), Err(ENOENT), "the key of a removed segment");
    let perm = must(stat(id), "IPC_STAT").perm;
    expect(
        (perm.key, perm.mode),
        (0, SHM_DEST | 0o600),
        "its key and mode",
    );
    let again = must(get(KEY, PAGE, IPC_CREAT | 0o600), "shmget");
    let other = attach(id);
    must(detach(at), "shmdt");
    expect(read(other), 5, "what is in it");
    must(detach(other), "shmdt");
    let gone = stat(id).map(|_| ());
    if ![Err(EINVAL), Err(EIDRM)].contains(&gone) {
        fail(format!("IPC_STAT of a segment that is gone: {gone:?}"));
    }
    remove(again);

    // The end of a process detaches, too.
    let id = create(PAGE);
    let child = sys::spawn(|| {
        attach(id);
        remove(id);
        0
    });
    expect_success(child, "a child that removes a segment");
    expect(stat(id).map(|_| ()), Err(EINVAL), "what it removed");
}

fn the_flags_of_shmat() {
    let id = create(2 * PAGE);
    let place = attach(id);
    write(place, 9);

    expect(
        attach_at(id, place, 0),
        Err(EINVAL),
        "a place that is taken",
    );
    let overlapping = attach_at(id, place + PAGE, 0);
    expect(overlapping, Err(EINVAL), "a place that is taken in part");
    expect(
        attach_at(id, 0, SHM_REMAP),
        Err(EINVAL),
        "SHM_REMAP of nothing",
    );
    let mapped = [0, 2 * PAGE, PROT_READ | PROT_WRITE, 0x22, u64::MAX, 0];
    let anonymous = must(call(Sys::mmap, mapped), "mmap");
    let remapped = attach_at(id, anonymous, SHM_REMAP);
    expect(remapped, Ok(anonymous), "SHM_REMAP");
    expect((read(anonymous), attached(id)), (9, 2), "the memory there");
    must(detach(anonymous), "shmdt");
    expect(attach_at(id, anonymous + 8, 0), Err(EINVAL), "an odd place");
    let rounded = attach_at(id, anonymous + 8, SHM_RND);
    expect(rounded, Ok(anonymous), "SHM_RND");
    must(detach(anonymous), "shmdt");

    let readable = must(attach_at(id, 0, SHM_RDONLY), "SHM_RDONLY");
    expect(
        (mapping(readable).0.as_str(), read(readable)),
        ("r--s", 9),
        "SHM_RDONLY",
    );
    let writable = [readable, PAGE, PROT_READ | PROT_WRITE];
    expect(call(Sys::mprotect, writable), Err(EACCES), "mprotect");
    let child = sys::spawn(|| {
        write(readable, 1);
        0
    });
    let signal = sys::term_signal(sys::wait(child));
    expect(signal, Some(SIGSEGV), "a write to it");
    let refused = attach_at(id, 0, SHM_EXEC);
    let executable = match refused {
        // Root has the right only if someone has.
        Err(EACCES) => {
            let mut segment = must(stat(id), "IPC_STAT");
            segment.perm.mode = 0o700;
            must(control(id, IPC_SET, &raw const segment as u64), "IPC_SET");
            must(attach_at(id, 0, SHM_EXEC), "SHM_EXEC")
        }
        other => must(other, "SHM_EXEC"),
    };
    expect(mapping(executable).0.as_str(), "rwxs", "SHM_EXEC");
    remove(id);
}

fn permissions() {
    let id = must(get(KEY, PAGE, IPC_CREAT | 0o604), "shmget");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        expect(get(KEY, 0, 0o600), Err(EACCES), "shmget for more");
        expect(get(KEY, 0, 0o400), Ok(id), "shmget to read");
        expect(attach_at(id, 0, 0), Err(EACCES), "shmat to write");
        let at = must(attach_at(id, 0, SHM_RDONLY), "shmat to read");
        must(detach(at), "shmdt");
        let segment = must(stat(id), "IPC_STAT");
        let set = control(id, IPC_SET, &raw const segment as u64);
        expect(set, Err(EPERM), "IPC_SET");
        expect(control(id, IPC_RMID, 0), Err(EPERM), "IPC_RMID");
        expect(control(id, SHM_LOCK, 0), Err(EPERM), "SHM_LOCK");
    });
    let mut segment = must(stat(id), "IPC_STAT");
    (segment.perm.uid, segment.perm.gid) = (USER, GROUP);
    segment.perm.mode = 0o7600;
    segment.size = 5;
    must(control(id, IPC_SET, &raw const segment as u64), "IPC_SET");
    let segment = must(stat(id), "IPC_STAT");
    let perm = segment.perm;
    expect(
        (perm.uid, perm.gid, perm.cuid),
        (USER, GROUP, 0),
        "the owner",
    );
    expect(
        (perm.mode, segment.size),
        (0o600, PAGE),
        "the mode and size",
    );
    let mut nobody = segment;
    nobody.perm.uid = KEEP;
    let set = control(id, IPC_SET, &raw const nobody as u64);
    expect(set, Err(EINVAL), "IPC_SET to nobody");
    isolated(|| {
        become_user(USER + 1, GROUP + 1, &[]);
        expect(stat(id).map(|_| ()), Err(EACCES), "IPC_STAT of another's");
        let index = (id & 0x7fff) as i32;
        let mut segment = Segment::default();
        let buf = &raw mut segment as u64;
        expect(control(index, SHM_STAT, buf), Err(EACCES), "SHM_STAT");
        expect(
            control(index, SHM_STAT_ANY, buf),
            Ok(id as u64),
            "SHM_STAT_ANY",
        );
        expect(segment.perm.uid, USER, "what SHM_STAT_ANY reads");
    });
    isolated(|| {
        become_user(USER, GROUP, &[]);
        must(control(id, SHM_LOCK, 0), "SHM_LOCK");
        let mode = must(stat(id), "IPC_STAT").perm.mode;
        expect(mode, SHM_LOCKED | 0o600, "the mode of a locked segment");
        must(control(id, SHM_UNLOCK, 0), "SHM_UNLOCK");
        must(attach_at(id, 0, 0), "shmat by the new owner");
        remove(id);
    });
    expect(stat(id).map(|_| ()), Err(EINVAL), "what its owner removed");
}

fn lists_and_limits() {
    let mut info = Info::default();
    must(control(0, SHM_INFO, &raw mut info as u64), "SHM_INFO");
    let (used, total) = (info.used, info.total);
    let id = must(get(KEY, 2 * PAGE + 1, IPC_CREAT | 0o620), "shmget");
    let at = attach(id);
    write(at, 1);
    let highest = must(control(0, SHM_INFO, &raw mut info as u64), "SHM_INFO");
    expect((info.used, info.total), (used + 1, total + 3), "SHM_INFO");
    if info.resident == 0 {
        fail("no segment is in memory");
    }
    let mut seen = false;
    for index in 0..=highest as i32 {
        let mut segment = Segment::default();
        let found = control(index, SHM_STAT, &raw mut segment as u64);
        seen |= found == Ok(id as u64) && segment.perm.key == KEY;
    }
    expect(seen, true, "the segment among all");

    let columns = columns("shm");
    let want = "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  \
                cuid  cgid      atime      dtime      ctime                   rss                  \
                swap";
    expect(columns.as_str(), want, "the columns of /proc/sysvipc/shm");
    let row = row("shm", id).unwrap_or_else(|| fail("/proc/sysvipc/shm lacks the segment"));
    let me = u64::from(std::process::id());
    let size = 2 * PAGE + 1;
    let want = [KEY as u64, id as u64, 0o620, size, me, me, 1, 0, 0, 0, 0];
    expect(&row[..11], &want, "the segment in /proc/sysvipc/shm");
    expect(row[14], PAGE, "its memory");

    let one_more = |what| expect(get(IPC_PRIVATE, 2 * PAGE, 0), Err(ENOSPC), what);
    with_limit("kernel/shmmni", &info.used.to_string(), || {
        one_more("shmmni")
    });
    with_limit("kernel/shmall", &(info.total + 1).to_string(), || {
        one_more("shmall")
    });
    with_limit("kernel/shmmax", "4096", || {
        expect(get(IPC_PRIVATE, PAGE + 1, 0), Err(EINVAL), "shmmax");
        remove(create(PAGE));
    });
    remove(id);
}

fn main() {
    if !fs::exists("/proc/sysvipc/shm").unwrap_or(false) {
        skip("the kernel has no System V IPC");
    }
    keys_name_segments();
    isolated(memory_is_shared_and_attachments_counted);
    isolated(a_program_starts_with_nothing_attached);
    isolated(a_removed_segment_goes_with_its_last_attachment);
    isolated(the_flags_of_shmat);
    permissions();
    isolated(lists_and_limits);
}
