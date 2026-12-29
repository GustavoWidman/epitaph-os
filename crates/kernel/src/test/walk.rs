//! Path walks through symlinks take as much of a kernel stack through the
//! 40 links Linux follows, each nested in the target of the one before it
//! and each a page long, as through one.

use alloc::{format, sync::Arc, vec::Vec};
use core::{hint::black_box, ops::Range, ptr};

use abi::{OpenFlags, Timespec, AT_FDCWD};
use vfs::{tmpfs::Tmpfs, Caller, Cred, Dev, Errno, FdTable, FileSystem, FsContext, Host, Vfs};

use super::{check, sched::Join, Test, TestResult};
use crate::{
    dev, kprintln,
    mm::{stack::TASK_STACK_PAGES, PAGE_SIZE},
    sched,
};

pub(super) const TESTS: &[Test] = &[
    ("stack_used_counts", stack_used_counts),
    ("a_wiped_stack_is_zero", a_wiped_stack_is_zero),
    ("links_take_no_stack", links_take_no_stack),
];

/// `MAXSYMLINKS`
const LINKS: usize = 40;
/// The longest target: `PATH_MAX` less the terminating zero.
const LONGEST: usize = 4095;
/// What paints the unused part of the stack.
const PAINT: u64 = 0x5afe_57ac_c0de_f00d;
/// Left unpainted below the frame that measures.
const MARGIN: usize = 512;
/// What a measurement may differ by, for an interrupt that took a frame on
/// the stack in one run and not in another.
const SLACK: usize = 512;

struct Zero;

impl Host for Zero {
    fn now(&self) -> Timespec {
        Timespec::default()
    }
}

/// Paints the stack of a thread of the size every task has, but for
/// [`MARGIN`] below `here` in the caller's frame, and says which part that is.
#[inline(always)]
fn paint(here: &u8) -> Range<usize> {
    let top = sched::current().kernel_stack_top();
    let bottom = top - TASK_STACK_PAGES * PAGE_SIZE;
    let end = (ptr::from_ref(here).addr() - MARGIN) & !7;
    for word in (bottom..end).step_by(8) {
        // SAFETY: the word is on this task's stack, below the frames of
        // this function and its callers, where nothing lives: a call from
        // here writes it before it reads it.
        unsafe { ptr::write_volatile(word as *mut u64, PAINT) };
    }
    bottom..end
}

/// The bytes of the stack below this frame that `f` used, at most, on a
/// thread of the size every task has: the part of it that `f` found
/// painted and left otherwise.
#[inline(never)]
pub(super) fn stack_used<R>(f: impl FnOnce() -> R) -> (usize, R) {
    let here = 0u8;
    let painted = paint(&here);
    let end = painted.end;
    let result = black_box(f());
    let lowest = painted.step_by(8).find(|&word| {
        // SAFETY: as in `paint`; the word is read as a whole.
        let found = unsafe { ptr::read_volatile(word as *const u64) };
        found != PAINT
    });
    (end + MARGIN - lowest.unwrap_or(end), result)
}

/// Calls `f` from below the part of the stack that [`paint`] leaves out.
#[inline(never)]
fn from_below<R>(f: impl FnOnce() -> R) -> R {
    let above = black_box([0u8; MARGIN]);
    let result = f();
    black_box(&above);
    result
}

/// What `f` leaves on the stack in its frames and those below, and the paint
/// around it, from the lowest word up, on a thread of the size every task
/// has.
#[inline(never)]
pub(super) fn stack_left<R>(f: impl FnOnce() -> R) -> (Vec<u64>, R) {
    let mut left = Vec::with_capacity(TASK_STACK_PAGES * PAGE_SIZE / 8);
    let here = 0u8;
    let painted = paint(&here);
    let result = black_box(from_below(f));
    left.extend(painted.step_by(8).map(|word| {
        // SAFETY: as in `paint`; the word is read as a whole.
        unsafe { ptr::read_volatile(word as *const u64) }
    }));
    (left, result)
}

/// A frame of a known size, written whole.
#[inline(never)]
fn hold<const N: usize>() -> u8 {
    let buf = black_box([1u8; N]);
    buf.iter().fold(0, |sum, byte| sum ^ byte)
}

/// The measure sees a frame of a page, and no more than its slack besides.
fn stack_used_counts() -> TestResult {
    let join = Join::new();
    join.spawn(|| {
        let (nothing, _) = stack_used(|| ());
        let (page, _) = stack_used(hold::<PAGE_SIZE>);
        check(nothing <= MARGIN + SLACK, "an empty call used the stack")?;
        check(page >= PAGE_SIZE, "a page on the stack went unseen")?;
        check(
            page <= PAGE_SIZE + MARGIN + 2 * SLACK,
            "a page on the stack counted as more",
        )
    })?;
    join.wait(1)
}

/// Of what a call left on the stack, no two words in a row are there after the
/// wipe.
fn a_wiped_stack_is_zero() -> TestResult {
    const LEFT: u64 = u64::from_ne_bytes([1; 8]);
    let join = Join::new();
    join.spawn(|| {
        let pairs = |left: &[u64]| {
            let pairs = left.array_windows().filter(|&&pair| pair == [LEFT; 2]);
            pairs.count()
        };
        let call = hold::<{ 2 * PAGE_SIZE }>;
        let (left, _) = stack_left(call);
        check(pairs(&left) >= PAGE_SIZE / 8, "a call left nothing")?;
        let (left, ()) = stack_left(|| {
            call();
            sched::wipe_stack();
        });
        check(pairs(&left) == 0, "what a call left is still there")
    })?;
    join.wait(1)
}

/// `tail` behind `./` until the target is [`LONGEST`] bytes.
fn padded(tail: &str) -> Vec<u8> {
    let room = LONGEST - tail.len();
    let mut target = "./".repeat(room / 2);
    target.push_str(&"/".repeat(room % 2));
    target.push_str(tail);
    target.into_bytes()
}

/// Opens `path`, which it takes the least stack for out of a few runs, in
/// case an interrupt came in one.
fn least_to_open(vfs: &Vfs, caller: &Caller, path: &[u8]) -> (usize, Result<(), Errno>) {
    let open = || {
        let file = vfs.open(caller, AT_FDCWD, path, OpenFlags::O_RDONLY, 0);
        file.map(drop)
    };
    (0..5)
        .map(|_| stack_used(open))
        .min_by_key(|(used, _)| *used)
        .expect("five runs")
}

/// `/way-0/file` follows 40 links on a tmpfs, each a directory on the way
/// through the target before it, `/one/file` follows one, and `/over/file`
/// 41: the first two take the same stack, the last ends in `ELOOP`.
fn links_take_no_stack() -> TestResult {
    let join = Join::new();
    join.spawn(|| {
        let root = Tmpfs::new(Dev::new(0, 98), Arc::new(Zero), 0o755);
        let vfs = Vfs::new(root as Arc<dyn FileSystem>, Arc::new(dev::Devices));
        let (fs, files, cred) = (
            FsContext::new(vfs.root()),
            FdTable::new(0),
            Arc::new(Cred::root()),
        );
        let caller = Caller {
            fs: &fs,
            files: &files,
            cred: &cred,
        };
        let made = |result: Result<(), Errno>| result.map_err(|_| "laying out the tree failed");
        made(vfs.mkdirat(&caller, AT_FDCWD, b"/dir", 0o755))?;
        let file = vfs.open(&caller, AT_FDCWD, b"/dir/file", OpenFlags::O_CREAT, 0o644);
        made(file.map(drop))?;
        for at in 0..LINKS {
            let target = match at + 1 {
                LINKS => padded("dir"),
                next => padded(&format!("way-{next}/.")),
            };
            let name = format!("/way-{at}");
            made(vfs.symlinkat(&caller, &target, AT_FDCWD, name.as_bytes()))?;
        }
        made(vfs.symlinkat(&caller, &padded("dir"), AT_FDCWD, b"/one"))?;
        made(vfs.symlinkat(&caller, &padded("way-0/."), AT_FDCWD, b"/over"))?;

        let (one, opened) = least_to_open(&vfs, &caller, b"/one/file");
        check(opened.is_ok(), "the file is not there through one link")?;
        let (deep, opened) = least_to_open(&vfs, &caller, b"/way-0/file");
        check(opened.is_ok(), "the file is not there through 40 links")?;
        let (_, opened) = least_to_open(&vfs, &caller, b"/over/file");
        check(opened == Err(Errno::ELOOP), "41 links did not end in ELOOP")?;
        kprintln!("Epitaph walk stack through_one={one} through_forty={deep}");
        check(deep <= one + SLACK, "40 links took more stack than one")
    })?;
    join.wait(1)
}
