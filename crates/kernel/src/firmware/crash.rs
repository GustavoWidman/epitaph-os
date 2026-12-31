//! The last lines of the log of a kernel that fails, which go into variables
//! as Linux's `efi_pstore` has them, and those that a kernel before this one
//! left there.
//!
//! What a failure needs is made while all is well: the firmware's address
//! space, a stack and the buffers. How many variables it may write is known
//! by then too, since there are machines that never start again once the
//! store is full.

use alloc::vec::Vec;
use core::{
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

use efi::{
    crash::{self, Record, NAME, PART},
    table::Supported,
    variable::{Variable, BOOT_ACCESS, NON_VOLATILE, RUNTIME_ACCESS},
    Guid, Status,
};
use spin::Once;

use super::{call, variable, variable_room, FIRMWARE};
use crate::{
    arch::{Context, CurrentArch},
    console, fatal, log,
    mm::{
        frame::Purpose,
        stack::{KernelStack, LARGE_STACK_PAGES},
    },
    sched,
    sync::{IrqSpinLock, Mutex},
    time,
};

const KEPT: u32 = NON_VOLATILE | BOOT_ACCESS | RUNTIME_ACCESS;
/// The most variables that a failure writes.
const MOST: u32 = 8;
/// How long the firmware has for all of them. The first one has the newest
/// lines.
const PATIENCE: Duration = Duration::from_secs(10);

/// How many variables may be written now. None before it is known.
static ROOM: AtomicU32 = AtomicU32::new(0);
static READY: Once<Ready> = Once::new();
/// What the start found, for the first who asks.
static FOUND: Mutex<Option<Vec<Left>>> = Mutex::new(None);

struct Ready {
    stack: KernelStack,
    buffers: IrqSpinLock<Buffers>,
}

struct Buffers {
    text: Vec<u8>,
    part: [u8; PART],
}

/// A record that a kernel left, and its variable.
#[derive(Clone)]
pub struct Left {
    pub record: Record,
    variable: Variable,
}

fn is_supported() -> bool {
    let needed = [
        Supported::GET_VARIABLE,
        Supported::GET_NEXT_VARIABLE_NAME,
        Supported::SET_VARIABLE,
        Supported::QUERY_VARIABLE_INFO,
    ];
    needed.into_iter().all(super::supports)
}

/// Gets ready for a failure, and says so if there was one before. A thread
/// does that, as the firmware may take its time.
pub(crate) fn start() {
    if is_supported() && sched::spawn("pstore", look).is_err() {
        log!(Warning, "pstore: no memory to keep the lines of a failure");
    }
}

fn look() {
    let (Ok(stack), Some(buffers)) = (
        KernelStack::new(LARGE_STACK_PAGES, Purpose::Kernel),
        buffers(),
    ) else {
        log!(Warning, "pstore: no memory to keep the lines of a failure");
        return;
    };
    READY.call_once(|| Ready {
        stack,
        buffers: IrqSpinLock::new(buffers),
    });
    measure();
    let mut found = FOUND.lock();
    let left = find();
    if let Some(last) = left.iter().map(|it| it.record.time).max() {
        log!(
            Notice,
            "pstore: {} parts of the log of a kernel that failed are in /sys/fs/pstore, \
             the last of them from {last}",
            left.len(),
        );
    }
    *found = Some(left);
}

fn buffers() -> Option<Buffers> {
    const SIZE: usize = MOST as usize * PART;
    let mut text = Vec::new();
    text.try_reserve_exact(SIZE).ok()?;
    text.resize(SIZE, 0);
    let part = [0; PART];
    Some(Buffers { text, part })
}

/// Waits until a failure could write something.
#[cfg(feature = "ktest")]
pub(crate) fn wait_until_ready() {
    while ROOM.load(Ordering::Acquire) == 0 {
        sched::sleep(Duration::from_millis(1));
    }
}

/// Asks the firmware how much room there is.
pub(super) fn measure() {
    static MEASURING: Mutex<()> = Mutex::new(());
    if !READY.is_completed() {
        return;
    }
    let _measuring = MEASURING.lock();
    let room = variable_room(KEPT).map_or(0, |room| {
        crash::room(room.total, room.left, room.largest).min(MOST)
    });
    ROOM.store(room, Ordering::Release);
}

/// The records that kernels left, those that came since the start as well.
pub fn left() -> Vec<Left> {
    if !is_supported() {
        return Vec::new();
    }
    FOUND.lock().take().unwrap_or_else(find)
}

fn find() -> Vec<Left> {
    /// More than any store has room for. Some firmware goes round in circles.
    const NAMES: usize = 8 << 10;
    let mut found: Vec<Left> = Vec::new();
    let mut variable = Variable {
        name: [0].into(),
        vendor: Guid::default(),
    };
    for _ in 0..NAMES {
        match super::next_variable(&mut variable) {
            Ok(()) => {}
            Err(Status::NOT_FOUND) => break,
            Err(status) => {
                log!(Warning, "pstore: no more names: {status:?}");
                break;
            }
        }
        if variable.vendor != Guid::LINUX_CRASH {
            continue;
        }
        let Some(record) = Record::parse(variable.text()) else {
            continue;
        };
        if found.iter().any(|it| it.variable == variable) {
            break;
        }
        found.push(Left {
            record,
            variable: variable.clone(),
        });
    }
    found
}

impl Left {
    /// The text, or what nobody here can uncompress.
    pub fn read(&self) -> Result<Result<Vec<u8>, Vec<u8>>, Status> {
        let (_, data) = variable(&self.variable)?;
        Ok(crash::text(&self.record, data))
    }

    pub fn remove(&self) -> Result<(), Status> {
        match super::set_variable(&self.variable, 0, &[]) {
            Err(Status::NOT_FOUND) => Ok(()),
            result => result,
        }
    }
}

/// Leaves the last lines of the log to the next kernel. This one has failed,
/// and all but the calling CPU have stopped. Takes no memory, and waits for
/// nothing that a stopped CPU may have.
pub(crate) fn keep() {
    static HAS_BEGUN: AtomicBool = AtomicBool::new(false);
    // Whoever fails here comes by again.
    if !fatal::has_notes() || HAS_BEGUN.swap(true, Ordering::Relaxed) {
        return;
    }
    if let Err(why) = keep_within(PATIENCE) {
        console::print_unlocked(format_args!(
            "Epitaph leaves no more of its last lines to the next kernel: {why:?}\n"
        ));
    }
}

/// [`keep`] for a CPU that masks interrupts. The firmware has `patience` at
/// most. Without a firmware that keeps variables this does nothing.
pub(crate) fn keep_within(patience: Duration) -> Result<(), Status> {
    let Some(ready) = READY.get() else {
        return Ok(());
    };
    let room = ROOM.load(Ordering::Acquire);
    if room == 0 {
        return Err(Status::OUT_OF_RESOURCES);
    }
    if !call::is_ready() {
        return Err(Status::ABORTED);
    }
    let mut buffers = ready.buffers.try_lock().ok_or(Status::ABORTED)?;
    let mut work = Work {
        buffers: &mut buffers,
        room,
        patience,
        result: Ok(()),
    };
    extern "C" fn enter(work: usize) {
        // SAFETY: `keep_within` holds it until this returns.
        unsafe { &mut *(work as *mut Work<'_>) }.run();
    }
    // Whatever failed may have left little of its own stack.
    // SAFETY: the stack is there for good, and whoever has the buffers has it.
    unsafe {
        CurrentArch::call_on_stack(
            ready.stack.top() - 16,
            enter,
            (&raw mut work).expose_provenance(),
        );
    }
    work.result
}

struct Work<'a> {
    buffers: &'a mut Buffers,
    room: u32,
    patience: Duration,
    result: Result<(), Status>,
}

impl Work<'_> {
    fn run(&mut self) {
        let Buffers { text, part } = &mut *self.buffers;
        let len = log::last_lines(text);
        let time = time::realtime().as_secs();
        let result = &mut self.result;
        let parts = (1..=self.room).zip(crash::parts(&text[..len]));
        call::until(time::now() + self.patience, || {
            *result = parts.into_iter().try_for_each(|(number, lines)| {
                let mut name = [0; NAME];
                Record::new(number, time).write_name(&mut name);
                let len = crash::fill(number, lines, part);
                write_last(&name, &part[..len])
            });
        });
    }
}

/// Has the firmware keep `data` as the variable `name`, on a machine that is
/// about to stop.
fn write_last(name: &[u16; NAME], data: &[u8]) -> Result<(), Status> {
    let firmware = FIRMWARE.get().ok_or(Status::UNSUPPORTED)?;
    let vendor = Guid::LINUX_CRASH;
    // SAFETY: a name with its end, a GUID, and as many bytes as it says. No
    // program goes on here.
    let status = unsafe {
        call::make_last(
            firmware.services.set_variable,
            [
                name.as_ptr().addr() as u64,
                (&raw const vendor).addr() as u64,
                KEPT.into(),
                data.len() as u64,
                data.as_ptr().addr() as u64,
            ],
        )
    };
    match status {
        Status::SUCCESS => {
            // For a test, which does so more than once.
            let less = |room: u32| Some(room.saturating_sub(1));
            let _ = ROOM.try_update(Ordering::Relaxed, Ordering::Relaxed, less);
            Ok(())
        }
        status => Err(status),
    }
}
