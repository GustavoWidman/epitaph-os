use abi::{ptrace::NoteType, Errno, Siginfo};
use handover::Record;

use super::user::User;

/// The registers of a thread that stands still for its tracer, which the
/// tracer reads and writes before the thread takes them back.
pub struct Registers<A: User + ?Sized> {
    pub frame: A::TrapFrame,
    pub context: A::UserContext,
}

/// The shape of a register set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    /// Transfers are a whole number of these.
    pub unit: usize,
    pub size: usize,
}

/// A `ptrace` request that one architecture alone has.
pub enum Request {
    /// A whole register set to the address in `data`.
    GetSet(NoteType),
    SetSet(NoteType),
    /// `arch_prctl` with the code in `data`.
    ArchPrctl,
    /// `PTRACE_SETOPTIONS` by a number from before all had one.
    SetOptions,
}

/// What a debugger needs of the processor: single steps, the breakpoints and
/// watchpoints of its debug registers, and the register sets.
pub trait Debug: User {
    /// The breakpoints and watchpoints of one thread.
    type Breakpoints: Default + Send;

    /// Whether the CPU has to be told that the thread steps, besides the
    /// mark in its frame.
    const CPU_STEPS: bool;

    /// Whether a step of a system call that the tracer makes itself
    /// (`PTRACE_SYSEMU_SINGLESTEP`) stops behind the call.
    const STEPS_OVER_EMULATED: bool;

    /// The signal that tells of a step over a system call, after which the
    /// thread is at `pc`.
    fn call_step_info(pc: u64) -> Siginfo;

    /// Whether the CPU has to look for any of `breakpoints`.
    fn is_armed(breakpoints: &Self::Breakpoints) -> bool;

    /// Has this CPU look for `breakpoints` in user mode and, with `steps`,
    /// stop after each instruction of a thread whose frame says so. The
    /// caller keeps interrupts masked.
    fn arm(breakpoints: &Self::Breakpoints, steps: bool);

    /// Undoes [`Debug::arm`].
    fn disarm();

    /// The register sets that a core dump has of a thread, but for the general
    /// registers, where the CPU has them.
    const OTHER_SETS: &'static [NoteType];

    /// Register set `note`, or `None` if there is none of that name here.
    fn register_set(note: NoteType) -> Option<Shape>;

    /// The bytes of register set `note`, which exists.
    fn read_set(
        note: NoteType,
        registers: &Registers<Self>,
        breakpoints: &Self::Breakpoints,
    ) -> alloc::vec::Vec<u8>;

    /// Adds `registers` to `record`, as those of the thread `thread`, for the
    /// next kernel to go on with. Refuses those that [`Debug::recorded`] would.
    /// It asks for memory as all do who add to a record, as programs rest.
    fn record(registers: &Registers<Self>, thread: i32, record: &mut Record) -> Result<(), Errno>;

    /// The registers of the thread `thread` in `record`, checked as those of
    /// [`Debug::write_set`] are, so that a program gets none that a debugger could
    /// not give it, but for what it can set further by itself. Says what is
    /// wrong with others.
    fn recorded(record: &Record, thread: i32) -> Result<Registers<Self>, &'static str>;

    /// Sets the start of register set `note`, which exists, to `bytes`: a
    /// whole number of units, no more than the set has.
    fn write_set(
        note: NoteType,
        registers: &mut Registers<Self>,
        breakpoints: &mut Self::Breakpoints,
        bytes: &[u8],
    ) -> Result<(), Errno>;

    /// The word of `struct user` at `offset`.
    fn peek_user(
        registers: &Registers<Self>,
        breakpoints: &Self::Breakpoints,
        offset: u64,
    ) -> Result<u64, Errno>;

    fn poke_user(
        registers: &mut Registers<Self>,
        breakpoints: &mut Self::Breakpoints,
        offset: u64,
        value: u64,
    ) -> Result<(), Errno>;

    /// What `request`, which is none that both architectures have, asks.
    fn request(request: u64) -> Option<Request>;
}
