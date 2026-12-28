//! What a debugger does: `ptrace`, the stops it waits for and the
//! registers it reads, as both architectures lay them out.

use std::ffi::c_int;

use super::filter::Op;
use super::identity::must;
use super::raw::{call, Sys};
use super::{fail, sys};

pub const TRACEME: u64 = 0;
pub const PEEKTEXT: u64 = 1;
pub const PEEKDATA: u64 = 2;
pub const PEEKUSER: u64 = 3;
pub const POKETEXT: u64 = 4;
pub const POKEDATA: u64 = 5;
pub const POKEUSER: u64 = 6;
pub const CONT: u64 = 7;
pub const KILL: u64 = 8;
pub const SINGLESTEP: u64 = 9;
pub const GETREGS: u64 = 12;
pub const SETREGS: u64 = 13;
pub const GETFPREGS: u64 = 14;
pub const SETFPREGS: u64 = 15;
pub const ATTACH: u64 = 16;
pub const DETACH: u64 = 17;
pub const SYSCALL: u64 = 24;
pub const ARCH_PRCTL: u64 = 30;
pub const SYSEMU: u64 = 31;
pub const SYSEMU_SINGLESTEP: u64 = 32;
pub const SETOPTIONS: u64 = 0x4200;
pub const GETEVENTMSG: u64 = 0x4201;
pub const GETSIGINFO: u64 = 0x4202;
pub const SETSIGINFO: u64 = 0x4203;
pub const GETREGSET: u64 = 0x4204;
pub const SETREGSET: u64 = 0x4205;
pub const SEIZE: u64 = 0x4206;
pub const INTERRUPT: u64 = 0x4207;
pub const LISTEN: u64 = 0x4208;
pub const PEEKSIGINFO: u64 = 0x4209;
pub const GETSIGMASK: u64 = 0x420a;
pub const SETSIGMASK: u64 = 0x420b;
pub const SECCOMP_GET_FILTER: u64 = 0x420c;
pub const SECCOMP_GET_METADATA: u64 = 0x420d;
pub const GET_SYSCALL_INFO: u64 = 0x420e;
pub const GET_RSEQ_CONFIGURATION: u64 = 0x420f;
pub const SET_SYSCALL_INFO: u64 = 0x4212;

pub const O_TRACESYSGOOD: u64 = 1;
pub const O_TRACEFORK: u64 = 1 << 1;
pub const O_TRACEVFORK: u64 = 1 << 2;
pub const O_TRACECLONE: u64 = 1 << 3;
pub const O_TRACEEXEC: u64 = 1 << 4;
pub const O_TRACEVFORKDONE: u64 = 1 << 5;
pub const O_TRACEEXIT: u64 = 1 << 6;
pub const O_TRACESECCOMP: u64 = 1 << 7;
pub const O_EXITKILL: u64 = 1 << 20;
pub const O_SUSPEND_SECCOMP: u64 = 1 << 21;

pub const EVENT_FORK: c_int = 1;
pub const EVENT_VFORK: c_int = 2;
pub const EVENT_CLONE: c_int = 3;
pub const EVENT_EXEC: c_int = 4;
pub const EVENT_VFORK_DONE: c_int = 5;
pub const EVENT_EXIT: c_int = 6;
pub const EVENT_SECCOMP: c_int = 7;
pub const EVENT_STOP: c_int = 128;

pub const NT_PRSTATUS: u64 = 1;
pub const NT_PRFPREG: u64 = 2;
pub const NT_X86_XSTATE: u64 = 0x202;
pub const NT_ARM_TLS: u64 = 0x401;
pub const NT_ARM_HW_BREAK: u64 = 0x402;
pub const NT_ARM_HW_WATCH: u64 = 0x403;
pub const NT_ARM_SYSTEM_CALL: u64 = 0x404;

pub const SIGTRAP: c_int = 5;
pub const SIGUSR2: c_int = 12;
pub const SIGCONT: c_int = 18;
pub const SIGSTOP: c_int = 19;
pub const SIGTSTP: c_int = 20;

pub const SI_KERNEL: c_int = 0x80;
pub const SI_TKILL: c_int = -6;
pub const TRAP_BRKPT: c_int = 1;
pub const TRAP_TRACE: c_int = 2;
pub const TRAP_HWBKPT: c_int = 4;

pub const WSTOPPED: c_int = 2;
pub const WCONTINUED: c_int = 8;
pub const WNOWAIT: c_int = 0x0100_0000;
pub const WNOTHREAD: c_int = 0x2000_0000;
pub const WALL: c_int = 0x4000_0000;
pub const WCLONE: c_int = 0x8000_0000u32 as c_int;

pub type Pid = sys::Pid;

pub fn ptrace(request: u64, pid: Pid, address: u64, data: u64) -> Result<u64, i32> {
    call(Sys::ptrace, [request, pid as u64, address, data])
}

/// Has the parent trace the caller, which is a child, and stops for it.
pub fn trace_me() {
    must(ptrace(TRACEME, 0, 0, 0), "PTRACE_TRACEME");
    raise(SIGSTOP);
}

/// Sends `signal` to the calling thread.
pub fn raise(signal: c_int) {
    must(send(own_tid(), signal), "tkill");
}

pub fn own_tid() -> Pid {
    must(call(Sys::gettid, []), "gettid") as Pid
}

/// Sends `signal` to the thread `tid`.
pub fn send(tid: Pid, signal: c_int) -> Result<u64, i32> {
    call(Sys::tkill, [tid as u64, signal as u64])
}

/// Sends `signal` to the process `pid`.
pub fn kill(pid: Pid, signal: c_int) -> Result<u64, i32> {
    call(Sys::kill, [pid as u64, signal as u64])
}

/// What a wait reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Exited(c_int),
    /// The signal, and whether it dumped core.
    Killed(c_int, bool),
    /// A signal's delivery, or a group stop for a tracer that did not seize.
    Signal(c_int),
    /// With `PTRACE_O_TRACESYSGOOD`.
    Syscall,
    /// `PTRACE_EVENT_*`.
    Event(c_int),
    /// `PTRACE_EVENT_STOP` of a group stop by this signal.
    Group(c_int),
    Continued,
}

impl Event {
    pub fn decode(status: c_int) -> Event {
        if status == 0xffff {
            return Event::Continued;
        }
        let signal = status >> 8 & 0xff;
        match (status & 0xff, status >> 16) {
            (0x7f, 0) if signal == SIGTRAP | 0x80 => Event::Syscall,
            (0x7f, 0) => Event::Signal(signal),
            (0x7f, EVENT_STOP) if signal != SIGTRAP => Event::Group(signal),
            (0x7f, event) => Event::Event(event),
            (0, _) => Event::Exited(signal),
            (killed, _) => Event::Killed(killed & 0x7f, killed & 0x80 != 0),
        }
    }
}

/// `waitpid`, with the pid and status it reports.
pub fn wait_status(pid: Pid, options: c_int) -> Result<(Pid, c_int), i32> {
    let mut status: c_int = 0;
    let args = [pid as u64, &raw mut status as u64, options as u32 as u64, 0];
    loop {
        match call(Sys::wait4, args) {
            Err(sys::EINTR) => {}
            result => return result.map(|pid| (pid as Pid, status)),
        }
    }
}

/// Waits for what the tracee `pid` does next.
pub fn next(pid: Pid) -> Event {
    let (_, status) = must(wait_status(pid, WALL), "waiting for a tracee");
    Event::decode(status)
}

/// Waits for `pid` and fails unless it did `want`.
pub fn expect_next(pid: Pid, want: Event, what: &str) {
    let got = next(pid);
    if got != want {
        fail(format!("{what}: {pid} did {got:?}, want {want:?}"));
    }
}

/// What has already happened to any tracee or child, if anything has.
pub fn nothing_from(pid: Pid) -> bool {
    matches!(wait_status(pid, WALL | sys::WNOHANG), Ok((0, _)))
}

/// Lets the tracee go on with `signal`, 0 for none.
pub fn go_on(pid: Pid, signal: c_int) {
    must(ptrace(CONT, pid, 0, signal as u64), "PTRACE_CONT");
}

/// Resumes the tracee with `request` and no signal.
pub fn resume(request: u64, pid: Pid) {
    must(ptrace(request, pid, 0, 0), "resuming a tracee");
}

/// A child that has the caller trace it, and then runs `child`. It stands
/// in its first stop, with `options` set.
pub fn traced(options: u64, child: impl FnOnce() -> c_int) -> Pid {
    let pid = sys::spawn(|| {
        super::supervise::end_with_parent();
        trace_me();
        child()
    });
    expect_next(pid, Event::Signal(SIGSTOP), "the first stop");
    must(ptrace(SETOPTIONS, pid, 0, options), "PTRACE_SETOPTIONS");
    pid
}

/// A child of the caller, not traced yet, that runs `child` once it is let
/// go with the writing of a byte to the descriptor returned.
pub fn waiting(child: impl FnOnce() -> c_int) -> (Pid, c_int) {
    let (read, write) = sys::pipe_pair();
    let pid = sys::spawn(|| {
        super::supervise::end_with_parent();
        super::supervise::close(write);
        let mut byte = 0u8;
        // SAFETY: the buffer has room for the byte.
        unsafe { sys::read(read, (&raw mut byte).cast(), 1) };
        child()
    });
    super::supervise::close(read);
    (pid, write)
}

/// `siginfo_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct SigInfo {
    pub signo: c_int,
    pub errno: c_int,
    pub code: c_int,
    pub _pad: c_int,
    /// The sender's pid and uid, or an address.
    pub fields: [u64; 14],
}

impl SigInfo {
    pub fn pid(&self) -> Pid {
        self.fields[0] as Pid
    }

    pub fn address(&self) -> u64 {
        self.fields[0]
    }

    pub fn status(&self) -> c_int {
        self.fields[1] as c_int
    }
}

pub fn siginfo(pid: Pid) -> Result<SigInfo, i32> {
    let mut info = SigInfo::default();
    ptrace(GETSIGINFO, pid, 0, &raw mut info as u64).map(|_| info)
}

pub fn set_siginfo(pid: Pid, info: &SigInfo) -> Result<u64, i32> {
    ptrace(SETSIGINFO, pid, 0, &raw const *info as u64)
}

/// The message of the event the tracee stands at.
pub fn message(pid: Pid) -> u64 {
    let mut message = 0u64;
    let result = ptrace(GETEVENTMSG, pid, 0, &raw mut message as u64);
    must(result, "PTRACE_GETEVENTMSG");
    message
}

pub fn peek(pid: Pid, address: u64) -> Result<u64, i32> {
    let mut word = 0u64;
    ptrace(PEEKDATA, pid, address, &raw mut word as u64).map(|_| word)
}

pub fn poke(pid: Pid, address: u64, word: u64) -> Result<u64, i32> {
    ptrace(POKEDATA, pid, address, word)
}

/// Reads the register set `note` into `bytes`; returns how much of it there
/// is.
pub fn get_set(pid: Pid, note: u64, bytes: &mut [u8]) -> Result<usize, i32> {
    let mut iovec = [bytes.as_mut_ptr() as u64, bytes.len() as u64];
    let result = ptrace(GETREGSET, pid, note, iovec.as_mut_ptr() as u64);
    // The kernel writes the length behind the compiler's back.
    let len = std::hint::black_box(&iovec)[1] as usize;
    result.map(|_| len)
}

pub fn set_set(pid: Pid, note: u64, bytes: &[u8]) -> Result<usize, i32> {
    let mut iovec = [bytes.as_ptr() as u64, bytes.len() as u64];
    let result = ptrace(SETREGSET, pid, note, iovec.as_mut_ptr() as u64);
    let len = std::hint::black_box(&iovec)[1] as usize;
    result.map(|_| len)
}

const X86_64: bool = cfg!(target_arch = "x86_64");

/// The general registers, `struct user_regs_struct` or `struct
/// user_pt_regs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registers(pub [u64; Registers::COUNT]);

impl Registers {
    pub const COUNT: usize = if X86_64 { 27 } else { 34 };
    const PC: usize = if X86_64 { 16 } else { 32 };
    const SP: usize = if X86_64 { 19 } else { 31 };
    const FLAGS: usize = if X86_64 { 18 } else { 33 };
    /// `rax`, or `x0`.
    const RESULT: usize = if X86_64 { 10 } else { 0 };
    /// `rdi`, `rsi`, `rdx`, `r10`, `r8` and `r9`, or `x0` to `x5`.
    const ARGUMENTS: [usize; 6] = if X86_64 {
        [14, 13, 12, 7, 9, 8]
    } else {
        [0, 1, 2, 3, 4, 5]
    };
    /// `orig_rax`, or `x8`.
    const NUMBER: usize = if X86_64 { 15 } else { 8 };

    pub fn of(pid: Pid) -> Registers {
        let mut bytes = [0u8; Registers::COUNT * 8];
        let len = must(get_set(pid, NT_PRSTATUS, &mut bytes), "NT_PRSTATUS");
        if len != bytes.len() {
            fail(format!("NT_PRSTATUS has {len} bytes"));
        }
        let word = |at: usize| u64::from_ne_bytes(bytes[at * 8..][..8].try_into().unwrap());
        Registers(std::array::from_fn(word))
    }

    pub fn set(&self, pid: Pid) {
        let bytes: Vec<u8> = self.0.iter().flat_map(|word| word.to_ne_bytes()).collect();
        must(set_set(pid, NT_PRSTATUS, &bytes), "setting NT_PRSTATUS");
    }

    pub fn pc(&self) -> u64 {
        self.0[Registers::PC]
    }

    pub fn set_pc(&mut self, pc: u64) {
        self.0[Registers::PC] = pc;
    }

    pub fn sp(&self) -> u64 {
        self.0[Registers::SP]
    }

    pub fn flags(&self) -> u64 {
        self.0[Registers::FLAGS]
    }

    /// What a call returned.
    pub fn result(&self) -> u64 {
        self.0[Registers::RESULT]
    }

    pub fn set_result(&mut self, value: u64) {
        self.0[Registers::RESULT] = value;
    }

    /// The `n`th argument of a system call.
    pub fn argument(&self, n: usize) -> u64 {
        self.0[Registers::ARGUMENTS[n]]
    }

    pub fn set_argument(&mut self, n: usize, value: u64) {
        self.0[Registers::ARGUMENTS[n]] = value;
    }

    /// The number of the system call the thread makes.
    pub fn number(&self) -> i64 {
        self.0[Registers::NUMBER] as i64
    }
}

/// Changes the number of the call a tracee is about to make.
pub fn set_number(pid: Pid, number: i32) {
    if X86_64 {
        let mut registers = Registers::of(pid);
        registers.0[Registers::NUMBER] = number as u64;
        registers.set(pid);
    } else {
        let done = set_set(pid, NT_ARM_SYSTEM_CALL, &number.to_ne_bytes());
        must(done, "NT_ARM_SYSTEM_CALL");
    }
}

/// `PTRACE_POKEUSER` of debug register `n`, on x86_64.
pub fn set_debug_register(pid: Pid, n: u64, value: u64) -> Result<u64, i32> {
    ptrace(POKEUSER, pid, DEBUG_REGISTERS + 8 * n, value)
}

pub fn debug_register(pid: Pid, n: u64) -> Result<u64, i32> {
    let mut value = 0u64;
    let at = DEBUG_REGISTERS + 8 * n;
    ptrace(PEEKUSER, pid, at, &raw mut value as u64).map(|_| value)
}

/// `offsetof(struct user, u_debugreg)`.
pub const DEBUG_REGISTERS: u64 = 848;

/// What the hardware looks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Watch {
    Execute,
    Write,
    /// Reads and writes, as x86_64 has nothing for reads alone.
    Access,
}

/// Has the hardware stop the tracee when it does `what` at the `len` bytes
/// from `address` on, with register 0 of its kind.
pub fn arm(pid: Pid, what: Watch, address: u64, len: u64) -> Result<(), i32> {
    if X86_64 {
        let (kind, size) = match what {
            Watch::Execute => (0, 0),
            Watch::Write => (1, [0, 0, 1, 1, 3, 0, 0, 0, 2][len as usize]),
            Watch::Access => (3, [0, 0, 1, 1, 3, 0, 0, 0, 2][len as usize]),
        };
        set_debug_register(pid, 0, address)?;
        return set_debug_register(pid, 7, 1 | kind << 16 | size << 18).map(drop);
    }
    let note = hardware_note(what);
    let kind = match what {
        Watch::Execute => 0,
        Watch::Write => 2,
        Watch::Access => 3,
    };
    let select = ((1u32 << len) - 1) << (address & 7);
    let control = 1 | 2 << 1 | kind << 3 | select << 5;
    let mut bytes = [0u8; 24];
    bytes[8..16].copy_from_slice(&(address & !7).to_ne_bytes());
    if what == Watch::Execute {
        bytes[8..16].copy_from_slice(&address.to_ne_bytes());
    }
    bytes[16..20].copy_from_slice(&control.to_ne_bytes());
    set_set(pid, note, &bytes).map(drop)
}

/// Undoes [`arm`].
pub fn disarm(pid: Pid, what: Watch) {
    let done = if X86_64 {
        set_debug_register(pid, 7, 0).map(drop)
    } else {
        set_set(pid, hardware_note(what), &[0u8; 24]).map(drop)
    };
    must(done, "taking a hardware breakpoint back");
}

fn hardware_note(what: Watch) -> u64 {
    match what {
        Watch::Execute => NT_ARM_HW_BREAK,
        _ => NT_ARM_HW_WATCH,
    }
}

/// How many hardware breakpoints or watchpoints there are.
pub fn hardware_count(pid: Pid, what: Watch) -> usize {
    if X86_64 {
        return 4;
    }
    let mut bytes = [0u8; 264];
    must(get_set(pid, hardware_note(what), &mut bytes), "NT_ARM_HW_*");
    usize::from(bytes[0])
}

/// Whether a watchpoint would hang the machine: a CPU that QEMU emulates
/// never comes back from the first access to a watched word.
pub fn watchpoints_hang() -> bool {
    crate::emulated()
}

/// Field 9 of a task's stat file, after its parenthesized name.
pub fn task_flags(path: &str) -> u32 {
    let stat = must(std::fs::read_to_string(path), path);
    let fields = stat.rsplit_once(") ").unwrap().1;
    must(fields.split_whitespace().nth(9 - 3).unwrap().parse(), path)
}

/// The letter that `/proc/<pid>/stat` shows for the state of `pid`.
pub fn state_of(pid: Pid) -> char {
    state_in(&format!("/proc/{pid}/stat"))
}

/// The letter for the state of a task in its stat file.
pub fn state_in(path: &str) -> char {
    let stat = std::fs::read_to_string(path).unwrap_or_default();
    let state = stat
        .rsplit_once(") ")
        .and_then(|(_, rest)| rest.chars().next());
    state.unwrap_or('?')
}

/// `struct ptrace_syscall_info`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct CallInfo {
    /// 0 for none, 1 for an entry, 2 for an exit, 3 for a filter's stop.
    pub op: u8,
    pub reserved: u8,
    pub flags: u16,
    pub arch: u32,
    pub pc: u64,
    pub sp: u64,
    /// The number and the arguments, or the result and whether it is an
    /// error. A filter's 16 bits come behind the arguments.
    pub data: [u64; 8],
}

impl CallInfo {
    pub fn number(&self) -> u64 {
        self.data[0]
    }
}

/// What the stop of the tracee says of a system call.
pub fn call_info(pid: Pid) -> CallInfo {
    let mut info = CallInfo::default();
    let size = size_of::<CallInfo>() as u64;
    let result = ptrace(GET_SYSCALL_INFO, pid, size, &raw mut info as u64);
    must(result, "PTRACE_GET_SYSCALL_INFO");
    std::hint::black_box(info)
}

/// How many bytes `PTRACE_GET_SYSCALL_INFO` has to say.
pub fn call_info_size(pid: Pid) -> u64 {
    let mut byte = 0u8;
    let result = ptrace(GET_SYSCALL_INFO, pid, 1, &raw mut byte as u64);
    must(result, "PTRACE_GET_SYSCALL_INFO")
}

pub fn set_call_info(pid: Pid, info: &CallInfo) -> Result<u64, i32> {
    let size = size_of::<CallInfo>() as u64;
    ptrace(SET_SYSCALL_INFO, pid, size, &raw const *info as u64)
}

/// The field `name` of `/proc/<pid>/status`.
pub fn status_field(pid: Pid, name: &str) -> Option<String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut lines = status.lines();
    let value = lines.find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))?;
    Some(value.trim().to_owned())
}

/// The tracer that `/proc/<pid>/status` shows, 0 for none.
pub fn tracer_of(pid: Pid) -> Pid {
    let tracer = status_field(pid, "TracerPid").and_then(|tracer| tracer.parse().ok());
    tracer.unwrap_or(-1)
}

/// `struct seccomp_metadata`.
#[repr(C)]
pub struct Metadata {
    pub index: u64,
    pub flags: u64,
}

/// Copies the filter of `pid` that is at `index`, the oldest being 0, to `ops`,
/// and returns its length.
pub fn filter_of(pid: Pid, index: u64, ops: Option<&mut [Op]>) -> Result<u64, i32> {
    let data = ops.map_or(0, |ops| ops.as_mut_ptr() as u64);
    ptrace(SECCOMP_GET_FILTER, pid, index, data)
}
