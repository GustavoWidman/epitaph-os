//! What a handler sees of a fault: the signal, its `siginfo_t` and, on aarch64,
//! what the frame says that the CPU said.

use std::ffi::{c_int, c_void};
use std::sync::atomic::{AtomicI32, Ordering};

use super::raw::{call, Sys};
use super::{fail, sys};

pub const SIGILL: c_int = 4;
pub const SIGBUS: c_int = 7;
pub const SIGFPE: c_int = 8;
pub const SIGSEGV: c_int = 11;
/// The kernel names no address.
pub const SI_KERNEL: c_int = 0x80;
const SA_ONSTACK: c_int = 0x0800_0000;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caught {
    pub signal: c_int,
    pub code: c_int,
    pub address: u64,
    /// `esr` of the `esr_context` in the frame, where there is one.
    pub syndrome: Option<u64>,
}

/// Where the handler writes.
static TO: AtomicI32 = AtomicI32::new(-1);

/// The syndrome in the frame at `context`.
#[cfg(target_arch = "aarch64")]
fn syndrome(context: *const c_void) -> Option<u64> {
    const RECORDS: usize = 464;
    const ESR_MAGIC: u32 = 0x4553_5201;
    let mut at = RECORDS;
    loop {
        // SAFETY: the kernel ends the list of records with an empty one.
        let (magic, size, esr) = unsafe {
            let record = context.cast::<u8>().add(at);
            (
                record.cast::<u32>().read(),
                record.add(4).cast::<u32>().read(),
                record.add(8).cast::<u64>().read(),
            )
        };
        match magic {
            0 => return None,
            ESR_MAGIC => return Some(esr),
            _ => at += size as usize,
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn syndrome(_context: *const c_void) -> Option<u64> {
    None
}

extern "C" fn catch(signal: c_int, info: *const c_void, context: *mut c_void) {
    // The program may have asked for a trap on each access that is not aligned.
    #[cfg(target_arch = "x86_64")]
    // SAFETY: this only clears the flag.
    unsafe {
        std::arch::asm!("pushfq", "and dword ptr [rsp], ~0x40000", "popfq");
    }
    // SAFETY: the kernel hands a valid siginfo, with the address of a fault
    // after 16 bytes.
    let caught = unsafe {
        Caught {
            signal,
            code: info.cast::<c_int>().add(2).read(),
            address: info.cast::<u64>().add(2).read(),
            syndrome: syndrome(context),
        }
    };
    // SAFETY: `caught` is there, and a handler may make both calls.
    unsafe {
        sys::write(
            TO.load(Ordering::Relaxed),
            (&raw const caught).cast(),
            size_of::<Caught>(),
        );
        sys::_exit(0)
    }
}

/// What `access` raises in a child, or `None`. `flags` go to `sigaction`.
pub fn caught(flags: c_int, access: impl FnOnce()) -> Option<Caught> {
    let (from, to) = sys::pipe_pair();
    let child = sys::spawn(|| {
        TO.store(to, Ordering::Relaxed);
        // One access may leave no stack.
        let stack = vec![0u8; 1 << 16];
        let place = [stack.as_ptr() as u64, 0, stack.len() as u64];
        if call(Sys::sigaltstack, [place.as_ptr() as u64, 0]).is_err() {
            return 1;
        }
        for signal in [SIGILL, SIGBUS, SIGFPE, SIGSEGV] {
            let handler = catch as extern "C" fn(_, _, _) as usize;
            sys::set_handler(signal, handler, sys::SA_SIGINFO | SA_ONSTACK | flags);
        }
        access();
        0
    });
    let status = sys::wait(child);
    if sys::exit_code(status) != Some(0) {
        fail(format!(
            "the child that faults ended with status {status:#x}"
        ));
    }
    // SAFETY: both descriptors are this process's own.
    unsafe { sys::close(to) };
    let bytes = sys::read_to_end(from).unwrap_or_else(|err| fail(format!("the pipe: {err}")));
    // SAFETY: as above.
    unsafe { sys::close(from) };
    match bytes.len() {
        0 => None,
        // SAFETY: these are the bytes of a `Caught` of this same program.
        length if length == size_of::<Caught>() => {
            Some(unsafe { bytes.as_ptr().cast::<Caught>().read_unaligned() })
        }
        length => fail(format!("the handler wrote {length} bytes")),
    }
}
