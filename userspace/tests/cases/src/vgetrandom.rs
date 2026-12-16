//! The vDSO's `getrandom`, found in the image the kernel maps, and memory
//! for its states.

use std::arch::asm;
use std::ffi::{c_ulong, CStr};
use std::marker::PhantomData;

use crate::identity::{must, PR_SET_NO_NEW_PRIVS};
use crate::raw::{call, Sys, EINVAL};

const AT_SYSINFO_EHDR: c_ulong = 33;
const PAGE: usize = 4096;

extern "C" {
    fn getauxval(kind: c_ulong) -> c_ulong;
}

/// Buffer, length, flags, state and the state's length.
type Function = unsafe extern "C" fn(u64, usize, u32, u64, usize) -> i64;

#[derive(Clone, Copy)]
pub struct Vgetrandom {
    function: Function,
    /// The size of a state, and how to map its memory.
    pub size: usize,
    pub prot: u32,
    pub flags: u32,
}

/// Where a thread's state lies, zeroed at first. The memory stays for good.
pub struct State {
    address: u64,
    size: usize,
    _one_thread: PhantomData<*mut u8>,
}

// SAFETY: a thread has the state to itself, whichever that is.
unsafe impl Send for State {}

impl State {
    pub fn address(&self) -> u64 {
        self.address
    }

    /// What the state holds now.
    pub fn bytes(&self) -> Vec<u8> {
        let at = |index| (self.address as usize + index) as *const u8;
        // SAFETY: the state's own memory. Volatile, as a fork changes it.
        (0..self.size)
            .map(|index| unsafe { at(index).read_volatile() })
            .collect()
    }
}

impl Vgetrandom {
    /// The function and what it says of its states; `None` if the vDSO has
    /// none.
    pub fn find() -> Option<Vgetrandom> {
        let name = if cfg!(target_arch = "x86_64") {
            c"__vdso_getrandom"
        } else {
            c"__kernel_getrandom"
        };
        // SAFETY: what the vDSO exports by that name has that type.
        let function = unsafe { std::mem::transmute::<usize, Function>(symbol(name)?) };
        let mut params = [0u32; 16];
        // SAFETY: the question for the parameters, with room for them.
        let asked = unsafe { function(0, 0, 0, params.as_mut_ptr() as u64, usize::MAX) };
        (asked == 0).then_some(Vgetrandom {
            function,
            size: params[0] as usize,
            prot: params[1],
            flags: params[2],
        })
    }

    /// Calls it with any arguments at all.
    pub fn raw(&self, at: u64, len: usize, flags: u32, state: u64, size: usize) -> i64 {
        // SAFETY: a bad address is for the caller to answer for.
        unsafe { (self.function)(at, len, flags, state, size) }
    }

    /// Fills `bytes` and returns the result.
    pub fn fill(&self, bytes: &mut [u8], flags: u32, state: &mut State) -> i64 {
        let at = bytes.as_mut_ptr() as u64;
        self.raw(at, bytes.len(), flags, state.address, self.size)
    }

    /// Memory for `count` states, as many in a page as fit, as glibc lays
    /// them out.
    pub fn states(&self, count: usize) -> Vec<State> {
        let in_page = PAGE / self.size;
        let len = (count.div_ceil(in_page) * PAGE) as u64;
        let args = [0, len, self.prot.into(), self.flags.into(), u64::MAX, 0];
        let base = must(call(Sys::mmap, args), "mapping the states");
        let state = |index: usize| State {
            address: base + (index / in_page * PAGE + index % in_page * self.size) as u64,
            size: self.size,
            _one_thread: PhantomData,
        };
        (0..count).map(state).collect()
    }

    pub fn state(&self) -> State {
        self.states(1).remove(0)
    }

    /// Whether a call that makes a new batch gives back the registers that
    /// belong to its caller.
    #[cfg(target_arch = "aarch64")]
    pub fn keeps_registers(&self, state: &mut State) -> bool {
        let mut bytes = [0u8; 3000];
        let wants: [u64; 4] = [0x1111, 0x2222, 0x3333, 0x4444];
        let halves: [f64; 8] = std::array::from_fn(|index| index as f64 + 0.25);
        let mut words = wants;
        let mut floats = halves;
        // SAFETY: the call [`Vgetrandom::fill`] makes, with what it may not
        // change loaded and read back.
        unsafe {
            asm!(
                "blr {function}",
                function = in(reg) self.function,
                in("x0") bytes.as_mut_ptr(),
                in("x1") bytes.len(),
                in("x2") 0,
                in("x3") state.address,
                in("x4") self.size,
                inout("x20") words[0],
                inout("x21") words[1],
                inout("x27") words[2],
                inout("x28") words[3],
                inout("d8") floats[0],
                inout("d9") floats[1],
                inout("d10") floats[2],
                inout("d11") floats[3],
                inout("d12") floats[4],
                inout("d13") floats[5],
                inout("d14") floats[6],
                inout("d15") floats[7],
                clobber_abi("C"),
            );
        }
        (words, floats) == (wants, halves)
    }

    /// As on aarch64. The caller has no vector register of its own.
    #[cfg(target_arch = "x86_64")]
    pub fn keeps_registers(&self, state: &mut State) -> bool {
        let mut bytes = [0u8; 3000];
        let wants: [u64; 4] = [0x1111, 0x2222, 0x3333, 0x4444];
        let mut words = wants;
        // SAFETY: as on aarch64.
        unsafe {
            asm!(
                "call {function}",
                function = in(reg) self.function,
                in("rdi") bytes.as_mut_ptr(),
                in("rsi") bytes.len(),
                in("rdx") 0,
                in("rcx") state.address,
                in("r8") self.size,
                inout("r12") words[0],
                inout("r13") words[1],
                inout("r14") words[2],
                inout("r15") words[3],
                clobber_abi("C"),
            );
        }
        words == wants
    }
}

/// The address of what the vDSO exports as `name`.
pub fn symbol(name: &CStr) -> Option<usize> {
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const DT_STRTAB: u64 = 5;
    const DT_SYMTAB: u64 = 6;
    const SYMBOL: usize = 24;
    // SAFETY: plain libc call.
    let base = unsafe { getauxval(AT_SYSINFO_EHDR) } as usize;
    if base == 0 {
        return None;
    }
    // SAFETY: the kernel maps a whole ELF image there, whose tables these
    // offsets lead through.
    unsafe {
        let read = |at: usize| (at as *const u64).read_unaligned();
        let headers = base + read(base + 32) as usize;
        let count = (base as *const u16).add(28).read();
        let headers = (0..usize::from(count)).map(|index| headers + 56 * index);
        let of = |kind: u32| {
            let mut headers = headers.clone();
            headers.find(move |&header| (header as *const u32).read() == kind)
        };
        // The image is linked at the address its first segment names.
        let bias = base.wrapping_sub(read(of(PT_LOAD)? + 16) as usize);
        let dynamic = bias.wrapping_add(read(of(PT_DYNAMIC)? + 16) as usize);
        let entry = |tag: u64| {
            let mut entries = (0..).map(|index| dynamic + 16 * index);
            let found = entries.find(|&entry| matches!(read(entry), 0) || read(entry) == tag)?;
            (read(found) == tag).then(|| bias.wrapping_add(read(found + 8) as usize))
        };
        let (symbols, strings) = (entry(DT_SYMTAB)?, entry(DT_STRTAB)?);
        // The linker puts the names right after the symbols.
        let symbols = (symbols..strings).step_by(SYMBOL);
        symbols
            .filter(|&symbol| strings > symbol + SYMBOL - 1)
            .find(|&symbol| {
                let offset = (symbol as *const u32).read() as usize;
                CStr::from_ptr((strings + offset) as *const _) == name
            })
            .map(|symbol| bias.wrapping_add(read(symbol + 8) as usize))
    }
}

/// Has the system call `getrandom` fail with `EINVAL` in this process from
/// here on.
pub fn refuse_the_call() {
    /// `struct sock_filter`: code, jump offsets, value.
    type Op = (u16, u8, u8, u32);
    const SET_MODE_FILTER: u64 = 1;
    const ERRNO: u32 = 0x0005_0000;
    const ALLOW: u32 = 0x7fff_0000;
    let filter: [Op; 4] = [
        (0x20, 0, 0, 0),
        (0x15, 0, 1, Sys::getrandom.number() as u32),
        (0x06, 0, 0, ERRNO | EINVAL as u32),
        (0x06, 0, 0, ALLOW),
    ];
    let mut bytes = Vec::new();
    for (code, yes, no, value) in filter {
        bytes.extend(code.to_ne_bytes());
        bytes.extend([yes, no]);
        bytes.extend(value.to_ne_bytes());
    }
    let program = [filter.len() as u64, bytes.as_ptr() as u64];
    must(
        call(Sys::prctl, [PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0]),
        "no_new_privs",
    );
    let install = [SET_MODE_FILTER, 0, program.as_ptr() as u64];
    must(call(Sys::seccomp, install), "a filter");
}
