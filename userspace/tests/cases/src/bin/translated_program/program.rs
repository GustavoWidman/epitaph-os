//! What a translator knows of its program and shares with the kernel.

use std::ffi::{c_char, CStr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use abi::{
    native::translation::{Area, Delivery, AT_PROGRAM_ENTRY, AT_PROGRAM_STACK},
    Sysno,
};
use cases::{fail, identity::must};
use epitaph::translation::{program_call, set_area, signal};

use super::foreign::{MACHINE, PERSONALITY};
use super::getauxval;

pub struct Program {
    pub entry: u64,
    pub sp: u64,
    pub arguments: Vec<String>,
    pub environment: Vec<String>,
    pub vector: Vec<(u64, u64)>,
}

impl Program {
    pub fn new() -> Program {
        // SAFETY: the call has no requirements.
        let [entry, sp] =
            [AT_PROGRAM_ENTRY, AT_PROGRAM_STACK].map(|kind| unsafe { getauxval(kind as _) } as u64);
        // SAFETY: the stack of the program is as the kernel filled it, and
        // ends with the auxiliary vector and the strings.
        let mut words = (0..).map(|i| unsafe { *(sp as *const u64).add(i) });
        let count = words.next().unwrap() as usize;
        let string = |address: u64| {
            // SAFETY: as above.
            let string = unsafe { CStr::from_ptr(address as *const c_char) };
            string.to_str().unwrap().to_owned()
        };
        let arguments: Vec<_> = words.by_ref().take(count).map(string).collect();
        if words.next() != Some(0) {
            fail("the arguments do not end");
        }
        let environment = words.by_ref().take_while(|&word| word != 0).map(string);
        let environment = environment.collect();
        let pairs = std::iter::from_fn(|| Some((words.next()?, words.next()?)));
        let vector = pairs.take_while(|&(kind, _)| kind != 0).collect();
        Program {
            entry,
            sp,
            arguments,
            environment,
            vector,
        }
    }

    /// What the auxiliary vector has for `kind`.
    pub fn auxiliary(&self, kind: u64) -> Option<u64> {
        let found = self.vector.iter().find(|pair| pair.0 == kind);
        found.map(|pair| pair.1)
    }

    pub fn variable(&self, name: &str) -> &str {
        let found = self.environment.iter().find_map(|it| {
            let (known, value) = it.split_once('=')?;
            (known == name).then_some(value)
        });
        found.unwrap_or_else(|| fail(format!("the environment has no {name}")))
    }

    /// The next signal, as if the program went on from its first stack
    /// pointer.
    pub fn next_signal(&self) -> Delivery {
        self.next_signal_at(self.sp)
    }

    pub fn next_signal_at(&self, sp: u64) -> Delivery {
        AREA.state.store(0, Ordering::Relaxed);
        match must(signal(None, sp), "the next signal") {
            (true, delivery) => delivery,
            (false, _) => fail("there is no signal with a handler"),
        }
    }
}

/// The program's call `sysno`. `Err(INTERRUPTED)` if a signal comes
/// first.
pub fn program<const N: usize>(sysno: Sysno, args: [u64; N]) -> Result<u64, i32> {
    let number = PERSONALITY
        .syscall_number(sysno)
        .unwrap_or_else(|| fail(format!("{MACHINE} has no {sysno:?}")));
    let mut all = [0; 6];
    all[..N].copy_from_slice(&args);
    // SAFETY: the tests pass places of their own.
    unsafe { program_call(number.into(), all) }.map_err(|error| error.0)
}

/// The machine that `uname` says this is.
pub fn machine(uname: impl FnOnce(u64) -> Result<(), i32>) -> String {
    let mut names = [0u8; 6 * 65];
    must(uname(names.as_mut_ptr() as u64), "uname");
    let machine = CStr::from_bytes_until_nul(&names[4 * 65..]).unwrap();
    machine.to_str().unwrap().to_owned()
}

/// The [`Area`] of a thread.
#[repr(C)]
pub struct Shared {
    pub state: AtomicU32,
    reserved: u32,
    pub handler: AtomicU64,
    pub stack: AtomicU64,
}

const _: () = assert!(size_of::<Shared>() == size_of::<Area>());

impl Shared {
    pub const fn new() -> Shared {
        Shared {
            state: AtomicU32::new(0),
            reserved: 0,
            handler: AtomicU64::new(0),
            stack: AtomicU64::new(0),
        }
    }

    /// Makes this the area of the calling thread.
    pub fn share(&'static self) {
        // SAFETY: it never goes away.
        must(unsafe { set_area((&raw const *self).cast()) }, "an area");
    }
}

/// The area of the program's first thread.
pub static AREA: Shared = Shared::new();
