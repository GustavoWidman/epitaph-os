// Only for the documentation: a vendored copy of the crate has no more than its own directory.
#![cfg_attr(doc, doc = include_str!("../../../docs/native.md"))]
#![no_std]

pub use abi::native::*;

mod call;
pub use call::call;
pub mod translation;

use core::{fmt, time::Duration};

/// What a call failed with, as in `errno.h`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Error(pub i32);

pub type Result<T> = core::result::Result<T, Error>;

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "errno {}", self.0)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for Error {}

/// Makes the program one of Epitaph's. It already is one if it is built for
/// `<arch>-unknown-epitaph`.
#[cfg(target_os = "epitaph")]
#[macro_export]
macro_rules! native {
    () => {};
}

/// Makes the program one of Epitaph's. It already is one if it is built for
/// `<arch>-unknown-epitaph`.
#[cfg(not(target_os = "epitaph"))]
#[macro_export]
macro_rules! native {
    () => {
        #[used]
        #[cfg_attr(not(target_vendor = "apple"), link_section = ".note.epitaph")]
        static EPITAPH: $crate::Note = $crate::Note::OURS;
    };
}

/// A queue: what serves the connections of a program, one turn after the
/// other. See [`TURN`].
#[derive(Debug)]
pub struct Queue {
    fd: i32,
    place: Place,
}

impl Queue {
    /// A queue that has up to `bytes` of what arrived in memory.
    pub fn new(bytes: u64) -> Result<Queue> {
        let mut place = Place::default();
        // SAFETY: the call writes a `Place`.
        let fd = unsafe { call::call(QUEUE, [bytes, &raw mut place as u64, 0, 0, 0, 0]) }?;
        Ok(Queue {
            fd: fd as i32,
            place,
        })
    }

    /// The descriptor, which is readable when a turn would find something.
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// Serves the connection or the listening socket `fd`, and returns its
    /// handle. The descriptor can be closed after that.
    pub fn attach(&self, fd: i32) -> Result<u32> {
        // SAFETY: the call takes no memory.
        let handle = unsafe { call::call(ATTACH, [self.fd as u64, fd as u64, 0, 0, 0, 0]) }?;
        Ok(handle as u32)
    }

    /// Says when `fd`, which can be anything that `poll` takes, is ready.
    pub fn watch(&self, fd: i32) -> Result<u32> {
        let args = [self.fd as u64, fd as u64, WATCH.into(), 0, 0, 0];
        // SAFETY: the call takes no memory.
        Ok(unsafe { call::call(ATTACH, args) }? as u32)
    }

    /// Serves the datagrams of the UDP socket `fd`, and returns its handle. The
    /// descriptor can be closed after that. A kernel that cannot do this fails
    /// with `EINVAL`.
    pub fn attach_datagrams(&self, fd: i32) -> Result<u32> {
        let args = [self.fd as u64, fd as u64, DATAGRAMS.into(), 0, 0, 0];
        // SAFETY: the call takes no memory.
        Ok(unsafe { call::call(ATTACH, args) }? as u32)
    }

    /// A new Linux descriptor of what `handle` names.
    pub fn descriptor(&self, handle: u32) -> Result<i32> {
        let args = [self.fd as u64, handle.into(), 0, 0, 0, 0];
        // SAFETY: the call takes no memory.
        Ok(unsafe { call::call(DESCRIPTOR, args) }? as i32)
    }

    /// Carries out `ops`, waits for `patience` if nothing happened, or for as
    /// long as it takes without one, and returns how many `events` there are.
    ///
    /// # Safety
    ///
    /// The bytes that `ops` send are there to be read, and nothing refers to
    /// those that they release or give.
    pub unsafe fn turn(
        &self,
        ops: &[Op],
        events: &mut [Event],
        patience: Option<Duration>,
    ) -> Result<usize> {
        let patience = patience.map_or(-1, |time| time.as_nanos().min(i64::MAX as u128) as i64);
        let args = [
            self.fd as u64,
            ops.as_ptr() as u64,
            ops.len() as u64,
            events.as_mut_ptr() as u64,
            events.len() as u64,
            patience as u64,
        ];
        // SAFETY: the call reads the ops and writes the events, and the caller
        // answers for what the ops name.
        Ok(unsafe { call::call(TURN, args) }? as usize)
    }

    /// Where what `event` lends starts. For a [`RUN`] that is the [`Label`],
    /// and the bytes are right behind it.
    pub fn address(&self, event: &Event) -> u64 {
        self.place.base + event.at
    }

    /// The label of the [`RUN`] that `event` tells of.
    ///
    /// # Safety
    ///
    /// As for [`Queue::lent`], and `event` is a [`RUN`].
    pub unsafe fn label<'a>(&self, event: &Event) -> &'a Label {
        // SAFETY: the kernel wrote it there, at a multiple of 64.
        unsafe { &*(self.address(event) as *const Label) }
    }

    /// The bytes that `event` lends, without the label of a [`RUN`].
    ///
    /// # Safety
    ///
    /// They were lent by this queue and not released or given away, and are
    /// not for as long as this is used.
    pub unsafe fn lent<'a>(&self, event: &Event) -> &'a [u8] {
        let label = match event.kind {
            RUN => size_of::<Label>() as u64,
            _ => 0,
        };
        let data = (self.address(event) + label) as *const u8;
        // SAFETY: the kernel writes nothing to what it lends.
        unsafe { core::slice::from_raw_parts(data, event.len as usize) }
    }

    /// Where its memory is, which can be read for as long as the queue lives.
    /// There is none yet behind parts that nothing was lent of.
    pub fn place(&self) -> Place {
        self.place
    }

    /// Takes the queue apart, without closing it.
    pub fn into_parts(self) -> (i32, Place) {
        let parts = (self.fd, self.place);
        core::mem::forget(self);
        parts
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        call::close(self.fd, self.place);
    }
}
