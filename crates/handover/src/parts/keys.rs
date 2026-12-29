//! The keys of `add_key`, and who has them.

use alloc::vec::Vec;
use core::fmt;

use crate::{
    wire::{choices, fields, put_count, Bytes, Field, Input, Output},
    Why,
};

/// The bits of [`Key::permissions`].
pub const KEY_PERMISSIONS: u32 = 0x3f3f_3f3f;
/// The longest description of a key, without a NUL.
pub const LONGEST_KEY_NAME: usize = 4095;
/// The longest payload of a key.
pub const LONGEST_PAYLOAD: usize = 32767;

fields! {
    /// A key that a keyring, a thread or a user has. The payload is a secret,
    /// of which nothing may say more than how long it is.
    pub struct Key {
        /// What programs call it by.
        pub serial: i32,
        pub kind: KeyKind,
        /// Not empty, and without a zero.
        pub description: Bytes,
        /// The user namespace that it was made in, where a keyring is found by
        /// its name. None if that is gone.
        pub namespace: Option<u32>,
        /// Whether it is one of [`UserKeyrings`].
        pub is_of_user: bool,
        /// Counts up with each key.
        pub made: u64,
        /// The user whose quota it is in.
        pub counts_for: u32,
        /// The owner. The largest number is no group.
        pub user: u32,
        pub group: u32,
        pub permissions: u32,
        /// Seconds of the wall clock.
        pub expires: Option<i64>,
        pub revoked: Option<i64>,
        pub is_invalid: bool,
        /// It says that nobody could make such a key.
        pub is_negative: bool,
        pub payload: Payload,
        /// Whether a keyring takes no more keys.
        pub is_restricted: bool,
        /// The keys in a keyring, by their serial numbers. They are in the order
        /// of their kinds and descriptions, and it has one of each.
        pub links: Vec<i32>,
    }

    /// The keyrings of a thread, or 0 for each that it does not have.
    pub struct ThreadKeyrings {
        pub thread: i32,
        pub own: i32,
        /// The threads of a process may have the same, and those of a session.
        pub process: i32,
        pub session: i32,
        /// `KEYCTL_SET_REQKEY_KEYRING`.
        pub default: i32,
    }

    /// The keyrings that a user has in a user namespace, which may have another
    /// name for the user or none.
    pub struct UserKeyrings {
        pub namespace: u32,
        pub user: u32,
        pub own: i32,
        /// That of their sessions that have none.
        pub session: i32,
    }
}

/// Bytes that are wiped when they go, as those of a key.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Payload(pub Vec<u8>);

impl Payload {
    /// A copy of `bytes` with room for `capacity` of them.
    fn of(bytes: &[u8], capacity: usize) -> Result<Self, Why> {
        let mut copy = Vec::new();
        copy.try_reserve_exact(capacity)
            .map_err(|_| Why::NoMemory)?;
        copy.resize(bytes.len(), 0);
        random::copy_long_key(&mut copy, bytes);
        Ok(Self(copy))
    }

    /// Moves the bytes to memory for `capacity` of them, and wipes them where
    /// they were.
    pub(crate) fn grow(&mut self, capacity: usize) -> Result<(), Why> {
        *self = Self::of(&self.0, capacity)?;
        Ok(())
    }
}

impl Drop for Payload {
    fn drop(&mut self) {
        random::wipe(&mut self.0);
    }
}

impl fmt::Debug for Payload {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{} bytes", self.0.len())
    }
}

impl Field for Payload {
    const LEAST: usize = Bytes::LEAST;

    fn put(&self, out: &mut Output) -> Result<(), Why> {
        put_count(self.0.len(), out)?;
        out.add(&self.0)
    }

    fn get(input: &mut Input<'_>) -> Result<Self, Why> {
        let count = input.count(1)?;
        Self::of(input.take(count)?, count)
    }
}

choices! {
    pub enum KeyKind {
        /// Links to other keys.
        1 => Keyring,
        2 => User,
        /// Bytes that no program reads back.
        3 => Logon,
    }

    /// Who has keyrings: users first, and then threads, both in order.
    pub enum Keyrings {
        1 => OfUser(UserKeyrings),
        2 => OfThread(ThreadKeyrings),
    }
}
