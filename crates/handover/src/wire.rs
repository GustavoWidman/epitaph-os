//! How a value becomes bytes and the other way round. A value has one form
//! only: what [`Field::get`] takes, [`Field::put`] writes again.

use alloc::{boxed::Box, vec::Vec};

use crate::{
    section::{MOST_BYTES, TOO_LONG},
    Why,
};

pub trait Field: Sized {
    /// The fewest bytes that a value takes.
    const LEAST: usize;

    fn put(&self, out: &mut Output) -> Result<(), Why>;
    fn get(input: &mut Input<'_>) -> Result<Self, Why>;
}

/// Bytes on their way into a record or out of it. Some are secrets, so every
/// block of memory that they leave is wiped.
#[derive(Default)]
pub(crate) struct Passing(Vec<u8>);

impl Passing {
    /// Adds `bytes`. If there is no room, it makes some for `more`.
    pub fn add(&mut self, bytes: &[u8], more: usize) -> Result<(), Why> {
        if self.0.capacity() - self.0.len() < bytes.len() {
            let mut all = Vec::new();
            let room = all.try_reserve_exact(self.0.len() + more.max(bytes.len()));
            room.map_err(|_| Why::NoMemory)?;
            all.extend_from_slice(&self.0);
            *self = Self(all);
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

impl Drop for Passing {
    fn drop(&mut self) {
        // There may have been more before.
        self.0.resize(self.0.capacity(), 0);
        random::wipe(&mut self.0);
    }
}

/// The bytes of one section, until they are complete.
#[derive(Default)]
pub struct Output {
    len: usize,
    /// None if only their number counts.
    bytes: Option<Passing>,
}

impl Output {
    pub fn new() -> Self {
        Self {
            len: 0,
            bytes: Some(Passing::default()),
        }
    }

    pub fn add(&mut self, bytes: &[u8]) -> Result<(), Why> {
        let len = self.len + bytes.len();
        if len > MOST_BYTES {
            return Err(TOO_LONG);
        }
        if let Some(all) = &mut self.bytes {
            all.add(bytes, len)?;
        }
        self.len = len;
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn bytes(&self) -> &[u8] {
        self.bytes.as_ref().map_or(&[], Passing::bytes)
    }

    pub fn clear(&mut self) {
        self.len = 0;
        self.bytes.iter_mut().for_each(Passing::clear);
    }
}

/// Bytes that are yet to read.
#[derive(Clone)]
pub struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8], Why> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(Why::CutOff)?;
        self.0 = rest;
        Ok(taken)
    }

    /// Reads how many values of at least `least` bytes follow, which has to
    /// be no more than fit in what is left.
    pub(crate) fn count(&mut self, least: usize) -> Result<usize, Why> {
        let count = u32::get(self)? as usize;
        match count.checked_mul(least) {
            Some(len) if len <= self.0.len() => Ok(count),
            _ => Err(Why::CutOff),
        }
    }
}

pub(crate) fn put_count(len: usize, out: &mut Output) -> Result<(), Why> {
    u32::try_from(len)
        .map_err(|_| Why::Value("too many entries"))?
        .put(out)
}

macro_rules! numbers {
    ($($number:ty),*) => {$(
        impl Field for $number {
            const LEAST: usize = size_of::<$number>();

            fn put(&self, out: &mut Output) -> Result<(), Why> {
                out.add(&self.to_le_bytes())
            }

            fn get(input: &mut Input<'_>) -> Result<Self, Why> {
                let bytes = input.take(size_of::<$number>())?;
                Ok(Self::from_le_bytes(bytes.try_into().map_err(|_| Why::CutOff)?))
            }
        }
    )*};
}

numbers!(u8, u16, u32, u64, i32, i64, i128);

impl Field for bool {
    const LEAST: usize = 1;

    fn put(&self, out: &mut Output) -> Result<(), Why> {
        u8::from(*self).put(out)
    }

    fn get(input: &mut Input<'_>) -> Result<Self, Why> {
        match u8::get(input)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Why::Value("neither yes nor no")),
        }
    }
}

/// Whether there is one, and then the value.
impl<T: Field> Field for Option<T> {
    const LEAST: usize = bool::LEAST;

    fn put(&self, out: &mut Output) -> Result<(), Why> {
        self.is_some().put(out)?;
        self.iter().try_for_each(|value| value.put(out))
    }

    fn get(input: &mut Input<'_>) -> Result<Self, Why> {
        bool::get(input)?.then(|| T::get(input)).transpose()
    }
}

impl<T: Field> Field for Box<T> {
    const LEAST: usize = T::LEAST;

    fn put(&self, out: &mut Output) -> Result<(), Why> {
        T::put(self, out)
    }

    fn get(input: &mut Input<'_>) -> Result<Self, Why> {
        T::get(input).map(Box::new)
    }
}

impl<T: Field + Copy + Default, const N: usize> Field for [T; N] {
    const LEAST: usize = N * T::LEAST;

    fn put(&self, out: &mut Output) -> Result<(), Why> {
        self.iter().try_for_each(|value| value.put(out))
    }

    fn get(input: &mut Input<'_>) -> Result<Self, Why> {
        let mut values = [T::default(); N];
        for value in &mut values {
            *value = T::get(input)?;
        }
        Ok(values)
    }
}

impl<T: Field> Field for Vec<T> {
    const LEAST: usize = u32::LEAST;

    fn put(&self, out: &mut Output) -> Result<(), Why> {
        put_count(self.len(), out)?;
        self.iter().try_for_each(|value| value.put(out))
    }

    fn get(input: &mut Input<'_>) -> Result<Self, Why> {
        const { assert!(T::LEAST != 0, "their number would have no limit") };
        let count = input.count(T::LEAST)?;
        let mut values = Vec::new();
        values.try_reserve_exact(count).map_err(|_| Why::NoMemory)?;
        for _ in 0..count {
            values.push(T::get(input)?);
        }
        Ok(values)
    }
}

/// Some bytes, as names and saved registers are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

impl Field for Bytes {
    const LEAST: usize = u32::LEAST;

    fn put(&self, out: &mut Output) -> Result<(), Why> {
        put_count(self.0.len(), out)?;
        out.add(&self.0)
    }

    fn get(input: &mut Input<'_>) -> Result<Self, Why> {
        let count = input.count(1)?;
        let taken = input.take(count)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(count).map_err(|_| Why::NoMemory)?;
        bytes.extend_from_slice(taken);
        Ok(Bytes(bytes))
    }
}

/// A structure whose fields follow each other in the order given.
macro_rules! fields {
    ($($(#[$about:meta])* pub struct $name:ident {
        $($(#[$note:meta])* pub $field:ident: $type:ty,)*
    })*) => {$(
        $(#[$about])*
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name {
            $($(#[$note])* pub $field: $type,)*
        }

        impl $crate::wire::Field for $name {
            const LEAST: usize = 0 $(+ <$type as $crate::wire::Field>::LEAST)*;

            fn put(&self, out: &mut $crate::wire::Output) -> Result<(), $crate::Why> {
                $($crate::wire::Field::put(&self.$field, out)?;)*
                Ok(())
            }

            fn get(input: &mut $crate::wire::Input<'_>) -> Result<Self, $crate::Why> {
                Ok(Self {
                    $($field: $crate::wire::Field::get(input)?,)*
                })
            }
        }
    )*};
}

/// One of several things, each after the number that tells which.
macro_rules! choices {
    ($($(#[$about:meta])* pub enum $name:ident {
        $($(#[$note:meta])* $number:literal => $variant:ident $(($type:ty))?,)*
    })*) => {$(
        $(#[$about])*
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum $name {
            $($(#[$note])* $variant $(($type))?,)*
        }

        impl $crate::wire::Field for $name {
            const LEAST: usize = u32::LEAST;

            fn put(&self, out: &mut $crate::wire::Output) -> Result<(), $crate::Why> {
                match self {
                    $(choices!(@pattern value $variant $($type)?) => {
                        $crate::wire::Field::put(&($number as u32), out)?;
                        $(<$type as $crate::wire::Field>::put(value, out)?;)?
                    })*
                }
                Ok(())
            }

            fn get(input: &mut $crate::wire::Input<'_>) -> Result<Self, $crate::Why> {
                match u32::get(input)? {
                    $($number => Ok(Self::$variant $((<$type as $crate::wire::Field>::get(input)?))?),)*
                    _ => Err($crate::Why::Value(concat!("unknown ", stringify!($name)))),
                }
            }
        }
    )*};
    (@pattern $value:ident $variant:ident) => { Self::$variant };
    (@pattern $value:ident $variant:ident $type:ty) => { Self::$variant($value) };
}

/// Bits of which each has a name. A set with any other is damaged.
macro_rules! bits {
    ($($(#[$about:meta])* pub struct $name:ident: $number:ty {
        $($(#[$note:meta])* $bit:ident = $value:expr,)*
    })*) => {$(
        $(#[$about])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct $name(pub $number);

        impl $name {
            $($(#[$note])* pub const $bit: Self = Self($value);)*
            const ALL: $number = 0 $(| $value)*;

            pub const fn contains(self, other: Self) -> bool {
                self.0 & other.0 == other.0
            }

            #[must_use]
            pub const fn with(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }
        }

        impl $crate::wire::Field for $name {
            const LEAST: usize = <$number as $crate::wire::Field>::LEAST;

            fn put(&self, out: &mut $crate::wire::Output) -> Result<(), $crate::Why> {
                self.0.put(out)
            }

            fn get(input: &mut $crate::wire::Input<'_>) -> Result<Self, $crate::Why> {
                match <$number>::get(input)? {
                    bits if bits & !Self::ALL == 0 => Ok(Self(bits)),
                    _ => Err($crate::Why::Value(concat!("unknown bits of ", stringify!($name)))),
                }
            }
        }
    )*};
}

pub(crate) use {bits, choices, fields};
