//! Lists in one piece whose length programs decide: what makes one fails with
//! `ENOMEM` where there is no room, before anything has changed. A list that
//! nobody looks into by position is a linked one instead.

use alloc::{boxed::Box, vec::Vec};

use abi::Errno;

pub fn push<T>(list: &mut Vec<T>, item: T) -> Result<(), Errno> {
    list.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
    list.push(item);
    Ok(())
}

/// The `count` items there are.
pub fn collect<T>(count: usize, items: impl Iterator<Item = T>) -> Result<Box<[T]>, Errno> {
    let mut list = Vec::new();
    list.try_reserve_exact(count).map_err(|_| Errno::ENOMEM)?;
    for item in items {
        push(&mut list, item)?;
    }
    Ok(list.into_boxed_slice())
}

/// `size` times `item`.
pub fn filled<T: Clone>(item: T, size: usize) -> Result<Box<[T]>, Errno> {
    collect(size, core::iter::repeat_n(item, size))
}
