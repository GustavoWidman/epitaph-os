use alloc::{collections::BTreeSet, vec::Vec};
use core::cell::RefCell;

use abi::Errno;

use super::{check, Test, TestResult};
use crate::unix::unused_name;

pub(super) const TESTS: &[Test] = &[("unused_names_run_out", unused_names_run_out)];

/// Sockets bound without a name get one each until there is none left, and
/// the one that another gives up after that.
fn unused_names_run_out() -> TestResult {
    const NAMES: u64 = 300;
    let taken = RefCell::new(BTreeSet::<Vec<u8>>::new());
    let bind = || unused_name(NAMES, |name| taken.borrow_mut().insert(name.to_vec()));
    for _ in 0..NAMES {
        check(bind().is_ok(), "a name was free")?;
    }
    check(
        taken.borrow().contains(&b"0012b"[..]),
        "the last name was not given out",
    )?;
    for _ in 0..2 {
        check(bind() == Err(Errno::ENOSPC), "there was no name left")?;
    }
    taken.borrow_mut().remove(&b"00007"[..]);
    check(bind() == Ok(b"00007".to_vec()), "one name was free again")?;
    check(bind() == Err(Errno::ENOSPC), "that name was taken again")
}
