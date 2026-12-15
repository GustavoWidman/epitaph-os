//! The calls that place memory on nodes, on a machine that has one.

use cases::memory::{check, Region, MAP_PRIVATE, PAGE};
use cases::raw::{call, Sys, EFAULT, EINVAL, ENODEV, ENOENT};
use cases::{skip, sys};

const MPOL_DEFAULT: u64 = 0;
const MPOL_PREFERRED: u64 = 1;
const MPOL_BIND: u64 = 2;
const MPOL_INTERLEAVE: u64 = 3;
const MPOL_LOCAL: u64 = 4;
const MPOL_F_ADDR: u64 = 2;
const MPOL_F_MEMS_ALLOWED: u64 = 4;
const MPOL_MF_MOVE: u64 = 2;

fn set(mode: u64, nodes: u64) -> Result<u64, i32> {
    let mask = &raw const nodes as u64;
    call(Sys::set_mempolicy, [mode, mask, 64])
}

/// The mode and the nodes, as `flags` ask.
fn get(address: u64, flags: u64) -> Result<(i32, u64), i32> {
    let (mut mode, mut nodes) = (-1i32, u64::MAX);
    let (to_mode, to_nodes) = (&raw mut mode as u64, &raw mut nodes as u64);
    call(Sys::get_mempolicy, [to_mode, to_nodes, 64, address, flags])?;
    // SAFETY: the kernel wrote them behind the compiler's back.
    Ok(unsafe {
        (
            (&raw const mode).read_volatile(),
            (&raw const nodes).read_volatile(),
        )
    })
}

fn thread_policy() {
    check("at first", get(0, 0), Ok((0, 0)));
    check("all nodes", get(0, MPOL_F_MEMS_ALLOWED), Ok((0, 1)));
    for (mode, nodes, shown) in [
        (MPOL_PREFERRED, 1, (1, 1)),
        (MPOL_BIND, 1, (2, 1)),
        (MPOL_INTERLEAVE, 1, (3, 1)),
        (MPOL_LOCAL, 0, (4, 0)),
        (MPOL_PREFERRED, 0, (4, 0)),
        (MPOL_DEFAULT, 0, (0, 0)),
    ] {
        check("setting", set(mode, nodes), Ok(0));
        check("the policy", get(0, 0), Ok(shown));
        let child = sys::spawn(|| i32::from(get(0, 0) != Ok(shown)));
        let status = sys::exit_code(sys::wait(child));
        check("a child's policy", status, Some(0));
    }
    for (what, mode, nodes) in [
        ("no node to bind to", MPOL_BIND, 0),
        ("a node that is not there", MPOL_BIND, 2),
        ("a node by default", MPOL_DEFAULT, 1),
        ("an unknown mode", 99, 1),
    ] {
        check(what, set(mode, nodes), Err(EINVAL));
    }
    check("a place for no reason", get(1 << 16, 0), Err(EINVAL));
    check("nowhere", get(0, MPOL_F_ADDR), Err(EFAULT));
}

fn ranges() {
    let memory = Region::anonymous(4, MAP_PRIVATE);
    memory.set(0, 1);
    let at = memory.at as u64;
    let nodes = 1u64;
    let mask = &raw const nodes as u64;
    let bind = |at: u64, pages: usize, flags: u64| {
        let len = (pages * PAGE) as u64;
        call(Sys::mbind, [at, len, MPOL_BIND, mask, 64, flags])
    };
    check("mbind", bind(at, 4, MPOL_MF_MOVE), Ok(0));
    check("half a page", bind(at + 1, 1, 0), Err(EINVAL));
    check("unknown flags", bind(at, 1, 1 << 6), Err(EINVAL));
    let home = call(Sys::set_mempolicy_home_node, [at, PAGE as u64, 0, 0]);
    check("a home", home, Ok(0));
    memory.unmap(3..4);
    check("with a hole", bind(at, 4, 0), Err(EFAULT));

    let pages = [at, at + PAGE as u64, at + 3 * PAGE as u64];
    let mut places = [7i32; 3];
    let to = places.as_mut_ptr() as u64;
    let from = pages.as_ptr() as u64;
    let asked = call(Sys::move_pages, [0, 3, from, 0, to, 0]);
    check("where pages are", asked, Ok(0));
    std::hint::black_box(&mut places);
    check("the places", places, [0, -ENOENT, -EFAULT]);
    let nodes = [5i32; 3];
    let away = [0, 3, from, nodes.as_ptr() as u64, to, MPOL_MF_MOVE];
    check("to no node", call(Sys::move_pages, away), Err(ENODEV));
    let all = call(Sys::migrate_pages, [0, 64, mask, mask]);
    check("from node 0 to itself", all, Ok(0));
}

fn main() {
    if call(Sys::get_mempolicy, [0; 5]) == Err(cases::raw::ENOSYS) {
        skip("a kernel without nodes");
    }
    thread_policy();
    ranges();
}
