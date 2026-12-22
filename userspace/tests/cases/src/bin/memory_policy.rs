//! The calls that place memory on nodes, on a machine that has one.

use std::fs::File;
use std::io::Read;
use std::os::fd::AsRawFd;

use cases::memory::{check, Region, MAP_PRIVATE, PAGE, PROT_NONE, PROT_READ};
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

/// The line that `numa_maps` of `task` has for the mapping at `at`.
fn numa_line(task: &str, at: *const u8) -> String {
    let text = std::fs::read_to_string(format!("/proc/{task}/numa_maps")).expect("numa_maps");
    let start = format!("{:08x} ", at as usize);
    let line = text.lines().find(|line| line.starts_with(&start));
    line.unwrap_or_else(|| panic!("no {start}in\n{text}"))[start.len()..].to_owned()
}

fn numa_maps() {
    // A page without rights on each side keeps the mapping by itself.
    let memory = Region::anonymous(6, MAP_PRIVATE);
    memory.protect(0..1, PROT_NONE);
    memory.protect(5..6, PROT_NONE);
    let at = memory.at.wrapping_add(PAGE);
    check("untouched", numa_line("self", at), "default".into());
    memory.set(1, 1);
    memory.set(3, 1);
    let pages = "anon=2 dirty=2 N0=2 kernelpagesize_kB=4";
    let own = || numa_line("self", at).replace(" active=0", "");
    check("two pages", own(), format!("default {pages}"));
    const STATIC: u64 = 1 << 15;
    const RELATIVE: u64 = 1 << 14;
    for (mode, nodes, text) in [
        (MPOL_PREFERRED, 1, "prefer:0"),
        (MPOL_PREFERRED | RELATIVE, 1, "prefer=relative:0"),
        (MPOL_BIND | STATIC, 1, "bind=static:0"),
        (MPOL_INTERLEAVE, 1, "interleave:0"),
        (MPOL_LOCAL, 0, "local"),
        (MPOL_DEFAULT, 0, "default"),
    ] {
        check("setting", set(mode, nodes), Ok(0));
        check(text, own(), format!("{text} {pages}"));
    }
    check("setting", set(MPOL_BIND, 1), Ok(0));
    let of_thread = std::thread::spawn({
        let at = at as usize;
        move || {
            check("a thread's", set(MPOL_LOCAL, 0), Ok(0));
            numa_line("thread-self", at as *const u8)
        }
    });
    let of_thread = of_thread.join().unwrap();
    assert!(of_thread.starts_with("local anon=2 "), "{of_thread}");
    assert!(own().starts_with("bind:0 anon=2 "), "{}", own());
    check("setting", set(MPOL_DEFAULT, 0), Ok(0));

    // A name with a space, mapped by two processes.
    let path = std::env::temp_dir().join(format!("numa maps {}", std::process::id()));
    std::fs::write(&path, [1; 2 * PAGE]).unwrap();
    let file = File::open(&path).unwrap();
    let mapped = Region::map(2, PROT_READ, MAP_PRIVATE, file.as_raw_fd()).unwrap();
    std::hint::black_box((mapped.get(0), mapped.get(1)));
    let name = path.to_str().unwrap().replace(' ', "\\040");
    let line = numa_line("self", mapped.at);
    let shown = format!("default file={name} ");
    assert!(line.starts_with(&shown), "{line}");
    // They are dirty where files are only in memory, and else mapped.
    let counted = [" dirty=2 N0=2 ", " mapped=2 N0=2 "];
    let line = line.replace(" active=0", "");
    assert!(counted.iter().any(|it| line.contains(it)), "{line}");
    assert!(
        !line.contains("mapmax") && !line.contains("anon="),
        "{line}"
    );
    let child = sys::spawn(|| {
        std::hint::black_box((mapped.get(0), mapped.get(1)));
        let line = numa_line("self", mapped.at);
        i32::from(!line.contains("=2 mapmax=2 "))
    });
    check("two mappings", sys::exit_code(sys::wait(child)), Some(0));
    std::fs::remove_file(&path).unwrap();

    let all = std::fs::read_to_string("/proc/self/numa_maps").unwrap();
    assert!(all.contains(" stack anon="), "{all}");
    // Both are read into memory that is there before, as more of it could be
    // one more mapping.
    let read = |name: &str, text: &mut [u8]| {
        let mut file = File::open(name).unwrap();
        let mut length = 0;
        loop {
            match file.read(&mut text[length..]).unwrap() {
                0 => return length,
                more => length += more,
            }
        }
    };
    let (mut numa, mut maps) = (vec![0; 1 << 16], vec![0; 1 << 16]);
    let in_numa = read("/proc/self/numa_maps", &mut numa);
    let in_maps = read("/proc/self/maps", &mut maps);
    let starts = |text: &[u8], end: char| -> Vec<String> {
        let text = std::str::from_utf8(text).unwrap();
        let lines = text.lines().filter(|line| !line.contains("vsyscall"));
        let start = |line: &str| line.split(end).next().unwrap().to_owned();
        lines.map(start).collect()
    };
    let numa = starts(&numa[..in_numa], ' ');
    let maps = starts(&maps[..in_maps], '-');
    check("the mappings of maps", numa, maps);
}

fn main() {
    if call(Sys::get_mempolicy, [0; 5]) == Err(cases::raw::ENOSYS) {
        skip("a kernel without nodes");
    }
    thread_policy();
    ranges();
    numa_maps();
}
