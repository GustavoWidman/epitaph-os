// standalone: Reads its own ELF headers.
//! Every `execve` gives a program other addresses, unless
//! `kernel.randomize_va_space` is 0 or the caller's `personality` has
//! `ADDR_NO_RANDOMIZE`. Only a position-independent program is
//! itself at another one. `MAP_32BIT` takes the second GiB.

use std::collections::BTreeSet;
use std::process::Command;

use cases::fail;
use cases::memory::{check, Region, MAP_ANONYMOUS, MAP_PRIVATE};
use cases::raw::{call, Sys};

const RANDOMIZE: &str = "/proc/sys/kernel/randomize_va_space";
const RANDOM_BITS: &str = "/proc/sys/vm/mmap_rnd_bits";
const ADDR_NO_RANDOMIZE: u64 = 0x004_0000;
const RUNS: usize = 8;

const PARTS: [&str; 5] = [
    "the stack",
    "a mapping",
    "the vdso",
    "the heap",
    "the program",
];

fn main() {
    if std::env::args().nth(1).as_deref() == Some("show") {
        const PF_RANDOMIZE: u32 = 0x0040_0000;
        let flags = cases::trace::task_flags("/proc/self/stat");
        println!("{}", flags & PF_RANDOMIZE != 0);
        return println!("{:?}", addresses());
    }
    set(RANDOMIZE, "2");
    let moves = PARTS.len() - usize::from(!position_independent());
    for (part, places) in PARTS.iter().zip(runs(true)).take(moves) {
        // Two of eight may share an address, of the few there are for a heap.
        if places.len() < RUNS - 1 {
            fail(format!("{part} was at {places:x?} in {RUNS} runs"));
        }
    }
    set(RANDOMIZE, "0");
    let fixed = runs(false);
    set(RANDOMIZE, "2");
    stay("with randomize_va_space at 0", fixed);
    personality(ADDR_NO_RANDOMIZE);
    let fixed = runs(false);
    personality(0);
    stay("with ADDR_NO_RANDOMIZE", fixed);

    let bits = get(RANDOM_BITS);
    set(RANDOM_BITS, &bits);
    for wrong in ["1", "48"] {
        let error = std::fs::write(RANDOM_BITS, wrong).err();
        check(wrong, error.and_then(|err| err.raw_os_error()), Some(22));
    }
    check("the bits after that", get(RANDOM_BITS), bits);
    low();
}

fn stay(when: &str, runs: [BTreeSet<usize>; 5]) {
    for (part, places) in PARTS.iter().zip(runs) {
        if places.len() != 1 {
            fail(format!("{part} was at {places:x?} {when}"));
        }
    }
}

fn personality(persona: u64) {
    if let Err(errno) = call(Sys::personality, [persona]) {
        fail(format!("personality({persona:#x}) failed with {errno}"));
    }
}

/// Whether this program's ELF header has the type `ET_DYN`.
fn position_independent() -> bool {
    let program = std::fs::read("/proc/self/exe").unwrap_or_else(|err| fail(err));
    program[16] == 3
}

fn get(path: &str) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_else(|err| fail(format!("{path}: {err}")));
    text.trim().to_string()
}

fn set(path: &str, value: &str) {
    if let Err(err) = std::fs::write(path, value) {
        fail(format!("{value} to {path}: {err}"));
    }
}

/// Where each part was in `RUNS` runs of this program.
fn runs(randomized: bool) -> [BTreeSet<usize>; 5] {
    let mut all = [const { BTreeSet::new() }; 5];
    for _ in 0..RUNS {
        let output = Command::new("/proc/self/exe").arg("show").output();
        let output = output.unwrap_or_else(|err| fail(err));
        let text = String::from_utf8_lossy(&output.stdout);
        let (flag, text) = text.split_once('\n').unwrap();
        check(
            "PF_RANDOMIZE",
            flag,
            if randomized { "true" } else { "false" },
        );
        let numbers = text.trim().trim_matches(['[', ']']).split(", ");
        let numbers: Vec<usize> = numbers.filter_map(|number| number.parse().ok()).collect();
        check("the addresses of a run", numbers.len(), all.len());
        for (set, number) in all.iter_mut().zip(numbers) {
            set.insert(number);
        }
    }
    all
}

extern "C" {
    fn sbrk(increment: isize) -> *mut u8;
}

fn addresses() -> [usize; 5] {
    let local = 0u8;
    let region = Region::anonymous(1, MAP_PRIVATE);
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_else(|err| fail(err));
    let vdso = maps.lines().find(|line| line.ends_with("[vdso]"));
    let vdso = vdso.and_then(|line| usize::from_str_radix(line.split('-').next()?, 16).ok());
    [
        &raw const local as usize,
        region.at as usize,
        vdso.unwrap_or_else(|| fail(format!("no vdso in {maps}"))),
        // SAFETY: moves nothing.
        unsafe { sbrk(0) } as usize,
        main as fn() as usize,
    ]
}

#[cfg(not(target_arch = "x86_64"))]
fn low() {
    // The flag is of x86 alone.
    let _ = MAP_ANONYMOUS;
}

#[cfg(target_arch = "x86_64")]
fn low() {
    use cases::memory::{PAGE, PROT_RW};

    const MAP_32BIT: i32 = 0x40;
    const GIB: u64 = 1 << 30;
    let map = |hint: u64, length: u64| {
        let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT;
        let args = [hint, length, PROT_RW as u64, flags as u64, u64::MAX, 0];
        call(Sys::mmap, args)
    };
    let mut places = BTreeSet::new();
    for _ in 0..4 {
        let at = map(0, 16 << 20).unwrap_or_else(|errno| fail(format!("MAP_32BIT: {errno}")));
        if !(GIB..2 * GIB).contains(&at) {
            fail(format!("MAP_32BIT chose {at:#x}"));
        }
        places.insert(at);
    }
    check("places of MAP_32BIT", places.len(), 4);
    check("a hint", map(GIB / 2, PAGE as u64), Ok(GIB / 2));
    check("more than there is", map(0, GIB), Err(12));
}
