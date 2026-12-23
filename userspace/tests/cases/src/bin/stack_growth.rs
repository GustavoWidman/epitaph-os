// standalone: Executes itself through /proc/self/exe.
//! The stack starts small and reaches down to whatever is touched below it,
//! by the program or by a system call, as far as `RLIMIT_STACK` says at that
//! moment and up to 1 MiB from the mapping below. `MAP_GROWSDOWN` makes other
//! stacks. The arguments of `execve` get a quarter of the limit.

use std::ffi::c_int;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::Command;

use cases::fail;
use cases::memory::{
    check, fault, kib, Region, EINVAL, ENOMEM, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED,
    PAGE, PROT_NONE, PROT_READ, PROT_RW, SEGV_MAPERR,
};
use cases::raw::{call, Sys};
use cases::sys::{self, SIGSEGV};

const STACK: u64 = 3;
const MIB: usize = 1 << 20;
/// What stays free below a stack.
const GUARD: usize = MIB;

const MAP_GROWSDOWN: c_int = 0x100;
const PROT_EXEC: c_int = 4;
const PROT_GROWSDOWN: c_int = 0x0100_0000;
const E2BIG: i32 = 7;

const UNMAPPED: Option<(c_int, c_int)> = Some((SIGSEGV, SEGV_MAPERR));

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("deep") => return deep(),
        Some("nothing") => return,
        Some("whole") => return whole(),
        _ => {}
    }
    let (start, end) = stack();
    if end - start > MIB {
        fail(format!("a new stack has {} KiB", (end - start) >> 10));
    }
    apart("growth", grows);
    apart("the limit", limited);
    apart("the guard", guarded);
    apart("a system call", written_by_the_kernel);
    apart("MAP_GROWSDOWN", other_stacks);
    apart("PROT_GROWSDOWN", protected_from_its_start);
    apart("the limit of a new program", inherited);
    arguments();
    many_arguments();
}

/// Runs `test` in a child, whose stack it may change.
fn apart(what: &str, test: fn()) {
    let child = sys::spawn(|| {
        test();
        0
    });
    if sys::exit_code(sys::wait(child)) != Some(0) {
        fail(format!("{what}: failed"));
    }
}

/// Where the mapping of `address` starts and ends, and what it allows.
fn around(address: usize) -> Option<(usize, usize, String)> {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_else(|err| fail(err));
    maps.lines().find_map(|line| {
        let mut words = line.split(' ');
        let (start, end) = words.next()?.split_once('-')?;
        let number = |text| usize::from_str_radix(text, 16).ok();
        let (start, end) = (number(start)?, number(end)?);
        (start..end)
            .contains(&address)
            .then_some((start, end, words.next()?.to_string()))
    })
}

/// Where the stack starts and ends.
fn stack() -> (usize, usize) {
    let local = 0u8;
    match around(&raw const local as usize) {
        Some((start, end, _)) => (start, end),
        None => fail("no mapping has the stack"),
    }
}

/// Puts `pages` pages at `address`, in place of what is there.
fn place(address: usize, pages: usize, prot: c_int, flags: c_int) {
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | flags;
    let args = [
        address,
        pages * PAGE,
        prot as usize,
        flags as usize,
        usize::MAX,
        0,
    ];
    let placed = call(Sys::mmap, args.map(|arg| arg as u64));
    check("a mapping at an address", placed, Ok(address as u64));
}

fn touch(address: usize) {
    // SAFETY: an address of the stack or below it, where nothing else is, or
    // an access whose fault the caller expects.
    unsafe { (address as *mut u8).write_volatile(1) };
}

/// Sets the soft limit of the stack, and with `hard` the other one.
fn limit(bytes: u64, hard: bool) {
    let limit = [bytes, if hard { bytes } else { u64::MAX }];
    if let Err(errno) = call(Sys::prlimit64, [0, STACK, limit.as_ptr() as u64, 0]) {
        fail(format!("prlimit failed with {errno}"));
    }
}

fn grows() {
    let (_, end) = stack();
    for depth in [1, 3, 7] {
        touch(end - depth * MIB);
        let (start, same) = stack();
        check("the end of the stack", same, end);
        check("the start of the stack", start, end - depth * MIB);
    }
    check("VmStk", kib("status", "VmStk"), 7 << 10);
}

fn limited() {
    let (_, end) = stack();
    limit(2 * MIB as u64, false);
    check("within", fault(|| touch(end - 2 * MIB)), None);
    check(
        "past the limit",
        fault(|| touch(end - 2 * MIB - 1)),
        UNMAPPED,
    );
    limit(32 * MIB as u64, false);
    check("a raised limit", fault(|| touch(end - 30 * MIB)), None);
    check("past that", fault(|| touch(end - 33 * MIB)), UNMAPPED);
}

fn guarded() {
    let (_, end) = stack();
    let page = end - 4 * MIB;
    place(page, 1, PROT_RW, 0);
    let nearest = page + PAGE + GUARD;
    check("as near as it may be", fault(|| touch(nearest)), None);
    check("nearer", fault(|| touch(nearest - 1)), UNMAPPED);
    place(page, 1, PROT_NONE, 0);
    check("down to a guard", fault(|| touch(page + PAGE)), None);
}

fn written_by_the_kernel() {
    let (_, end) = stack();
    let (read, write) = sys::pipe_pair();
    sys::write_all(write, b"below").unwrap_or_else(|err| fail(err));
    let below = end - 5 * MIB;
    let got = call(Sys::read, [read as u64, below as u64, 5]);
    check("a read into the stack", got, Ok(5));
    // SAFETY: the stack has reached down there.
    let bytes = unsafe { std::slice::from_raw_parts(below as *const u8, 5) };
    check("what was read", bytes, b"below");
}

fn other_stacks() {
    // A hole of 4 MiB, and a stack of 64 pages above it.
    let region = Region::map(2048, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1);
    let region = region.unwrap_or_else(|errno| fail(format!("mmap failed with {errno}")));
    let at = region.page(1024) as usize;
    region.unmap(0..1024);
    place(at, 64, PROT_RW, MAP_GROWSDOWN);
    let start = || around(at).map(|(start, _, _)| start);
    check("a new stack", start(), Some(at));
    let other = Region {
        at: at as *mut u8,
        pages: 64,
    };
    let (_, flags) = other.smaps([]);
    check("gd", flags.split(' ').any(|flag| flag == "gd"), true);
    touch(at - 3 * PAGE);
    check("a longer one", start(), Some(at - 3 * PAGE));

    // What the kernel places below it stays away from it.
    for _ in 0..4 {
        let next = Region::anonymous(256, MAP_PRIVATE);
        let end = next.at as usize + 256 * PAGE;
        if end <= at && at - 3 * PAGE - end < GUARD {
            fail(format!("a mapping ends {} bytes below a stack", at - end));
        }
        std::mem::forget(next);
    }
    let flags = MAP_SHARED | MAP_ANONYMOUS | MAP_GROWSDOWN;
    let shared = Region::map(1, PROT_RW, flags, -1);
    check("a shared one", shared.err(), Some(EINVAL));
}

fn protected_from_its_start() {
    let (start, end) = stack();
    let protect = |address: usize, prot: c_int| {
        let args = [address, PAGE, (prot | PROT_GROWSDOWN) as usize];
        call(Sys::mprotect, args.map(|arg| arg as u64))
    };
    let last = end - PAGE;
    check("mprotect", protect(last, PROT_RW | PROT_EXEC), Ok(0));
    let whole = Some((start, end, "rwxp".to_string()));
    check("the whole stack", around(last), whole);
    let region = Region::anonymous(4, MAP_PRIVATE);
    let at = region.at as usize;
    check("not a stack", protect(at, PROT_READ), Err(EINVAL));
    drop(region);
    check("nothing", protect(at, PROT_READ), Err(ENOMEM));
}

/// Runs this program again with a limit of `stack` bytes and `args`.
fn again(stack: u64, args: &[String]) -> std::io::Result<std::process::ExitStatus> {
    let mut command = Command::new("/proc/self/exe");
    command.args(args);
    limited_to(stack, command)
}

fn limited_to(stack: u64, mut command: Command) -> std::io::Result<std::process::ExitStatus> {
    // SAFETY: the child only makes a system call.
    unsafe {
        command.pre_exec(move || {
            limit(stack, false);
            Ok(())
        })
    };
    command.status()
}

fn inherited() {
    for stack in [1 << 30, u64::MAX] {
        let status = again(stack, &["deep".to_string()]);
        let status = status.unwrap_or_else(|err| fail(format!("limit {stack}: {err}")));
        if !status.success() {
            fail(format!("limit {stack}: {status}"));
        }
    }
}

/// No mapping is in the way of a stack of a GiB, though this one only gets
/// as long as the memory of a test machine lets it.
fn deep() {
    let (_, end) = stack();
    let region = Region::anonymous(1, MAP_PRIVATE);
    let distance = end - region.at as usize;
    if distance < 1 << 30 {
        fail(format!("mappings start {distance} bytes below the stack"));
    }
    touch(end - 200 * MIB);
    check("a deep stack", stack().0, end - 200 * MIB);
}

fn arguments() {
    let of = |mib: usize| -> Vec<String> {
        let mut args = vec!["nothing".to_string()];
        args.extend((0..10 * mib).map(|_| "x".repeat(100 << 10)));
        args
    };
    let error = |stack: usize, mib: usize| match again((stack * MIB) as u64, &of(mib)) {
        Ok(_) => None,
        Err(err) => err.raw_os_error(),
    };
    check("1 MiB of arguments with 8 of stack", error(8, 1), None);
    check("3 MiB with 8", error(8, 3), Some(E2BIG));
    check("3 MiB with 64", error(64, 3), None);
    check("7 MiB with 64", error(64, 7), Some(E2BIG));
}

/// How many strings `whole` is started with, as arguments and in its environment.
const STRINGS: usize = 6000;

/// The one with the number `index`: some short, some empty, and one long.
fn string(index: usize) -> String {
    match index {
        _ if index.is_multiple_of(5) => String::new(),
        3001 => "x".repeat(100 << 10),
        _ => format!("{index}{}", "x".repeat(index * 37 % 701)),
    }
}

/// A program gets all of a great many arguments and variables, as does the
/// interpreter of a script.
fn many_arguments() {
    let script = "/tmp/stack_growth_script";
    let made = fs::write(script, "#!/proc/self/exe whole\n")
        .and_then(|()| fs::set_permissions(script, Permissions::from_mode(0o755)));
    made.unwrap_or_else(|err| fail(err));
    for (program, first) in [("/proc/self/exe", Some("whole")), (script, None)] {
        let mut command = Command::new(program);
        command.args(first).arg("--").args((0..STRINGS).map(string));
        command.env_clear();
        command.envs((0..STRINGS).map(|index| (format!("v{index}"), string(index))));
        match limited_to(64 * MIB as u64, command) {
            Ok(status) if status.success() => {}
            Ok(status) => fail(format!("{program} with many arguments: {status}")),
            Err(err) => fail(format!("{program} with many arguments: {err}")),
        }
    }
    let _ = fs::remove_file(script);
}

fn whole() {
    let mut args = std::env::args().skip_while(|arg| arg != "--").skip(1);
    for index in 0..STRINGS {
        if args.next() != Some(string(index)) {
            fail(format!("argument {index} is another"));
        }
        if std::env::var(format!("v{index}")).ok() != Some(string(index)) {
            fail(format!("variable {index} is another"));
        }
    }
    check("arguments behind the last", args.count(), 0);
}
