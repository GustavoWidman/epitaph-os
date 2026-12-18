// standalone: Runs as the translator of other programs.
//! Programs of the other architecture start under a translator, which makes
//! their calls, runs their signal handlers and sees their faults. The one here
//! translates nothing: what it does for a program is in the test's scenarios.
#![no_main]

use std::ffi::{c_char, c_ulong, CStr};
use std::fs::{self, File, Permissions};
use std::os::fd::AsRawFd;
use std::os::unix::{fs::PermissionsExt, process::ExitStatusExt};
use std::process::Command;

use abi::native::translation::AT_PROGRAM_ENTRY;
use cases::identity::{become_user, expect, must};
use cases::raw::{call, Sys};
use cases::{fail, skip, sys, turns};
use epitaph::translation::install;

#[path = "translated_program/foreign.rs"]
mod foreign;
#[path = "translated_program/program.rs"]
mod program;
#[path = "translated_program/signals.rs"]
mod signals;
#[path = "translated_program/start.rs"]
mod start;
#[path = "translated_program/threads.rs"]
mod threads;

use foreign::{elf, INTERPRETER};

epitaph::native!();

const ENOEXEC: i32 = 8;
const EPERM: i32 = 1;
const SIGSYS: i32 = 31;
/// What [`ordinary`] exits with.
const ORDINARY: i32 = 42;

extern "C" {
    fn getauxval(kind: c_ulong) -> c_ulong;
}

/// How a scenario is to end.
enum Ends {
    With(i32),
    By(i32),
}

use Ends::{By, With};

const SCENARIOS: &[(&str, Ends)] = &[
    ("start", With(0)),
    ("interpreter", With(0)),
    ("memory", With(0)),
    ("layouts", With(0)),
    ("refused", With(0)),
    ("handlers", With(0)),
    ("alternate_stack", With(0)),
    ("interrupted", With(0)),
    ("masks", With(0)),
    ("resumed", With(0)),
    ("announced", With(0)),
    ("faults", With(0)),
    ("fault_without_handler", By(sys::SIGSEGV)),
    ("raised", By(sys::SIGSEGV)),
    ("ended", By(sys::SIGTERM)),
    ("fork", With(0)),
    ("thread", With(0)),
    ("vfork", With(0)),
    ("exec", With(0)),
    ("exec_ordinary", With(ORDINARY)),
    ("filter", With(0)),
    ("sandboxed", With(0)),
    ("sandboxed_alone", By(SIGSYS)),
    // x86_64's C library sets the thread pointer with arch_prctl, which a
    // filter of aarch64 has no counterpart for.
    (
        "filtered_ordinary",
        if cfg!(target_arch = "x86_64") {
            By(SIGSYS)
        } else {
            With(ORDINARY)
        },
    ),
];

// The runtime of Rust's library would give the program signal handlers and an
// alternate stack.
#[no_mangle]
extern "C" fn main(count: i32, arguments: *const *const c_char) -> i32 {
    // SAFETY: the C library passes the arguments that the program started with.
    let arguments = (0..count as usize).map(|i| unsafe { CStr::from_ptr(*arguments.add(i)) });
    let arguments: Vec<&str> = arguments.map(|it| it.to_str().unwrap()).collect();
    // SAFETY: the call has no requirements.
    let is_translator = unsafe { getauxval(AT_PROGRAM_ENTRY as c_ulong) } != 0;
    match arguments.get(1) {
        _ if is_translator => run_scenario(),
        Some(&"ordinary") => ordinary(),
        Some(&"ordinary_filtered") => ordinary_filtered(),
        _ => test(),
    }
    0
}

fn test() {
    let directory = "/tmp/translated-program";
    let _ = fs::remove_dir_all(directory);
    must(fs::create_dir(directory), "a directory");
    let write = |name: &str, bytes: &[u8]| {
        let path = format!("{directory}/{name}");
        must(fs::write(&path, bytes), "writing a program");
        must(
            fs::set_permissions(&path, Permissions::from_mode(0o755)),
            "chmod",
        );
        path
    };
    let program = write("program", &elf(false, None));
    write(INTERPRETER.rsplit('/').next().unwrap(), &elf(true, None));
    let linked = write("linked", &elf(false, Some(INTERPRETER)));
    write("script", format!("#!{program} script\n").as_bytes());

    let is_refused = || match Command::new(&program).status() {
        Err(error) => expect(error.raw_os_error(), Some(ENOEXEC), "a program by itself"),
        Ok(status) => fail(format!("a program ran without a translator: {status}")),
    };
    is_refused();
    let this = must(File::open("/proc/self/exe"), "this program");
    match install(Some(this.as_raw_fd())) {
        Ok(()) => {}
        Err(_) if !turns::is_epitaph() => skip("only Epitaph runs them"),
        Err(error) => fail(format!("installing the translator: {error}")),
    }
    let plain = must(File::open("/etc/passwd"), "a file");
    let refused = install(Some(plain.as_raw_fd())).map_err(|error| error.0);
    expect(refused, Err(ENOEXEC), "a translator that is no program");
    let child = sys::spawn(|| {
        become_user(1000, 1000, &[]);
        match install(None).map_err(|error| error.0) {
            Err(EPERM) => 0,
            _ => 1,
        }
    });
    expect(sys::wait(child), 0, "a user who takes the translator away");

    let own_path = must(fs::read_link("/proc/self/exe"), "this program");
    for (name, ends) in SCENARIOS {
        let path = match *name {
            "interpreter" => &linked,
            _ => &program,
        };
        let status = Command::new(path)
            .args([*name, "two words"])
            .env("ORDINARY", &own_path)
            .status();
        let status = must(status, "execve");
        let is_expected = match *ends {
            With(code) => status.code() == Some(code),
            By(signal) => status.signal() == Some(signal),
        };
        if !is_expected {
            fail(format!("{name} ended with {status}"));
        }
    }
    let status = Command::new(format!("{directory}/script"))
        .env("ORDINARY", &own_path)
        .status();
    expect(must(status, "a script").code(), Some(0), "a script");
    must(install(None), "taking the translator away");
    is_refused();
    must(fs::remove_dir_all(directory), "removing the programs");
}

fn run_scenario() {
    let program = program::Program::new();
    match program.arguments[1].as_str() {
        "start" | "script" => start::start(&program),
        "interpreter" => start::interpreter(&program),
        "memory" => start::memory(&program),
        "layouts" => start::layouts(),
        "refused" => start::refused(),
        "handlers" => signals::handlers(&program),
        "alternate_stack" => signals::alternate_stack(&program),
        "interrupted" => signals::interrupted(&program),
        "masks" => signals::masks(&program),
        "resumed" => signals::resumed(&program),
        "announced" => signals::announced(&program),
        "faults" => signals::faults(&program),
        "fault_without_handler" => signals::fault_without_handler(),
        "raised" => signals::raised(&program),
        "ended" => signals::ended(&program),
        "fork" => threads::fork(&program),
        "thread" => threads::thread(&program),
        "vfork" => threads::vfork(&program),
        "exec" => threads::exec(&program),
        "exec_ordinary" => threads::exec_ordinary(&program),
        "filter" => threads::filter(&program),
        "sandboxed" => threads::sandboxed(),
        "sandboxed_alone" => threads::sandboxed_alone(),
        "filtered_ordinary" => threads::filtered_ordinary(&program),
        name => fail(format!("there is no {name}")),
    }
}

/// What a program of this architecture finds under the filter of a translated
/// one, [`cases::filter::sandbox`] for the other architecture.
fn ordinary_filtered() {
    const AT_FDCWD: u64 = -100i64 as u64;
    let directory = c"/tmp/translated-program".as_ptr() as u64;
    expect(call(Sys::getppid, []), Err(EPERM), "getppid");
    expect(call(Sys::getpid, []).is_ok(), true, "getpid");
    let setuid = call(Sys::fchmodat, [AT_FDCWD, directory, 0o4755, 0]);
    expect(setuid, Err(EPERM), "fchmodat with S_ISUID");
    let nofollow = abi::OpenFlags::O_NOFOLLOW.encode(foreign::HOST).into();
    let opened = call(Sys::openat, [AT_FDCWD, directory, nofollow, 0]);
    expect(opened, Err(EPERM), "openat with O_NOFOLLOW");
    let opened = must(call(Sys::openat, [AT_FDCWD, directory, 0, 0]), "openat");
    must(call(Sys::close, [opened]), "close");
    std::process::exit(ORDINARY);
}

/// What a program of this architecture is after a translated one ran it.
fn ordinary() {
    let names = program::machine(|buffer| call(Sys::uname, [buffer]).map(drop));
    expect(names.as_str(), std::env::consts::ARCH, "the machine");
    let heap = must(call(Sys::brk, [0]), "brk");
    expect(heap != 0, true, "there is a heap");
    let refused = epitaph::translation::signal(None, 0).map(drop);
    expect(
        refused.map_err(|error| error.0),
        Err(38),
        "a call for translators alone",
    );
    std::process::exit(ORDINARY);
}
