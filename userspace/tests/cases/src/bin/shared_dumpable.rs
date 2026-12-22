// standalone: Executes a copy of itself.
//! `PR_SET_DUMPABLE` and the filter of core dumps say something about
//! memory, and so hold for every process that shares it, and for none once
//! it is gone.

use std::ffi::{c_int, c_void};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use cases::identity::{become_user, expect, install, isolated, must, GROUP, USER};
use cases::raw::{call, Sys, EACCES, EPERM, ESRCH};
use cases::supervise::{end_with_parent, pause, put_down, shared, until};
use cases::sys::{self, Pid};

extern "C" {
    fn clone(
        body: extern "C" fn(*mut c_void) -> c_int,
        stack: *mut c_void,
        flags: c_int,
        argument: *mut c_void,
        ...
    ) -> c_int;
}

const PROGRAM: &str = "/tmp/shared-dumpable";
const PR_GET_DUMPABLE: u64 = 3;
const PR_SET_DUMPABLE: u64 = 4;
const CLONE_VM: c_int = 0x100;
const STACK: usize = 64 << 10;

/// A word at the same place in every child of the test.
static WORD: u64 = 0x5ec2_e700_0001;

/// What the test and the two that share memory tell each other.
#[repr(C)]
struct Talk {
    /// How far they are: each waits for its turn and gives the next.
    step: AtomicU64,
    /// The process that has its memory from the other.
    borrower: AtomicU64,
    /// What `PR_GET_DUMPABLE` said to the one that did not change it.
    seen: AtomicU64,
}

impl Talk {
    /// Waits for step `number`. It makes no library call that touches
    /// memory which the caller shares with another process.
    fn wait(&self, number: u64) {
        while self.step.load(Ordering::Acquire) != number {
            let _ = call(Sys::sched_yield, []);
        }
    }

    fn give(&self, number: u64) {
        self.step.store(number, Ordering::Release);
    }
}

fn dumpable() -> u64 {
    call(Sys::prctl, [PR_GET_DUMPABLE, 0, 0, 0, 0]).unwrap_or(u64::MAX)
}

fn set_dumpable(value: u64) {
    let _ = call(Sys::prctl, [PR_SET_DUMPABLE, value, 0, 0, 0]);
}

/// Makes a process that shares the caller's memory and runs `body`, which
/// makes nothing but system calls.
fn borrow(body: extern "C" fn(*mut c_void) -> c_int, talk: &'static Talk) {
    let stack = Box::leak(vec![0u128; STACK / 16].into_boxed_slice());
    let argument = std::ptr::from_ref(talk).cast_mut().cast();
    // SAFETY: the stack is the child's alone and never freed.
    let child = unsafe {
        let top = stack.as_mut_ptr_range().end;
        clone(body, top.cast(), CLONE_VM | sys::SIGCHLD, argument)
    };
    talk.borrower.store(child as u64, Ordering::Release);
}

fn talk_of(argument: *mut c_void) -> &'static Talk {
    // SAFETY: `borrow` passes a `Talk` that is never freed.
    unsafe { &*argument.cast_const().cast() }
}

fn talk() -> &'static Talk {
    let words: &'static [AtomicU64; 3] = shared();
    // SAFETY: a `Talk` is three such words and nothing else.
    unsafe { &*std::ptr::from_ref(words).cast() }
}

fn reads_word(pid: Pid) -> Result<u64, i32> {
    let mut word = 0u64;
    let local = [&raw mut word as u64, 8];
    let remote = [&raw const WORD as u64, 8];
    let (local, remote) = (local.as_ptr() as u64, remote.as_ptr() as u64);
    call(Sys::process_vm_readv, [pid as u64, local, 1, remote, 1, 0])?;
    Ok(std::hint::black_box(word))
}

fn owner(pid: Pid, name: &str) -> u32 {
    let path = format!("/proc/{pid}/{name}");
    must(fs::metadata(&path), &path).uid()
}

fn filter(pid: Pid) -> String {
    let path = format!("/proc/{pid}/coredump_filter");
    must(fs::read_to_string(&path), &path)
}

fn open_error(pid: Pid, name: &str) -> Option<i32> {
    let opened = fs::File::open(format!("/proc/{pid}/{name}"));
    opened.err().and_then(|err| err.raw_os_error())
}

/// Tells what it is told, and opens the memory up again.
extern "C" fn listens(argument: *mut c_void) -> c_int {
    let talk = talk_of(argument);
    end_with_parent();
    talk.wait(3);
    talk.seen.store(dumpable(), Ordering::Relaxed);
    set_dumpable(1);
    talk.give(4);
    pause()
}

/// One closes the memory that both have, and the other opens it.
fn said_by_either() {
    let talk = talk();
    become_user(USER, GROUP, &[]);
    set_dumpable(1);
    let lender = sys::spawn(|| {
        end_with_parent();
        borrow(listens, talk);
        talk.wait(1);
        set_dumpable(0);
        talk.give(2);
        pause()
    });
    until("a process that shares memory", || {
        talk.borrower.load(Ordering::Acquire) != 0
    });
    let borrower = talk.borrower.load(Ordering::Relaxed) as Pid;
    expect(reads_word(borrower), Ok(WORD), "its memory");
    expect(owner(borrower, "environ"), USER, "who has its environment");

    talk.give(1);
    talk.wait(2);
    for (pid, who) in [(lender, "who closed it"), (borrower, "who shares it")] {
        expect(reads_word(pid), Err(EPERM), &format!("the memory of {who}"));
        let maps = open_error(pid, "maps");
        expect(maps, Some(EACCES), &format!("the mappings of {who}"));
        expect(
            owner(pid, "environ"),
            0,
            &format!("the environment of {who}"),
        );
        expect(owner(pid, ""), USER, &format!("the directory of {who}"));
    }

    talk.give(3);
    talk.wait(4);
    expect(talk.seen.load(Ordering::Relaxed), 0, "what the other sees");
    for pid in [lender, borrower] {
        expect(reads_word(pid), Ok(WORD), "memory that is open again");
    }
    let path = format!("/proc/{borrower}/coredump_filter");
    must(fs::write(&path, "0x5"), &path);
    expect(filter(lender), "00000005\n".into(), "the filter of both");
    let _ = call(Sys::kill, [borrower as u64, sys::SIGKILL as u64]);
    put_down(lender);
}

extern "C" fn steps_down(argument: *mut c_void) -> c_int {
    let talk = talk_of(argument);
    end_with_parent();
    let _ = call(Sys::setresuid, [u64::from(USER); 3]);
    talk.give(1);
    pause()
}

/// Who changes its user closes the memory for those that share it.
fn given_up_by_one() {
    let talk = talk();
    set_dumpable(1);
    let lender = sys::spawn(|| {
        end_with_parent();
        borrow(steps_down, talk);
        talk.wait(1);
        let _ = call(
            Sys::kill,
            [talk.borrower.load(Ordering::Acquire), sys::SIGKILL as u64],
        );
        dumpable() as c_int
    });
    let seen = sys::exit_code(sys::wait(lender));
    expect(seen, Some(0), "the memory of who stayed root");
}

/// A program with privileges closes its own memory, not that of the process
/// that started it on a borrowed one.
fn left_by_a_program() {
    install(PROGRAM, 0, 0, 0o4755);
    isolated(|| {
        become_user(USER, GROUP, &[]);
        set_dumpable(1);
        let output = must(Command::new(PROGRAM).arg("nothing").output(), PROGRAM);
        expect(output.status.success(), true, "a program with privileges");
        expect(output.stdout, b"0\n".to_vec(), "its own memory");
        expect(dumpable(), 1, "the memory of who started it");
    });
    must(fs::remove_file(PROGRAM), PROGRAM);
}

/// What is left of a process that has ended is as open as its memory was,
/// of which the filter is a part.
fn left_by_the_dead(dumpable: u64, who: u32, fd: Option<i32>) {
    let child = sys::spawn(|| {
        become_user(USER, GROUP, &[]);
        set_dumpable(dumpable);
        0
    });
    until("the end of a child", || {
        fs::read_to_string(format!("/proc/{child}/stat")).is_ok_and(|stat| stat.contains(") Z "))
    });
    expect(owner(child, ""), USER, "the directory of a zombie");
    let left = "what is left of its environment";
    expect(owner(child, "environ"), who, left);
    isolated(|| {
        become_user(USER, GROUP, &[]);
        let error = open_error(child, "fd");
        expect(error, fd, "its descriptors, for its user");
    });
    expect(filter(child), String::new(), "the filter of a zombie");
    let path = format!("/proc/{child}/coredump_filter");
    let written = fs::write(path, "1").map_err(|err| err.raw_os_error());
    expect(written, Err(Some(ESRCH)), "a filter for a zombie");
    sys::wait(child);
}

fn main() {
    if std::env::args().len() > 1 {
        println!("{}", dumpable());
        return;
    }
    isolated(said_by_either);
    isolated(given_up_by_one);
    left_by_a_program();
    left_by_the_dead(1, USER, None);
    left_by_the_dead(0, 0, Some(EACCES));
}
