//! What is open below `/proc/<pid>/task/<tid>` belongs to that thread for
//! good. Once it has ended there is nothing there, even when a new process
//! has its number.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::sync::mpsc;
use std::thread;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, ENOENT, ESRCH};
use cases::supervise::{clone3, pause, put_down, until, CloneArgs};
use cases::sys;

fn open(path: String, writes: bool) -> File {
    let file = File::options().read(true).write(writes).open(path);
    must(file.map_err(|err| err.raw_os_error().unwrap_or(0)), "open")
}

fn main() {
    let (tell, told) = mpsc::channel();
    let (finish, finished) = mpsc::channel::<()>();
    let thread = thread::spawn(move || {
        let tid = must(call(Sys::gettid, []), "gettid");
        tell.send(tid as sys::Pid).unwrap();
        let _ = finished.recv();
    });
    let tid = told.recv().unwrap();
    let task = format!("/proc/self/task/{tid}");
    let directories = [
        (open(task.clone(), false), ENOENT),
        (open(format!("/proc/{tid}"), false), ESRCH),
    ];
    let mut status = open(format!("{task}/status"), false);
    let mut score = open(format!("{task}/oom_score_adj"), true);
    drop(finish);
    thread.join().unwrap();
    until("the thread is gone", || !fs::exists(&task).unwrap());

    let tids = [tid];
    let args = CloneArgs {
        set_tid: tids.as_ptr() as u64,
        set_tid_size: 1,
        ..CloneArgs::fork()
    };
    let pid = must(clone3(&args, pause), "clone3 with the number of the thread");
    expect(pid, tid, "the new process");
    for (directory, errno) in &directories {
        let path = format!("/proc/self/fd/{}/status", directory.as_raw_fd());
        let found = fs::read_to_string(path).map_err(|err| err.raw_os_error());
        expect(found, Err(Some(*errno)), "a file of the old thread");
    }
    let read = status.read(&mut [0; 64]).map_err(|err| err.raw_os_error());
    expect(read, Err(Some(ESRCH)), "a file open since before");
    let written = score.write(b"1").map_err(|err| err.raw_os_error());
    expect(written, Err(Some(ESRCH)), "what is written to one");
    let kept = fs::read_to_string(format!("/proc/{pid}/oom_score_adj"));
    expect(kept.unwrap().as_str(), "0\n", "the setting of the process");
    put_down(pid);
}
