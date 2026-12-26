//! What the kernel says in its log while a test runs.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::thread;
use std::time::Duration;

use crate::identity::isolated;
use crate::supervise::until;
use crate::{fail, sys};

/// Runs `body` in a process of its own, and fails if that left less than a page
/// of its stack in the kernel.
pub fn spares_its_stack(body: impl FnOnce()) {
    let mut log = KernelLog::from_now();
    isolated(body);
    // A process gives its stack back a moment after it was waited for.
    thread::sleep(Duration::from_millis(50));
    if let Some(left) = log.short_stacks().first() {
        fail(format!(
            "a process left {left} bytes of its stack in the kernel"
        ));
    }
}

/// The first line of each message in the kernel's log, up to the last one there
/// is. It may go on after that, as others come.
pub struct KernelLog(File);

impl Iterator for KernelLog {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        let mut record = [0; 8192];
        loop {
            let len = match self.0.read(&mut record) {
                Ok(len) => len,
                Err(err) if err.kind() == ErrorKind::WouldBlock => return None,
                // Messages that new ones replaced before they were read.
                Err(err) if err.kind() == ErrorKind::BrokenPipe => continue,
                Err(err) => fail(format!("reading /dev/kmsg: {err}")),
            };
            let record = String::from_utf8_lossy(&record[..len]);
            let text = record.split_once(';').map_or("", |(_, text)| text);
            return Some(text.lines().next().unwrap_or_default().into());
        }
    }
}

impl KernelLog {
    /// From the oldest message on, which an earlier kernel may have left.
    pub fn whole() -> KernelLog {
        const O_NONBLOCK: i32 = 0o4000;
        let log = OpenOptions::new()
            .read(true)
            .custom_flags(O_NONBLOCK)
            .open("/dev/kmsg");
        KernelLog(log.unwrap_or_else(|err| fail(format!("/dev/kmsg: {err}"))))
    }

    /// From the next message on.
    pub fn from_now() -> KernelLog {
        let mut log = KernelLog::whole();
        log.0
            .seek(SeekFrom::End(0))
            .unwrap_or_else(|err| fail(format!("the end of /dev/kmsg: {err}")));
        log
    }

    /// The bytes that a task left of its stack in the kernel, for each that
    /// left less than a page. Only Epitaph with debug assertions says so.
    pub fn short_stacks(&mut self) -> Vec<usize> {
        let mut left = Vec::new();
        for message in self.by_ref() {
            let bytes = message.strip_prefix("Epitaph task stack bytes left=");
            left.extend(bytes.and_then(|bytes| bytes.parse::<usize>().ok()));
        }
        left
    }

    /// Waits for the message that `why`, which is what ran out of memory,
    /// ended the process `pid` called `name`, and fails unless it says what
    /// Linux does. Returns how many KiB of its own the process had in memory.
    pub fn killed(&mut self, why: &str, pid: sys::Pid, name: &str) -> u64 {
        let start = format!("{why}: Killed process {pid} ({name}) ");
        let mut found = None;
        until(&format!("a message {start:?}"), || {
            for message in self.by_ref() {
                if let Some(rest) = message.strip_prefix(&start) {
                    found = Some(rest.to_string());
                    return true;
                }
            }
            false
        });
        let rest = found.unwrap_or_default();
        let fields: Option<Vec<(&str, &str)>> = rest
            .split_whitespace()
            .map(|field| field.trim_end_matches(',').split_once(':'))
            .collect();
        let fields = fields.unwrap_or_default();
        let names: Vec<&str> = fields.iter().map(|(name, _)| *name).collect();
        let kib = |at: usize| fields[at].1.strip_suffix("kB")?.parse::<u64>().ok();
        let are_whole = names
            == [
                "total-vm",
                "anon-rss",
                "file-rss",
                "shmem-rss",
                "UID",
                "pgtables",
                "oom_score_adj",
            ]
            && [0, 1, 2, 3, 5].into_iter().all(|at| kib(at).is_some())
            && [4, 6]
                .into_iter()
                .all(|at| fields[at].1.parse::<i64>().is_ok());
        if !are_whole {
            fail(format!("the kernel says {rest:?} of {pid}"));
        }
        kib(1).unwrap_or_default()
    }
}
