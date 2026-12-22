//! Warm the page cache in a separate process. A readahead call can wait
//! for disk I/O. PID 1 must remain free to activate and fork services.

use crate::sys;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Once;
use std::thread;

const CALLERS: usize = 4;
const PLAN_LIMIT: u64 = 256 << 10;

pub(super) struct Pending {
    reader: File,
    release: OwnedFd,
}

impl Pending {
    /// Closing the pipe wakes the worker without a reply or a wait.
    pub(super) fn activated(self) -> File {
        drop(self.release);
        self.reader
    }
}

/// Generations built without the option have no plan and no helper.
pub(super) fn start(system: &Path) -> io::Result<Pending> {
    let plan = File::open(system.join("epitaph-prefetch"))?;
    let (gate, release) = sys::pipe()?;
    let (reader, writer) = sys::pipe()?;
    sys::set_non_blocking(reader.as_raw_fd(), true)?;
    let kept = [plan.as_raw_fd(), gate.as_raw_fd(), writer.as_raw_fd()];
    let work = move || {
        if let Some((files, bytes)) = run(system, plan, gate) {
            // One small pipe write lets the event loop consume the entire
            // report on the first readable event, even before child exit.
            let message = format!("boot prefetch: {files} files, {bytes} bytes");
            let _ = File::from(writer).write_all(message.as_bytes());
        }
    };
    // SAFETY: PID 1 is single threaded, and only the child creates workers.
    // It owns the three descriptors that it uses.
    unsafe { sys::aside(kept.to_vec(), work) }?;
    Ok(Pending {
        reader: File::from(reader),
        release,
    })
}

fn run(system: &Path, plan: File, gate: OwnedFd) -> Option<(usize, usize)> {
    let mut text = String::new();
    if plan.take(PLAN_LIMIT + 1).read_to_string(&mut text).ok()? as u64 > PLAN_LIMIT {
        return None;
    }
    let entries = activation::prefetch::parse(&text, system)?;
    let next = AtomicUsize::new(0);
    let files = AtomicUsize::new(0);
    let bytes = AtomicUsize::new(0);
    let activated = Once::new();
    let worker = || {
        while let Some(entry) = entries.get(next.fetch_add(1, Relaxed)) {
            // Warm only the wrapper copies during activation. Reading
            // the firewall and service closures competes with writes
            // until the manager finishes installing the generation.
            if entry.unit {
                activated.call_once(|| {
                    sys::receive_byte(&gate);
                });
            }
            let Ok(file) = File::open(entry.path) else {
                continue;
            };
            let mut total = 0;
            for &(offset, count) in &entry.ranges {
                // SAFETY: no pointers. The file lives through each call.
                let result =
                    unsafe { libc::syscall(libc::SYS_readahead, file.as_raw_fd(), offset, count) };
                if result == 0 {
                    total += count as usize;
                }
            }
            if total != 0 {
                files.fetch_add(1, Relaxed);
                bytes.fetch_add(total, Relaxed);
            }
        }
    };
    thread::scope(|scope| {
        for _ in 1..CALLERS.min(entries.len()) {
            let _ = thread::Builder::new().spawn_scoped(scope, worker);
        }
        worker();
    });
    Some((files.into_inner(), bytes.into_inner()))
}
