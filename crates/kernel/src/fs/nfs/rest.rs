//! The servers at rest, for another kernel to go on in the place of this one:
//! they have all that programs changed, have answered whatever matters, and
//! there is no connection to them.
//!
//! All are asked at once. One that says nothing keeps this kernel from being
//! left only if it owes something, and nobody waits for one that has nothing to
//! do.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{any::Any, time::Duration};

use abi::Errno;
use vfs::Path;

use super::{exports, server, server::Server, worker, Export, NfsFs};
use crate::{
    kexec::{
        memory::{list_of, push},
        programs::refused,
    },
    log,
    mm::PAGE_SIZE,
    sched,
    time::{self, Instant},
};

/// How long a server that owes something may say nothing, while programs run
/// and while they stand still, and how long all may take together.
const RUNNING: Limits = Limits {
    silence: Duration::from_secs(2),
    whole: Duration::from_secs(10),
};
const AT_REST: Limits = Limits {
    silence: Duration::from_millis(500),
    whole: Duration::from_secs(5),
};
/// How long a server may take to answer what nobody would miss. Without that
/// the next kernel makes a new session.
const SPARE: Duration = Duration::from_millis(100);
/// How often what changed goes out, and how long to sleep between two looks.
const ROUND: Duration = Duration::from_millis(50);
const LOOK: Duration = Duration::from_millis(1);
/// How many changed pages may be left for the time in which programs stand
/// still.
const LITTLE: usize = (1 << 20) / PAGE_SIZE;
/// How long to write while that gets no less, as with a program that never
/// stops.
const VAIN: Duration = Duration::from_secs(1);

struct Limits {
    silence: Duration,
    whole: Duration,
}

/// Has the servers write what programs changed while they go on, so that little
/// is left for [`Rest::begin`]. Fails if one that owes something does not
/// answer.
pub fn write_ahead() -> Result<(), Errno> {
    let mut rounds = Rounds::begin(&RUNNING);
    let (mut least, mut least_at) = (usize::MAX, rounds.start);
    loop {
        rounds.next();
        let unsaved = exports().map(|export| export.unsaved.owed()).sum();
        if unsaved < least {
            (least, least_at) = (unsaved, time::now());
        }
        let is_vain = time::now() >= least_at + VAIN;
        let mut is_over = true;
        for export in exports() {
            let server = &export.server;
            let Some(owed) = owes(&export) else { continue };
            // It answers, and programs may change more for ever.
            let (is_little, since) = match is_vain {
                true => (true, least_at),
                false => (export.unsaved.owed() <= LITTLE, rounds.start),
            };
            if is_little && server.heard() > since.as_nanos() {
                continue;
            }
            is_over = false;
            if rounds.is_silent(server) {
                return Err(refused(&line(&export, owed)));
            }
        }
        if is_over || rounds.are_over() {
            return Ok(());
        }
        sched::sleep(LOOK);
    }
}

/// What the server of `export` has yet to have or to answer.
fn owes(export: &Export) -> Option<&'static str> {
    match export.unsaved.is_empty() {
        true => export.server.owes(),
        false => Some("a write"),
    }
}

/// What no kernel can go on with, a line for each mount: something is gone at
/// its server that a program still counts on.
pub fn in_the_way() -> Vec<String> {
    let lost = exports().filter(|export| export.server.has_losses());
    let line = |export: Arc<Export>| {
        let source = export.source.escape_ascii();
        format!("{source}: the server of this NFS mount took a file or a lock away from a program")
    };
    lost.map(line).collect()
}

/// Why this kernel cannot be left for now.
fn line(export: &Export, owed: &str) -> String {
    format!(
        "files: {}: the server of this NFS mount has yet to answer {owed}",
        export.source.escape_ascii()
    )
}

/// The times at which to look and to write.
struct Rounds<'a> {
    limits: &'a Limits,
    start: Instant,
    write_at: Instant,
}

impl<'a> Rounds<'a> {
    fn begin(limits: &'a Limits) -> Self {
        let start = time::now();
        Self {
            limits,
            start,
            write_at: start,
        }
    }

    /// Has what changed go to the servers, now and then.
    fn next(&mut self) {
        let now = time::now();
        if now >= self.write_at {
            self.write_at = now + ROUND;
            super::write_back();
        }
    }

    /// Whether `server` has said nothing for too long.
    fn is_silent(&self, server: &Server) -> bool {
        let since = self.start.max(Instant::from_nanos(server.heard()));
        time::now() >= since + self.limits.silence
    }

    fn lasts(&self) -> Duration {
        time::now().saturating_duration_since(self.start)
    }

    fn are_over(&self) -> bool {
        self.lasts() >= self.limits.whole
    }
}

/// Whether anything may be on its way to a server.
pub fn is_in_use() -> bool {
    server::all().next().is_some()
}

/// Whether what is at `path` is on a server.
pub fn has(path: &Path) -> bool {
    let filesystem: &dyn Any = &**path.filesystem();
    filesystem.is::<NfsFs>()
}

/// The servers at rest. Dropped, it has them go on.
#[derive(Default)]
pub struct Rest(Vec<Arc<Server>>);

impl Rest {
    /// Brings all servers to rest, for programs that stand still. `EBUSY` if
    /// one does not get there, with a line for each `in_the_way`.
    pub fn begin(in_the_way: &mut String) -> Result<Rest, Errno> {
        let mut rest = Rest(list_of(server::all().count())?);
        let mut rounds = Rounds::begin(&AT_REST);
        while !rest.takes_all(&rounds, in_the_way)? {
            if !in_the_way.is_empty() {
                return Err(Errno::EBUSY);
            }
            rounds.next();
            sched::sleep(LOOK);
        }
        if !rest.0.is_empty() {
            let ms = rounds.lasts().as_millis();
            log!(Info, "Epitaph has its NFS servers at rest after {ms} ms");
        }
        Ok(rest)
    }

    /// Whether the servers still owe nothing and pause, after programs ran since
    /// [`Rest::begin`]. `EBUSY` if not, with a line for each `in_the_way`.
    pub fn check(&self, in_the_way: &mut String) -> Result<(), Errno> {
        for export in exports() {
            if let Some(owed) = owes(&export) {
                *in_the_way += &(line(&export, owed) + "\n");
            }
        }
        for server in server::all() {
            let is_held = self.0.iter().any(|own| Arc::ptr_eq(own, &server));
            if !is_held || !server.is_paused() || server.owes().is_some() {
                let address = server.place.address.ip();
                *in_the_way += &format!(
                    "files: the NFS server {address} got something to do while it was to rest\n"
                );
            }
        }
        match in_the_way.is_empty() {
            true => Ok(()),
            false => Err(Errno::EBUSY),
        }
    }

    /// Has those pause that owe nothing any more. Returns whether all of them
    /// do.
    fn takes_all(&mut self, rounds: &Rounds<'_>, in_the_way: &mut String) -> Result<bool, Errno> {
        let mut are_all = true;
        let mut waits_for = |server: &Server, line: &dyn Fn() -> String| {
            are_all = false;
            if rounds.is_silent(server) || rounds.are_over() {
                *in_the_way += &(line() + "\n");
            }
        };
        for export in exports() {
            if let Some(owed) = owes(&export) {
                waits_for(&export.server, &|| line(&export, owed));
            }
        }
        for server in server::all() {
            // Those of exports have had their turn.
            if let Some(owed) = server.owes().filter(|_| server.is_leaving()) {
                let address = server.place.address.ip();
                waits_for(&server, &|| {
                    format!("files: the NFS server {address}, which is unmounted, has yet to answer {owed}")
                });
            }
        }
        // All go together: the last word of one may have another be asked for
        // something.
        if !are_all {
            return Ok(false);
        }
        for server in server::all() {
            let is_held = self.0.iter().any(|own| Arc::ptr_eq(own, &server));
            if !is_held {
                if !server.is_idle() && rounds.lasts() < SPARE {
                    are_all = false;
                    continue;
                }
                push(&mut self.0, server.clone())?;
                server.pause();
            }
            if !server.is_paused() {
                are_all = false;
                if rounds.are_over() {
                    *in_the_way += "files: the thread of an NFS server does not come to rest\n";
                }
            } else if server.owes().is_some() {
                // It said something until then.
                are_all = false;
                self.0.retain(|own| !Arc::ptr_eq(own, &server));
                server.go_on();
            }
        }
        Ok(are_all)
    }
}

impl Drop for Rest {
    fn drop(&mut self) {
        self.0.iter().for_each(|server| server.go_on());
        if !self.0.is_empty() {
            worker::wake();
        }
    }
}
