//! Open /var only at a flush boundary or on recovery of a committed switch.
//! A fresh child can add the new machine directory to its Landlock ruleset.
use super::process::{errno, send_wait};
use crate::sys;
use journal::config::Mode;
use journal::handoff::{Control, Operation};
use journal::store::{Location, Settings, Store};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;

const MARK: &str = "/run/systemd/journal/flushed";
const TEMP: &str = "/run/systemd/journal/.flushing";

// Persist the intent before touching the destination. A replacement
// writer can finish a copy even if the old child died before publication.
fn begin(boot: unit::journal::Id) -> io::Result<()> {
    if current(TEMP, boot) {
        return Ok(());
    }
    clear(TEMP)?;
    let mut file = File::options()
        .create_new(true)
        .write(true)
        .mode(0o644)
        .open(TEMP)?;
    writeln!(file, "{boot}")?;
    file.sync_all()
}

fn current(path: &str, boot: unit::journal::Id) -> bool {
    fs::read_to_string(path).is_ok_and(|m| m.trim() == boot.to_string())
}

fn reset() -> io::Result<()> {
    clear(TEMP)?;
    clear(MARK)
}

fn clear(path: &str) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

pub(super) struct Stores {
    pub active: Option<Store>,
    runtime: Option<Store>,
    pub can_flush: bool,
    pub persistent: bool,
}

impl Stores {
    pub fn open(
        settings: Settings,
        enabled: bool,
        stable: bool,
        id: u64,
    ) -> io::Result<(Self, i32, Vec<OsString>)> {
        let mode = settings.config.storage;
        let mut stores = Self {
            active: None,
            runtime: None,
            can_flush: enabled && matches!(mode, Mode::Persistent | Mode::Auto),
            persistent: false,
        };
        if !enabled {
            return Ok((stores, 0, Vec::new()));
        }
        let root = File::open("/")?;
        let now = sys::clock().realtime;
        let resume = current(MARK, settings.boot) || current(TEMP, settings.boot);
        let flush = stores.can_flush && (resume || id != 0);
        if !flush {
            reset()?
        }
        stores.active = if flush {
            Store::open_for_flush(&root, Location::Runtime, settings, now)?
        } else {
            Store::open(&root, Location::Runtime, settings, now)?
        };
        if !flush {
            return Ok((stores, 0, Vec::new()));
        }
        let mut retained = Vec::new();
        let attempt = (|| -> io::Result<()> {
            if !stable {
                return Err(io::Error::from_raw_os_error(libc::ENODEV));
            }
            begin(settings.boot)?;
            let Some(mut dest) = Store::open_for_flush(&root, Location::Persistent, settings, now)?
            else {
                return reset();
            };
            retained = stores.active.as_mut().unwrap().migrate(&mut dest, now)?;
            fs::rename(TEMP, MARK)?;
            stores.runtime = stores.active.replace(dest);
            stores.persistent = true;
            Ok(())
        })();
        let mut code = 0;
        if let Err(error) = attempt {
            reset()?;
            code = errno(error);
        }
        // open_for_flush delayed the initial vacuum until the migration
        // decision. Auto without a persistent parent also takes this path.
        if !stores.persistent {
            if let Some(runtime) = &mut stores.active {
                runtime.vacuum(now)?;
            }
        }
        Ok((stores, code, retained))
    }

    pub fn fallback(&mut self) -> io::Result<()> {
        if self.persistent {
            clear(MARK)?;
            self.active = self.runtime.take();
            self.persistent = false;
        }
        Ok(())
    }

    pub fn control(&mut self, fd: &OwnedFd, mut request: Control) -> io::Result<bool> {
        use Operation::*;
        let now = sys::clock().realtime;
        let result = match (&mut self.active, request.op) {
            (_, Opened | Switch) => return Err(io::ErrorKind::InvalidData.into()),
            (None, _) => Ok(()),
            (Some(s), Publish) => s.post_change(now),
            (Some(s), Sync) => s.sync(now),
            (Some(s), Rotate) => s.rotate(now),
            (Some(s), Relinquish) => s.sync(now).and_then(|_| self.fallback()),
            (Some(s), Flush) if self.persistent => s.sync(now),
            (Some(s), Flush) if self.can_flush => {
                request.op = Switch;
                s.sync(now)
            }
            (_, Flush) => Ok(()),
        };
        request.error = result.err().map_or(0, errno);
        if request.error != 0 {
            self.fallback()?;
        }
        request.persistent = self.persistent;
        request.stats = self.active.as_ref().map(Store::stats).unwrap_or_default();
        send_wait(fd, &request.encode())?;
        Ok(request.op == Switch && request.error == 0)
    }
}
