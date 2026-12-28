//! What one mount of procfs shows: the processes of its pid namespace, and
//! as many of them and of the system files as its options leave.

use alloc::{format, string::String};

use abi::Errno;
use vfs::{Cred, Dev, Result};

use crate::{
    fs,
    namespace::PidNs,
    process::{self, current, Process},
    sync::IrqSpinLock,
};

/// `hidepid=`: what a caller meets who may not look into a process.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd)]
enum Hiding {
    Off,
    /// `EPERM` in the directory of the process.
    NoAccess,
    /// No directory.
    Invisible,
    /// No directory, not even for the members of `gid=`.
    Ptraceable,
}

impl Hiding {
    const ALL: [(Hiding, &'static str, &'static str); 4] = [
        (Hiding::Off, "off", "0"),
        (Hiding::NoAccess, "noaccess", "1"),
        (Hiding::Invisible, "invisible", "2"),
        (Hiding::Ptraceable, "ptraceable", "4"),
    ];
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Options {
    hiding: Hiding,
    /// The group nothing is hidden from.
    gid: u32,
    /// `subset=pid`: nothing but the processes.
    only_processes: bool,
}

const DEFAULT: Options = Options {
    hiding: Hiding::Off,
    gid: 0,
    only_processes: false,
};

impl Options {
    /// `self` changed by those that `cred` mounts with. `EINVAL` for one
    /// procfs does not have.
    fn with(mut self, text: &[u8], cred: &Cred) -> Result<Options> {
        let text = core::str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
        for option in text.split(',').filter(|option| !option.is_empty()) {
            let (name, value) = option.split_once('=').ok_or(Errno::EINVAL)?;
            match name {
                "hidepid" => {
                    let mut all = Hiding::ALL.into_iter();
                    let named = all.find(|(_, name, number)| [*name, *number].contains(&value));
                    self.hiding = named.ok_or(Errno::EINVAL)?.0;
                }
                "gid" => {
                    let gid = value.parse().map_err(|_| Errno::EINVAL)?;
                    self.gid = cred.user_ns.global_gid(gid).ok_or(Errno::EINVAL)?;
                }
                "subset" if value == "pid" => self.only_processes = true,
                _ => return Err(Errno::EINVAL),
            }
        }
        Ok(self)
    }
}

pub fn check_options(text: &[u8], cred: &Cred) -> Result<()> {
    DEFAULT.with(text, cred).map(drop)
}

pub struct View {
    pub namespace: PidNs,
    pub dev: Dev,
    options: IrqSpinLock<Options>,
}

impl View {
    pub fn new(namespace: PidNs, options: &[u8]) -> Result<View> {
        let options = DEFAULT.with(options, &process::cred())?;
        let dev = match options == DEFAULT {
            true => namespace.proc_dev(),
            false => fs::next_dev(),
        };
        Ok(View {
            namespace,
            dev,
            options: IrqSpinLock::new(options),
        })
    }

    /// One with a device number that it had under another kernel.
    pub fn arrived(namespace: PidNs, options: &[u8], dev: Dev) -> Result<View> {
        let options = DEFAULT.with(options, &Cred::root())?;
        Ok(View {
            namespace,
            dev,
            options: IrqSpinLock::new(options),
        })
    }

    pub fn reconfigure(&self, text: &[u8], cred: &Cred) -> Result<()> {
        let mut options = self.options.lock();
        *options = options.with(text, cred)?;
        Ok(())
    }

    /// The options as `/proc/mounts` shows them.
    pub fn text(&self) -> String {
        let options = *self.options.lock();
        let mut text = String::new();
        if options.gid != 0 {
            let gid = process::user_ns().shown_gid(options.gid);
            text += &format!(",gid={gid}");
        }
        let mut all = Hiding::ALL.into_iter();
        if let Some((_, name, _)) = all.find(|(hiding, ..)| *hiding == options.hiding) {
            if options.hiding != Hiding::Off {
                text += &format!(",hidepid={name}");
            }
        }
        if options.only_processes {
            text += ",subset=pid";
        }
        text
    }

    pub fn only_processes(&self) -> bool {
        self.options.lock().only_processes
    }

    /// Whether the caller finds a directory for `process`.
    pub fn shows(&self, process: &Process) -> bool {
        let options = *self.options.lock();
        options.hiding < Hiding::Invisible || options.lets_in(process)
    }

    /// Whether the caller may enter the directory of `process`.
    pub fn check(&self, process: &Process) -> Result<()> {
        let options = *self.options.lock();
        match options.hiding {
            Hiding::Off => Ok(()),
            _ if options.lets_in(process) => Ok(()),
            Hiding::NoAccess => Err(Errno::EPERM),
            Hiding::Invisible | Hiding::Ptraceable => Err(Errno::ENOENT),
        }
    }
}

impl Options {
    fn lets_in(&self, process: &Process) -> bool {
        let cred = process::cred();
        self.hiding != Hiding::Ptraceable && cred.in_group(self.gid)
            || current().process().pid() == process.pid()
            || process.may_be_inspected(&cred)
    }
}
