//! The files that choose the number of what is made next, with which a program
//! that restores saved processes gives them the numbers they had.

use alloc::{format, string::String};

use abi::Errno;
use cred::{Capability, UserNs};
use vfs::Result;

use super::system::number;
use crate::{
    ipc::{proc::Object, Namespace},
    process::{self, current, pid, Pid},
};

/// Whose number a file tells and sets.
#[derive(Clone, Copy)]
pub(super) enum NextId {
    /// `ns_last_pid`, which has the number before the one that comes next.
    Pid,
    /// `msg_next_id` and its like, which have -1 until somebody asks for a
    /// number, and again once an object has it.
    Ipc(Object),
}

impl NextId {
    /// Anybody may open the first, and the write fails. The others are not
    /// opened to write by who may not set them.
    pub(super) fn permissions(self) -> u32 {
        match self {
            NextId::Pid => 0o666,
            NextId::Ipc(_) => 0o444,
        }
    }

    pub(super) fn may_set(self) -> bool {
        let allows = |owner: &UserNs| {
            [Capability::CheckpointRestore, Capability::SysAdmin]
                .iter()
                .any(|&capability| process::cred().capable_in(owner, capability))
        };
        match self {
            NextId::Pid => allows(current().process().pid_ns().owner()),
            NextId::Ipc(_) => allows(&Namespace::current().origin.owner),
        }
    }

    pub(super) fn text(self) -> String {
        match self {
            NextId::Pid => {
                let last = current().process().pid_ns().last();
                format!("{}\n", last.unwrap_or_else(pid::last))
            }
            NextId::Ipc(object) => {
                let id = object.next_id().map_or(-1, i64::from);
                format!("{id}\n")
            }
        }
    }

    pub(super) fn set(self, text: &[u8]) -> Result<()> {
        if !self.may_set() {
            return Err(Errno::EPERM);
        }
        let number = number(text)?;
        match self {
            NextId::Pid if number as Pid > pid::PID_MAX => return Err(Errno::EINVAL),
            NextId::Pid => current().process().pid_ns().set_last(number as Pid),
            NextId::Ipc(object) => object.request_id(number),
        }
        Ok(())
    }
}
