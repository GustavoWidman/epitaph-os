//! The error queue of a socket in the record of the programs that the next
//! kernel goes on with.

use alloc::collections::VecDeque;

use abi::Errno;
use handover::{
    parts::{ControlMessage, Holder, PathMtu, SentDatagram},
    Record, Why,
};

use super::{Errors, Sent};
use crate::{
    inet::{
        record::{address, address_again},
        Arrival,
    },
    kexec::memory::{bytes_of, copy_of, list_of, push},
    netdev::socket::Control,
    sched::reschedule_if_needed,
};

impl Errors {
    /// Adds the entries to `record` as those of `holder`. Returns the error that
    /// the next call fails with, or 0, and what the next receive tells of a path.
    pub fn record(
        &self,
        holder: &Holder,
        record: &mut Record,
    ) -> Result<(u32, Option<PathMtu>), Errno> {
        let Self {
            entries,
            // It follows from them.
            bytes: _,
            pending,
            path,
        } = self;
        for entry in entries {
            let left = entry.recorded(holder.clone())?;
            push(&mut record.sent_datagrams, left)?;
            reschedule_if_needed();
        }
        let path = path.map(|(to, mtu)| PathMtu {
            to: address(to),
            mtu,
        });
        Ok((number_of(*pending), path))
    }

    /// The queue with the entries of `all`, and `error` and `path` as
    /// [`Self::record`] returned them.
    pub fn arrived(all: &[SentDatagram], error: u32, path: Option<&PathMtu>) -> Result<Self, Why> {
        let mut entries = VecDeque::new();
        let room = entries.try_reserve(all.len());
        room.map_err(|_| Why::NoMemory)?;
        for left in all {
            entries.push_back(Sent::arrived(left)?);
            reschedule_if_needed();
        }
        Ok(Self {
            bytes: entries.iter().map(Sent::cost).sum(),
            entries,
            pending: error_again(error)?,
            path: path.map(|PathMtu { to, mtu }| (address_again(to), *mtu)),
        })
    }
}

impl Sent {
    fn recorded(&self, socket: Holder) -> Result<SentDatagram, Errno> {
        let Self {
            data,
            control,
            destination,
            arrival,
            error,
        } = self;
        let mut told = list_of(control.len())?;
        for Control { level, kind, data } in control {
            told.push(ControlMessage {
                level: *level,
                kind: *kind,
                data: bytes_of(data)?,
            });
        }
        Ok(SentDatagram {
            socket,
            data: bytes_of(data)?,
            told,
            to: destination.map(address),
            arrival: arrival.map(|arrival| arrival.recorded()),
            error: number_of(*error),
        })
    }

    fn arrived(left: &SentDatagram) -> Result<Self, Why> {
        let SentDatagram {
            // Whose they are.
            socket: _,
            data,
            told,
            to,
            arrival,
            error,
        } = left;
        let copy = |bytes: &[u8]| copy_of(bytes).map_err(|_| Why::NoMemory);
        let mut control = list_of(told.len()).map_err(|_| Why::NoMemory)?;
        for ControlMessage { level, kind, data } in told {
            control.push(Control {
                level: *level,
                kind: *kind,
                data: copy(&data.0)?,
            });
        }
        Ok(Self {
            data: copy(&data.0)?,
            control,
            destination: to.as_ref().map(address_again),
            arrival: arrival.as_ref().map(Arrival::arrived),
            error: error_again(*error)?,
        })
    }
}

pub fn number_of(error: Option<Errno>) -> u32 {
    error.map_or(0, |error| error as u32)
}

pub fn error_again(number: u32) -> Result<Option<Errno>, Why> {
    if number == 0 {
        return Ok(None);
    }
    let error = u16::try_from(number).ok().and_then(Errno::from_raw);
    error.map(Some).ok_or(Why::Value("no such error"))
}
