//! The filter a program puts on a socket with `SO_ATTACH_FILTER` or
//! `SO_ATTACH_BPF`: which packets reach its queue, and how much of each.

pub mod record;

use alloc::sync::Arc;
use core::{mem, ops::Range};

use abi::Errno;
use bpf::{socket::Kind, Ancillary, Data, Program, Size};
use net::{ip::Datagram, wire::ethernet::Tag, View};

use crate::{
    cgroup,
    namespace::Net,
    netdev::{ethernet::ethertype_of, Direction, LOOPBACK},
};

/// A socket's filter, and whether `SO_LOCK_FILTER` keeps it.
#[derive(Clone, Default)]
pub struct Filter {
    program: Option<Arc<Attached>>,
    locked: bool,
}

pub enum Attached {
    Classic(Program),
    /// One of `BPF_PROG_LOAD`, which is [`Kind::Filter`].
    Extended(Arc<cgroup::Filter>),
}

impl Attached {
    /// `EINVAL` if `program` is for something else.
    pub fn extended(program: Arc<cgroup::Filter>) -> Result<Attached, Errno> {
        match &program.program {
            ::cgroup::devices::Program::Socket(own) if own.kind() == Kind::Filter => {
                Ok(Attached::Extended(program))
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn run<D: Data + ?Sized>(&self, data: &D) -> u32 {
        match self {
            Attached::Classic(program) => program.run(data),
            Attached::Extended(loaded) => match &loaded.program {
                ::cgroup::devices::Program::Socket(program) => program.keep(&data),
                _ => 0,
            },
        }
    }
}

impl Filter {
    /// Attaches `program`, or detaches the one there is with `None`. The result
    /// is the one before it, which may go with all its maps.
    pub fn set(&mut self, program: Option<Arc<Attached>>) -> Result<Option<Arc<Attached>>, Errno> {
        if self.locked {
            return Err(Errno::EPERM);
        }
        if program.is_none() && self.program.is_none() {
            return Err(Errno::ENOENT);
        }
        Ok(mem::replace(&mut self.program, program))
    }

    pub fn program(&self) -> Option<&Attached> {
        self.program.as_deref()
    }

    pub fn is_set(&self) -> bool {
        self.program.is_some()
    }

    pub fn locked(&self) -> bool {
        self.locked
    }

    /// `SO_LOCK_FILTER`, which nothing takes back.
    pub fn lock(&mut self, locked: bool) -> Result<(), Errno> {
        if self.locked && !locked {
            return Err(Errno::EPERM);
        }
        self.locked = locked;
        Ok(())
    }

    /// How many of the bytes of `data` the socket gets; with none, not even
    /// to know of it.
    pub fn keep<D: Data + ?Sized>(&self, data: &D) -> usize {
        match &self.program {
            Some(program) => program.run(data) as usize,
            None => usize::MAX,
        }
    }

    /// `keep` for the bytes in `range` of a `datagram` that arrived on
    /// interface `index` of `net`.
    #[inline]
    pub fn keep_datagram(
        &self,
        net: &Net,
        datagram: &Datagram,
        range: Range<usize>,
        index: u32,
    ) -> usize {
        match self.program {
            Some(_) => self.judge_datagram(net, datagram, range, index),
            None => usize::MAX,
        }
    }

    #[cold]
    fn judge_datagram(
        &self,
        net: &Net,
        datagram: &Datagram,
        range: Range<usize>,
        index: u32,
    ) -> usize {
        let kind = if index == LOOPBACK || net.is_local(datagram.dst) {
            Direction::Host
        } else if datagram.dst.is_multicast() {
            Direction::Multicast
        } else {
            Direction::Broadcast
        };
        self.keep(&Seen {
            view: datagram.view(range),
            protocol: ethertype_of(&datagram.packet),
            kind: kind as u8,
            ifindex: index,
            tag: None,
        })
    }
}

/// A packet as a filter sees it.
pub struct Seen<'a> {
    pub view: View<'a>,
    /// The packet's ethertype.
    pub protocol: u16,
    /// `PACKET_HOST` and its kin.
    pub kind: u8,
    /// The interface it passed.
    pub ifindex: u32,
    /// The VLAN tag it has besides its bytes.
    pub tag: Option<Tag>,
}

impl Data for Seen<'_> {
    fn len(&self) -> u32 {
        self.view.len() as u32
    }

    fn load(&self, offset: u32, size: Size) -> Option<u32> {
        let width = match size {
            Size::Word => 4,
            Size::Half => 2,
            Size::Byte => 1,
        };
        self.view.load(offset as usize, width)
    }

    fn ancillary(&self, what: Ancillary) -> Option<u32> {
        Some(match what {
            Ancillary::Protocol => self.protocol.into(),
            Ancillary::PacketType => self.kind.into(),
            Ancillary::Interface => self.ifindex,
            Ancillary::VlanTag => self.tag.map_or(0, |tag| tag.control.into()),
            Ancillary::VlanTagPresent => self.tag.is_some().into(),
            Ancillary::VlanProtocol => self.tag.map_or(0, |tag| tag.protocol.into()),
        })
    }
}
