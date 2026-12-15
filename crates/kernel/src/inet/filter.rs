//! The filter a program puts on a socket with `SO_ATTACH_FILTER`: which
//! packets reach its queue, and how much of each.

use alloc::sync::Arc;

use abi::Errno;
use bpf::{Ancillary, Data, Program, Size};
use net::View;

/// A socket's filter, and whether `SO_LOCK_FILTER` keeps it.
#[derive(Clone, Default)]
pub struct Filter {
    program: Option<Arc<Program>>,
    locked: bool,
}

impl Filter {
    /// Attaches `program`, or detaches the one there is with `None`.
    pub fn set(&mut self, program: Option<Arc<Program>>) -> Result<(), Errno> {
        if self.locked {
            return Err(Errno::EPERM);
        }
        if program.is_none() && self.program.is_none() {
            return Err(Errno::ENOENT);
        }
        self.program = program;
        Ok(())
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
        })
    }
}
