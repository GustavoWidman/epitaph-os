//! Core dumps that go to a server on a Unix socket, as `core_pattern` asks
//! for with an `@`. The kernel connects to it as the process, so the server
//! learns from the socket whose core dump it is, and writes the core dump.
//! With `@@` the server first answers what it wants: that core dump, to make
//! one itself, or none.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use abi::{coredump::*, socket::SHUT_WR, Errno, OpenFlags, Pod};
use cred::Cred;
use vfs::{Caller, FdTable, OpenFile};

use super::{surroundings, PIPE_LIMIT};
use crate::{
    fs,
    unix::{self, Ancillary, Flags, Socket},
};

pub(super) struct Server {
    socket: Arc<Socket>,
    pub(super) file: Arc<OpenFile>,
    /// `COREDUMP_*`: what is to happen.
    wants: u64,
}

impl Server {
    /// Connects to the server at `path`, and asks it what it wants if it
    /// `says` so. `None` if it has an answer that makes no sense.
    pub(super) fn connect(path: &[u8], says: bool) -> Result<Option<Server>, Errno> {
        let (fs_context, _) = surroundings().ok_or(Errno::ESRCH)?;
        let caller = Caller {
            fs: &fs_context,
            files: &FdTable::new(vfs::DEFAULT_NOFILE),
            cred: &Arc::new(Cred::root()),
        };
        let socket = unix::reach(&fs::vfs().lookup_plain(&caller, path)?)?;
        let file = OpenFile::anonymous(socket.clone(), OpenFlags::O_RDWR)?;
        let mut server = Server {
            socket,
            file,
            wants: COREDUMP_KERNEL,
        };
        if PIPE_LIMIT.load(Ordering::Relaxed) != 0 {
            server.wants |= COREDUMP_WAIT;
        }
        if says {
            let Some(wants) = server.ask() else {
                return Ok(None);
            };
            server.wants = wants;
        }
        Ok(Some(server))
    }

    pub(super) fn wants(&self, what: u64) -> bool {
        self.wants & what != 0
    }

    /// Tells the server that there is no more to come, and waits until it is
    /// done with the process if it wants that.
    pub(super) fn finish(self) {
        let _ = self.socket.shutdown(SHUT_WR);
        if self.wants(COREDUMP_WAIT) {
            let _ = self.socket.recv(&mut [0], Flags::default(), false);
        }
    }

    fn ask(&self) -> Option<u64> {
        const CHOICES: u64 = COREDUMP_KERNEL | COREDUMP_USERSPACE | COREDUMP_REJECT;
        const MOST: usize = size_of::<CoredumpAck>();
        let request = CoredumpReq {
            size: size_of::<CoredumpReq>() as u32,
            size_ack: MOST as u32,
            mask: CHOICES | COREDUMP_WAIT,
        };
        self.send(request.as_bytes())?;
        let mut size = [0; 4];
        self.receive(&mut size, true)?;
        let size = u32::from_ne_bytes(size);
        let mark = match size {
            ..COREDUMP_ACK_SIZE_VER0 => COREDUMP_MARK_MINSIZE,
            _ if size as usize > MOST => COREDUMP_MARK_MAXSIZE,
            _ => {
                let mut answer = [0; MOST];
                self.receive(&mut answer[..size as usize], false)?;
                let answer = CoredumpAck::read_from(&answer)?;
                if answer.mask & !request.mask != 0 {
                    COREDUMP_MARK_UNSUPPORTED
                } else if (answer.mask & CHOICES).count_ones() != 1 {
                    COREDUMP_MARK_CONFLICTING
                } else if answer.spare != 0 {
                    COREDUMP_MARK_UNSUPPORTED
                } else {
                    self.send(&COREDUMP_MARK_REQACK.to_ne_bytes())?;
                    return Some(answer.mask);
                }
            }
        };
        self.send(&mark.to_ne_bytes());
        None
    }

    fn send(&self, bytes: &[u8]) -> Option<()> {
        let flags = Flags {
            no_signal: true,
            ..Flags::default()
        };
        let sent = self
            .socket
            .send(bytes, Ancillary::default(), None, flags, false);
        (sent == Ok(bytes.len())).then_some(())
    }

    fn receive(&self, buf: &mut [u8], peek: bool) -> Option<()> {
        let flags = Flags {
            peek,
            wait_all: true,
            ..Flags::default()
        };
        let received = self.socket.recv(buf, flags, false).ok()?;
        (received.copied == buf.len()).then_some(())
    }
}
