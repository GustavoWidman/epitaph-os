//! Receive side for programs which give mio exclusive use of their TCP sockets.
//! Lock order is table then inbox. Only try_lock is allowed in reverse.
//! The poller lends bytes until its next turn. It then copies any remaining
//! suffix out so another connection can use the block. Credit bounds each
//! reader's backlog even if the application stops polling that stream.

use super::os;
#[cfg(feature = "net")]
use super::Native;
use ::epitaph::{Event, Op, Queue, ACCEPTED, CLOSE, DATA, END, ERROR, RELEASE};
use std::collections::VecDeque;
use std::io;
#[cfg(feature = "net")]
use std::io::IoSliceMut;
#[cfg(feature = "net")]
use std::net::TcpListener;
use std::net::{SocketAddr, TcpStream};
use std::os::fd::FromRawFd;
use std::sync::{Arc, Mutex};

pub(super) type Shared = Arc<Mutex<Inbox>>;
type Accepted = (TcpStream, SocketAddr, Option<Shared>);

#[derive(Debug)]
struct Piece {
    event: Event,
    offset: usize,
    queue: Arc<Queue>,
}

impl Piece {
    fn rest(&self) -> &[u8] {
        // SAFETY: only the poller constructs a Piece from a DATA event.
        // Its queue keeps the mapping alive. The inbox lock excludes release
        // while a read borrows it. Only consuming the piece produces RELEASE.
        &(unsafe { self.queue.lent(&self.event) })[self.offset..]
    }

    fn release(self, credit: u32) -> Op {
        Op {
            code: RELEASE,
            from: self.event.handle,
            credit,
            lent: self.queue.address(&self.event),
            ..Op::default()
        }
    }
}

#[derive(Default, Debug)]
pub(crate) struct Inbox {
    owner: u32,
    pub(super) listener: bool,
    pub(super) handle: Option<u32>,
    pieces: Vec<Piece>,
    saved: VecDeque<u8>,
    debt: u32,
    end: bool,
    shut_read: bool,
    shut_write: bool,
    error: Option<i32>,
    accepted: VecDeque<io::Result<Accepted>>,
}

const READ: u32 = libc::EPOLLIN as u32;
const FIN: u32 = libc::EPOLLRDHUP as u32;
const ERR: u32 = libc::EPOLLERR as u32;
const WINDOW: usize = 512 << 10;

impl Inbox {
    pub(super) fn new(listener: bool) -> Self {
        Self {
            owner: std::process::id(),
            listener,
            ..Self::default()
        }
    }

    pub(super) fn check_owner(&self) -> io::Result<()> {
        if self.owner == std::process::id() {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(libc::ECHILD))
        }
    }

    pub(super) fn has_loans(&self) -> bool {
        !self.pieces.is_empty()
    }

    fn hangup(&self) -> u32 {
        if self.shut_write && (self.end || self.shut_read) {
            libc::EPOLLHUP as u32
        } else {
            0
        }
    }

    #[cfg(feature = "net")]
    pub(super) fn shutdown(&mut self, how: std::net::Shutdown) -> u32 {
        use std::net::Shutdown;
        self.shut_read |= how != Shutdown::Write;
        self.shut_write |= how != Shutdown::Read;
        self.hangup()
    }

    pub(super) fn ready(&self) -> u32 {
        let mut bits = if self.handle.is_some() && !self.listener {
            libc::EPOLLOUT as u32
        } else {
            0
        };
        if !self.accepted.is_empty()
            || !self.saved.is_empty()
            || self.pieces.iter().any(|p| !p.rest().is_empty())
        {
            bits |= READ;
        }
        if self.end {
            bits |= READ | FIN;
        }
        if self.error.is_some() {
            bits |= ERR;
        }
        bits | self.hangup()
    }

    pub(super) fn receive(
        &mut self,
        queue: &Arc<Queue>,
        event: Event,
        rest: &mut [Event],
        ops: &mut Vec<Op>,
    ) -> u32 {
        match event.kind {
            DATA => {
                let piece = Piece {
                    event,
                    offset: 0,
                    queue: queue.clone(),
                };
                // For short records the copy costs less than validating the
                // owner on the reading thread. Never overtake a larger loan.
                if event.len <= 256 && self.pieces.is_empty() {
                    self.save(piece, ops);
                } else {
                    self.pieces.push(piece);
                }
                READ
            }
            ACCEPTED => {
                // The same batch may contain DATA for the new handle.
                // Keep its prefix with the new socket before publishing it
                // to another thread, which may register it on any Poll.
                let stream = queue.descriptor(event.value).map_err(os).and_then(|fd| {
                    // SAFETY: descriptor returns a fresh owned TCP descriptor.
                    let stream = unsafe { TcpStream::from_raw_fd(fd) };
                    let addr = stream.peer_addr()?;
                    let mut child = None;
                    for next in rest {
                        if next.handle == event.value && matches!(next.kind, DATA | END | ERROR) {
                            let input = child.get_or_insert_with(|| Inbox::new(false));
                            input.receive(queue, std::mem::take(next), &mut [], ops);
                        }
                    }
                    let inbox = child.map(|mut input| {
                        input.detach(ops);
                        Arc::new(Mutex::new(input))
                    });
                    Ok((stream, addr, inbox))
                });
                self.accepted.push_back(stream);
                ops.push(Op {
                    code: RELEASE,
                    lent: queue.address(&event),
                    ..Op::default()
                });
                ops.push(Op {
                    code: CLOSE,
                    handle: event.value,
                    ..Op::default()
                });
                READ
            }
            END => {
                self.end = true;
                READ | FIN | self.hangup()
            }
            ERROR => {
                self.end = true;
                if event.value as i32 != libc::EPIPE {
                    self.error = Some(event.value as i32);
                }
                READ | FIN | ERR | libc::EPOLLOUT as u32
            }
            _ => 0,
        }
    }

    fn save(&mut self, piece: Piece, ops: &mut Vec<Op>) {
        self.saved.extend(piece.rest());
        let mut credit = piece.event.len;
        if self.saved.len() >= WINDOW {
            self.debt += credit;
            credit = 0;
        }
        ops.push(piece.release(credit));
    }

    #[cfg(feature = "net")]
    pub(super) fn owes_credit(&self) -> bool {
        self.debt != 0
    }

    pub(super) fn spill(&mut self, ops: &mut Vec<Op>) {
        let mut pieces = std::mem::take(&mut self.pieces);
        for piece in pieces.drain(..) {
            self.save(piece, ops);
        }
        self.pieces = pieces;
    }

    pub(super) fn detach(&mut self, ops: &mut Vec<Op>) {
        self.spill(ops);
        self.handle = None;
        self.debt = 0;
    }

    #[cfg(feature = "net")]
    pub(crate) fn accept(
        &mut self,
        socket: &TcpListener,
        state: &super::IoSourceState,
    ) -> io::Result<Accepted> {
        self.check_owner()?;
        if let Some(result) = self.accepted.pop_front() {
            return result;
        }
        if let Some(error) = self.error.take() {
            return Err(io::Error::from_raw_os_error(error));
        }
        let accept = || crate::sys::tcp::accept(socket).map(|(stream, addr)| (stream, addr, None));
        if self.handle.is_none() {
            return accept();
        }
        state.while_idle(accept)
    }

    #[cfg(feature = "net")]
    pub(crate) fn error(&mut self) -> Option<io::Error> {
        self.error.take().map(io::Error::from_raw_os_error)
    }

    #[cfg(feature = "net")]
    pub(super) fn read(
        &mut self,
        native: Option<&Native>,
        bufs: &mut [IoSliceMut<'_>],
        peek: bool,
    ) -> Option<io::Result<usize>> {
        // A fork copies the inbox, but the parent can release its loans.
        if self.has_loans() || self.debt != 0 {
            if let Err(err) = self.check_owner() {
                return Some(Err(err));
            }
        }
        let mut written = 0;
        let mut output = bufs.iter_mut();
        let mut buf = output.next().map(|b| &mut b[..]);
        let (first, second) = self.saved.as_slices();
        let chunks = [first, second]
            .into_iter()
            .chain(self.pieces.iter().map(Piece::rest));
        'copy: for mut bytes in chunks {
            while !bytes.is_empty() {
                let Some(dst) = buf.take() else { break 'copy };
                let n = dst.len().min(bytes.len());
                dst[..n].copy_from_slice(&bytes[..n]);
                written += n;
                bytes = &bytes[n..];
                buf = if n < dst.len() {
                    Some(&mut dst[n..])
                } else {
                    output.next().map(|b| &mut b[..])
                };
            }
        }
        if written == 0 {
            if bufs.iter().all(|b| b.is_empty()) {
                return Some(Ok(0));
            }
            if let Some(err) = self.error() {
                return Some(Err(err));
            }
            if self.end {
                return Some(Ok(0));
            }
            return self.handle.map(|_| Err(io::ErrorKind::WouldBlock.into()));
        }
        if !peek {
            let saved = written.min(self.saved.len());
            self.saved.drain(..saved);
            let mut used = written - saved;
            for piece in &mut self.pieces {
                let n = used.min(piece.rest().len());
                piece.offset += n;
                used -= n;
                if used == 0 {
                    break;
                }
            }
            if self.debt != 0 && self.saved.len() < WINDOW {
                if let (Some(native), Some(from)) = (native, self.handle) {
                    if native
                        .submit(Op {
                            code: ::epitaph::WAKE,
                            from,
                            credit: self.debt,
                            ..Op::default()
                        })
                        .is_ok()
                    {
                        self.debt = 0;
                    }
                }
            }
        }
        Some(Ok(written))
    }
}
