//! What `sendfile` sends, whose bytes come out of a file a page at a time and
//! leave in packets of up to 64 KiB.

use abi::Errno;
use buffer::Buffer;
use vfs::{FileType, OpenFile};

use super::{Data, Phase, SendFlags, TcpSocket};
use crate::process::signal;

/// How much the other end of a pair gets at a time.
const PIECE: usize = 64 << 10;

/// Gathers the bytes of a file into buffers, each of which fills a packet and
/// is sent once it is full. A buffer goes out through a whole send, so that
/// nothing of it waits in the socket for a call that ended.
pub struct Packets<'a> {
    socket: &'a TcpSocket,
    file: &'a OpenFile,
    nonblocking: bool,
    /// Where in `file` the first byte is.
    offset: u64,
    /// How many bytes the caller wants sent.
    wanted: usize,
    /// How many came out of the file.
    gathered: usize,
    /// How many of those the socket took.
    sent: usize,
    buffer: Option<Buffer>,
    /// Nothing more is sent, with the error if there is one.
    end: Option<Result<(), Errno>>,
}

impl<'a> Packets<'a> {
    pub fn new(
        socket: &'a TcpSocket,
        nonblocking: bool,
        file: &'a OpenFile,
        offset: u64,
        wanted: usize,
    ) -> Packets<'a> {
        Packets {
            socket,
            file,
            nonblocking,
            offset,
            wanted,
            gathered: 0,
            sent: 0,
            buffer: None,
            end: None,
        }
    }

    pub fn gathered(&self) -> usize {
        self.gathered
    }

    pub fn has_ended(&self) -> bool {
        self.end.is_some()
    }

    /// Takes the next bytes of the file, all of them unless nothing more is
    /// sent. The caller holds no lock, as this may wait for room.
    pub fn take(&mut self, piece: &[u8]) -> usize {
        let mut rest = piece;
        while !rest.is_empty() && !self.has_ended() {
            if self.buffer.is_none() {
                self.buffer = self.buffer_for(rest.len());
            }
            let Some(buffer) = &mut self.buffer else {
                self.gathered += rest.len();
                self.send(Data::Slice(rest));
                break;
            };
            let (now, later) = rest.split_at(rest.len().min(buffer.room()));
            buffer.extend(now);
            self.gathered += now.len();
            rest = later;
            if buffer.room() == 0 {
                self.flush();
            }
        }
        match self.has_ended() {
            true => 0,
            false => piece.len(),
        }
    }

    /// Sends what is left and returns how many bytes the socket took.
    pub fn finish(mut self) -> Result<usize, Errno> {
        if !self.has_ended() {
            self.flush();
        }
        match self.end {
            Some(Err(error)) if self.sent == 0 => Err(error),
            _ => Ok(self.sent),
        }
    }

    /// A buffer for the packet that begins with the next `piece` bytes of the
    /// file. `None` if they are sent as they are: they are the last, the socket
    /// has no room, or there is no memory.
    fn buffer_for(&self, piece: usize) -> Option<Buffer> {
        let wanted = self.wanted - self.gathered;
        if wanted <= piece {
            return None;
        }
        let stat = self.file.stat();
        let left = match FileType::from_mode(stat.mode) {
            // It may have grown since, or not say how long it is.
            Some(FileType::Regular) => {
                let left = (stat.size as u64).saturating_sub(self.offset + self.gathered as u64);
                wanted.min(usize::try_from(left).unwrap_or(usize::MAX))
            }
            _ => wanted,
        };
        if left <= piece {
            return None;
        }
        let packet = self.socket.next_packet(self.nonblocking)?;
        self.socket.room(packet.min(left))
    }

    fn flush(&mut self) {
        if let Some(buffer) = self.buffer.take() {
            self.send(Data::Owned(buffer.freeze()));
        }
    }

    fn send(&mut self, data: Data<'_>) {
        if self.sent > 0 && signal::has_arrived() {
            self.end = Some(signal::cut_short(Ok(())));
            return;
        }
        let length = data.len();
        let flags = SendFlags {
            whole: true,
            ..SendFlags::default()
        };
        let sent = self.socket.send(data, flags, self.nonblocking);
        match self.socket.signalled(sent) {
            Ok(sent) => {
                // What waited before a rest is sent. The next waits anew.
                signal::forget_left();
                self.sent += sent;
                if sent < length {
                    self.end = Some(Ok(()));
                }
            }
            Err(error) => self.end = Some(Err(error)),
        }
    }
}

impl TcpSocket {
    /// How many bytes fill the next packet, or go to the other end of a pair
    /// at once. `None` if a send does not take any now.
    fn next_packet(&self, nonblocking: bool) -> Option<usize> {
        let mut state = self.state.lock();
        state.look_for_memory();
        self.renew_path(&mut state);
        let space = match nonblocking {
            true => self.send_space(&state),
            false => usize::MAX,
        };
        let Phase::Connected(connection) = &state.phase else {
            return None;
        };
        if space == 0 || !connection.can_send() {
            return None;
        }
        Some(match self.goes_straight(&state) {
            true => PIECE.min(space),
            false => connection.completes_packet(),
        })
    }
}
