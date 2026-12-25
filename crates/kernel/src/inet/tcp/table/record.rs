//! What the table of connections leaves to the next kernel: the sockets in it,
//! which go with those that programs have, and the closed connections.

use alloc::{boxed::Box, sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{TcpClosed, TcpEnds},
    Why,
};
use net::{
    tcp::{parts::WaitingParts, waiting::Waiting, Seq},
    Instant,
};

use super::{Closed, Connections, Held, Key, Part};
use crate::{
    inet::{
        now,
        record::{address, is_there_anew},
        tcp::{
            record::{clock, clock_again, key_again, port_rights, rights_again},
            TcpSocket,
        },
        Family,
    },
    kexec::memory::list_of,
    namespace::Net,
    sched::reschedule_if_needed,
};

impl Connections {
    /// The sockets of all open connections. `EAGAIN` if many come meanwhile.
    pub fn open(&self) -> Result<Vec<Arc<TcpSocket>>, Errno> {
        self.of_each(|_, held| match held {
            Held::Open(socket) => Some(socket.clone()),
            Held::Closed(_) => None,
        })
    }

    /// The closed connections as a record has them, but for those by an
    /// interface that may have another number under the next kernel: their
    /// answers would leave by the wrong one, or no segment would find them.
    pub fn recorded_closed(&self) -> Result<Vec<TcpClosed>, Errno> {
        let at = now();
        self.of_each(|key, held| match held {
            Held::Open(_) => None,
            Held::Closed(closed) if !closed.is_there_anew(key) => None,
            Held::Closed(closed) => Some(closed.recorded(key, at)),
        })
    }

    /// What `each` makes of all connections, one part of the table after the
    /// other.
    fn of_each<T>(&self, each: impl Fn(Key, &Held) -> Option<T>) -> Result<Vec<T>, Errno> {
        let len = |part: &Part| part.0.lock().map.len();
        let count: usize = self.parts.iter().map(len).sum();
        // While programs run, some come.
        let mut all = list_of(count + count / 4 + 64)?;
        for part in &self.parts {
            let (mut from, mut left) = (0, usize::MAX);
            let mut is_full = false;
            part.0
                .lock()
                .map
                .page(&mut from, &mut left, |_, (key, held)| {
                    let Some(one) = each(*key, held) else {
                        return;
                    };
                    match all.len() == all.capacity() {
                        true => is_full = true,
                        false => all.push(one),
                    }
                });
            if is_full {
                return Err(Errno::EAGAIN);
            }
            reschedule_if_needed();
        }
        Ok(all)
    }

    /// Puts the closed connection `left` in the table. No timer ends it before
    /// [`Connections::go_on`].
    pub fn close_again(&self, net: &Net, left: &TcpClosed) -> Result<(), Why> {
        let key = key_again(&left.found_at);
        let closed = Closed::arrived(left)?;
        let (until, port) = (closed.waiting.until(), closed.port);
        let hash = Self::hash(key);
        let place = super::Place::new(hash, (key, Held::Closed(Box::new(closed))));
        let wants = {
            let mut part = self.part(hash).lock();
            if part.map.get(hash, super::has(key)).is_some() {
                return Err(Why::Value("two with the same addresses"));
            }
            part.map.put(place);
            part.ends.insert((until, hash));
            part.map.wants()
        };
        Self::fit(self.part(hash), wants);
        // Whatever the limit is, they were there before.
        self.closed.add(usize::MAX, usize::MAX);
        if let Some(rights) = port {
            let hold = rights.hold(key.0.ip(), None);
            net.inet.tcp.count(key.0.port(), hold);
        }
        Ok(())
    }

    /// Has the closed connections end when their time is up.
    pub fn go_on(&self, net: &Net) {
        for (index, part) in self.parts.iter().enumerate() {
            let mut part = part.0.lock();
            if let Some(&(until, _)) = part.ends.first() {
                part.arm(net, index, until);
            }
        }
    }
}

impl Closed {
    fn is_there_anew(&self, (local, remote): Key) -> bool {
        let scopes = [local, remote].map(|end| address(end).scope);
        is_there_anew(self.device) && scopes.into_iter().all(is_there_anew)
    }

    /// It as it is at `at`. The patterns have no `..`, as whoever adds a field
    /// has to see to it here.
    fn recorded(&self, (local, remote): Key, at: Instant) -> TcpClosed {
        let Self {
            waiting,
            family,
            port,
            device,
            mark,
            priority,
            ttl,
            tos,
            transparent,
        } = self;
        let WaitingParts {
            at,
            snd_nxt,
            rcv_nxt,
            window,
            window_scale,
            is_half_open,
            timestamps,
            ts_offset,
            peer_clock,
            since,
            until,
            objected_at,
        } = waiting.parts(at);
        TcpClosed {
            found_at: TcpEnds {
                local: address(local),
                remote: address(remote),
            },
            is_v6: *family == Family::V6,
            at: at.nanos(),
            port: port.map(|rights| port_rights(rights, 0)),
            device: *device,
            mark: *mark,
            priority: *priority,
            hops: *ttl,
            type_of_service: *tos,
            is_transparent: *transparent,
            next: snd_nxt.0,
            next_of_peer: rcv_nxt.0,
            window,
            window_scale,
            is_half_open,
            has_timestamps: timestamps,
            timestamp_offset: ts_offset,
            peer_clock: clock(peer_clock),
            since: since.nanos(),
            until: until.nanos(),
            objected_at: objected_at.map(Instant::nanos),
        }
    }

    fn arrived(left: &TcpClosed) -> Result<Self, Why> {
        let TcpClosed {
            // Its place in the table.
            found_at: _,
            is_v6,
            at,
            port,
            device,
            mark,
            priority,
            hops,
            type_of_service,
            is_transparent,
            next,
            next_of_peer,
            window,
            window_scale,
            is_half_open,
            has_timestamps,
            timestamp_offset,
            peer_clock,
            since,
            until,
            objected_at,
        } = left;
        let family = match is_v6 {
            true => Family::V6,
            false => Family::V4,
        };
        let parts = WaitingParts {
            at: Instant(*at),
            snd_nxt: Seq(*next),
            rcv_nxt: Seq(*next_of_peer),
            window: *window,
            window_scale: *window_scale,
            is_half_open: *is_half_open,
            timestamps: *has_timestamps,
            ts_offset: *timestamp_offset,
            peer_clock: clock_again(peer_clock),
            since: Instant(*since),
            until: Instant(*until),
            objected_at: objected_at.map(Instant),
        };
        let waiting = Waiting::from_parts(parts).map_err(|wrong| Why::Value(wrong.0))?;
        Ok(Self {
            waiting,
            family,
            port: port.as_ref().map(|left| rights_again(left, family).0),
            device: *device,
            mark: *mark,
            priority: *priority,
            ttl: *hops,
            tos: *type_of_service,
            transparent: *is_transparent,
        })
    }
}
