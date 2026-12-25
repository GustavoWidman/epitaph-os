//! Sockets of TCP in the record of the programs that the next kernel goes on
//! with. Those who wait at one make their calls again there.
//!
//! The patterns here name every field and have no `..`: whoever adds one has
//! to say whether it goes on or stands in the way.

use alloc::{sync::Arc, vec::Vec};
use core::num::NonZeroU16;

use abi::Errno;
use handover::{
    parts::{HoldMarks, Nameless, PortHold, TcpLife, TcpListener, TcpOptions},
    Why,
};
use vfs::SetAttr;

use super::{Listen, Options, Phase, State, TcpSocket};
use crate::{
    cgroup::PacketFilters,
    fs::nameless::kept_socket_inode,
    inet::{
        ports::{Held, Hold, Holder, Place, Places},
        record::{address, address_again},
        Common, Family,
    },
    kexec::{memory::list_of, programs::refused},
    namespace::NetNs,
    time::Instant,
};

/// In nanoseconds.
const SECOND: u64 = 1_000_000_000;

impl TcpSocket {
    /// What the record has no place for in the socket.
    pub fn why_not_kept(&self) -> Option<&'static str> {
        if !self.net.is_initial() {
            return Some("is of another network namespace");
        }
        if self.inode.socket_xattrs().is_some_and(|all| all.has_more()) {
            return Some("has attributes that a program set");
        }
        let state = self.state.lock();
        match &state.phase {
            Phase::Connected(_) => return Some("has a connection"),
            Phase::Listening(listen) if !listen.is_alone() => {
                return Some("has connections that nobody accepted yet")
            }
            Phase::Listening(_) | Phase::Idle => {}
        }
        if state.filter.is_set() || state.filter.locked() {
            return Some("has a filter");
        }
        state.options.common.why_not_kept()
    }

    /// The socket, whose place at its port is among `places`.
    pub fn recorded(
        &self,
        number: u32,
        places: &Places<Self>,
    ) -> Result<handover::parts::TcpSocket, Errno> {
        if let Some(why) = self.why_not_kept() {
            return Err(refused(&format_args!("a socket {why}")));
        }
        let Self {
            family,
            state,
            inode,
            // Nobody sends or waits.
            order: _,
            head: _,
            // It is the first one.
            net: _,
            me: _,
            // Those are of a connection.
            is_served: _,
            offer: _,
            memory: _,
            destination: _,
            slot: _,
        } = self;
        let meta = inode.metadata();
        let file = Nameless {
            inode: inode.ino,
            user: meta.uid,
            group: meta.gid,
            mode: inode.perm(),
        };
        let place = places.of(self);
        let state = state.lock();
        let State {
            groups,
            phase,
            local,
            port,
            chosen,
            options,
            // What a group has for a socket is its programs, and with those no
            // kernel is left.
            group: _,
            // The file has neither a notice nor a filter.
            notice: _,
            filter: _,
            // A socket with a file has it until that is closed.
            hold: _,
            released,
            // Nobody waits.
            no_space: _,
            // Those are of a connection.
            is_connecting,
            counted,
            orphan,
            hashed,
            read_shut,
            timer,
            parent,
            pair,
            waiting,
            local_path: _,
            defer_until: _,
            deferrals: _,
            direct: _,
            share: _,
        } = &*state;
        let has_more = *released
            || *is_connecting
            || *counted
            || *read_shut
            || orphan.is_some()
            || hashed.is_some()
            || *timer != Instant::NEVER
            || parent.is_some()
            || pair.is_some()
            || waiting.is_some();
        if has_more {
            return Err(refused(&"a socket with something left of a connection"));
        }
        let life = match phase {
            Phase::Idle => TcpLife::New,
            Phase::Listening(listen) => TcpLife::Listens(listen.recorded()?),
            Phase::Connected(_) => return Err(Errno::EAGAIN),
        };
        let hold = match (port, place, local) {
            (None, None, _) => None,
            (Some(Held::Own), Some(place), Some(local)) => {
                let Place {
                    number,
                    port,
                    hold,
                    is_connected,
                } = *place;
                let fits = port == local.port() && hold.addr == local.ip() && !is_connected;
                let listens = matches!(life, TcpLife::Listens(_));
                if !fits || hold.listening != listens {
                    return Err(refused(&"a socket that has its port in another way"));
                }
                Some(port_hold(number, &hold))
            }
            _ => return Err(refused(&"a socket that is not among those at its port")),
        };
        let mut other_groups = list_of(groups.as_deref().map_or(0, <[u32]>::len))?;
        other_groups.extend(groups.iter().flat_map(|groups| groups.iter()));
        Ok(handover::parts::TcpSocket {
            number,
            file,
            is_v6: *family == Family::V6,
            options: options.common.recorded(),
            own_options: options.recorded(),
            groups: other_groups,
            local: local.map(address),
            hold,
            has_chosen_port: *chosen,
            life,
        })
    }

    /// The socket `left`. It is not at its port yet, where [`take_ports`] puts
    /// it.
    pub fn arrived(left: &handover::parts::TcpSocket) -> Result<Arc<Self>, Why> {
        let handover::parts::TcpSocket {
            number: _,
            file,
            is_v6,
            options,
            own_options,
            groups,
            local,
            hold: _,
            has_chosen_port,
            life,
        } = left;
        let family = match is_v6 {
            true => Family::V6,
            false => Family::V4,
        };
        let options = Options::arrived(own_options, Common::arrived(options)?);
        let groups = (!groups.is_empty()).then(|| Arc::from(&groups[..]));
        let net = NetNs::INITIAL;
        let inode = kept_socket_inode(file.inode, family.protocol_name());
        let owner = SetAttr {
            uid: Some(file.user),
            gid: Some(file.group),
            perm: Some(file.mode),
            ..SetAttr::default()
        };
        let set = inode.setattr(&owner);
        set.map_err(|_| Why::Value("an owner that no socket has"))?;
        let group = PacketFilters::of_root();
        let socket = Self::with_inode(family, &net, options, group, groups, inode);
        {
            let mut state = socket.state.lock();
            state.hold = Some(net);
            state.local = local.as_ref().map(address_again);
            state.chosen = *has_chosen_port;
            if let TcpLife::Listens(TcpListener { backlog }) = life {
                state.phase = Phase::Listening(Listen::new(*backlog as usize));
            }
        }
        Ok(socket)
    }
}

/// Puts the `sockets` that `left` is of at their ports, each at the place that
/// it had there, as that says who of several gets a connection.
pub fn take_ports<'a>(
    sockets: impl Iterator<Item = (&'a handover::parts::TcpSocket, &'a Arc<TcpSocket>)>,
) -> Result<(), Why> {
    let mut all = Vec::new();
    for (left, socket) in sockets {
        if let (Some(hold), Some(local)) = (&left.hold, &left.local) {
            all.try_reserve(1).map_err(|_| Why::NoMemory)?;
            all.push((local.port, hold, address_again(local), left, socket));
        }
    }
    handover::sort_by_key(&mut all, |(port, hold, ..)| (*port, hold.place));
    let net = &NetNs::INITIAL;
    for (port, hold, local, left, socket) in all {
        let PortHold {
            // They are in this order.
            place: _,
            user,
            device,
            marks,
        } = *hold;
        let holder = Holder {
            hold: Hold {
                addr: local.ip(),
                device,
                uid: Some(user),
                v6: left.is_v6,
                v6only: marks.contains(HoldMarks::V6_ONLY),
                reuseaddr: marks.contains(HoldMarks::REUSE_ADDRESS),
                reuseport: marks.contains(HoldMarks::REUSE_PORT),
                listening: matches!(left.life, TcpLife::Listens(_)),
            },
            remote: None,
            socket: Arc::downgrade(socket),
        };
        let added = net.inet.tcp.add_as_before(port, holder);
        added.map_err(|_| Why::NoMemory)?;
        socket.state.lock().port = Some(Held::Own);
    }
    Ok(())
}

fn port_hold(place: u32, hold: &Hold) -> PortHold {
    let Hold {
        // The socket has these.
        addr: _,
        v6: _,
        listening: _,
        device,
        uid,
        v6only,
        reuseaddr,
        reuseport,
    } = *hold;
    let mut marks = HoldMarks::default();
    for (is_on, mark) in [
        (v6only, HoldMarks::V6_ONLY),
        (reuseaddr, HoldMarks::REUSE_ADDRESS),
        (reuseport, HoldMarks::REUSE_PORT),
    ] {
        if is_on {
            marks = marks.with(mark);
        }
    }
    PortHold {
        place,
        // Only a closed connection is nobody's.
        user: uid.unwrap_or(0),
        device,
        marks,
    }
}

impl Listen {
    /// Whether no connection waits for `accept` or is on the way there.
    fn is_alone(&self) -> bool {
        self.queue.is_empty() && self.half_open == 0
    }

    fn recorded(&self) -> Result<TcpListener, Errno> {
        let Self {
            backlog,
            queue,
            half_open,
            // It follows from the others.
            gate: _,
        } = self;
        if !queue.is_empty() || *half_open != 0 {
            return Err(Errno::EAGAIN);
        }
        let backlog = u32::try_from(*backlog).unwrap_or(u32::MAX);
        Ok(TcpListener { backlog })
    }
}

impl Options {
    fn recorded(&self) -> TcpOptions {
        let Self {
            // They have a section of their own.
            common: _,
            nodelay,
            cork,
            keep_idle,
            keep_interval,
            keep_count,
            defer_accept,
            syn_count,
            max_segment,
            user_timeout,
            fastopen,
            linger2,
            window_clamp,
            quickack,
            notsent_lowat,
            arrived_tos,
        } = *self;
        TcpOptions {
            has_no_delay: nodelay,
            is_corked: cork,
            has_quick_ack: quickack,
            keep_times: [keep_idle, keep_interval]
                .map(|time| time.map(|seconds| u64::from(seconds.get()) * SECOND)),
            keep_count,
            defer_accept,
            syn_count: syn_count.into(),
            max_segment,
            user_timeout,
            fast_open: fastopen,
            linger2,
            window_clamp,
            unsent_low_water: notsent_lowat,
            arrived_type_of_service: arrived_tos,
        }
    }

    fn arrived(left: &TcpOptions, common: Common) -> Self {
        let TcpOptions {
            has_no_delay,
            is_corked,
            has_quick_ack,
            keep_times,
            keep_count,
            defer_accept,
            syn_count,
            max_segment,
            user_timeout,
            fast_open,
            linger2,
            window_clamp,
            unsent_low_water,
            arrived_type_of_service,
        } = *left;
        let seconds = |nanos| u16::try_from(nanos / SECOND).unwrap_or(u16::MAX);
        let [keep_idle, keep_interval] = keep_times.map(|time| NonZeroU16::new(seconds(time?)));
        Self {
            common,
            nodelay: has_no_delay,
            cork: is_corked,
            keep_idle,
            keep_interval,
            keep_count,
            defer_accept,
            syn_count: u8::try_from(syn_count).unwrap_or(u8::MAX),
            max_segment,
            user_timeout,
            fastopen: fast_open,
            linger2,
            window_clamp,
            quickack: has_quick_ack,
            notsent_lowat: unsent_low_water,
            arrived_tos: arrived_type_of_service,
        }
    }
}
