//! The tables of descriptors, the files behind them with their locks, and the
//! terminals, pipes and the like behind those.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::iter;

use abi::{Errno, OpenFlags};
use cred::Cred;
use handover::{
    parts::{
        self, Descriptor, Fifo, GroupOpening, Interests, Line, Master, NamespaceFile, Node,
        QueueFile, To, TunOpening, Unread, INITIAL,
    },
    Record, Why,
};
use vfs::{FdTable, OpenFile};

use super::{confine::Domains, shared::Shared, views::Views, UserNamespaces};
use crate::{
    block::{loop_device, BlockFile},
    epoll::{
        record::{in_order, Watched},
        Epoll,
    },
    eventfd::EventFd,
    exec::HOST_PERSONALITY,
    fs::{
        autofs, fuse, nfs, nfsd,
        nsfs::{self, NsFile},
        places::Places,
        written::{self, OfGroup, Written},
    },
    inet::{
        icmp::RawSocket,
        tcp::{self, TcpSocket},
        udp::UdpSocket,
    },
    inotify::Inotify,
    ipc::mqueue::{self, Queue},
    kexec::{
        memory::{boxed, bytes_of, join, list_of, make_room, push},
        programs::refused,
    },
    locks,
    log::kmsg::Kmsg,
    mm::user,
    namespace::{self, NetNs},
    native::queue::{self as native, record::Known},
    netdev::{netlink::NetlinkSocket, packet::PacketSocket, socket::LinkSocket, tun::TunFile},
    pidfd::{self, PidFd, Target},
    pipe::{
        self,
        record::{end_of, Ends},
        Pipe,
    },
    process::{survey, translator, Mm, Process},
    sched::reschedule_if_needed,
    sigio,
    signalfd::SignalFd,
    syscall::bpf,
    terminal::{job, pty::MasterFile, vt::record as consoles, Terminal, TerminalFile},
    timerfd::TimerFd,
    unix::{
        self,
        record::{Reached, Seen},
    },
    uring,
};

/// What the files lead to.
pub struct Behind {
    pub terminals: Shared<Terminal>,
    pipes: Shared<Pipe>,
    eventfds: Shared<EventFd>,
    timerfds: Shared<TimerFd>,
    tcp_sockets: Shared<TcpSocket>,
    udp_sockets: Shared<UdpSocket>,
    raw_sockets: Shared<RawSocket>,
    packet_sockets: Shared<PacketSocket>,
    netlink_sockets: Shared<NetlinkSocket>,
    tuns: Shared<TunFile>,
    epolls: Shared<Epoll>,
    native_queues: Shared<native::Queue>,
    pub io_rings: Shared<uring::Ring>,
    unix: Shared<unix::Socket>,
}

/// The files that are open in `tables`, on their way through a socket or kept
/// open by the mappings of `spaces`, by their requests of `io_submit`, by a
/// queue of connections, by an autofs, by a server of NFS, as the translator or
/// by a loop disk, and the UNIX sockets that they lead to.
pub fn of(
    tables: &Shared<FdTable>,
    spaces: &[Arc<Mm>],
) -> Result<(Shared<OpenFile>, Shared<unix::Socket>), Errno> {
    let all = tables.all();
    let (mut reached, mut seen) = (Reached::default(), Seen::default());
    for (_, file) in all.flat_map(|(_, table)| survey::open_files(table)) {
        reached.add(file, &mut seen)?;
    }
    for mm in spaces {
        for (_, context) in mm.aio.all()? {
            for waiting in context.waiting()? {
                reached.add(waiting.file, &mut seen)?;
            }
        }
    }
    drop(seen);
    let mut served = Vec::new();
    for queue in reached.files.iter().filter_map(|file| native_queue(file)) {
        queue.add_files(&mut served)?;
    }
    join(&mut served, nfsd::record::files()?)?;
    let mapped = user::leave::kept_open(spaces)?;
    let pipes = autofs::record::pipes()?;
    let all = reached.files.into_iter().chain(served);
    let all = all.chain(mapped).chain(pipes);
    let all = all.chain(translator()).chain(loop_device::record::files()?);
    let files = Shared::of(all)?;
    Ok((files, Shared::of(reached.sockets.into_iter())?))
}

/// Those of `file` that the record has: of who opened it, of who opened the
/// socket of netlink that it is, in whose name a server is asked for it, and of
/// who chose whom it signals.
pub fn credentials(file: &OpenFile) -> impl Iterator<Item = Arc<Cred>> {
    let opener = file.opener().cloned();
    let socket = file.ops_as::<NetlinkSocket>();
    let of_socket = socket.map(|socket| socket.opener().clone());
    let of_view = nfs::record::user(file);
    let openers = opener.into_iter().chain(of_socket).chain(of_view);
    openers.chain(sigio::record::chooser(file))
}

impl Behind {
    pub fn of(
        files: &Shared<OpenFile>,
        unix: Shared<unix::Socket>,
        processes: &[Arc<Process>],
    ) -> Result<Box<Self>, Errno> {
        let all = || files.all().map(|(_, file)| file);
        let on_terminals = all().filter_map(|file| {
            let on_terminal = file.ops_as::<TerminalFile>()?;
            Some(on_terminal.terminal().clone())
        });
        let of_masters = all().filter_map(|file| {
            let master = file.ops_as::<MasterFile>()?;
            Some(master.terminal().clone())
        });
        let of_processes = processes.iter().filter_map(|process| job::of(process));
        let native_queues = Shared::of(all().filter_map(|file| native_queue(file)))?;
        let mut served = Vec::new();
        for (_, queue) in native_queues.all() {
            queue.add_connections(&mut served)?;
        }
        join(&mut served, nfsd::record::sockets()?)?;
        boxed(Self {
            terminals: Shared::of(on_terminals.chain(of_masters).chain(of_processes))?,
            pipes: Shared::of(all().filter_map(|file| pipe::record::behind(file)))?,
            eventfds: Shared::of(all().filter_map(|file| file.ops_as()))?,
            timerfds: Shared::of(all().filter_map(|file| file.ops_as()))?,
            tcp_sockets: sockets(all().filter_map(|file| file.ops_as()).chain(served))?,
            udp_sockets: Shared::of(all().filter_map(|file| file.ops_as()))?,
            raw_sockets: Shared::of(all().filter_map(|file| file.ops_as()))?,
            packet_sockets: Shared::of(all().filter_map(|file| file.ops_as()))?,
            netlink_sockets: Shared::of(all().filter_map(|file| file.ops_as()))?,
            tuns: Shared::of(all().filter_map(|file| file.ops_as()))?,
            epolls: Shared::of(all().filter_map(|file| file.ops_as()))?,
            native_queues,
            io_rings: Shared::of(all().filter_map(|file| uring::record::of(file)))?,
            unix,
        })
    }

    pub fn unix_sockets(&self) -> &[Arc<unix::Socket>] {
        self.unix.list()
    }

    /// Those that a pidfd among `files` names, or a message in a socket.
    pub fn named(&self, files: &Shared<OpenFile>) -> Result<Vec<Target>, Errno> {
        let mut all = Vec::new();
        for (_, file) in files.all() {
            if let Some(pidfd) = file.ops_as::<PidFd>() {
                push(&mut all, pidfd.target().clone())?;
            }
        }
        let sockets = self.unix.all().map(|(_, socket)| socket);
        let mut senders = unix::record::senders(sockets)?;
        for (_, socket) in self.netlink_sockets.all() {
            socket.senders(&mut senders)?;
        }
        make_room(&mut all, senders.len())?;
        all.extend(senders.into_iter().map(Target::from));
        Ok(all)
    }

    /// Adds all to `record`, which `files` lead to. Each kind has a function that
    /// is never inlined, as recording a socket needs much of the stack.
    fn add(
        &self,
        numbers: &Numbers<'_>,
        places: &mut Places<'_>,
        record: &mut Record,
    ) -> Result<(), Errno> {
        let Numbers {
            files,
            credentials,
            domains,
            processes,
            views,
            ..
        } = *numbers;
        self.add_terminals(places, record)?;
        self.add_pipes(files, record)?;
        for (number, eventfd) in self.eventfds.all() {
            push(&mut record.eventfds, eventfd.recorded(number))?;
        }
        for (number, timerfd) in self.timerfds.all() {
            push(&mut record.timerfds, timerfd.recorded(number))?;
        }
        self.add_tcp(views, record)?;
        self.add_udp(views, record)?;
        self.add_others(credentials, views, record)?;
        for (number, epoll) in self.epolls.all() {
            push(&mut record.epolls, epoll.recorded(number))?;
            add_interests(number, epoll, files, processes, &mut record.interests)?;
        }
        self.add_native_queues(files, processes, record)?;
        let numbers = nfsd::record::Numbers {
            files,
            sockets: &self.tcp_sockets,
        };
        let first = (INITIAL, &NetNs::INITIAL);
        nfsd::record::leave(iter::once(first).chain(views.nets()), &numbers, record)?;
        unix::record::add(
            &unix::record::Numbers::of(files, &self.unix, domains, views)?,
            places,
            record,
        )?;
        record.sort_waiting();
        Ok(())
    }

    #[inline(never)]
    fn add_terminals(&self, places: &mut Places<'_>, record: &mut Record) -> Result<(), Errno> {
        for (number, terminal) in self.terminals.all() {
            push(&mut record.terminals, terminal.recorded(number)?)?;
            if terminal.is_virtual() {
                consoles::leave_screen(terminal, number, record)?;
            }
            let Some(own) = terminal.number() else {
                continue;
            };
            let filesystem = places.number_of_made(&(own.instance().clone() as _))?;
            if let Some(recorded) = terminal.recorded_with_master(number, filesystem) {
                push(&mut record.pseudo_terminals, recorded?)?;
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn add_pipes(&self, files: &Shared<OpenFile>, record: &mut Record) -> Result<(), Errno> {
        let mut ends = list_of(self.pipes.len())?;
        ends.resize(self.pipes.len(), Ends::default());
        for (_, file) in files.all() {
            if let Some(pipe) = pipe::record::behind(file) {
                ends[self.pipes.number_of(&pipe)? as usize - 1].add(file);
            }
        }
        for ((number, pipe), ends) in self.pipes.all().zip(ends) {
            let recorded = pipe.recorded(number, ends, &mut record.waiting)?;
            push(&mut record.pipes, recorded)?;
        }
        Ok(())
    }

    /// Adds the TCP sockets and the connections without one.
    #[inline(never)]
    fn add_tcp(&self, views: &Views, record: &mut Record) -> Result<(), Errno> {
        let mut places_at = PlacesAt(Vec::new());
        for (number, socket) in self.tcp_sockets.all() {
            let net = views.number_of_net(&socket.net)?;
            let places = places_at.get(net, || socket.net.inet.tcp.places())?;
            socket.record(number, net, places, &self.tcp_sockets, record)?;
            reschedule_if_needed();
        }
        let first = (INITIAL, &NetNs::INITIAL);
        for (number, net) in iter::once(first).chain(views.nets()) {
            let closed = net.inet.connections.recorded_closed(number)?;
            join(&mut record.tcp_closed, closed)?;
        }
        Ok(())
    }

    #[inline(never)]
    fn add_udp(&self, views: &Views, record: &mut Record) -> Result<(), Errno> {
        let mut places_at = PlacesAt(Vec::new());
        for (number, socket) in self.udp_sockets.all() {
            let net = views.number_of_net(&socket.net)?;
            let places = places_at.get(net, || socket.net.inet.udp.places())?;
            socket.record(number, net, places, record)?;
            reschedule_if_needed();
        }
        Ok(())
    }

    /// Adds the sockets of other protocols, and the tunnels.
    #[inline(never)]
    fn add_others(
        &self,
        credentials: &Shared<Cred>,
        views: &Views,
        record: &mut Record,
    ) -> Result<(), Errno> {
        let mut places_at = PlacesAt(Vec::new());
        for (number, socket) in self.raw_sockets.all() {
            let net = views.number_of_net(&socket.net)?;
            let places = places_at.get(net, || socket.net.inet.ping.places())?;
            socket.record(number, net, places, record)?;
            reschedule_if_needed();
        }
        for (number, socket) in self.packet_sockets.all() {
            let net = views.number_of_net(socket.net())?;
            socket.record(number, net, record)?;
            reschedule_if_needed();
        }
        for (number, socket) in self.netlink_sockets.all() {
            let net = views.number_of_net(socket.net())?;
            let opener = credentials.number_of(socket.opener())?;
            socket.record(number, net, opener, record)?;
            reschedule_if_needed();
        }
        for (number, tun) in self.tuns.all() {
            tun.record(number, |net| views.number_of_net(net), record)?;
            reschedule_if_needed();
        }
        Ok(())
    }

    /// Adds the queues of connections, once the sockets are in `record`.
    #[inline(never)]
    fn add_native_queues(
        &self,
        files: &Shared<OpenFile>,
        processes: &[Arc<Process>],
        record: &mut Record,
    ) -> Result<(), Errno> {
        let known = Known {
            files,
            sockets: &self.tcp_sockets,
            processes,
        };
        for (number, queue) in self.native_queues.all() {
            queue.record(number, &known, record)?;
        }
        let served = self.tcp_sockets.all().filter(|(_, own)| own.is_served());
        if served.count() != record.served_connections().count() {
            return Err(refused(
                &"a queue of connections that no descriptor leads to",
            ));
        }
        Ok(())
    }
}

/// The places of all sockets at the ports of each network namespace that has
/// some, by the numbers of these.
struct PlacesAt<T>(Vec<(u32, T)>);

impl<T> PlacesAt<T> {
    /// Those in the namespace `net`, which `find` finds the first time.
    fn get(&mut self, net: u32, find: impl FnOnce() -> Result<T, Errno>) -> Result<&T, Errno> {
        let at = match self.0.binary_search_by_key(&net, |(own, _)| *own) {
            Ok(at) => at,
            Err(at) => {
                make_room(&mut self.0, 1)?;
                self.0.insert(at, (net, find()?));
                at
            }
        };
        Ok(&self.0[at].1)
    }
}

/// Adds what the epoll with this `number` watches, which is in `files`.
fn add_interests(
    number: u32,
    epoll: &Epoll,
    files: &Shared<OpenFile>,
    processes: &[Arc<Process>],
    sections: &mut Vec<Interests>,
) -> Result<(), Errno> {
    let known = |file: &Arc<OpenFile>| {
        let number = files.number_of(file);
        number.map_err(|_| refused(&"an epoll watches a file that no descriptor leads to"))
    };
    // A signalfd calls for the signals of whoever added it.
    let signals_of = |watched: &Watched| {
        let mut processes = processes
            .iter()
            .filter(|_| watched.file.is_ops::<SignalFd>());
        let whose = processes.find(|process| watched.hears(process.signal_head()));
        whose.map_or(0, |process| process.pid())
    };
    let all = in_order(epoll.watched()?, known, signals_of)?;
    for some in all.chunks(Interests::MOST) {
        let mut interests = list_of(some.len())?;
        interests.extend_from_slice(some);
        let section = Interests {
            epoll: number,
            interests,
        };
        push(sections, section)?;
    }
    Ok(())
}

/// The queue that `file` leads to, if it is one of Epitaph's own calls.
fn native_queue(file: &OpenFile) -> Option<Arc<native::Queue>> {
    file.ops_as()
}

/// The sockets of TCP that go on: those `of_programs`, all that have a
/// connection, and those in the queues of one that listens, whose connection
/// may be over.
fn sockets(of_programs: impl Iterator<Item = Arc<TcpSocket>>) -> Result<Shared<TcpSocket>, Errno> {
    let mut open = Vec::new();
    for net in namespace::net::all()? {
        join(&mut open, net.inet.connections.open()?)?;
    }
    let all = Shared::of(of_programs.chain(open))?;
    let mut queued = Vec::new();
    for (_, socket) in all.all() {
        for child in socket.accept_queue()? {
            push(&mut queued, child)?;
        }
    }
    match queued.is_empty() {
        true => Ok(all),
        false => Shared::of(all.into_all().into_iter().chain(queued)),
    }
}

impl tcp::record::Numbers for Shared<TcpSocket> {
    fn number_of(&self, socket: &Arc<TcpSocket>) -> Result<u32, Errno> {
        Shared::number_of(self, socket)
    }
}

/// What open files name, and what names them.
pub struct Numbers<'a> {
    pub files: &'a Shared<OpenFile>,
    pub tables: &'a Shared<FdTable>,
    pub behind: &'a Behind,
    pub credentials: &'a Shared<Cred>,
    pub domains: &'a Domains,
    pub processes: &'a [Arc<Process>],
    pub views: &'a Views,
    /// Whom files name by a serial number.
    pub named: &'a [Target],
    /// Those of `mq_open`.
    pub queues: &'a mqueue::record::Numbers,
}

impl Numbers<'_> {
    /// Adds the files to `record`, with their tables, terminals and locks. The
    /// user namespaces that they lead to join the `users`.
    pub fn add(
        &self,
        places: &mut Places<'_>,
        users: &mut UserNamespaces,
        record: &mut Record,
    ) -> Result<(), Errno> {
        let behind = self.behind;
        behind.add(self, places, record)?;
        let number_of = |pids: &_| self.views.number_of_pids(pids);
        record.gone = pidfd::record::gone(self.named, number_of)?;
        for (number, file) in self.files.all() {
            let recorded = self.recorded(file, number, places, users, record)?;
            push(&mut record.files, recorded)?;
        }
        for (number, table) in self.tables.all() {
            let mut descriptors = Vec::new();
            for (descriptor, file) in survey::open_files(table) {
                let descriptor = Descriptor {
                    number: descriptor as u32,
                    is_closed_by_exec: table.cloexec(descriptor)?,
                    file: self.files.number_of(&file)?,
                };
                push(&mut descriptors, descriptor)?;
            }
            let table = parts::Descriptors {
                number,
                descriptors,
            };
            push(&mut record.descriptors, table)?;
        }
        nfs::record::leave_open(self.files, self.tables, self.credentials, places, record)?;
        fuse::record::leave_open(self.files, self.tables, users, number_of, record)?;
        locks::record::leave(self.files, self.tables, record)
    }

    fn recorded(
        &self,
        file: &OpenFile,
        number: u32,
        places: &mut Places<'_>,
        users: &mut UserNamespaces,
        record: &mut Record,
    ) -> Result<parts::File, Errno> {
        let place = |places: &mut Places<'_>| {
            let path = file.path();
            places.place(path.ok_or_else(|| refused(&"a file without a place"))?)
        };
        let to = if let Some(on_terminal) = file.ops_as::<TerminalFile>() {
            To::Line(Line {
                node: self.node(file, place(places)?)?,
                terminal: self.behind.terminals.number_of(on_terminal.terminal())?,
                outlives_hangup: on_terminal.outlives_hangup(),
                is_hung_up: on_terminal.hung_up(),
            })
        } else if let Some(master) = file.ops_as::<MasterFile>() {
            To::Master(Master {
                node: self.node(file, place(places)?)?,
                terminal: self.behind.terminals.number_of(master.terminal())?,
            })
        } else if let Some(tun) = file.ops_as::<TunFile>() {
            To::Tun(TunOpening {
                node: self.node(file, place(places)?)?,
                queue: self.behind.tuns.number_of(&tun)?,
            })
        } else if let Some(queue) = file.ops_as::<Queue>() {
            To::Queue(QueueFile {
                node: self.node(file, place(places)?)?,
                queue: self.queues.number_of(&queue)?,
            })
        } else if let Some(own) = file.ops_as::<NsFile>() {
            To::Namespace(NamespaceFile {
                kind: own.namespace().flag(),
                namespace: self.views.number_in_file(own.namespace(), users)?,
                opener: self.opener(file)?,
                place: match file.path() {
                    Some(path) if nsfs::mount_id() != Some(path.mount_id()) => Some(place(places)?),
                    _ => None,
                },
            })
        } else if file.path().is_some() {
            let node = self.node(file, place(places)?)?;
            match written::of(file) {
                Some(opened) => {
                    To::Written(leave_written(&*opened, number, node, self.views, record)?)
                }
                None if pipe::is_pipe(file) => {
                    let pipe = pipe::record::behind(file).ok_or(Errno::EAGAIN)?;
                    let end = end_of(file, self.behind.pipes.number_of(&pipe)?);
                    To::Fifo(Fifo {
                        node,
                        end: end.ok_or(Errno::EAGAIN)?,
                    })
                }
                None => {
                    let disk = file.ops_as::<BlockFile>();
                    if let Some(why) = disk.and_then(|disk| disk.why_not_left()) {
                        return Err(refused(&why));
                    }
                    if let Some(reader) = file.ops_as::<Kmsg>() {
                        push(&mut record.log_readers, reader.recorded(number))?;
                    }
                    To::Node(node)
                }
            }
        } else if let Some(pipe) = pipe::record::behind(file) {
            let end = end_of(file, self.behind.pipes.number_of(&pipe)?);
            To::Pipe(end.ok_or(Errno::EAGAIN)?)
        } else if let Some(eventfd) = file.ops_as::<EventFd>() {
            To::EventFd(self.behind.eventfds.number_of(&eventfd)?)
        } else if let Some(timerfd) = file.ops_as::<TimerFd>() {
            To::TimerFd(self.behind.timerfds.number_of(&timerfd)?)
        } else if let Some(signals) = file.ops_as::<SignalFd>() {
            To::Signals(signals.mask())
        } else if let Some(socket) = file.ops_as::<TcpSocket>() {
            To::TcpSocket(self.behind.tcp_sockets.number_of(&socket)?)
        } else if let Some(socket) = file.ops_as::<UdpSocket>() {
            To::UdpSocket(self.behind.udp_sockets.number_of(&socket)?)
        } else if let Some(socket) = file.ops_as::<RawSocket>() {
            To::RawSocket(self.behind.raw_sockets.number_of(&socket)?)
        } else if let Some(socket) = file.ops_as::<PacketSocket>() {
            To::PacketSocket(self.behind.packet_sockets.number_of(&socket)?)
        } else if let Some(socket) = file.ops_as::<NetlinkSocket>() {
            To::NetlinkSocket(self.behind.netlink_sockets.number_of(&socket)?)
        } else if let Some(epoll) = file.ops_as::<Epoll>() {
            To::Epoll(self.behind.epolls.number_of(&epoll)?)
        } else if let Some(queue) = native_queue(file) {
            To::NativeQueue(self.behind.native_queues.number_of(&queue)?)
        } else if let Some(ring) = uring::record::of(file) {
            To::IoRing(self.behind.io_rings.number_of(&ring)?)
        } else if let Some(pidfd) = file.ops_as::<PidFd>() {
            To::PidFd(pidfd.serial())
        } else if let Some(socket) = file.ops_as::<unix::Socket>() {
            To::Unix(self.behind.unix.number_of(&socket)?)
        } else if let Some(inotify) = file.ops_as::<Inotify>() {
            To::Watcher(inotify.recorded(number, places, record)?)
        } else if let Some(to) = bpf::record::behind(file) {
            to
        } else {
            return Err(refused(&"a file of a kind that has no place in a record"));
        };
        let number_of = |cred: &Arc<Cred>| self.credentials.number_of(cred);
        let mut flags = file.flags();
        if file
            .ops_as::<BlockFile>()
            .is_some_and(|disk| disk.is_exclusive())
        {
            flags |= OpenFlags::O_EXCL;
        }
        Ok(parts::File {
            number,
            flags: flags.encode(HOST_PERSONALITY),
            notice: sigio::record::recorded(file, number_of)?,
            to,
        })
    }

    /// 0 if nobody did.
    fn opener(&self, file: &OpenFile) -> Result<u32, Errno> {
        let number = file.opener().map(|cred| self.credentials.number_of(cred));
        Ok(number.transpose()?.unwrap_or(0))
    }

    fn node(&self, file: &OpenFile, place: parts::Place) -> Result<Node, Errno> {
        let node = file.recorded(place, self.opener(file)?);
        node.map_err(|why| match why {
            Why::NoMemory => Errno::ENOMEM,
            why => refused(&why),
        })
    }
}

/// The opening of a file that the kernel writes, which is `node` and has the
/// number `file`. What it was about to read goes to `record`.
fn leave_written(
    opened: &dyn Written,
    file: u32,
    node: Node,
    views: &Views,
    record: &mut Record,
) -> Result<parts::Written, Errno> {
    if let Some(why) = opened.why_not_left() {
        return Err(refused(&format_args!("a file {why}")));
    }
    let left = opened.leave()?;
    for text in left.reading.unread.chunks(Unread::MOST) {
        let text = bytes_of(text)?;
        push(&mut record.unread, Unread { file, text })?;
    }
    if let Some(of_group) = left.of_group {
        let OfGroup {
            opener,
            peak,
            trigger,
            takes_none,
        } = of_group;
        let namespace = opener.map_or(Ok(parts::INITIAL), |own| views.number_of_groups(&own))?;
        let opening = GroupOpening {
            file,
            namespace,
            peak,
            trigger,
            takes_none,
        };
        push(&mut record.group_openings, opening)?;
    }
    let net = left
        .net
        .map_or(Ok(INITIAL), |net| views.number_of_net(&net))?;
    Ok(parts::Written {
        node,
        net,
        end: left.reading.end,
        is_over: left.reading.is_over,
        has_news: left.has_news,
        memory: left.memory,
    })
}
