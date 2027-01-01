//! The tables of descriptors, the files behind them, and the terminals, pipes
//! and the like behind those.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};

use abi::{Errno, OpenFlags};
use cred::Cred;
use handover::{
    parts::{
        self, Fifo, FuseLockOwners, GroupOpening, Handle, Handles, IoRing, Line, LogReader,
        LoopDisk, Master, Messages, NativeQueue, NfsLocks, NfsServer, Node, PollRequest,
        PosixQueue, QueueFile, Requests, Serves, To, TunOpening, TunQueue, UnixSocket, WatchedFile,
        Written,
    },
    section::Section,
    Error, Record, Why,
};
use vfs::{AccessMode, Dev, FdTable, FileOps, FileType, OpenFile, PollHead};

use super::{confine::Domains, of, views::Views, wrong, Made, Numbered};
use crate::{
    aio,
    block::{self, loop_device, BlockFile},
    dev,
    epoll::Epoll,
    eventfd::EventFd,
    exec::HOST_PERSONALITY,
    fs::{
        self, nfsd, nsfs, overlays, places,
        written::{self, Arriving},
    },
    inet::{
        icmp::{self, RawSocket},
        tcp::{self, TcpSocket},
        udp::{self, UdpSocket},
    },
    inotify::Inotify,
    kexec::memory::{make_room, push},
    locks,
    log::kmsg::Kmsg,
    mm::user::arrive::Objects,
    native::{
        queue::{
            record::{connection_again, datagrams_again},
            Queue,
        },
        served::What,
    },
    netdev::{
        netlink::NetlinkSocket,
        packet::{self, PacketSocket},
        tun::{self, TunFile},
    },
    pidfd::record::Targets,
    pipe::Pipe,
    poll::Head,
    process::{limits::RLIMIT_NOFILE, set_translator, Pid, Process},
    sched::{reschedule_if_needed, Task},
    sigio,
    signalfd::SignalFd,
    syscall::{aio::Poll, bpf},
    terminal::{console, pty::MasterFile, vt, Terminal, TerminalFile},
    timerfd::TimerFd,
    unix,
    uring::Ring,
};

/// The terminals of a record.
pub struct Terminals(Numbered<Arc<Terminal>>);

impl Terminals {
    /// This kernel finds the lines out of the machine anew. The record has the
    /// device number of each. Those with a master are `among` what came along.
    pub fn of(record: &Record, among: &mut places::Arrived) -> Made<Terminals> {
        let line = |left: &parts::Terminal| {
            let terminal = match left.is_pseudo() {
                true => among.take_terminal(left.number),
                false => match left.console() {
                    Some(number) => vt::get(number).ok(),
                    None => console::line(Dev::decode(left.device)),
                },
            };
            terminal.ok_or(wrong("a line that is not there"))
        };
        Numbered::of(&record.terminals, |left| left.number, line).map(Terminals)
    }

    pub fn get(&self, number: u32) -> Made<Arc<Terminal>> {
        self.0.get(number)
    }

    /// Gives each the state that it had.
    pub fn go_on(&self, record: &Record) -> Made<()> {
        for ((_, terminal), left) in self.0 .0.iter().zip(&record.terminals) {
            terminal.go_on_as(left).map_err(wrong)?;
        }
        for left in &record.pseudo_terminals {
            let terminal = self.get(left.terminal)?;
            terminal.go_on_with_master(left).map_err(wrong)?;
        }
        Ok(())
    }
}

/// The open files that programs have mapped. Their memory needs them before
/// anybody finds the processes that they may signal.
pub struct Mapped(BTreeMap<u32, Arc<OpenFile>>);

impl Mapped {
    pub fn of(
        record: &Record,
        credentials: &Numbered<Arc<Cred>>,
        among: &mut places::Arrived,
    ) -> Made<Self> {
        let mut all = BTreeMap::new();
        for mapped in &record.mapped_files {
            if all.contains_key(&mapped.file) {
                continue;
            }
            let at = record
                .files
                .binary_search_by_key(&mapped.file, |file| file.number);
            let file = &record.files[at.map_err(|_| wrong("a file that is not there"))?];
            let To::Node(node) = &file.to else {
                return Err(wrong("a file without a place"));
            };
            let own = (mapped.file, node);
            let opened = at_place(own, flags_of(file), credentials, among)?;
            all.insert(mapped.file, opened);
        }
        Ok(Self(all))
    }

    pub fn get(&self, number: u32) -> Option<Arc<OpenFile>> {
        self.0.get(&number).cloned()
    }
}

/// What of a record its open files need.
pub struct Needs<'a> {
    pub record: &'a Record,
    pub terminals: &'a Terminals,
    pub behind: &'a Behind,
    pub targets: &'a Targets,
    /// In the order of their ids.
    pub processes: &'a [Arc<Process>],
    pub credentials: &'a Numbered<Arc<Cred>>,
    /// Those of `record`, still without a file.
    pub tables: &'a Numbered<Arc<FdTable>>,
    pub views: &'a Views,
    /// Those that are open already.
    pub mapped: &'a Mapped,
    /// In any order.
    pub threads: &'a [Arc<Task>],
    pub contexts: &'a aio::record::Arrived,
}

impl Needs<'_> {
    /// Opens the files, each at its place `among` those that came along, and
    /// gives the tables theirs. Everybody finds the processes and threads by
    /// now, which a file may be about or signal. Returns the requests of
    /// `io_submit` that are to wait for some of them.
    pub fn open(&self, among: &mut places::Arrived) -> Result<Vec<Arc<Poll>>, Error> {
        let record = self.record;
        let net = |number| self.views.net(number);
        nfsd::record::arrive(record, net).map_err(of(NfsServer::NAME))?;
        let files = Numbered::of(
            &record.files,
            |left| left.number,
            |left| self.opened(left, among),
        );
        let files = files.map_err(of("file"))?;
        self.tell_of_losses(&files).map_err(of("file"))?;
        let on_loops = loop_device::record::open(
            record,
            |number| files.get(number),
            |place| among.path(place),
        );
        on_loops.map_err(of(LoopDisk::NAME))?;
        // Before an epoll asks whether there is something to read.
        for left in &record.log_readers {
            let file = files.get(left.file).map_err(of(LogReader::NAME))?;
            let reader = file.ops_as::<Kmsg>().ok_or(wrong("a file without the log"));
            reader
                .and_then(|reader| reader.go_on_at(left))
                .map_err(of(LogReader::NAME))?;
        }
        for left in &record.group_openings {
            files
                .get(left.file)
                .and_then(|file| written::go_on_with(&file, left, record))
                .map_err(of(GroupOpening::NAME))?;
        }
        for left in &record.unix_sockets {
            if let Some(place) = &left.bound {
                let socket = self.behind.unix.get(left.number);
                let done = socket.and_then(|socket| socket.go_on_at(among.path(place)?));
                done.map_err(of(UnixSocket::NAME))?;
            }
        }
        let socket = |number| self.behind.unix.get(number);
        let file = |number| files.get(number);
        let filled = unix::record::fill(record, socket, file, self.targets);
        filled.map_err(of(Messages::NAME))?;
        for left in &record.descriptors {
            let table = self.tables.get(left.number);
            table
                .and_then(|table| fill(&table, left, &files))
                .map_err(of("descriptors"))?;
        }
        self.find_submitters().map_err(of(IoRing::NAME))?;
        self.watch(&files).map_err(of("interests"))?;
        self.serve(&files).map_err(of(Handles::NAME))?;
        for thread in &record.threads {
            let process = record
                .processes
                .binary_search_by_key(&thread.process, |process| process.pid);
            let process = process.map_err(|_| of("thread")(wrong("no such process")))?;
            let table = self.tables.get(thread.descriptors).map_err(of("thread"))?;
            set_limit(&table, &record.processes[process]);
        }
        for left in &record.locks {
            let table = match left.descriptors {
                0 => Ok(None),
                number => self.tables.get(number).map(Some),
            };
            let lock = |table: Option<Arc<FdTable>>| {
                locks::record::go_on(left, &files.get(left.file)?, table.as_ref())
            };
            table.and_then(lock).map_err(of("locks"))?;
        }
        let things = nfsd::record::Things {
            net,
            file,
            socket: |number| self.behind.tcp_sockets.get(number),
        };
        nfsd::record::go_on_with_clients(record, &things).map_err(of(NfsServer::NAME))?;
        let of_servers = among
            .served()
            .go_on_with_locks(record, file, |number| self.tables.get(number));
        of_servers.map_err(of(NfsLocks::NAME))?;
        let of_programs = among
            .of_programs()
            .go_on_with_locks(record, file, |number| self.tables.get(number));
        of_programs.map_err(of(FuseLockOwners::NAME))?;
        for left in &record.posix_queues {
            self.tell(left, among).map_err(of(PosixQueue::NAME))?;
        }
        for left in &record.watches {
            watcher(&files, left.file)
                .and_then(|watcher| watcher.take_watches(left, &*among))
                .map_err(of("watches"))?;
        }
        for left in &record.heard {
            watcher(&files, left.file)
                .and_then(|watcher| watcher.take_events(left))
                .map_err(of("events of watches"))?;
        }
        for left in &record.autofs {
            among
                .go_on_with_daemon(left, |number| files.get(number))
                .map_err(of("autofs"))?;
        }
        if record.machine.translator != 0 {
            let file = files
                .get(record.machine.translator)
                .map_err(of("machine"))?;
            let set = set_translator(Some(file));
            set.map_err(|_| of("machine")(wrong("a translator that cannot run")))?;
        }
        // Once all are open, or that would break them.
        for left in &record.leases {
            let file = files.get(left.file);
            file.and_then(|file| locks::record::go_on_with_lease(left, &file))
                .map_err(of("lease"))?;
        }
        self.polls(&files).map_err(of(Requests::NAME))
    }

    /// Has the rings of `io_uring` know who alone may submit to them.
    fn find_submitters(&self) -> Made<()> {
        let left = || self.record.io_rings.iter().filter(|left| left.issuer != 0);
        if left().next().is_none() {
            return Ok(());
        }
        let threads = self.threads_by_id();
        for left in left() {
            let thread = threads.get(&left.issuer).ok_or(wrong("no such thread"))?;
            let ring = self.behind.io_rings.get(left.number)?;
            ring.is_submitted_to_by(thread);
        }
        Ok(())
    }

    fn threads_by_id(&self) -> BTreeMap<Pid, &Arc<Task>> {
        let threads = self.threads.iter();
        let threads = threads.filter_map(|task| Some((task.user()?.tid(), task)));
        threads.collect()
    }

    /// The requests that wait for `files`, each in its context.
    fn polls(&self, files: &Numbered<Arc<OpenFile>>) -> Made<Vec<Arc<Poll>>> {
        let mut polls = Vec::new();
        let left = || {
            let all = self.record.requests.iter();
            all.flat_map(|own| own.polls.iter().map(|poll| (own.ring, poll)))
        };
        if left().next().is_none() {
            return Ok(polls);
        }
        let threads = self.threads_by_id();
        for (ring, left) in left() {
            // Without `..`, as whoever adds a field has to see to it here.
            let PollRequest {
                block,
                data,
                file,
                events,
                eventfd,
                thread,
            } = *left;
            let context = self.contexts.get(&ring).ok_or(wrong("no such ring"))?;
            let file = files.get(file)?;
            let owner = threads.get(&thread).map(|&task| task.clone());
            let submitter = owner.as_ref().and_then(|task| task.user());
            let head: Option<Arc<dyn PollHead>> = match submitter {
                Some(thread) if file.is_ops::<SignalFd>() => {
                    Some(thread.process().signal_head().clone())
                }
                _ => file.poll_head(),
            };
            let waiting = aio::record::Waiting {
                file,
                block,
                data,
                events,
                signal: match eventfd {
                    0 => None,
                    number => Some(self.behind.eventfds.get(number)?),
                },
                owner,
            };
            let head = head.ok_or(wrong("a file that nobody can wait for"))?;
            let poll = Poll::arrived(context, waiting, head);
            push(&mut polls, poll.ok_or(wrong("a context that is gone"))?)
                .map_err(|_| Why::NoMemory)?;
        }
        Ok(polls)
    }

    /// Has the queue that the last kernel `left` tell its process of messages, until
    /// that closes a file of it.
    fn tell(&self, left: &PosixQueue, among: &places::Arrived) -> Made<()> {
        let Some(told) = &left.told else {
            return Ok(());
        };
        let of_process = |process: &Arc<Process>| process.pid();
        let at = self
            .processes
            .binary_search_by_key(&told.process, of_process);
        let process = &self.processes[at.map_err(|_| wrong("no such process"))?];
        among.queue(left.number)?.go_on_telling(told, process);
        let threads = self.record.threads.iter();
        for thread in threads.filter(|thread| thread.process == told.process) {
            let table = self.tables.get(thread.descriptors)?;
            fs::watch_closes(&table);
        }
        Ok(())
    }

    /// Has the epolls watch those of `files` that they did, another epoll among
    /// them, and the signals of processes.
    fn watch(&self, files: &Numbered<Arc<OpenFile>>) -> Made<()> {
        for parts::Interests { epoll, interests } in &self.record.interests {
            let epoll = self.behind.epolls.get(*epoll)?;
            for left in interests {
                let file = files.get(left.file)?;
                let head = self.head_of(&file, left.signals_of)?;
                epoll.go_on_with(left, &file, head)?;
                reschedule_if_needed();
            }
        }
        Ok(())
    }

    /// Has the queues of programs serve what they did, some of it by
    /// `files`, and say what their programs have yet to hear.
    fn serve(&self, files: &Numbered<Arc<OpenFile>>) -> Made<()> {
        let queues = &self.behind.native_queues;
        for left in &self.record.handles {
            let queue = queues.get(left.queue)?;
            for Handle { uses, serves } in &left.handles {
                let what = serves.as_ref().map(|serves| self.served(serves, files));
                queue.go_on_with(*uses, what.transpose()?)?;
                reschedule_if_needed();
            }
        }
        for left in &self.record.queue_events {
            queues.get(left.queue)?.go_on_to_say(&left.events);
        }
        queues.0.iter().for_each(|(_, queue)| queue.go_on());
        Ok(())
    }

    fn served(&self, left: &Serves, files: &Numbered<Arc<OpenFile>>) -> Made<What> {
        Ok(match left {
            Serves::Connection(left) => {
                let file = match left.file {
                    0 => None,
                    number => Some(files.get(number)?),
                };
                let socket = self.behind.tcp_sockets.get(left.socket)?;
                What::Connection(connection_again(left, socket, file)?)
            }
            Serves::Listener(file) => {
                let file = files.get(*file)?;
                What::Listener {
                    socket: file.ops_as().ok_or(wrong("a listener that is no socket"))?,
                    _file: file,
                }
            }
            Serves::Datagrams(left) => {
                What::Datagrams(datagrams_again(left, files.get(left.file)?)?)
            }
            Serves::Watched(WatchedFile { file: 0, .. }) => What::Watched {
                file: Weak::new(),
                head: Arc::new(Head::new()),
            },
            Serves::Watched(WatchedFile { file, signals_of }) => {
                let file = files.get(*file)?;
                What::Watched {
                    head: self.head_of(&file, *signals_of)?,
                    file: Arc::downgrade(&file),
                }
            }
        })
    }

    /// What calls once `file` is ready, which is for the signals of process
    /// `signals_of` if it is a signalfd.
    fn head_of(&self, file: &OpenFile, signals_of: Pid) -> Made<Arc<dyn PollHead>> {
        match file.is_ops::<SignalFd>() {
            true => Ok(self.signals_of(signals_of)),
            false => (file.poll_head()).ok_or(wrong("a file that nobody can wait for")),
        }
    }

    /// What calls for the signals of process `pid`, or never if that is gone.
    fn signals_of(&self, pid: Pid) -> Arc<dyn PollHead> {
        let processes = self.processes;
        match processes.binary_search_by_key(&pid, |process| process.pid()) {
            Ok(at) => processes[at].signal_head().clone(),
            Err(_) => Arc::new(Head::new()),
        }
    }

    /// Has each of `files` hear of the lost data that it would have heard of.
    fn tell_of_losses(&self, files: &Numbered<Arc<OpenFile>>) -> Made<()> {
        let nodes = || {
            let all = files.0.iter().zip(&self.record.files);
            all.filter_map(|((_, file), left)| Some((file, node_of(&left.to)?)))
        };
        for (file, node) in nodes() {
            file.lose(node).map_err(|_| wrong(NO_ERROR))?;
        }
        nodes().for_each(|(file, node)| file.hear(node));
        Ok(())
    }

    fn opened(&self, left: &parts::File, among: &mut places::Arrived) -> Made<Arc<OpenFile>> {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::File {
            number,
            flags: all_flags,
            notice,
            to,
        } = left;
        let all_flags = OpenFlags::decode(HOST_PERSONALITY, *all_flags);
        let flags = flags_of(left);
        let file = match to {
            To::Line(line) => self.on_line(line, flags, among),
            To::Master(Master { node, terminal }) => {
                let master = MasterFile::arrived(self.terminals.get(*terminal)?);
                self.on_device(node, Arc::new(master), flags, among)
            }
            To::Queue(QueueFile { node, queue }) => {
                let queue = among.queue(*queue)?;
                let path = among.path(&node.place)?;
                let path = match queue.is_unlinked() {
                    true => path.unlinked_as(queue.clone()),
                    false => path,
                };
                let opener = opener(node, self.credentials)?;
                opened(OpenFile::go_on(path, Some(queue), flags, opener, node))
            }
            To::Node(node) => match (self.mapped.get(*number), self.tree_of(*number)) {
                (Some(file), _) => Ok(file),
                (None, None) => at_place((*number, node), flags, self.credentials, among),
                (None, Some(tree)) => {
                    let tree = among.with_number(tree)?;
                    let path = among.path(&node.place)?;
                    let opener = opener(node, self.credentials)?;
                    let file = OpenFile::go_on(path, None, flags, opener, node);
                    opened(file.and_then(|file| file.with_tree(tree)))
                }
            },
            To::Written(written) => self.written(*number, written, flags, among),
            To::Pipe(end) => {
                let pipe = self.behind.pipes.get(end.pipe)?;
                without_place(pipe.end_again(end, flags)?, flags)
            }
            To::Fifo(fifo) => self.on_fifo(fifo, flags, among),
            To::Tun(opening) => self.on_tun(opening, flags, among),
            To::EventFd(number) => without_place(self.behind.eventfds.get(*number)?, flags),
            To::TimerFd(number) => without_place(self.behind.timerfds.get(*number)?, flags),
            To::Signals(mask) => without_place(SignalFd::new(*mask), flags),
            To::TcpSocket(number) => without_place(self.behind.tcp_sockets.get(*number)?, flags),
            To::UdpSocket(number) => without_place(self.behind.udp_sockets.get(*number)?, flags),
            To::RawSocket(number) => without_place(self.behind.raw_sockets.get(*number)?, flags),
            To::PacketSocket(number) => {
                without_place(self.behind.packet_sockets.get(*number)?, flags)
            }
            To::NetlinkSocket(number) => {
                without_place(self.behind.netlink_sockets.get(*number)?, flags)
            }
            To::Epoll(number) => without_place(self.behind.epolls.get(*number)?, flags),
            To::NativeQueue(number) => {
                without_place(self.behind.native_queues.get(*number)?, flags)
            }
            To::IoRing(number) => {
                without_place(self.behind.io_rings.get(*number)?.into_ops(), flags)
            }
            To::PidFd(serial) => without_place(self.targets.pidfd(*serial)?, flags),
            To::Unix(number) => without_place(self.behind.unix.get(*number)?, flags),
            To::Watcher(watcher) => without_place(Inotify::go_on(watcher), flags),
            To::BpfProgram(number) => {
                let program = self.behind.bpf.program(*number);
                without_place(program.ok_or(wrong("no such program"))?, flags)
            }
            To::BpfMap(number) => {
                let map = self.behind.bpf.map(*number);
                without_place(map.ok_or(wrong("no such map"))?, flags)
            }
            To::Namespace(own) => {
                let opener = who_opened(own.opener, self.credentials)?;
                let path = own.place.as_ref().map(|place| among.path(place));
                let own = self.views.of_file(own)?;
                let file = nsfs::arrived(own, path.transpose()?, opener, flags);
                file.map_err(|_| wrong(NOT_OPEN))
            }
        }?;
        let credentials = |number| self.credentials.get(number);
        sigio::record::go_on(&file, all_flags, notice.as_ref(), credentials)?;
        Ok(file)
    }

    /// The number of the tree of mounts that goes with the file `number`.
    fn tree_of(&self, number: u32) -> Option<u32> {
        let all = &self.record.tree_holders;
        let at = all.binary_search_by_key(&number, |holder| holder.file);
        Some(all[at.ok()?].tree)
    }

    fn on_fifo(
        &self,
        left: &Fifo,
        flags: OpenFlags,
        among: &mut places::Arrived,
    ) -> Made<Arc<OpenFile>> {
        let Fifo { node, end } = left;
        let path = among.path(&node.place)?;
        if path.file_type() != FileType::Fifo {
            return Err(wrong("a file that is no FIFO"));
        }
        let pipe = self.behind.pipes.get(end.pipe)?;
        pipe.is_of(&path);
        let ops = pipe.end_again(end, flags)?;
        let opener = opener(node, self.credentials)?;
        opened(OpenFile::go_on(path, Some(ops), flags, opener, node))
    }

    fn on_tun(
        &self,
        left: &TunOpening,
        flags: OpenFlags,
        among: &mut places::Arrived,
    ) -> Made<Arc<OpenFile>> {
        let TunOpening { node, queue } = left;
        let path = among.path(&node.place)?;
        let ops = self.behind.tuns.get(*queue)?;
        let opener = opener(node, self.credentials)?;
        opened(OpenFile::go_on(path, Some(ops), flags, opener, node))
    }

    fn on_line(
        &self,
        left: &Line,
        flags: OpenFlags,
        among: &mut places::Arrived,
    ) -> Made<Arc<OpenFile>> {
        let Line {
            node,
            terminal,
            outlives_hangup,
            is_hung_up,
        } = left;
        let terminal = self.terminals.get(*terminal)?;
        let on_terminal = TerminalFile::arrived(terminal, *outlives_hangup, *is_hung_up);
        self.on_device(node, Arc::new(on_terminal), flags, among)
    }

    /// An opening of the device at `node`, which goes through `ops`.
    fn on_device(
        &self,
        node: &Node,
        ops: Arc<dyn FileOps>,
        flags: OpenFlags,
        among: &mut places::Arrived,
    ) -> Made<Arc<OpenFile>> {
        let opener = opener(node, self.credentials)?;
        let path = among.path(&node.place)?;
        opened(OpenFile::go_on(path, Some(ops), flags, opener, node))
    }

    /// The file `number`, which the kernel writes as somebody reads it.
    fn written(
        &self,
        number: u32,
        left: &Written,
        flags: OpenFlags,
        among: &mut places::Arrived,
    ) -> Made<Arc<OpenFile>> {
        let path = among.path(&left.node.place)?;
        let opener = self.credentials.get(left.node.opener)?;
        let all = &self.record.unread;
        let first = all.partition_point(|own| own.file < number);
        let own = || all[first..].iter().take_while(|own| own.file == number);
        let mut unread = Vec::new();
        let len = own().map(|own| own.text.0.len()).sum();
        make_room(&mut unread, len).map_err(|_| Why::NoMemory)?;
        own().for_each(|own| unread.extend_from_slice(&own.text.0));
        let openings = &self.record.group_openings;
        let at = openings.binary_search_by_key(&number, |own| own.file);
        let opening = at.ok().map(|at| &openings[at]);
        let groups = opening.map_or(parts::INITIAL, |own| own.namespace);
        let arriving = Arriving {
            left,
            unread,
            opener: &opener,
            namespaces: &self.views.first,
            groups: self.views.groups(groups)?,
            net: self.views.net(left.net)?,
            takes_none: opening.is_some_and(|own| own.takes_none),
        };
        let ops = written::go_on(&path, arriving)?;
        let file = opened(OpenFile::go_on(
            path,
            Some(ops),
            flags,
            Some(opener),
            &left.node,
        ))?;
        if let Some(own) = written::of(&file) {
            own.is_open_again(&file);
        }
        Ok(file)
    }
}

/// The flags that `left` is opened with. That it signals somebody comes with
/// whom.
fn flags_of(left: &parts::File) -> OpenFlags {
    OpenFlags::decode(HOST_PERSONALITY, left.flags) & !OpenFlags::FASYNC
}

/// Opens what is at the place of a file, which has this number.
fn at_place(
    (number, left): (u32, &Node),
    flags: OpenFlags,
    credentials: &Numbered<Arc<Cred>>,
    among: &mut places::Arrived,
) -> Made<Arc<OpenFile>> {
    let path = among.path(&left.place)?;
    let ops = match path.file_type() {
        _ if flags.contains(OpenFlags::O_PATH) => None,
        FileType::Regular | FileType::Directory => None,
        FileType::CharDevice => {
            let device = among.of_programs().device(number);
            let ops = device.map(|device| device as Arc<dyn FileOps>);
            let ops = ops.or_else(|| dev::opened_before(path.metadata().rdev));
            Some(ops.ok_or(wrong("no such device"))?)
        }
        FileType::BlockDevice => {
            let device = block::device(path.metadata().rdev).ok_or(wrong("no such disk"))?;
            let open = BlockFile::open_for_program(device, flags.contains(OpenFlags::O_EXCL));
            Some(Arc::new(open.map_err(|_| wrong(NOT_OPEN))?) as Arc<dyn FileOps>)
        }
        _ => return Err(wrong(NOT_OPEN)),
    };
    let opener = opener(left, credentials)?;
    // A server has it open already.
    let view = match among.of_programs().view(number) {
        None => among.served().view(number, |user| credentials.get(user))?,
        view => view,
    };
    let file = OpenFile::go_on(path, ops, flags & !OpenFlags::O_EXCL, opener, left);
    opened(file.map(|file| overlays::through(file, flags, view)))
}

fn opener(left: &Node, credentials: &Numbered<Arc<Cred>>) -> Made<Option<Arc<Cred>>> {
    who_opened(left.opener, credentials)
}

fn who_opened(number: u32, credentials: &Numbered<Arc<Cred>>) -> Made<Option<Arc<Cred>>> {
    match number {
        0 => Ok(None),
        number => credentials.get(number).map(Some),
    }
}

fn opened(file: Result<OpenFile, Errno>) -> Made<Arc<OpenFile>> {
    file.map(Arc::new).map_err(|why| match why {
        Errno::ENOMEM => Why::NoMemory,
        _ => wrong(NOT_OPEN),
    })
}

const NOT_OPEN: &str = "one that does not open";
const NO_ERROR: &str = "no such error";

fn without_place(ops: Arc<dyn FileOps>, flags: OpenFlags) -> Made<Arc<OpenFile>> {
    OpenFile::anonymous(ops, flags).map_err(|_| wrong(NOT_OPEN))
}

/// The instance of `inotify` that is open as `file`.
fn watcher(files: &Numbered<Arc<OpenFile>>, file: u32) -> Made<Arc<Inotify>> {
    let watcher = files.get(file)?.ops_as::<Inotify>();
    watcher.ok_or(wrong("a file that watches nothing"))
}

fn fd(number: u32) -> Made<i32> {
    i32::try_from(number).map_err(|_| wrong("no such descriptor"))
}

/// Whether a table can have these descriptors. This takes no memory.
pub fn check_table(left: &parts::Descriptors) -> Made<()> {
    let mut all = left.descriptors.iter();
    all.try_for_each(|descriptor| fd(descriptor.number).map(drop))
}

/// Whether the file `left` opens, as far as it is up to its flags and to what it
/// has yet to tell of. This takes no memory.
pub fn check_file(left: &parts::File) -> Made<()> {
    let flags = flags_of(left);
    if !flags.contains(OpenFlags::O_PATH) {
        AccessMode::from_flags(flags).map_err(|_| wrong(NOT_OPEN))?;
    }
    match node_of(&left.to) {
        Some(node) => OpenFile::check_losses(node).map_err(|_| wrong(NO_ERROR)),
        None => Ok(()),
    }
}

/// What the record says of the place of a file, if it has one.
fn node_of(to: &To) -> Option<&Node> {
    match to {
        To::Node(node) => Some(node),
        To::Written(written) => Some(&written.node),
        To::Line(line) => Some(&line.node),
        To::Master(master) => Some(&master.node),
        To::Queue(own) => Some(&own.node),
        To::Fifo(fifo) => Some(&fifo.node),
        To::Tun(opening) => Some(&opening.node),
        To::Pipe(_)
        | To::EventFd(_)
        | To::TimerFd(_)
        | To::Signals(_)
        | To::Epoll(_)
        | To::NativeQueue(_)
        | To::IoRing(_)
        | To::PidFd(_)
        | To::TcpSocket(_)
        | To::UdpSocket(_)
        | To::RawSocket(_)
        | To::PacketSocket(_)
        | To::NetlinkSocket(_)
        | To::Unix(_)
        | To::Watcher(_)
        | To::BpfProgram(_)
        | To::BpfMap(_)
        | To::Namespace(_) => None,
    }
}

/// Puts those of `files` into `table` that `left` names.
fn fill(table: &FdTable, left: &parts::Descriptors, files: &Numbered<Arc<OpenFile>>) -> Made<()> {
    for descriptor in &left.descriptors {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::Descriptor {
            number,
            is_closed_by_exec,
            file,
        } = *descriptor;
        table
            .insert_at(fd(number)?, files.get(file)?, is_closed_by_exec)
            .map_err(|_| wrong("no place for a descriptor"))?;
    }
    Ok(())
}

/// Gives `table` the limit of `process`, which has it.
fn set_limit(table: &FdTable, process: &parts::Process) {
    let [limit, _] = process.limits[RLIMIT_NOFILE];
    table.set_limit(u32::try_from(limit).unwrap_or(u32::MAX));
}

/// What the files lead to.
pub struct Behind {
    pipes: Numbered<Arc<Pipe>>,
    eventfds: Numbered<Arc<EventFd>>,
    timerfds: Numbered<Arc<TimerFd>>,
    tcp_sockets: Numbered<Arc<TcpSocket>>,
    udp_sockets: Numbered<Arc<UdpSocket>>,
    raw_sockets: Numbered<Arc<RawSocket>>,
    packet_sockets: Numbered<Arc<PacketSocket>>,
    netlink_sockets: Numbered<Arc<NetlinkSocket>>,
    tuns: Numbered<Arc<TunFile>>,
    epolls: Numbered<Arc<Epoll>>,
    native_queues: Numbered<Arc<Queue>>,
    io_rings: Numbered<Arc<Ring>>,
    unix: Numbered<Arc<unix::Socket>>,
    bpf: bpf::record::Arrived,
}

impl Behind {
    pub fn of(
        record: &Record,
        targets: &Targets,
        credentials: &Numbered<Arc<Cred>>,
        domains: &Domains,
        views: &Views,
        objects: &Objects,
    ) -> Result<Self, Error> {
        // A socket looks for the programs of its control group.
        let bpf = bpf::record::Arrived::of(record)?;
        let pipes = Numbered::of(
            &record.pipes,
            |left| left.number,
            |left| Pipe::arrived(left, record),
        );
        let eventfds = Numbered::of(
            &record.eventfds,
            |left| left.number,
            |left| Ok(EventFd::arrived(left)),
        );
        let timerfds = Numbered::of(&record.timerfds, |left| left.number, TimerFd::arrived);
        let sockets = &record.tcp_sockets;
        let tcp_sockets = Numbered::of(
            sockets,
            |left| left.number,
            |left| TcpSocket::arrived(left, views.net(left.net)?, record),
        );
        let tcp_sockets = tcp_sockets.and_then(|made| {
            tcp::record::enter(record, &made.0, |number| views.net(number))?;
            Ok(made)
        });
        let udp_sockets = Numbered::of(
            &record.udp_sockets,
            |left| left.number,
            |left| UdpSocket::arrived(left, views.net(left.net)?, record),
        );
        let udp_sockets = udp_sockets.and_then(|made| {
            udp::record::enter(record, &made.0)?;
            Ok(made)
        });
        let raw_sockets = Numbered::of(
            &record.raw_sockets,
            |left| left.number,
            |left| RawSocket::arrived(left, views.net(left.net)?, record),
        );
        let raw_sockets = raw_sockets.and_then(|made| {
            icmp::record::enter(record, &made.0)?;
            Ok(made)
        });
        let pages_of = |memory: &_| {
            let pages = objects.pages_of(memory);
            pages.map_err(|_| wrong("one without its memory"))
        };
        let packet_sockets = Numbered::of(
            &record.packet_sockets,
            |left| left.number,
            |left| PacketSocket::arrived(left, views.net(left.net)?, record, pages_of),
        );
        let packet_sockets = packet_sockets.and_then(|made| {
            packet::record::enter(record, &made.0)?;
            Ok(made)
        });
        let netlink_sockets = Numbered::of(
            &record.netlink_sockets,
            |left| left.number,
            |left| {
                let opener = credentials.get(left.opener)?;
                NetlinkSocket::arrived(left, views.net(left.net)?, opener, record, targets)
            },
        );
        let tuns = Numbered::of(
            &record.tun_queues,
            |left| left.number,
            |left| TunFile::arrived(left, views.net(left.net)?, record),
        );
        let tuns = tuns.and_then(|made| {
            tun::record::enter(record, &made.0, |number| views.net(number))?;
            Ok(made)
        });
        let epolls = Numbered::of(
            &record.epolls,
            |left| left.number,
            |left| Ok(Epoll::arrived(left)),
        );
        let native_queues = Numbered::of(
            &record.native_queues,
            |left| left.number,
            |left| {
                let pool = objects.pool(left.pool);
                Queue::arrived(left, pool.ok_or(wrong("one without its memory"))?)
            },
        );
        let io_rings = Numbered::of(
            &record.io_rings,
            |left| left.number,
            |left| {
                let (memory, entries) = (pages_of(&left.shared)?, pages_of(&left.requests)?);
                Ring::arrived(left, memory, entries)
            },
        );
        Ok(Self {
            tcp_sockets: tcp_sockets.map_err(of("tcp socket"))?,
            udp_sockets: udp_sockets.map_err(of("udp socket"))?,
            raw_sockets: raw_sockets.map_err(of("raw socket"))?,
            packet_sockets: packet_sockets.map_err(of("packet socket"))?,
            netlink_sockets: netlink_sockets.map_err(of("netlink socket"))?,
            tuns: tuns.map_err(of(TunQueue::NAME))?,
            pipes: pipes.map_err(of("pipe"))?,
            eventfds: eventfds.map_err(of("eventfd"))?,
            timerfds: timerfds.map_err(of("timerfd"))?,
            epolls: epolls.map_err(of("epoll"))?,
            native_queues: native_queues.map_err(of(NativeQueue::NAME))?,
            io_rings: io_rings.map_err(of(IoRing::NAME))?,
            unix: unix_sockets(record, targets, domains, views).map_err(of(UnixSocket::NAME))?,
            bpf,
        })
    }

    pub fn into_waiting(self) -> Waiting {
        Waiting {
            timers: self.timerfds,
            tcp_sockets: self.tcp_sockets,
            udp_sockets: self.udp_sockets,
            raw_sockets: self.raw_sockets,
            packet_sockets: self.packet_sockets,
            netlink_sockets: self.netlink_sockets,
        }
    }
}

/// What does not run yet.
pub struct Waiting {
    pub timers: Numbered<Arc<TimerFd>>,
    /// Also those that no file is of.
    pub tcp_sockets: Numbered<Arc<TcpSocket>>,
    pub udp_sockets: Numbered<Arc<UdpSocket>>,
    pub raw_sockets: Numbered<Arc<RawSocket>>,
    pub packet_sockets: Numbered<Arc<PacketSocket>>,
    pub netlink_sockets: Numbered<Arc<NetlinkSocket>>,
}

/// The UNIX sockets, which lead to each other.
fn unix_sockets(
    record: &Record,
    targets: &Targets,
    domains: &Domains,
    views: &Views,
) -> Made<Numbered<Arc<unix::Socket>>> {
    let all = Numbered::of(
        &record.unix_sockets,
        |left| left.number,
        |left| {
            unix::Socket::arrived(
                left,
                record,
                domains.get(left.domain)?,
                views.net(left.net)?,
            )
        },
    )?;
    for ((_, socket), left) in all.0.iter().zip(&record.unix_sockets) {
        socket.go_on_as(left, |number| all.get(number), targets)?;
        reschedule_if_needed();
    }
    Ok(all)
}
