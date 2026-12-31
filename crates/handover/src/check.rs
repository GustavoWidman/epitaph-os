//! Whether the objects of a record fit together. A kernel that builds from
//! one which passes finds every object that another names, no page twice, and
//! no frame twice but where all that name it say that.

mod sockets;

use alloc::vec::Vec;

use crate::{
    order::sort_by_key,
    parts::{
        Address, Clock, Contents, Countdown, Descriptors, DiskFilesystem, DiskInode, DiskInodes,
        DiskKind, DiskSettings, FatVolume, File, GoesOn, Gone, Handlers, Host, Interest, Interests,
        Life, Mapping, Marks, MemoryFrames, News, Object, Owner, Phase, Pipe, Place, PortShare,
        Process, ProcessTimer, Run, RunMarks, Runs, Setting, Space, TcpConnection, TcpEnds,
        TcpLife, TcpSocket, TcpStage, Thread, TimerClock, TimerTells, To, Worker,
    },
    record::place_of,
    section::Section,
    Error, Record, Why, PAGE_SIZE,
};

mod autofs;
mod bpf;
mod cairn;
mod consoles;
mod datagrams;
mod disks;
mod files;
mod filters;
mod fuse;
mod groups;
mod interfaces;
mod ipc;
mod keys;
mod landlock;
mod links;
mod log;
mod made;
mod mounts;
mod multicast;
mod namespaces;
mod native;
mod netfilter;
mod nets;
mod nfs;
mod nfsd;
mod once;
mod overlay;
mod pci;
mod queues;
mod raw;
mod requests;
mod rings;
mod routes;
mod screens;
mod seccomp;
mod swap;
mod terminals;
mod tmpfs;
mod tun;
mod udp;
mod wireguard;

pub(crate) use disks::filesystem_of_file;
pub use disks::inode_of_file;
pub(crate) use mounts::filesystem_of;

const PAGE: u64 = PAGE_SIZE as u64;
/// How many epolls may be around another.
pub const MOST_AROUND: usize = 4;
const NOT_KEPT: &str = "a frame that was not kept, or is there twice";
/// The highest number of a signal.
const SIGNALS: u32 = 64;

/// What the reading kernel knows of the machine.
pub struct Surroundings<'a> {
    /// The end of the addresses that a program may use.
    pub user_end: u64,
    /// Takes the frame with this number for the record. Says no if the old
    /// kernel did not leave it to that, or if it was taken before.
    pub take: &'a mut dyn FnMut(u64) -> bool,
}

type Checked = Result<(), &'static str>;

fn check_paths(settings: &[Setting]) -> Checked {
    let is_named = |setting: &Setting| !setting.path.0.is_empty();
    let rise = |one: &Setting, next: &Setting| one.path.0 < next.path.0;
    match settings.iter().all(is_named) && settings.is_sorted_by(rise) {
        true => Ok(()),
        false => Err("paths out of order"),
    }
}

impl Record {
    pub fn check(&self, around: Surroundings<'_>) -> Result<(), Error> {
        self.check_numbers()?;
        self.check_clock()?;
        self.check_settings()?;
        interfaces::check(self)?;
        routes::check(self)?;
        namespaces::check(self)?;
        nets::check(self)?;
        wireguard::check(self)?;
        queues::check(self)?;
        multicast::check(self)?;
        self.check_filesystems()?;
        landlock::check(self)?;
        each(&self.credentials, |own| {
            namespaces::exists(self, own.user_namespace)?;
            landlock::is_domain(self, own.domain)
        })?;
        self.check_places()?;
        each(&self.spaces, |space| {
            self.check_space(space, around.user_end)
        })?;
        self.check_order_of_runs()?;
        each(&self.runs, |runs| self.check_runs(runs))?;
        swap::check_pages(self)?;
        each(&self.pipes, check_pipe)?;
        self.check_waiting()?;
        each(&self.timerfds, |timer| check_countdown(&timer.countdown))?;
        groups::check(self)?;
        bpf::check(self)?;
        each(&self.tcp_sockets, |socket| {
            nets::exists(self, socket.net)?;
            groups::is_there_or_forgotten(self, socket.control_group)?;
            check_socket(socket)
        })?;
        self.check_ports()?;
        self.check_connections()?;
        each(&self.handlers, check_handlers)?;
        each(&self.descriptors, |table| self.check_descriptors(table))?;
        let is_first = |first: &Process| first.pid == 1 && !matches!(first.life, Life::Ended(_));
        if !self.processes.first().is_some_and(is_first) {
            return Err(Why::Value("no first process").of("record"));
        }
        files::check(self)?;
        disks::check(self)?;
        mounts::check_holders(self)?;
        requests::check(self)?;
        native::check(self)?;
        rings::check(self)?;
        log::check(self)?;
        autofs::check(self)?;
        terminals::check(self)?;
        consoles::check(self)?;
        screens::check(self)?;
        overlay::check(self)?;
        nfs::check(self)?;
        nfsd::check(self)?;
        fuse::check(self)?;
        self.check_files_of_sockets()?;
        self.check_sockets()?;
        once::check(self)?;
        udp::check(self)?;
        raw::check(self)?;
        datagrams::check(self)?;
        links::check(self)?;
        tun::check(self)?;
        netfilter::check(self)?;
        filters::check(self)?;
        each(&self.processes, |process| self.check_process(process))?;
        self.check_parents()?;
        self.check_who_has_threads()?;
        namespaces::check_members(self)?;
        seccomp::check(self)?;
        each(&self.threads, |thread| self.check_thread(thread))?;
        self.check_children()?;
        keys::check(self)?;
        ipc::check(self)?;
        self.check_timers()?;
        self.check_serials()?;
        self.check_interests()?;
        self.check_registers()?;
        self.check_frames(around.take)
    }

    /// The same for a record of filesystems alone, with the user namespaces that
    /// those were mounted in. `take` is as in [`Surroundings`].
    pub fn check_without_programs(&self, take: &mut dyn FnMut(u64) -> bool) -> Result<(), Error> {
        let has_none = self.processes.is_empty()
            && self.threads.is_empty()
            && self.keys.is_empty()
            && self.keyrings.is_empty()
            && self.call_filters.is_empty()
            && self.limits.is_empty()
            && self.namespaces.is_empty()
            && self.views.is_empty()
            && self.view_times.is_empty()
            && self.apart_trees.is_empty()
            && self.ipc.is_empty()
            && self.segments.is_empty()
            && self.semaphore_sets.is_empty()
            && self.message_queues.is_empty()
            && self.queue_directories.is_empty()
            && self.posix_queues.is_empty()
            && self.semaphore_undos.is_empty()
            && self.semaphore_waits.is_empty()
            && self.spaces.is_empty()
            && self.files.is_empty()
            && self.loop_disks.is_empty()
            && self.memory_disks.is_empty()
            && self.memory_frames.is_empty()
            && self.lower_disks.is_empty()
            && self.mapped_disks.is_empty()
            && self.mapped_targets.is_empty()
            && self.tree_holders.is_empty()
            && self.locks.is_empty()
            && self.nfs_opens.is_empty()
            && self.nfs_locks.is_empty()
            && self.nfs_servers.is_empty()
            && self.nfs_server_clients.is_empty()
            && self.nfs_server_sessions.is_empty()
            && self.nfs_server_opens.is_empty()
            && self.nfs_server_connections.is_empty()
            && self.fuse_connections.is_empty()
            && self.fuse_files.is_empty()
            && self.fuse_opens.is_empty()
            && self.fuse_lock_owners.is_empty()
            && self.leases.is_empty()
            && self.watches.is_empty()
            && self.heard.is_empty()
            && self.unread.is_empty()
            && self.mapped_files.is_empty()
            && self.autofs.is_empty()
            && self.autofs_files.is_empty()
            && self.log.is_none()
            && self.requests.is_empty()
            && self.log_readers.is_empty()
            && self.groups.is_none()
            && self.control_groups.is_empty()
            && self.group_files.is_empty()
            && self.group_disks.is_empty()
            && self.payers.is_empty()
            && self.group_openings.is_empty()
            && self.bpf_numbers.is_none()
            && self.bpf_maps.is_empty()
            && self.bpf_programs.is_empty()
            && self.group_programs.is_empty()
            && self.terminals.is_empty()
            && self.pseudo_terminals.is_empty()
            && self.screens.is_empty()
            && self.screen_texts.is_empty()
            && self.console_control.is_none()
            && self.swapped_pages.is_empty()
            && self.pipes.is_empty()
            && self.eventfds.is_empty()
            && self.timerfds.is_empty()
            && self.tcp_sockets.is_empty()
            && self.tcp_connections.is_empty()
            && self.tcp_closed.is_empty()
            && self.udp_sockets.is_empty()
            && self.raw_sockets.is_empty()
            && self.packet_sockets.is_empty()
            && self.tun_queues.is_empty()
            && self.frames.is_empty()
            && self.netlink_sockets.is_empty()
            && self.notices.is_empty()
            && self.waiting.is_empty()
            && self.epolls.is_empty()
            && self.interests.is_empty()
            && self.native_queues.is_empty()
            && self.io_rings.is_empty()
            && self.packet_rings.is_empty()
            && self.handles.is_empty()
            && self.queue_events.is_empty()
            && self.timers.is_empty()
            && self.gone.is_empty()
            && self.rulesets.is_empty()
            && self.landlock_rules.is_empty()
            && self.layers.is_empty()
            && self.unix_sockets.is_empty()
            && self.messages.is_empty()
            && self.datagrams.is_empty()
            && self.sent_datagrams.is_empty()
            && self.socket_filters.is_empty()
            && self.socket_programs.is_empty()
            && self.socket_attributes.is_empty()
            && self.further_options.is_empty()
            && self.frame_marks.is_empty()
            && self.packet_filter.is_empty()
            && self.legacy_tables.is_empty();
        if !has_none {
            return Err(Why::Value("something of a program").of("record"));
        }
        self.check_numbers()?;
        self.check_clock()?;
        interfaces::check(self)?;
        routes::check(self)?;
        // Filesystems were mounted in one, and mounts show files with its owners.
        namespaces::check(self)?;
        self.check_order_of_runs()?;
        each(&self.runs, |runs| self.check_runs(runs))?;
        self.check_filesystems()?;
        autofs::check(self)?;
        terminals::check(self)?;
        consoles::check(self)?;
        overlay::check(self)?;
        nfs::check(self)?;
        fuse::check(self)?;
        self.check_frames(take)
    }

    fn check_numbers(&self) -> Result<(), Error> {
        rising(&self.objects, |object| object.number)?;
        rising(&self.spaces, |space| space.number)?;
        rising(&self.terminals, |terminal| terminal.number)?;
        rising(&self.pipes, |pipe| pipe.number)?;
        rising(&self.eventfds, |eventfd| eventfd.number)?;
        rising(&self.timerfds, |timerfd| timerfd.number)?;
        rising(&self.tcp_sockets, |socket| socket.number)?;
        rising(&self.tcp_connections, |connection| connection.socket)?;
        rising(&self.epolls, |epoll| epoll.number)?;
        rising(&self.files, |file| file.number)?;
        rising(&self.credentials, |credentials| credentials.number)?;
        rising(&self.handlers, |handlers| handlers.number)?;
        rising(&self.places, |places| places.number)?;
        rising(&self.descriptors, |descriptors| descriptors.number)?;
        rising(&self.processes, |process| process.pid)?;
        rising(&self.threads, |thread| thread.tid)?;
        rising(&self.gone, |gone| gone.serial)
    }

    /// The part of [`Record::check`] that is about filesystems, which need
    /// nothing of the programs.
    pub fn check_filesystems(&self) -> Result<(), Error> {
        pci::check(self)?;
        each(&self.disk_settings, check_disk_settings)?;
        if !self.disk_settings.is_sorted_by_key(|disk| &disk.place.0) {
            return Err(Why::Value("disks out of order").of(DiskSettings::NAME));
        }
        rising(&self.disk_filesystems, |filesystem| filesystem.number)?;
        self.check_disks()?;
        cairn::check(self)?;
        // A number is one filesystem's, whichever kind that is.
        each(&self.memory_filesystems, |filesystem| {
            let number = filesystem.number;
            match find(&self.disk_filesystems, |at| at.number, number) {
                Some(_) => Err("the number of another filesystem"),
                None => Ok(()),
            }
        })?;
        self.check_disk_inodes()?;
        tmpfs::check(self)?;
        mounts::check(self)?;
        swap::check_areas(self)?;
        tmpfs::check_who_is_named(self)
    }

    /// Whatever a program has a file for says where that is.
    fn check_places(&self) -> Result<(), Error> {
        let is_there = |place: &Place| mounts::check_place(self, place).map(|_| ());
        each(&self.objects, |object| match &object.contents {
            Contents::File(_) if object.len != 0 => Err("a length that is the file's"),
            Contents::File(place) => is_there(place),
            Contents::VdsoInTime(other) => self.check_copy(object, *other),
            Contents::Vdso(_) | Contents::Memory(_) | Contents::Ring | Contents::Pool(_) => Ok(()),
        })?;
        each(&self.spaces, |space| {
            space.executable.iter().try_for_each(is_there)
        })?;
        each(&self.unix_sockets, |socket| {
            landlock::is_domain(self, socket.domain)?;
            socket.bound.iter().try_for_each(is_there)
        })?;
        each(&self.files, |file| match &file.to {
            To::Line(line) => is_there(&line.node.place),
            To::Master(master) => is_there(&master.node.place),
            To::Queue(own) => is_there(&own.node.place),
            To::Node(node) => is_there(&node.place),
            To::Written(written) => is_there(&written.node.place),
            To::Fifo(fifo) => is_there(&fifo.node.place),
            To::Tun(opening) => is_there(&opening.node.place),
            To::Pipe(_)
            | To::EventFd(_)
            | To::TimerFd(_)
            | To::TcpSocket(_)
            | To::UdpSocket(_)
            | To::RawSocket(_)
            | To::PacketSocket(_)
            | To::NetlinkSocket(_)
            | To::Signals(_)
            | To::Epoll(_)
            | To::NativeQueue(_)
            | To::IoRing(_)
            | To::PidFd(_)
            | To::Unix(_)
            | To::Watcher(_)
            | To::BpfProgram(_)
            | To::BpfMap(_) => Ok(()),
            To::Namespace(own) => own.place.iter().try_for_each(is_there),
        })?;
        each(&self.places, |places| {
            is_there(&places.root)?;
            is_there(&places.working)
        })
    }

    /// Whether `object` can be the copy of the vDSO with the number `other`.
    fn check_copy(&self, object: &Object, other: u32) -> Checked {
        let vdso = find(&self.objects, |at| at.number, other).ok_or(NO_OBJECT)?;
        let is_before = other < object.number;
        let is_vdso = matches!(vdso.contents, Contents::Vdso(_));
        if !is_before || !is_vdso || vdso.len != object.len {
            return Err("a copy of what is no vDSO");
        }
        let mut runs = self.runs_of(Owner::Object(object.number));
        match runs.any(|runs| !runs.is_empty()) {
            true => Err("a copy with pages of its own"),
            false => Ok(()),
        }
    }

    /// No two have the same serial number, and neither a pidfd nor a sender has
    /// one that nobody has.
    fn check_serials(&self) -> Result<(), Error> {
        let known = self.processes.len() + self.threads.len() + self.gone.len();
        let mut all = list_of(known).map_err(|why| why.of(Gone::NAME))?;
        let of_processes = self.processes.iter().map(|process| process.serial);
        let of_threads = self.threads.iter().map(|thread| thread.serial);
        let of_living = of_processes.chain(of_threads);
        all.extend(of_living.filter(|&serial| serial != 0));
        all.extend(self.gone.iter().map(|gone| gone.serial));
        sort_by_key(&mut all, |serial| *serial);
        let is_whole = all.is_sorted_by(|one, next| one < next)
            && all
                .last()
                .is_none_or(|&last| last < self.machine.next_serial);
        if !is_whole {
            return Err(Why::Value("a serial number that is not its own").of(Gone::NAME));
        }
        each(&self.files, |file| match &file.to {
            To::PidFd(serial) if all.binary_search(serial).is_err() => Err("a pidfd of nobody"),
            _ => Ok(()),
        })?;
        self.check_senders(&all)
    }

    fn check_clock(&self) -> Result<(), Error> {
        let rates = [self.clock.nanos_per_tick, self.clock.boot_nanos_per_tick];
        match rates.contains(&0) {
            true => Err(Why::Value("a clock that stands still").of(Clock::NAME)),
            false => Ok(()),
        }
    }

    fn check_settings(&self) -> Result<(), Error> {
        check_paths(&self.settings).map_err(|why| Why::Value(why).of(Setting::NAME))
    }

    fn check_space(&self, space: &Space, user_end: u64) -> Checked {
        namespaces::exists(self, space.user_namespace)?;
        let heap = [space.heap_start, space.heap_end];
        for [start, end] in [heap, space.arguments, space.environment] {
            if start > end || end > user_end {
                return Err("a range that is no range");
            }
        }
        let mut free = 0;
        for mapping in &space.mappings {
            let Mapping { start, end, .. } = *mapping;
            if !start.is_multiple_of(PAGE) || !end.is_multiple_of(PAGE) {
                return Err("a mapping of a part of a page");
            }
            if start < free || start >= end || end > user_end {
                return Err("a mapping out of place");
            }
            free = end;
            if mapping.object != 0 {
                let object = find(&self.objects, |at| at.number, mapping.object);
                let object = object.ok_or(NO_OBJECT)?;
                let is_ring = mapping.is_shared && object.contents == Contents::Ring;
                if mapping.marks.contains(Marks::OF_RING) && !is_ring {
                    return Err("the mark of a ring on what is none");
                }
                let pages = (end - start) / PAGE;
                let last = mapping.first_page.checked_add(pages);
                last.ok_or("a mapping past the end of all pages")?;
            } else if mapping.is_shared {
                return Err("a shared mapping of nothing");
            } else if mapping.marks.contains(Marks::OF_RING) {
                return Err("the mark of a ring on what is none");
            }
        }
        Ok(())
    }

    /// Each interest is there once, and no epoll leads to itself.
    fn check_interests(&self) -> Result<(), Error> {
        let mut last = None;
        each(&self.interests, |some| {
            exists(&self.epolls, |at| at.number, some.epoll, NO_EPOLL)?;
            for interest in &some.interests {
                exists(&self.files, |at| at.number, interest.file, NO_FILE)?;
                let key = Some((some.epoll, interest.descriptor, interest.file));
                if key <= last {
                    return Err("interests out of order");
                }
                last = key;
                self.check_whose_signals(interest)?;
            }
            Ok(())
        })?;
        self.check_nesting().map_err(|why| why.of(Interests::NAME))
    }

    fn check_whose_signals(&self, interest: &Interest) -> Checked {
        let process = interest.signals_of;
        if process == 0 {
            return Ok(());
        }
        let file = find(&self.files, |at| at.number, interest.file);
        match file.map(|file| &file.to) {
            Some(To::Signals(_)) => exists(&self.processes, |at| at.pid, process, NO_PROCESS),
            _ => Err("signals of a file that has none"),
        }
    }

    /// Whoever looks at an epoll looks at those in it, and at those in them.
    fn check_nesting(&self) -> Result<(), Why> {
        let place = |number| {
            let at = self.epolls.binary_search_by_key(&number, |at| at.number);
            at.map_err(|_| Why::Value(NO_EPOLL))
        };
        const TOO_DEEP: Why = Why::Value("epolls in a circle, or too many in one another");
        // How many epolls are in one another in each.
        let mut depths = list_of(self.epolls.len())?;
        depths.resize(self.epolls.len(), 0);
        let mut has_changed = true;
        // Each round but the last finds one deeper than before, and there is a
        // most.
        while has_changed {
            has_changed = false;
            for some in &self.interests {
                let outer = place(some.epoll)?;
                for interest in &some.interests {
                    let file = find(&self.files, |at| at.number, interest.file);
                    let Some(To::Epoll(inner)) = file.map(|file| &file.to) else {
                        continue;
                    };
                    let depth = depths[place(*inner)?] + 1;
                    if depth > MOST_AROUND {
                        return Err(TOO_DEEP);
                    }
                    if depth > depths[outer] {
                        depths[outer] = depth;
                        has_changed = true;
                    }
                }
            }
        }
        Ok(())
    }

    /// All pages of one owner follow each other, whichever of its [`Runs`]
    /// they are in.
    fn check_order_of_runs(&self) -> Result<(), Error> {
        let mut last = ((0, 0), 0);
        for runs in &self.runs {
            let owner = place_of(&runs.owner);
            if owner < last.0 {
                return Err(Why::Value("owners out of order").of(Runs::NAME));
            }
            if owner > last.0 {
                last = (owner, 0);
            }
            for run in &runs.runs {
                if run.count == 0 || run.page < last.1 {
                    return Err(Why::Value("pages out of order").of(Runs::NAME));
                }
                last.1 = end_of(run.page, run).map_err(|why| Why::Value(why).of(Runs::NAME))?;
            }
        }
        Ok(())
    }

    fn check_runs(&self, runs: &Runs) -> Checked {
        match runs.owner {
            Owner::Space(number) => {
                let space = find(&self.spaces, |at| at.number, number).ok_or(NO_SPACE)?;
                runs.runs.iter().try_for_each(|run| is_mapped(space, run))
            }
            Owner::Object(number) => {
                let object = find(&self.objects, |at| at.number, number).ok_or(NO_OBJECT)?;
                let pages = object.len.div_ceil(PAGE);
                runs.runs.iter().try_for_each(|run| {
                    if run.marks != RunMarks::default() {
                        return Err("a marked page of an object");
                    }
                    match end_of(run.page, run)? <= pages {
                        true => Ok(()),
                        false => Err("a page past the end of its object"),
                    }
                })
            }
        }
    }

    /// Each frame is one that the old kernel kept, and is there once unless
    /// everybody who has it says otherwise.
    fn check_frames(&self, take: &mut dyn FnMut(u64) -> bool) -> Result<(), Error> {
        for own in &self.memory_frames {
            if !own.frames.iter().all(|&frame| take(frame.into())) {
                return Err(Why::Value(NOT_KEPT).of(MemoryFrames::NAME));
            }
        }
        let wrong = |why: Why| why.of(Runs::NAME);
        let mut taken = |mut frames: core::ops::Range<u64>| match frames.all(&mut *take) {
            true => Ok(()),
            false => Err(wrong(Why::Value(NOT_KEPT))),
        };
        let runs = || self.runs.iter().flat_map(|runs| &runs.runs);
        for run in runs() {
            if run.marks.contains(RunMarks::GUARD) {
                if run.frame != 0 || run.marks != RunMarks::GUARD {
                    return Err(wrong(Why::Value("a guard with a frame")));
                }
                continue;
            }
            let end = end_of(run.frame, run).map_err(|why| wrong(Why::Value(why)))?;
            if !run.marks.contains(RunMarks::COPIED) {
                taken(run.frame..end)?;
            }
        }
        copied_frames(runs().cloned())
            .map_err(wrong)?
            .into_iter()
            .try_for_each(taken)
    }

    /// Each has a place of its own at its port.
    fn check_ports(&self) -> Result<(), Error> {
        let wrong = |why: Why| why.of(TcpSocket::NAME);
        let mut places = list_of(self.tcp_sockets.len()).map_err(wrong)?;
        places.extend(self.tcp_sockets.iter().filter_map(|socket| {
            let PortShare::Own(hold) = socket.hold.as_ref()? else {
                return None;
            };
            Some((socket.net, socket.local.as_ref()?.port, hold.place))
        }));
        sort_by_key(&mut places, |place| *place);
        match places.is_sorted_by(|one, next| one < next) {
            true => Ok(()),
            false => Err(wrong(Why::Value("two at one place of a port"))),
        }
    }

    /// Whoever has a connection says so, and is there.
    fn check_connections(&self) -> Result<(), Error> {
        let is_connected = |socket: &&TcpSocket| matches!(socket.life, TcpLife::Connected);
        let mut connected = self.tcp_sockets.iter().filter(is_connected);
        let own = self.tcp_connections.iter().map(|at| at.socket);
        if !connected.clone().map(|socket| socket.number).eq(own) {
            let why = Why::Value("not one for each socket that has one");
            return Err(why.of(TcpConnection::NAME));
        }
        each(&self.tcp_connections, |connection| {
            let net = connected.next().map(|socket| socket.net);
            match &connection.stage {
                TcpStage::Begins(handshake) => {
                    let listener = find(&self.tcp_sockets, |at| at.number, handshake.listener);
                    let listener = listener.filter(|listener| Some(listener.net) == net);
                    match listener.map(|listener| &listener.life) {
                        Some(TcpLife::Listens(_)) => Ok(()),
                        _ => Err("one that nobody listens for"),
                    }
                }
                TcpStage::Open | TcpStage::Waits | TcpStage::Orphan => Ok(()),
            }
        })?;
        each(&self.tcp_closed, |closed| nets::exists(self, closed.net))?;
        self.check_queues()?;
        self.check_places_of_connections()
    }

    /// Who waits for `accept` does so at one place.
    fn check_queues(&self) -> Result<(), Error> {
        let wrong = |why: Why| why.of(TcpSocket::NAME);
        let queues = self.tcp_sockets.iter().filter_map(|at| match &at.life {
            TcpLife::Listens(listener) => Some((at.net, &listener.queue)),
            TcpLife::New | TcpLife::Connected => None,
        });
        let count = queues.clone().map(|(_, queue)| queue.len()).sum();
        let mut queued = list_of(count).map_err(wrong)?;
        let queues = queues.map(|(net, queue)| queue.iter().map(move |&number| (number, net)));
        queued.extend(queues.flatten());
        sort_by_key(&mut queued, |place| *place);
        let waiting = self
            .connected()
            .filter(|(_, at)| at.stage == TcpStage::Waits);
        match waiting.map(|(net, at)| (at.socket, net)).eq(queued) {
            true => Ok(()),
            false => Err(wrong(Why::Value("a queue of others than those that wait"))),
        }
    }

    /// The connections with the network namespaces of their sockets, once each
    /// is known to have one.
    fn connected(&self) -> impl Iterator<Item = (u32, &TcpConnection)> {
        let sockets = self.tcp_sockets.iter();
        let connected = sockets.filter(|socket| matches!(socket.life, TcpLife::Connected));
        let nets = connected.map(|socket| socket.net);
        nets.zip(&self.tcp_connections)
    }

    /// A segment finds one connection only.
    fn check_places_of_connections(&self) -> Result<(), Error> {
        let wrong = |why: Why| why.of(TcpConnection::NAME);
        let count = self.tcp_connections.len() + self.tcp_closed.len();
        let mut places = list_of(count).map_err(wrong)?;
        let open = self.connected();
        places.extend(open.filter_map(|(net, at)| Some((net, order_of(at.found_at.as_ref()?)))));
        let closed = self.tcp_closed.iter();
        places.extend(closed.map(|at| (at.net, order_of(&at.found_at))));
        sort_by_key(&mut places, |place| *place);
        match places.is_sorted_by(|one, next| one < next) {
            true => Ok(()),
            false => Err(wrong(Why::Value("two with the same addresses"))),
        }
    }

    /// Each has the one file that it was made with, or a queue serves it
    /// without one, unless its connection is there without a program.
    fn check_files_of_sockets(&self) -> Result<(), Error> {
        let is_open = |socket: &&TcpSocket| {
            let own = find(&self.tcp_connections, |at| at.socket, socket.number);
            own.is_none_or(|own| own.stage == TcpStage::Open)
        };
        let served = self.served_connections().filter(|served| served.file == 0);
        let of_servers = self.sockets_of_nfs_servers();
        let count = self.files.len() + served.clone().count() + of_servers.clone().count();
        let mut numbers = list_of(count).map_err(|why| why.of(File::NAME))?;
        numbers.extend(self.files.iter().filter_map(|file| match file.to {
            To::TcpSocket(number) => Some(number),
            _ => None,
        }));
        numbers.extend(served.map(|served| served.socket));
        numbers.extend(of_servers);
        sort_by_key(&mut numbers, |number| *number);
        match numbers
            .iter()
            .eq(self.tcp_sockets.iter().filter(is_open).map(|at| &at.number))
        {
            true => Ok(()),
            false => Err(Why::Value("not one file for each socket").of(File::NAME)),
        }
    }

    fn check_descriptors(&self, table: &Descriptors) -> Checked {
        let descriptors = &table.descriptors;
        if !descriptors.is_sorted_by(|one, next| one.number < next.number) {
            return Err("descriptors out of order");
        }
        descriptors
            .iter()
            .try_for_each(|at| exists(&self.files, |file| file.number, at.file, NO_FILE))
    }

    fn check_process(&self, process: &Process) -> Checked {
        match process.life {
            Life::Ended(_) if process.space != 0 => return Err("one that ended with memory"),
            Life::Ended(_) => {}
            Life::Runs | Life::Stopped(_) => {
                exists(&self.spaces, |at| at.number, process.space, NO_SPACE)?;
            }
        }
        let number = process.credentials;
        exists(&self.credentials, |at| at.number, number, NO_CREDENTIALS)?;
        let number = process.handlers;
        exists(&self.handlers, |at| at.number, number, "no such handlers")?;
        if process.terminal != 0 {
            let number = process.terminal;
            exists(&self.terminals, |at| at.number, number, NO_TERMINAL)?;
        }
        if process.tracer > 0 {
            exists(&self.processes, |at| at.pid, process.tracer, NO_PROCESS)?;
        }
        if process.mother != 0 {
            exists(&self.threads, |at| at.tid, process.mother, NO_THREAD)?;
        }
        groups::check_process(self, process)?;
        if let Some(guard) = process.first.as_ref().and_then(|first| first.guard) {
            namespaces::exists(self, guard)?;
        }
        if process.next_timer < 0 {
            return Err("no such id of a timer");
        }
        let mut signals = [process.exit_signal, process.death_signal, 0, 0];
        if let Life::Stopped(signal) = process.life {
            signals[2] = signal;
        }
        if let News::Stopped(signal) = process.news {
            signals[3] = signal;
        }
        if signals.iter().any(|&signal| signal > SIGNALS) {
            return Err("no such signal");
        }
        Ok(())
    }

    /// All processes have threads, but for those that ended.
    fn check_who_has_threads(&self) -> Result<(), Error> {
        let mut has_threads = list_of(self.processes.len()).map_err(|why| why.of(Process::NAME))?;
        has_threads.resize(self.processes.len(), false);
        for thread in &self.threads {
            let place = (self.processes).binary_search_by_key(&thread.process, |at| at.pid);
            let place = place.map_err(|_| Why::Value(NO_PROCESS).of(Thread::NAME))?;
            has_threads[place] = true;
        }
        for (process, has_threads) in self.processes.iter().zip(has_threads) {
            let why = match process.life {
                Life::Ended(_) if has_threads => "one that ended with a thread",
                Life::Runs | Life::Stopped(_) if !has_threads => "a process without a thread",
                _ => continue,
            };
            return Err(Why::Value(why).of(Process::NAME));
        }
        Ok(())
    }

    /// The way up from every process ends. Each step of one is taken once,
    /// however many processes are below it.
    fn check_parents(&self) -> Result<(), Error> {
        let wrong = |why: Why| why.of(Process::NAME);
        let count = self.processes.len();
        let mut ends = list_of(count).map_err(wrong)?;
        ends.resize(count, false);
        // The processes on the way that are not known to end yet.
        let mut way = list_of(count).map_err(wrong)?;
        for mut at in 0..count {
            while !ends[at] {
                if way.len() == count {
                    return Err(wrong(Why::Value("a process above itself")));
                }
                way.push(at);
                let parent = self.processes[at].parent;
                if parent == 0 {
                    break;
                }
                let above = (self.processes).binary_search_by_key(&parent, |process| process.pid);
                at = above.map_err(|_| wrong(Why::Value(NO_PROCESS)))?;
                if matches!(self.processes[at].life, Life::Ended(_)) {
                    return Err(wrong(Why::Value("a parent that ended")));
                }
            }
            way.drain(..).for_each(|at| ends[at] = true);
        }
        Ok(())
    }

    fn check_thread(&self, thread: &Thread) -> Checked {
        let is_first = thread.tid == thread.process;
        if !is_first && find(&self.processes, |at| at.pid, thread.tid).is_some() {
            return Err("the number of another process");
        }
        let number = thread.credentials;
        exists(&self.credentials, |at| at.number, number, NO_CREDENTIALS)?;
        exists(&self.views, |at| at.number, thread.view, "no such view")?;
        let number = thread.places;
        exists(&self.places, |at| at.number, number, "no such places")?;
        let number = thread.descriptors;
        exists(&self.descriptors, |at| at.number, number, "no such table")?;
        seccomp::check_thread(self, thread)?;
        let GoesOn::BehindChild(child) = thread.goes_on else {
            return Ok(());
        };
        exists(&self.threads, |at| at.tid, child, NO_THREAD)?;
        match child == thread.tid {
            true => Err("one that waits for itself"),
            false => Ok(()),
        }
    }

    /// A child lets one other go on.
    fn check_children(&self) -> Result<(), Error> {
        let wrong = |why: Why| why.of(Thread::NAME);
        let child_of = |thread: &Thread| match thread.goes_on {
            GoesOn::BehindChild(child) => Some(child),
            GoesOn::InUserMode | GoesOn::InCall(_) => None,
        };
        let mut children = list_of(self.threads.len()).map_err(wrong)?;
        children.extend(self.threads.iter().filter_map(child_of));
        sort_by_key(&mut children, |child| *child);
        match children.is_sorted_by(|one, next| one < next) {
            true => Ok(()),
            false => Err(wrong(Why::Value("two that wait for one child"))),
        }
    }

    fn check_timers(&self) -> Result<(), Error> {
        let key = |timer: &ProcessTimer| (timer.process, timer.id);
        if !self.timers.is_sorted_by(|one, next| key(one) < key(next)) {
            return Err(Why::Value("timers out of order").of(ProcessTimer::NAME));
        }
        each(&self.timers, |timer| self.check_timer(timer))?;
        // Each stands still for one signal at the most.
        let mut is_waited_for = list_of(self.timers.len()).map_err(|why| why.of("timer"))?;
        is_waited_for.resize(self.timers.len(), false);
        let of_processes = self.processes.iter().map(|at| (at.pid, &at.pending));
        let of_threads = self.threads.iter().map(|at| (at.process, &at.pending));
        for (process, signals) in of_processes.chain(of_threads) {
            for signal in signals.iter().filter(|signal| signal.is_of_timer) {
                let id = signal.timer_id();
                let at = self.timers.binary_search_by_key(&(process, id), key).ok();
                let fits = at.is_some_and(|at| {
                    let timer = &self.timers[at];
                    timer.countdown.phase == Phase::Due
                        && !timer.is_unsent
                        && timer.signal == signal.number()
                        && !core::mem::replace(&mut is_waited_for[at], true)
                });
                if !fits {
                    let why = "a signal that its timer did not send";
                    return Err(Why::Value(why).of(ProcessTimer::NAME));
                }
            }
        }
        Ok(())
    }

    fn check_timer(&self, timer: &ProcessTimer) -> Checked {
        let owner = find(&self.processes, |at| at.pid, timer.process).ok_or(NO_PROCESS)?;
        if matches!(owner.life, Life::Ended(_)) {
            return Err("one of a process that ended");
        }
        if timer.id < 0 {
            return Err("no such id");
        }
        check_countdown(&timer.countdown)?;
        let is_walled = matches!(timer.clock, TimerClock::Wall | TimerClock::Atomic);
        if timer.is_relative && !is_walled {
            return Err("a clock that knows no other times");
        }
        if let TimerClock::Cpu(time) = &timer.clock {
            match time.of {
                Worker::Process(pid) => {
                    exists(&self.processes, |at| at.pid, pid, NO_PROCESS)?;
                }
                Worker::Thread(tid) => exists(&self.threads, |at| at.tid, tid, NO_THREAD)?,
            }
        }
        if timer.is_unsent && timer.countdown.phase != Phase::Due {
            return Err("a signal before its time");
        }
        let is_signal = (1..=SIGNALS as i32).contains(&timer.signal);
        match timer.tells {
            TimerTells::Nobody if timer.countdown.phase == Phase::Due => {
                Err("one that stands still for nobody")
            }
            TimerTells::Nobody => Ok(()),
            _ if !is_signal => Err("no such signal"),
            TimerTells::Process | TimerTells::Helper | TimerTells::Ended(_) => Ok(()),
            TimerTells::Thread(tid) => {
                let thread = find(&self.threads, |at| at.tid, tid).ok_or(NO_THREAD)?;
                match thread.process == timer.process {
                    true => Ok(()),
                    false => Err("a thread of another process"),
                }
            }
        }
    }

    /// Every thread has registers, all of them those of one CPU's.
    fn check_registers(&self) -> Result<(), Error> {
        let threads = || self.threads.iter().map(|thread| thread.tid);
        let fits = match &self.x86_registers[..] {
            [] => threads().eq(self.aarch64_registers.iter().map(|at| at.thread)),
            registers => {
                self.aarch64_registers.is_empty()
                    && threads().eq(registers.iter().map(|at| at.thread))
            }
        };
        match fits {
            true => Ok(()),
            false => Err(Why::Value("not the registers of its threads").of("record")),
        }
    }
}

impl Record {
    /// The next kernel finds each by its number, and looks at the bytes itself.
    fn check_disk_inodes(&self) -> Result<(), Error> {
        each(&self.disk_inodes, |own| {
            let on = find(&self.disk_filesystems, |at| at.number, own.filesystem);
            let on = on.ok_or("no such filesystem")?;
            let is_ext4 = matches!(on.kind(&self.cairn_volumes), DiskKind::Ext4);
            let is_long = |own: &DiskInode| (128..=1 << 16).contains(&own.bytes.0.len());
            match is_ext4 && !own.inodes.is_empty() && own.inodes.iter().all(is_long) {
                true => Ok(()),
                false => Err("no inodes of ext4"),
            }
        })?;
        let all = self.disk_inodes.iter().flat_map(|own| {
            let inodes = own.inodes.iter();
            inodes.map(|inode| (own.filesystem, inode.inode))
        });
        match all.is_sorted_by(|one, next| one < next) {
            true => Ok(()),
            false => Err(Why::Value("inodes out of order").of(DiskInodes::NAME)),
        }
    }

    /// Several filesystems may be on partitions of one disk.
    fn check_disks(&self) -> Result<(), Error> {
        each(&self.disk_filesystems, |filesystem| {
            check_filesystem(filesystem)?;
            let others = self.disk_filesystems.iter();
            let others = others.take_while(|other| other.number != filesystem.number);
            for other in others {
                if other.device == filesystem.device {
                    return Err("a disk that another one is on");
                }
                let is_same = [
                    other.disk == filesystem.disk,
                    other.disk_device == filesystem.disk_device,
                ];
                match is_same {
                    [false, false] => {}
                    [true, true] if other.partition == 0 || filesystem.partition == 0 => {
                        return Err("a disk that has another one on a partition");
                    }
                    [true, true] if other.is_disk_protected == filesystem.is_disk_protected => {}
                    _ => return Err("a disk that is two"),
                }
            }
            Ok(())
        })
    }
}

fn check_disk_settings(disk: &DiskSettings) -> Checked {
    let partitions = &disk.protected_partitions;
    // Number 0 would be the disk.
    match partitions.is_sorted_by(|one, next| one < next) && partitions.first() != Some(&0) {
        true => Ok(()),
        false => Err("partitions out of order"),
    }
}

fn check_synchrony(synchrony: u32) -> Checked {
    /// The inode flags `SYNC` and `DIRSYNC`.
    const SYNCHRONOUS: u32 = 0x1_0008;
    match synchrony & !SYNCHRONOUS {
        0 => Ok(()),
        _ => Err("no such synchrony"),
    }
}

fn check_filesystem(filesystem: &DiskFilesystem) -> Checked {
    check_synchrony(filesystem.synchrony)?;
    let is_whole = filesystem.partition == 0;
    if is_whole != (filesystem.device == filesystem.disk_device) {
        return Err("a partition that is its disk");
    }
    if is_whole && filesystem.is_protected {
        return Err("a partition that is none");
    }
    let files = &filesystem.unnamed;
    if !files.is_sorted_by(|one, next| one.inode < next.inode) {
        return Err("files out of order");
    }
    let Some(fat) = &filesystem.fat else {
        return Ok(());
    };
    match filesystem.is_frozen || !files.is_empty() {
        true => Err("a FAT volume with what none has"),
        false => check_fat(fat),
    }
}

fn check_fat(fat: &FatVolume) -> Checked {
    let files = &fat.files;
    if !files.is_sorted_by(|one, next| one.position < next.position) {
        return Err("files out of order");
    }
    let mut inodes: Vec<u64> = list_of(files.len()).map_err(|_| "too many files")?;
    inodes.extend(files.iter().map(|file| file.inode));
    sort_by_key(&mut inodes, |inode| *inode);
    let is_known = |inode: &u64| (2..=fat.last_inode).contains(inode);
    match inodes.is_sorted_by(|one, next| one < next) && inodes.iter().all(is_known) {
        true => Ok(()),
        false => Err("no such numbers"),
    }
}

const NO_OBJECT: &str = "no such object";
const NO_SPACE: &str = "no such address space";
const NO_TERMINAL: &str = "no such terminal";
const NO_FILE: &str = "no such file";
const NO_EPOLL: &str = "no such epoll";
const NO_PROCESS: &str = "no such process";
const NO_THREAD: &str = "no such thread";
const NO_CREDENTIALS: &str = "no such credentials";

/// The frames of the `runs` that several address spaces may have, by number,
/// in rising order and each only once.
pub fn copied_frames(
    runs: impl Iterator<Item = Run> + Clone,
) -> Result<Vec<core::ops::Range<u64>>, Why> {
    let copied = runs.filter(|run| run.marks.contains(RunMarks::COPIED));
    let mut all = list_of(copied.clone().count())?;
    all.extend(copied.map(|run| run.frame..run.frame.saturating_add(run.count.into())));
    sort_by_key(&mut all, |frames| frames.start);
    let mut next = 0;
    for frames in &mut all {
        frames.start = frames.start.max(next);
        next = next.max(frames.end);
    }
    all.retain(|frames| !frames.is_empty());
    Ok(all)
}

/// An empty list with room for `count`.
pub(crate) fn list_of<T>(count: usize) -> Result<Vec<T>, Why> {
    let mut list = Vec::new();
    list.try_reserve_exact(count).map_err(|_| Why::NoMemory)?;
    Ok(list)
}

fn check_pipe(pipe: &Pipe) -> Checked {
    if !pipe.size.is_power_of_two() || pipe.size < PAGE {
        return Err("a size that no pipe has");
    }
    match pipe.waiting <= pipe.size {
        true => Ok(()),
        false => Err("more bytes than it has room for"),
    }
}

fn check_socket(socket: &TcpSocket) -> Checked {
    let is_of_family = |local: &Address| socket.is_v6 || matches!(local.host, Host::V4(_));
    if !socket.local.as_ref().is_none_or(is_of_family) {
        return Err("an address of another family");
    }
    let has_port = socket.local.as_ref().is_some_and(|local| local.port != 0);
    let is_right = match (&socket.life, &socket.hold) {
        (TcpLife::Listens(_) | TcpLife::New, Some(PortShare::Counted(_))) => false,
        (TcpLife::Listens(_) | TcpLife::New, hold) => hold.is_some() == has_port,
        // Once its connection is over it may know its port and have it no more.
        (TcpLife::Connected, hold) => hold.is_none() || has_port,
    };
    match socket.life {
        _ if !is_right => Err("a port that it does not have"),
        TcpLife::Listens(_) if !has_port => Err("one that listens nowhere"),
        TcpLife::Listens(_) | TcpLife::New | TcpLife::Connected => Ok(()),
    }
}

/// What tells the place of a connection from others, with an order.
fn order_of(ends: &TcpEnds) -> [(bool, [u8; 16], u16, u32); 2] {
    [&ends.local, &ends.remote].map(|end| {
        let (is_v6, host) = match end.host {
            Host::V4([a, b, c, d]) => (false, [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            Host::V6(host) => (true, host),
        };
        (is_v6, host, end.port, end.scope)
    })
}

fn check_countdown(countdown: &Countdown) -> Checked {
    // Only a pause has periods pass by.
    match countdown.phase == Phase::Due && countdown.interval != 0 || countdown.passed == 0 {
        true => Ok(()),
        false => Err("periods that no pause can have had"),
    }
}

fn check_handlers(table: &Handlers) -> Checked {
    let signals = || table.handlers.iter().map(|handler| handler.signal);
    if signals().any(|signal| !(1..=SIGNALS).contains(&signal)) {
        return Err("a handler of no signal");
    }
    match signals().is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err("handlers out of order"),
    }
}

/// Looks at all of `sections` and names the first that is wrong.
fn each<T: Section>(sections: &[T], check: impl FnMut(&T) -> Checked) -> Result<(), Error> {
    sections
        .iter()
        .try_for_each(check)
        .map_err(|why| Why::Value(why).of(T::NAME))
}

/// Whether the numbers are above 0 and rise, so that each is there once.
fn rising<T: Section, N: Ord + Default>(
    sections: &[T],
    number: impl Fn(&T) -> N,
) -> Result<(), Error> {
    let first = sections.first().map(&number);
    let rise = sections.is_sorted_by(|one, next| number(one) < number(next));
    match rise && first.is_none_or(|first| first > N::default()) {
        true => Ok(()),
        false => Err(Why::Value("numbers out of order").of(T::NAME)),
    }
}

pub(crate) fn find<T, N: Ord>(sections: &[T], number: impl Fn(&T) -> N, wanted: N) -> Option<&T> {
    let at = sections.binary_search_by_key(&wanted, number).ok()?;
    sections.get(at)
}

fn exists<T, N: Ord>(
    sections: &[T],
    number: impl Fn(&T) -> N,
    wanted: N,
    why: &'static str,
) -> Checked {
    find(sections, number, wanted).map(|_| ()).ok_or(why)
}

/// The number after the last of the run that begins with `first`.
fn end_of(first: u64, run: &Run) -> Result<u64, &'static str> {
    first
        .checked_add(run.count.into())
        .ok_or("a run past the end of all pages")
}

/// Whether one mapping has all pages of `run`.
fn is_mapped(space: &Space, run: &Run) -> Checked {
    let end = end_of(run.page, run)?;
    let mappings = &space.mappings;
    let after = mappings.partition_point(|mapping| mapping.start / PAGE <= run.page);
    match after.checked_sub(1).map(|at| &mappings[at]) {
        Some(mapping) if end <= mapping.end / PAGE => {
            match mapping.is_shared && run.marks != RunMarks::GUARD {
                true => Err("a page of its own in a shared mapping"),
                false => Ok(()),
            }
        }
        _ => Err("a page outside the mappings"),
    }
}
