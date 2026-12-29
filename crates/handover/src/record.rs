//! All objects of a record at once.

use alloc::vec::Vec;

use crate::{
    parts::{
        Aarch64Registers, ApartTree, Autofs, AutofsFiles, BpfMap, BpfNumbers, BpfProgram,
        BridgePort, BridgeStations, CallFilter, CallLimits, Clock, ConsoleControl, Consoles,
        Credentials, Datagrams, Descriptors, Devpts, DiskFilesystem, DiskSettings, Epoll, EventFd,
        File, FrameMarks, Frames, FurtherOptions, Gone, Group, GroupFile, GroupOpening,
        GroupPrograms, GroupReports, Groups, Handlers, Heard, Interests, Interface,
        InterfaceAddress, Interfaces, Ipc, KernelFilesystem, Key, Keyrings, Layer, Lease, Locks,
        Log, LogReader, LoopDisk, LowerDisk, Machine, MadeInterface, MappedDisk, MappedFile,
        MappedTarget, MemoryAttributes, MemoryFilesystem, MemoryInodes, MemoryNames, MessageQueue,
        Messages, Mount, MountedFilesystem, MulticastRouters, NamedFile, Namespace, Neighbor,
        NetNamespace, NetlinkSocket, Network, NextNumbers, Nexthop, NfsFiles, NfsLocks, NfsMount,
        NfsOpens, Notices, Object, Overlay, OverlayFiles, Owner, PacketFilter, PacketSocket,
        Payers, Pipe, Places, PosixQueue, Process, ProcessTimer, PseudoTerminal, QueueDirectory,
        RawSocket, Requests, Route, RouteRule, Routing, Rules, Ruleset, Run, Runs, Screen,
        ScreenText, Segment, SemaphoreSet, SemaphoreUndo, SemaphoreWait, SentDatagram, Setting,
        SocketAttributes, SocketFilter, Space, SwapArea, SwappedPages, TcpClosed, TcpConnection,
        TcpSocket, Terminal, Thread, TimedRoute, TimerFd, TrackedConnections, TransmitQueue,
        TreeHolder, TunDevice, TunQueue, UdpSocket, UnixSocket, Unread, UserNamespace,
        VariableFile, View, ViewTime, VirtualConsole, Waiting, Watches, WireguardDevice,
        WireguardPeer, WireguardPrefixes, X86Registers, READS,
    },
    section::{len_of, Found, Section, Sink, Source, Sum, Writer},
    Error, Why,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub machine: Machine,
    pub clock: Clock,
    /// In the order of their paths, each once.
    pub settings: Vec<Setting>,
    /// None if no program goes on.
    pub log: Option<Log>,
    /// None if the kernel that wrote it keeps nothing of them.
    pub consoles: Option<Consoles>,
    pub virtual_consoles: Vec<VirtualConsole>,
    /// There if there are any but the root.
    pub groups: Option<Groups>,
    pub control_groups: Vec<Group>,
    pub group_files: Vec<GroupFile>,
    /// There if there are maps or programs.
    pub bpf_numbers: Option<BpfNumbers>,
    pub bpf_maps: Vec<BpfMap>,
    pub bpf_programs: Vec<BpfProgram>,
    pub group_programs: Vec<GroupPrograms>,
    /// Each after the one around it.
    pub user_namespaces: Vec<UserNamespace>,
    pub namespaces: Vec<Namespace>,
    pub views: Vec<View>,
    /// Those of views in the order of their numbers.
    pub view_times: Vec<ViewTime>,
    pub apart_trees: Vec<ApartTree>,
    /// None from a kernel that keeps no sockets.
    pub network: Option<Network>,
    /// All that are in network namespaces are in the order of these.
    pub net_namespaces: Vec<NetNamespace>,
    /// There is one for each namespace that has interfaces.
    pub all_interfaces: Vec<Interfaces>,
    /// Those of a namespace in the order of their numbers, `lo` first.
    pub interfaces: Vec<Interface>,
    pub tun_devices: Vec<TunDevice>,
    /// In the order of their namespaces and numbers.
    pub made_interfaces: Vec<MadeInterface>,
    /// In the order of the bridges, and of their numbers there.
    pub bridge_ports: Vec<BridgePort>,
    pub bridge_stations: Vec<BridgeStations>,
    pub wireguard_devices: Vec<WireguardDevice>,
    /// Those of a namespace in the order of the interfaces and of their places.
    pub wireguard_peers: Vec<WireguardPeer>,
    pub wireguard_prefixes: Vec<WireguardPrefixes>,
    /// Those of a namespace in the order of the interfaces and of their rings.
    pub transmit_queues: Vec<TransmitQueue>,
    pub multicast_routers: Vec<MulticastRouters>,
    pub group_reports: Vec<GroupReports>,
    pub addresses: Vec<InterfaceAddress>,
    /// One for each namespace that has interfaces.
    pub routing: Vec<Routing>,
    pub nexthops: Vec<Nexthop>,
    pub routes: Vec<Route>,
    pub timed_routes: Vec<TimedRoute>,
    pub rules: Vec<RouteRule>,
    pub neighbors: Vec<Neighbor>,
    pub objects: Vec<Object>,
    pub spaces: Vec<Space>,
    pub runs: Vec<Runs>,
    pub payers: Vec<Payers>,
    /// By the numbers of their address spaces.
    pub swapped_pages: Vec<SwappedPages>,
    pub terminals: Vec<Terminal>,
    pub pseudo_terminals: Vec<PseudoTerminal>,
    /// By the numbers of their terminals, as their texts.
    pub screens: Vec<Screen>,
    pub screen_texts: Vec<ScreenText>,
    pub pipes: Vec<Pipe>,
    pub eventfds: Vec<EventFd>,
    pub timerfds: Vec<TimerFd>,
    pub tcp_sockets: Vec<TcpSocket>,
    /// One for each socket that has or had one.
    pub tcp_connections: Vec<TcpConnection>,
    pub tcp_closed: Vec<TcpClosed>,
    pub udp_sockets: Vec<UdpSocket>,
    pub raw_sockets: Vec<RawSocket>,
    pub packet_sockets: Vec<PacketSocket>,
    pub tun_queues: Vec<TunQueue>,
    /// By their sockets, and those of one in their order.
    pub frames: Vec<Frames>,
    pub netlink_sockets: Vec<NetlinkSocket>,
    /// Its parts, in order.
    pub packet_filter: Vec<PacketFilter>,
    /// The same of the connections that it knows of.
    pub tracked_connections: Vec<TrackedConnections>,
    /// By their sockets, and those of one in their order.
    pub notices: Vec<Notices>,
    pub epolls: Vec<Epoll>,
    pub rulesets: Vec<Ruleset>,
    pub landlock_rules: Vec<Rules>,
    pub layers: Vec<Layer>,
    pub unix_sockets: Vec<UnixSocket>,
    pub files: Vec<File>,
    /// In the order of their device numbers.
    pub loop_disks: Vec<LoopDisk>,
    /// In the order of the files.
    pub tree_holders: Vec<TreeHolder>,
    pub interests: Vec<Interests>,
    /// By their sockets, and then in order.
    pub messages: Vec<Messages>,
    /// The same.
    pub datagrams: Vec<Datagrams>,
    pub sent_datagrams: Vec<SentDatagram>,
    /// By their sockets.
    pub socket_filters: Vec<SocketFilter>,
    pub socket_attributes: Vec<SocketAttributes>,
    pub further_options: Vec<FurtherOptions>,
    /// By their sockets, and in the order of the frames.
    pub frame_marks: Vec<FrameMarks>,
    pub credentials: Vec<Credentials>,
    pub handlers: Vec<Handlers>,
    pub places: Vec<Places>,
    pub descriptors: Vec<Descriptors>,
    pub locks: Vec<Locks>,
    pub leases: Vec<Lease>,
    pub watches: Vec<Watches>,
    pub heard: Vec<Heard>,
    pub unread: Vec<Unread>,
    pub mapped_files: Vec<MappedFile>,
    pub autofs: Vec<Autofs>,
    pub autofs_files: Vec<AutofsFiles>,
    pub requests: Vec<Requests>,
    pub log_readers: Vec<LogReader>,
    pub variable_files: Vec<VariableFile>,
    pub group_openings: Vec<GroupOpening>,
    pub devpts: Vec<Devpts>,
    pub overlays: Vec<Overlay>,
    /// By their filesystems, and then by their numbers.
    pub overlay_files: Vec<OverlayFiles>,
    pub nfs_mounts: Vec<NfsMount>,
    /// By the numbers of their filesystems and then their own.
    pub nfs_files: Vec<NfsFiles>,
    pub nfs_opens: Vec<NfsOpens>,
    pub nfs_locks: Vec<NfsLocks>,
    pub processes: Vec<Process>,
    /// There if a program has a say in what is in front, or hears of that.
    pub console_control: Option<ConsoleControl>,
    pub call_filters: Vec<CallFilter>,
    pub limits: Vec<CallLimits>,
    pub threads: Vec<Thread>,
    /// In the order of their serial numbers.
    pub keys: Vec<Key>,
    pub keyrings: Vec<Keyrings>,
    /// In the order of their processes and ids.
    pub timers: Vec<ProcessTimer>,
    pub gone: Vec<Gone>,
    /// One for each thread, of the one kind or the other.
    pub x86_registers: Vec<X86Registers>,
    pub aarch64_registers: Vec<Aarch64Registers>,
    /// In the order of their places.
    pub disk_settings: Vec<DiskSettings>,
    /// In the order of their device numbers, as the next ones are.
    pub lower_disks: Vec<LowerDisk>,
    pub mapped_disks: Vec<MappedDisk>,
    /// By their disks.
    pub mapped_targets: Vec<MappedTarget>,
    pub disk_filesystems: Vec<DiskFilesystem>,
    pub memory_filesystems: Vec<MemoryFilesystem>,
    pub memory_inodes: Vec<MemoryInodes>,
    pub memory_names: Vec<MemoryNames>,
    pub memory_attributes: Vec<MemoryAttributes>,
    pub kernel_filesystems: Vec<KernelFilesystem>,
    pub mounted_filesystems: Vec<MountedFilesystem>,
    pub named_files: Vec<NamedFile>,
    pub mounts: Vec<Mount>,
    /// In the order in which pages go to them.
    pub swap_areas: Vec<SwapArea>,
    /// There if there are mounts.
    pub next_numbers: Option<NextNumbers>,
    /// By their namespaces.
    pub ipc: Vec<Ipc>,
    pub segments: Vec<Segment>,
    pub semaphore_sets: Vec<SemaphoreSet>,
    pub message_queues: Vec<MessageQueue>,
    pub queue_directories: Vec<QueueDirectory>,
    pub posix_queues: Vec<PosixQueue>,
    /// In the order of their sets and owners.
    pub semaphore_undos: Vec<SemaphoreUndo>,
    pub semaphore_waits: Vec<SemaphoreWait>,
    /// By their holders, and then in order.
    pub waiting: Vec<Waiting>,
}

/// The place of the pages of `owner` among those of a record.
pub(crate) fn place_of(owner: &Owner) -> (u8, u32) {
    match *owner {
        Owner::Space(number) => (1, number),
        Owner::Object(number) => (2, number),
    }
}

impl Record {
    /// The pages of `owner`.
    pub fn runs_of(&self, owner: Owner) -> impl Iterator<Item = &[Run]> {
        let place = place_of(&owner);
        let first = self
            .runs
            .partition_point(|runs| place_of(&runs.owner) < place);
        let from_there = self.runs[first..].iter();
        let of_owner = from_there.take_while(move |runs| runs.owner == owner);
        of_owner.map(|runs| &runs.runs[..])
    }

    /// The pages of the address space `number` that are in swap.
    pub fn swapped_of(&self, number: u32) -> &[SwappedPages] {
        let all = &self.swapped_pages;
        let first = all.partition_point(|part| part.space < number);
        let end = all.partition_point(|part| part.space <= number);
        &all[first..end.max(first)]
    }

    /// The text on a page of the screen of `terminal`.
    pub fn text_of(&self, terminal: u32, is_hidden: bool) -> &[ScreenText] {
        let all = &self.screen_texts;
        let of = |text: &ScreenText| (text.terminal, text.is_hidden);
        let first = all.partition_point(|text| of(text) < (terminal, is_hidden));
        let end = all.partition_point(|text| of(text) <= (terminal, is_hidden));
        &all[first..end.max(first)]
    }

    /// The targets of the mapped disk with the number `device`, those of its
    /// next table last.
    pub fn targets_of(&self, device: u64) -> &[MappedTarget] {
        let all = &self.mapped_targets;
        let first = all.partition_point(|target| target.disk < device);
        let end = all.partition_point(|target| target.disk <= device);
        &all[first..end.max(first)]
    }

    /// A record without programs and without files.
    pub fn of_machine(machine: Machine, clock: Clock) -> Self {
        Self {
            machine,
            clock,
            settings: Vec::new(),
            log: None,
            consoles: None,
            virtual_consoles: Vec::new(),
            groups: None,
            control_groups: Vec::new(),
            group_files: Vec::new(),
            bpf_numbers: None,
            bpf_maps: Vec::new(),
            bpf_programs: Vec::new(),
            group_programs: Vec::new(),
            user_namespaces: Vec::new(),
            namespaces: Vec::new(),
            views: Vec::new(),
            view_times: Vec::new(),
            apart_trees: Vec::new(),
            network: None,
            net_namespaces: Vec::new(),
            all_interfaces: Vec::new(),
            interfaces: Vec::new(),
            tun_devices: Vec::new(),
            made_interfaces: Vec::new(),
            bridge_ports: Vec::new(),
            bridge_stations: Vec::new(),
            wireguard_devices: Vec::new(),
            wireguard_peers: Vec::new(),
            wireguard_prefixes: Vec::new(),
            transmit_queues: Vec::new(),
            multicast_routers: Vec::new(),
            group_reports: Vec::new(),
            addresses: Vec::new(),
            routing: Vec::new(),
            nexthops: Vec::new(),
            routes: Vec::new(),
            timed_routes: Vec::new(),
            rules: Vec::new(),
            neighbors: Vec::new(),
            objects: Vec::new(),
            spaces: Vec::new(),
            runs: Vec::new(),
            payers: Vec::new(),
            swapped_pages: Vec::new(),
            terminals: Vec::new(),
            pseudo_terminals: Vec::new(),
            screens: Vec::new(),
            screen_texts: Vec::new(),
            pipes: Vec::new(),
            eventfds: Vec::new(),
            timerfds: Vec::new(),
            tcp_sockets: Vec::new(),
            tcp_connections: Vec::new(),
            tcp_closed: Vec::new(),
            udp_sockets: Vec::new(),
            raw_sockets: Vec::new(),
            packet_sockets: Vec::new(),
            tun_queues: Vec::new(),
            frames: Vec::new(),
            netlink_sockets: Vec::new(),
            packet_filter: Vec::new(),
            tracked_connections: Vec::new(),
            notices: Vec::new(),
            epolls: Vec::new(),
            rulesets: Vec::new(),
            landlock_rules: Vec::new(),
            layers: Vec::new(),
            unix_sockets: Vec::new(),
            files: Vec::new(),
            loop_disks: Vec::new(),
            tree_holders: Vec::new(),
            interests: Vec::new(),
            messages: Vec::new(),
            datagrams: Vec::new(),
            sent_datagrams: Vec::new(),
            socket_filters: Vec::new(),
            socket_attributes: Vec::new(),
            further_options: Vec::new(),
            frame_marks: Vec::new(),
            credentials: Vec::new(),
            handlers: Vec::new(),
            places: Vec::new(),
            descriptors: Vec::new(),
            locks: Vec::new(),
            leases: Vec::new(),
            watches: Vec::new(),
            heard: Vec::new(),
            unread: Vec::new(),
            mapped_files: Vec::new(),
            autofs: Vec::new(),
            autofs_files: Vec::new(),
            requests: Vec::new(),
            log_readers: Vec::new(),
            variable_files: Vec::new(),
            group_openings: Vec::new(),
            devpts: Vec::new(),
            overlays: Vec::new(),
            overlay_files: Vec::new(),
            nfs_mounts: Vec::new(),
            nfs_files: Vec::new(),
            nfs_opens: Vec::new(),
            nfs_locks: Vec::new(),
            processes: Vec::new(),
            console_control: None,
            call_filters: Vec::new(),
            limits: Vec::new(),
            threads: Vec::new(),
            keys: Vec::new(),
            keyrings: Vec::new(),
            timers: Vec::new(),
            gone: Vec::new(),
            x86_registers: Vec::new(),
            aarch64_registers: Vec::new(),
            disk_settings: Vec::new(),
            lower_disks: Vec::new(),
            mapped_disks: Vec::new(),
            mapped_targets: Vec::new(),
            disk_filesystems: Vec::new(),
            memory_filesystems: Vec::new(),
            memory_inodes: Vec::new(),
            memory_names: Vec::new(),
            memory_attributes: Vec::new(),
            kernel_filesystems: Vec::new(),
            mounted_filesystems: Vec::new(),
            named_files: Vec::new(),
            mounts: Vec::new(),
            swap_areas: Vec::new(),
            next_numbers: None,
            ipc: Vec::new(),
            segments: Vec::new(),
            semaphore_sets: Vec::new(),
            message_queues: Vec::new(),
            queue_directories: Vec::new(),
            posix_queues: Vec::new(),
            semaphore_undos: Vec::new(),
            semaphore_waits: Vec::new(),
            waiting: Vec::new(),
        }
    }

    pub fn write<S: Sink>(&self, sink: S) -> Result<(S, Sum), Error> {
        let mut writer = Writer::new(sink);
        self.each(&mut writer)?;
        Ok(writer.finish())
    }

    /// How many bytes the record will have, without making them.
    pub fn length(&self) -> Result<u64, Error> {
        let mut len = Length(0);
        self.each(&mut len)?;
        Ok(len.0)
    }

    /// Hands out all sections in the order that a record has.
    fn each(&self, taker: &mut impl Taker) -> Result<(), Error> {
        fn all<T: Section>(taker: &mut impl Taker, sections: &[T]) -> Result<(), Error> {
            sections.iter().try_for_each(|section| taker.take(section))
        }
        taker.take(&self.machine)?;
        taker.take(&self.clock)?;
        all(taker, &self.settings)?;
        all(taker, self.log.as_slice())?;
        all(taker, self.consoles.as_slice())?;
        all(taker, &self.virtual_consoles)?;
        all(taker, self.groups.as_slice())?;
        all(taker, &self.control_groups)?;
        all(taker, &self.group_files)?;
        all(taker, self.bpf_numbers.as_slice())?;
        all(taker, &self.bpf_maps)?;
        all(taker, &self.bpf_programs)?;
        all(taker, &self.group_programs)?;
        all(taker, &self.user_namespaces)?;
        all(taker, &self.namespaces)?;
        all(taker, &self.views)?;
        all(taker, &self.view_times)?;
        all(taker, &self.apart_trees)?;
        all(taker, &self.disk_settings)?;
        all(taker, &self.lower_disks)?;
        all(taker, &self.mapped_disks)?;
        all(taker, &self.mapped_targets)?;
        all(taker, &self.disk_filesystems)?;
        all(taker, &self.memory_filesystems)?;
        all(taker, &self.kernel_filesystems)?;
        all(taker, &self.mounted_filesystems)?;
        all(taker, &self.named_files)?;
        all(taker, &self.mounts)?;
        all(taker, &self.swap_areas)?;
        all(taker, self.next_numbers.as_slice())?;
        all(taker, &self.ipc)?;
        all(taker, &self.segments)?;
        all(taker, &self.semaphore_sets)?;
        all(taker, &self.message_queues)?;
        all(taker, &self.queue_directories)?;
        all(taker, &self.posix_queues)?;
        all(taker, self.network.as_slice())?;
        all(taker, &self.net_namespaces)?;
        all(taker, &self.all_interfaces)?;
        all(taker, &self.interfaces)?;
        all(taker, &self.tun_devices)?;
        all(taker, &self.made_interfaces)?;
        all(taker, &self.bridge_ports)?;
        all(taker, &self.bridge_stations)?;
        all(taker, &self.wireguard_devices)?;
        all(taker, &self.wireguard_peers)?;
        all(taker, &self.wireguard_prefixes)?;
        all(taker, &self.transmit_queues)?;
        all(taker, &self.multicast_routers)?;
        all(taker, &self.group_reports)?;
        all(taker, &self.addresses)?;
        all(taker, &self.routing)?;
        all(taker, &self.nexthops)?;
        all(taker, &self.routes)?;
        all(taker, &self.timed_routes)?;
        all(taker, &self.rules)?;
        all(taker, &self.neighbors)?;
        all(taker, &self.objects)?;
        all(taker, &self.spaces)?;
        all(taker, &self.runs)?;
        all(taker, &self.payers)?;
        all(taker, &self.swapped_pages)?;
        all(taker, &self.terminals)?;
        all(taker, &self.pseudo_terminals)?;
        all(taker, &self.screens)?;
        all(taker, &self.screen_texts)?;
        all(taker, &self.pipes)?;
        all(taker, &self.eventfds)?;
        all(taker, &self.timerfds)?;
        all(taker, &self.tcp_sockets)?;
        all(taker, &self.tcp_connections)?;
        all(taker, &self.tcp_closed)?;
        all(taker, &self.udp_sockets)?;
        all(taker, &self.raw_sockets)?;
        all(taker, &self.packet_sockets)?;
        all(taker, &self.tun_queues)?;
        all(taker, &self.epolls)?;
        all(taker, &self.rulesets)?;
        all(taker, &self.landlock_rules)?;
        all(taker, &self.layers)?;
        all(taker, &self.unix_sockets)?;
        all(taker, &self.credentials)?;
        all(taker, &self.netlink_sockets)?;
        all(taker, &self.packet_filter)?;
        all(taker, &self.tracked_connections)?;
        all(taker, &self.files)?;
        all(taker, &self.loop_disks)?;
        all(taker, &self.tree_holders)?;
        all(taker, &self.handlers)?;
        all(taker, &self.places)?;
        all(taker, &self.descriptors)?;
        all(taker, &self.locks)?;
        all(taker, &self.leases)?;
        all(taker, &self.watches)?;
        all(taker, &self.heard)?;
        all(taker, &self.unread)?;
        all(taker, &self.mapped_files)?;
        all(taker, &self.autofs)?;
        all(taker, &self.autofs_files)?;
        all(taker, &self.requests)?;
        all(taker, &self.log_readers)?;
        all(taker, &self.variable_files)?;
        all(taker, &self.group_openings)?;
        all(taker, &self.devpts)?;
        all(taker, &self.overlays)?;
        all(taker, &self.overlay_files)?;
        all(taker, &self.nfs_mounts)?;
        all(taker, &self.nfs_files)?;
        all(taker, &self.nfs_opens)?;
        all(taker, &self.nfs_locks)?;
        all(taker, &self.processes)?;
        all(taker, self.console_control.as_slice())?;
        all(taker, &self.call_filters)?;
        all(taker, &self.limits)?;
        all(taker, &self.threads)?;
        all(taker, &self.keys)?;
        all(taker, &self.keyrings)?;
        all(taker, &self.semaphore_undos)?;
        all(taker, &self.semaphore_waits)?;
        all(taker, &self.timers)?;
        all(taker, &self.gone)?;
        all(taker, &self.interests)?;
        all(taker, &self.messages)?;
        all(taker, &self.datagrams)?;
        all(taker, &self.sent_datagrams)?;
        all(taker, &self.frames)?;
        all(taker, &self.notices)?;
        all(taker, &self.socket_filters)?;
        all(taker, &self.socket_attributes)?;
        all(taker, &self.further_options)?;
        all(taker, &self.frame_marks)?;
        all(taker, &self.x86_registers)?;
        all(taker, &self.aarch64_registers)?;
        all(taker, &self.memory_inodes)?;
        all(taker, &self.memory_names)?;
        all(taker, &self.memory_attributes)?;
        all(taker, &self.waiting)
    }

    /// Reads a record that has to be the one that `sum` is of. It is in these
    /// `pieces`, which nobody has to join: that would take as much memory in one
    /// piece as the record is long.
    pub fn read<'a>(
        pieces: impl Iterator<Item = &'a [u8]> + Clone,
        sum: Sum,
    ) -> Result<Self, Error> {
        check_sum(pieces.clone(), sum)?;
        Self::parse(pieces)
    }

    /// Whether these `pieces`, which `sum` is of, read as this very record. That
    /// takes one section at a time, so neither the memory for a second record
    /// nor a stack with room for its lists.
    pub fn is_in<'a>(
        &self,
        pieces: impl Iterator<Item = &'a [u8]> + Clone,
        sum: Sum,
    ) -> Result<bool, Error> {
        check_sum(pieces.clone(), sum)?;
        check_companions(
            &self.interfaces,
            (&self.all_interfaces, &self.routing),
            &self.mounts,
            &self.next_numbers,
        )?;
        let mut same = Same {
            source: Source::new(pieces),
            so_far: true,
        };
        self.each(&mut same)?;
        Ok(same.so_far && same.source.is_at_end())
    }

    pub(crate) fn parse<'a>(pieces: impl Iterator<Item = &'a [u8]>) -> Result<Self, Error> {
        let mut parts = Parts::default();
        for_each_section(pieces, |found| parts.take(found))?;
        parts.whole()
    }
}

fn check_sum<'a>(pieces: impl Iterator<Item = &'a [u8]>, sum: Sum) -> Result<(), Error> {
    let mut found = Sum::default();
    pieces.for_each(|piece| found.add(piece));
    match found == sum {
        true => Ok(()),
        false => Err(Why::Checksum.of("record")),
    }
}

fn for_each_section<'a>(
    pieces: impl Iterator<Item = &'a [u8]>,
    mut take: impl FnMut(Found<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut source = Source::new(pieces);
    let mut last = None;
    while !source.is_at_end() {
        let found = Found::next(&mut source)?;
        // One of an unknown kind may be anywhere.
        let place = READS.iter().position(|reads| reads.kind == found.kind);
        if place.is_some() {
            if place < last {
                return Err(Why::Value("sections out of order").of("record"));
            }
            last = place;
        }
        take(found)?;
    }
    Ok(())
}

/// Who gets each section of a record.
trait Taker {
    fn take<T: Section>(&mut self, section: &T) -> Result<(), Error>;
}

impl<S: Sink> Taker for Writer<S> {
    fn take<T: Section>(&mut self, section: &T) -> Result<(), Error> {
        self.add(section)
    }
}

/// Compares sections with those of a source.
struct Same<'a, I> {
    source: Source<'a, I>,
    so_far: bool,
}

impl<'a, I: Iterator<Item = &'a [u8]>> Taker for Same<'a, I> {
    /// Never inlined, or whoever hands out all kinds has room on its stack for
    /// one of each.
    #[inline(never)]
    fn take<T: Section>(&mut self, section: &T) -> Result<(), Error> {
        if self.so_far {
            self.so_far = !self.source.is_at_end() && {
                let found = Found::next(&mut self.source)?;
                found.kind == T::KIND && found.read::<T>()? == *section
            };
        }
        Ok(())
    }
}

struct Length(u64);

impl Taker for Length {
    fn take<T: Section>(&mut self, section: &T) -> Result<(), Error> {
        self.0 += len_of(section)?;
        Ok(())
    }
}

/// The objects read so far.
#[derive(Default)]
pub(crate) struct Parts {
    machines: Vec<Machine>,
    clocks: Vec<Clock>,
    settings: Vec<Setting>,
    logs: Vec<Log>,
    consoles: Vec<Consoles>,
    virtual_consoles: Vec<VirtualConsole>,
    groups: Vec<Groups>,
    control_groups: Vec<Group>,
    group_files: Vec<GroupFile>,
    bpf_numbers: Vec<BpfNumbers>,
    bpf_maps: Vec<BpfMap>,
    bpf_programs: Vec<BpfProgram>,
    group_programs: Vec<GroupPrograms>,
    user_namespaces: Vec<UserNamespace>,
    namespaces: Vec<Namespace>,
    views: Vec<View>,
    view_times: Vec<ViewTime>,
    apart_trees: Vec<ApartTree>,
    networks: Vec<Network>,
    net_namespaces: Vec<NetNamespace>,
    all_interfaces: Vec<Interfaces>,
    interfaces: Vec<Interface>,
    tun_devices: Vec<TunDevice>,
    made_interfaces: Vec<MadeInterface>,
    bridge_ports: Vec<BridgePort>,
    bridge_stations: Vec<BridgeStations>,
    wireguard_devices: Vec<WireguardDevice>,
    wireguard_peers: Vec<WireguardPeer>,
    wireguard_prefixes: Vec<WireguardPrefixes>,
    transmit_queues: Vec<TransmitQueue>,
    multicast_routers: Vec<MulticastRouters>,
    group_reports: Vec<GroupReports>,
    addresses: Vec<InterfaceAddress>,
    routing: Vec<Routing>,
    nexthops: Vec<Nexthop>,
    routes: Vec<Route>,
    timed_routes: Vec<TimedRoute>,
    rules: Vec<RouteRule>,
    neighbors: Vec<Neighbor>,
    objects: Vec<Object>,
    spaces: Vec<Space>,
    runs: Vec<Runs>,
    payers: Vec<Payers>,
    swapped_pages: Vec<SwappedPages>,
    terminals: Vec<Terminal>,
    pseudo_terminals: Vec<PseudoTerminal>,
    screens: Vec<Screen>,
    screen_texts: Vec<ScreenText>,
    pipes: Vec<Pipe>,
    eventfds: Vec<EventFd>,
    timerfds: Vec<TimerFd>,
    tcp_sockets: Vec<TcpSocket>,
    tcp_connections: Vec<TcpConnection>,
    tcp_closed: Vec<TcpClosed>,
    udp_sockets: Vec<UdpSocket>,
    raw_sockets: Vec<RawSocket>,
    packet_sockets: Vec<PacketSocket>,
    tun_queues: Vec<TunQueue>,
    frames: Vec<Frames>,
    netlink_sockets: Vec<NetlinkSocket>,
    packet_filter: Vec<PacketFilter>,
    tracked_connections: Vec<TrackedConnections>,
    notices: Vec<Notices>,
    epolls: Vec<Epoll>,
    rulesets: Vec<Ruleset>,
    landlock_rules: Vec<Rules>,
    layers: Vec<Layer>,
    unix_sockets: Vec<UnixSocket>,
    files: Vec<File>,
    loop_disks: Vec<LoopDisk>,
    tree_holders: Vec<TreeHolder>,
    interests: Vec<Interests>,
    messages: Vec<Messages>,
    datagrams: Vec<Datagrams>,
    sent_datagrams: Vec<SentDatagram>,
    socket_filters: Vec<SocketFilter>,
    socket_attributes: Vec<SocketAttributes>,
    further_options: Vec<FurtherOptions>,
    frame_marks: Vec<FrameMarks>,
    credentials: Vec<Credentials>,
    handlers: Vec<Handlers>,
    places: Vec<Places>,
    descriptors: Vec<Descriptors>,
    locks: Vec<Locks>,
    leases: Vec<Lease>,
    watches: Vec<Watches>,
    heard: Vec<Heard>,
    unread: Vec<Unread>,
    mapped_files: Vec<MappedFile>,
    autofs: Vec<Autofs>,
    autofs_files: Vec<AutofsFiles>,
    requests: Vec<Requests>,
    log_readers: Vec<LogReader>,
    variable_files: Vec<VariableFile>,
    group_openings: Vec<GroupOpening>,
    devpts: Vec<Devpts>,
    overlays: Vec<Overlay>,
    overlay_files: Vec<OverlayFiles>,
    nfs_mounts: Vec<NfsMount>,
    nfs_files: Vec<NfsFiles>,
    nfs_opens: Vec<NfsOpens>,
    nfs_locks: Vec<NfsLocks>,
    processes: Vec<Process>,
    console_control: Vec<ConsoleControl>,
    call_filters: Vec<CallFilter>,
    limits: Vec<CallLimits>,
    threads: Vec<Thread>,
    keys: Vec<Key>,
    keyrings: Vec<Keyrings>,
    timers: Vec<ProcessTimer>,
    gone: Vec<Gone>,
    x86_registers: Vec<X86Registers>,
    aarch64_registers: Vec<Aarch64Registers>,
    disk_settings: Vec<DiskSettings>,
    lower_disks: Vec<LowerDisk>,
    mapped_disks: Vec<MappedDisk>,
    mapped_targets: Vec<MappedTarget>,
    disk_filesystems: Vec<DiskFilesystem>,
    memory_filesystems: Vec<MemoryFilesystem>,
    memory_inodes: Vec<MemoryInodes>,
    memory_names: Vec<MemoryNames>,
    memory_attributes: Vec<MemoryAttributes>,
    kernel_filesystems: Vec<KernelFilesystem>,
    mounted_filesystems: Vec<MountedFilesystem>,
    named_files: Vec<NamedFile>,
    mounts: Vec<Mount>,
    swap_areas: Vec<SwapArea>,
    next_numbers: Vec<NextNumbers>,
    ipc: Vec<Ipc>,
    segments: Vec<Segment>,
    semaphore_sets: Vec<SemaphoreSet>,
    message_queues: Vec<MessageQueue>,
    queue_directories: Vec<QueueDirectory>,
    posix_queues: Vec<PosixQueue>,
    semaphore_undos: Vec<SemaphoreUndo>,
    semaphore_waits: Vec<SemaphoreWait>,
    waiting: Vec<Waiting>,
}

impl Parts {
    pub(crate) fn take(&mut self, found: Found<'_>) -> Result<(), Error> {
        match found.kind {
            Machine::KIND => push(&mut self.machines, found),
            Clock::KIND => push(&mut self.clocks, found),
            Setting::KIND => push(&mut self.settings, found),
            Log::KIND => push(&mut self.logs, found),
            Consoles::KIND => push(&mut self.consoles, found),
            VirtualConsole::KIND => push(&mut self.virtual_consoles, found),
            Groups::KIND => push(&mut self.groups, found),
            Group::KIND => push(&mut self.control_groups, found),
            GroupFile::KIND => push(&mut self.group_files, found),
            BpfNumbers::KIND => push(&mut self.bpf_numbers, found),
            BpfMap::KIND => push(&mut self.bpf_maps, found),
            BpfProgram::KIND => push(&mut self.bpf_programs, found),
            GroupPrograms::KIND => push(&mut self.group_programs, found),
            UserNamespace::KIND => push(&mut self.user_namespaces, found),
            Namespace::KIND => push(&mut self.namespaces, found),
            View::KIND => push(&mut self.views, found),
            ViewTime::KIND => push(&mut self.view_times, found),
            ApartTree::KIND => push(&mut self.apart_trees, found),
            Network::KIND => push(&mut self.networks, found),
            NetNamespace::KIND => push(&mut self.net_namespaces, found),
            Interfaces::KIND => push(&mut self.all_interfaces, found),
            Interface::KIND => push(&mut self.interfaces, found),
            TunDevice::KIND => push(&mut self.tun_devices, found),
            MadeInterface::KIND => push(&mut self.made_interfaces, found),
            BridgePort::KIND => push(&mut self.bridge_ports, found),
            BridgeStations::KIND => push(&mut self.bridge_stations, found),
            WireguardDevice::KIND => push(&mut self.wireguard_devices, found),
            WireguardPeer::KIND => push(&mut self.wireguard_peers, found),
            WireguardPrefixes::KIND => push(&mut self.wireguard_prefixes, found),
            TransmitQueue::KIND => push(&mut self.transmit_queues, found),
            MulticastRouters::KIND => push(&mut self.multicast_routers, found),
            GroupReports::KIND => push(&mut self.group_reports, found),
            InterfaceAddress::KIND => push(&mut self.addresses, found),
            Routing::KIND => push(&mut self.routing, found),
            Nexthop::KIND => push(&mut self.nexthops, found),
            Route::KIND => push(&mut self.routes, found),
            TimedRoute::KIND => push(&mut self.timed_routes, found),
            RouteRule::KIND => push(&mut self.rules, found),
            Neighbor::KIND => push(&mut self.neighbors, found),
            Object::KIND => push(&mut self.objects, found),
            Space::KIND => push(&mut self.spaces, found),
            Runs::KIND => push(&mut self.runs, found),
            Payers::KIND => push(&mut self.payers, found),
            SwappedPages::KIND => push(&mut self.swapped_pages, found),
            Terminal::KIND => push(&mut self.terminals, found),
            PseudoTerminal::KIND => push(&mut self.pseudo_terminals, found),
            Screen::KIND => push(&mut self.screens, found),
            ScreenText::KIND => push(&mut self.screen_texts, found),
            Pipe::KIND => push(&mut self.pipes, found),
            EventFd::KIND => push(&mut self.eventfds, found),
            TimerFd::KIND => push(&mut self.timerfds, found),
            TcpSocket::KIND => push(&mut self.tcp_sockets, found),
            TcpConnection::KIND => push(&mut self.tcp_connections, found),
            TcpClosed::KIND => push(&mut self.tcp_closed, found),
            UdpSocket::KIND => push(&mut self.udp_sockets, found),
            RawSocket::KIND => push(&mut self.raw_sockets, found),
            PacketSocket::KIND => push(&mut self.packet_sockets, found),
            TunQueue::KIND => push(&mut self.tun_queues, found),
            Frames::KIND => push(&mut self.frames, found),
            NetlinkSocket::KIND => push(&mut self.netlink_sockets, found),
            PacketFilter::KIND => push(&mut self.packet_filter, found),
            TrackedConnections::KIND => push(&mut self.tracked_connections, found),
            Notices::KIND => push(&mut self.notices, found),
            Epoll::KIND => push(&mut self.epolls, found),
            Ruleset::KIND => push(&mut self.rulesets, found),
            Rules::KIND => push(&mut self.landlock_rules, found),
            Layer::KIND => push(&mut self.layers, found),
            UnixSocket::KIND => push(&mut self.unix_sockets, found),
            File::KIND => push(&mut self.files, found),
            LoopDisk::KIND => push(&mut self.loop_disks, found),
            TreeHolder::KIND => push(&mut self.tree_holders, found),
            Interests::KIND => push(&mut self.interests, found),
            Messages::KIND => push(&mut self.messages, found),
            Datagrams::KIND => push(&mut self.datagrams, found),
            SentDatagram::KIND => push(&mut self.sent_datagrams, found),
            SocketFilter::KIND => push(&mut self.socket_filters, found),
            SocketAttributes::KIND => push(&mut self.socket_attributes, found),
            FurtherOptions::KIND => push(&mut self.further_options, found),
            FrameMarks::KIND => push(&mut self.frame_marks, found),
            Credentials::KIND => push(&mut self.credentials, found),
            Handlers::KIND => push(&mut self.handlers, found),
            Places::KIND => push(&mut self.places, found),
            Descriptors::KIND => push(&mut self.descriptors, found),
            Locks::KIND => push(&mut self.locks, found),
            Lease::KIND => push(&mut self.leases, found),
            Watches::KIND => push(&mut self.watches, found),
            Heard::KIND => push(&mut self.heard, found),
            Unread::KIND => push(&mut self.unread, found),
            MappedFile::KIND => push(&mut self.mapped_files, found),
            Autofs::KIND => push(&mut self.autofs, found),
            AutofsFiles::KIND => push(&mut self.autofs_files, found),
            Requests::KIND => push(&mut self.requests, found),
            LogReader::KIND => push(&mut self.log_readers, found),
            VariableFile::KIND => push(&mut self.variable_files, found),
            GroupOpening::KIND => push(&mut self.group_openings, found),
            Devpts::KIND => push(&mut self.devpts, found),
            Overlay::KIND => push(&mut self.overlays, found),
            OverlayFiles::KIND => push(&mut self.overlay_files, found),
            NfsMount::KIND => push(&mut self.nfs_mounts, found),
            NfsFiles::KIND => push(&mut self.nfs_files, found),
            NfsOpens::KIND => push(&mut self.nfs_opens, found),
            NfsLocks::KIND => push(&mut self.nfs_locks, found),
            Process::KIND => push(&mut self.processes, found),
            ConsoleControl::KIND => push(&mut self.console_control, found),
            CallFilter::KIND => push(&mut self.call_filters, found),
            CallLimits::KIND => push(&mut self.limits, found),
            Thread::KIND => push(&mut self.threads, found),
            Key::KIND => push(&mut self.keys, found),
            Keyrings::KIND => push(&mut self.keyrings, found),
            ProcessTimer::KIND => push(&mut self.timers, found),
            Gone::KIND => push(&mut self.gone, found),
            X86Registers::KIND => push(&mut self.x86_registers, found),
            Aarch64Registers::KIND => push(&mut self.aarch64_registers, found),
            DiskSettings::KIND => push(&mut self.disk_settings, found),
            LowerDisk::KIND => push(&mut self.lower_disks, found),
            MappedDisk::KIND => push(&mut self.mapped_disks, found),
            MappedTarget::KIND => push(&mut self.mapped_targets, found),
            DiskFilesystem::KIND => push(&mut self.disk_filesystems, found),
            MemoryFilesystem::KIND => push(&mut self.memory_filesystems, found),
            MemoryInodes::KIND => push(&mut self.memory_inodes, found),
            MemoryNames::KIND => push(&mut self.memory_names, found),
            MemoryAttributes::KIND => push(&mut self.memory_attributes, found),
            KernelFilesystem::KIND => push(&mut self.kernel_filesystems, found),
            MountedFilesystem::KIND => push(&mut self.mounted_filesystems, found),
            NamedFile::KIND => push(&mut self.named_files, found),
            Mount::KIND => push(&mut self.mounts, found),
            SwapArea::KIND => push(&mut self.swap_areas, found),
            NextNumbers::KIND => push(&mut self.next_numbers, found),
            Ipc::KIND => push(&mut self.ipc, found),
            Segment::KIND => push(&mut self.segments, found),
            SemaphoreSet::KIND => push(&mut self.semaphore_sets, found),
            MessageQueue::KIND => push(&mut self.message_queues, found),
            QueueDirectory::KIND => push(&mut self.queue_directories, found),
            PosixQueue::KIND => push(&mut self.posix_queues, found),
            SemaphoreUndo::KIND => push(&mut self.semaphore_undos, found),
            SemaphoreWait::KIND => push(&mut self.semaphore_waits, found),
            Waiting::KIND => push(&mut self.waiting, found),
            _ => found.skip(),
        }
    }

    fn whole(self) -> Result<Record, Error> {
        // All that can fail comes first, so that the lists move once.
        let machine = one(self.machines)?.ok_or(NOT_ONCE.of(Machine::NAME))?;
        let clock = one(self.clocks)?.ok_or(NOT_ONCE.of(Clock::NAME))?;
        let (log, network) = (one(self.logs)?, one(self.networks)?);
        let groups = one(self.groups)?;
        let consoles = one(self.consoles)?;
        let console_control = one(self.console_control)?;
        let bpf_numbers = one(self.bpf_numbers)?;
        if bpf_numbers.is_none() && !(self.bpf_maps.is_empty() && self.bpf_programs.is_empty()) {
            return Err(NOT_ONCE.of(BpfNumbers::NAME));
        }
        let next_numbers = one(self.next_numbers)?;
        check_companions(
            &self.interfaces,
            (&self.all_interfaces, &self.routing),
            &self.mounts,
            &next_numbers,
        )?;
        Ok(Record {
            machine,
            clock,
            settings: self.settings,
            log,
            consoles,
            virtual_consoles: self.virtual_consoles,
            groups,
            control_groups: self.control_groups,
            group_files: self.group_files,
            bpf_numbers,
            bpf_maps: self.bpf_maps,
            bpf_programs: self.bpf_programs,
            group_programs: self.group_programs,
            user_namespaces: self.user_namespaces,
            namespaces: self.namespaces,
            views: self.views,
            view_times: self.view_times,
            apart_trees: self.apart_trees,
            network,
            net_namespaces: self.net_namespaces,
            all_interfaces: self.all_interfaces,
            routing: self.routing,
            interfaces: self.interfaces,
            tun_devices: self.tun_devices,
            made_interfaces: self.made_interfaces,
            bridge_ports: self.bridge_ports,
            bridge_stations: self.bridge_stations,
            wireguard_devices: self.wireguard_devices,
            wireguard_peers: self.wireguard_peers,
            wireguard_prefixes: self.wireguard_prefixes,
            transmit_queues: self.transmit_queues,
            multicast_routers: self.multicast_routers,
            group_reports: self.group_reports,
            addresses: self.addresses,
            nexthops: self.nexthops,
            routes: self.routes,
            timed_routes: self.timed_routes,
            rules: self.rules,
            neighbors: self.neighbors,
            objects: self.objects,
            spaces: self.spaces,
            runs: self.runs,
            payers: self.payers,
            swapped_pages: self.swapped_pages,
            terminals: self.terminals,
            pseudo_terminals: self.pseudo_terminals,
            screens: self.screens,
            screen_texts: self.screen_texts,
            pipes: self.pipes,
            eventfds: self.eventfds,
            timerfds: self.timerfds,
            tcp_sockets: self.tcp_sockets,
            tcp_connections: self.tcp_connections,
            tcp_closed: self.tcp_closed,
            udp_sockets: self.udp_sockets,
            raw_sockets: self.raw_sockets,
            packet_sockets: self.packet_sockets,
            tun_queues: self.tun_queues,
            frames: self.frames,
            netlink_sockets: self.netlink_sockets,
            packet_filter: self.packet_filter,
            tracked_connections: self.tracked_connections,
            notices: self.notices,
            epolls: self.epolls,
            rulesets: self.rulesets,
            landlock_rules: self.landlock_rules,
            layers: self.layers,
            unix_sockets: self.unix_sockets,
            files: self.files,
            loop_disks: self.loop_disks,
            tree_holders: self.tree_holders,
            interests: self.interests,
            messages: self.messages,
            datagrams: self.datagrams,
            sent_datagrams: self.sent_datagrams,
            socket_filters: self.socket_filters,
            socket_attributes: self.socket_attributes,
            further_options: self.further_options,
            frame_marks: self.frame_marks,
            credentials: self.credentials,
            handlers: self.handlers,
            places: self.places,
            descriptors: self.descriptors,
            locks: self.locks,
            leases: self.leases,
            watches: self.watches,
            heard: self.heard,
            unread: self.unread,
            mapped_files: self.mapped_files,
            autofs: self.autofs,
            autofs_files: self.autofs_files,
            requests: self.requests,
            log_readers: self.log_readers,
            variable_files: self.variable_files,
            group_openings: self.group_openings,
            devpts: self.devpts,
            overlays: self.overlays,
            overlay_files: self.overlay_files,
            nfs_mounts: self.nfs_mounts,
            nfs_files: self.nfs_files,
            nfs_opens: self.nfs_opens,
            nfs_locks: self.nfs_locks,
            processes: self.processes,
            console_control,
            call_filters: self.call_filters,
            limits: self.limits,
            threads: self.threads,
            keys: self.keys,
            keyrings: self.keyrings,
            timers: self.timers,
            gone: self.gone,
            x86_registers: self.x86_registers,
            aarch64_registers: self.aarch64_registers,
            disk_settings: self.disk_settings,
            lower_disks: self.lower_disks,
            mapped_disks: self.mapped_disks,
            mapped_targets: self.mapped_targets,
            disk_filesystems: self.disk_filesystems,
            memory_filesystems: self.memory_filesystems,
            memory_inodes: self.memory_inodes,
            memory_names: self.memory_names,
            memory_attributes: self.memory_attributes,
            kernel_filesystems: self.kernel_filesystems,
            mounted_filesystems: self.mounted_filesystems,
            named_files: self.named_files,
            next_numbers,
            mounts: self.mounts,
            swap_areas: self.swap_areas,
            ipc: self.ipc,
            segments: self.segments,
            semaphore_sets: self.semaphore_sets,
            message_queues: self.message_queues,
            queue_directories: self.queue_directories,
            posix_queues: self.posix_queues,
            semaphore_undos: self.semaphore_undos,
            semaphore_waits: self.semaphore_waits,
            waiting: self.waiting,
        })
    }
}

/// Never inlined, or whoever reads any kind has room on its stack for one of
/// each.
#[inline(never)]
fn push<T: Section>(sections: &mut Vec<T>, found: Found<'_>) -> Result<(), Error> {
    let section = found.read()?;
    sections
        .try_reserve(1)
        .map_err(|_| Why::NoMemory.of(T::NAME))?;
    sections.push(section);
    Ok(())
}

const NOT_ONCE: Why = Why::Value("not there once");

/// The section of which there may be one. Never inlined, as those that a record
/// has once are large together.
#[inline(never)]
fn one<T: Section>(mut sections: Vec<T>) -> Result<Option<T>, Error> {
    match (sections.pop(), sections.is_empty()) {
        (section, true) => Ok(section),
        _ => Err(NOT_ONCE.of(T::NAME)),
    }
}

/// Fails if mounts, or the interfaces of a network namespace, are without what
/// comes once with all of them.
fn check_companions(
    interfaces: &[Interface],
    (shared, routing): (&[Interfaces], &[Routing]),
    mounts: &[Mount],
    next_numbers: &Option<NextNumbers>,
) -> Result<(), Error> {
    let nets = || interfaces.chunk_by(|one, next| one.net == next.net);
    let nets = || nets().map(|own| own[0].net);
    if !shared.iter().map(|own| own.net).eq(nets()) {
        return Err(NOT_ONCE.of(Interfaces::NAME));
    }
    if !routing.iter().map(|own| own.net).eq(nets()) {
        return Err(NOT_ONCE.of(Routing::NAME));
    }
    match !mounts.is_empty() && next_numbers.is_none() {
        true => Err(NOT_ONCE.of(NextNumbers::NAME)),
        false => Ok(()),
    }
}
