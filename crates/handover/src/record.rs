//! All objects of a record at once.

use alloc::vec::Vec;

use crate::{
    parts::{
        Aarch64Registers, ApartTree, Autofs, AutofsFiles, BpfMap, BpfNumbers, BpfProgram,
        BridgePort, BridgeStations, CairnVolume, CallFilter, CallLimits, Clock, ConsoleControl,
        Consoles, Credentials, Datagrams, Descriptors, Devpts, DiskFilesystem, DiskInodes,
        DiskSettings, Epoll, EventFd, File, FrameMarks, Frames, FurtherOptions, FuseConnection,
        FuseFiles, FuseLockOwners, FuseOpens, Gone, Group, GroupDisks, GroupFile, GroupOpening,
        GroupPrograms, GroupReports, Groups, Handlers, Handles, Heard, Interests, Interface,
        InterfaceAddress, Interfaces, IoRing, Ipc, KernelFilesystem, Key, Keyrings, Layer, Lease,
        LegacyTables, Locks, Log, LogReader, LoopDisk, LowerDisk, Machine, MadeInterface,
        MappedDisk, MappedFile, MappedTarget, MemoryAttributes, MemoryDisk, MemoryFilesystem,
        MemoryFrames, MemoryInodes, MemoryNames, MessageQueue, Messages, Mount, MountedFilesystem,
        MulticastRouters, NamedFile, Namespace, NativeQueue, Neighbor, NetNamespace, NetlinkSocket,
        Network, NextNumbers, Nexthop, NfsFiles, NfsLocks, NfsMount, NfsOpens, NfsServer,
        NfsServerClients, NfsServerConnection, NfsServerOpens, NfsServerSession, Notices, Object,
        Overlay, OverlayFiles, Owner, PacketFilter, PacketRing, PacketSocket, Payers, PciFunction,
        Pipe, Places, PosixQueue, Process, ProcessTimer, PseudoTerminal, QueueDirectory,
        QueueEvents, RawSocket, Requests, Route, RouteRule, Routing, Rules, Ruleset, Run, Runs,
        Screen, ScreenText, Segment, SemaphoreSet, SemaphoreUndo, SemaphoreWait, SentDatagram,
        Setting, SocketAttributes, SocketFilter, SocketProgram, Space, SwapArea, SwappedPages,
        TcpClosed, TcpConnection, TcpSocket, Terminal, Thread, TimedRoute, TimerFd,
        TrackedConnections, TransmitQueue, TreeHolder, TunDevice, TunQueue, UdpSocket, UnixSocket,
        Unread, UserNamespace, VariableFile, View, ViewTime, VirtualConsole, Waiting, Watches,
        WireguardDevice, WireguardPeer, WireguardPrefixes, X86Registers, READS,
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
    pub group_disks: Vec<GroupDisks>,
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
    /// The same of its tables of `iptables-legacy`.
    pub legacy_tables: Vec<LegacyTables>,
    /// The same of the connections that it knows of.
    pub tracked_connections: Vec<TrackedConnections>,
    /// By their sockets, and those of one in their order.
    pub notices: Vec<Notices>,
    pub epolls: Vec<Epoll>,
    /// Those of the calls of Epitaph's own.
    pub native_queues: Vec<NativeQueue>,
    pub io_rings: Vec<IoRing>,
    pub packet_rings: Vec<PacketRing>,
    pub rulesets: Vec<Ruleset>,
    pub landlock_rules: Vec<Rules>,
    pub layers: Vec<Layer>,
    pub unix_sockets: Vec<UnixSocket>,
    pub files: Vec<File>,
    /// In the order of their device numbers.
    pub loop_disks: Vec<LoopDisk>,
    /// The same.
    pub memory_disks: Vec<MemoryDisk>,
    /// By their disks, the parts of those and their lists, and those of a list
    /// in its order.
    pub memory_frames: Vec<MemoryFrames>,
    /// In the order of the files.
    pub tree_holders: Vec<TreeHolder>,
    pub interests: Vec<Interests>,
    /// By the numbers of their queues, as their events.
    pub handles: Vec<Handles>,
    pub queue_events: Vec<QueueEvents>,
    /// By their sockets, and then in order.
    pub messages: Vec<Messages>,
    /// The same.
    pub datagrams: Vec<Datagrams>,
    pub sent_datagrams: Vec<SentDatagram>,
    /// By their sockets.
    pub socket_filters: Vec<SocketFilter>,
    pub socket_programs: Vec<SocketProgram>,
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
    /// Servers in the order of their namespaces, and what each has in that
    /// order, but for the connections, which are in that of their sockets.
    pub nfs_servers: Vec<NfsServer>,
    pub nfs_server_clients: Vec<NfsServerClients>,
    pub nfs_server_sessions: Vec<NfsServerSession>,
    pub nfs_server_opens: Vec<NfsServerOpens>,
    pub nfs_server_connections: Vec<NfsServerConnection>,
    pub fuse_connections: Vec<FuseConnection>,
    /// In the order of their connections.
    pub fuse_files: Vec<FuseFiles>,
    pub fuse_opens: Vec<FuseOpens>,
    pub fuse_lock_owners: Vec<FuseLockOwners>,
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
    /// By their addresses.
    pub pci_functions: Vec<PciFunction>,
    /// In the order of their places.
    pub disk_settings: Vec<DiskSettings>,
    /// In the order of their device numbers, as the next ones are.
    pub lower_disks: Vec<LowerDisk>,
    pub mapped_disks: Vec<MappedDisk>,
    /// By their disks.
    pub mapped_targets: Vec<MappedTarget>,
    pub disk_filesystems: Vec<DiskFilesystem>,
    /// Of those, by their numbers.
    pub cairn_volumes: Vec<CairnVolume>,
    pub memory_filesystems: Vec<MemoryFilesystem>,
    /// By their filesystems and then their own numbers.
    pub disk_inodes: Vec<DiskInodes>,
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

    /// The pages of `owner` from the run with page `first` on, or from the next
    /// one if that is not there. They have to be in order.
    pub(crate) fn runs_from(&self, owner: Owner, first: u64) -> impl Iterator<Item = &Run> {
        let place = place_of(&owner);
        let is_before = move |run: &Run| run.page + u64::from(run.count) <= first;
        let at = self.runs.partition_point(|runs| {
            let own = place_of(&runs.owner);
            own < place || own == place && runs.runs.last().is_none_or(is_before)
        });
        let from_there = self.runs[at..].iter();
        let of_owner = from_there.take_while(move |runs| runs.owner == owner);
        let of_owner = of_owner.flat_map(|runs| &runs.runs);
        of_owner.skip_while(move |run| is_before(run))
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
            group_disks: Vec::new(),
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
            legacy_tables: Vec::new(),
            tracked_connections: Vec::new(),
            notices: Vec::new(),
            epolls: Vec::new(),
            native_queues: Vec::new(),
            io_rings: Vec::new(),
            packet_rings: Vec::new(),
            rulesets: Vec::new(),
            landlock_rules: Vec::new(),
            layers: Vec::new(),
            unix_sockets: Vec::new(),
            files: Vec::new(),
            loop_disks: Vec::new(),
            memory_disks: Vec::new(),
            memory_frames: Vec::new(),
            tree_holders: Vec::new(),
            interests: Vec::new(),
            handles: Vec::new(),
            queue_events: Vec::new(),
            messages: Vec::new(),
            datagrams: Vec::new(),
            sent_datagrams: Vec::new(),
            socket_filters: Vec::new(),
            socket_programs: Vec::new(),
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
            nfs_servers: Vec::new(),
            nfs_server_clients: Vec::new(),
            nfs_server_sessions: Vec::new(),
            nfs_server_opens: Vec::new(),
            nfs_server_connections: Vec::new(),
            fuse_connections: Vec::new(),
            fuse_files: Vec::new(),
            fuse_opens: Vec::new(),
            fuse_lock_owners: Vec::new(),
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
            pci_functions: Vec::new(),
            disk_settings: Vec::new(),
            lower_disks: Vec::new(),
            mapped_disks: Vec::new(),
            mapped_targets: Vec::new(),
            disk_filesystems: Vec::new(),
            cairn_volumes: Vec::new(),
            memory_filesystems: Vec::new(),
            disk_inodes: Vec::new(),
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
        all(taker, &self.group_disks)?;
        all(taker, self.bpf_numbers.as_slice())?;
        all(taker, &self.bpf_maps)?;
        all(taker, &self.bpf_programs)?;
        all(taker, &self.group_programs)?;
        all(taker, &self.user_namespaces)?;
        all(taker, &self.namespaces)?;
        all(taker, &self.views)?;
        all(taker, &self.view_times)?;
        all(taker, &self.apart_trees)?;
        all(taker, &self.pci_functions)?;
        all(taker, &self.disk_settings)?;
        all(taker, &self.lower_disks)?;
        all(taker, &self.mapped_disks)?;
        all(taker, &self.mapped_targets)?;
        all(taker, &self.disk_filesystems)?;
        all(taker, &self.cairn_volumes)?;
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
        all(taker, &self.native_queues)?;
        all(taker, &self.io_rings)?;
        all(taker, &self.packet_rings)?;
        all(taker, &self.rulesets)?;
        all(taker, &self.landlock_rules)?;
        all(taker, &self.layers)?;
        all(taker, &self.unix_sockets)?;
        all(taker, &self.credentials)?;
        all(taker, &self.netlink_sockets)?;
        all(taker, &self.packet_filter)?;
        all(taker, &self.legacy_tables)?;
        all(taker, &self.tracked_connections)?;
        all(taker, &self.files)?;
        all(taker, &self.loop_disks)?;
        all(taker, &self.memory_disks)?;
        all(taker, &self.memory_frames)?;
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
        all(taker, &self.nfs_servers)?;
        all(taker, &self.nfs_server_clients)?;
        all(taker, &self.nfs_server_sessions)?;
        all(taker, &self.nfs_server_opens)?;
        all(taker, &self.nfs_server_connections)?;
        all(taker, &self.fuse_connections)?;
        all(taker, &self.fuse_files)?;
        all(taker, &self.fuse_opens)?;
        all(taker, &self.fuse_lock_owners)?;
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
        all(taker, &self.handles)?;
        all(taker, &self.queue_events)?;
        all(taker, &self.messages)?;
        all(taker, &self.datagrams)?;
        all(taker, &self.sent_datagrams)?;
        all(taker, &self.frames)?;
        all(taker, &self.notices)?;
        all(taker, &self.socket_filters)?;
        all(taker, &self.socket_programs)?;
        all(taker, &self.socket_attributes)?;
        all(taker, &self.further_options)?;
        all(taker, &self.frame_marks)?;
        all(taker, &self.x86_registers)?;
        all(taker, &self.aarch64_registers)?;
        all(taker, &self.disk_inodes)?;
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
                found.kind == T::KIND && {
                    let mut read = Vec::new();
                    found.read_into(&mut read)?;
                    read.first() == Some(section)
                }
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
    group_disks: Vec<GroupDisks>,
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
    legacy_tables: Vec<LegacyTables>,
    tracked_connections: Vec<TrackedConnections>,
    notices: Vec<Notices>,
    epolls: Vec<Epoll>,
    native_queues: Vec<NativeQueue>,
    io_rings: Vec<IoRing>,
    packet_rings: Vec<PacketRing>,
    rulesets: Vec<Ruleset>,
    landlock_rules: Vec<Rules>,
    layers: Vec<Layer>,
    unix_sockets: Vec<UnixSocket>,
    files: Vec<File>,
    loop_disks: Vec<LoopDisk>,
    memory_disks: Vec<MemoryDisk>,
    memory_frames: Vec<MemoryFrames>,
    tree_holders: Vec<TreeHolder>,
    interests: Vec<Interests>,
    handles: Vec<Handles>,
    queue_events: Vec<QueueEvents>,
    messages: Vec<Messages>,
    datagrams: Vec<Datagrams>,
    sent_datagrams: Vec<SentDatagram>,
    socket_filters: Vec<SocketFilter>,
    socket_programs: Vec<SocketProgram>,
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
    nfs_servers: Vec<NfsServer>,
    nfs_server_clients: Vec<NfsServerClients>,
    nfs_server_sessions: Vec<NfsServerSession>,
    nfs_server_opens: Vec<NfsServerOpens>,
    nfs_server_connections: Vec<NfsServerConnection>,
    fuse_connections: Vec<FuseConnection>,
    fuse_files: Vec<FuseFiles>,
    fuse_opens: Vec<FuseOpens>,
    fuse_lock_owners: Vec<FuseLockOwners>,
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
    pci_functions: Vec<PciFunction>,
    disk_settings: Vec<DiskSettings>,
    lower_disks: Vec<LowerDisk>,
    mapped_disks: Vec<MappedDisk>,
    mapped_targets: Vec<MappedTarget>,
    disk_filesystems: Vec<DiskFilesystem>,
    cairn_volumes: Vec<CairnVolume>,
    memory_filesystems: Vec<MemoryFilesystem>,
    disk_inodes: Vec<DiskInodes>,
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
            Machine::KIND => found.read_into(&mut self.machines),
            Clock::KIND => found.read_into(&mut self.clocks),
            Setting::KIND => found.read_into(&mut self.settings),
            Log::KIND => found.read_into(&mut self.logs),
            Consoles::KIND => found.read_into(&mut self.consoles),
            VirtualConsole::KIND => found.read_into(&mut self.virtual_consoles),
            Groups::KIND => found.read_into(&mut self.groups),
            Group::KIND => found.read_into(&mut self.control_groups),
            GroupFile::KIND => found.read_into(&mut self.group_files),
            GroupDisks::KIND => found.read_into(&mut self.group_disks),
            BpfNumbers::KIND => found.read_into(&mut self.bpf_numbers),
            BpfMap::KIND => found.read_into(&mut self.bpf_maps),
            BpfProgram::KIND => found.read_into(&mut self.bpf_programs),
            GroupPrograms::KIND => found.read_into(&mut self.group_programs),
            UserNamespace::KIND => found.read_into(&mut self.user_namespaces),
            Namespace::KIND => found.read_into(&mut self.namespaces),
            View::KIND => found.read_into(&mut self.views),
            ViewTime::KIND => found.read_into(&mut self.view_times),
            ApartTree::KIND => found.read_into(&mut self.apart_trees),
            Network::KIND => found.read_into(&mut self.networks),
            NetNamespace::KIND => found.read_into(&mut self.net_namespaces),
            Interfaces::KIND => found.read_into(&mut self.all_interfaces),
            Interface::KIND => found.read_into(&mut self.interfaces),
            TunDevice::KIND => found.read_into(&mut self.tun_devices),
            MadeInterface::KIND => found.read_into(&mut self.made_interfaces),
            BridgePort::KIND => found.read_into(&mut self.bridge_ports),
            BridgeStations::KIND => found.read_into(&mut self.bridge_stations),
            WireguardDevice::KIND => found.read_into(&mut self.wireguard_devices),
            WireguardPeer::KIND => found.read_into(&mut self.wireguard_peers),
            WireguardPrefixes::KIND => found.read_into(&mut self.wireguard_prefixes),
            TransmitQueue::KIND => found.read_into(&mut self.transmit_queues),
            MulticastRouters::KIND => found.read_into(&mut self.multicast_routers),
            GroupReports::KIND => found.read_into(&mut self.group_reports),
            InterfaceAddress::KIND => found.read_into(&mut self.addresses),
            Routing::KIND => found.read_into(&mut self.routing),
            Nexthop::KIND => found.read_into(&mut self.nexthops),
            Route::KIND => found.read_into(&mut self.routes),
            TimedRoute::KIND => found.read_into(&mut self.timed_routes),
            RouteRule::KIND => found.read_into(&mut self.rules),
            Neighbor::KIND => found.read_into(&mut self.neighbors),
            Object::KIND => found.read_into(&mut self.objects),
            Space::KIND => found.read_into(&mut self.spaces),
            Runs::KIND => found.read_into(&mut self.runs),
            Payers::KIND => found.read_into(&mut self.payers),
            SwappedPages::KIND => found.read_into(&mut self.swapped_pages),
            Terminal::KIND => found.read_into(&mut self.terminals),
            PseudoTerminal::KIND => found.read_into(&mut self.pseudo_terminals),
            Screen::KIND => found.read_into(&mut self.screens),
            ScreenText::KIND => found.read_into(&mut self.screen_texts),
            Pipe::KIND => found.read_into(&mut self.pipes),
            EventFd::KIND => found.read_into(&mut self.eventfds),
            TimerFd::KIND => found.read_into(&mut self.timerfds),
            TcpSocket::KIND => found.read_into(&mut self.tcp_sockets),
            TcpConnection::KIND => found.read_into(&mut self.tcp_connections),
            TcpClosed::KIND => found.read_into(&mut self.tcp_closed),
            UdpSocket::KIND => found.read_into(&mut self.udp_sockets),
            RawSocket::KIND => found.read_into(&mut self.raw_sockets),
            PacketSocket::KIND => found.read_into(&mut self.packet_sockets),
            TunQueue::KIND => found.read_into(&mut self.tun_queues),
            Frames::KIND => found.read_into(&mut self.frames),
            NetlinkSocket::KIND => found.read_into(&mut self.netlink_sockets),
            PacketFilter::KIND => found.read_into(&mut self.packet_filter),
            LegacyTables::KIND => found.read_into(&mut self.legacy_tables),
            TrackedConnections::KIND => found.read_into(&mut self.tracked_connections),
            Notices::KIND => found.read_into(&mut self.notices),
            Epoll::KIND => found.read_into(&mut self.epolls),
            NativeQueue::KIND => found.read_into(&mut self.native_queues),
            IoRing::KIND => found.read_into(&mut self.io_rings),
            PacketRing::KIND => found.read_into(&mut self.packet_rings),
            Ruleset::KIND => found.read_into(&mut self.rulesets),
            Rules::KIND => found.read_into(&mut self.landlock_rules),
            Layer::KIND => found.read_into(&mut self.layers),
            UnixSocket::KIND => found.read_into(&mut self.unix_sockets),
            File::KIND => found.read_into(&mut self.files),
            LoopDisk::KIND => found.read_into(&mut self.loop_disks),
            MemoryDisk::KIND => found.read_into(&mut self.memory_disks),
            MemoryFrames::KIND => found.read_into(&mut self.memory_frames),
            TreeHolder::KIND => found.read_into(&mut self.tree_holders),
            Interests::KIND => found.read_into(&mut self.interests),
            Handles::KIND => found.read_into(&mut self.handles),
            QueueEvents::KIND => found.read_into(&mut self.queue_events),
            Messages::KIND => found.read_into(&mut self.messages),
            Datagrams::KIND => found.read_into(&mut self.datagrams),
            SentDatagram::KIND => found.read_into(&mut self.sent_datagrams),
            SocketFilter::KIND => found.read_into(&mut self.socket_filters),
            SocketProgram::KIND => found.read_into(&mut self.socket_programs),
            SocketAttributes::KIND => found.read_into(&mut self.socket_attributes),
            FurtherOptions::KIND => found.read_into(&mut self.further_options),
            FrameMarks::KIND => found.read_into(&mut self.frame_marks),
            Credentials::KIND => found.read_into(&mut self.credentials),
            Handlers::KIND => found.read_into(&mut self.handlers),
            Places::KIND => found.read_into(&mut self.places),
            Descriptors::KIND => found.read_into(&mut self.descriptors),
            Locks::KIND => found.read_into(&mut self.locks),
            Lease::KIND => found.read_into(&mut self.leases),
            Watches::KIND => found.read_into(&mut self.watches),
            Heard::KIND => found.read_into(&mut self.heard),
            Unread::KIND => found.read_into(&mut self.unread),
            MappedFile::KIND => found.read_into(&mut self.mapped_files),
            Autofs::KIND => found.read_into(&mut self.autofs),
            AutofsFiles::KIND => found.read_into(&mut self.autofs_files),
            Requests::KIND => found.read_into(&mut self.requests),
            LogReader::KIND => found.read_into(&mut self.log_readers),
            VariableFile::KIND => found.read_into(&mut self.variable_files),
            GroupOpening::KIND => found.read_into(&mut self.group_openings),
            Devpts::KIND => found.read_into(&mut self.devpts),
            Overlay::KIND => found.read_into(&mut self.overlays),
            OverlayFiles::KIND => found.read_into(&mut self.overlay_files),
            NfsMount::KIND => found.read_into(&mut self.nfs_mounts),
            NfsFiles::KIND => found.read_into(&mut self.nfs_files),
            NfsOpens::KIND => found.read_into(&mut self.nfs_opens),
            NfsLocks::KIND => found.read_into(&mut self.nfs_locks),
            NfsServer::KIND => found.read_into(&mut self.nfs_servers),
            NfsServerClients::KIND => found.read_into(&mut self.nfs_server_clients),
            NfsServerSession::KIND => found.read_into(&mut self.nfs_server_sessions),
            NfsServerOpens::KIND => found.read_into(&mut self.nfs_server_opens),
            NfsServerConnection::KIND => found.read_into(&mut self.nfs_server_connections),
            FuseConnection::KIND => found.read_into(&mut self.fuse_connections),
            FuseFiles::KIND => found.read_into(&mut self.fuse_files),
            FuseOpens::KIND => found.read_into(&mut self.fuse_opens),
            FuseLockOwners::KIND => found.read_into(&mut self.fuse_lock_owners),
            Process::KIND => found.read_into(&mut self.processes),
            ConsoleControl::KIND => found.read_into(&mut self.console_control),
            CallFilter::KIND => found.read_into(&mut self.call_filters),
            CallLimits::KIND => found.read_into(&mut self.limits),
            Thread::KIND => found.read_into(&mut self.threads),
            Key::KIND => found.read_into(&mut self.keys),
            Keyrings::KIND => found.read_into(&mut self.keyrings),
            ProcessTimer::KIND => found.read_into(&mut self.timers),
            Gone::KIND => found.read_into(&mut self.gone),
            X86Registers::KIND => found.read_into(&mut self.x86_registers),
            Aarch64Registers::KIND => found.read_into(&mut self.aarch64_registers),
            PciFunction::KIND => found.read_into(&mut self.pci_functions),
            DiskSettings::KIND => found.read_into(&mut self.disk_settings),
            LowerDisk::KIND => found.read_into(&mut self.lower_disks),
            MappedDisk::KIND => found.read_into(&mut self.mapped_disks),
            MappedTarget::KIND => found.read_into(&mut self.mapped_targets),
            DiskFilesystem::KIND => found.read_into(&mut self.disk_filesystems),
            CairnVolume::KIND => found.read_into(&mut self.cairn_volumes),
            MemoryFilesystem::KIND => found.read_into(&mut self.memory_filesystems),
            DiskInodes::KIND => found.read_into(&mut self.disk_inodes),
            MemoryInodes::KIND => found.read_into(&mut self.memory_inodes),
            MemoryNames::KIND => found.read_into(&mut self.memory_names),
            MemoryAttributes::KIND => found.read_into(&mut self.memory_attributes),
            KernelFilesystem::KIND => found.read_into(&mut self.kernel_filesystems),
            MountedFilesystem::KIND => found.read_into(&mut self.mounted_filesystems),
            NamedFile::KIND => found.read_into(&mut self.named_files),
            Mount::KIND => found.read_into(&mut self.mounts),
            SwapArea::KIND => found.read_into(&mut self.swap_areas),
            NextNumbers::KIND => found.read_into(&mut self.next_numbers),
            Ipc::KIND => found.read_into(&mut self.ipc),
            Segment::KIND => found.read_into(&mut self.segments),
            SemaphoreSet::KIND => found.read_into(&mut self.semaphore_sets),
            MessageQueue::KIND => found.read_into(&mut self.message_queues),
            QueueDirectory::KIND => found.read_into(&mut self.queue_directories),
            PosixQueue::KIND => found.read_into(&mut self.posix_queues),
            SemaphoreUndo::KIND => found.read_into(&mut self.semaphore_undos),
            SemaphoreWait::KIND => found.read_into(&mut self.semaphore_waits),
            Waiting::KIND => found.read_into(&mut self.waiting),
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
            group_disks: self.group_disks,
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
            legacy_tables: self.legacy_tables,
            tracked_connections: self.tracked_connections,
            notices: self.notices,
            epolls: self.epolls,
            native_queues: self.native_queues,
            io_rings: self.io_rings,
            packet_rings: self.packet_rings,
            rulesets: self.rulesets,
            landlock_rules: self.landlock_rules,
            layers: self.layers,
            unix_sockets: self.unix_sockets,
            files: self.files,
            loop_disks: self.loop_disks,
            memory_disks: self.memory_disks,
            memory_frames: self.memory_frames,
            tree_holders: self.tree_holders,
            interests: self.interests,
            handles: self.handles,
            queue_events: self.queue_events,
            messages: self.messages,
            datagrams: self.datagrams,
            sent_datagrams: self.sent_datagrams,
            socket_filters: self.socket_filters,
            socket_programs: self.socket_programs,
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
            nfs_servers: self.nfs_servers,
            nfs_server_clients: self.nfs_server_clients,
            nfs_server_sessions: self.nfs_server_sessions,
            nfs_server_opens: self.nfs_server_opens,
            nfs_server_connections: self.nfs_server_connections,
            fuse_connections: self.fuse_connections,
            fuse_files: self.fuse_files,
            fuse_opens: self.fuse_opens,
            fuse_lock_owners: self.fuse_lock_owners,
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
            pci_functions: self.pci_functions,
            disk_settings: self.disk_settings,
            lower_disks: self.lower_disks,
            mapped_disks: self.mapped_disks,
            mapped_targets: self.mapped_targets,
            disk_filesystems: self.disk_filesystems,
            cairn_volumes: self.cairn_volumes,
            memory_filesystems: self.memory_filesystems,
            disk_inodes: self.disk_inodes,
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
