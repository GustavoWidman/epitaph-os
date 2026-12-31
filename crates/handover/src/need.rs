//! How much memory the next kernel needs to go on with programs, which the
//! one before counts while it can still refuse.

use alloc::vec::Vec;
use core::ops::Range;

use crate::{
    parts::{
        AutofsNode, BpfMapKind, BpfProgram, BpfPurpose, CallLimit, Contents, Keymap, Kind,
        MadeInterface, MadeOf, MappedTarget, MemoryDisk, MemoryNode, NexthopWay, NfsServerClient,
        Object, Owner, RouteWay, Run, RunMarks, TargetKind, Typed, VirtualConsole, WaitNow,
        INSTRUCTION_BYTES,
    },
    waiting::PART,
    Bytes, Record, PAGE_SIZE,
};

const PAGE: u64 = PAGE_SIZE as u64;

/// What the next kernel takes to make each, in bytes.
pub struct Costs {
    /// What it makes once, however many there are.
    pub once: u64,
    pub thread: u64,
    pub process: u64,
    pub mapping: u64,
    /// An open file, or one that programs map.
    pub file: u64,
    /// A file that one owner has locks on, or a lease.
    pub locked: u64,
    /// One of those locks.
    pub lock: u64,
    /// A pipe, an eventfd, a timerfd, an epoll, a timer, a context of `io_setup`,
    /// one of its requests, something that is gone, a request to the daemon of
    /// an autofs or an opening that looks at a control group, without the bytes
    /// in a pipe and what an epoll watches.
    pub object: u64,
    pub socket: u64,
    /// A socket of UDP or a raw one, without its datagrams.
    pub datagram_socket: u64,
    /// A socket of the link layer or of netlink, or a queue of a TUN device,
    /// without what waits in it.
    pub link_socket: u64,
    /// A datagram that waits in one or that it is told of, without its bytes, or
    /// a group that it is in or that routers hear of, or a source of one.
    pub datagram: u64,
    /// An instruction of the filter of a socket.
    pub instruction: u64,
    /// A UNIX socket, without its extended attributes and its messages.
    pub unix_socket: u64,
    /// A message or an attribute, and a file that goes with a message.
    pub message: u64,
    pub message_file: u64,
    /// A byte of a message, a name, an attribute, a link, an access list, a key
    /// or a text. Those are in blocks of their own, which may have more room.
    pub byte: u64,
    /// The rest of a socket that has a connection, and one without a socket,
    /// each with its place in the table.
    pub connection: u64,
    pub closed_connection: u64,
    /// What a connection knows of a part of the bytes on their way.
    pub sent: u64,
    /// A buffer of the bytes in its queues, and each byte of room in one.
    pub buffer: u64,
    pub buffer_byte: u64,
    /// A page of the bytes in a pipe.
    pub pipe_page: u64,
    /// A file that an epoll watches.
    pub interest: u64,
    /// A queue of the calls of Epitaph's own, a block of its memory that
    /// something is lent of or that comes before one, a place for something to
    /// serve, what has one, and an event that waits.
    pub native_queue: u64,
    pub block: u64,
    pub place: u64,
    pub served: u64,
    pub queue_event: u64,
    /// A ring of `io_uring` without its pages, a page of one or of the ring of a
    /// packet socket, and a result that found no place.
    pub io_ring: u64,
    pub ring_page: u64,
    pub kept_result: u64,
    /// A file that `inotify` watches.
    pub watch: u64,
    /// An event that it heard, but for the bytes of the name in there.
    pub event: u64,
    /// A descriptor that a table has room for. It has that up to a power of
    /// two above its highest number.
    pub descriptor: u64,
    /// One of the other groups in credentials, or of a socket.
    pub group: u64,
    /// A key, but for the bytes of its description and its payload, and its
    /// place in a keyring.
    pub key: u64,
    pub link: u64,
    /// A filter of `seccomp`, each of its instructions, and the limits of
    /// threads with each filter among them.
    pub filter: u64,
    pub call_instruction: u64,
    pub limits: u64,
    pub limit: u64,
    /// A user namespace, and an extent of its maps.
    pub user_namespace: u64,
    pub extent: u64,
    /// A namespace of another kind, or a tree of mounts that is in none.
    pub namespace: u64,
    /// What one of the network has more than that.
    pub net: u64,
    /// A number for one of the network, or a setting that somebody changed
    /// there, without its bytes.
    pub net_part: u64,
    /// The number that somebody has in a PID namespace.
    pub number: u64,
    /// A layer of a Landlock domain, a ruleset without its rules, and one of
    /// those.
    pub landlock_layer: u64,
    pub ruleset: u64,
    pub landlock_rule: u64,
    /// What a thread sees the system through.
    pub view: u64,
    /// The tables of an IPC namespace, and an object of System V in one of them.
    pub ipc: u64,
    pub ipc_object: u64,
    /// One of the semaphores of a set, and room for what one owner has it take
    /// back.
    pub semaphore: u64,
    pub semaphore_undo: u64,
    /// One of the operations that a thread waits for in `semop`.
    pub semaphore_operation: u64,
    /// A pseudo-terminal, without what is typed there and what it says.
    pub terminal: u64,
    /// A line that was typed there, without its bytes.
    pub line: u64,
    /// A virtual console, a line on its screen and a cell of a line that has
    /// something.
    pub screen: u64,
    pub screen_line: u64,
    pub cell: u64,
    /// A signal that waits.
    pub signal: u64,
    /// Pages in a row of a file, or that several address spaces have.
    pub run: u64,
    /// A page of memory that a program shares.
    pub shared_page: u64,
    /// A table of pages.
    pub table: u64,
    /// A page of a file in memory.
    pub page_of_file: u64,
    /// A file, directory or whatever else a filesystem in memory or an autofs
    /// has.
    pub inode: u64,
    /// A name in one of its directories, but for the bytes of it.
    pub name: u64,
    /// An extended attribute, but for the bytes of it.
    pub attribute: u64,
    /// A mount, or the filesystem that it shows.
    pub mount: u64,
    /// A file that a mount or a program has a place at, but for the bytes of
    /// its name.
    pub named_file: u64,
    /// An overlay, and each layer that it has.
    pub overlay: u64,
    pub layer: u64,
    /// A file of one that somebody has, without the bytes of its names, and
    /// each file of a layer that it stands for.
    pub overlay_file: u64,
    pub layer_file: u64,
    /// A mount of NFS with its connection, a file of one that somebody has,
    /// without the bytes of its handle and its name, all that one user has open
    /// of a file, and the locks of one owner on it.
    pub nfs_mount: u64,
    pub nfs_file: u64,
    pub nfs_open: u64,
    pub nfs_owner: u64,
    /// A server of NFS that runs, each of its threads, one of its clients or a
    /// name of one that is gone, a session of a client, and a slot of that. They
    /// are without the bytes of names, handles and answers.
    pub nfs_server: u64,
    pub nfs_server_worker: u64,
    pub nfs_server_client: u64,
    pub nfs_server_session: u64,
    pub nfs_server_slot: u64,
    /// What a client has open there, an owner of locks or a state that was taken
    /// from it, and a connection.
    pub nfs_server_open: u64,
    pub nfs_server_owner: u64,
    pub nfs_server_connection: u64,
    /// A place for a client, a session, an open or an owner. There are as many as
    /// the highest that is taken says.
    pub nfs_server_place: u64,
    /// The connection to a server of FUSE with its filesystem, a file of one that
    /// the kernel knows, an open file or device, and who may have locks there.
    pub fuse_connection: u64,
    pub fuse_file: u64,
    pub fuse_open: u64,
    pub fuse_lock_owner: u64,
    /// A control group, but for the bytes of its name.
    pub control_group: u64,
    /// What a group sent to one disk, and its weight for that.
    pub group_disk: u64,
    /// Frames in a row that one of them pays for.
    pub payer: u64,
    /// A swap area, each of its slots and each piece of its file.
    pub swap_area: u64,
    pub swap_slot: u64,
    pub swap_piece: u64,
    /// An interface that is a TUN device, without its queues.
    pub tun_device: u64,
    /// One that somebody made of others or of nothing, what it takes besides if
    /// it is a bridge, a port of one, and a station that one knows.
    pub made_interface: u64,
    pub bridge: u64,
    pub bridge_port: u64,
    pub bridge_station: u64,
    /// One that is a WireGuard device, each peer of it, the keys that the two
    /// share after a handshake, and a prefix that belongs to a peer.
    pub wireguard_device: u64,
    pub wireguard_peer: u64,
    pub wireguard_session: u64,
    pub wireguard_prefix: u64,
    /// What an interface sends by, or a class of that.
    pub discipline: u64,
    /// An address of an interface.
    pub address: u64,
    /// A route, and each way that it has.
    pub route: u64,
    pub hop: u64,
    /// `ip nexthop`, and each member of one that is a group.
    pub nexthop: u64,
    pub member: u64,
    /// `ip rule`.
    pub rule: u64,
    pub neighbor: u64,
    /// A BPF map, and one that is no array has more for each entry, without the
    /// bytes of either.
    pub bpf_map: u64,
    pub bpf_entry: u64,
    /// A BPF program, but for its instructions.
    pub bpf_program: u64,
    pub bpf_instruction: u64,
    /// What it takes for a while to follow a program that may have loops.
    pub bpf_check: u64,
    /// The programs that a control group has in one place.
    pub bpf_programs: u64,
    /// A loop disk or a mapped one, without what serves its sectors, and a
    /// partition of one.
    pub made_disk: u64,
    pub partition: u64,
    /// What a disk in memory that has a size takes beside its frames, and what
    /// each section of those and each frame add.
    pub memory_store: u64,
    pub memory_frames: u64,
    pub memory_frame: u64,
    /// What all of them have together that make pages smaller in another way than
    /// the first.
    pub other_algorithms: u64,
    /// What serves the requests of a loop disk that has a file.
    pub loop_file: u64,
    /// A target of a mapped disk, what one that encrypts has more than that, and
    /// what all of those have together.
    pub target: u64,
    pub cipher: u64,
    pub ciphers: u64,
}

/// By how many bits of the number of a page the tables of each level differ,
/// but for the one at the top.
const LEVELS: [u32; 3] = [9, 18, 27];

impl Record {
    /// The bytes that a kernel takes to make the mounts, the overlays, what
    /// daemons made in an autofs, and the filesystems in memory besides the
    /// pages that their files have.
    pub fn bytes_for_files(&self, costs: &Costs) -> u64 {
        let inodes = self.memory_inodes.iter().flat_map(|all| &all.inodes);
        let inodes = inodes.map(|inode| {
            let target = match &inode.node {
                MemoryNode::Link(target) => target.0.len(),
                _ => 0,
            };
            let bytes = target + inode.access.0.len() + inode.default_access.0.len();
            costs.inode + bytes as u64 * costs.byte
        });
        let names = self.memory_names.iter().flat_map(|all| &all.names);
        // A directory finds each by its name and by its place, and has the name
        // for both.
        let names = names.map(|name| costs.name + 2 * name.name.0.len() as u64 * costs.byte);
        let attributes = self.memory_attributes.iter();
        let attributes = attributes.flat_map(|all| &all.attributes).map(|one| {
            let bytes = one.name.0.len() + one.value.0.len();
            costs.attribute + bytes as u64 * costs.byte
        });
        let of_autofs = self.autofs_files.iter().flat_map(|all| &all.files);
        let of_autofs = of_autofs.map(|file| {
            let to = match &file.node {
                AutofsNode::Directory(_) => 0,
                AutofsNode::Link(to) => to.0.len(),
            };
            costs.inode + costs.name + (file.name.0.len() + to) as u64 * costs.byte
        });
        let mounts = self.mounts.len() + self.mounted_filesystems.len();
        let sources = self.mounted_filesystems.iter();
        let sources = sources.filter_map(|own| own.source.as_ref());
        let sources = sources.map(|source| source.0.len() as u64 * costs.byte);
        let named = self.named_files.iter();
        let named = named.map(|file| costs.named_file + file.name.0.len() as u64 * costs.byte);
        mounts as u64 * costs.mount
            + named.sum::<u64>()
            + sources.sum::<u64>()
            + inodes.sum::<u64>()
            + names.sum::<u64>()
            + of_autofs.sum::<u64>()
            + self.bytes_for_overlays(costs)
            + self.bytes_for_nfs(costs)
            + self.bytes_for_nfs_servers(costs)
            + self.bytes_for_fuse(costs)
            + attributes.sum::<u64>()
            + self.pages_of_files() * costs.page_of_file
    }

    /// The bytes that a kernel takes to make the overlays.
    fn bytes_for_overlays(&self, costs: &Costs) -> u64 {
        let layers = self.overlays.iter().map(|own| own.layers.len() as u64);
        let files = self.overlay_files.iter().flat_map(|all| &all.files);
        let files = files.map(|file| {
            let length = |name: &Option<Bytes>| name.as_ref().map_or(0, |name| name.0.len());
            // The file and its directory have the name.
            let bytes = 2 * file.name.0.len() + length(&file.data_at) + length(&file.redirect);
            let stands_for = file.lower.len() + usize::from(file.upper.is_some());
            costs.overlay_file + stands_for as u64 * costs.layer_file + bytes as u64 * costs.byte
        });
        self.overlays.len() as u64 * costs.overlay
            + layers.sum::<u64>() * costs.layer
            + files.sum::<u64>()
    }

    /// The bytes that a kernel takes to go on with its mounts of NFS.
    fn bytes_for_nfs(&self, costs: &Costs) -> u64 {
        let files = self.nfs_files.iter().flat_map(|all| &all.files);
        let files = files.map(|file| {
            let hidden = file.hidden.as_ref().map_or(0, |own| own.name.0.len());
            costs.nfs_file + (file.handle.0.len() + hidden) as u64 * costs.byte
        });
        let opens = self.nfs_opens.iter().map(|all| all.opens.len());
        let owners = self.nfs_locks.iter().map(|all| all.owners.len());
        self.nfs_mounts.len() as u64 * costs.nfs_mount
            + files.sum::<u64>()
            + opens.sum::<usize>() as u64 * costs.nfs_open
            + owners.sum::<usize>() as u64 * costs.nfs_owner
    }

    /// The bytes that a kernel takes to go on with its servers of NFS.
    fn bytes_for_nfs_servers(&self, costs: &Costs) -> u64 {
        let running = self
            .nfs_servers
            .iter()
            .filter_map(|own| own.running.as_ref());
        let servers = running.map(|own| {
            let workers = u64::from(own.workers) * costs.nfs_server_worker;
            costs.nfs_server + workers + own.name.0.len() as u64 * costs.byte
        });
        let of_clients = self.nfs_server_clients.iter().map(|all| {
            let clients = all.clients.iter().map(|one| &one.name);
            let before = all.before.iter().map(|one| &one.name);
            let names = clients.chain(before).chain(&all.leaving);
            let bytes: usize = names.clone().map(|name| name.0.len()).sum();
            names.count() as u64 * costs.nfs_server_client + bytes as u64 * costs.byte
        });
        let sessions = self.nfs_server_sessions.iter().map(|own| {
            let kept = own.slots.iter().filter_map(|slot| slot.kept.as_ref());
            let bytes: usize = kept.map(|kept| kept.0.len()).sum();
            costs.nfs_server_session
                + own.slots.len() as u64 * costs.nfs_server_slot
                + bytes as u64 * costs.byte
        });
        let of_opens = self.nfs_server_opens.iter().map(|all| {
            let opens = all.opens.iter();
            let opens = opens.map(|open| open.owner.0.len() + open.handle.0.len());
            let owners = all.owners.iter().map(|owner| owner.owner.0.len());
            let bytes: usize = opens.chain(owners).sum();
            all.opens.len() as u64 * costs.nfs_server_open
                + (all.owners.len() + all.revoked.len()) as u64 * costs.nfs_server_owner
                + all.locks.len() as u64 * costs.lock
                + bytes as u64 * costs.byte
        });
        let connections = self
            .nfs_server_connections
            .iter()
            .map(|own| costs.nfs_server_connection + u64::from(own.waiting) * costs.buffer_byte);
        servers.sum::<u64>()
            + of_clients.sum::<u64>()
            + sessions.sum::<u64>()
            + of_opens.sum::<u64>()
            + connections.sum::<u64>()
            + self.places_of_nfs_servers() * costs.nfs_server_place
    }

    /// How many places the tables of servers have at least.
    fn places_of_nfs_servers(&self) -> u64 {
        let clients = self.nfs_server_clients.iter();
        let clients = clients.map(|all| (all.net, all.clients.last().map(NfsServerClient::place)));
        let sessions = self.nfs_server_sessions.iter();
        let sessions = sessions.map(|own| (own.net, Some(own.place())));
        let opens = self.nfs_server_opens.iter();
        let opens = opens.map(|all| (all.net, all.opens.last().map(|open| open.place)));
        let owners = self.nfs_server_opens.iter();
        let owners = owners.map(|all| (all.net, all.owners.last().map(|owner| owner.place)));
        places_to(clients) + places_to(sessions) + places_to(opens) + places_to(owners)
    }

    /// The bytes that a kernel takes to go on with its servers of FUSE.
    fn bytes_for_fuse(&self, costs: &Costs) -> u64 {
        let files = self.fuse_files.iter().map(|all| all.files.len());
        let opens = self.fuse_opens.iter();
        let opens = opens.map(|all| all.opens.len() + all.devices.len());
        let owners = self.fuse_lock_owners.iter();
        let owners = owners.map(|all| all.tables.len() + all.files.len());
        self.fuse_connections.len() as u64 * costs.fuse_connection
            + files.sum::<usize>() as u64 * costs.fuse_file
            + opens.sum::<usize>() as u64 * costs.fuse_open
            + owners.sum::<usize>() as u64 * costs.fuse_lock_owner
    }

    /// The bytes that a kernel takes to make the disks that are made of files and
    /// of others.
    pub fn bytes_for_disks(&self, costs: &Costs) -> u64 {
        let files = self.loop_disks.iter().filter_map(|disk| disk.file.as_ref());
        let of_files = files.map(|file| {
            let partitions = file.partitions.len() as u64;
            costs.loop_file + partitions * costs.partition
        });
        let targets = &self.mapped_targets;
        let is_cipher = |target: &&MappedTarget| matches!(target.kind, TargetKind::Crypt(_));
        let ciphers = targets.iter().filter(is_cipher).count() as u64;
        let disks = self.loop_disks.len() + self.mapped_disks.len() + self.memory_disks.len();
        let stores = self
            .memory_disks
            .iter()
            .filter_map(|disk| disk.store.as_ref());
        // A place for each frame that the table may get.
        let of_stores = stores
            .clone()
            .map(|store| costs.memory_store + store.pages / 32);
        let has_others = stores
            .map(|store| &store.algorithm.0)
            .any(|name| name != MemoryDisk::FIRST_ALGORITHM);
        let frames = &self.memory_frames;
        let of_frames = frames.iter().map(|own| own.frames.len() as u64);
        disks as u64 * costs.made_disk
            + of_stores.sum::<u64>()
            + frames.len() as u64 * costs.memory_frames
            + of_frames.sum::<u64>() * costs.memory_frame
            + u64::from(has_others) * costs.other_algorithms
            + of_files.sum::<u64>()
            + targets.len() as u64 * costs.target
            + ciphers * costs.cipher
            + ciphers.min(1) * costs.ciphers
    }

    /// The bytes that a kernel takes to read where packets go, over what it takes
    /// for all that it reads, and to have it in its tables with the interfaces
    /// that are no cards.
    pub fn bytes_for_paths(&self, costs: &Costs) -> u64 {
        let of_timed = self.timed_routes.iter().map(|timed| &timed.route);
        let routes = || self.routes.iter().chain(of_timed.clone());
        let hops = routes().map(|route| match &route.way {
            RouteWay::Hops(hops) => hops.len(),
            RouteWay::Nexthop(_) => 0,
        });
        let members = self.nexthops.iter().map(|nexthop| match &nexthop.way {
            NexthopWay::Group(members) => members.len(),
            NexthopWay::Hop(_) | NexthopWay::Nowhere => 0,
        });
        let is_bridge = |one: &&MadeInterface| matches!(one.is, MadeOf::Bridge(_));
        let bridges = self.made_interfaces.iter().filter(is_bridge).count();
        let stations = self.bridge_stations.iter();
        let stations = stations.map(|some| some.stations.len() as u64);
        let sessions = self.wireguard_peers.iter().map(|peer| {
            let all = [&peer.previous, &peer.current, &peer.next];
            all.into_iter().flatten().count()
        });
        let prefixes = self
            .wireguard_prefixes
            .iter()
            .map(|some| some.prefixes.len());
        let queues = self.transmit_queues.iter();
        let disciplines = queues.map(|queue| queue.disciplines.len());
        self.tun_devices.len() as u64 * costs.tun_device
            + self.made_interfaces.len() as u64 * costs.made_interface
            + bridges as u64 * costs.bridge
            + self.bridge_ports.len() as u64 * costs.bridge_port
            + stations.sum::<u64>() * costs.bridge_station
            + self.wireguard_devices.len() as u64 * costs.wireguard_device
            + self.wireguard_peers.len() as u64 * costs.wireguard_peer
            + sessions.sum::<usize>() as u64 * costs.wireguard_session
            + prefixes.sum::<usize>() as u64 * costs.wireguard_prefix
            + disciplines.sum::<usize>() as u64 * costs.discipline
            + self.addresses.len() as u64 * costs.address
            + routes().count() as u64 * costs.route
            + hops.sum::<usize>() as u64 * costs.hop
            + self.nexthops.len() as u64 * costs.nexthop
            + members.sum::<usize>() as u64 * costs.member
            + self.rules.len() as u64 * costs.rule
            + self.neighbors.len() as u64 * costs.neighbor
    }

    /// The bytes that a kernel takes to make the packet filter and its
    /// connections, over what it takes for all that it reads.
    pub fn bytes_for_packets(&self) -> u64 {
        let rules = self.packet_filter.iter().map(|part| part.memory);
        let connections = self.tracked_connections.iter().map(|part| part.memory);
        rules.chain(connections).sum()
    }

    /// Of files in memory.
    fn pages_of_files(&self) -> u64 {
        let inodes = self.memory_inodes.iter().flat_map(|all| &all.inodes);
        let objects = inodes.filter_map(|inode| match &inode.node {
            MemoryNode::File(file) => Some(Owner::Object(file.object)),
            _ => None,
        });
        let runs = objects.flat_map(|owner| self.runs_of(owner)).flatten();
        runs.map(|run| u64::from(run.count)).sum()
    }

    /// The bytes that a kernel takes to make the programs, besides the pages
    /// that they have.
    pub fn bytes_to_go_on(&self, costs: &Costs) -> u64 {
        let mappings: usize = self.spaces.iter().map(|space| space.mappings.len()).sum();
        let of_processes = self.processes.iter().map(|process| &process.pending);
        let of_threads = self.threads.iter().map(|thread| &thread.pending);
        let signals: usize = of_processes.chain(of_threads).map(Vec::len).sum();
        let of_users = self.credentials.iter().map(|own| own.others.len());
        let of_tcp = self.tcp_sockets.iter().map(|own| own.groups.len());
        let of_udp = self.udp_sockets.iter().map(|own| own.groups.len());
        let of_raw = self.raw_sockets.iter().map(|own| own.groups.len());
        let of_sockets = of_tcp.chain(of_udp).chain(of_raw);
        let of_peers = self.unix_sockets.iter().flat_map(|socket| &socket.peer);
        let of_peers = of_peers.map(|peer| peer.groups.len());
        let groups: usize = of_users.chain(of_sockets).chain(of_peers).sum();
        let descriptors = self.descriptors.iter().map(|table| {
            let last = table.descriptors.last();
            last.map_or(0, |last| (u64::from(last.number) + 1).next_power_of_two())
        });
        let objects = self.pipes.len()
            + self.eventfds.len()
            + self.timerfds.len()
            + self.epolls.len()
            + self.timers.len()
            + self.gone.len()
            + self
                .autofs
                .iter()
                .map(|own| own.requests.len())
                .sum::<usize>();
        let of_messages = self.messages.iter().map(|some| some.messages.len());
        let attributes = || {
            let of_unix = self.unix_sockets.iter().flat_map(|own| &own.attributes);
            let of_others = self.socket_attributes.iter();
            of_unix.chain(of_others.flat_map(|own| &own.attributes))
        };
        let of_attributes = attributes().map(|one| (one.name.0.len() + one.value.0.len()) as u64);
        let attributes = attributes().count();
        let of_sockets = self.unix_sockets.iter().map(|socket| socket.waiting);
        let of_sockets = of_sockets.chain(of_attributes);
        let datagrams = self.datagrams.iter().map(|some| some.datagrams.len());
        let datagrams = datagrams.sum::<usize>() + self.sent_datagrams.len();
        let of_udp = self.udp_sockets.iter().map(|socket| &socket.joined);
        let of_raw = self.raw_sockets.iter().map(|socket| &socket.joined);
        let joined = of_udp.chain(of_raw).flatten();
        let joined: usize = joined.map(|group| 1 + group.sources.len()).sum();
        let reports = self.group_reports.iter().map(|own| {
            let less = own.less.as_ref();
            1 + less.map_or(0, |less| less.sources.len())
        });
        let joined = joined + reports.sum::<usize>();
        let of_sent = self.sent_datagrams.iter().map(|sent| {
            let told = sent.told.iter().map(|told| told.data.0.len());
            (sent.data.0.len() + told.sum::<usize>()) as u64
        });
        let of_datagrams = self.takers_of_datagrams().map(|(_, waiting)| waiting);
        let of_frames = self.takers_of_frames().map(|(_, waiting)| waiting);
        let of_notices = self.takers_of_notices().map(|(_, waiting)| waiting);
        let of_datagrams = of_datagrams.chain(of_frames).chain(of_notices);
        let of_datagrams = of_datagrams.chain(of_sent).sum::<u64>();
        let link_sockets =
            self.packet_sockets.len() + self.netlink_sockets.len() + self.tun_queues.len();
        let members = self.packet_sockets.iter();
        let members: usize = members.map(|socket| socket.members.len()).sum();
        let frames: usize = self.frames.iter().map(|some| some.frames.len()).sum();
        let notices: usize = self.notices.iter().map(|some| some.notices.len()).sum();
        let filters = self.socket_filters.iter();
        let instructions: usize = filters.map(|filter| filter.program.len()).sum();
        let on_their_way = self.messages.iter().flat_map(|some| &some.messages);
        let on_their_way: usize = on_their_way.map(|message| message.files.len()).sum();
        let interests: usize = self.interests.iter().map(|some| some.interests.len()).sum();
        let handles = || self.handles.iter().flat_map(|some| &some.handles);
        let served = handles().filter(|handle| handle.serves.is_some());
        let blocks = self.native_queues.iter().map(|own| {
            let last = own.lent.last();
            last.map_or(0, |last| u64::from(last.block) + 1)
        });
        let queue_events: usize = self.queue_events.iter().map(|some| some.events.len()).sum();
        let ring_pages = self.io_rings.iter();
        let ring_pages =
            ring_pages.map(|own| u64::from(own.shared.pages) + u64::from(own.requests.pages));
        let ring_pages = ring_pages.chain(self.packet_rings.iter().map(|own| {
            let ring = own.ring.as_ref();
            ring.map_or(0, |ring| u64::from(ring.memory.pages))
        }));
        let kept_results: usize = self.io_rings.iter().map(|own| own.kept.len()).sum();
        let pipe_pages = self.pipes.iter().map(|pipe| pipe.waiting.div_ceil(PAGE));
        let connections = || self.tcp_connections.iter();
        let sent = connections().map(|at| {
            let flight = &at.flight;
            flight.sent.len() + flight.arrived.len() + flight.lost.len() + flight.repeats.len()
        });
        let queues = connections().flat_map(|connection| connection.queues());
        let queues = queues.map(|len| {
            let len = u64::from(len);
            len.div_ceil(PART as u64) * costs.buffer + in_buffers(len) * costs.buffer_byte
        });
        let (mut runs, mut shared) = (0, 0);
        for part in &self.runs {
            match self.is_shared_memory(&part.owner) {
                true => {
                    shared += part
                        .runs
                        .iter()
                        .map(|run| u64::from(run.count))
                        .sum::<u64>()
                }
                false => {
                    runs += part
                        .runs
                        .iter()
                        .filter(|run| listed(&part.owner, run))
                        .count()
                }
            }
        }
        let tables = self.spaces.iter().map(|space| {
            let own = Owner::Space(space.number);
            let runs = self.runs.iter().filter(move |runs| runs.owner == own);
            let runs = runs.flat_map(|runs| &runs.runs);
            let of_frames = tables(runs.map(|run| (run.page, run.count)));
            // Many a table has pages of both kinds, and counts twice.
            match self.swapped_of(space.number) {
                [] => of_frames,
                swapped => {
                    let runs = swapped.iter().flat_map(|part| &part.runs);
                    of_frames + tables(runs.map(|run| (run.page, run.count)))
                }
            }
        });
        let areas = self.swap_areas.iter().map(|area| {
            costs.swap_area
                + u64::from(area.slots) * costs.swap_slot
                + u64::from(area.pieces) * costs.swap_piece
        });
        let shared = shared.saturating_sub(self.pages_of_files());
        let is_file = |object: &&Object| matches!(object.contents, Contents::File(_));
        let files = self.files.len() + self.objects.iter().filter(is_file).count();
        let locks: usize = self.locks.iter().map(|own| own.locks.len()).sum();
        let locked = self.locks.len() + self.leases.len();
        let watches: usize = self.watches.iter().map(|own| own.watches.len()).sum();
        let events = self.heard.iter().flat_map(|own| &own.events);
        let events = events.map(|event| costs.event + event.name.0.len() as u64 * costs.byte);
        let of_keys = self.keys.iter().map(|key| {
            let bytes = key.description.0.len() + key.payload.0.len();
            costs.key + key.links.len() as u64 * costs.link + bytes as u64 * costs.byte
        });
        let of_filters = self.call_filters.iter().map(|filter| {
            let instructions = filter.program.0.len() / INSTRUCTION_BYTES;
            costs.filter + instructions as u64 * costs.call_instruction
        });
        let of_limits = self.limits.iter().map(|limits| {
            let filters = match &limits.limit {
                CallLimit::Strict => 0,
                CallLimit::Filters(filters) => filters.len(),
            };
            costs.limits + filters as u64 * costs.limit
        });
        let namespaces = self.user_namespaces.iter().map(|own| {
            let extents = own.users.iter().chain(&own.groups).map(Vec::len);
            costs.user_namespace + extents.sum::<usize>() as u64 * costs.extent
        });
        let numbers = self.namespaces.iter().map(|own| match &own.kind {
            Kind::Numbers(numbers) => numbers.all.len(),
            Kind::Names(_)
            | Kind::Mounts
            | Kind::Groups(_)
            | Kind::Ipc
            | Kind::Net
            | Kind::Time(_) => 0,
        });
        let copies = self.objects.iter().map(|object| match object.contents {
            Contents::VdsoInTime(_) => object.len,
            _ => 0,
        });
        let nets = self.namespaces.iter().filter(|own| own.kind == Kind::Net);
        let of_nets = self.net_namespaces.iter().map(|own| {
            let bytes = own.settings.iter();
            let bytes = bytes.map(|own| own.path.0.len() + own.value.0.len());
            let parts = own.others.len() + own.settings.len();
            parts as u64 * costs.net_part + bytes.sum::<usize>() as u64 * costs.byte
        });
        let on_screens = self.screens.iter().map(|own| {
            let texts = [false, true].map(|is_hidden| self.text_of(own.terminal, is_hidden));
            let lines = texts.iter().copied().flatten().flat_map(|text| &text.lines);
            let has_some = lines.clone().filter(|&&len| len != 0);
            costs.screen
                + lines.count() as u64 * costs.screen_line
                + has_some.count() as u64 * u64::from(own.columns) * costs.cell
        });
        let typed = self.terminals.iter().map(|own| match &own.input {
            Typed::Lines(own) => {
                let lines = own.lines.iter().map(|line| line.0.len());
                lines.sum::<usize>() + own.editing.0.len()
            }
            Typed::Raw(bytes) => bytes.0.len(),
        });
        let lines = self.terminals.iter().map(|own| match &own.input {
            Typed::Lines(own) => own.lines.len(),
            Typed::Raw(_) => 0,
        });
        let said = self.pseudo_terminals.iter().map(|own| own.output.0.len());
        let in_terminals = typed.chain(said).sum::<usize>() as u64;
        let in_ipc = self.bytes_for_ipc(costs);
        let rules = self.landlock_rules.iter();
        let rules = rules.map(|own| own.files.len() + own.ports.len());
        let unread = self.unread.iter().map(|own| own.text.0.len() as u64);
        let of_consoles = self.virtual_consoles.iter().map(VirtualConsole::bytes);
        let keys = self.consoles.iter().flat_map(|all| &all.keys);
        let of_consoles = of_consoles.chain(keys.map(Keymap::bytes));
        let requests = self.requests.iter().map(|own| 1 + own.polls.len());
        let payers: usize = self.payers.iter().map(|some| some.payers.len()).sum();
        costs.once
            + self.threads.len() as u64 * costs.thread
            + self.processes.len() as u64 * costs.process
            + mappings as u64 * costs.mapping
            + files as u64 * costs.file
            + locked as u64 * costs.locked
            + locks as u64 * costs.lock
            + objects as u64 * costs.object
            + self.tcp_sockets.len() as u64 * costs.socket
            + (self.udp_sockets.len() + self.raw_sockets.len()) as u64 * costs.datagram_socket
            + link_sockets as u64 * costs.link_socket
            + (datagrams + frames + notices + joined + members) as u64 * costs.datagram
            + of_datagrams * costs.byte
            + instructions as u64 * costs.instruction
            + self.unix_sockets.len() as u64 * costs.unix_socket
            + (of_messages.sum::<usize>() + attributes) as u64 * costs.message
            + of_sockets.sum::<u64>() * costs.byte
            + on_their_way as u64 * costs.message_file
            + self.tcp_connections.len() as u64 * costs.connection
            + self.tcp_closed.len() as u64 * costs.closed_connection
            + sent.sum::<usize>() as u64 * costs.sent
            + queues.sum::<u64>()
            + pipe_pages.sum::<u64>() * costs.pipe_page
            + interests as u64 * costs.interest
            + self.native_queues.len() as u64 * costs.native_queue
            + blocks.sum::<u64>() * costs.block
            + handles().count() as u64 * costs.place
            + served.count() as u64 * costs.served
            + queue_events as u64 * costs.queue_event
            + self.io_rings.len() as u64 * costs.io_ring
            + ring_pages.sum::<u64>() * costs.ring_page
            + kept_results as u64 * costs.kept_result
            + watches as u64 * costs.watch
            + events.sum::<u64>()
            + of_keys.sum::<u64>()
            + of_filters.sum::<u64>()
            + of_limits.sum::<u64>()
            + namespaces.sum::<u64>()
            + copies.sum::<u64>() * costs.byte
            + nets.count() as u64 * costs.net
            + of_nets.sum::<u64>()
            + (self.namespaces.len() + self.apart_trees.len()) as u64 * costs.namespace
            + numbers.sum::<usize>() as u64 * costs.number
            + self.views.len() as u64 * costs.view
            + self.layers.len() as u64 * costs.landlock_layer
            + self.rulesets.len() as u64 * costs.ruleset
            + rules.sum::<usize>() as u64 * costs.landlock_rule
            + in_ipc
            + self.pseudo_terminals.len() as u64 * costs.terminal
            + lines.sum::<usize>() as u64 * costs.line
            + on_screens.sum::<u64>()
            + (unread.sum::<u64>() + in_terminals + of_consoles.sum::<usize>() as u64) * costs.byte
            + self.bytes_for_groups(costs)
            + self.bytes_for_bpf(costs)
            + payers as u64 * costs.payer
            + areas.sum::<u64>()
            + self.group_openings.len() as u64 * costs.object
            + requests.sum::<usize>() as u64 * costs.object
            + descriptors.sum::<u64>() * costs.descriptor
            + groups as u64 * costs.group
            + signals as u64 * costs.signal
            + runs as u64 * costs.run
            + shared * costs.shared_page
            + tables.sum::<u64>() * costs.table
    }

    /// The bytes that a kernel takes to make the control groups.
    fn bytes_for_groups(&self, costs: &Costs) -> u64 {
        let groups = self.control_groups.iter();
        let names = groups.clone().map(|group| 2 * group.name.0.len());
        let files = self.group_files.iter();
        let disks = self.group_disks.iter().map(|own| own.disks.len());
        let inodes = files.clone().map(|file| &file.inode);
        let inodes = groups.map(|group| &group.directory).chain(inodes);
        let attributes = inodes.flat_map(|inode| &inode.attributes);
        let bytes = attributes
            .clone()
            .map(|one| one.name.0.len() + one.value.0.len());
        self.control_groups.len() as u64 * costs.control_group
            + files.len() as u64 * costs.inode
            + disks.sum::<usize>() as u64 * costs.group_disk
            + attributes.count() as u64 * costs.attribute
            + (names.sum::<usize>() + bytes.sum::<usize>()) as u64 * costs.byte
    }

    /// The bytes that a kernel takes to make the BPF programs and their maps.
    fn bytes_for_bpf(&self, costs: &Costs) -> u64 {
        let maps = self.bpf_maps.iter();
        let bytes = maps.clone().map(|map| map.entries.0.len() as u64);
        let apart = maps.filter(|map| map.kind != BpfMapKind::Array);
        let entries = apart.map(|map| map.entries.0.len() / map.entry_room().max(1));
        let instructions = self.bpf_programs.iter();
        let instructions =
            instructions.map(|program| program.instructions.0.len() / BpfProgram::INSTRUCTION);
        let has_loops = |program: &BpfProgram| {
            matches!(program.purpose, BpfPurpose::Filter | BpfPurpose::Sockets(_))
        };
        let check = match self.bpf_programs.iter().any(has_loops) {
            true => costs.bpf_check,
            false => 0,
        };
        check
            + self.bpf_maps.len() as u64 * costs.bpf_map
            + entries.sum::<usize>() as u64 * costs.bpf_entry
            + bytes.sum::<u64>() * costs.byte
            + self.bpf_programs.len() as u64 * costs.bpf_program
            + instructions.sum::<usize>() as u64 * costs.bpf_instruction
            + self.group_programs.len() as u64 * costs.bpf_programs
    }

    /// Of the objects of System V, but for the files that have shared memory.
    fn bytes_for_ipc(&self, costs: &Costs) -> u64 {
        let objects = self.segments.len()
            + self.semaphore_sets.len()
            + self.message_queues.len()
            + self.posix_queues.len();
        let sets = || self.semaphore_sets.iter();
        let semaphores = sets().map(|set| set.semaphores.len());
        // Each owner has room for all semaphores of a set.
        let undos = self.semaphore_undos.iter().map(|undo| {
            let set = self
                .semaphore_sets
                .binary_search_by_key(&undo.set, |set| set.number);
            costs.ipc_object
                + set.map_or(0, |at| self.semaphore_sets[at].semaphores.len()) as u64
                    * costs.semaphore_undo
        });
        let waits = self.semaphore_waits.iter().map(|own| match &own.now {
            WaitNow::For(waited) => waited.operations.len(),
            WaitNow::Done | WaitNow::Failed(_) => 0,
        });
        let queues = self
            .message_queues
            .iter()
            .map(|queue| queue.letters.len() as u64 * costs.message + queue.waiting() * costs.byte);
        let posix = self
            .posix_queues
            .iter()
            .map(|queue| queue.letters.len() as u64 * costs.message + queue.waiting() * costs.byte);
        self.ipc.len() as u64 * costs.ipc
            + (objects + self.semaphore_waits.len()) as u64 * costs.ipc_object
            + waits.sum::<usize>() as u64 * costs.semaphore_operation
            + semaphores.sum::<usize>() as u64 * costs.semaphore
            + undos.sum::<u64>()
            + queues.sum::<u64>()
            + posix.sum::<u64>()
    }

    /// Whether `owner` is memory without a file. The objects are in the order
    /// of their numbers.
    fn is_shared_memory(&self, owner: &Owner) -> bool {
        let Owner::Object(number) = *owner else {
            return false;
        };
        let at = self.objects.binary_search_by_key(&number, |own| own.number);
        at.is_ok_and(|at| matches!(self.objects[at].contents, Contents::Memory(_)))
    }
}

/// How many places there are in the tables of all servers, each up to its last.
/// `last` has the highest place of each section, behind the number of the
/// server, in order.
fn places_to(last: impl Iterator<Item = (u32, Option<u32>)>) -> u64 {
    let (mut all, mut of_one, mut server) = (0, 0, None);
    for (net, place) in last {
        if server != Some(net) {
            all += of_one;
            (server, of_one) = (Some(net), 0);
        }
        of_one = of_one.max(place.map_or(0, |place| u64::from(place) + 1));
    }
    all + of_one
}

/// The memory of `len` bytes in buffers of [`PART`], of which the last may have
/// room for twice what is in it.
fn in_buffers(len: u64) -> u64 {
    let rest = match len % PART as u64 {
        0 => 0,
        rest => rest.next_power_of_two(),
    };
    len / PART as u64 * PART as u64 + rest
}

/// Whether the next kernel keeps a list with `run`, and not only the entries of
/// page tables.
fn listed(owner: &Owner, run: &Run) -> bool {
    matches!(owner, Owner::Object(_)) || run.marks.contains(RunMarks::COPIED)
}

/// How many page tables lead to `runs` of a page and of how many follow it,
/// which are in order.
fn tables(runs: impl Iterator<Item = (u64, u32)>) -> u64 {
    let mut next = [0; LEVELS.len()];
    let mut count = 1;
    for (page, pages) in runs {
        let last = page + u64::from(pages).saturating_sub(1);
        for (next, bits) in next.iter_mut().zip(LEVELS) {
            let Range { start, end } = (page >> bits).max(*next)..(last >> bits) + 1;
            count += end.saturating_sub(start);
            *next = end.max(*next);
        }
    }
    count
}

#[cfg(test)]
impl Costs {
    /// Nothing but `change`, which says what each costs.
    pub fn of(change: impl FnOnce(&mut Costs)) -> Costs {
        let mut costs = Costs {
            once: 0,
            thread: 0,
            process: 0,
            mapping: 0,
            file: 0,
            locked: 0,
            lock: 0,
            object: 0,
            socket: 0,
            datagram_socket: 0,
            link_socket: 0,
            datagram: 0,
            instruction: 0,
            unix_socket: 0,
            message: 0,
            message_file: 0,
            byte: 0,
            connection: 0,
            closed_connection: 0,
            sent: 0,
            buffer: 0,
            buffer_byte: 0,
            pipe_page: 0,
            interest: 0,
            native_queue: 0,
            block: 0,
            place: 0,
            served: 0,
            queue_event: 0,
            io_ring: 0,
            ring_page: 0,
            kept_result: 0,
            watch: 0,
            event: 0,
            descriptor: 0,
            group: 0,
            key: 0,
            link: 0,
            filter: 0,
            call_instruction: 0,
            limits: 0,
            limit: 0,
            user_namespace: 0,
            extent: 0,
            namespace: 0,
            net: 0,
            net_part: 0,
            number: 0,
            landlock_layer: 0,
            ruleset: 0,
            landlock_rule: 0,
            ipc: 0,
            ipc_object: 0,
            semaphore: 0,
            semaphore_undo: 0,
            semaphore_operation: 0,
            view: 0,
            terminal: 0,
            line: 0,
            screen: 0,
            screen_line: 0,
            cell: 0,
            signal: 0,
            run: 0,
            shared_page: 0,
            table: 0,
            page_of_file: 0,
            inode: 0,
            name: 0,
            attribute: 0,
            mount: 0,
            named_file: 0,
            overlay: 0,
            layer: 0,
            overlay_file: 0,
            layer_file: 0,
            nfs_mount: 0,
            nfs_file: 0,
            nfs_open: 0,
            nfs_owner: 0,
            nfs_server: 0,
            nfs_server_worker: 0,
            nfs_server_client: 0,
            nfs_server_session: 0,
            nfs_server_slot: 0,
            nfs_server_open: 0,
            nfs_server_owner: 0,
            nfs_server_connection: 0,
            nfs_server_place: 0,
            fuse_connection: 0,
            fuse_file: 0,
            fuse_open: 0,
            fuse_lock_owner: 0,
            control_group: 0,
            group_disk: 0,
            payer: 0,
            swap_area: 0,
            swap_slot: 0,
            swap_piece: 0,
            tun_device: 0,
            made_interface: 0,
            bridge: 0,
            bridge_port: 0,
            bridge_station: 0,
            wireguard_device: 0,
            wireguard_peer: 0,
            wireguard_session: 0,
            wireguard_prefix: 0,
            discipline: 0,
            address: 0,
            route: 0,
            hop: 0,
            nexthop: 0,
            member: 0,
            rule: 0,
            neighbor: 0,
            bpf_map: 0,
            bpf_entry: 0,
            bpf_program: 0,
            bpf_instruction: 0,
            bpf_check: 0,
            bpf_programs: 0,
            made_disk: 0,
            memory_store: 0,
            memory_frames: 0,
            memory_frame: 0,
            other_algorithms: 0,
            partition: 0,
            loop_file: 0,
            target: 0,
            cipher: 0,
            ciphers: 0,
        };
        change(&mut costs);
        costs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parts::Runs;

    fn count(runs: &[(u64, u32)]) -> u64 {
        tables(runs.iter().copied())
    }

    #[test]
    fn no_table_counts_twice() {
        assert_eq!(count(&[]), 1);
        assert_eq!(count(&[(0, 1)]), 4);
        assert_eq!(count(&[(0, 1), (5, 2), (511, 1)]), 4);
        assert_eq!(count(&[(0, 1), (512, 1)]), 5);
        assert_eq!(count(&[(511, 2)]), 5);
        assert_eq!(count(&[(0, 512 * 3)]), 6);
        assert_eq!(count(&[(0, 1), (1 << 18, 1), (1 << 27, 1)]), 1 + 3 + 3 + 2);
    }

    /// One without the bytes that a test adds.
    fn sample() -> Record {
        let mut record = crate::tests::sample::x86();
        let events = record.heard.iter_mut().flat_map(|own| &mut own.events);
        events.for_each(|event| event.name.0.clear());
        record.unread.clear();
        record.consoles = None;
        record.virtual_consoles.clear();
        for group in &mut record.control_groups {
            group.name.0.clear();
            group.directory.attributes.clear();
        }
        record.group_files.clear();
        record.bpf_maps.clear();
        for key in &mut record.keys {
            key.description.0.clear();
            key.payload.0.clear();
        }
        for terminal in &mut record.terminals {
            terminal.input = Typed::Raw(Default::default());
        }
        for own in &mut record.pseudo_terminals {
            own.output.0.clear();
        }
        record.message_queues.clear();
        record.posix_queues.clear();
        record
    }

    #[test]
    fn everything_counts() {
        let record = sample();
        let count = |change: fn(&mut Costs)| record.bytes_to_go_on(&Costs::of(change));
        let lens = |lens: &mut dyn Iterator<Item = usize>| lens.sum::<usize>() as u64;
        assert_eq!(count(|costs| costs.once = 7), 7);
        assert_eq!(count(|costs| costs.thread = 1), record.threads.len() as u64);
        assert_eq!(
            count(|costs| costs.process = 1),
            record.processes.len() as u64
        );
        assert_eq!(
            count(|costs| costs.mapping = 1),
            lens(&mut record.spaces.iter().map(|space| space.mappings.len()))
        );
        // Three are mapped.
        let files = record.files.len() as u64 + 3;
        assert_eq!(count(|costs| costs.file = 1), files);
        let locks = lens(&mut record.locks.iter().map(|own| own.locks.len()));
        assert_eq!(count(|costs| costs.lock = 1), locks);
        let watches = lens(&mut record.watches.iter().map(|own| own.watches.len()));
        assert_eq!(count(|costs| costs.watch = 1), watches);
        let events = lens(&mut record.heard.iter().map(|own| own.events.len()));
        assert_eq!(count(|costs| costs.event = 1), events);
        let mut named = record.clone();
        named.heard[0].events[1].name.0 = alloc::vec![b'x'; 30];
        let more = |named: &Record| {
            let count = |record: &Record| record.bytes_to_go_on(&Costs::of(|costs| costs.byte = 1));
            count(named) - count(&record)
        };
        assert_eq!(more(&named), 30);
        named.unread = crate::tests::sample::x86().unread;
        assert_eq!(more(&named), 30 + 11);
        named.keys = crate::tests::sample::x86().keys;
        assert_eq!(more(&named), 30 + 11 + 36);
        assert_eq!(count(|costs| costs.key = 1), record.keys.len() as u64);
        assert_eq!(count(|costs| costs.link = 1), 3);
        assert_eq!(count(|costs| costs.filter = 1), 2);
        assert_eq!(count(|costs| costs.call_instruction = 1), 3);
        assert_eq!(count(|costs| costs.limits = 1), 3);
        assert_eq!(count(|costs| costs.limit = 1), 3);
        // `yes`, an end of file and `half` three times, `raw`, and `login: `.
        named.terminals = crate::tests::sample::x86().terminals;
        named.pseudo_terminals = crate::tests::sample::x86().pseudo_terminals;
        assert_eq!(more(&named), 30 + 11 + 36 + 3 * 8 + 3 + 7);
        assert_eq!(count(|costs| costs.terminal = 1), 2);
        let mut shown = record.clone();
        shown.consoles = crate::tests::sample::x86().consoles;
        // The symbols of 256 keys, the text of one and an accent.
        assert_eq!(more(&shown), 512 + 4 + 12);
        shown.virtual_consoles = crate::tests::sample::x86().virtual_consoles;
        // Two glyphs of 4 bytes and two characters.
        assert_eq!(more(&shown), 512 + 4 + 12 + 8 + 8);
        let lines = named.bytes_to_go_on(&Costs::of(|costs| costs.line = 1));
        assert_eq!(lines, 3 * 2);
        assert_eq!(count(|costs| costs.screen = 1), 1);
        // Three lines on the page that is hidden, and two of 80 cells each.
        assert_eq!(count(|costs| costs.screen_line = 1), 5);
        assert_eq!(count(|costs| costs.cell = 1), 3 * 80);
        assert_eq!(count(|costs| costs.user_namespace = 1), 2);
        assert_eq!(count(|costs| costs.extent = 1), 4);
        assert_eq!(count(|costs| costs.namespace = 1), 8 + 1);
        assert_eq!(count(|costs| costs.net = 1), 1);
        assert_eq!(count(|costs| costs.net_part = 1), 3 + 2);
        assert_eq!(count(|costs| costs.number = 1), 3);
        assert_eq!(count(|costs| costs.ipc = 1), 2);
        // Two segments, three sets, what somebody takes back in two, and who
        // waits.
        assert_eq!(count(|costs| costs.ipc_object = 1), 8);
        assert_eq!(count(|costs| costs.semaphore_operation = 1), 2);
        assert_eq!(count(|costs| costs.semaphore = 1), 5);
        assert_eq!(count(|costs| costs.semaphore_undo = 1), 4);
        let mut queued = record.clone();
        queued.message_queues = crate::tests::sample::x86().message_queues;
        assert_eq!(more(&queued), 8);
        let messages = |costs: &mut Costs| (costs.ipc_object, costs.message) = (1, 10);
        let of_queues = queued.bytes_to_go_on(&Costs::of(messages)) - count(messages);
        assert_eq!(of_queues, 2 + 3 * 10);
        queued.message_queues.clear();
        queued.posix_queues = crate::tests::sample::x86().posix_queues;
        assert_eq!(more(&queued), 9);
        let of_queues = queued.bytes_to_go_on(&Costs::of(messages)) - count(messages);
        assert_eq!(of_queues, 2 + 3 * 10);
        assert_eq!(count(|costs| costs.view = 1), 2);
        assert_eq!(count(|costs| costs.landlock_layer = 1), 3);
        assert_eq!(count(|costs| costs.ruleset = 1), 2);
        // Two for files and two for ports.
        assert_eq!(count(|costs| costs.landlock_rule = 1), 4);
        let locked = record.locks.len() + record.leases.len();
        assert_eq!(count(|costs| costs.locked = 1), locked as u64);
        // Three pipes, of which one has bytes, an eventfd, a timerfd, two epolls,
        // four timers, two that are gone, two requests to an autofs and an
        // opening that looks at a control group, a context of `io_setup` and
        // three requests of it.
        assert_eq!(count(|costs| costs.object = 1), 20);
        assert_eq!(count(|costs| costs.pipe_page = 1), 1);
        assert_eq!(
            count(|costs| costs.unix_socket = 1),
            record.unix_sockets.len() as u64
        );
        // Four of them are attributes, whose bytes are among those.
        let mut of_messages = record.messages.iter().map(|some| some.messages.len());
        assert_eq!(count(|costs| costs.message = 1), lens(&mut of_messages) + 4);
        let waiting = record.unix_sockets.iter().map(|socket| socket.waiting);
        let of_attributes = [
            "user.what".len() + "for".len(),
            "user.origin".len() + "a".len(),
            "user.job".len(),
            "user.of".len() + 2,
        ];
        let of_attribute: usize = of_attributes.iter().sum();
        assert_eq!(
            count(|costs| costs.byte = 1),
            // The last are those of UDP, of a raw socket, of frames, of
            // netlink, of a TUN device, of the settings of a namespace and of a
            // copy of the vDSO.
            waiting.sum::<u64>() + of_attribute as u64 + 16 + 3 + 14 + 8 + 33 + 48 + 0x2000
        );
        assert_eq!(count(|costs| costs.message_file = 1), 2);
        let groups = record.control_groups.len() as u64;
        assert_eq!(count(|costs| costs.control_group = 1), groups);
        assert_eq!(count(|costs| costs.payer = 1), 3);
        assert_eq!(count(|costs| costs.swap_area = 1), 2);
        assert_eq!(count(|costs| costs.swap_slot = 1), 128);
        assert_eq!(count(|costs| costs.swap_piece = 1), 4);
        assert_eq!(count(|costs| costs.instruction = 1), 2);
        assert_eq!(count(|costs| costs.interest = 1), 5);
        assert_eq!(
            count(|costs| costs.group = 1),
            // Those of a peer are one more.
            lens(&mut record.credentials.iter().map(|own| own.others.len()))
                + lens(&mut record.tcp_sockets.iter().map(|own| own.groups.len()))
                + lens(&mut record.udp_sockets.iter().map(|own| own.groups.len()))
                + lens(&mut record.raw_sockets.iter().map(|own| own.groups.len()))
                + 1
        );
        assert_eq!(
            count(|costs| costs.socket = 1),
            record.tcp_sockets.len() as u64
        );
        let pending = record.processes.iter().map(|process| process.pending.len());
        let mut pending = pending.chain(record.threads.iter().map(|one| one.pending.len()));
        assert_eq!(count(|costs| costs.signal = 1), lens(&mut pending));
        assert!(count(|costs| costs.table = 1) > record.spaces.len() as u64);
    }

    #[test]
    fn what_control_groups_have_counts() {
        let record = crate::tests::sample::x86();
        let without = {
            let mut record = record.clone();
            record.control_groups.clear();
            record.group_files.clear();
            record.group_disks.clear();
            record
        };
        let count = |change: fn(&mut Costs)| {
            let count = |record: &Record| record.bytes_to_go_on(&Costs::of(change));
            count(&record) - count(&without)
        };
        assert_eq!(count(|costs| costs.inode = 1), 1);
        assert_eq!(count(|costs| costs.group_disk = 1), 2);
        // A group and one of its files have the same.
        assert_eq!(count(|costs| costs.attribute = 1), 2);
        let of_attributes = 2 * ("user.delegate".len() + "1".len());
        let names = "system.slice".len() + 2 * "epitaph.service".len();
        assert_eq!(
            count(|costs| costs.byte = 1),
            (of_attributes + 2 * names) as u64
        );
    }

    #[test]
    fn bpf_counts() {
        let record = crate::tests::sample::x86();
        let count = |change: fn(&mut Costs)| record.bytes_for_bpf(&Costs::of(change));
        assert_eq!(count(|costs| costs.bpf_map = 1), 3);
        // Two of those that are no array.
        assert_eq!(count(|costs| costs.bpf_entry = 1), 4);
        assert_eq!(count(|costs| costs.byte = 1), 32 + 2 * 11 + 2 * 16);
        assert_eq!(count(|costs| costs.bpf_program = 1), 4);
        assert_eq!(count(|costs| costs.bpf_instruction = 1), 7 + 2 + 2 + 2);
        assert_eq!(count(|costs| costs.bpf_check = 1), 1);
        assert_eq!(count(|costs| costs.bpf_programs = 1), 4);
        let all = |record: &Record| record.bytes_to_go_on(&Costs::of(|costs| costs.bpf_map = 1));
        assert_eq!(all(&record), 3);
    }

    #[test]
    fn files_in_memory_count() {
        let record = sample();
        let count = |change: fn(&mut Costs)| record.bytes_for_files(&Costs::of(change));
        let names = &record.memory_names;
        let names: Vec<_> = names.iter().flat_map(|all| &all.names).collect();
        let bytes_of_names: usize = names.iter().map(|name| name.name.0.len()).sum();
        let attributes = &record.memory_attributes[0].attributes;
        let of_attributes = attributes
            .iter()
            .map(|one| one.name.0.len() + one.value.0.len());
        let named = &record.named_files;
        let bytes_of_named: usize = named.iter().map(|file| file.name.0.len()).sum();
        let inodes = &record.memory_inodes[0].inodes;
        let of_inodes = inodes.iter().map(|inode| {
            let target = match &inode.node {
                MemoryNode::Link(target) => target.0.len(),
                _ => 0,
            };
            target + inode.access.0.len() + inode.default_access.0.len()
        });
        let of_inodes: usize = of_inodes.sum();
        assert_ne!(of_inodes, 0);
        let sources = record.mounted_filesystems.iter();
        let sources = sources.filter_map(|own| own.source.as_ref());
        let sources: usize = sources.map(|source| source.0.len()).sum();
        // `srv`, `www`, and `link`, which leads to `/mnt`.
        let of_autofs = 3 + 3 + 4 + 4;
        // `etc` and `hosts`, each twice, and where a file was and where its data is.
        let of_overlay = 2 * (3 + 5) + "/was/there".len() + "/objects/ab".len();
        let bytes = 2 * bytes_of_names + of_attributes.sum::<usize>() + bytes_of_named;
        // The handles, and the name of the file that lost its own.
        let of_nfs = 3 * 28 + ".nfs0000000000000005".len();
        // The names of the server and of clients, two answers, and three opens with
        // their handles and three owners of locks.
        let of_server = "host".len() + 31 + 2 * "an answer".len() + 3 * (1 + 6) + 3 * 5;
        let bytes = bytes + of_inodes + sources + of_autofs + of_overlay + of_nfs + of_server;
        let bytes = bytes as u64;
        assert_eq!(count(|costs| costs.byte = 1), bytes);
        let inodes = inodes.len() as u64 + 3;
        assert_eq!(count(|costs| costs.inode = 1), inodes);
        assert_eq!(count(|costs| costs.name = 1), names.len() as u64 + 3);
        let of_attributes = attributes.len() as u64;
        assert_eq!(count(|costs| costs.attribute = 1), of_attributes);
        let of_named = named.len() as u64;
        assert_eq!(count(|costs| costs.named_file = 1), of_named);
        let mounts = record.mounts.len() + record.mounted_filesystems.len();
        assert_eq!(count(|costs| costs.mount = 1), mounts as u64);
        assert_eq!(count(|costs| costs.overlay = 1), 1);
        assert_eq!(count(|costs| costs.layer = 1), 3);
        assert_eq!(count(|costs| costs.overlay_file = 1), 4);
        assert_eq!(count(|costs| costs.layer_file = 1), 2 + 1 + 3 + 1);
        assert_eq!(count(|costs| costs.nfs_mount = 1), 1);
        assert_eq!(count(|costs| costs.nfs_file = 1), 3);
        assert_eq!(count(|costs| costs.nfs_open = 1), 2);
        assert_eq!(count(|costs| costs.nfs_owner = 1), 3);
        assert_eq!(count(|costs| costs.fuse_connection = 1), 2);
        assert_eq!(count(|costs| costs.fuse_file = 1), 3);
        assert_eq!(count(|costs| costs.fuse_open = 1), 8);
        assert_eq!(count(|costs| costs.fuse_lock_owner = 1), 4);
        // Two of a file, and one of the memory that programs share.
        assert_eq!(count(|costs| costs.page_of_file = 1), 2);
        let programs = record.bytes_to_go_on(&Costs::of(|costs| costs.shared_page = 1));
        assert_eq!(programs, 1);
    }

    #[test]
    fn disks_made_of_others_count() {
        let mut record = sample();
        let count =
            |record: &Record, change: fn(&mut Costs)| record.bytes_for_disks(&Costs::of(change));
        let disks = [
            record.loop_disks.len(),
            record.mapped_disks.len(),
            record.memory_disks.len(),
        ];
        let disks = disks.iter().sum::<usize>() as u64;
        // One disk in memory has a size, of 3000 pages, and another one is to have
        // zstd.
        let of_table = 3000 / 32;
        let count = |record: &Record, change: fn(&mut Costs)| count(record, change) - of_table;
        assert_eq!(count(&record, |costs| costs.made_disk = 1), disks);
        assert_eq!(count(&record, |costs| costs.memory_store = 1), 2);
        assert_eq!(count(&record, |costs| costs.other_algorithms = 1), 1);
        assert_eq!(count(&record, |costs| costs.memory_frames = 1), 4);
        assert_eq!(count(&record, |costs| costs.memory_frame = 1), 5);
        // One of the three loop disks has no file.
        assert_eq!(count(&record, |costs| costs.loop_file = 1), 2);
        assert_eq!(count(&record, |costs| costs.partition = 1), 2);
        let targets = record.mapped_targets.len() as u64;
        assert_eq!(count(&record, |costs| costs.target = 1), targets);
        assert_eq!(count(&record, |costs| costs.cipher = 1), 3);
        assert_eq!(count(&record, |costs| costs.ciphers = 1), 1);
        record
            .mapped_targets
            .retain(|target| !matches!(target.kind, TargetKind::Crypt(_)));
        assert_eq!(count(&record, |costs| costs.ciphers = 1), 0);
    }

    #[test]
    fn where_packets_go_counts() {
        let record = sample();
        let count = |change: fn(&mut Costs)| record.bytes_for_paths(&Costs::of(change));
        let of_routes = record.routes.iter().map(|route| match &route.way {
            RouteWay::Hops(hops) => hops.len(),
            RouteWay::Nexthop(_) => 0,
        });
        // The one that ends by itself has one hop.
        assert_eq!(
            count(|costs| costs.route = 1),
            record.routes.len() as u64 + 1
        );
        assert_eq!(
            count(|costs| costs.hop = 1),
            of_routes.sum::<usize>() as u64 + 1
        );
        assert_eq!(
            count(|costs| costs.tun_device = 1),
            record.tun_devices.len() as u64
        );
        assert_eq!(count(|costs| costs.made_interface = 1), 6);
        assert_eq!(count(|costs| costs.bridge = 1), 1);
        assert_eq!(count(|costs| costs.bridge_port = 1), 2);
        assert_eq!(count(|costs| costs.bridge_station = 1), 3);
        assert_eq!(count(|costs| costs.wireguard_device = 1), 1);
        assert_eq!(count(|costs| costs.wireguard_peer = 1), 2);
        assert_eq!(count(|costs| costs.wireguard_session = 1), 3);
        assert_eq!(count(|costs| costs.wireguard_prefix = 1), 3);
        assert_eq!(count(|costs| costs.discipline = 1), 13);
        assert_eq!(
            count(|costs| costs.address = 1),
            record.addresses.len() as u64
        );
        assert_eq!(
            count(|costs| costs.nexthop = 1),
            record.nexthops.len() as u64
        );
        assert_eq!(count(|costs| costs.member = 1), 2);
        assert_eq!(count(|costs| costs.rule = 1), record.rules.len() as u64);
        assert_eq!(
            count(|costs| costs.neighbor = 1),
            record.neighbors.len() as u64
        );
    }

    #[test]
    fn a_table_has_room_up_to_its_last_descriptor() {
        let mut record = sample();
        let mut count = |number| {
            record.descriptors.truncate(1);
            let own = &mut record.descriptors[0].descriptors;
            own.truncate(1);
            own[0].number = number;
            record.bytes_to_go_on(&Costs::of(|costs| costs.descriptor = 1))
        };
        assert_eq!([0, 2, 3, 1000].map(&mut count), [1, 4, 4, 1024]);
    }

    /// Those of files are in a list by their runs, and shared ones each.
    #[test]
    fn pages_count_by_who_has_them() {
        let mut record = sample();
        let run = |count, marks| Run {
            page: 0,
            frame: 0,
            count,
            marks,
        };
        let own = record.objects[0].number;
        let count = |record: &Record| {
            let runs = record.bytes_to_go_on(&Costs::of(|costs| costs.run = 1));
            let pages = record.bytes_to_go_on(&Costs::of(|costs| costs.shared_page = 1));
            [runs, pages]
        };
        let with = |record: &mut Record, owner, contents| {
            record.objects[0].contents = contents;
            let mark = match owner {
                Owner::Space(_) => RunMarks::COPIED,
                Owner::Object(_) => RunMarks::default(),
            };
            record.runs = alloc::vec![Runs {
                owner,
                runs: alloc::vec![run(5, mark), run(300, RunMarks::default())],
            }];
        };
        with(&mut record, Owner::Object(own), Contents::Vdso(1));
        assert_eq!(count(&record), [2, 0]);
        with(&mut record, Owner::Object(own), Contents::Memory(true));
        assert_eq!(count(&record), [0, 305]);
        with(&mut record, Owner::Space(1), Contents::Memory(true));
        assert_eq!(count(&record), [1, 0]);
    }
}
