//! What the next kernel would have nothing for is found by the one that leaves it.

use alloc::vec;

use handover::{
    parts::{
        Attribute, BridgePort, CallFilter, CallsOf, Credentials, Descriptors, File,
        FilterInstruction, FrameRing, FurtherOptions, Gone, Group, GroupFile, GroupInode, Holder,
        Interests, Interface, KernelFilesystem, Kind, Machine, MemoryAttribute, MemoryAttributes,
        MemoryFilesystem, MemoryInodes, MemoryNode, Namespace, NetlinkSocket, OpenBlock,
        PacketRing, PacketSocket, Pipe, Process, RawSocket, SecretKey, SemaphoreWait, SentDatagram,
        SocketAttributes, SocketFilter, Space, TcpSocket, Thread, TimerFd, To, TunDevice,
        UdpSocket, UnixSocket, WaitNow, Was, WireguardDevice, INITIAL,
    },
    section::Section,
    Bytes, Record,
};

use super::{
    check_values, copy_of,
    process::{left_by_one, make_family},
    tunnels, tuns, Program,
};
use crate::{
    log,
    namespace::Net,
    netdev::config::record::recorded,
    test::{check, TestResult},
};

/// The number of no error.
const NO_ERROR: u32 = 4000;

/// A part of a record, and a value for it that no kernel has.
type Value = (&'static str, fn(&mut Record));

const VALUES: &[Value] = &[
    (Credentials::NAME, |record| {
        record.credentials[0].securebits = 1 << 31
    }),
    (Space::NAME, |record| record.spaces[0].dumpable = 7),
    (Process::NAME, |record| {
        record.processes[0].oom_score_adj[1] = -1001
    }),
    (Thread::NAME, |record| record.threads[0].policy = 77),
    (Gone::NAME, |record| {
        let thread = record.gone.iter_mut().find_map(|gone| match &mut gone.was {
            Was::Thread(status) => Some(status),
            Was::Process(_) => None,
        });
        *thread.expect("a thread") = 0x7e
    }),
    (CallFilter::NAME, |record| {
        record.call_filters.push(CallFilter {
            number: 1,
            knows: CallsOf::X86_64,
            logs: false,
            program: Bytes(vec![0; 8]),
        })
    }),
    (Descriptors::NAME, |record| {
        record.descriptors[0].descriptors[0].number = 1 << 31
    }),
    // Neither to read nor to write.
    (File::NAME, |record| record.files[0].flags |= 3),
    (File::NAME, |record| {
        let mut nodes = record
            .files
            .iter_mut()
            .filter_map(|file| match &mut file.to {
                To::Line(line) => Some(&mut line.node),
                _ => None,
            });
        nodes.next().expect("a terminal").errors[1] = NO_ERROR
    }),
    (Pipe::NAME, |record| record.pipes[0].size = 1 << 27),
    (TimerFd::NAME, |record| record.timerfds[0].clock = 3),
    (Interests::NAME, |record| {
        record.interests[0].interests[0].descriptor = 1 << 31
    }),
    (MemoryFilesystem::NAME, |record| {
        record.memory_filesystems[0].kind = text("tmpfs2")
    }),
    (MemoryInodes::NAME, |record| {
        let inodes = record.memory_inodes.iter_mut();
        let mut files =
            inodes
                .flat_map(|some| &mut some.inodes)
                .filter_map(|inode| match &mut inode.node {
                    MemoryNode::File(file) => Some(file),
                    _ => None,
                });
        files.next().expect("a file").len = 1 << 63
    }),
    (MemoryAttributes::NAME, |record| {
        record.memory_attributes.push(MemoryAttributes {
            filesystem: 1,
            attributes: vec![MemoryAttribute {
                inode: 1,
                name: text("name"),
                value: text(""),
            }],
        })
    }),
    (KernelFilesystem::NAME, |record| {
        record.kernel_filesystems[0].kind = text("procfs")
    }),
    (KernelFilesystem::NAME, |record| {
        set_options(record, "proc", "hidepid=9")
    }),
    (KernelFilesystem::NAME, |record| {
        set_options(record, "devpts", "ptmxmode=rw")
    }),
    (KernelFilesystem::NAME, |record| {
        set_options(record, "cgroup2", "nsdelegate,slow")
    }),
    (KernelFilesystem::NAME, |record| {
        set_options(record, "autofs", "fd=no")
    }),
    (Group::NAME, |record| {
        let directory = &mut record.control_groups[0].directory;
        directory.attributes.push(nameless())
    }),
    (GroupFile::NAME, |record| {
        let own = record.control_groups[0].directory.own.clone();
        record.group_files.push(GroupFile {
            group: 1,
            name: text("cgroup.procs"),
            inode: GroupInode {
                own,
                attributes: vec![nameless()],
            },
        })
    }),
    (TcpSocket::NAME, |record| {
        record.tcp_sockets[0].options.discover[0] = 9
    }),
    (UdpSocket::NAME, |record| {
        record.udp_sockets[0].options.preferences = 7
    }),
    (UdpSocket::NAME, |record| {
        record.udp_sockets[0].error = NO_ERROR
    }),
    (RawSocket::NAME, |record| {
        record.raw_sockets[0].options.discover[1] = 9
    }),
    (RawSocket::NAME, |record| {
        record.raw_sockets[0].error = NO_ERROR
    }),
    (PacketSocket::NAME, |record| {
        record.packet_sockets[0].error = NO_ERROR
    }),
    (NetlinkSocket::NAME, |record| {
        record.netlink_sockets[0].protocol = 77
    }),
    (NetlinkSocket::NAME, |record| {
        record.netlink_sockets[0].error = NO_ERROR
    }),
    (UnixSocket::NAME, |record| {
        record.unix_sockets[0].error = NO_ERROR
    }),
    (UnixSocket::NAME, |record| {
        record.unix_sockets[0].attributes.push(nameless())
    }),
    (SentDatagram::NAME, |record| {
        record.sent_datagrams[0].error = NO_ERROR
    }),
    (SocketFilter::NAME, |record| {
        // One that ends without a verdict.
        let program = vec![FilterInstruction {
            code: 0,
            jump_true: 0,
            jump_false: 0,
            operand: 1,
        }];
        record.socket_filters.push(SocketFilter {
            socket: Holder::unix(1),
            is_locked: false,
            program,
        })
    }),
    (SocketAttributes::NAME, |record| {
        record.socket_attributes[0].attributes.push(nameless())
    }),
    (FurtherOptions::NAME, |record| {
        record.further_options[0].departures = Some(4)
    }),
    (FurtherOptions::NAME, |record| {
        record.further_options[0].polling = 1 << 31
    }),
    (PacketRing::NAME, |record| ring(record).blocks = 0),
    (PacketRing::NAME, |record| ring(record).frames = 5),
    (PacketRing::NAME, |record| {
        // Fewer blocks than the memory has.
        (ring(record).blocks, ring(record).frames) = (1, 2)
    }),
    (PacketRing::NAME, |record| ring(record).next = 2),
    (PacketRing::NAME, |record| {
        record.packet_rings[0].reserve = 1 << 16
    }),
    // Before the first frame, without room for a header, past the block, at no
    // place for a frame, and with more frames than fit.
    (PacketRing::NAME, |record| open(record, 200, 1, 48)),
    (PacketRing::NAME, |record| open(record, 64, 1, 56)),
    (PacketRing::NAME, |record| open(record, 4104, 1, 56)),
    (PacketRing::NAME, |record| open(record, 200, 1, 60)),
    (PacketRing::NAME, |record| open(record, 200, 5, 56)),
    (Interface::NAME, |record| {
        record.interfaces[0].name = text("a/b")
    }),
    (Interface::NAME, |record| {
        record.interfaces[0].name = text("lan%d")
    }),
    (Interface::NAME, |record| {
        record.interfaces[0].alias = text(&"a".repeat(256))
    }),
    (Interface::NAME, |record| record.interfaces[0].mtu = 67),
    (Interface::NAME, |record| record.interfaces[0].mtu = 65537),
    // Of the TAP device, whose packets have a header more than those of `lo`.
    (Interface::NAME, |record| named(record, "tap").mtu = 65522),
    // Of a `dummy`.
    (Interface::NAME, |record| named(record, "made").mtu = 65536),
    (BridgePort::NAME, |record| {
        let mut port = super::made::port(1, 1);
        port.state = 5;
        record.bridge_ports.push(port)
    }),
    (TunDevice::NAME, |record| {
        let mut devices = tuns::devices();
        devices[0].offloads = 1 << 31;
        record.tun_devices = devices
    }),
    (WireguardDevice::NAME, |record| {
        let mut device = tunnels::device().expect("memory for it");
        device.private = SecretKey::zeroes().ok();
        record.wireguard_devices = vec![device]
    }),
    (Machine::NAME, |record| {
        record.machine.host_name = text(&"n".repeat(65))
    }),
    (Machine::NAME, |record| {
        record.machine.domain_name = text(&"n".repeat(65))
    }),
    (Namespace::NAME, |record| {
        let mut names = record
            .namespaces
            .iter_mut()
            .filter_map(|own| match &mut own.kind {
                Kind::Names(names) => Some(names),
                _ => None,
            });
        names.next().expect("one of names").domain = text(&"n".repeat(65))
    }),
    (SemaphoreWait::NAME, |record| {
        record.semaphore_waits[0].now = WaitNow::Failed(NO_ERROR as i32)
    }),
];

fn text(text: &str) -> Bytes {
    Bytes(text.as_bytes().to_vec())
}

/// An attribute whose name has no namespace.
fn nameless() -> Attribute {
    Attribute {
        name: text("name"),
        value: text(""),
    }
}

fn named<'a>(record: &'a mut Record, name: &str) -> &'a mut Interface {
    let mut all = record.interfaces.iter_mut();
    all.find(|own| own.name == text(name)).expect("it is there")
}

/// The ring of a packet socket, whose blocks have their first frame at byte 56.
fn ring(record: &mut Record) -> &mut FrameRing {
    let own = record.packet_rings[0].ring.as_mut();
    own.expect("one with a ring")
}

/// Says of its next block that `frames` use it up to `used`, the last from
/// `last` on.
fn open(record: &mut Record, used: u32, frames: u32, last: u32) {
    ring(record).open = Some(OpenBlock {
        used,
        frames,
        last,
        times: [0; 2],
    });
}

fn set_options(record: &mut Record, kind: &str, options: &str) {
    let filesystem = &mut record.kernel_filesystems[0];
    (filesystem.kind, filesystem.options) = (text(kind), text(options));
}

/// The next kernel has no way back when it finds one of these, so the last one has
/// to find it.
pub fn leaves_no_value_that_nobody_has() -> TestResult {
    let program = Program::new()?;
    let holding = left_by_one(&program)?;
    let mut record = copy_of(holding.record());
    make_family(&mut record)?;
    record.interfaces = recorded(&Net::INITIAL, INITIAL)
        .map_err(|_| "no interfaces are left")?
        .1;
    record.tun_devices = tuns::devices();
    // It has the first one behind it, and the longest packets that go there.
    record.interfaces.push(Interface {
        number: record.tun_devices[0].interface,
        name: text("tap"),
        card: None,
        mtu: 65521,
        ..record.interfaces[0].clone()
    });
    record.interfaces.push(Interface {
        number: record.tun_devices[1].interface + 1,
        name: text("made"),
        card: None,
        mtu: 65535,
        ..record.interfaces[0].clone()
    });
    record.wireguard_devices = vec![tunnels::device()?];
    check_values(&record).map_err(|error| {
        log!(Error, "ktest: {error}");
        "it refuses what each kernel has"
    })?;
    VALUES
        .iter()
        .enumerate()
        .try_for_each(|(at, (part, change))| {
            let mut record = copy_of(&record);
            change(&mut record);
            let found = check_values(&record).err().map(|error| error.part);
            if found != Some(part) {
                log!(Error, "ktest: value {at}, of {part}, is found in {found:?}");
            }
            check(found == Some(part), "it leaves what no kernel has")
        })
}
