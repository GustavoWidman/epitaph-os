//! TUN devices that go on, with their queues and the packets in those.

use alloc::{sync::Arc, vec, vec::Vec};

use abi::{Errno, OpenFlags};
use handover::{
    parts::{
        Frames, Holder, InterfaceMarks, TunDevice, TunMarks, TunPlace, TunQueue, WaitingFrame,
        INITIAL,
    },
    waiting::Writer,
    Bytes as Name, Record, Why,
};
use net::{
    gso,
    ip::{self, Route},
    vnet,
    wire::ethernet::{ethertype, Header, Mac},
    Bytes, Payload,
};
use vfs::OpenFile;

use super::{machine, network::with_each_refused, queues::go_on_with_queues};
use crate::{
    log,
    namespace::{Net, NetNs},
    netdev::{
        config::record,
        known, links,
        tun::{self, TunFile},
    },
    test::{check, TestResult},
};

/// The numbers of the interfaces.
const TAP: u32 = 7001;
const TUN: u32 = 7002;
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x41];
const LINK: usize = 14;
/// What a program has set for the header of virtio.
const HEADER: usize = 12;
/// More than an interface sends at once.
const LONG: usize = 30_000;
const SEGMENT: u16 = 1400;

pub fn devices() -> Vec<TunDevice> {
    let tap = TunDevice {
        net: INITIAL,
        interface: TAP,
        address: MAC,
        marks: (TunMarks::TAP.with(TunMarks::NO_PI))
            .with(TunMarks::VNET_HDR)
            .with(TunMarks::MULTI_QUEUE),
        virtio_header: HEADER as u32,
        offloads: 0b111,
        send_buffer: 1 << 20,
        is_little_endian: true,
        speed: 2500,
        owner: Some(1000),
        group: None,
        has_carrier: true,
    };
    let tun = TunDevice {
        net: INITIAL,
        interface: TUN,
        address: [0; 6],
        marks: TunMarks::PERSIST,
        virtio_header: vnet::LEN as u32,
        offloads: 0,
        send_buffer: i32::MAX,
        is_little_endian: false,
        speed: 10_000,
        owner: None,
        group: Some(100),
        has_carrier: false,
    };
    [tap, tun].into()
}

/// The queues of the first one in another order than they are open, one that
/// rests, and an opening that has no device yet.
fn queues() -> Vec<TunQueue> {
    let places = [Some(Some(1)), Some(None), Some(Some(0)), None];
    let queues = (1..).zip(places).map(|(number, place)| TunQueue {
        number,
        net: INITIAL,
        wanted: 10 * number,
        device: place.map(|place| TunPlace {
            net: INITIAL,
            interface: TAP,
            place,
        }),
        waiting: 0,
    });
    queues.collect()
}

/// A packet of TCP with `len` bytes, which its reader is to cut. The field of its
/// checksum has what the reader begins with.
fn long(len: usize) -> Vec<u8> {
    let mut header = [0; 20];
    header[12] = 5 << 4;
    let [src, dst] = [[10, 9, 0, 1], [10, 9, 0, 2]].map(|ip| core::net::Ipv4Addr::from(ip).into());
    let route = Route {
        src,
        dst,
        ttl: 64,
        tos: 0,
        dont_fragment: true,
        offload: true,
    };
    let data = (0..len).map(|at| at as u8).collect();
    let data = Payload::from_bytes(Bytes::from_vec(data));
    let mut packet = ip::build(&route, ip::TCP, &header, 16, data);
    gso::partial_checksum(&mut packet).expect("it is one of TCP");
    packet.to_wire()
}

/// The header of virtio, and the frame.
fn frames() -> Vec<([u8; vnet::LEN], Vec<u8>)> {
    let link = |kind| {
        let mut link = [0; LINK].to_vec();
        Header::new(Mac(MAC), Mac([4; 6]), kind).emit(&mut link);
        link
    };
    let cut = vnet::Header {
        flags: vnet::NEEDS_CSUM,
        gso_type: vnet::GSO_TCPV4,
        hdr_len: LINK as u16 + 40,
        gso_size: SEGMENT,
        csum_start: LINK as u16 + 20,
        csum_offset: 16,
    };
    let other = [link(0x9301), b"short".to_vec()].concat();
    let long = [link(ethertype::IPV4), long(LONG)].concat();
    [([0; vnet::LEN], other), (cut.emit(), long)].into()
}

/// Has the first queue of `record` have [`frames`].
fn add_frames(record: &mut Record) -> TestResult {
    let holder = Holder::tun(1);
    let mut writer = Writer::new(&mut record.waiting, holder.clone());
    let mut left = Vec::new();
    for (offloads, bytes) in frames() {
        writer.add(&bytes).map_err(|_| "no memory for a frame")?;
        left.push(WaitingFrame {
            len: bytes.len() as u32,
            whole: bytes.len() as u32,
            from: [0; 20],
            checksums: 0,
            packet_at: LINK as u16,
            tag: None,
            offloads,
            at: None,
        });
    }
    record.tun_queues[0].waiting = writer.len();
    record.frames.push(Frames {
        socket: holder,
        frames: left,
    });
    Ok(())
}

/// Both devices are there again with all that somebody set of them, each queue
/// is at its place, and a program reads the packets that waited.
pub fn a_tun_device_is_known_again() -> TestResult {
    let mut record = machine();
    let (all, interfaces) =
        record::recorded(&Net::INITIAL, INITIAL).map_err(|_| "no interfaces")?;
    let lo = interfaces.first().ok_or("no lo")?;
    record.tun_devices = devices();
    record.tun_queues = queues();
    for (number, name, queue_len) in [(TAP, &b"tap-again"[..], 900), (TUN, b"tun-again", 50)] {
        let mut own = lo.clone();
        own.number = number;
        own.name = Name(name.into());
        own.marks = InterfaceMarks::MULTICAST;
        own.mtu = 1300;
        own.alias = Name(b"to a program".as_slice().into());
        own.queue_len = queue_len;
        own.carrier_changes = [3, 2];
        own.counts.sent.dropped = 17;
        record.interfaces.push(own);
    }
    add_frames(&mut record)?;
    let net = &Net::INITIAL;
    let made = known::take_again(net, &all, &record.interfaces, &record.tun_devices);
    let result = made
        .map_err(|_| "no such devices")
        .and_then(|()| go_on(&record));
    let config = Net::INITIAL.config();
    for number in [TAP, TUN] {
        if let Some(link) = config.link(number) {
            let gone = links::delete(&link.interface, None);
            gone.map_err(|_| "a device does not go")?;
        }
    }
    result
}

fn go_on(record: &Record) -> TestResult {
    let mut files = Vec::new();
    for left in &record.tun_queues {
        let file = TunFile::arrived(left, NetNs::INITIAL, record);
        files.push((left.number, file.map_err(|_| "a queue does not arrive")?));
    }
    let entered = tun::record::enter(record, &files, |_| Ok(NetNs::INITIAL));
    entered.map_err(|_| "the queues have no device")?;
    let devices = with_each_refused(1, || tun::record::recorded(&Net::INITIAL, INITIAL))?;
    let (_, mut interfaces) =
        record::recorded(&Net::INITIAL, INITIAL).map_err(|_| "no interfaces")?;
    interfaces.retain(|one| [TAP, TUN].contains(&one.number));
    if interfaces != record.interfaces {
        log!(
            Error,
            "ktest: {interfaces:?} and not {:?}",
            record.interfaces
        );
    }
    check(devices == record.tun_devices, "other devices")?;
    check(interfaces == record.interfaces, "other interfaces")?;
    let recorded = || -> Result<_, Errno> {
        let mut again = machine();
        for (number, file) in &files {
            file.record(*number, |_| Ok(INITIAL), &mut again)?;
        }
        Ok(again)
    };
    // The queues, the packets, and the bytes of each.
    let again = with_each_refused(5, recorded)?;
    check(again.tun_queues == record.tun_queues, "other queues")?;
    check(again.frames == record.frames, "other packets")?;
    check(again.waiting == record.waiting, "other bytes of packets")?;
    are_read(&files[0].1)?;
    go_on_with_queues(&[TAP, TUN])?;
    refuses_others(record)
}

fn are_read(file: &Arc<TunFile>) -> TestResult {
    let flags = OpenFlags::O_RDWR | OpenFlags::O_NONBLOCK;
    let open = OpenFile::anonymous(file.clone(), flags).map_err(|_| "no file")?;
    let mut buffer = vec![0; 2 * LONG];
    let ops = open.ops().ok_or("a file without calls")?;
    for (offloads, bytes) in frames() {
        let read = ops.read(&open, &mut buffer).map_err(|_| "no packet")?;
        let wanted = [&offloads[..], &[0; HEADER - vnet::LEN], &bytes].concat();
        check(buffer[..read] == wanted, "a program reads another packet")?;
    }
    let more = ops.read(&open, &mut buffer);
    check(more == Err(Errno::EAGAIN), "a packet comes twice")
}

/// A packet that its reader could not cut is none.
fn refuses_others(record: &Record) -> TestResult {
    let mut record = record.clone();
    // Datagrams of UDP over IPv4, which it is not.
    record.frames[0].frames[1].offloads[1] = vnet::GSO_UDP_L4;
    let arrived = TunFile::arrived(&record.tun_queues[0], NetNs::INITIAL, &record);
    let wanted = Why::Value("a packet that is none");
    check(
        arrived.is_err_and(|why| why == wanted),
        "a packet that cannot be cut is taken",
    )
}
