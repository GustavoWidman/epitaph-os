//! Sockets of UDP that go on: several at one port, two that talk, with
//! datagrams and errors in their queues, and new ones. And raw sockets.

use alloc::{sync::Arc, vec, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use abi::OpenFlags;
use bpf::{Instruction, Program};
use buffer::Bytes;
use handover::{
    parts::{self, Holder, Host, To},
    Record,
};
use vfs::{FdTable, FileOps};

use super::process::{add as add_file, Order};
use crate::{
    inet::{
        filter::Attached,
        icmp::RawSocket,
        multicast::{Change, Filter},
        udp::{RecvFlags, UdpSocket},
        Asked, BufferSize, Family, Owner,
    },
    namespace::{Net, NetNs},
    netdev::LOOPBACK,
    test::{check, TestResult},
};

const SO_TIMESTAMP: u32 = 29;
/// More than one part of a record has.
const LONG: usize = 60_000;

/// Adds the sockets to `files`.
pub fn add(files: &FdTable) -> TestResult {
    let new = |family| {
        let owner = Owner { uid: 5, gid: 6 };
        let groups = Some([7, 8].into());
        let socket = UdpSocket::opened(family, owner, NetNs::INITIAL, Arc::default(), groups);
        add_file(files, socket.clone(), OpenFlags::O_RDWR)?;
        Ok::<_, &str>(socket)
    };
    // They take turns, by their places at the port.
    let mut place = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    for _ in 0..4 {
        let socket = new(Family::V4)?;
        socket.set_options(|options| options.reuseport = true);
        socket.bind(place).map_err(|_| "no port")?;
        place = socket.local_address();
    }
    // One with an address alone, one with nothing, and one that left its peer.
    let addressed = new(Family::V6)?;
    addressed.set_options(|options| options.no_port = true);
    let bound = addressed.bind((Ipv6Addr::LOCALHOST, 0).into());
    bound.map_err(|_| "no address")?;
    new(Family::V6)?;
    let left = new(Family::V4)?;
    connect(&left, place)?;
    left.connect(None).map_err(|_| "it keeps its peer")?;

    let receiver = new(Family::V6)?;
    receiver.set_options(|options| {
        options.stamps.set(SO_TIMESTAMP, true);
        options.receive_buffer = BufferSize::of(1 << 20);
    });
    receiver.take_batches(true);
    let bound = receiver.bind((Ipv6Addr::UNSPECIFIED, 0).into());
    bound.map_err(|_| "no port")?;
    join_groups(&receiver)?;
    // It lets all through, whatever their length, and nobody changes it.
    let program = [
        (0x80, 0, 0),
        (0x15, 1, 9),
        (6, 0, u32::MAX),
        (6, 0, 1 << 17),
    ];
    let program = program.map(|(code, jump_false, k)| Instruction {
        code,
        jump_true: 0,
        jump_false,
        k,
    });
    let program = Program::for_packets(&program).map_err(|_| "no filter")?;
    let program = Arc::new(Attached::Classic(program));
    let set = receiver.change_filter(&mut |filter| {
        filter.set(Some(program.clone()))?;
        filter.lock(true)
    });
    set.map_err(|_| "it takes no filter")?;
    let port = receiver.local_address().port();
    let sender = new(Family::V4)?;
    let to = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    connect(&sender, to)?;
    sender.set_segment(1000);
    for len in [5, 0, LONG, 3] {
        send(&sender, len)?;
    }
    let mut first = Vec::new();
    let got = receiver.recv(9, RecvFlags::default(), true, &mut |bytes| {
        first.extend_from_slice(bytes);
        Ok(bytes.len())
    });
    let is_first = got.is_ok_and(|got| got.length == 5) && first == [0, 1, 2, 3, 4];
    check(is_first, "a datagram does not come")?;
    label(&*receiver)?;

    // Nobody has the port of this one's peer any more.
    let gone = UdpSocket::opened(
        Family::V4,
        Owner::default(),
        NetNs::INITIAL,
        Arc::default(),
        None,
    );
    gone.bind((Ipv4Addr::LOCALHOST, 0).into())
        .map_err(|_| "no port")?;
    let unheard = new(Family::V4)?;
    unheard.set_options(|options| options.receive_errors = [true; 2]);
    connect(&unheard, gone.local_address())?;
    close(&gone)?;
    send(&unheard, 7)?;
    let shut = unheard.shutdown(abi::socket::SHUT_WR);
    shut.map_err(|_| "it cannot be shut")?;
    add_raw(files)
}

/// Gives `socket` attributes, as a program does with `fsetxattr`.
pub(super) fn label(socket: &dyn FileOps) -> TestResult {
    let own = socket.owned().ok_or("a socket without an inode")?;
    let own = own.socket_xattrs().ok_or("a socket without attributes")?;
    for (name, value) in LABELS {
        let set = own.set(name, value, 0);
        set.map_err(|_| "a socket takes no attribute")?;
    }
    Ok(())
}

/// They stay in this order.
const LABELS: [(&[u8], &[u8]); 2] = [(b"user.origin", b"\0\xff"), (b"user.empty", b"")];

/// Whether `record` has the attributes that [`label`] gave the socket `holder`.
pub(super) fn is_labeled(record: &Record, holder: &Holder) -> TestResult {
    let own = record.attributes_of(holder).iter();
    let own = own.map(|one| (&one.name.0[..], &one.value.0[..]));
    check(own.eq(LABELS), "a socket has other attributes")
}

/// What two sockets for echo requests share.
const IDENT: u16 = 4711;
const ICMP: u8 = 1;
/// The protocol of a raw socket.
const OSPF: u8 = 89;

/// Two sockets for echo requests with one number, the first of which came last,
/// and one of a protocol that nobody else has, which hears itself.
fn add_raw(files: &FdTable) -> TestResult {
    let new = |protocol, is_ping| {
        let (owner, groups) = (Owner::default(), Some([7, 8].into()));
        let (net, group) = (NetNs::INITIAL, Arc::default());
        RawSocket::opened(Family::V4, protocol, is_ping, owner, net, group, groups)
    };
    let ping = || {
        let socket = new(ICMP, true).map_err(|_| "no socket for echo requests")?;
        let bound = socket.bind((Ipv4Addr::UNSPECIFIED, IDENT).into());
        bound.map_err(|_| "no number for echo requests")?;
        Ok::<_, &str>(socket)
    };
    let (earlier, later) = (ping()?, ping()?);
    let raw = new(OSPF, false).map_err(|_| "no raw socket")?;
    raw.set_icmp_filter([1 << 5; 8]);
    let here = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    raw.bind(here).map_err(|_| "no address")?;
    raw.connect(Some(here)).map_err(|_| "no peer")?;
    let sent = raw.send(b"hello", None, &Asked::default(), true);
    check(sent == Ok(5), "a raw datagram is not sent")?;
    label(&*raw)?;
    for socket in [later, raw, earlier] {
        add_file(files, socket, OpenFlags::O_RDWR)?;
    }
    Ok(())
}

fn raw_ones_are_in(record: &Record) -> TestResult {
    let [later, raw, earlier] = &by_number(record, |to| match to {
        To::RawSocket(number) => record.raw_sockets.get(*number as usize - 1),
        _ => None,
    })[..] else {
        return Err("other raw sockets");
    };
    let is_ping = |one: &parts::RawSocket| one.is_ping && one.ident == IDENT;
    check(is_ping(earlier) && is_ping(later), "other echo requests")?;
    check(earlier.place < later.place, "sockets in another order")?;
    let host = Some(Host::V4([127, 0, 0, 1]));
    let is_connected = raw.has_chosen_address && raw.local == host && raw.remote == host;
    check(is_connected && raw.protocol == OSPF, "another raw socket")?;
    is_labeled(record, &Holder::raw(raw.number))?;
    check(raw.groups == [7, 8], "other groups of who opened it")?;
    check(raw.blocked_types == [1 << 5; 8], "other types")?;
    // With the header of IPv4.
    let waiting = record.datagrams_in(&Holder::raw(raw.number));
    let lens = waiting.iter().flat_map(|some| &some.datagrams);
    check(
        lens.map(|one| one.len).eq([25]) && raw.waiting == 25,
        "another raw datagram waits",
    )
}

/// Takes any port first. `connect` does that as well, but asks the program that
/// calls it whether it may, and the thread of a test has none.
fn connect(socket: &UdpSocket, peer: SocketAddr) -> TestResult {
    let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    socket.bind(any).map_err(|_| "no port")?;
    socket.connect(Some(peer)).map_err(|_| "no peer")
}

fn send(socket: &UdpSocket, len: usize) -> TestResult {
    let bytes: Vec<u8> = (0..len).map(|at| at as u8).collect();
    let sent = socket.send(
        Bytes::copy_from(&bytes),
        None,
        &Asked::default(),
        false,
        true,
    );
    check(sent == Ok(len), "a datagram is not sent")
}

/// As the last file of the socket does.
pub(super) fn close(socket: &Arc<UdpSocket>) -> TestResult {
    let file = vfs::OpenFile::anonymous(socket.clone(), OpenFlags::O_RDWR);
    drop(file.map_err(|_| "a file does not open")?);
    Ok(())
}

/// One group of each family, one of them with a filter.
fn join_groups(socket: &Arc<UdpSocket>) -> TestResult {
    let v4 = IpAddr::V4(Ipv4Addr::new(239, 1, 2, 3));
    let v6 = IpAddr::V6(Ipv6Addr::new(0xff12, 0, 0, 0, 0, 0, 0, 0x280));
    let sources = vec![Ipv4Addr::new(192, 0, 2, 1).into()];
    let only = Filter {
        include: true,
        sources,
    };
    let net = &Net::INITIAL;
    let own = socket.owned().ok_or("a socket without an inode")?;
    for (group, filter) in [(v6, Filter::default()), (v4, only)] {
        let change = Change::Join(filter);
        let joined = net
            .inet
            .groups
            .change(net, own.ino, LOOPBACK, group, change);
        joined.map_err(|_| "no group")?;
    }
    Ok(())
}

/// Whether `record` has what [`add`] made.
pub fn are_in(record: &Record) -> TestResult {
    let [members @ .., addressed, new, left, receiver, sender, unheard] =
        &by_number(record, |to| match to {
            To::UdpSocket(number) => record.udp_sockets.get(*number as usize - 1),
            _ => None,
        })[..]
    else {
        return Err("too few sockets of UDP");
    };
    // The first one asked for any port, and the others for that of the first.
    let is_member = |at: usize| {
        let hold = members[at].hold.as_ref();
        let is_in_place = hold.is_some_and(|hold| hold.port.place == at as u32);
        is_in_place && members[at].has_chosen_port == (at > 0)
    };
    check(
        members.len() == 4 && (0..4).all(is_member),
        "sockets at other places of a port",
    )?;
    let has_none = [addressed, new, left].iter().all(|one| one.hold.is_none());
    check(has_none, "a port of somebody without one")?;
    check(
        addressed.local.is_some() && new.local.is_none() && left.remote.is_none(),
        "other addresses",
    )?;
    let holder = Holder::udp(receiver.number);
    let waiting = record.datagrams_in(&holder);
    let lens = waiting.iter().flat_map(|some| &some.datagrams);
    let lens: Vec<_> = lens
        .map(|one| (one.len, one.arrival.at.is_some()))
        .collect();
    // The long one went in pieces, and came in one.
    check(
        lens == [(0, true), (LONG as u32, true), (3, true)],
        "other datagrams wait",
    )?;
    check(receiver.waiting == LONG as u64 + 3, "other bytes wait")?;
    check(receiver.joined.len() == 2, "other groups")?;
    let filter = record.filter_of(&holder);
    let has_all = filter.is_some_and(|filter| filter.is_locked && filter.program.len() == 4);
    check(has_all, "another filter")?;
    is_labeled(record, &holder)?;
    check(
        receiver.takes_batches && receiver.last_read.is_none(),
        "other options",
    )?;
    let is_picked = !sender.has_chosen_port && sender.wildcard.is_some();
    check(is_picked && sender.segment == 1000, "another sender")?;
    let refused = abi::Errno::ECONNREFUSED as u32;
    let told = record.sent_by(&Holder::udp(unheard.number));
    check(
        unheard.error == refused && told.len() == 1 && told[0].error == refused,
        "an error got lost",
    )?;
    check(told[0].data.0.len() == 7, "an error without its datagram")?;
    raw_ones_are_in(record)
}

/// The sockets that `get` finds for what files lead to, in the order of their
/// descriptors.
pub(super) fn by_number<'a, T>(
    record: &'a Record,
    get: impl Fn(&'a To) -> Option<&'a T>,
) -> Vec<&'a T> {
    let descriptors = record.descriptors[0].descriptors.iter();
    let files = descriptors.map(|one| &record.files[one.file as usize - 1]);
    files.filter_map(|file| get(&file.to)).collect()
}

/// Numbers the sockets of `record` in the order of its files, which are in
/// theirs.
pub fn put_in_order(record: &mut Record) {
    let (mut udp, mut raw) = <(Order, Order)>::default();
    for file in &mut record.files {
        match &mut file.to {
            To::UdpSocket(number) => udp.put(number),
            To::RawSocket(number) => raw.put(number),
            _ => {}
        }
    }
    let own = record.udp_sockets.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| udp.put(number));
    record.udp_sockets.sort_by_key(|one| one.number);
    let own = record.raw_sockets.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| raw.put(number));
    record.raw_sockets.sort_by_key(|one| one.number);
    let datagrams = record.datagrams.iter_mut().map(|some| &mut some.socket);
    let sent = record.sent_datagrams.iter_mut().map(|one| &mut one.socket);
    let bytes = record.waiting.iter_mut().map(|part| &mut part.holder);
    let filters = record.socket_filters.iter_mut().map(|one| &mut one.socket);
    let attributes = record.socket_attributes.iter_mut();
    let others = filters.chain(attributes.map(|own| &mut own.socket));
    let kinds = [Holder::udp(0), Holder::raw(0)].map(|holder| holder.kind);
    for holder in datagrams.chain(sent).chain(bytes).chain(others) {
        if holder.kind == kinds[0] {
            udp.put(&mut holder.number);
        } else if holder.kind == kinds[1] {
            raw.put(&mut holder.number);
        }
    }
    let key = |holder: &Holder| (holder.kind, holder.number);
    record.datagrams.sort_by_key(|some| key(&some.socket));
    record.sent_datagrams.sort_by_key(|one| key(&one.socket));
    record.socket_filters.sort_by_key(|one| key(&one.socket));
    record.socket_attributes.sort_by_key(|own| key(&own.socket));
}
