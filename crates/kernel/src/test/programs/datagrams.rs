//! Sockets of UDP that go on: several at one port, two that talk, with
//! datagrams and errors in their queues, and new ones.

use alloc::{sync::Arc, vec, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use abi::OpenFlags;
use bpf::{Instruction, Program};
use buffer::Bytes;
use handover::{
    parts::{Holder, To},
    Record,
};
use vfs::{FdTable, FileOps};

use super::process::{add as add_file, Order};
use crate::{
    inet::{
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
    let program = Arc::new(program);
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
    shut.map_err(|_| "it cannot be shut")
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
fn close(socket: &Arc<UdpSocket>) -> TestResult {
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
    let [members @ .., addressed, new, left, receiver, sender, unheard] = &by_file(record)?[..]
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
    check(
        has_all && record.socket_filters.len() == 1,
        "another filter",
    )?;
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
    check(told[0].data.0.len() == 7, "an error without its datagram")
}

/// The sockets in the order of their descriptors.
fn by_file(record: &Record) -> Result<Vec<&handover::parts::UdpSocket>, &'static str> {
    let descriptors = record.descriptors[0].descriptors.iter();
    let files = descriptors.map(|one| &record.files[one.file as usize - 1]);
    let numbers = files.filter_map(|file| match file.to {
        To::UdpSocket(number) => Some(number),
        _ => None,
    });
    let sockets = numbers.map(|number| record.udp_sockets.get(number as usize - 1));
    sockets.collect::<Option<_>>().ok_or("no such socket")
}

/// Numbers the sockets of `record` in the order of its files, which are in
/// theirs.
pub fn put_in_order(record: &mut Record) {
    let mut sockets = Order::default();
    for file in &mut record.files {
        if let To::UdpSocket(number) = &mut file.to {
            sockets.put(number);
        }
    }
    let own = record.udp_sockets.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| sockets.put(number));
    record.udp_sockets.sort_by_key(|one| one.number);
    let datagrams = record.datagrams.iter_mut().map(|some| &mut some.socket);
    let sent = record.sent_datagrams.iter_mut().map(|one| &mut one.socket);
    let bytes = record.waiting.iter_mut().map(|part| &mut part.holder);
    let kind = Holder::udp(0).kind;
    let filters = record.socket_filters.iter_mut().map(|one| &mut one.socket);
    let own = datagrams.chain(sent).chain(bytes).chain(filters);
    own.filter(|holder| holder.kind == kind)
        .for_each(|holder| sockets.put(&mut holder.number));
    record.datagrams.sort_by_key(|some| some.socket.number);
    record.sent_datagrams.sort_by_key(|one| one.socket.number);
    record.socket_filters.sort_by_key(|one| one.socket.number);
}
