//! WireGuard interfaces that go on, with their peers and the keys of these.

use alloc::{sync::Arc, vec, vec::Vec};

use ::wireguard::Secret;
use abi::{
    socket::{MSG_DONTWAIT, MSG_PEEK, SOCK_RAW},
    Errno,
};
use cred::Cred;
use handover::{
    parts::{
        Address, Host, Interface, InterfaceMarks, RoutePrefix, SecretKey, WireguardDevice,
        WireguardEndpoint, WireguardPeer, WireguardPrefix, WireguardPrefixes, WireguardSession,
        WireguardTimers, INITIAL,
    },
    Bytes as Name, Record,
};

use super::{machine, network::with_each_refused, queues::go_on_with_queues};
use crate::{
    inet, log,
    namespace::{Net, NetNs},
    netdev::{
        config::record,
        links,
        netlink::{NetlinkSocket, Protocol},
        socket::LinkSocket,
        wireguard::{self, peer::Peer, record::Left, settings::Held, Wireguard},
    },
    test::{check, TestResult},
};

/// The number of the interface.
const TUNNEL: u32 = 7013;
const SECOND: u64 = 1_000_000_000;

fn key(first: u8) -> Result<SecretKey, &'static str> {
    let mut key = SecretKey::zeroes().map_err(|_| "no memory for a key")?;
    key.bytes_mut().fill(first);
    Ok(key)
}

pub fn device() -> Result<WireguardDevice, &'static str> {
    Ok(WireguardDevice {
        net: INITIAL,
        interface: TUNNEL,
        origin: INITIAL,
        // The curve takes no notice of some bits, which are as in this.
        private: Some(key(0x48)?),
        port: 51820,
        mark: 0x99,
    })
}

fn session(local: u32, now: u64) -> Result<WireguardSession, &'static str> {
    Ok(WireguardSession {
        is_initiator: local.is_multiple_of(2),
        local,
        remote: !local,
        born: now,
        sending: Some(key(local as u8)?),
        receiving: key(!local as u8)?,
        next: 1 << 40 | u64::from(local),
        end: 1 << 35 | u64::from(local),
    })
}

/// One that has all there is, and one that has nothing.
fn peers(now: u64) -> Result<Vec<WireguardPeer>, &'static str> {
    let full = WireguardPeer {
        net: INITIAL,
        interface: TUNNEL,
        place: 0,
        key: [0xf0; 32],
        preshared: key(9)?,
        endpoint: Some(WireguardEndpoint {
            address: Address {
                host: Host::V6([0xfd; 16]),
                port: 4000,
                flow: 0,
                scope: 3,
            },
            source: Some(Host::V6([0xfc; 16])),
            interface: 5,
        }),
        latest: [3; 12],
        last_accepted: Some(now),
        last_handshake: 1_700_000_000 * SECOND + 7,
        received: 1 << 33,
        sent: 1 << 34,
        timers: WireguardTimers {
            interval: Some(25 * SECOND),
            // A handshake that is under way does not go on.
            retry: None,
            keepalive: Some(now + 10 * SECOND),
            unanswered: Some(now + 15 * SECOND),
            wipe: Some(now + 540 * SECOND),
            persistent: Some(now + 25 * SECOND),
            retries: 2,
            last_message: Some(now),
            asked_late: true,
        },
        previous: Some(WireguardSession {
            sending: None,
            ..session(5, now)?
        }),
        current: Some(session(6, now)?),
        next: Some(session(7, now)?),
    };
    let empty = WireguardPeer {
        place: 1,
        key: [0xe0; 32],
        preshared: key(0)?,
        endpoint: None,
        latest: [0; 12],
        last_accepted: None,
        last_handshake: 0,
        received: 0,
        sent: 0,
        timers: WireguardTimers {
            interval: None,
            keepalive: None,
            unanswered: None,
            wipe: None,
            persistent: None,
            retries: 0,
            last_message: None,
            asked_late: false,
            ..full.timers.clone()
        },
        previous: None,
        current: None,
        next: None,
        ..full.clone()
    };
    Ok(vec![full, empty])
}

/// More than a section has. Those of one peer are not in the order of their
/// addresses.
fn prefixes() -> Vec<WireguardPrefixes> {
    let of_first = (0..5000u32).rev().map(|at| (0, at));
    let all: Vec<_> = of_first.chain([(1, 7000)]).collect();
    let sections = all.chunks(WireguardPrefixes::MOST).map(|some| {
        let some = some.iter().map(|&(peer, at)| WireguardPrefix {
            peer,
            to: RoutePrefix {
                host: Host::V4((0x0a00_0000 | at << 8).to_be_bytes()),
                len: 24,
            },
        });
        WireguardPrefixes {
            net: INITIAL,
            interface: TUNNEL,
            prefixes: some.collect(),
        }
    });
    sections.collect()
}

/// Its interface, which is down.
pub fn interface() -> Result<Interface, &'static str> {
    let (_, interfaces) = record::recorded(&Net::INITIAL, INITIAL).map_err(|_| "no interfaces")?;
    let mut own = interfaces.into_iter().next().ok_or("no lo")?;
    own.number = TUNNEL;
    own.name = Name(b"tunnel-again".into());
    own.marks = InterfaceMarks::NO_ARP;
    own.mtu = 1400;
    own.counts.sent.dropped = 17;
    Ok(own)
}

/// Has `look` look at the interface, whose peers have keys of all kinds, and at
/// the record that it is from.
fn with_tunnel(look: impl FnOnce(&Wireguard, &Record, &Interface) -> TestResult) -> TestResult {
    let mut record = machine();
    let own = interface()?;
    record.wireguard_devices = vec![device()?];
    record.wireguard_peers = peers(inet::now().0)?;
    record.wireguard_prefixes = prefixes();
    let net = &Net::INITIAL;
    let device = &record.wireguard_devices[0];
    let made = links::add_wireguard_again(net, &own, &record, device, net);
    let link = net.config().link(TUNNEL).cloned();
    let link = link.ok_or("no such interface")?;
    let result = match (made, wireguard::of(&link.interface.port)) {
        (Ok(()), Some(device)) => look(device, &record, &own),
        _ => Err("it is no tunnel, or not as it was"),
    };
    let gone = links::delete(&link.interface, None);
    gone.map_err(|_| "the interface does not go")?;
    result
}

/// The interface and its peers are there again with all that they had, also
/// after a start that was given up.
pub fn a_tunnel_is_known_again() -> TestResult {
    with_tunnel(|_, record, own| goes_on(record, own))
}

/// Before another kernel starts, no interface has a key any more and none takes
/// one. Whoever is still at work with a key is waited for.
pub fn keys_are_forgotten() -> TestResult {
    let result = with_tunnel(|device, _, _| {
        let hold = || device.hold().map_err(|_| "nobody has the settings");
        let in_use = hold()?.peers(0).next().and_then(|peer| peer.test_key());
        check(in_use.is_some(), "a peer has no key")?;
        let late = "a thread is at work with a key of WireGuard";
        check(
            wireguard::forget_keys() == Err(late),
            "a key in use is gone",
        )?;
        drop(in_use);
        wireguard::forget_keys()?;

        let mut held = hold()?;
        let has_none = |held: &Held| {
            let is_bare =
                |peer: &Arc<Peer>| peer.preshared().is_zero() && peer.test_key().is_none();
            held.shown().keys.is_none() && held.peers(0).all(is_bare)
        };
        check(has_none(&held), "a key is still there")?;
        let key = |byte| Secret::copy(&[byte; 32]);
        held.set_private(&key(0x48));
        let peer = held.peers(0).next().ok_or("the peers are gone")?.clone();
        held.preshare(&peer, key(9));
        check(has_none(&held), "there is a new key")
    });
    wireguard::test_go_on();
    result
}

/// An answer with keys that no program has read goes with them, and what comes
/// after it has none.
pub fn answers_with_keys_are_forgotten() -> TestResult {
    let opener = Arc::new(Cred::root());
    let made = NetlinkSocket::opened(SOCK_RAW, Protocol::Generic, opener, NetNs::INITIAL);
    let socket = made.map_err(|_| "no socket of netlink")?;
    let result = with_tunnel(|_, _, _| {
        let link = Net::INITIAL.config().link(TUNNEL).cloned();
        let told = socket.test_tell(link.ok_or("no interface")?.interface);
        told.map_err(|_| "nobody tells of the interface")?;
        // The private key, and a preshared one.
        let has_keys = |answer: &[u8]| {
            let mut runs = answer.windows(32);
            runs.any(|run| run == [0x48; 32] || run == [9; 32])
        };
        let read = |flags| {
            let mut had = false;
            let got = socket.recv(1 << 15, MSG_DONTWAIT | flags, true, &mut |bytes| {
                had = has_keys(bytes);
                Ok(bytes.len())
            });
            got.map(|_| had)
        };
        check(read(MSG_PEEK) == Ok(true), "the answer has no keys")?;
        wireguard::forget_keys()?;
        while let Ok(had) = read(0) {
            check(!had, "a key is still there to read")?;
        }
        Ok(())
    });
    socket.close();
    wireguard::test_go_on();
    result
}

fn goes_on(record: &Record, own: &Interface) -> TestResult {
    let recorded =
        || wireguard::record::recorded(&Net::INITIAL, INITIAL, |_| Ok::<_, Errno>(INITIAL));
    let is_same = |left: Left| {
        check(
            left.devices == record.wireguard_devices,
            "another interface of WireGuard",
        )?;
        check(left.peers == record.wireguard_peers, "other peers")?;
        check(
            left.prefixes == record.wireguard_prefixes,
            "other addresses of peers",
        )?;
        check(left.waiting.is_empty(), "packets of nobody wait")
    };
    // The lists, and the keys of each peer.
    is_same(with_each_refused(6, recorded)?)?;
    // No counter is lost by a start that is given up.
    wireguard::stay();
    is_same(recorded().map_err(|_| "no other record")?)?;
    wireguard::stay();
    let (_, interfaces) = record::recorded(&Net::INITIAL, INITIAL).map_err(|_| "no interfaces")?;
    let found = interfaces.iter().find(|one| one.number == TUNNEL);
    if found != Some(own) {
        log!(Error, "ktest: {found:?} and not {own:?}");
        return Err("another interface");
    }
    check(wireguard::under_way() == 0, "something is under way")?;
    go_on_with_queues(&[TUNNEL])
}
