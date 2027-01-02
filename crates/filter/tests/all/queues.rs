//! Packets that wait for what programs say of them.

use crate::common;

use std::sync::{Arc, Mutex, Weak};

use abi::Errno;
use common::*;
use filter::{
    context::{Hook, Meta},
    hooks::Outcome,
    queue::{self, Decision, Limits, Queues, Waiting},
    wire::{Attrs, Generic, Put},
};
use net::{
    bytes::{Bytes, Checksum},
    ip::Datagram,
    netlink::{messages, AttributeWriter, Header, Writer},
};

const VERDICT: u16 = 1;
const CONFIG: u16 = 2;
const BATCH: u16 = 3;

const DROPS: u32 = 0;
const ACCEPTS: u32 = 1;
const AGAIN: u32 = 4;
const STOPS: u32 = 5;

const FAIL_OPEN: u32 = 1;
const GSO: u32 = 4;
const UID_GID: u32 = 8;

const PLENTY: Limits = Limits {
    queue: 1 << 20,
    namespace: 2 << 20,
};

/// What a program listens with.
struct Socket {
    own: Weak<Socket>,
    got: Mutex<Vec<Vec<u8>>>,
    /// How many messages it has room for.
    room: usize,
}

impl Socket {
    fn new(room: usize) -> Arc<Socket> {
        Arc::new_cyclic(|own| Socket {
            own: own.clone(),
            got: Mutex::default(),
            room,
        })
    }

    /// The ids of the packets that it heard of.
    fn ids(&self) -> Vec<u32> {
        let got = self.got.lock().unwrap();
        let header = got.iter().map(|message| attribute(message, 1).unwrap());
        let id = header.map(|header| u32::from_be_bytes(header[..4].try_into().unwrap()));
        id.collect()
    }

    fn last(&self) -> Vec<u8> {
        self.got.lock().unwrap().last().expect("a message").clone()
    }
}

impl queue::Listener for Socket {
    fn shared(&self) -> Option<Arc<Socket>> {
        self.own.upgrade()
    }

    fn take(&self, message: Bytes) -> bool {
        let mut got = self.got.lock().unwrap();
        let has_room = got.len() < self.room;
        if has_room {
            got.push(message.as_slice().to_vec());
        }
        has_room
    }

    fn wake(&self) {}
}

/// An attribute of a message about a packet.
fn attribute(message: &[u8], kind: u16) -> Option<Vec<u8>> {
    let message = messages(message).next().unwrap();
    let (_, rest) = message.parse::<Generic>().unwrap();
    Attrs::new(rest).get(kind).map(<[u8]>::to_vec)
}

fn number(message: &[u8], kind: u16) -> Option<u32> {
    let bytes = attribute(message, kind)?;
    Some(u32::from_be_bytes(bytes.try_into().unwrap()))
}

type Packet = Box<Waiting<u32>>;

/// A namespace with queues, whose packets are numbered as they come.
struct Machine {
    world: World,
    queues: Queues<Socket, u32>,
    limits: Limits,
    hook: Hook,
    may_write: bool,
}

impl Machine {
    /// One with chains at input, each with a priority and rules.
    fn new(chains: &[(&str, i32, &[Vec<u8>])]) -> Machine {
        let mut world = World::new();
        let mut batch = Batch::new(2);
        batch.table();
        for &(name, priority, rule) in chains {
            batch.base(name, "filter", (hook::INPUT, priority), ACCEPT);
            batch.rule(name, rule);
        }
        world.load(&batch.end());
        Machine::of(world, Hook::Input)
    }

    /// One whose rules send packets of `hook` to queues.
    fn of(world: World, hook: Hook) -> Machine {
        Machine {
            world,
            queues: Queues::default(),
            limits: PLENTY,
            hook,
            may_write: true,
        }
    }

    fn ask(
        &self,
        socket: &Socket,
        (kind, number): (u16, u16),
        fill: impl FnOnce(&mut AttributeWriter),
    ) -> Result<Vec<(Packet, Decision)>, Errno> {
        let mut writer = Writer::new(usize::MAX);
        let header = Header {
            kind: u16::from(queue::SUBSYSTEM) << 8 | kind,
            ..Header::default()
        };
        let body = Generic {
            resource: number,
            ..Generic::default()
        };
        writer.message(header, &body, fill);
        let request = writer.into_bytes();
        let message = messages(&request).next().unwrap();
        let mut released = Vec::new();
        let now = filter::context::Host::now(&self.world.machine);
        let mut release = |one| released.push(one);
        let answer = self
            .queues
            .request(socket, 7, &message, now, self.may_write, &mut release);
        answer.map(|_| released).map_err(|refused| refused.errno)
    }

    fn configure(
        &self,
        socket: &Socket,
        number: u16,
        fill: impl FnOnce(&mut AttributeWriter),
    ) -> Result<(), Errno> {
        self.ask(socket, (CONFIG, number), fill).map(|_| ())
    }

    /// Has a program with room for many messages get all of every packet.
    fn listen(&self, number: u16) -> Arc<Socket> {
        let socket = Socket::new(usize::MAX);
        self.configure(&socket, number, |out| {
            command(out, 1);
            copies(out, 2, 0);
        })
        .unwrap();
        socket
    }

    /// Goes on with a packet, as one that comes to the hook or that waited.
    fn cross(
        &self,
        datagram: &mut Datagram,
        meta: &mut Meta,
        let_go: Option<(queue::Spot, Decision)>,
    ) -> (Option<Outcome>, Vec<Packet>) {
        let hooks = &self.world.ruleset.hooks;
        let devices = match self.hook {
            Hook::Output => (None, Some(&OUTSIDE)),
            _ => (Some(&INSIDE), None),
        };
        self.world
            .in_hook(self.hook, datagram, meta, devices, |context| {
                let outcome = match let_go {
                    None => hooks.run(context),
                    Some((spot, decision)) => spot.go_on(hooks, context, decision),
                };
                let mut open = Vec::new();
                let settled = self.queues.settle(
                    hooks,
                    context,
                    outcome,
                    self.limits,
                    &mut || 5,
                    &mut |waiting| open.push(waiting),
                );
                (settled, open)
            })
    }

    fn send(&self, datagram: &mut Datagram) -> Option<Outcome> {
        self.cross(datagram, &mut Meta::default(), None).0
    }

    fn send_one(&self) -> Option<Outcome> {
        self.send(&mut some_packet())
    }

    /// What becomes of a packet that a program let go.
    fn go_on(&self, (waiting, decision): (Packet, Decision)) -> (Option<Outcome>, Datagram, Meta) {
        let Waiting {
            mut datagram,
            mut meta,
            spot,
            devices,
            next,
            ..
        } = *waiting;
        assert_eq!(next, 5);
        assert_eq!(
            devices.iter().max(),
            Some(&if self.hook == Hook::Output { 3 } else { 2 })
        );
        let let_go = Some((spot, decision));
        let (outcome, _) = self.cross(&mut datagram, &mut meta, let_go);
        (outcome, datagram, meta)
    }

    /// What becomes of packet `id` of queue `number` with a verdict.
    fn say(&self, socket: &Socket, number: u16, id: u32, raw: u32) -> Option<Outcome> {
        let mut released = self
            .ask(socket, (VERDICT, number), |out| verdict_on(out, id, raw))
            .unwrap();
        assert_eq!(released.len(), 1);
        self.go_on(released.pop().unwrap()).0
    }

    /// The columns of a queue in `/proc/net/netfilter/nfnetlink_queue`.
    fn line(&self, number: u16) -> Vec<u32> {
        let shown = self.queues.list(number, 1);
        let line = shown[0].to_string();
        let columns = line.split_whitespace();
        columns.map(|column| column.parse().unwrap()).collect()
    }
}

fn command(out: &mut AttributeWriter, command: u8) {
    out.bytes(1, &[command, 0, 0, 2]);
}

fn copies(out: &mut AttributeWriter, mode: u8, range: u32) {
    let mut bytes = range.to_be_bytes().to_vec();
    bytes.push(mode);
    out.bytes(2, &bytes);
}

fn flags(out: &mut AttributeWriter, flags: u32) {
    out.be32(4, flags);
    out.be32(5, flags);
}

fn verdict_on(out: &mut AttributeWriter, id: u32, raw: u32) {
    out.bytes(2, &[raw.to_be_bytes(), id.to_be_bytes()].concat());
}

/// The expression `queue`, of `count` queues from `first` on.
fn to_queue(first: u16, count: u16, flags: u16) -> Vec<u8> {
    expression("queue", |out| {
        out.be16(1, first);
        out.be16(2, count);
        out.be16(3, flags);
    })
}

const BYPASS: u16 = 1;

fn some_packet() -> Datagram {
    datagram(udp(
        ([10, 0, 0, 5].into(), 1000),
        ([192, 0, 2, 1].into(), 53),
        b"what is there",
    ))
}

#[test]
fn a_queue_is_of_one_socket() {
    let machine = Machine::new(&[]);
    let (one, other) = (Socket::new(9), Socket::new(9));
    let bind = |socket: &Socket| machine.configure(socket, 3, |out| command(out, 1));
    let change = |socket: &Socket| machine.configure(socket, 3, |out| copies(out, 1, 0));
    assert_eq!(change(&one), Err(Errno::ENODEV));
    assert_eq!(
        machine.configure(&one, 3, |out| command(out, 2)),
        Err(Errno::ENODEV)
    );
    assert_eq!(bind(&one), Ok(()));
    assert_eq!(bind(&one), Err(Errno::EBUSY));
    assert_eq!(bind(&other), Err(Errno::EPERM));
    assert_eq!(change(&other), Err(Errno::EPERM));
    assert_eq!(change(&one), Ok(()));
    assert_eq!(
        machine.configure(&one, 3, |out| command(out, 9)),
        Err(Errno::EOPNOTSUPP)
    );
    // What programs say of whole families is for old kernels.
    assert_eq!(machine.configure(&other, 0, |out| command(out, 3)), Ok(()));
    assert_eq!(machine.configure(&other, 0, |out| command(out, 4)), Ok(()));
    assert!(machine.queues.is_bound(&one) && !machine.queues.is_bound(&other));
    assert_eq!(machine.configure(&one, 3, |out| command(out, 2)), Ok(()));
    assert!(!machine.queues.is_bound(&one));
    assert_eq!(bind(&other), Ok(()));
}

#[test]
fn flags_come_with_their_mask() {
    let machine = Machine::new(&[]);
    let socket = machine.listen(3);
    let set = |mask: Option<u32>, flags: u32| {
        machine.configure(&socket, 3, |out| {
            if let Some(mask) = mask {
                out.be32(4, mask);
            }
            out.be32(5, flags);
        })
    };
    assert_eq!(set(Some(15), 15), Ok(()));
    assert_eq!(set(None, 1), Err(Errno::EINVAL));
    assert_eq!(set(Some(32), 32), Err(Errno::EOPNOTSUPP));
    // Nothing here has a label.
    assert_eq!(set(Some(16), 16), Err(Errno::EOPNOTSUPP));
    let short = machine.configure(&socket, 3, |out| out.bytes(2, &[0; 4]));
    assert_eq!(short, Err(Errno::ERANGE));
}

#[test]
fn a_program_gets_what_it_asked_for() {
    let mut machine = Machine::new(&[("in", 0, &[to_queue(3, 1, 0)])]);
    machine.world.owner = Some((1001, 100, Vec::new()));
    let socket = machine.listen(3);
    let mut packet = some_packet();
    let whole = packet.packet.to_wire();
    let mut meta = Meta {
        mark: 9,
        ..Meta::default()
    };
    assert_eq!(machine.cross(&mut packet, &mut meta, None).0, None);
    let message = socket.last();
    let header = attribute(&message, 1).unwrap();
    assert_eq!(header, [0, 0, 0, 1, 8, 0, 1], "id, protocol and hook");
    assert_eq!(number(&message, 3), Some(9), "mark");
    assert_eq!(number(&message, 5), Some(INSIDE.0), "interface");
    assert_eq!(number(&message, 6), None);
    assert_eq!(attribute(&message, 10), Some(whole.clone()));
    assert_eq!(number(&message, 13), None, "no length of a whole packet");
    assert_eq!(number(&message, 16), None, "nobody asked who sent it");

    let change =
        |fill: &dyn Fn(&mut AttributeWriter)| machine.configure(&socket, 3, |out| fill(out));
    change(&|out| {
        copies(out, 2, 24);
        flags(out, UID_GID);
    })
    .unwrap();
    machine.send_one();
    let message = socket.last();
    assert_eq!(attribute(&message, 10), Some(whole[..24].to_vec()));
    assert_eq!(number(&message, 13), Some(whole.len() as u32));
    assert_eq!(number(&message, 16), Some(1001));
    assert_eq!(number(&message, 17), Some(100));

    change(&|out| copies(out, 1, 0)).unwrap();
    machine.send_one();
    assert_eq!(attribute(&socket.last(), 10), None);
    assert_eq!(socket.ids(), [1, 2, 3]);
    assert_eq!(machine.line(3), [3, 7, 3, 1, 0, 0, 0, 3, 1]);

    // With no mode at all it gets nothing, and the packet goes nowhere.
    change(&|out| copies(out, 0, 0)).unwrap();
    assert_eq!(machine.send_one(), None);
    assert_eq!(socket.ids().len(), 3);
}

#[test]
fn a_packet_goes_on_behind_the_chain_that_sent_it() {
    let machine = Machine::new(&[
        ("first", 0, &[to_queue(3, 1, 0)]),
        ("second", 1, &[to_queue(4, 1, 0)]),
        ("last", 2, &[verdict(DROP, None)]),
    ]);
    let (one, two) = (machine.listen(3), machine.listen(4));
    for _ in 0..4 {
        assert_eq!(machine.send_one(), None);
    }
    assert_eq!(machine.say(&one, 3, 1, ACCEPTS), None);
    assert_eq!(
        (one.ids().len(), two.ids().len()),
        (4, 1),
        "it waits in the second"
    );
    assert_eq!(
        machine.say(&two, 4, 1, ACCEPTS),
        Some(Outcome::Drop),
        "by the last"
    );
    assert_eq!(machine.say(&one, 3, 2, STOPS), Some(Outcome::Accept));
    assert_eq!(machine.say(&one, 3, 3, AGAIN), None);
    assert_eq!(one.ids(), [1, 2, 3, 4, 5], "once more to the first");
    assert_eq!(machine.say(&one, 3, 5, DROPS), Some(Outcome::Drop));
    // `NF_QUEUE_NR(4)`
    assert_eq!(machine.say(&one, 3, 4, 4 << 16 | 3), None);
    assert_eq!(two.ids(), [1, 2]);
    assert_eq!(machine.say(&two, 4, 2, ACCEPTS), None, "behind the first");
    assert_eq!(two.ids(), [1, 2, 3]);
}

#[test]
fn other_rules_do_not_decide_again() {
    let mut machine = Machine::new(&[("in", 0, &[to_queue(3, 1, 0)])]);
    let socket = machine.listen(3);
    machine.send_one();
    machine.send_one();
    let old = machine.world.ruleset.clone();
    let mut batch = Batch::new(2);
    batch.base("early", "filter", (hook::INPUT, -5), ACCEPT);
    batch.rule("early", &[verdict(DROP, None)]);
    batch.rule("in", &[verdict(DROP, None)]);
    machine.world.load(&batch.end());
    assert!(!old.hooks.loses(&machine.world.ruleset.hooks));
    assert_eq!(machine.say(&socket, 3, 1, ACCEPTS), Some(Outcome::Accept));
    // One behind it does.
    let mut batch = Batch::new(2);
    batch.base("late", "filter", (hook::INPUT, 5), ACCEPT);
    batch.rule("late", &[verdict(DROP, None)]);
    machine.world.load(&batch.end());
    assert_eq!(machine.say(&socket, 3, 2, ACCEPTS), Some(Outcome::Drop));

    // Without its chain there is no place to go on from.
    let mut machine = Machine::new(&[("in", 0, &[to_queue(3, 1, 0)])]);
    let socket = machine.listen(3);
    machine.send_one();
    let mut batch = Batch::new(2);
    batch.message(2, 0, |out| out.string(1, b"t"));
    machine.world.load(&batch.end());
    assert!(old.hooks.loses(&machine.world.ruleset.hooks));
    assert_eq!(machine.say(&socket, 3, 1, ACCEPTS), Some(Outcome::Drop));
}

#[test]
fn verdicts_are_about_packets_that_wait() {
    let machine = Machine::new(&[("in", 0, &[to_queue(3, 1, 0)])]);
    let socket = machine.listen(3);
    machine.send_one();
    let say = |socket: &Socket, kind, number, id, raw| {
        let released = machine.ask(socket, (kind, number), |out| verdict_on(out, id, raw));
        released.map(|released| released.len())
    };
    for kind in [VERDICT, BATCH] {
        assert_eq!(say(&socket, kind, 4, 1, ACCEPTS), Err(Errno::ENODEV));
        assert_eq!(say(&Socket::new(1), kind, 3, 1, ACCEPTS), Err(Errno::EPERM));
        assert_eq!(
            say(&socket, kind, 3, 1, 2),
            Err(Errno::EINVAL),
            "it is not stolen"
        );
        assert_eq!(say(&socket, kind, 3, 0, ACCEPTS), Err(Errno::ENOENT));
    }
    assert_eq!(say(&socket, VERDICT, 3, 2, ACCEPTS), Err(Errno::ENOENT));
    let none = machine.ask(&socket, (VERDICT, 3), |_| ()).map(|_| ());
    assert_eq!(none, Err(Errno::EINVAL));
    assert_eq!(say(&socket, VERDICT, 3, 1, ACCEPTS), Ok(1));
    assert_eq!(say(&socket, VERDICT, 3, 1, ACCEPTS), Err(Errno::ENOENT));
    assert!(!machine.queues.has_waiting());
}

#[test]
fn a_batch_is_about_all_up_to_one() {
    let machine = Machine::new(&[("in", 0, &[to_queue(3, 1, 0)])]);
    let socket = machine.listen(3);
    for _ in 0..200 {
        machine.send_one();
    }
    assert_eq!(machine.say(&socket, 3, 2, ACCEPTS), Some(Outcome::Accept));
    let released = machine.ask(&socket, (BATCH, 3), |out| {
        verdict_on(out, 150, ACCEPTS);
        out.be32(3, 77);
    });
    let released = released.unwrap();
    assert_eq!(released.len(), 149);
    assert!(released.iter().all(|(waiting, _)| waiting.meta.mark == 77));
    assert_eq!(machine.line(3)[2], 50);
}

#[test]
fn a_queue_holds_as_many_packets_as_its_program_says() {
    let machine = Machine::new(&[("in", 0, &[to_queue(3, 1, 0)])]);
    let socket = machine.listen(3);
    machine.configure(&socket, 3, |out| out.be32(3, 2)).unwrap();
    for _ in 0..3 {
        assert_eq!(machine.send_one(), None);
    }
    assert_eq!(socket.ids(), [1, 2]);
    assert_eq!(machine.line(3)[5], 1, "one was dropped");
    machine
        .configure(&socket, 3, |out| flags(out, FAIL_OPEN))
        .unwrap();
    assert_eq!(machine.send_one(), Some(Outcome::Accept));
    assert_eq!(machine.line(3)[5], 1, "and one went on");
    assert_eq!(machine.say(&socket, 3, 1, DROPS), Some(Outcome::Drop));
    assert_eq!(machine.send_one(), None);
    assert_eq!(socket.ids(), [1, 2, 3]);
}

#[test]
fn no_queue_holds_more_memory_than_it_may() {
    let mut machine = Machine::new(&[("in", 0, &[to_queue(3, 2, 0)])]);
    machine.limits = Limits {
        queue: 40 << 10,
        namespace: 1 << 20,
    };
    let sockets = [machine.listen(3), machine.listen(4)];
    let big = datagram(udp(
        ([10, 0, 0, 5].into(), 1000),
        ([192, 0, 2, 1].into(), 53),
        &[0; 9000],
    ));
    for _ in 0..9 {
        machine.send(&mut big.clone());
    }
    let [one, other] = sockets.each_ref().map(|socket| socket.ids().len());
    assert_eq!(
        (one.min(other), one.max(other)),
        (0, 2),
        "one flow in one queue"
    );
    // Those of all queues together have a limit as well.
    machine.limits.namespace = 60 << 10;
    let source = |host| {
        datagram(udp(
            ([10, 0, 1, host].into(), 1000),
            ([192, 0, 2, 1].into(), 53),
            &[0; 9000],
        ))
    };
    for host in 0..64 {
        machine.send(&mut source(host));
    }
    let all: usize = sockets.iter().map(|socket| socket.ids().len()).sum();
    assert_eq!(all, 3);
}

#[test]
fn a_program_that_reads_nothing_misses_packets() {
    let machine = Machine::new(&[("in", 0, &[to_queue(3, 1, 0)])]);
    let socket = Socket::new(1);
    machine
        .configure(&socket, 3, |out| {
            command(out, 1);
            copies(out, 2, 0);
        })
        .unwrap();
    assert_eq!((machine.send_one(), machine.send_one()), (None, None));
    assert_eq!(machine.line(3)[2..], [1, 2, 65531, 0, 1, 2, 1]);
    machine
        .configure(&socket, 3, |out| flags(out, FAIL_OPEN))
        .unwrap();
    assert_eq!(machine.send_one(), Some(Outcome::Accept));
}

#[test]
fn nobody_listens() {
    let machine = Machine::new(&[
        ("in", 0, &[to_queue(3, 1, 0)]),
        ("last", 1, &[verdict(DROP, None)]),
    ]);
    assert_eq!(machine.send_one(), None, "it is dropped");
    let machine = Machine::new(&[
        ("in", 0, &[to_queue(3, 1, BYPASS)]),
        ("last", 1, &[verdict(ACCEPT, None)]),
    ]);
    assert_eq!(machine.send_one(), Some(Outcome::Accept));
    // Who sends a packet to a queue that nobody has may say the same.
    let socket = machine.listen(3);
    machine.send_one();
    machine.send_one();
    assert_eq!(machine.say(&socket, 3, 1, 9 << 16 | 3), None);
    assert_eq!(
        machine.say(&socket, 3, 2, 9 << 16 | 0x8003),
        Some(Outcome::Accept)
    );
}

#[test]
fn a_program_changes_a_packet() {
    let mut machine = Machine::new(&[("in", 0, &[to_queue(3, 1, 0)])]);
    let socket = machine.listen(3);
    let change = |machine: &Machine, bytes: &[u8]| {
        machine.send_one();
        let id = *socket.ids().last().unwrap();
        let released = machine.ask(&socket, (VERDICT, 3), |out| {
            verdict_on(out, id, ACCEPTS);
            out.bytes(10, bytes);
            out.be32(3, 8);
            out.be32(21, 4);
        });
        machine.go_on(released.unwrap().pop().unwrap())
    };
    let other = udp(
        ([10, 0, 0, 5].into(), 1000),
        ([192, 0, 2, 1].into(), 54),
        &[b'x'; 300],
    );
    let (outcome, datagram, meta) = change(&machine, &other);
    assert_eq!(outcome, Some(Outcome::Accept));
    assert_eq!(checked(&datagram), other);
    assert_eq!((meta.mark, meta.priority), (8, 4));
    assert_eq!(datagram.end, other.len());
    // The headers have to stay, and it has to be a packet still.
    assert_eq!(change(&machine, &other[..12]).0, Some(Outcome::Drop));
    assert_eq!(change(&machine, &[0; 60]).0, Some(Outcome::Drop));
    let longer = [&other[..], &[0; 2]].concat();
    assert_eq!(change(&machine, &longer).0, Some(Outcome::Drop));
    machine.may_write = false;
    assert_eq!(change(&machine, &other).0, Some(Outcome::Drop));
}

#[test]
fn what_a_program_changes_may_lead_elsewhere() {
    let mut world = World::new();
    let mut batch = Batch::new(2);
    batch.table();
    batch.base("out", "filter", (hook::OUTPUT, 0), ACCEPT);
    batch.rule("out", &[to_queue(3, 1, 0)]);
    world.load(&batch.end());
    let machine = Machine::of(world, Hook::Output);
    let socket = machine.listen(3);
    machine.send_one();
    machine.send_one();
    let released = machine.ask(&socket, (VERDICT, 3), |out| {
        verdict_on(out, 1, ACCEPTS);
        out.be32(3, 1);
    });
    let marked = released.unwrap().pop().unwrap();
    assert_eq!(machine.go_on(marked).0, Some(Outcome::Reroute));
    assert_eq!(machine.say(&socket, 3, 2, ACCEPTS), Some(Outcome::Accept));
}

#[test]
fn what_waits_goes_with_its_queue_or_interface() {
    let machine = Machine::new(&[("in", 0, &[to_queue(3, 1, 0)])]);
    let socket = machine.listen(3);
    let fill = || (0..100).for_each(|_| assert_eq!(machine.send_one(), None));
    let left = || machine.line(3)[2];
    fill();
    machine.queues.drop_of(OUTSIDE.0);
    assert_eq!(left(), 100);
    machine.queues.drop_of(INSIDE.0);
    assert_eq!(left(), 0);
    fill();
    machine.queues.drop_all();
    assert_eq!(left(), 0);
    fill();
    machine.queues.close(Some(&Socket::new(1)));
    assert_eq!(left(), 100);
    machine.queues.close(Some(&socket));
    assert!(!machine.queues.has_waiting() && machine.queues.list(0, 9).is_empty());
    assert_eq!(socket.ids().len(), 300);
    let gone = machine.ask(&socket, (VERDICT, 3), |out| verdict_on(out, 250, ACCEPTS));
    assert_eq!(gone.map(|_| ()), Err(Errno::ENODEV));
}

#[test]
fn a_long_packet_comes_whole_to_who_can_take_it() {
    let machine = Machine::new(&[("in", 0, &[to_queue(3, 1, 0)])]);
    let socket = machine.listen(3);
    let mut long = tcp(
        ([10, 0, 0, 5].into(), 1000),
        ([192, 0, 2, 1].into(), 80),
        0x10,
        1,
        1,
    );
    long.extend([7; 2500]);
    let length = (long.len() as u16).to_be_bytes();
    long[2..4].copy_from_slice(&length);
    long[10..12].fill(0);
    let header = !sum(&long[..20]);
    long[10..12].copy_from_slice(&header.to_be_bytes());
    let mut long = datagram(long);
    long.packet.gso = Some(1000);
    long.packet.checksum = Checksum::Missing;
    assert_eq!(machine.send(&mut long.clone()), None);
    let lengths = || -> Vec<usize> {
        let got = socket.got.lock().unwrap();
        got.iter()
            .map(|message| attribute(message, 10).unwrap().len())
            .collect()
    };
    let headers = long.packet.len() - 2500;
    assert_eq!(lengths(), [headers + 1000, headers + 1000, headers + 500]);
    assert_eq!(number(&socket.last(), 14), None);
    machine
        .configure(&socket, 3, |out| flags(out, GSO))
        .unwrap();
    assert_eq!(machine.send(&mut long.clone()), None);
    assert_eq!(lengths()[3..], [headers + 2500]);
    // Its checksum is not ready, and it is long.
    assert_eq!(number(&socket.last(), 14), Some(3));
    let released = machine.ask(&socket, (VERDICT, 3), |out| verdict_on(out, 4, ACCEPTS));
    let (_, datagram, _) = machine.go_on(released.unwrap().pop().unwrap());
    assert_eq!(datagram.packet.gso, Some(1000));

    // Each segment goes on by itself when there is no room.
    machine
        .configure(&socket, 3, |out| {
            out.be32(3, 0);
            out.be32(4, FAIL_OPEN | GSO);
            out.be32(5, FAIL_OPEN);
        })
        .unwrap();
    let (outcome, open) = machine.cross(&mut long, &mut Meta::default(), None);
    assert_eq!((outcome, open.len()), (None, 3));
    for waiting in open {
        let outcome = machine.go_on((waiting, Decision::Accept)).0;
        assert_eq!(outcome, Some(Outcome::Accept));
    }
}

#[test]
fn iptables_has_targets_for_queues() {
    // `struct xt_NFQ_info_v3`: the first queue, how many, and the flags.
    let info = |first: u16, count: u16, flags: u16| {
        let words = [first, count, flags];
        words.map(u16::to_ne_bytes).concat()
    };
    let try_target = |revision, info: &[u8]| {
        let mut world = World::new();
        let mut batch = Batch::new(2);
        batch.table();
        batch.base("in", "filter", (hook::INPUT, 0), ACCEPT);
        let mut padded = info.to_vec();
        padded.resize(info.len().next_multiple_of(8), 0);
        batch.rule("in", &[extension("target", "NFQUEUE", revision, &padded)]);
        let acks = world.run(&batch.end());
        let refused = acks.into_iter().find_map(|ack| ack.error);
        match refused {
            Some(errno) => Err(errno),
            None => Ok(Machine::of(world, Hook::Input)),
        }
    };
    let number = |machine: &Machine, all: &[u16]| {
        let sockets: Vec<_> = all.iter().map(|&number| machine.listen(number)).collect();
        assert_eq!(machine.send_one(), None);
        let heard = sockets.iter().position(|socket| !socket.ids().is_empty());
        all[heard.expect("a queue that got it")]
    };
    assert_eq!(
        number(&try_target(0, &6_u16.to_ne_bytes()).unwrap(), &[6]),
        6
    );
    assert_eq!(
        number(&try_target(1, &info(6, 1, 0)[..4]).unwrap(), &[6]),
        6
    );
    let balanced = try_target(3, &info(6, 4, 0)).unwrap();
    assert!((6..10).contains(&number(&balanced, &[6, 7, 8, 9])));
    // The CPU is the first one.
    let by_cpu = try_target(3, &info(6, 4, 2)).unwrap();
    assert_eq!(number(&by_cpu, &[6, 7, 8, 9]), 6);
    assert_eq!(
        try_target(3, &info(6, 1, 1)).unwrap().send_one(),
        Some(Outcome::Accept)
    );
    assert_eq!(
        try_target(2, &info(6, 1, 1)).unwrap().send_one(),
        Some(Outcome::Accept)
    );
    assert_eq!(try_target(3, &info(6, 1, 0)).unwrap().send_one(), None);
    for (revision, info, errno) in [
        (1, info(6, 0, 0)[..4].to_vec(), Errno::EINVAL),
        (1, info(65535, 2, 0)[..4].to_vec(), Errno::ERANGE),
        (2, info(6, 1, 2), Errno::EINVAL),
        (3, info(6, 1, 4), Errno::EINVAL),
    ] {
        assert_eq!(try_target(revision, &info).err(), Some(errno), "{info:?}");
    }
}

#[test]
fn a_register_may_name_the_queue() {
    let named = expression("queue", |out| {
        out.be32(4, 1);
        out.be16(3, 1);
    });
    let machine = Machine::new(&[("in", 0, &[load(1, &7_u32.to_ne_bytes()), named])]);
    let socket = machine.listen(7);
    assert_eq!(machine.send_one(), None);
    assert_eq!(socket.ids(), [1]);
}

#[test]
fn a_rule_says_where_queues_are() {
    let refused = |family: u8, hook: u32, expression: Vec<u8>| {
        let mut world = World::new();
        let mut batch = Batch::new(family);
        batch.table();
        batch.base("in", "filter", (hook, 0), ACCEPT);
        batch.rule("in", &[expression]);
        let acks = world.run(&batch.end());
        acks.into_iter().find_map(|ack| ack.error)
    };
    let to = |first, count, flags| to_queue(first, count, flags);
    for family in [1, 2, 7, 10] {
        assert_eq!(refused(family, hook::FORWARD, to(1, 1, 0)), None);
    }
    assert_eq!(refused(3, 0, to(1, 1, 0)), Some(Errno::EOPNOTSUPP), "ARP");
    assert_eq!(refused(2, 1, to(1, 0, 0)), Some(Errno::EINVAL));
    assert_eq!(refused(2, 1, to(65535, 2, 0)), Some(Errno::ERANGE));
    assert_eq!(refused(2, 1, to(1, 2, 3)), None);
    assert_eq!(refused(2, 1, to(1, 2, 4)), Some(Errno::EINVAL));
    let nothing = expression("queue", |out| out.be16(3, 0));
    assert_eq!(refused(2, 1, nothing), Some(Errno::EINVAL));
}
