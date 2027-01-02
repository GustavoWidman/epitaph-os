//! Programs on sockets and on the addresses they are used with: what the
//! checks take and refuse, and what the programs do.

use bpf::{
    device::Instruction,
    map::{Map, Value},
    socket::{Address, Context, Fields, Kind, Program, Refused, Socket},
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use crate::random;

struct Array {
    words: Arc<Vec<AtomicU64>>,
    size: usize,
    entries: usize,
    writable: bool,
}

impl Array {
    /// An array with these entries, as programs know it.
    fn with(size: usize, entries: &[&[u8]]) -> Arc<dyn Map> {
        let word = |bytes: &[u8]| {
            let mut word = [0; 8];
            word[..bytes.len()].copy_from_slice(bytes);
            AtomicU64::new(u64::from_ne_bytes(word))
        };
        assert!(entries.iter().all(|entry| entry.len() == size));
        let words = entries.iter().flat_map(|entry| entry.chunks(8).map(word));
        Arc::new(Array {
            words: Arc::new(words.collect()),
            size,
            entries: entries.len(),
            writable: true,
        })
    }
}

impl Map for Array {
    fn id(&self) -> u32 {
        self.words.as_ptr().addr() as u32
    }
    fn key_size(&self) -> usize {
        4
    }
    fn value_size(&self) -> usize {
        self.size
    }
    fn lookup(&self, key: &[u8]) -> Option<Value<'_>> {
        let index = u32::from_ne_bytes(key.try_into().unwrap()) as usize;
        let words = self.size.div_ceil(8);
        let range = index * words..(index + 1) * words;
        (index < self.entries).then_some(Value::Array(&self.words, range))
    }
    fn only(&self) -> Option<Value<'_>> {
        (self.entries == 1).then(|| self.lookup(&[0; 4])).flatten()
    }
    fn writable(&self) -> bool {
        self.writable
    }
}

fn i(code: u8, to: u8, from: u8, offset: i16, value: i32) -> Instruction {
    Instruction {
        code,
        to,
        from,
        offset,
        value,
    }
}

const EXIT: Instruction = Instruction {
    code: 0x95,
    to: 0,
    from: 0,
    offset: 0,
    value: 0,
};

/// `r0 = value`
fn give(value: i32) -> Instruction {
    i(0xb7, 0, 0, 0, value)
}

fn map(to: u8, index: i32) -> [Instruction; 2] {
    [i(0x18, to, 1, 0, index), Instruction::default()]
}

fn check(kind: Kind, raw: &[Instruction]) -> Result<Program, Refused> {
    check_with(kind, raw, &[])
}

fn check_with(kind: Kind, raw: &[Instruction], maps: &[Arc<dyn Map>]) -> Result<Program, Refused> {
    Program::check(raw.to_vec(), kind, |fd| maps.get(fd as usize).cloned())
}

/// Which of `raw` the checks refuse, for which reason.
fn refused(kind: Kind, raw: &[Instruction]) -> Refused {
    check(kind, raw).unwrap_err()
}

/// Whoever reads a program back has none of its loader's descriptors.
#[test]
fn a_program_names_its_maps_by_number() {
    let maps = [1, 2].map(|byte| Array::with(8, &[&[byte; 8]]));
    let value = |fd| [i(0x18, 2, 2, 0, fd), i(0, 0, 0, 0, 4)];
    let ends = [i(0xb7, 0, 0, 0, 1), EXIT];
    let of = |first, second| [&map(1, first)[..], &value(second), &ends].concat();
    let loaded = check_with(Kind::Create, &of(0, 1), &maps).unwrap();
    let [first, second] = [0, 1].map(|at: usize| maps[at].id() as i32);
    assert_eq!(loaded.instructions(), of(first, second));
    let by_number = |id| maps.iter().find(|map| map.id() as i32 == id).cloned();
    let again = Program::check(of(first, second), Kind::Create, by_number);
    assert_eq!(again.unwrap().instructions(), loaded.instructions());
}

const TCP: u32 = 6;
const UDP: u32 = 17;

fn socket(family: u32, protocol: u32) -> Socket {
    Socket {
        device: 7,
        family,
        kind: 1,
        protocol,
        mark: 8,
        priority: 9,
        source: None,
        destination: None,
        state: 7,
    }
}

fn address(to: &str, protocol: u32) -> Address {
    let address: SocketAddr = to.parse().unwrap();
    let family = if address.is_ipv4() { 2 } else { 10 };
    Address {
        address,
        asked_family: family,
        family,
        kind: 1,
        protocol,
        source: None,
    }
}

/// What a program returns, the error it leaves, and the address after it.
fn run(program: &Program, address: &Address) -> (u32, i32, Address) {
    let mut fields = address.encode();
    let socket = socket(address.family, address.protocol).encode();
    let mut context = Context::new(Fields::Address(&mut fields), &socket);
    let result = program.run(&mut context);
    let outcome = context.outcome;
    let (to, source) = address.changed(&fields);
    let after = Address {
        address: to,
        source,
        ..*address
    };
    (result, outcome, after)
}

/// `sd_bind4` and `sd_bind6` as systemd 262 has them, with the maps of what
/// to allow and to deny.
fn socket_bind(family: i32) -> Vec<Instruction> {
    let mut raw = vec![
        i(0xbf, 6, 1, 0, 0),
        i(0xb4, 0, 0, 0, 1),
        i(0x61, 1, 6, 0, 0),
        i(0x56, 1, 0, 65, family),
        i(0x61, 1, 6, 28, 0),
        i(0x56, 1, 0, 63, family),
    ];
    for (list, match_at) in [(0, 38), (1, 9)] {
        raw.extend([
            i(0x61, 1, 6, 24, 0),
            i(0x63, 10, 1, -4, 0),
            i(0xb4, 7, 0, 0, 0),
            i(0x61, 8, 10, -4, 0),
            i(0xdc, 8, 0, 0, 16),
            i(0x63, 10, 7, -8, 0),
            i(0xbf, 2, 10, 0, 0),
            i(0x07, 2, 0, 0, -8),
        ]);
        raw.extend(map(1, list));
        raw.extend([
            i(0x85, 0, 0, 0, 1),
            i(0x15, 0, 0, 19, 0),
            i(0x61, 2, 0, 0, 0),
            i(0x16, 2, 0, 14, -1),
            i(0x61, 1, 6, 36, 0),
            i(0x16, 2, 0, 3, 0),
            i(0x61, 3, 6, 0, 0),
            i(0x54, 3, 0, 0, 255),
            i(0x5e, 2, 3, 9, 0),
            i(0x61, 2, 0, 4, 0),
            i(0x16, 2, 0, 1, 0),
            i(0x5e, 2, 1, 6, 0),
            i(0x69, 1, 0, 8, 0),
            i(0x16, 1, 0, match_at, 0),
            i(0x69, 2, 0, 10, 0),
            i(0xae, 8, 2, 2, 0),
            i(0x0c, 2, 1, 0, 0),
            i(0x2e, 2, 8, match_at - 4, 0),
            i(0x04, 7, 0, 0, 1),
            i(0x16, 7, 0, 1, 128),
            i(0x05, 0, 0, -26, 0),
        ]);
    }
    raw.extend([
        i(0xb4, 0, 0, 0, 1),
        EXIT,
        i(0xb4, 0, 0, 0, 0),
        i(0x05, 0, 0, -3, 0),
    ]);
    raw
}

/// A rule of `struct socket_bind_rule`.
fn rule(family: u32, protocol: u32, ports: u16, first: u16) -> [u8; 12] {
    let mut rule = [0; 12];
    rule[..4].copy_from_slice(&family.to_ne_bytes());
    rule[4..8].copy_from_slice(&protocol.to_ne_bytes());
    rule[8..10].copy_from_slice(&ports.to_ne_bytes());
    rule[10..].copy_from_slice(&first.to_ne_bytes());
    rule
}

#[test]
fn the_port_rules_of_systemd_hold() {
    let raw = socket_bind(2);
    assert_eq!(raw.len(), 72);
    let allow = Array::with(12, &[&rule(2, TCP, 1, 80), &rule(0, 0, 11, 1000)]);
    let deny = Array::with(12, &[&rule(0, 0, 0, 0)]);
    let program = check_with(Kind::Bind4, &raw, &[allow, deny]).unwrap();
    assert_eq!(program.maps().len(), 2);
    let allowed = |to, protocol| run(&program, &address(to, protocol)).0 == 1;
    assert!(allowed("1.2.3.4:80", TCP));
    assert!(!allowed("1.2.3.4:80", UDP));
    assert!(allowed("0.0.0.0:1000", UDP));
    assert!(allowed("0.0.0.0:1010", UDP));
    assert!(!allowed("0.0.0.0:1011", UDP));
    assert!(!allowed("0.0.0.0:0", TCP));
    let (_, outcome, _) = run(&program, &address("0.0.0.0:1", TCP));
    assert_eq!(outcome, -1);

    // As many rules as there may be, none of which matches anything.
    let none = rule(u32::MAX, 0, 0, 0);
    let full = Array::with(12, &[&none[..]; 128]);
    let empty = Array::with(12, &[&none]);
    let program = check_with(Kind::Bind6, &socket_bind(10), &[full, empty]).unwrap();
    assert_eq!(run(&program, &address("[::1]:5", TCP)).0, 1);
}

#[test]
fn a_global_can_name_the_interface_of_a_socket() {
    // `sd_bind_interface` of systemd 262.
    let raw = [
        i(0x18, 2, 2, 0, 0),
        Instruction::default(),
        i(0x61, 2, 2, 0, 0),
        i(0x63, 1, 2, 0, 0),
        i(0xb4, 0, 0, 0, 1),
        EXIT,
    ];
    let global = Array::with(4, &[&3u32.to_ne_bytes()]);
    let program = check_with(Kind::Create, &raw, &[global]).unwrap();
    let mut fields = socket(2, TCP).encode();
    let own = fields;
    let mut context = Context::new(Fields::Socket(&mut fields), &own);
    assert_eq!(program.run(&mut context), 1);
    assert_eq!(context.outcome, 0);
    assert_eq!(Socket::changed(&fields), [3, 8, 9]);

    let two = Array::with(4, &[&[0; 4], &[0; 4]]);
    let refused = check_with(Kind::Create, &raw, &[two]).unwrap_err();
    assert_eq!(refused, Refused::Operation(0));
    let mut past = raw;
    past[1].value = 4;
    let global = Array::with(4, &[&[0; 4]]);
    let refused = check_with(Kind::Create, &past, &[global]).unwrap_err();
    assert_eq!(refused, Refused::Operation(0));
}

#[test]
fn an_address_and_a_port_can_be_rewritten() {
    let to = u32::from_ne_bytes([10, 0, 0, 1]) as i32;
    let raw = [
        i(0x62, 1, 0, 4, to),
        i(0xb4, 2, 0, 0, i32::from(8080u16.to_be()) | 0x7_0000),
        i(0x63, 1, 2, 24, 0),
        // The room beside the port stays clear.
        i(0x61, 3, 1, 24, 0),
        i(0x77, 3, 0, 0, 16),
        give(1),
        i(0x15, 3, 0, 1, 0),
        give(0),
        EXIT,
    ];
    let program = check(Kind::Connect4, &raw).unwrap();
    let (result, outcome, after) = run(&program, &address("1.2.3.4:80", TCP));
    assert_eq!((result, outcome), (1, 0));
    assert_eq!(after.address, "10.0.0.1:8080".parse().unwrap());

    // An IPv6 address in halves, and the source of a message.
    let raw = [
        i(0x79, 2, 1, 16, 0),
        i(0x7b, 1, 2, 8, 0),
        i(0x62, 1, 0, 44, -1),
        give(1),
        EXIT,
    ];
    let program = check(Kind::Send6, &raw).unwrap();
    let mut message = address("[1:2:3:4:5:6:7:8]:9", UDP);
    message.source = Some("::1".parse().unwrap());
    let (_, _, after) = run(&program, &message);
    assert_eq!(after.address, "[5:6:7:8:5:6:7:8]:9".parse().unwrap());
    assert_eq!(after.source, Some("ffff:ffff::1".parse().unwrap()));
    assert_eq!(refused(Kind::Connect6, &raw), Refused::Access(2));
}

#[test]
fn each_kind_sees_its_own_fields() {
    let load = |code, offset| [i(code, 2, 1, offset, 0), give(1), EXIT];
    let store = |code, offset| [i(code, 1, 0, offset, 0), give(1), EXIT];
    let fails = Refused::Access(0);
    use Kind::*;
    let table = [
        (Bind4, load(0x61, 4), true),
        (Bind4, load(0x71, 7), true),
        (Bind4, load(0x79, 0), false),
        (Bind4, load(0x61, 8), false),
        (Bind4, load(0x61, 40), false),
        (Bind6, load(0x61, 4), false),
        (Bind6, load(0x79, 8), true),
        (Bind6, load(0x61, 20), true),
        (Connect4, load(0x71, 0), false),
        (Connect4, load(0x69, 24), true),
        (Connect4, load(0x61, 25), false),
        (Connect4, load(0x61, 60), false),
        (Connect4, load(0x61, 72), false),
        (Connect4, load(0x61, -4), false),
        (Connect4, load(0x61, 64), false),
        (Connect4, load(0x79, 64), true),
        (Send4, load(0x61, 40), true),
        (Send6, load(0x79, 48), true),
        (Send6, load(0x79, 44), false),
        (Create, load(0x61, 0), true),
        (Create, load(0x71, 0), false),
        (Create, load(0x71, 4), true),
        (Create, load(0x71, 5), false),
        (Create, load(0x61, 24), false),
        (Create, load(0x61, 44), false),
        (Create, load(0x61, 48), true),
        (Create, load(0x69, 48), true),
        (Create, load(0x69, 50), false),
        (Create, load(0x71, 73), false),
        (Release, load(0x61, 76), true),
        (Release, load(0x79, 0), false),
        (Filter, load(0x61, 0), true),
        (Filter, load(0x69, 16), true),
        (Filter, load(0x61, 40), true),
        (Filter, load(0x79, 40), false),
        (Filter, load(0x61, 2), false),
        // The mark, the hash and the ends of the bytes.
        (Filter, load(0x61, 8), false),
        (Filter, load(0x61, 68), false),
        (Filter, load(0x61, 76), false),
        (Filter, load(0x61, 80), false),
        (Filter, load(0x79, 56), true),
        (Filter, load(0x79, 64), false),
        (Bind4, store(0x62, 4), true),
        (Bind4, store(0x6a, 4), false),
        (Bind4, store(0x62, 24), true),
        (Bind4, store(0x62, 0), false),
        (Bind4, store(0x7a, 64), false),
        (Bind6, store(0x7a, 16), true),
        (Create, store(0x62, 0), true),
        (Create, store(0x62, 16), true),
        (Release, store(0x62, 20), true),
        (Create, store(0x62, 4), false),
        (Create, store(0x72, 0), false),
        (Filter, store(0x62, 0), false),
        (Filter, store(0x7a, 48), true),
        (Filter, store(0x72, 67), true),
        (Filter, store(0x62, 68), false),
    ];
    for (kind, raw, taken) in table {
        let result = check(kind, &raw).map(drop);
        let expected = if taken { Ok(()) } else { Err(fails) };
        assert_eq!(result, expected, "{kind:?} {:?}", raw[0]);
    }
}

#[test]
fn the_socket_is_behind_the_address() {
    let raw = [
        i(0x79, 2, 1, 64, 0),
        i(0x61, 0, 2, 16, 0),
        i(0x57, 0, 0, 0, 1),
        EXIT,
    ];
    let program = check(Kind::Bind4, &raw).unwrap();
    // The mark is 8.
    assert_eq!(run(&program, &address("0.0.0.0:1", TCP)).0, 0);
    let mut write = raw;
    write[1] = i(0x62, 2, 0, 16, 0);
    assert_eq!(refused(Kind::Bind4, &write), Refused::Access(1));
    write[1] = i(0x79, 0, 2, 16, 0);
    assert_eq!(refused(Kind::Bind4, &write), Refused::Access(1));
}

#[test]
fn results_mean_something() {
    for (kind, most) in [
        (Kind::Create, 1),
        (Kind::Bind4, 3),
        (Kind::Bind6, 3),
        (Kind::Connect6, 1),
        (Kind::Send4, 1),
        (Kind::Filter, i32::MAX),
    ] {
        check(kind, &[give(most), EXIT]).unwrap();
        if most < i32::MAX {
            let refused = refused(kind, &[give(most + 1), EXIT]);
            assert_eq!(refused, Refused::Result(1));
        }
    }
    let bind = Kind::Bind4;
    assert_eq!(refused(bind, &[EXIT]), Refused::Access(0));
    let pointer = [i(0xbf, 0, 1, 0, 0), EXIT];
    assert_eq!(refused(bind, &pointer), Refused::Access(1));
    // A field may be anything until it was compared.
    let field = [i(0x61, 0, 1, 24, 0), EXIT];
    assert_eq!(refused(bind, &field), Refused::Result(1));
    let compared = [
        i(0x61, 0, 1, 24, 0),
        i(0xa6, 0, 0, 1, 4),
        i(0xb4, 0, 0, 0, 0),
        EXIT,
    ];
    check(bind, &compared).unwrap();
}

#[test]
fn an_error_can_be_chosen_and_seen() {
    let set = |error, result| {
        let raw = [
            i(0xb7, 1, 0, 0, error),
            i(0x85, 0, 0, 0, 187),
            give(result),
            EXIT,
        ];
        check(Kind::Connect4, &raw).unwrap()
    };
    let to = address("1.2.3.4:5", TCP);
    assert_eq!(run(&set(-111, 0), &to).1, -111);
    assert_eq!(run(&set(-111, 1), &to).1, -111);
    assert_eq!(run(&set(0, 0), &to).1, -1);
    // The next program finds it, and may clear it.
    let get = [
        i(0x85, 0, 0, 0, 186),
        i(0xbf, 6, 0, 0, 0),
        give(0),
        i(0x55, 6, 0, 3, -111),
        i(0xb7, 1, 0, 0, 0),
        i(0x85, 0, 0, 0, 187),
        give(1),
        EXIT,
    ];
    let get = check(Kind::Connect4, &get).unwrap();
    let mut fields = to.encode();
    let own = socket(2, TCP).encode();
    let mut context = Context::new(Fields::Address(&mut fields), &own);
    set(-111, 0).run(&mut context);
    assert_eq!(get.run(&mut context), 1);
    assert_eq!(context.outcome, 0);
    let filter = [i(0x85, 0, 0, 0, 186), EXIT];
    assert_eq!(refused(Kind::Filter, &filter), Refused::Operation(0));
}

const PACKET: [u8; 6] = [1, 2, 3, 4, 5, 6];

/// `r0 = helper 26(packet, offset, end of the stack - 8, length)`
fn load_bytes(offset: i32, length: i32) -> [Instruction; 6] {
    [
        i(0xbf, 1, 6, 0, 0),
        i(0xb7, 2, 0, 0, offset),
        i(0xbf, 3, 10, 0, 0),
        i(0x07, 3, 0, 0, -8),
        i(0xb7, 4, 0, 0, length),
        i(0x85, 0, 0, 0, 26),
    ]
}

/// What a filter gives for [`PACKET`]. It finds that in register 6.
fn filtered(code: &[Instruction]) -> u32 {
    let code = [&[i(0xbf, 6, 1, 0, 0)], code, &[EXIT]].concat();
    let program = check(Kind::Filter, &code).unwrap();
    program.keep(&&PACKET[..])
}

#[test]
fn a_filter_loads_bytes() {
    assert_eq!(filtered(&[give(-1)]), u32::MAX);
    assert_eq!(filtered(&[i(0x61, 0, 6, 0, 0)]), 6);
    assert_eq!(filtered(&[i(0x20, 0, 0, 0, 2)]), 0x0304_0506);
    assert_eq!(filtered(&[i(0x28, 0, 0, 0, 1)]), 0x0203);
    assert_eq!(filtered(&[i(0x30, 0, 0, 0, 5)]), 6);
    // What is not there ends the program.
    for code in [i(0x20, 0, 0, 0, 3), i(0x30, 0, 0, 0, -1)] {
        assert_eq!(filtered(&[code, give(7)]), 0);
    }
    let indexed = |index| {
        filtered(&[
            i(0xb7, 2, 0, 0, index),
            i(0x50, 0, 2, 0, 3),
            i(0x05, 0, 0, 0, 0),
        ])
    };
    assert_eq!((indexed(1), indexed(-3), indexed(3)), (5, 1, 0));
    let stack = i(0x61, 0, 10, -8, 0);
    let bytes = |offset| [&load_bytes(offset, 4)[..], &[stack]].concat();
    assert_eq!(filtered(&bytes(2)), u32::from_ne_bytes([3, 4, 5, 6]));
    assert_eq!(filtered(&bytes(3)), 0);
    assert_eq!(filtered(&load_bytes(2, 4)), 0);
    assert_eq!(filtered(&load_bytes(3, 4)) as i32, -14);
    // The offset has 32 bits, whatever else is in its register.
    let high = [i(0x67, 2, 0, 0, 32), i(0x07, 2, 0, 0, 2)];
    let steps = load_bytes(1, 4);
    let wide = [&steps[..2], &high, &steps[2..], &[stack]].concat();
    assert_eq!(filtered(&wide), u32::from_ne_bytes([3, 4, 5, 6]));
}

#[test]
fn a_filter_loads_only_where_it_may() {
    let first = i(0xbf, 6, 1, 0, 0);
    let refused_of = |code: &[Instruction]| refused(Kind::Filter, code);
    // The packet has to be in register 6, and the others up to 5 are gone.
    let load = i(0x20, 0, 0, 0, 0);
    assert_eq!(refused_of(&[load, EXIT]), Refused::Access(0));
    let gone = [first, load, i(0xbf, 0, 1, 0, 0), EXIT];
    assert_eq!(refused_of(&gone), Refused::Access(2));
    let no_index = [first, i(0x40, 0, 2, 0, 0), EXIT];
    assert_eq!(refused_of(&no_index), Refused::Access(1));
    // No such load has eight bytes, or a register that means nothing.
    for wrong in [
        i(0x38, 0, 0, 0, 0),
        i(0x20, 0, 2, 0, 0),
        i(0x20, 1, 0, 0, 0),
    ] {
        assert_eq!(refused_of(&[first, wrong, EXIT]), Refused::Operation(1));
    }
    let in_a_group = [first, load, give(1), EXIT];
    assert_eq!(refused(Kind::Create, &in_a_group), Refused::Operation(1));
    // As many bytes as there is room for, and at least one.
    let copy = |length| [&[first][..], &load_bytes(0, length), &[EXIT]].concat();
    check(Kind::Filter, &copy(8)).unwrap();
    for length in [0, -1] {
        assert_eq!(refused_of(&copy(length)), Refused::Access(6));
    }
    assert_eq!(refused_of(&copy(9)), Refused::Room(6));
    assert_eq!(refused(Kind::Create, &copy(8)), Refused::Operation(6));
    // An unknown length is no more than the value has.
    let maps = [Array::with(8, &[&[0; 8]])];
    let into_value = |most| {
        let mut code = vec![first, i(0x61, 4, 6, 0, 0)];
        code.extend([
            i(0x57, 4, 0, 0, most),
            i(0x07, 4, 0, 0, 1),
            i(0xbf, 1, 6, 0, 0),
            i(0xb7, 2, 0, 0, 0),
            i(0x18, 3, 2, 0, 0),
            Instruction::default(),
            i(0x85, 0, 0, 0, 26),
            EXIT,
        ]);
        check_with(Kind::Filter, &code, &maps)
    };
    assert_eq!(into_value(15).unwrap_err(), Refused::Access(8));
    // Six and one are seven, of which the packet has six.
    assert_eq!(into_value(7).unwrap().keep(&&PACKET[..]) as i32, -14);
    assert_eq!(into_value(1).unwrap().keep(&&PACKET[..]), 0);
    let value = maps[0].only().unwrap().load(0, 2).unwrap();
    assert_eq!(value.to_ne_bytes()[..2], [1, 0]);
}

/// Counts in `r1` from 0 while it is below `end`.
fn counting(end: i32, step: i32) -> [Instruction; 5] {
    [
        i(0xb7, 1, 0, 0, 0),
        i(0x07, 1, 0, 0, step),
        i(0xa5, 1, 0, -2, end),
        give(1),
        EXIT,
    ]
}

#[test]
fn loops_have_an_end() {
    let kind = Kind::Bind4;
    let program = check(kind, &counting(1000, 1)).unwrap();
    assert_eq!(run(&program, &address("0.0.0.0:1", TCP)).0, 1);
    assert_eq!(refused(kind, &counting(1000, 0)), Refused::Loop(1));
    assert_eq!(refused(kind, &counting(i32::MAX, 1)), Refused::Complex);
    // Nothing leads out of this one, or to what follows it.
    let forever = [i(0x05, 0, 0, -1, 0), EXIT];
    assert_eq!(refused(kind, &forever), Refused::Operation(1));
    let forever = [
        i(0x61, 2, 1, 4, 0),
        i(0x15, 2, 0, 1, 0),
        i(0x05, 0, 0, -2, 0),
        give(1),
        EXIT,
    ];
    assert_eq!(refused(kind, &forever), Refused::Loop(1));
}

#[test]
fn ways_that_meet_are_followed_once() {
    // Two ways out of each of 60 branches.
    let mut raw = vec![i(0x61, 2, 1, 4, 0), i(0xb7, 3, 0, 0, 0)];
    for bit in 0..60 {
        raw.extend([
            i(0x55, 2, 0, 1, bit),
            i(0xb7, 3, 0, 0, bit),
            i(0xbf, 4, 3, 0, 0),
        ]);
    }
    raw.extend([give(1), EXIT]);
    check(Kind::Bind4, &raw).unwrap();
}

#[test]
fn a_value_is_there_only_once_it_was_compared() {
    let one = [Array::with(8, &[&[0; 8]])];
    let find = |after: &[Instruction]| {
        let mut raw = vec![
            i(0x62, 10, 0, -4, 0),
            i(0xbf, 2, 10, 0, 0),
            i(0x07, 2, 0, 0, -4),
        ];
        raw.extend(map(1, 0));
        raw.push(i(0x85, 0, 0, 0, 1));
        raw.extend(after);
        raw.extend([give(1), EXIT]);
        check_with(Kind::Create, &raw, &one).map(drop)
    };
    let store = |to, offset| i(0x62, to, 0, offset, 1);
    assert_eq!(find(&[store(0, 0)]), Err(Refused::Access(6)));
    // One comparison tells of all copies.
    let copy = i(0xbf, 6, 0, 0, 0);
    assert_eq!(find(&[copy, i(0x15, 0, 0, 1, 0), store(6, 4)]), Ok(()));
    let null = [copy, i(0x55, 0, 0, 1, 0), store(6, 4)];
    assert_eq!(find(&null), Err(Refused::Access(8)));
    for (offset, found) in [
        (4, Ok(())),
        (5, Err(Refused::Access(7))),
        (-1, Err(Refused::Access(7))),
    ] {
        assert_eq!(find(&[i(0x15, 0, 0, 1, 0), store(0, offset)]), found);
    }
    // An index within the value, and one that may be past it.
    let indexed = |most| {
        find(&[
            i(0x15, 0, 0, 4, 0),
            i(0x61, 3, 0, 0, 0),
            i(0x57, 3, 0, 0, most),
            i(0x0f, 0, 3, 0, 0),
            i(0x71, 3, 0, 0, 0),
        ])
    };
    assert_eq!(indexed(7), Ok(()));
    assert_eq!(indexed(15), Err(Refused::Access(10)));
    let add = |code, offset| {
        find(&[
            i(0x15, 0, 0, 2, 0),
            i(0xb7, 1, 0, 0, 1),
            i(code, 0, 1, offset, 0),
        ])
    };
    assert_eq!(add(0xdb, 0), Ok(()));
    assert_eq!(add(0xc3, 4), Ok(()));
    assert_eq!(add(0xc3, 2), Err(Refused::Access(8)));
}

#[test]
fn values_change_in_place_unless_they_are_only_read() {
    let raw = [
        i(0x18, 2, 2, 0, 0),
        Instruction::default(),
        i(0x72, 2, 0, 7, 0x12),
        i(0xb7, 3, 0, 0, 5),
        i(0xc3, 2, 3, 8, 0),
        i(0xc3, 2, 3, 12, 0),
        i(0x7b, 2, 3, 13, 0),
        i(0x79, 0, 2, 13, 0),
        i(0x57, 0, 0, 0, 1),
        EXIT,
    ];
    let words: Arc<Vec<AtomicU64>> = Arc::new((0..3).map(|_| AtomicU64::new(0)).collect());
    let array = |writable| -> Arc<dyn Map> {
        Arc::new(Array {
            words: words.clone(),
            size: 24,
            entries: 1,
            writable,
        })
    };
    let refused = check_with(Kind::Bind4, &raw, &[array(false)]).unwrap_err();
    assert_eq!(refused, Refused::Access(2));
    let program = check_with(Kind::Bind4, &raw, &[array(true)]).unwrap();
    assert_eq!(run(&program, &address("0.0.0.0:1", TCP)).0, 1);
    let bytes: Vec<u8> = words
        .iter()
        .flat_map(|word| word.load(Ordering::Relaxed).to_ne_bytes())
        .collect();
    let mut expected = [0; 24];
    (expected[7], expected[8], expected[12], expected[13]) = (0x12, 5, 5, 5);
    assert_eq!(bytes, expected);
}

#[test]
fn the_stack_keeps_numbers_and_pointers_apart() {
    let kind = Kind::Bind4;
    let spill = i(0x7b, 10, 1, -8, 0);
    let with = |raw: &[Instruction]| {
        let mut raw = raw.to_vec();
        raw.extend([give(1), EXIT]);
        check(kind, &raw).map(drop)
    };
    let field = i(0x61, 3, 2, 4, 0);
    assert_eq!(with(&[spill, i(0x79, 2, 10, -8, 0), field]), Ok(()));
    assert_eq!(
        with(&[spill, i(0x61, 2, 10, -8, 0)]),
        Err(Refused::Access(1))
    );
    // A number written over a part takes the pointer away.
    let over = [spill, i(0x62, 10, 0, -4, 0), i(0x79, 2, 10, -8, 0)];
    assert_eq!(with(&over), Err(Refused::Access(2)));
    let number = [i(0x7a, 10, 0, -8, 1), i(0x69, 2, 10, -2, 0)];
    assert_eq!(with(&number), Ok(()));
    for (code, offset) in [(0x62, 0), (0x62, -516), (0x62, -6), (0x7a, -4)] {
        assert_eq!(with(&[i(code, 10, 0, offset, 0)]), Err(Refused::Access(0)));
    }
    assert_eq!(with(&[i(0x61, 2, 10, -4, 0)]), Err(Refused::Access(0)));
}

#[test]
fn instructions_have_a_form() {
    let after = |one: Instruction| refused(Kind::Bind4, &[one, give(1), EXIT]);
    for bad in [
        i(0xb7, 10, 0, 0, 0),
        i(0xb7, 11, 0, 0, 0),
        i(0xb7, 0, 1, 0, 0),
        i(0x37, 0, 0, 0, 0),
        i(0x67, 0, 0, 0, 64),
        i(0xdc, 0, 0, 0, 8),
        i(0x85, 0, 0, 0, 5),
        i(0x85, 0, 1, 0, 1),
        i(0xdb, 10, 1, -8, 1),
        i(0x05, 0, 0, 2, 0),
        i(0x05, 0, 0, -2, 0),
        i(0x18, 0, 0, 0, 0),
        i(0x18, 0, 3, 0, 0),
        i(0x20, 0, 0, 0, 0),
        i(0x05, 0, 0, 1, 0),
    ] {
        let refused = after(bad);
        assert!(
            matches!(refused, Refused::Operation(0 | 1)),
            "{bad:?} {refused:?}"
        );
    }
    assert_eq!(refused(Kind::Bind4, &[]), Refused::Length);
    assert_eq!(refused(Kind::Bind4, &[give(1)]), Refused::Operation(0));
    let unknown = [i(0x18, 1, 1, 0, 9), Instruction::default(), give(1), EXIT];
    assert_eq!(refused(Kind::Bind4, &unknown), Refused::Descriptor(9));
    // A jump to the second half of a load of 64 bits.
    let into = [
        i(0x05, 0, 0, 1, 0),
        i(0x18, 0, 0, 0, 1),
        Instruction::default(),
        EXIT,
    ];
    assert_eq!(refused(Kind::Bind4, &into), Refused::Operation(0));
}

#[test]
fn a_shift_by_a_register_takes_what_fits_the_width() {
    // `w3 >>= 32` changes nothing, so the loop on what it leaves may be
    // endless.
    for (shift, by) in [(0x7c, 32), (0x7c, 64), (0x7f, 64), (0x6c, 32), (0x6f, 64)] {
        let raw = [
            i(0x61, 3, 1, 4, 0),
            i(0xb4, 2, 0, 0, by),
            i(shift, 3, 2, 0, 0),
            i(0x55, 3, 0, -1, 0),
            give(1),
            EXIT,
        ];
        assert_eq!(refused(Kind::Bind4, &raw), Refused::Loop(3), "{shift:#x}");
    }
}

#[test]
fn a_pointer_stays_near() {
    let one = [Array::with(16, &[&[1; 16]])];
    let wide = |to, number: i64| {
        let upper = (number >> 32) as i32;
        let second = Instruction {
            value: upper,
            ..Instruction::default()
        };
        [i(0x18, to, 0, 0, number as i32), second]
    };
    let value = [i(0x18, 1, 2, 0, 0), Instruction::default()];
    // The first byte of the stack.
    let stack = [i(0xbf, 1, 10, 0, 0), i(0x07, 1, 0, 0, -512)];
    let far = 1 << 29;
    for pointer in [value, stack] {
        for add in [0x0f, 0x1f] {
            for by in [i64::MIN, i64::MIN + 1, -far, far, i64::MAX] {
                let raw = [
                    &pointer[..],
                    &wide(2, by),
                    &[i(add, 1, 2, 0, 0), give(1), EXIT],
                ];
                let result = check_with(Kind::Bind4, &raw.concat(), &one);
                assert_eq!(result.unwrap_err(), Refused::Access(4), "{add:#x} {by:#x}");
            }
            for by in [1 - far, far - 1] {
                let raw = [
                    &pointer[..],
                    &wide(2, by),
                    &[i(add, 1, 2, 0, 0), give(1), EXIT],
                ];
                check_with(Kind::Bind4, &raw.concat(), &one).unwrap();
            }
        }
    }
}

/// A program of random instructions that works on the numbers in `r0`, `r2`,
/// `r3` and `r4` most of the time, some of which only a run can know.
fn random_program(random: &mut impl FnMut(u64) -> u64, kind: Kind) -> Vec<Instruction> {
    let mut pick = |from: &[i32]| from[random(from.len() as u64) as usize];
    // What programs may load of the address, whatever the hook.
    let fields = match kind {
        Kind::Send6 => [8, 12, 16, 20, 24, 24],
        _ => [4, 4, 4, 24, 24, 24],
    };
    let edges = [
        -8,
        -4,
        -1,
        0,
        0,
        1,
        1,
        2,
        3,
        7,
        16,
        31,
        32,
        33,
        40,
        63,
        64,
        65,
        95,
        96,
        i32::MAX,
        i32::MIN,
    ];
    let mut raw = vec![i(0xbf, 6, 1, 0, 0)];
    for register in [0, 2, 3, 4] {
        raw.push(match pick(&[0, 0, 1]) {
            0 => i(pick(&[0xb4, 0xb7]) as u8, register, 0, 0, pick(&edges)),
            _ => i(0x61, register, 6, pick(&fields) as i16, 0),
        });
    }
    for _ in 0..pick(&[1, 2, 3, 4, 5, 6, 8, 10, 12]) {
        let to = pick(&[0, 2, 3, 4]) as u8;
        let from = pick(&[0, 2, 3, 4]) as u8;
        let by_register = pick(&[0, 8]) as u8;
        let (from, value) = match by_register {
            0 => (0, pick(&edges)),
            _ => (from, 0),
        };
        let jump = pick(&[-4, -3, -2, -1, 0, 1, 1, 2, 2, 3]) as i16;
        match pick(&[0, 0, 0, 0, 0, 1, 1, 1, 2, 3]) {
            // Every operation but the swaps of the bytes, in either width.
            0 => {
                let what = pick(&[0, 1, 2, 3, 4, 5, 6, 7, 6, 7, 8, 9, 10, 11, 12]) as u8;
                let code = what << 4 | by_register | pick(&[4, 7]) as u8;
                raw.push(match what {
                    8 => i(code & !8, to, 0, 0, 0),
                    _ => i(code, to, from, 0, value),
                });
            }
            // Every comparison.
            1 => {
                let test = pick(&[1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13]) as u8;
                let code = test << 4 | by_register | pick(&[5, 6]) as u8;
                raw.push(i(code, to, from, jump, value));
            }
            // A place in the only value of a map.
            2 => {
                raw.extend([i(0x18, 1, 2, 0, 0), Instruction::default()]);
                raw.push(i(0x0f, 1, to, 0, 0));
                let code = pick(&[0x61, 0x69, 0x71, 0x79]) as u8;
                raw.push(i(code, to, 1, pick(&[0, 1, 8, 12]) as i16, 0));
            }
            _ => match pick(&[0, 1, 2]) {
                0 => raw.push(i(0xdc, to, 0, 0, pick(&[16, 32, 64]))),
                1 => raw.push(i(0x61, to, 6, pick(&fields) as i16, 0)),
                _ => raw.extend([
                    i(0x7b, 10, to, -8, 0),
                    i(pick(&[0x61, 0x79]) as u8, to, 10, -8, 0),
                ]),
            },
        }
    }
    raw
}

/// Whatever the checks take runs to an end without a wrong access.
#[test]
fn what_is_taken_can_run() {
    let codes = [
        0x61, 0x69, 0x71, 0x79, 0x62, 0x63, 0x7a, 0x7b, 0x72, 0xdb, 0xc3, 0xbf, 0xbc, 0xb7, 0xb4,
        0x07, 0x0f, 0x17, 0x04, 0x57, 0x5f, 0x67, 0x77, 0x47, 0xdc, 0x15, 0x55, 0x25, 0xa5, 0x1d,
        0x2d, 0x16, 0xa6, 0x65, 0x6e, 0x05, 0x85, 0x18,
    ];
    let offsets = [-16, -8, -4, 0, 0, 0, 1, 2, 4, 8, 24, 64];
    let values = [-8, -4, -1, 0, 0, 1, 1, 2, 3, 7, 16, 32, 186, 187];
    let one = [Array::with(16, &[&[1; 16]])];
    let mut taken = 0;
    let cases = random::each(200_000, |random| {
        let mut random = |below| random.below(below);
        let kind = [Kind::Bind4, Kind::Send6, Kind::Connect4][random(3) as usize];
        let is_free = random(2) == 0;
        let mut raw = match is_free {
            true => Vec::new(),
            false => random_program(&mut random, kind),
        };
        for _ in 0..if is_free { random(12) } else { 0 } {
            let code = codes[random(codes.len() as u64) as usize];
            let mut to = [0, 0, 1, 2, 3, 6, 10][random(7) as usize];
            let mut from = [0, 0, 1, 2, 3, 10][random(6) as usize];
            let mut offset = offsets[random(offsets.len() as u64) as usize];
            let mut value = values[random(values.len() as u64) as usize];
            match code & 7 {
                1 | 3 => value = 0,
                4 | 7 => {
                    offset = 0;
                    match code & 8 {
                        0 => from = 0,
                        _ if code != 0xdc => value = 0,
                        _ => (from, value) = (0, 16),
                    }
                }
                5 | 6 => {
                    offset = [-3, -2, 0, 1, 1, 2, 3][random(7) as usize];
                    match code {
                        0x05 => (to, from, value) = (0, 0, 0),
                        0x85 => {
                            (to, from, offset) = (0, 0, 0);
                            value = [1, 1, 186, 187][random(4) as usize];
                        }
                        _ if code & 8 != 0 => value = 0,
                        _ => from = 0,
                    }
                }
                2 => from = 0,
                _ => {
                    raw.extend([
                        i(
                            0x18,
                            [1, 1, 2, 6][random(4) as usize],
                            1 + random(2) as u8,
                            0,
                            0,
                        ),
                        Instruction::default(),
                    ]);
                    continue;
                }
            }
            raw.push(i(code, to, from, offset, value));
        }
        // No jump goes past these.
        raw.extend([i(0xb7, 5, 0, 0, 0); 3]);
        raw.extend([give(1), EXIT]);
        let Ok(program) = check_with(kind, &raw, &one) else {
            return;
        };
        taken += 1;
        // A program that did something wrong, or did not end, gives 0.
        for _ in 0..8 {
            let mut word = || match random(3) {
                0 => random(1 << 32) as u32,
                1 => random(3) as u32,
                _ => [1 << 31, u32::MAX, 1 << 16, 1 << 24, 32][random(5) as usize],
            };
            let ip: IpAddr = match kind {
                Kind::Send6 => {
                    let words = [word(), word(), word(), word()].map(u128::from);
                    let number = words.iter().fold(0, |all, word| all << 32 | word);
                    Ipv6Addr::from(number).into()
                }
                _ => Ipv4Addr::from(word()).into(),
            };
            let to = Address {
                address: SocketAddr::new(ip, word() as u16),
                ..address(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }, UDP)
            };
            assert_eq!(run(&program, &to).0, 1, "{to:?} {raw:#?}");
        }
    });
    println!("{taken} programs were taken");
    assert!(taken >= cases / 100, "{taken}");
}
