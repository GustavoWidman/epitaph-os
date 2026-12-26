//! Control flow and lifetime checks that must hold even for privileged loaders.

use bpf::{
    device::Instruction,
    map::{Map, Value},
    skb::{Flow, Packet, Program, Refused},
};
use std::{
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
};

struct Array(Arc<Vec<AtomicU64>>);
impl Array {
    fn new(n: u64) -> Self {
        Self(Arc::new(vec![AtomicU64::new(n)]))
    }
}

impl Map for Array {
    fn id(&self) -> u32 {
        1
    }
    fn key_size(&self) -> usize {
        4
    }
    fn value_size(&self) -> usize {
        8
    }
    fn lookup(&self, key: &[u8]) -> Option<Value<'_>> {
        (key == [0; 4]).then_some(Value::Array(&self.0, 0..1))
    }
}

struct Short;
impl Packet for Short {
    fn length(&self) -> u32 {
        3
    }
    fn protocol(&self) -> u16 {
        8
    }
    fn interface(&self) -> u32 {
        3
    }
    fn load(&self, _: u32, bytes: &mut [u8]) -> bool {
        bytes[0] = 1;
        false
    }
}

fn flow(src: IpAddr, dst: IpAddr) -> Flow {
    Flow {
        src,
        dst,
        interface: 3,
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

fn increment() -> Vec<Instruction> {
    vec![
        i(0x62, 10, 0, -4, 0),
        i(0xbf, 2, 10, 0, 0),
        i(0x07, 2, 0, 0, -4),
        i(0x18, 1, 1, 0, 5),
        Instruction::default(),
        i(0x85, 0, 0, 0, 1),
        i(0x15, 0, 0, 2, 0),
        i(0xb7, 1, 0, 0, 1),
        i(0xdb, 0, 1, 0, 0),
        i(0xb7, 0, 0, 0, 1),
        i(0x95, 0, 0, 0, 0),
    ]
}

/// Whoever reads a program back has none of its loader's descriptors.
#[test]
fn a_program_names_its_maps_by_number() {
    let array = Arc::new(Array::new(0));
    let loaded = Program::check(increment(), |fd| (fd == 5).then(|| array.clone() as _));
    let read = loaded.unwrap().instructions().to_vec();
    let mut raw = increment();
    raw[3].value = array.id() as i32;
    assert_eq!(read, raw);
    let again = Program::check(read, |id| (id == 1).then(|| array.clone() as _));
    assert_eq!(again.unwrap().instructions(), raw);
}

#[test]
fn joins_keep_only_writes_on_every_path() {
    let array = Arc::new(Array::new(0));
    let check = |raw| Program::check(raw, |_| Some(array.clone()));
    let mut raw = increment();
    raw.splice(0..0, [i(0x61, 3, 1, 0, 0), i(0x15, 3, 0, 1, 0)]);
    assert_eq!(check(raw).unwrap_err(), Refused::Access(7));
    let mut raw = increment();
    raw[0] = i(0x62, 10, 0, -8, 0);
    assert_eq!(check(raw).unwrap_err(), Refused::Access(5));
    let mut raw = increment();
    raw[6] = i(0x15, 0, 0, 0, 0);
    assert_eq!(check(raw).unwrap_err(), Refused::Access(8));
    let mut raw = increment();
    raw[0] = i(0x05, 0, 0, 3, 0);
    assert!(check(raw).is_err());
}

#[test]
fn failed_packet_load_clears_every_destination_byte() {
    let array = Arc::new(Array::new(0));
    let mut raw = increment();
    raw.splice(
        0..1,
        [
            i(0xb4, 2, 0, 0, 0),
            i(0xbf, 3, 10, 0, 0),
            i(0x07, 3, 0, 0, -4),
            i(0xb4, 4, 0, 0, 4),
            i(0x85, 0, 0, 0, 26),
        ],
    );
    let p = Program::check(raw, |_| Some(array.clone())).unwrap();
    assert!(!p.only_counts());
    assert!(p.allows(&Short));
    assert_eq!(array.0[0].load(Ordering::Relaxed), 1);
}

#[test]
fn only_unconditional_additions_can_be_combined() {
    let array = Arc::new(Array::new(u64::MAX));
    let check = |raw| Program::check(raw, |_| Some(array.clone())).unwrap();
    let p = check(increment());
    assert!(p.only_counts());
    p.count(4, 200);
    assert_eq!(array.0[0].load(Ordering::Relaxed), 3);
    let mut raw = increment();
    raw[9].value = 0;
    let p = check(raw);
    assert!(!p.only_counts());
    assert!(!p.allows(&Short));
    assert_eq!(array.0[0].load(Ordering::Relaxed), 4);
}

#[test]
fn flow_folding_is_limited_to_invariant_header_bytes() {
    let array = Arc::new(Array::new(0));
    let program = |offset| {
        let mut raw = increment();
        raw.splice(
            0..1,
            [
                i(0xb4, 2, 0, 0, offset),
                i(0xbf, 3, 10, 0, 0),
                i(0x07, 3, 0, 0, -4),
                i(0xb4, 4, 0, 0, 4),
                i(0x85, 0, 0, 0, 26),
            ],
        );
        Program::check(raw, |_| Some(array.clone())).unwrap()
    };
    let zero = "0.0.0.0".parse().unwrap();
    let peer = "127.0.0.1".parse().unwrap();
    let src = program(12).for_flow(&flow(zero, peer)).unwrap();
    let dst = program(16).for_flow(&flow(peer, zero)).unwrap();
    assert_eq!(array.0[0].load(Ordering::Relaxed), 0);
    src.count(2, 200);
    dst.count(1, 20);
    assert_eq!(array.0[0].load(Ordering::Relaxed), 3);
    for offset in [0, 11, 17, 20, 100] {
        assert!(program(offset).for_flow(&flow(zero, zero)).is_none());
    }
    let v6 = "::".parse().unwrap();
    assert!(program(36).for_flow(&flow(v6, v6)).is_some());
    assert!(program(37).for_flow(&flow(v6, v6)).is_none());
    let by_length = Program::check(
        vec![
            i(0x61, 2, 1, 0, 0),
            i(0xb7, 0, 0, 0, 0),
            i(0x15, 2, 0, 1, 3),
            i(0xb7, 0, 0, 0, 1),
            i(0x95, 0, 0, 0, 0),
        ],
        |_| None,
    )
    .unwrap();
    assert!(by_length.for_flow(&flow(zero, peer)).is_none());
    assert!(!by_length.allows(&Short));
}

#[test]
fn a_prefix_probe_clears_a_failed_copy_and_keeps_the_full_key() {
    struct Prefix(Arc<Vec<AtomicU64>>);
    impl Map for Prefix {
        fn id(&self) -> u32 {
            2
        }
        fn key_size(&self) -> usize {
            8
        }
        fn value_size(&self) -> usize {
            8
        }
        fn lookup(&self, key: &[u8]) -> Option<Value<'_>> {
            assert_eq!(&key[..4], &32_u32.to_ne_bytes());
            assert_eq!(&key[4..], &[0; 4]);
            Some(Value::Array(&self.0, 0..1))
        }
    }

    let map = Arc::new(Prefix(Arc::new(vec![AtomicU64::new(0)])));
    let mut raw = increment();
    raw.splice(
        0..5,
        [
            i(0xb4, 2, 0, 0, 12),
            i(0xbf, 3, 10, 0, 0),
            i(0x07, 3, 0, 0, -4),
            i(0xb4, 4, 0, 0, 4),
            i(0x85, 0, 0, 0, 26),
            i(0x18, 1, 1, 0, 5),
            Instruction::default(),
            i(0xbf, 2, 10, 0, 0),
            i(0x07, 2, 0, 0, -8),
            i(0x62, 2, 0, 0, 32),
        ],
    );
    let p = Program::check(raw, |_| Some(map.clone())).unwrap();
    assert!(p.allows(&Short));
    assert_eq!(map.0[0].load(Ordering::Relaxed), 1);
}

/// `sd_restrictif_i` as systemd 262 has it, with a set of interfaces and a
/// global that says whether they are those allowed or those denied.
fn restrict_interfaces() -> Vec<Instruction> {
    vec![
        i(0x61, 1, 1, 40, 0),
        i(0x63, 10, 1, -4, 0),
        i(0xbf, 2, 10, 0, 0),
        i(0x07, 2, 0, 0, -4),
        i(0x18, 1, 1, 0, 0),
        Instruction::default(),
        i(0x85, 0, 0, 0, 1),
        i(0x18, 1, 2, 0, 1),
        Instruction::default(),
        i(0x71, 1, 1, 0, 0),
        i(0x16, 1, 0, 3, 0),
        i(0xb4, 1, 0, 0, 1),
        i(0x15, 0, 0, 3, 0),
        i(0x05, 0, 0, 3, 0),
        i(0xb4, 1, 0, 0, 1),
        i(0x15, 0, 0, 1, 0),
        i(0xb4, 1, 0, 0, 0),
        i(0xbc, 0, 1, 0, 0),
        i(0x95, 0, 0, 0, 0),
    ]
}

struct Interfaces {
    revision: Arc<AtomicU64>,
    third: AtomicBool,
}

impl Map for Interfaces {
    fn id(&self) -> u32 {
        5
    }
    fn key_size(&self) -> usize {
        4
    }
    fn value_size(&self) -> usize {
        1
    }
    fn revision(&self) -> Option<&Arc<AtomicU64>> {
        Some(&self.revision)
    }
    fn lookup(&self, key: &[u8]) -> Option<Value<'_>> {
        let third = key == 3u32.to_ne_bytes() && self.third.load(Ordering::Relaxed);
        third.then(|| Value::Entry(Arc::new([AtomicU64::new(1)])))
    }
}

struct Global {
    words: Arc<Vec<AtomicU64>>,
    constant: bool,
}

impl Map for Global {
    fn id(&self) -> u32 {
        6
    }
    fn key_size(&self) -> usize {
        4
    }
    fn value_size(&self) -> usize {
        1
    }
    fn lookup(&self, key: &[u8]) -> Option<Value<'_>> {
        (key == [0; 4]).then_some(Value::Array(&self.words, 0..1))
    }
    fn only(&self) -> Option<Value<'_>> {
        self.lookup(&[0; 4])
    }
    fn constant(&self) -> bool {
        self.constant
    }
}

#[test]
fn packets_are_told_apart_by_interface() {
    let ip = "127.0.0.1".parse().unwrap();
    for (allow, listed) in [(true, true), (true, false), (false, true), (false, false)] {
        for constant in [true, false] {
            let set = Arc::new(Interfaces {
                revision: Arc::default(),
                third: AtomicBool::new(listed),
            });
            let global = Arc::new(Global {
                words: Arc::new(vec![AtomicU64::new(allow.into())]),
                constant,
            });
            let program = Program::check(restrict_interfaces(), |fd| match fd {
                0 => Some(set.clone() as Arc<dyn Map>),
                _ => Some(global.clone()),
            })
            .unwrap();
            assert_eq!(program.allows(&Short), allow == listed);
            // A global that may change is looked at for every packet.
            let folded = program.for_flow(&flow(ip, ip));
            assert_eq!(folded.is_some(), constant);
            let Some(action) = folded else { continue };
            assert_eq!(action.accepts(), allow == listed);
            assert!(action.valid());
            set.third.store(!listed, Ordering::Relaxed);
            set.revision.fetch_add(1, Ordering::Release);
            assert!(!action.valid());
        }
    }
}

#[test]
fn globals_and_narrow_comparisons_have_limits() {
    let global = |raw: Vec<Instruction>| {
        let global = Arc::new(Global {
            words: Arc::new(vec![AtomicU64::new(0)]),
            constant: false,
        });
        Program::check(raw, |_| Some(global.clone())).map(drop)
    };
    let mut wide = restrict_interfaces();
    wide[9].code = 0x61;
    assert_eq!(global(wide), Err(Refused::Access(9)));
    let mut past = restrict_interfaces();
    past[8].value = 1;
    assert_eq!(global(past), Err(Refused::Operation(7)));
    let mut half = restrict_interfaces();
    half[12].code = 0x16;
    assert_eq!(global(half), Err(Refused::Access(12)));
}
