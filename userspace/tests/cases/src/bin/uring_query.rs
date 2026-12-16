//! Ring queries, variable-size submissions and inline timeout arguments.
use cases::raw::{E2BIG, EINVAL, EOPNOTSUPP, EOVERFLOW};
use cases::uring::{register_on, setup, Op, Params, Ring, Sqe};

const MIXED: u32 = 1 << 19;
const QUERY: u32 = 35;
const IMMEDIATE: u32 = 1 << 7;

#[derive(Default)]
#[repr(C)]
struct Query {
    next: u64,
    data: u64,
    op: u32,
    size: u32,
    result: i32,
    reserved: [u32; 3],
}

fn queries() {
    let mut ops = [u64::MAX; 8];
    let mut rings = [0u64; 2];
    let mut last = Query {
        data: rings.as_mut_ptr() as u64,
        op: 2,
        size: 16,
        ..Query::default()
    };
    let mut first = Query {
        next: &raw mut last as u64,
        data: ops.as_mut_ptr() as u64,
        size: 64,
        ..Query::default()
    };
    let ptr = &raw mut first as u64;
    assert_eq!(register_on(-1, QUERY, ptr, 1), Err(EINVAL));
    assert_eq!(register_on(-1, QUERY, ptr, 0), Ok(0));
    assert_eq!((first.result, first.size), (0, 48));
    assert_eq!((last.result, last.size), (0, 16));
    assert!(ops[0] as u32 > Op::PIPE as u32);
    assert_ne!(ops[2] & u64::from(MIXED), 0);
    assert_eq!(ops[6..], [0, 0]);
    assert!(rings[0] > 0 && rings[1].is_power_of_two());
    let ring = Ring::new(8);
    assert_eq!(ops[1], u64::from(ring.params.features));
    first.next = 0;
    first.op = u32::MAX;
    assert_eq!(ring.register(QUERY, ptr, 0), Ok(0));
    assert_eq!((first.result, first.size), (-EOPNOTSUPP, 0));
    first.size = 4097;
    assert_eq!(ring.register(QUERY, &raw mut first as u64, 0), Err(E2BIG));
}

fn main() {
    queries();
    assert_eq!(Ring::create(1, Params::flags(MIXED)).err(), Some(EOVERFLOW));
    assert_eq!(
        Ring::create(4, Params::flags(MIXED | setup::SQE128)).err(),
        Some(EINVAL)
    );
    let mut large = Sqe::new(Op::NOP, 1);
    large.opcode = Op::PIPE as u8 + 1;
    large.op_flags = 1;
    large.len = 42;
    let ordinary = Ring::new(4);
    ordinary.start(&[large]);
    assert_eq!(ordinary.wait().res, -EINVAL);
    let wide = Ring::with(4, setup::SQE128);
    wide.start(&[large]);
    assert_eq!(wide.wait().res, 42);
    let mixed = Ring::with(4, MIXED);
    mixed.start(&[large, Sqe::new(Op::NOP, 2), Sqe::new(Op::NOP, 3)]);
    assert_eq!(mixed.wait().res, 42);
    assert_eq!(mixed.wait().user_data, 3);
    mixed.start(&[large]);
    assert_eq!(mixed.wait().res, -EINVAL);
    let mut timeout = Sqe::new(Op::TIMEOUT, 4);
    timeout.addr = 1_000_000;
    timeout.len = 1;
    timeout.op_flags = IMMEDIATE;
    ordinary.start(&[timeout]);
    assert_eq!(ordinary.wait().res, -62);
    timeout.addr = u64::MAX;
    ordinary.start(&[timeout]);
    assert_eq!(ordinary.wait().res, -EINVAL);
}
