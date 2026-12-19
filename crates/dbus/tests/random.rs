//! Seeded random and mutation tests for the D-Bus wire parser, signature
//! checker, value codec and EXTERNAL authentication state machines.
//!
//! Set `EPITAPH_DBUS_CASES` to raise the per-test case count for longer runs,
//! and `EPITAPH_DBUS_SEED` to replay a single failing seed.

use dbus::auth::{Client, External, Server, Status};
use dbus::field;
use dbus::{
    ByteOrder, Error, Header, Limits, Message, Reader, Signature, Value, Writer, MAX_ARRAY,
    MAX_MESSAGE,
};

const DEFAULT_CASES: u64 = 4_000;

fn seeds(default_cases: u64) -> std::ops::Range<u64> {
    if let Ok(seed) = std::env::var("EPITAPH_DBUS_SEED") {
        if let Ok(seed) = seed.parse::<u64>() {
            let count = std::env::var("EPITAPH_DBUS_CASES")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1)
                .max(1);
            return seed..seed.saturating_add(count);
        }
    }
    let count = std::env::var("EPITAPH_DBUS_CASES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default_cases)
        .max(1);
    0..count
}

/// Print the test name and seed if a case unwinds with a panic, including
/// panics inside the code under test.
struct SeedGuard {
    test: &'static str,
    seed: u64,
}

impl SeedGuard {
    fn new(test: &'static str, seed: u64) -> Self {
        Self { test, seed }
    }
}

impl Drop for SeedGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "FAILURE in {} (replay with EPITAPH_DBUS_SEED={})",
                self.test, self.seed
            );
        }
    }
}

/// Deterministic xorshift64* generator seeded per test case.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        let state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut rng = Self(if state == 0 { 1 } else { state });
        // Warm up so consecutive small seeds diverge immediately.
        let _ = rng.next_u64();
        let _ = rng.next_u64();
        rng
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    fn u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next_u64() % limit as u64) as usize
    }

    fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }

    fn bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.u8()).collect()
    }

    fn bytes_range(&mut self, lo: usize, hi: usize) -> Vec<u8> {
        let len = self.range(lo, hi);
        self.bytes(len)
    }
}

/// Compare values with bit-exact equality for floating-point NaNs so
/// wire round-trips can verify every parsed value without skipping doubles.
fn same_value(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Byte(x), Value::Byte(y)) => x == y,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::I16(x), Value::I16(y)) => x == y,
        (Value::U16(x), Value::U16(y)) => x == y,
        (Value::I32(x), Value::I32(y)) => x == y,
        (Value::U32(x), Value::U32(y)) => x == y,
        (Value::I64(x), Value::I64(y)) => x == y,
        (Value::U64(x), Value::U64(y)) => x == y,
        (Value::Double(x), Value::Double(y)) => x.to_bits() == y.to_bits(),
        (Value::UnixFd(x), Value::UnixFd(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::ObjectPath(x), Value::ObjectPath(y)) => x == y,
        (Value::Signature(x), Value::Signature(y)) => x == y,
        (Value::Bytes(x), Value::Bytes(y)) => x == y,
        (Value::Array(ta, va), Value::Array(tb, vb)) => ta == tb && same_values(va, vb),
        (Value::Struct(va), Value::Struct(vb)) => same_values(va, vb),
        (Value::DictEntry(pa), Value::DictEntry(pb)) => {
            same_value(&pa.0, &pb.0) && same_value(&pa.1, &pb.1)
        }
        (Value::Variant(va), Value::Variant(vb)) => same_value(va, vb),
        _ => false,
    }
}

fn same_values(a: &[Value], b: &[Value]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same_value(x, y))
}

fn same_message(a: &Message, b: &Message) -> bool {
    a.header.order == b.header.order
        && a.header.kind == b.header.kind
        && a.header.flags == b.header.flags
        && a.header.serial == b.header.serial
        && a.header.header_len == b.header.header_len
        && a.header.message_len == b.header.message_len
        && a.header.fields.len() == b.header.fields.len()
        && a.header
            .fields
            .iter()
            .zip(&b.header.fields)
            .all(|((ca, va), (cb, vb))| ca == cb && same_value(va, vb))
        && same_values(&a.body, &b.body)
}

fn put_u32(order: ByteOrder, dst: &mut [u8], value: u32) {
    let bytes = match order {
        ByteOrder::Little => value.to_le_bytes(),
        ByteOrder::Big => value.to_be_bytes(),
    };
    dst.copy_from_slice(&bytes);
}

fn random_limits(rng: &mut Rng) -> Limits {
    const TABLE: &[Limits] = &[
        Limits {
            max_message: 0,
            max_fds: 0,
        },
        Limits {
            max_message: 16,
            max_fds: 0,
        },
        Limits {
            max_message: 64,
            max_fds: 1,
        },
        Limits {
            max_message: 512,
            max_fds: 4,
        },
        Limits {
            max_message: 64 * 1024,
            max_fds: 64,
        },
        Limits {
            max_message: MAX_MESSAGE,
            max_fds: 64,
        },
        Limits {
            max_message: usize::MAX,
            max_fds: u32::MAX,
        },
    ];
    if rng.one_in(4) {
        Limits {
            max_message: rng.below(4096),
            max_fds: rng.u32() % 16,
        }
    } else {
        *rng.pick(TABLE)
    }
}

fn check_lengths_and_parse(seed: u64, bytes: &[u8], limits: Limits) {
    let lengths = Header::lengths(bytes, limits);
    if let Ok((header_len, message_len)) = lengths {
        assert!(
            header_len >= 16 && header_len.is_multiple_of(8),
            "seed {seed}: bad header_len {header_len}"
        );
        assert!(
            message_len >= header_len,
            "seed {seed}: message_len {message_len} < header_len {header_len}"
        );
        assert!(
            message_len <= limits.max_message.min(MAX_MESSAGE),
            "seed {seed}: message_len {message_len} exceeded limit"
        );
    }

    let _ = Header::parse(bytes, limits);

    if let Ok(message) = Message::parse(bytes, limits) {
        assert_eq!(
            lengths,
            Ok((message.header.header_len, message.header.message_len)),
            "seed {seed}: Header::lengths disagreed with Message::parse"
        );
        assert_eq!(
            message.header.message_len,
            bytes.len(),
            "seed {seed}: parsed frame length != input length"
        );
        let encoded = message.encode(limits).unwrap_or_else(|err| {
            panic!("seed {seed}: parsed message failed to re-encode: {err:?}")
        });
        let reparsed = Message::parse(&encoded, limits).unwrap_or_else(|err| {
            panic!("seed {seed}: re-encoded message failed to re-parse: {err:?}")
        });
        assert!(
            same_message(&message, &reparsed),
            "seed {seed}: round-trip mismatch\nbefore: {message:?}\nafter:  {reparsed:?}"
        );
    }
}

#[test]
fn random_bytes_header_and_message() {
    for seed in seeds(DEFAULT_CASES) {
        let _guard = SeedGuard::new("random_bytes_header_and_message", seed);
        let mut rng = Rng::new(seed ^ 0x1111_2222_3333_4444);

        // 1. Purely random bytes of varying lengths under small and large limits.
        let len = match rng.below(5) {
            0 => rng.below(20),
            1 => rng.range(16, 128),
            2 => rng.range(128, 1024),
            3 => rng.range(0, 64),
            _ => rng.range(16, 256),
        };
        let raw = rng.bytes(len);
        for limits in [
            Limits {
                max_message: 32,
                max_fds: 0,
            },
            Limits {
                max_message: 64 * 1024,
                max_fds: 16,
            },
            Limits {
                max_message: usize::MAX,
                max_fds: u32::MAX,
            },
        ] {
            check_lengths_and_parse(seed, &raw, limits);
        }

        // 2. Header-shaped random bytes in both byte orders so parsing
        // regularly reaches header fields, padding and body decoding.
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let mut framed = rng.bytes_range(16, 256);
            framed[0] = match order {
                ByteOrder::Little => b'l',
                ByteOrder::Big => b'B',
            };
            if !rng.one_in(8) {
                framed[1] = (rng.u8() % 6).max(1);
                framed[3] = 1;
            }
            if !rng.one_in(8) {
                let serial = rng.u32().max(1);
                put_u32(order, &mut framed[8..12], serial);
            }
            if rng.bool() {
                let avail = framed.len() - 16;
                let fields_len = rng.below(avail + 1);
                let padded = fields_len.next_multiple_of(8);
                let body_len = avail.saturating_sub(padded);
                put_u32(order, &mut framed[4..8], body_len as u32);
                put_u32(order, &mut framed[12..16], fields_len as u32);
                // Sometimes zero header alignment padding to reach the body.
                if rng.bool() && 16 + padded <= framed.len() {
                    framed[16 + fields_len..16 + padded].fill(0);
                }
            }
            let limits = random_limits(&mut rng);
            check_lengths_and_parse(seed, &framed, limits);
        }
    }
}

fn golden_frames() -> Vec<Vec<u8>> {
    const RAW: &[&[u8]] = &[
        include_bytes!("fixtures/hello.bin"),
        include_bytes!("fixtures/start-unit.bin"),
        include_bytes!("fixtures/start-unit-reply.bin"),
        include_bytes!("fixtures/start-transient-unit.bin"),
        include_bytes!("fixtures/job-removed.bin"),
        include_bytes!("fixtures/get-all-reply.bin"),
    ];
    let mut frames = Vec::with_capacity(RAW.len() * 2 + 2);
    for &bytes in RAW {
        frames.push(bytes.to_vec());
        let mut big = Message::parse(bytes, Limits::default()).expect("valid golden fixture");
        big.header.order = ByteOrder::Big;
        frames.push(big.encode(Limits::default()).expect("big-endian fixture"));
    }
    // Add deep-nesting frames (both byte orders) right at the variant depth
    // boundary so mutations exercise the nesting checks as well.
    let mut deep = Value::Array("a(y)".into(), vec![]);
    for _ in 0..30 {
        deep = Value::Variant(Box::new(deep));
    }
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let mut msg = Message::method_call(7, "/deep", "Check")
            .unix_fds(2)
            .body(vec![deep.clone(), Value::UnixFd(1)]);
        msg.header.order = order;
        let limits = Limits {
            max_message: MAX_MESSAGE,
            max_fds: 4,
        };
        frames.push(msg.encode(limits).expect("deep fixture"));
    }
    frames
}

fn order_of(bytes: &[u8]) -> ByteOrder {
    if bytes.first() == Some(&b'B') {
        ByteOrder::Big
    } else {
        ByteOrder::Little
    }
}

fn random_edge_u32(rng: &mut Rng, len: usize) -> u32 {
    let edges = [
        0u32,
        1,
        7,
        8,
        16,
        len as u32,
        len.saturating_sub(1) as u32,
        len.saturating_add(1) as u32,
        MAX_ARRAY as u32,
        MAX_ARRAY as u32 + 1,
        MAX_MESSAGE as u32,
        MAX_MESSAGE as u32 + 1,
        u32::MAX - 16,
        u32::MAX - 1,
        u32::MAX,
    ];
    if rng.bool() {
        *rng.pick(&edges)
    } else {
        rng.u32()
    }
}

fn random_hostile_signature(rng: &mut Rng) -> Vec<u8> {
    match rng.below(7) {
        0 => vec![b'a'; rng.range(1, 70)],
        1 => {
            let n = rng.range(1, 40);
            let mut s = vec![b'('; n];
            s.push(b'y');
            s.extend(std::iter::repeat_n(b')', n));
            s
        }
        2 => {
            let n = rng.range(1, 40);
            let mut s = Vec::new();
            for _ in 0..n {
                s.extend_from_slice(b"a{s");
            }
            s.push(b'v');
            s.extend(std::iter::repeat_n(b'}', n));
            s
        }
        3 => vec![b'v'; rng.range(1, 70)],
        4 => b"a{vs}".to_vec(),
        5 => Vec::new(),
        _ => {
            let alphabet = b"ybnqiuxtdhsogva(){}re*\0";
            let len = rng.range(0, 260);
            (0..len).map(|_| *rng.pick(alphabet)).collect()
        }
    }
}

fn mutate_frame(rng: &mut Rng, frames: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = rng.pick(frames).clone();
    let ops = rng.range(1, 4);
    for _ in 0..ops {
        if bytes.is_empty() {
            bytes = rng.bytes_range(1, 32);
            continue;
        }
        match rng.below(8) {
            // Flip random bits.
            0 => {
                for _ in 0..rng.range(1, 8) {
                    let pos = rng.below(bytes.len());
                    bytes[pos] ^= 1u8 << rng.below(8);
                }
            }
            // Truncate or delete a slice.
            1 => {
                if rng.bool() {
                    let new_len = rng.below(bytes.len());
                    bytes.truncate(new_len);
                } else {
                    let start = rng.below(bytes.len());
                    let end = rng.range(start, bytes.len());
                    bytes.drain(start..end);
                }
            }
            // Change header or internal lengths.
            2 => {
                let order = order_of(&bytes);
                let val = random_edge_u32(rng, bytes.len());
                if bytes.len() >= 16 && rng.bool() {
                    let off = if rng.bool() { 4 } else { 12 };
                    put_u32(order, &mut bytes[off..off + 4], val);
                } else if bytes.len() >= 4 {
                    let off = (rng.below(bytes.len() - 3)) & !3;
                    if off + 4 <= bytes.len() {
                        put_u32(order, &mut bytes[off..off + 4], val);
                    }
                }
            }
            // Mutate signatures and nesting depth.
            3 => {
                let sig = random_hostile_signature(rng);
                let sig_len = sig.len().min(255);
                if rng.bool() {
                    // Build a wire-level nested variant chain or replace a
                    // signature field payload inside the message.
                    if let Ok(mut parsed) = Message::parse(
                        &bytes,
                        Limits {
                            max_message: MAX_MESSAGE,
                            max_fds: 64,
                        },
                    ) {
                        if rng.bool() {
                            // Rebuild with deep variants directly in the wire body.
                            let depth = rng.range(1, 72);
                            let mut body = Vec::new();
                            for _ in 0..depth {
                                body.extend_from_slice(b"\x01v\0");
                            }
                            body.extend_from_slice(b"\x01y\0\x2a");
                            parsed.body.clear();
                            parsed.header.fields.retain(|(c, _)| *c != field::SIGNATURE);
                            parsed.header.fields.push((
                                field::SIGNATURE,
                                Value::Signature(Signature::new("v").unwrap()),
                            ));
                            // Patch raw bytes directly after header.
                            if let Ok(mut base) = parsed.encode(Limits {
                                max_message: MAX_MESSAGE,
                                max_fds: 64,
                            }) {
                                let order = parsed.header.order;
                                put_u32(order, &mut base[4..8], body.len() as u32);
                                base.extend_from_slice(&body);
                                bytes = base;
                            }
                        } else {
                            // Overwrite the signature bytes inside an encoded header.
                            let mut patched = vec![sig_len as u8];
                            patched.extend_from_slice(&sig[..sig_len]);
                            patched.push(0);
                            let pos = rng.below(bytes.len());
                            let end = (pos + patched.len()).min(bytes.len());
                            let take = end - pos;
                            bytes[pos..end].copy_from_slice(&patched[..take]);
                        }
                    } else {
                        let pos = rng.below(bytes.len());
                        let mut patched = vec![sig_len as u8];
                        patched.extend_from_slice(&sig[..sig_len]);
                        patched.push(0);
                        bytes.splice(pos..pos, patched);
                    }
                } else {
                    // Insert raw signature bytes at a random offset.
                    let pos = rng.below(bytes.len());
                    bytes.splice(pos..pos, sig.into_iter().take(64));
                }
            }
            // Splice with another golden fixture.
            4 => {
                let other = rng.pick(frames);
                if rng.bool() && bytes.len() >= 16 && other.len() >= 16 {
                    // Graft header of one fixture onto body of another.
                    let limits = Limits {
                        max_message: MAX_MESSAGE,
                        max_fds: 64,
                    };
                    if let (Ok((h1, _)), Ok((h2, _))) = (
                        Header::lengths(&bytes, limits),
                        Header::lengths(other, limits),
                    ) {
                        if h1 <= bytes.len() && h2 <= other.len() {
                            let body = &other[h2..];
                            bytes.truncate(h1);
                            bytes.extend_from_slice(body);
                            if rng.bool() {
                                let order = order_of(&bytes);
                                put_u32(order, &mut bytes[4..8], body.len() as u32);
                            }
                        }
                    }
                } else {
                    let cut_a = rng.below(bytes.len());
                    let cut_b = rng.below(other.len());
                    bytes.truncate(cut_a);
                    bytes.extend_from_slice(&other[cut_b..]);
                }
            }
            // Flip endianness marker without re-encoding.
            5 => {
                bytes[0] = if bytes[0] == b'l' { b'B' } else { b'l' };
            }
            // Append or insert random bytes.
            6 => {
                let extra = rng.bytes_range(1, 32);
                if rng.bool() {
                    bytes.extend_from_slice(&extra);
                } else {
                    let pos = rng.below(bytes.len());
                    bytes.splice(pos..pos, extra);
                }
            }
            // Overwrite a contiguous span with zeros or 0xff.
            _ => {
                let start = rng.below(bytes.len());
                let span = rng.range(1, 16).min(bytes.len() - start);
                let fill = if rng.bool() { 0 } else { 0xff };
                bytes[start..start + span].fill(fill);
            }
        }
    }
    bytes
}

#[test]
fn mutated_golden_fixtures() {
    let frames = golden_frames();
    for seed in seeds(DEFAULT_CASES) {
        let _guard = SeedGuard::new("mutated_golden_fixtures", seed);
        let mut rng = Rng::new(seed ^ 0x5555_6666_7777_8888);
        let mutated = mutate_frame(&mut rng, &frames);
        let limits = random_limits(&mut rng);
        check_lengths_and_parse(seed, &mutated, limits);
    }
}

// --- Signatures and values ---

#[derive(Clone, Copy)]
struct DepthBudget {
    arrays: u8,
    structs: u8,
    total: u8,
}

impl DepthBudget {
    fn new() -> Self {
        Self {
            arrays: 0,
            structs: 0,
            total: 0,
        }
    }

    fn enter_array(self) -> Option<Self> {
        if self.arrays >= 32 || self.total >= 64 {
            return None;
        }
        Some(Self {
            arrays: self.arrays + 1,
            structs: self.structs,
            total: self.total + 1,
        })
    }

    fn enter_struct(self) -> Option<Self> {
        if self.structs >= 32 || self.total >= 64 {
            return None;
        }
        Some(Self {
            arrays: self.arrays,
            structs: self.structs + 1,
            total: self.total + 1,
        })
    }

    fn enter_variant(self) -> Option<Self> {
        if self.total >= 64 {
            return None;
        }
        Some(Self {
            arrays: self.arrays,
            structs: self.structs,
            total: self.total + 1,
        })
    }
}

const BASIC_TYPES: &[u8] = b"ybnqiuxtdhsog";

fn gen_single_type(rng: &mut Rng, depth: DepthBudget, max_len: usize) -> String {
    if max_len == 0 {
        return String::new();
    }
    let can_container = max_len >= 2 && depth.total < 6;
    if !can_container || rng.below(3) != 0 {
        if rng.one_in(8) && depth.enter_variant().is_some() {
            return "v".to_string();
        }
        return (*rng.pick(BASIC_TYPES) as char).to_string();
    }
    match rng.below(4) {
        0 if max_len >= 2 => {
            // Array of element type (or dict entry).
            if let Some(d_arr) = depth.enter_array() {
                if max_len >= 5 && rng.one_in(3) {
                    if let Some(d_dict) = d_arr.enter_struct() {
                        let k = *rng.pick(BASIC_TYPES) as char;
                        let v = gen_single_type(rng, d_dict, max_len - 4);
                        if !v.is_empty() {
                            return format!("a{{{k}{v}}}");
                        }
                    }
                }
                let elem = gen_single_type(rng, d_arr, max_len - 1);
                if !elem.is_empty() {
                    return format!("a{elem}");
                }
            }
            (*rng.pick(BASIC_TYPES) as char).to_string()
        }
        1 if max_len >= 3 => {
            // Struct with 1..=4 fields.
            if let Some(d_st) = depth.enter_struct() {
                let fields = rng.range(1, 4);
                let mut inner = String::new();
                let budget = max_len - 2;
                for _ in 0..fields {
                    if inner.len() >= budget {
                        break;
                    }
                    let part = gen_single_type(rng, d_st, budget - inner.len());
                    if part.is_empty() {
                        break;
                    }
                    inner.push_str(&part);
                }
                if !inner.is_empty() {
                    return format!("({inner})");
                }
            }
            (*rng.pick(BASIC_TYPES) as char).to_string()
        }
        2 if depth.enter_variant().is_some() => "v".to_string(),
        _ => (*rng.pick(BASIC_TYPES) as char).to_string(),
    }
}

fn gen_valid_signature(rng: &mut Rng) -> Signature {
    let count = rng.range(0, 6);
    let mut s = String::new();
    for _ in 0..count {
        if s.len() >= 255 {
            break;
        }
        let max_len = (255 - s.len()).min(48);
        let part = gen_single_type(rng, DepthBudget::new(), max_len);
        if s.len() + part.len() <= 255 {
            s.push_str(&part);
        }
    }
    Signature::new(&s)
        .unwrap_or_else(|e| panic!("generator produced invalid signature {s:?}: {e:?}"))
}

fn split_complete(types: &str) -> (&str, &str) {
    let bytes = types.as_bytes();
    let end = match bytes[0] {
        b'a' => 1 + split_complete(&types[1..]).0.len(),
        b'(' => {
            let mut pos = 1;
            while bytes[pos] != b')' {
                pos += split_complete(&types[pos..]).0.len();
            }
            pos + 1
        }
        b'{' => {
            let mut pos = 1;
            pos += split_complete(&types[pos..]).0.len();
            pos += split_complete(&types[pos..]).0.len();
            pos + 1
        }
        _ => 1,
    };
    types.split_at(end)
}

fn gen_string(rng: &mut Rng, max_len: usize) -> String {
    let pool = [
        'a', 'Z', '0', '_', '/', '.', '-', ' ', '\n', '\t', '%', '$', '\\', '"', '\'', 'é', '€',
        '🦀',
    ];
    let len = rng.below(max_len + 1);
    (0..len).map(|_| *rng.pick(&pool)).collect()
}

fn gen_object_path(rng: &mut Rng) -> String {
    if rng.one_in(4) {
        return "/".to_string();
    }
    let segs = rng.range(1, 5);
    let alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
    let mut path = String::new();
    for _ in 0..segs {
        path.push('/');
        let len = rng.range(1, 8);
        for _ in 0..len {
            path.push(*rng.pick(alphabet) as char);
        }
    }
    path
}

fn gen_value(rng: &mut Rng, ty: &str, depth: DepthBudget, max_fds: u32) -> Value {
    match ty.as_bytes()[0] {
        b'y' => Value::Byte(rng.u8()),
        b'b' => Value::Bool(rng.bool()),
        b'n' => Value::I16(match rng.below(6) {
            0 => i16::MIN,
            1 => i16::MAX,
            2 => 0,
            _ => rng.u32() as i16,
        }),
        b'q' => Value::U16(match rng.below(5) {
            0 => 0,
            1 => u16::MAX,
            _ => rng.u32() as u16,
        }),
        b'i' => Value::I32(match rng.below(6) {
            0 => i32::MIN,
            1 => i32::MAX,
            2 => 0,
            _ => rng.u32() as i32,
        }),
        b'u' => Value::U32(match rng.below(5) {
            0 => 0,
            1 => u32::MAX,
            _ => rng.u32(),
        }),
        b'x' => Value::I64(match rng.below(6) {
            0 => i64::MIN,
            1 => i64::MAX,
            2 => 0,
            _ => rng.next_u64() as i64,
        }),
        b't' => Value::U64(match rng.below(5) {
            0 => 0,
            1 => u64::MAX,
            _ => rng.next_u64(),
        }),
        b'd' => Value::Double(match rng.below(8) {
            0 => 0.0,
            1 => -0.0,
            2 => f64::INFINITY,
            3 => f64::NEG_INFINITY,
            4 => f64::NAN,
            5 => f64::from_bits(0x7ff8_0000_0000_0123),
            _ => f64::from_bits(rng.next_u64()),
        }),
        b'h' => Value::UnixFd(if max_fds == 0 { 0 } else { rng.u32() % max_fds }),
        b's' => Value::String(gen_string(rng, 24)),
        b'o' => Value::ObjectPath(gen_object_path(rng)),
        b'g' => Value::Signature(gen_valid_signature(rng)),
        b'v' => {
            let next = depth.enter_variant().expect("depth checked");
            // Ensure inner type fits remaining depth (e.g. a basic type if near limit).
            let inner_ty = if next.total >= 8 || next.arrays >= 31 || next.structs >= 31 {
                (*rng.pick(BASIC_TYPES) as char).to_string()
            } else {
                gen_single_type(rng, next, 32)
            };
            Value::Variant(Box::new(gen_value(rng, &inner_ty, next, max_fds)))
        }
        b'a' => {
            let elem = &ty[1..];
            let next = depth.enter_array().expect("depth checked");
            if elem == "y" {
                let len = rng.below(24);
                return Value::Bytes(rng.bytes(len));
            }
            let max_items = if next.total > 4 { 2 } else { 4 };
            let count = rng.below(max_items);
            let items = (0..count)
                .map(|_| gen_value(rng, elem, next, max_fds))
                .collect();
            Value::Array(elem.to_string(), items)
        }
        b'(' => {
            let next = depth.enter_struct().expect("depth checked");
            let mut rest = &ty[1..ty.len() - 1];
            let mut fields = Vec::new();
            while !rest.is_empty() {
                let (part, tail) = split_complete(rest);
                fields.push(gen_value(rng, part, next, max_fds));
                rest = tail;
            }
            Value::Struct(fields)
        }
        b'{' => {
            let next = depth.enter_struct().expect("depth checked");
            let inner = &ty[1..ty.len() - 1];
            let (k, v) = split_complete(inner);
            Value::DictEntry(Box::new((
                gen_value(rng, k, next, max_fds),
                gen_value(rng, v, next, max_fds),
            )))
        }
        other => unreachable!("unexpected type code {other}"),
    }
}

fn gen_values_for_signature(rng: &mut Rng, sig: &Signature, max_fds: u32) -> Vec<Value> {
    let mut rest = sig.as_str();
    let mut values = Vec::new();
    while !rest.is_empty() {
        let (part, tail) = split_complete(rest);
        values.push(gen_value(rng, part, DepthBudget::new(), max_fds));
        rest = tail;
    }
    values
}

fn roundtrip_signature_and_values(seed: u64, rng: &mut Rng, sig: &Signature) {
    let max_fds = 8;
    let values = gen_values_for_signature(rng, sig, max_fds);
    assert_eq!(
        Signature::of(&values),
        Ok(sig.clone()),
        "seed {seed}: Signature::of mismatch for {sig:?}"
    );
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let bytes = Writer::new(order)
            .with_fds(max_fds)
            .write(&values)
            .unwrap_or_else(|e| panic!("seed {seed}: write failed for {sig:?}: {e:?}"));
        let decoded = Reader::new(order, &bytes)
            .with_fds(max_fds)
            .read(sig)
            .unwrap_or_else(|e| panic!("seed {seed}: read failed for {sig:?}: {e:?}"));
        assert!(
            same_values(&values, &decoded),
            "seed {seed}: value round-trip mismatch ({order:?}) for {sig:?}"
        );
        // Sample a truncation and a trailing-byte violation.
        if !bytes.is_empty() {
            let cut = rng.below(bytes.len());
            assert!(
                Reader::new(order, &bytes[..cut])
                    .with_fds(max_fds)
                    .read(sig)
                    .is_err(),
                "seed {seed}: truncated payload unexpectedly parsed for {sig:?}"
            );
        }
        let mut with_extra = bytes;
        with_extra.push(rng.u8());
        assert_eq!(
            Reader::new(order, &with_extra).with_fds(max_fds).read(sig),
            Err(Error::TrailingBytes),
            "seed {seed}: trailing byte not rejected for {sig:?}"
        );
    }
}

#[test]
fn random_signatures_and_values() {
    let alphabet = [
        'y', 'b', 'n', 'q', 'i', 'u', 'x', 't', 'd', 'h', 's', 'o', 'g', 'v', 'a', '(', ')', '{',
        '}', 'r', 'e', '*', '\0', 'é',
    ];
    for seed in seeds(DEFAULT_CASES) {
        let _guard = SeedGuard::new("random_signatures_and_values", seed);
        let mut rng = Rng::new(seed ^ 0xaaaa_bbbb_cccc_dddd);

        // 1. Random signature strings (both alphabet-biased and arbitrary UTF-8).
        let candidate = match rng.below(4) {
            0 => {
                let len = rng.below(270);
                (0..len).map(|_| *rng.pick(&alphabet)).collect::<String>()
            }
            1 => {
                let raw = rng.bytes_range(0, 269);
                String::from_utf8_lossy(&raw).into_owned()
            }
            2 => String::from_utf8_lossy(&random_hostile_signature(&mut rng)).into_owned(),
            _ => {
                // Mutate a valid signature.
                let mut s = gen_valid_signature(&mut rng).as_str().as_bytes().to_vec();
                if !s.is_empty() {
                    let pos = rng.below(s.len());
                    s[pos] = *rng.pick(b"ybnqiuxtdhsogva(){}re*\0");
                }
                String::from_utf8_lossy(&s).into_owned()
            }
        };
        match Signature::new(&candidate) {
            Ok(sig) => {
                assert_eq!(sig.as_str(), candidate, "seed {seed}");
                assert!(sig.as_str().len() <= 255, "seed {seed}");
                // Round-trip values for every randomly discovered valid signature
                // whose container depth is small enough to stay fast.
                if sig.as_str().len() <= 64 {
                    roundtrip_signature_and_values(seed, &mut rng, &sig);
                }
            }
            Err(Error::Signature | Error::SignatureLength | Error::Depth) => {}
            Err(other) => panic!("seed {seed}: unexpected Signature::new error {other:?}"),
        }

        // 2. Valid random signatures and values round-tripped in both byte orders.
        let sig = gen_valid_signature(&mut rng);
        roundtrip_signature_and_values(seed, &mut rng, &sig);

        // 3. Random raw bytes fed to Reader with a valid signature in both byte orders.
        let garbage = rng.bytes_range(0, 127);
        let fds = rng.u32() % 8;
        for order in [ByteOrder::Little, ByteOrder::Big] {
            if let Ok(decoded) = Reader::new(order, &garbage).with_fds(fds).read(&sig) {
                let reencoded = Writer::new(order)
                    .with_fds(fds)
                    .write(&decoded)
                    .unwrap_or_else(|e| {
                        panic!("seed {seed}: Reader output failed Writer::write: {e:?}")
                    });
                let reread = Reader::new(order, &reencoded)
                    .with_fds(fds)
                    .read(&sig)
                    .unwrap_or_else(|e| {
                        panic!("seed {seed}: re-encoded Reader output failed: {e:?}")
                    });
                assert!(
                    same_values(&decoded, &reread),
                    "seed {seed}: Reader->Writer->Reader mismatch"
                );
            }
        }
    }
}

// --- EXTERNAL authentication ---

fn uid_hex(uid: u32) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut out = String::new();
    for b in uid.to_string().as_bytes() {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

/// Independently validate that a transcript which made `Server` reach `Ready`
/// only authenticated using `peer_uid` (either explicitly in hex or via an
/// empty `DATA` reply to the `EXTERNAL` challenge, which uses socket credentials).
fn verify_ready_transcript(seed: u64, peer_uid: u32, allow_fds: bool, unix_fd: bool, bytes: &[u8]) {
    assert!(
        !unix_fd || allow_fds,
        "seed {seed}: negotiated unix_fd while allow_fds=false"
    );
    assert_eq!(
        bytes.first(),
        Some(&0),
        "seed {seed}: Ready without leading NUL byte"
    );
    let body = std::str::from_utf8(&bytes[1..])
        .unwrap_or_else(|_| panic!("seed {seed}: non-UTF-8 bytes in Ready transcript"));
    assert!(
        body.ends_with("\r\n"),
        "seed {seed}: Ready transcript did not end with CRLF"
    );
    let lines: Vec<&str> = body[..body.len() - 2].split("\r\n").collect();
    assert_eq!(
        lines.last(),
        Some(&"BEGIN"),
        "seed {seed}: Ready transcript did not end with BEGIN: {lines:?}"
    );

    let expected_hex = uid_hex(peer_uid);
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Phase {
        Auth,
        Challenge,
        Accepted,
    }
    let mut phase = Phase::Auth;
    let mut saw_matching_auth = false;

    for &line in &lines[..lines.len() - 1] {
        let (cmd, arg) = line
            .split_once(' ')
            .map_or((line, ""), |(c, a)| (c, a.trim_start_matches(' ')));
        match (phase, cmd, arg) {
            (Phase::Auth, "AUTH", mech) => {
                let (name, id) = mech
                    .split_once(' ')
                    .map_or((mech, ""), |(c, a)| (c, a.trim_start_matches(' ')));
                if name == "EXTERNAL" && id.is_empty() {
                    phase = Phase::Challenge;
                } else if name == "EXTERNAL" && id == expected_hex {
                    phase = Phase::Accepted;
                    saw_matching_auth = true;
                } else {
                    phase = Phase::Auth;
                }
            }
            (Phase::Challenge, "DATA", id) => {
                if id.is_empty() || id == expected_hex {
                    phase = Phase::Accepted;
                    saw_matching_auth = true;
                } else {
                    phase = Phase::Auth;
                }
            }
            (Phase::Challenge | Phase::Accepted, "CANCEL", "") | (_, "ERROR", _) => {
                phase = Phase::Auth;
                saw_matching_auth = false;
            }
            _ => {}
        }
    }
    assert!(
        phase == Phase::Accepted && saw_matching_auth,
        "seed {seed}: Server reached Ready for peer_uid={peer_uid} without matching identity: {lines:?}"
    );
}

fn feed_server_chunked(
    seed: u64,
    rng: &mut Rng,
    peer_uid: u32,
    allow_fds: bool,
    stream: &[u8],
) -> Option<(bool, usize)> {
    let mut server = Server::new(peer_uid, [0x42; 16], allow_fds);
    let mut pos = 0;
    let mut ready = None;
    while pos < stream.len() {
        let chunk_len = if rng.one_in(10) {
            0
        } else {
            rng.range(1, 32).min(stream.len() - pos)
        };
        let chunk = &stream[pos..pos + chunk_len];
        match server.feed(chunk) {
            Ok(step) => {
                assert!(
                    step.consumed <= chunk.len(),
                    "seed {seed}: server consumed {} > chunk {}",
                    step.consumed,
                    chunk.len()
                );
                pos += step.consumed;
                if let Status::Ready { unix_fd } = step.status {
                    verify_ready_transcript(seed, peer_uid, allow_fds, unix_fd, &stream[..pos]);
                    ready = Some((unix_fd, pos));
                    break;
                }
                assert_eq!(
                    step.consumed,
                    chunk.len(),
                    "seed {seed}: server left unconsumed bytes while Pending"
                );
            }
            Err(_) => break,
        }
    }
    ready
}

fn gen_adversarial_auth_stream(rng: &mut Rng, peer_uid: u32) -> Vec<u8> {
    let mut out = Vec::new();
    if !rng.one_in(10) {
        out.push(0);
    }
    let wrong_uid = peer_uid.wrapping_add(1 + (rng.u32() % 100));
    let wrong_hex = uid_hex(wrong_uid);
    let right_hex = uid_hex(peer_uid);
    let commands = [
        "AUTH".to_string(),
        "AUTH EXTERNAL".to_string(),
        "AUTH EXTERNAL ".to_string(),
        format!("AUTH EXTERNAL {wrong_hex}"),
        format!("AUTH EXTERNAL {right_hex}"),
        format!("AUTH EXTERNAL {right_hex} "),
        format!("AUTH EXTERNAL 0{right_hex}"),
        format!("AUTH EXTERNAL {}extra", right_hex),
        "AUTH ANONYMOUS".to_string(),
        "DATA".to_string(),
        "DATA ".to_string(),
        format!("DATA {wrong_hex}"),
        format!("DATA {right_hex}"),
        "NEGOTIATE_UNIX_FD".to_string(),
        "NEGOTIATE_UNIX_FD extra".to_string(),
        "CANCEL".to_string(),
        "ERROR".to_string(),
        "ERROR oops".to_string(),
        "BEGIN".to_string(),
        "BEGIN extra".to_string(),
        "UNKNOWN".to_string(),
    ];
    let lines = rng.range(1, 8);
    for _ in 0..lines {
        out.extend_from_slice(rng.pick(&commands).as_bytes());
        match rng.below(10) {
            0 => out.push(b'\n'),
            1 => out.push(b'\r'),
            2 => out.extend_from_slice(b"\r\r\n"),
            _ => out.extend_from_slice(b"\r\n"),
        }
    }
    if rng.bool() {
        // Trailing binary bytes simulating a pipelined D-Bus frame.
        let trailing = rng.bytes_range(1, 24);
        out.extend_from_slice(&trailing);
    }
    out
}

fn mutate_transcript(rng: &mut Rng, transcripts: &[&[u8]]) -> Vec<u8> {
    let mut bytes = rng.pick(transcripts).to_vec();
    for _ in 0..rng.range(1, 4) {
        if bytes.is_empty() {
            bytes = rng.bytes_range(1, 16);
            continue;
        }
        match rng.below(6) {
            0 => {
                let pos = rng.below(bytes.len());
                bytes[pos] ^= 1u8 << rng.below(8);
            }
            1 => {
                let cut = rng.below(bytes.len());
                bytes.truncate(cut);
            }
            2 => {
                let pos = rng.below(bytes.len());
                let end = rng.range(pos, bytes.len());
                bytes.drain(pos..end);
            }
            3 => {
                let pos = rng.below(bytes.len());
                let ins = rng.bytes_range(1, 12);
                bytes.splice(pos..pos, ins);
            }
            4 => {
                let other = *rng.pick(transcripts);
                let a = rng.below(bytes.len());
                let b = rng.below(other.len());
                bytes.truncate(a);
                bytes.extend_from_slice(&other[b..]);
            }
            _ => {
                // Corrupt an ASCII digit to test mismatched explicit UIDs.
                if let Some(pos) = bytes.iter().position(|b| b.is_ascii_digit()) {
                    bytes[pos] = b'0' + (rng.u8() % 10);
                }
            }
        }
    }
    bytes
}

#[test]
fn random_auth_streams_and_mutated_transcripts() {
    const CLIENT_TRANSCRIPTS: &[&[u8]] = &[
        include_bytes!("fixtures/libdbus-client.bin"),
        include_bytes!("fixtures/sd-bus-client.bin"),
        include_bytes!("fixtures/godbus-client.bin"),
    ];
    const SERVER_TRANSCRIPTS: &[&[u8]] = &[
        include_bytes!("fixtures/libdbus-server.bin"),
        include_bytes!("fixtures/sd-bus-server.bin"),
        include_bytes!("fixtures/godbus-server.bin"),
    ];

    // Oversized incomplete line must fail with AuthLength rather than growing.
    let mut bounded = Server::new(0, [0; 16], true);
    bounded.feed(&[0]).unwrap();
    let chunk = vec![b'A'; 4096];
    let mut saw_limit = false;
    for _ in 0..20 {
        match bounded.feed(&chunk) {
            Ok(_) => {}
            Err(Error::AuthLength) => {
                saw_limit = true;
                break;
            }
            Err(other) => panic!("unexpected error on oversized auth line: {other:?}"),
        }
    }
    assert!(saw_limit, "server did not reject an oversized auth line");

    for seed in seeds(DEFAULT_CASES) {
        let _guard = SeedGuard::new("random_auth_streams_and_mutated_transcripts", seed);
        let mut rng = Rng::new(seed ^ 0xdead_beef_cafe_babe);
        let peer_uid = match rng.below(5) {
            0 => 0,
            1 => 1000,
            2 => u32::MAX,
            _ => rng.u32(),
        };
        let allow_fds = rng.bool();

        // 1. Purely random byte stream fed in random chunk sizes.
        let random_stream = rng.bytes_range(0, 256);
        feed_server_chunked(seed, &mut rng, peer_uid, allow_fds, &random_stream);

        // 2. Adversarial ASCII command stream fed in random chunk sizes.
        let adv = gen_adversarial_auth_stream(&mut rng, peer_uid);
        feed_server_chunked(seed, &mut rng, peer_uid, allow_fds, &adv);

        // 3. Mutations of recorded client transcripts fed in random chunk sizes.
        let mutated = mutate_transcript(&mut rng, CLIENT_TRANSCRIPTS);
        feed_server_chunked(seed, &mut rng, peer_uid, allow_fds, &mutated);

        // 4. Explicit wrong-UID transcripts must never reach Ready.
        let wrong_uid = peer_uid.wrapping_add(1 + (rng.u32() % 1000));
        let wrong_hex = uid_hex(wrong_uid);
        for wrong_stream in [
            format!("\0AUTH EXTERNAL {wrong_hex}\r\nNEGOTIATE_UNIX_FD\r\nBEGIN\r\n"),
            format!("\0AUTH EXTERNAL\r\nDATA {wrong_hex}\r\nBEGIN\r\n"),
        ] {
            let res =
                feed_server_chunked(seed, &mut rng, peer_uid, allow_fds, wrong_stream.as_bytes());
            assert!(
                res.is_none(),
                "seed {seed}: server accepted wrong uid {wrong_uid} for peer_uid {peer_uid}"
            );
        }

        // 5. Client state machine fed random bytes and mutated server transcripts.
        let mode = match rng.below(3) {
            0 => External::Initial(peer_uid),
            1 => External::Peer,
            _ => External::Probe,
        };
        let mut client = Client::new(mode, rng.bool());
        let _ = client.feed(&[]);
        let reply_stream = if rng.bool() {
            mutate_transcript(&mut rng, SERVER_TRANSCRIPTS)
        } else {
            rng.bytes_range(0, 192)
        };
        let mut pos = 0;
        while pos < reply_stream.len() {
            let n = rng.range(1, 24).min(reply_stream.len() - pos);
            match client.feed(&reply_stream[pos..pos + n]) {
                Ok(step) => {
                    assert!(step.consumed <= n, "seed {seed}: client over-consumed");
                    pos += step.consumed;
                    if step.status != Status::Pending {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }
}
