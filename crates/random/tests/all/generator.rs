//! What the pool and the generator promise: streams that differ, keys that
//! are replaced, and bytes that are gone once someone took them.

use std::mem::size_of;

use random::{chacha, Generator, Key, Pool, BATCH};

fn pool(inputs: &[&[u8]]) -> Pool {
    let mut pool = Pool::new();
    inputs.iter().for_each(|input| pool.mix(input));
    pool
}

fn generator(seed: u8, generation: u64) -> Generator {
    let mut generator = Generator::new();
    generator.reseed(Key::new([seed; 32]), generation);
    generator
}

fn take<const N: usize>(generator: &mut Generator) -> [u8; N] {
    let mut bytes = [0; N];
    generator.fill(&mut bytes);
    bytes
}

/// The bytes a value has in memory, as someone who reads the kernel's would
/// see them.
fn memory<T>(value: &T) -> &[u8] {
    // SAFETY: the types looked at have no padding between their arrays.
    unsafe { std::slice::from_raw_parts(std::ptr::from_ref(value).cast(), size_of::<T>()) }
}

fn holds(memory: &[u8], bytes: &[u8]) -> bool {
    memory.windows(bytes.len()).any(|window| window == bytes)
}

#[test]
fn a_seed_depends_on_every_input() {
    let fresh = [0; 32];
    let seed = pool(&[b"one", b"two"]).extract(&fresh);
    assert_eq!(seed, pool(&[b"one", b"two"]).extract(&fresh));
    assert_ne!(seed, pool(&[b"one", b"twp"]).extract(&fresh));
    assert_ne!(seed, pool(&[b"two"]).extract(&fresh));
    assert_ne!(seed, pool(&[b"one", b"two"]).extract(&[1; 32]));
}

#[test]
fn seeds_differ_and_keep_what_came_before() {
    let fresh = [0; 32];
    let (mut a, mut b) = (pool(&[b"secret"]), pool(&[b"another"]));
    let first = a.extract(&fresh);
    assert_ne!(first, a.extract(&fresh));
    b.extract(&fresh);
    b.extract(&fresh);
    // The same input from here on, over different pools.
    a.mix(b"known");
    b.mix(b"known");
    assert_ne!(a.extract(&fresh), b.extract(&fresh));
}

#[test]
fn a_pool_does_not_hold_its_seeds() {
    let mut pool = pool(&[b"secret"]);
    let seed = pool.extract(&[7; 32]);
    assert!(!holds(memory(&pool), &seed));
    assert!(!holds(memory(&pool), &[7; 32]));
}

#[test]
fn an_expansion_is_the_stream_after_the_next_key() {
    let lengths = [
        0,
        1,
        BATCH - 1,
        BATCH,
        BATCH + 1,
        chacha::PASS + BATCH,
        5000,
    ];
    for len in lengths {
        let mut stream = vec![0; (len + 32).next_multiple_of(chacha::PASS)];
        chacha::stream(&[9; 32], 0, &mut stream);
        let mut key = Key::new([9; 32]);
        let mut out = vec![0; len];
        key.expand(&mut out);
        assert_eq!(out, stream[32..32 + len], "{len} bytes");
        assert_eq!(memory(&key), &stream[..32], "the key after {len} bytes");
    }
}

#[test]
fn taken_bytes_and_their_key_are_gone() {
    let mut generator = generator(3, 1);
    let mut stream = [0; chacha::PASS];
    chacha::stream(&[3; 32], 0, &mut stream);

    let taken: [u8; 24] = take(&mut generator);
    assert_eq!(taken, stream[32..56]);
    let left = memory(&generator);
    assert!(!holds(left, &[3; 32]));
    assert!(!holds(left, &taken[..8]) && !holds(left, &taken[16..]));
    // What no one has taken yet is there.
    assert!(holds(left, &stream[56..]));
}

#[test]
fn requests_do_not_repeat() {
    let mut one = generator(3, 1);
    let mut many = generator(3, 1);
    let whole: [u8; 2000] = take(&mut one);
    let mut pieces = Vec::new();
    while pieces.len() < whole.len() {
        let mut piece = vec![0; (pieces.len() % 97 + 1).min(whole.len() - pieces.len())];
        many.fill(&mut piece);
        pieces.extend(piece);
    }
    assert_eq!(whole[..], pieces[..]);
    let words: std::collections::HashSet<&[u8]> = whole.chunks(16).collect();
    assert_eq!(words.len(), 2000 / 16);
}

/// Two CPUs seeded one after the other from the same key, as the kernel
/// seeds them.
#[test]
fn two_cpus_have_streams_of_their_own() {
    let mut base = Key::new([5; 32]);
    let (mut a, mut b) = (Generator::new(), Generator::new());
    a.reseed(base.derive(), 1);
    b.reseed(base.derive(), 1);
    assert_ne!(take::<64>(&mut a), take::<64>(&mut b));
}

#[test]
fn a_new_seed_drops_the_old_batch() {
    let mut generator = generator(3, 1);
    take::<16>(&mut generator);
    let mut stream = [0; chacha::PASS];
    chacha::stream(&[3; 32], 0, &mut stream);
    generator.reseed(Key::new([4; 32]), 2);
    assert_eq!(generator.generation(), 2);
    assert!(!holds(memory(&generator), &stream[48..80]));
    assert_eq!(
        take::<40>(&mut generator),
        take::<40>(&mut self::generator(4, 2))
    );
}

#[test]
fn a_derived_key_leaves_the_batch() {
    let mut generator = generator(3, 1);
    let mut derived = generator.derive();
    let mut out = [0; 32];
    assert!(!holds(memory(&generator), memory(&derived)));
    derived.expand(&mut out);
    assert_ne!(out, take::<32>(&mut generator));
}

#[test]
#[should_panic = "without a seed"]
fn an_unseeded_generator_refuses() {
    take::<1>(&mut Generator::new());
}
