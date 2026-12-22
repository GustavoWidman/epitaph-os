//! Random cases that can be repeated.

/// The environment may ask for another number of cases or another first seed.
const CASES: &str = "BPF_TEST_CASES";
const SEED: &str = "BPF_TEST_SEED";

pub struct Random(u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, end: u64) -> u64 {
        (self.next() >> 8) % end
    }
}

/// Tells how to repeat a case if it panics, wherever it does.
struct Case(u64);

impl Drop for Case {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("to repeat this case: {CASES}=1 {SEED}={}", self.0);
        }
    }
}

/// Tries `one` as many times as the environment says, or else `count` times.
/// Gives the number of cases.
pub fn each(count: u64, mut one: impl FnMut(&mut Random)) -> u64 {
    let asked = |name| Some(std::env::var(name).ok()?.parse().expect(name));
    let count = asked(CASES).unwrap_or(count);
    let mut random = Random(asked(SEED).unwrap_or(0x9e37_79b9_7f4a_7c15));
    for _ in 0..count {
        let _case = Case(random.0);
        one(&mut random);
        random.next();
    }
    count
}
