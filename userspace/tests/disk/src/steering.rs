//! What `adjtimex` and `adjtime` made of the clock goes on under the next
//! kernel.

use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::timex::{
    adjusted, Timex, ADJTIME, ADJTIME_READ, ADJ_ESTERROR, ADJ_FREQUENCY, ADJ_MAXERROR, ADJ_NANO,
    ADJ_STATUS, ADJ_TAI, ADJ_TIMECONST, STA_NANO, STA_PLL, TIME_OK,
};

/// More than the clock needs to take back what it gained in a start.
const PATIENCE: Duration = Duration::from_secs(60);

const REALTIME: u64 = 0;
const MONOTONIC: u64 = 1;
const RAW: u64 = 4;
const TAI: u64 = 11;

const SECOND: i64 = 1_000_000_000;
/// 20 millionths too fast.
const FREQUENCY: i64 = -(20 << 16);
/// What international atomic time is ahead, in seconds.
const AHEAD: i32 = 37;
/// In microseconds. The clock takes 5 hours to gain it.
const TO_GAIN: i64 = 9_000_000;
/// It takes a fifth of a second to gain that.
const LITTLE: i64 = 100;
const MAX_ERROR: i64 = 1000;
const ESTIMATED_ERROR: i64 = 20;
const CONSTANT: i64 = 6;

/// A clock that somebody keeps right.
pub struct Steered {
    /// How far the monotonic clock was ahead of the one that nothing steers.
    ahead: i64,
    /// The latter then.
    began: i64,
    /// Microseconds that `adjtime` was asked for, and what was left of them.
    to_gain: i64,
    left: i64,
}

fn read(clock: u64) -> i64 {
    let mut now = [0i64; 2];
    let args = [clock, now.as_mut_ptr() as u64];
    must(call(Sys::clock_gettime, args), "clock_gettime");
    now[0] * SECOND + now[1]
}

/// How far `clock` is ahead of `other`, which it says as well, and by how much
/// that may be wrong: the time that the reading took.
fn ahead(clock: u64, other: u64) -> (i64, i64, i64) {
    let look = |_| {
        let before = read(other);
        let there = read(clock);
        let after = read(other);
        (after - before, there - before, before)
    };
    let looks = (0..200).map(look);
    let (error, ahead, at) = looks.min().expect("some looks");
    (ahead, at, error)
}

/// Microseconds that `adjtime` has left to gain.
fn left() -> i64 {
    adjusted(ADJTIME_READ, |_| {}).0.offset
}

impl Steered {
    pub fn new() -> Steered {
        adjusted(
            ADJ_STATUS | ADJ_NANO | ADJ_FREQUENCY | ADJ_MAXERROR | ADJ_ESTERROR | ADJ_TIMECONST,
            |timex| {
                (timex.status, timex.freq) = (STA_PLL, FREQUENCY);
                (timex.maxerror, timex.esterror) = (MAX_ERROR, ESTIMATED_ERROR);
                timex.constant = CONSTANT;
            },
        );
        adjusted(ADJ_TAI, |timex| timex.constant = AHEAD.into());
        let (_, before) = (adjusted(ADJTIME, |timex| timex.offset = TO_GAIN), left());
        let (ahead, began, _) = ahead(MONOTONIC, RAW);
        Steered {
            ahead,
            began,
            to_gain: TO_GAIN,
            left: before,
        }
    }

    /// Has the clock gain so little that it is done before the next kernel runs.
    pub fn change_little(&mut self) {
        self.to_gain = self.gained_by_offset() + LITTLE;
        adjusted(ADJTIME, |timex| timex.offset = LITTLE);
    }

    /// The clock gained too much while nobody looked, and takes that back
    /// without a call of `adjtimex`.
    pub fn check_little(&self) {
        let start = Instant::now();
        loop {
            let (gained, error) = self.gained(self.to_gain);
            if gained.abs() <= error + 50_000 {
                return;
            }
            if start.elapsed() > PATIENCE {
                fail(format!("the clock is {gained} ns off after an adjtime"));
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Microseconds that all calls of `adjtime` have had the clock gain.
    fn gained_by_offset(&self) -> i64 {
        self.to_gain - left()
    }

    /// Nanoseconds that the clock gained beside `by_offset` microseconds and what
    /// its frequency makes, and by how much that may be wrong.
    fn gained(&self, by_offset: i64) -> (i64, i64) {
        let (ahead, now, error) = ahead(MONOTONIC, RAW);
        let by_frequency = (now - self.began) * FREQUENCY / (1_000_000 << 16);
        let gained = ahead - self.ahead - by_offset * 1000 - by_frequency;
        (gained, error)
    }

    /// Every kernel has it gain a part of what it has left, no more and no less
    /// than it says.
    pub fn check(&mut self) {
        let (
            Timex {
                freq,
                maxerror,
                esterror,
                status,
                constant,
                tai,
                ..
            },
            stands,
        ) = adjusted(0, |_| {});
        expect(
            (status, stands),
            (STA_PLL | STA_NANO, TIME_OK),
            "how the clock stands",
        );
        expect(
            (freq, esterror, constant, tai),
            (FREQUENCY, ESTIMATED_ERROR, CONSTANT, AHEAD),
            "what steers the clock",
        );
        // It grows by 500 in each second.
        if !(MAX_ERROR..MAX_ERROR + 500 * 3600).contains(&maxerror) {
            fail(format!("the largest error is {maxerror}"));
        }
        let (atomic, _, error) = ahead(TAI, REALTIME);
        let more = atomic - i64::from(AHEAD) * SECOND;
        if !(0..=error).contains(&more) {
            fail(format!("CLOCK_TAI is {atomic} ns ahead"));
        }
        let gone = self.left;
        self.left = left();
        if !(1..gone).contains(&self.left) {
            fail(format!("{} us left to gain, after {gone}", self.left));
        }
        let (gained, error) = self.gained(self.to_gain - self.left);
        // The two readings are not of the same moment.
        if gained.abs() > error + 100_000 {
            fail(format!("the clock gained {gained} ns more than it says"));
        }
    }
}

impl Default for Steered {
    fn default() -> Self {
        Self::new()
    }
}
