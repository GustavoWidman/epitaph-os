//! How `adjtimex` steers the clock: the loop that NTP describes and Linux
//! has, with the same units and gains, so that whatever steers Linux's
//! clock steers this one.
//!
//! The clock gains so much each second. Part of that is the frequency,
//! which stays. The rest takes back an offset a piece at a time, and as it
//! is known how long the clock ran with it, what is left is exact however
//! late the next piece is chosen.

use abi::{timex::*, Errno};

type Result<T> = core::result::Result<T, Errno>;

const NANOS: i64 = 1_000_000_000;
const DAY: i64 = 86_400;

/// The bits after the point of an offset, and of what the clock gains in a
/// second, in nanoseconds.
pub const FRACTION: u32 = 32;
/// A millionth, in 16.16 fixed point as programs give it, in that.
const PPM: i64 = 1000 << (FRACTION - 16);

/// The most the frequency may be off: 500 millionths.
const MAX_FREQUENCY: i64 = 500_000 << FRACTION;
/// The largest offset the loop takes: half a second.
const MAX_OFFSET: i64 = 500_000_000;
/// The largest error, in microseconds. One this large says that nothing
/// keeps the clock right.
const MAX_ERROR: i64 = 16_000_000;
/// What the error grows by each second, in microseconds.
const ERROR_GROWTH: i64 = 500;
/// The most of an `adjtime` that the clock takes back in a second.
const MAX_ADJUSTMENT: i64 = 500_000 << FRACTION;
/// An offset below this goes at once, rather than by ever smaller pieces.
const SMALL_OFFSET: i64 = 1000 << FRACTION;
const MAX_CONSTANT: i64 = 10;
const MAX_TAI: i64 = 100_000;

/// The length of a tick of `USER_HZ` in microseconds, and how much a
/// program may make it differ.
const TICK: i64 = 10_000;
const TICKS: i64 = 100;
const MAX_TICK_ERROR: i64 = TICK / 10;

/// The gains of the loop that follows the offset and of the one that
/// follows the frequency, and the seconds between offsets from which the
/// second may and has to take over.
const PLL_SHIFT: u32 = 2;
const FLL_SHIFT: u32 = 2;
const FLL_MIN: i64 = 256;
const FLL_MAX: i64 = 2048;

const ADJTIME: u32 = ADJ_OFFSET_SINGLESHOT & !ADJ_OFFSET;
const READ_ONLY: u32 = ADJ_OFFSET_SS_READ & !ADJ_OFFSET_SINGLESHOT;

/// Its fields are for who writes it down and makes it anew from that. Anybody
/// else has the functions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Steering {
    pub status: i32,
    /// `TIME_OK` and its relatives.
    pub state: i32,
    /// The second at whose start the leap is.
    pub leap: i64,
    /// What is left to gain, and the piece of it for a second.
    pub offset: i64,
    pub piece: i64,
    /// The same for `adjtime`, which does without the loop.
    pub adjustment: i128,
    pub adjustment_piece: i64,
    pub frequency: i64,
    pub constant: i64,
    pub tick: i64,
    pub max_error: i64,
    pub estimated_error: i64,
    /// Second of the last offset.
    pub reference: i64,
    pub tai: i32,
    /// When `advance` was last called: on the monotonic clock, and the
    /// second on the wall clock.
    pub last: u64,
    pub second: i64,
}

impl Steering {
    pub const fn new() -> Steering {
        Steering {
            status: STA_UNSYNC,
            state: TIME_OK,
            leap: i64::MAX,
            offset: 0,
            piece: 0,
            adjustment: 0,
            adjustment_piece: 0,
            frequency: 0,
            constant: 2,
            tick: TICK,
            max_error: MAX_ERROR,
            estimated_error: MAX_ERROR,
            reference: 0,
            tai: 0,
            last: 0,
            second: 0,
        }
    }

    /// Whether the functions here can work with what is in it. They leave
    /// nothing with which they cannot.
    pub fn is_sound(&self) -> bool {
        let up_to = |value: i64, most: i64| (-most..=most).contains(&value);
        // An offset that a pause of the machine made longer goes on as well.
        up_to(self.offset, i64::MAX)
            && up_to(self.piece, i64::MAX / 4 + 1)
            && self.adjustment.unsigned_abs() <= i128::MAX as u128 / 2
            && up_to(self.adjustment_piece, MAX_ADJUSTMENT)
            && up_to(self.frequency, MAX_FREQUENCY)
            && (0..=MAX_CONSTANT).contains(&self.constant)
            && up_to(self.tick.saturating_sub(TICK), MAX_TICK_ERROR)
            && (0..=MAX_ERROR).contains(&self.max_error)
            && [self.second, self.reference]
                .into_iter()
                .all(|second| up_to(second, i64::MAX / 4))
            && self.tai.unsigned_abs() <= i32::MAX as u32 / 2
    }

    /// What the clock gains in each second of its own nominal rate, in
    /// nanoseconds with [`FRACTION`] bits after the point.
    pub fn gain(&self) -> i64 {
        let tick = (self.tick - TICK) * TICKS * 1000;
        (tick << FRACTION) + self.frequency + self.piece + self.adjustment_piece
    }

    /// The seconds that international atomic time is ahead of the clock.
    pub fn tai(&self) -> i32 {
        self.tai
    }

    /// Whether something happens at the next second, so that `advance` has
    /// to be called then.
    pub fn is_busy(&self) -> bool {
        let leaps = self.status & (STA_INS | STA_DEL) != 0 || self.state != TIME_OK;
        self.piece != 0 || self.adjustment_piece != 0 || leaps
    }

    /// Brings the state to the time when the monotonic clock reads `now`
    /// nanoseconds, and the wall clock the second `second`. Returns the
    /// leap second to add to the wall clock, if it is due.
    pub fn advance(&mut self, now: u64, second: i64) -> i64 {
        let elapsed = i128::from(now.saturating_sub(self.last));
        self.last = now;
        let gained = |piece: i64| i128::from(piece) * elapsed / i128::from(NANOS);
        self.offset -= gained(self.piece) as i64;
        self.adjustment -= gained(self.adjustment_piece);

        let passed = second - self.second;
        if passed <= 0 {
            return 0;
        }
        self.max_error += passed.min(MAX_ERROR) * ERROR_GROWTH;
        if self.max_error > MAX_ERROR {
            self.max_error = MAX_ERROR;
            self.status |= STA_UNSYNC;
        }
        let leap = self.leap_at(second);
        self.tai -= leap as i32;
        self.second = second + leap;
        self.choose_pieces();
        leap
    }

    /// Moves on to the second `second` in how the clock stands to the next
    /// leap second, at the end of a day in UTC.
    fn leap_at(&mut self, second: i64) -> i64 {
        let asks = |bit: i32| self.status & bit != 0;
        match self.state {
            TIME_OK if asks(STA_INS) => {
                self.state = TIME_INS;
                self.leap = second + DAY - second.rem_euclid(DAY);
            }
            TIME_OK if asks(STA_DEL) => {
                self.state = TIME_DEL;
                self.leap = second + DAY - (second + 1).rem_euclid(DAY);
            }
            TIME_INS if !asks(STA_INS) => self.forget_leap(),
            TIME_INS if second >= self.leap => {
                self.state = TIME_OOP;
                return -1;
            }
            TIME_DEL if !asks(STA_DEL) => self.forget_leap(),
            TIME_DEL if second >= self.leap => {
                self.state = TIME_WAIT;
                return 1;
            }
            TIME_OOP => self.state = TIME_WAIT,
            TIME_WAIT if !asks(STA_INS | STA_DEL) => self.forget_leap(),
            _ => {}
        }
        0
    }

    fn forget_leap(&mut self) {
        self.state = TIME_OK;
        self.leap = i64::MAX;
    }

    /// How much of the offsets goes in the next second.
    fn choose_pieces(&mut self) {
        const NANO: i64 = 1 << FRACTION;
        if self.offset.abs() < NANO {
            self.offset = 0;
        }
        self.piece = match self.offset.abs() {
            ..SMALL_OFFSET => self.offset,
            _ => self.offset >> (PLL_SHIFT + self.constant as u32),
        };
        if self.adjustment.abs() < NANO.into() {
            self.adjustment = 0;
        }
        let most = i128::from(MAX_ADJUSTMENT);
        self.adjustment_piece = self.adjustment.clamp(-most, most) as i64;
    }

    /// Forgets the offsets and what kept the clock right, as it was set to
    /// the second `second`. The frequency stays.
    pub fn clear(&mut self, second: i64) {
        self.adjustment = 0;
        self.offset = 0;
        self.choose_pieces();
        self.status |= STA_UNSYNC;
        self.max_error = MAX_ERROR;
        self.estimated_error = MAX_ERROR;
        self.forget_leap();
        self.second = second;
    }

    /// Whether `request` makes sense, and one who may set the clock or not
    /// may ask for it.
    pub fn check(request: &Timex, may_set: bool) -> Result<()> {
        let asks = |mode: u32| request.modes & mode != 0;
        if asks(ADJTIME) {
            if !asks(ADJ_OFFSET) {
                return Err(Errno::EINVAL);
            }
            if !asks(READ_ONLY) && !may_set {
                return Err(Errno::EPERM);
            }
        } else {
            if request.modes != 0 && !may_set {
                return Err(Errno::EPERM);
            }
            if asks(ADJ_TICK)
                && request.tick.saturating_sub(TICK).unsigned_abs() > MAX_TICK_ERROR as u64
            {
                return Err(Errno::EINVAL);
            }
        }
        if asks(ADJ_SETOFFSET) {
            if !may_set {
                return Err(Errno::EPERM);
            }
            let unit = if asks(ADJ_NANO) { NANOS } else { NANOS / 1000 };
            if !(0..unit).contains(&request.time_usec) {
                return Err(Errno::EINVAL);
            }
        }
        if asks(ADJ_FREQUENCY) && request.freq.checked_mul(PPM).is_none() {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }

    /// Does what the [checked](Self::check) `request` asks for and fills it
    /// with the state, but for the time. Returns how the clock stands.
    /// `advance` was called for now.
    pub fn adjust(&mut self, request: &mut Timex) -> i32 {
        let modes = request.modes;
        if modes & ADJTIME != 0 {
            let left = self.adjustment / (1000 << FRACTION);
            if modes & READ_ONLY == 0 {
                self.adjustment = (i128::from(request.offset) * 1000) << FRACTION;
            }
            request.offset = left as i64;
        } else {
            self.change(request);
            let left = self.offset / (1 << FRACTION);
            request.offset = if self.is_nano() { left } else { left / 1000 };
        }
        self.choose_pieces();

        request.freq = self.frequency / PPM;
        request.maxerror = self.max_error;
        request.esterror = self.estimated_error;
        request.status = self.status;
        request.constant = self.constant;
        request.precision = 1;
        request.tolerance = MAX_FREQUENCY / PPM;
        request.tick = self.tick;
        request.tai = self.tai;
        (request.ppsfreq, request.jitter, request.shift) = (0, 0, 0);
        (request.stabil, request.jitcnt, request.calcnt) = (0, 0, 0);
        (request.errcnt, request.stbcnt) = (0, 0);
        match self.status & (STA_UNSYNC | STA_CLOCKERR) {
            0 => self.state,
            _ => TIME_ERROR,
        }
    }

    /// Whether programs give and get nanoseconds rather than microseconds.
    pub fn is_nano(&self) -> bool {
        self.status & STA_NANO != 0
    }

    fn change(&mut self, request: &Timex) {
        let asks = |mode: u32| request.modes & mode != 0;
        if asks(ADJ_STATUS) {
            self.set_status(request.status);
        }
        if asks(ADJ_NANO) {
            self.status |= STA_NANO;
        }
        if asks(ADJ_MICRO) {
            self.status &= !STA_NANO;
        }
        if asks(ADJ_FREQUENCY) {
            self.frequency = (request.freq * PPM).clamp(-MAX_FREQUENCY, MAX_FREQUENCY);
        }
        if asks(ADJ_MAXERROR) {
            self.max_error = request.maxerror.clamp(0, MAX_ERROR);
        }
        if asks(ADJ_ESTERROR) {
            self.estimated_error = request.esterror.clamp(0, MAX_ERROR);
        }
        if asks(ADJ_TIMECONST) {
            let constant = request.constant.clamp(0, MAX_CONSTANT);
            let scale = if self.is_nano() { 0 } else { 4 };
            self.constant = (constant + scale).min(MAX_CONSTANT);
        }
        if asks(ADJ_TAI) && (0..=MAX_TAI).contains(&request.constant) {
            self.tai = request.constant as i32;
        }
        if asks(ADJ_OFFSET) && self.status & STA_PLL != 0 {
            self.take_offset(request.offset);
        }
        if asks(ADJ_TICK) {
            self.tick = request.tick;
        }
    }

    fn set_status(&mut self, status: i32) {
        let follows = |status: i32| status & STA_PLL != 0;
        if follows(self.status) && !follows(status) {
            self.status = STA_UNSYNC;
            self.forget_leap();
        }
        if !follows(self.status) && follows(status) {
            self.reference = self.second;
        }
        self.status = self.status & STA_RONLY | status & !STA_RONLY;
    }

    /// Takes an offset somebody measured, and learns from it how far off
    /// the frequency is.
    fn take_offset(&mut self, offset: i64) {
        let unit = if self.is_nano() { 1 } else { 1000 };
        let offset = offset.saturating_mul(unit).clamp(-MAX_OFFSET, MAX_OFFSET);
        let mut passed = match self.status & STA_FREQHOLD {
            0 => (self.second - self.reference).max(0),
            _ => 0,
        };
        self.reference = self.second;

        self.status &= !STA_MODE;
        let mut learned = 0;
        let by_frequency = self.status & STA_FLL != 0 || passed > FLL_MAX;
        if passed >= FLL_MIN && by_frequency {
            self.status |= STA_MODE;
            learned = (offset << (FRACTION - FLL_SHIFT)) / passed;
        }
        // A long silence says little of the frequency.
        let constant = self.constant as u32;
        passed = passed.min(1 << (PLL_SHIFT + 1 + constant));
        learned += (offset * passed) << (FRACTION - 2 * (PLL_SHIFT + 2 + constant));
        self.frequency = (self.frequency + learned).clamp(-MAX_FREQUENCY, MAX_FREQUENCY);
        self.offset = offset << FRACTION;
    }
}

impl Default for Steering {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = NANOS as u64;

    /// A clock that started in second 0 of its monotonic time, at `second`
    /// on the wall.
    fn steering(second: i64) -> Steering {
        let mut steering = Steering::new();
        steering.clear(second);
        steering
    }

    fn request(modes: u32) -> Timex {
        Timex {
            modes,
            ..<Timex as abi::Pod>::zeroed()
        }
    }

    fn read(steering: &mut Steering) -> Timex {
        let mut timex = request(0);
        steering.adjust(&mut timex);
        timex
    }

    /// Turns the loop on, in nanoseconds.
    fn follow(steering: &mut Steering) {
        let mut timex = request(ADJ_STATUS | ADJ_NANO | ADJ_MAXERROR);
        timex.status = STA_PLL;
        assert_eq!(steering.adjust(&mut timex), TIME_OK);
    }

    #[test]
    fn it_starts_out_of_step() {
        let mut timex = request(0);
        assert_eq!(steering(0).adjust(&mut timex), TIME_ERROR);
        assert_eq!(timex.status, STA_UNSYNC);
        assert_eq!((timex.maxerror, timex.esterror), (16_000_000, 16_000_000));
        assert_eq!((timex.tick, timex.constant), (10_000, 2));
        assert_eq!(timex.tolerance, 500 << 16);
        assert_eq!(steering(0).gain(), 0);
    }

    #[test]
    fn a_frequency_stays() {
        let mut steering = steering(0);
        let mut timex = request(ADJ_FREQUENCY);
        timex.freq = -(3 << 16) - 7;
        steering.adjust(&mut timex);
        assert_eq!(timex.freq, -(3 << 16) - 7);
        // Three millionths are 3000 ns in a second.
        assert_eq!(steering.gain() >> FRACTION, -3001);
        assert!(!steering.is_busy());
        timex.freq = 600 << 16;
        steering.adjust(&mut timex);
        assert_eq!(timex.freq, 500 << 16);

        let mut timex = request(ADJ_TICK | ADJ_FREQUENCY);
        timex.tick = 10_001;
        steering.adjust(&mut timex);
        assert_eq!(steering.gain() >> FRACTION, 100_000);
    }

    #[test]
    fn adjtime_takes_at_most_half_a_millisecond_a_second() {
        let mut steering = steering(0);
        let mut timex = request(ADJ_OFFSET_SINGLESHOT);
        timex.offset = -1200;
        steering.adjust(&mut timex);
        assert_eq!(timex.offset, 0);
        assert_eq!(steering.gain() >> FRACTION, -500_000);
        steering.advance(SECOND, 1);
        let mut timex = request(ADJ_OFFSET_SS_READ);
        steering.adjust(&mut timex);
        assert_eq!(timex.offset, -700);
        assert_eq!(steering.gain() >> FRACTION, -500_000);
        // Half a second late: the clock lost 750 us meanwhile.
        steering.advance(2 * SECOND + SECOND / 2, 2);
        assert_eq!(steering.gain() >> FRACTION, 50_000);
        steering.advance(3 * SECOND + SECOND / 2, 3);
        assert!(!steering.is_busy());
        assert_eq!(steering.gain(), 0);
    }

    #[test]
    fn an_offset_goes_away_by_pieces() {
        let mut steering = steering(0);
        follow(&mut steering);
        let mut timex = request(ADJ_OFFSET);
        timex.offset = 1_600_000;
        steering.adjust(&mut timex);
        assert_eq!(timex.offset, 1_600_000);
        assert_eq!(steering.gain() >> FRACTION, 100_000);
        let (mut gained, mut seconds) = (0i128, 0);
        while steering.is_busy() {
            gained += i128::from(steering.gain());
            seconds += 1;
            steering.advance(seconds * SECOND, seconds as i64);
        }
        assert!((100..200).contains(&seconds), "{seconds}");
        let error = (gained - (1_600_000 << FRACTION)) >> FRACTION;
        assert!(error.abs() <= 1, "{error}");
    }

    #[test]
    fn offsets_teach_the_frequency() {
        let mut steering = steering(0);
        follow(&mut steering);
        steering.advance(16 * SECOND, 16);
        let mut timex = request(ADJ_OFFSET);
        timex.offset = 1_000_000;
        steering.adjust(&mut timex);
        // 1 ms in 16 s with a gain of 1 / 2^12.
        assert_eq!(steering.frequency >> FRACTION, 3906);
        assert_eq!(timex.status & STA_MODE, 0);
        // After a long time it is the frequency that was measured.
        steering.advance(3016 * SECOND, 3016);
        steering.adjust(&mut timex);
        assert_ne!(timex.status & STA_MODE, 0);

        let before = steering.frequency;
        let mut timex = request(ADJ_STATUS);
        timex.status = STA_PLL | STA_FREQHOLD;
        steering.adjust(&mut timex);
        steering.advance(3032 * SECOND, 3032);
        let mut timex = request(ADJ_OFFSET);
        timex.offset = 1_000_000;
        steering.adjust(&mut timex);
        assert_eq!(steering.frequency, before);
    }

    #[test]
    fn the_error_grows_until_nothing_keeps_the_clock_right() {
        let mut steering = steering(0);
        follow(&mut steering);
        steering.advance(SECOND, 1);
        assert_eq!(read(&mut steering).maxerror, 500);
        steering.advance(31_999 * SECOND, 31_999);
        assert_eq!(read(&mut steering).status & STA_UNSYNC, 0);
        steering.advance(32_001 * SECOND, 32_001);
        assert_ne!(read(&mut steering).status & STA_UNSYNC, 0);
        assert_eq!(read(&mut steering).maxerror, 16_000_000);
    }

    /// A clock that follows, `before` the end of a day, with `bit` set.
    fn before_midnight(bit: i32) -> Steering {
        let mut steering = steering(DAY - 3);
        let mut timex = request(ADJ_STATUS | ADJ_MAXERROR | ADJ_TAI);
        (timex.status, timex.constant) = (STA_PLL | bit, 37);
        steering.adjust(&mut timex);
        steering
    }

    #[test]
    fn a_leap_second_is_inserted_at_the_end_of_the_day() {
        let mut steering = before_midnight(STA_INS);
        let mut state = |now: u64, second: i64, leap: i64| {
            assert!(steering.is_busy());
            assert_eq!(steering.advance(now * SECOND, second), leap);
            (steering.adjust(&mut request(0)), steering.tai())
        };
        assert_eq!(state(1, DAY - 2, 0), (TIME_INS, 37));
        assert_eq!(state(2, DAY - 1, 0), (TIME_INS, 37));
        // The last second of the day again.
        assert_eq!(state(3, DAY, -1), (TIME_OOP, 38));
        assert_eq!(state(4, DAY, 0), (TIME_WAIT, 38));
        assert_eq!(state(5, DAY + 1, 0), (TIME_WAIT, 38));
    }

    #[test]
    fn a_leap_second_is_left_out() {
        let mut steering = before_midnight(STA_DEL);
        assert_eq!(steering.advance(SECOND, DAY - 2), 0);
        assert_eq!(steering.advance(2 * SECOND, DAY - 1), 1);
        assert_eq!(steering.tai(), 36);
        let mut timex = request(ADJ_STATUS);
        timex.status = STA_PLL;
        assert_eq!(steering.adjust(&mut timex), TIME_WAIT);
        assert_eq!(steering.advance(3 * SECOND, DAY + 1), 0);
        assert_eq!(read(&mut steering).status, STA_PLL);
        assert!(!steering.is_busy());
    }

    #[test]
    fn requests_that_make_no_sense() {
        let check = |modes, change: fn(&mut Timex), may_set| {
            let mut timex = request(modes);
            change(&mut timex);
            Steering::check(&timex, may_set).err()
        };
        let none: fn(&mut Timex) = |_| {};
        assert_eq!(check(0, none, false), None);
        assert_eq!(check(ADJ_OFFSET_SS_READ, none, false), None);
        assert_eq!(
            check(ADJ_OFFSET_SINGLESHOT, none, false),
            Some(Errno::EPERM)
        );
        assert_eq!(check(ADJTIME, none, true), Some(Errno::EINVAL));
        assert_eq!(check(ADJ_STATUS, none, false), Some(Errno::EPERM));
        assert_eq!(check(ADJ_TICK, |it| it.tick = 9000, true), None);
        assert_eq!(
            check(ADJ_TICK, |it| it.tick = 8999, true),
            Some(Errno::EINVAL)
        );
        assert_eq!(
            check(ADJ_SETOFFSET, |it| it.time_usec = 999_999, true),
            None
        );
        let long: fn(&mut Timex) = |it| it.time_usec = 1_000_000;
        assert_eq!(check(ADJ_SETOFFSET, long, true), Some(Errno::EINVAL));
        assert_eq!(check(ADJ_SETOFFSET | ADJ_NANO, long, true), None);
        let huge: fn(&mut Timex) = |it| it.freq = i64::MAX / 1000;
        assert_eq!(check(ADJ_FREQUENCY, huge, true), Some(Errno::EINVAL));
    }

    #[test]
    fn setting_the_clock_starts_over_but_for_the_frequency() {
        let mut steering = steering(0);
        follow(&mut steering);
        let mut timex = request(ADJ_OFFSET | ADJ_FREQUENCY);
        (timex.offset, timex.freq) = (1000, 1 << 16);
        steering.adjust(&mut timex);
        steering.clear(77);
        let timex = read(&mut steering);
        assert_eq!((timex.offset, timex.freq), (0, 1 << 16));
        assert_ne!(timex.status & STA_UNSYNC, 0);
        assert!(!steering.is_busy());
    }

    #[test]
    fn every_state_that_programs_leave_is_sound() {
        let mut steering = steering(1_790_000_000);
        assert!(steering.is_sound());
        follow(&mut steering);
        let mut timex = request(ADJ_OFFSET | ADJ_FREQUENCY | ADJ_TICK | ADJ_TAI | ADJ_NANO);
        (timex.offset, timex.freq) = (i64::MIN, i64::MIN / PPM);
        (timex.tick, timex.constant) = (TICK - MAX_TICK_ERROR, MAX_TAI);
        steering.adjust(&mut timex);
        assert!(steering.is_sound());
        let mut timex = request(ADJ_OFFSET_SINGLESHOT);
        timex.offset = i64::MIN;
        steering.adjust(&mut timex);
        assert!(steering.is_sound());
        // The machine stood still for an hour, with its clock too fast.
        steering.advance(3600 * SECOND, 1_790_003_600);
        assert!(steering.is_sound());
        steering.gain();
    }

    #[test]
    fn a_state_that_nobody_leaves_is_not_sound() {
        let changes: [fn(&mut Steering); 9] = [
            |it| it.offset = i64::MIN,
            |it| it.piece = i64::MAX,
            |it| it.adjustment = i128::MIN,
            |it| it.adjustment_piece = i64::MAX,
            |it| it.frequency = i64::MIN,
            |it| it.constant = -3,
            |it| it.tick = i64::MIN,
            |it| it.second = i64::MIN,
            |it| it.tai = i32::MIN,
        ];
        for change in changes {
            let mut steering = steering(0);
            change(&mut steering);
            assert!(!steering.is_sound(), "{steering:?}");
        }
    }
}
