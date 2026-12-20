//! Linux's load averages: the tasks that run, wait to run or sleep waiting
//! for I/O, sampled every five seconds and averaged over one, five and
//! fifteen minutes with the fixed-point arithmetic of `kernel/sched/loadavg.c`.

use core::fmt;

/// The fractional bits of a load.
const FSHIFT: u32 = 11;
const FIXED_1: u64 = 1 << FSHIFT;
/// What is left of a load after five seconds, for each average: 1/exp(5/60),
/// 1/exp(5/300) and 1/exp(5/900), in fixed point.
const EXP: [u64; 3] = [1884, 2014, 2037];
/// `sysinfo` gives loads with 16 fractional bits.
const SI_LOAD_SHIFT: u32 = 16;

/// The three averages, in fixed point with [`FSHIFT`] fractional bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Loads(pub [u64; 3]);

impl Loads {
    /// Takes in a sample of `active` tasks, which held for `periods` sample
    /// periods, at least one. Periods beyond the first decay at once, as
    /// Linux catches up on those a sleeping CPU missed.
    pub fn sample(&mut self, active: u64, periods: u64) {
        let active = active * FIXED_1;
        for (load, exp) in self.0.iter_mut().zip(EXP) {
            *load = calc_load(*load, exp, active);
            if periods > 1 {
                *load = calc_load(*load, power(exp, periods - 1), active);
            }
        }
    }

    /// The loads as `sysinfo` gives them.
    pub fn sysinfo(&self) -> [u64; 3] {
        self.0.map(|load| load << (SI_LOAD_SHIFT - FSHIFT))
    }
}

/// The three loads as `/proc/loadavg` begins, each with two decimals,
/// rounded as Linux rounds them.
impl fmt::Display for Loads {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, load) in self.0.iter().enumerate() {
            let load = load + FIXED_1 / 200;
            let fraction = ((load & (FIXED_1 - 1)) * 100) >> FSHIFT;
            let gap = if at == 0 { "" } else { " " };
            write!(f, "{gap}{}.{fraction:02}", load >> FSHIFT)?;
        }
        Ok(())
    }
}

/// One step of the average: `load` decays by `exp` toward `active`, rounding
/// up while it grows.
fn calc_load(load: u64, exp: u64, active: u64) -> u64 {
    let mut next = load * exp + active * (FIXED_1 - exp);
    if active >= load {
        next += FIXED_1 - 1;
    }
    next / FIXED_1
}

/// `exp` to the power `periods`, rounding after each multiplication as
/// Linux's `fixed_power_int` does.
fn power(mut exp: u64, mut periods: u64) -> u64 {
    let mut result = FIXED_1;
    while periods != 0 {
        if periods & 1 != 0 {
            result = (result * exp + FIXED_1 / 2) >> FSHIFT;
        }
        periods >>= 1;
        exp = (exp * exp + FIXED_1 / 2) >> FSHIFT;
    }
    result
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::string::ToString;

    use super::*;

    #[test]
    fn one_busy_task_climbs_as_on_linux() {
        let mut loads = Loads::default();
        loads.sample(1, 1);
        // 2048 * (2048 - 1884) / 2048, plus the rounding up of a load that
        // grows.
        assert_eq!(loads.0, [164, 34, 11]);
        assert_eq!(loads.to_string(), "0.08 0.02 0.01");
        // A minute of it brings the first average to 1 - 1/e.
        for _ in 1..12 {
            loads.sample(1, 1);
        }
        assert_eq!(loads.to_string(), "0.63 0.18 0.06");
    }

    #[test]
    fn idle_decays_to_zero() {
        let mut loads = Loads([4 * FIXED_1; 3]);
        for _ in 0..2000 {
            loads.sample(0, 1);
        }
        assert_eq!(loads.0, [0; 3]);
        assert_eq!(loads.to_string(), "0.00 0.00 0.00");
    }

    #[test]
    fn missed_periods_decay_together() {
        let mut stepped = Loads([2 * FIXED_1; 3]);
        for _ in 0..4 {
            stepped.sample(0, 1);
        }
        let mut caught_up = Loads([2 * FIXED_1; 3]);
        caught_up.sample(0, 4);
        for (one, other) in stepped.0.iter().zip(caught_up.0) {
            assert!(one.abs_diff(other) <= 2, "{stepped:?} {caught_up:?}");
        }
    }

    #[test]
    fn sysinfo_has_sixteen_fractional_bits() {
        let loads = Loads([FIXED_1, FIXED_1 / 2, 0]);
        assert_eq!(loads.sysinfo(), [1 << 16, 1 << 15, 0]);
    }
}
