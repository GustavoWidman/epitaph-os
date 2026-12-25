//! Timers that count how often they ran out unheard, in the record of the
//! programs that the next kernel goes on with.

use clock::{Phase, Timer};
use handover::parts::{self, Countdown};

pub fn recorded(timer: Timer) -> Countdown {
    // Without `..`, as whoever adds a field has to see to it here.
    let Timer {
        phase,
        due,
        interval,
        passed,
        overrun,
    } = timer;
    Countdown {
        phase: match phase {
            Phase::Off => parts::Phase::Off,
            Phase::Running => parts::Phase::Running,
            Phase::Due => parts::Phase::Due,
        },
        due,
        interval,
        passed,
        overrun,
    }
}

pub fn arrived(left: &Countdown) -> Timer {
    let Countdown {
        ref phase,
        due,
        interval,
        passed,
        overrun,
    } = *left;
    Timer {
        phase: match phase {
            parts::Phase::Off => Phase::Off,
            parts::Phase::Running => Phase::Running,
            parts::Phase::Due => Phase::Due,
        },
        due,
        interval,
        passed,
        overrun,
    }
}
