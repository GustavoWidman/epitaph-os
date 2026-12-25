//! What steers the clock, in the record that the next kernel goes on from.

use clock::Steering;
use handover::parts;

pub fn recorded(steering: &Steering) -> parts::Steering {
    // Without `..`, as whoever adds a field has to see to it here.
    let Steering {
        status,
        state,
        leap,
        offset,
        piece,
        adjustment,
        adjustment_piece,
        frequency,
        constant,
        tick,
        max_error,
        estimated_error,
        reference,
        tai,
        last,
        second,
    } = *steering;
    parts::Steering {
        status,
        state,
        leap,
        offset,
        piece,
        adjustment,
        adjustment_piece,
        frequency,
        constant,
        tick,
        max_error,
        estimated_error,
        reference,
        tai,
        last,
        second,
    }
}

pub fn arrived(left: &parts::Steering) -> Steering {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::Steering {
        status,
        state,
        leap,
        offset,
        piece,
        adjustment,
        adjustment_piece,
        frequency,
        constant,
        tick,
        max_error,
        estimated_error,
        reference,
        tai,
        last,
        second,
    } = *left;
    Steering {
        status,
        state,
        leap,
        offset,
        piece,
        adjustment,
        adjustment_piece,
        frequency,
        constant,
        tick,
        max_error,
        estimated_error,
        reference,
        tai,
        last,
        second,
    }
}
