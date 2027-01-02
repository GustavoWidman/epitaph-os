use crate::common;

use abi::{timex::*, Personality};
use common::CheckFile;

macro_rules! values {
    ($file:expr, $($name:ident),* $(,)?) => {
        $($file.value(stringify!($name), $name.into());)*
    };
}

#[test]
fn the_constants_match_the_headers() {
    for personality in Personality::ALL {
        let mut file = CheckFile::new(personality, &["linux/timex.h"]);
        values!(
            file,
            ADJ_OFFSET,
            ADJ_FREQUENCY,
            ADJ_MAXERROR,
            ADJ_ESTERROR,
            ADJ_STATUS,
            ADJ_TIMECONST,
            ADJ_TAI,
            ADJ_SETOFFSET,
            ADJ_MICRO,
            ADJ_NANO,
            ADJ_TICK,
            ADJ_OFFSET_SINGLESHOT,
            ADJ_OFFSET_SS_READ,
            STA_PLL,
            STA_FLL,
            STA_INS,
            STA_DEL,
            STA_UNSYNC,
            STA_FREQHOLD,
            STA_CLOCKERR,
            STA_NANO,
            STA_MODE,
            STA_RONLY,
            TIME_OK,
            TIME_INS,
            TIME_DEL,
            TIME_OOP,
            TIME_WAIT,
            TIME_ERROR
        );
        file.check();
    }
}

#[test]
fn the_structure_matches_the_header() {
    for personality in Personality::ALL {
        let mut file = CheckFile::new(personality, &["linux/timex.h"]);
        layout!(
            file,
            "struct __kernel_timex",
            Timex {
                modes,
                offset,
                freq,
                maxerror,
                esterror,
                status,
                constant,
                precision,
                tolerance,
                tick,
                ppsfreq,
                jitter,
                shift,
                stabil,
                jitcnt,
                calcnt,
                errcnt,
                stbcnt,
                tai
            }
        );
        file.check();
    }
}
