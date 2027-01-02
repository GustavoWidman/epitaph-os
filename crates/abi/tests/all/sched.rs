use crate::common;

use abi::{sched::*, Personality};
use common::CheckFile;

const HEADERS: [&str; 3] = ["linux/sched.h", "linux/sched/types.h", "linux/ioprio.h"];

macro_rules! values {
    ($file:expr, $($name:ident),* $(,)?) => {
        $($file.value(stringify!($name), $name.into());)*
    };
}

#[test]
fn the_constants_match_the_headers() {
    for personality in Personality::ALL {
        let mut file = CheckFile::new(personality, &HEADERS);
        file.value("SCHED_NORMAL", SCHED_OTHER.into());
        values!(
            file,
            SCHED_FIFO,
            SCHED_RR,
            SCHED_BATCH,
            SCHED_IDLE,
            SCHED_DEADLINE,
            SCHED_RESET_ON_FORK,
            SCHED_ATTR_SIZE_VER0,
            SCHED_ATTR_SIZE_VER1,
            IOPRIO_CLASS_NONE,
            IOPRIO_CLASS_RT,
            IOPRIO_CLASS_BE,
            IOPRIO_CLASS_IDLE,
            IOPRIO_CLASS_SHIFT,
            IOPRIO_NR_LEVELS,
            IOPRIO_WHO_PROCESS,
            IOPRIO_WHO_PGRP,
            IOPRIO_WHO_USER
        );
        let flags = [
            ("SCHED_FLAG_RESET_ON_FORK", SCHED_FLAG_RESET_ON_FORK),
            ("SCHED_FLAG_KEEP_POLICY", SCHED_FLAG_KEEP_POLICY),
            ("SCHED_FLAG_KEEP_PARAMS", SCHED_FLAG_KEEP_PARAMS),
            ("SCHED_FLAG_UTIL_CLAMP", SCHED_FLAG_UTIL_CLAMP),
            ("SCHED_FLAG_ALL", SCHED_FLAG_ALL),
        ];
        for (name, value) in flags {
            file.value(name, value as i64);
        }
        file.check();
    }
}

#[test]
fn the_structure_matches_the_header() {
    for personality in Personality::ALL {
        let mut file = CheckFile::new(personality, &HEADERS);
        layout!(
            file,
            "struct sched_attr",
            SchedAttr {
                size,
                sched_policy,
                sched_flags,
                sched_nice,
                sched_priority,
                sched_runtime,
                sched_deadline,
                sched_period,
                sched_util_min,
                sched_util_max
            }
        );
        file.check();
    }
}
