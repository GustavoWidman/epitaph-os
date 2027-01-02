use crate::common;

use abi::{futex::*, Personality};
use common::CheckFile;

macro_rules! values {
    ($file:expr, $($name:ident),* $(,)?) => {
        $($file.value(stringify!($name), $name.into());)*
    };
}

#[test]
fn the_constants_match_the_header() {
    for personality in Personality::ALL {
        let mut file = CheckFile::new(personality, &["linux/futex.h"]);
        values!(
            file,
            FUTEX2_SIZE_MASK,
            FUTEX2_SIZE_U32,
            FUTEX2_PRIVATE,
            FUTEX_WAITV_MAX,
            FUTEX_WAITERS,
            FUTEX_OWNER_DIED,
            FUTEX_TID_MASK,
            ROBUST_LIST_LIMIT
        );
        file.check();
    }
}

#[test]
fn the_structures_match_the_header() {
    for personality in Personality::ALL {
        let mut file = CheckFile::new(personality, &["linux/futex.h"]);
        layout!(
            file,
            "struct futex_waitv",
            FutexWaitv {
                val,
                uaddr,
                flags,
                __reserved
            }
        );
        layout!(
            file,
            "struct robust_list_head",
            RobustListHead {
                list,
                futex_offset,
                list_op_pending
            }
        );
        file.check();
    }
}
