//! The decoder against the architecture's list of floating-point and
//! Advanced SIMD instructions. See [arm_host::baseline].

use super::*;
use alloc::collections::{BTreeMap, BTreeSet};
use arm_host::baseline::form;

/// Rd and Rn. Some classes keep an opcode in one of the two fields.
const REGISTERS: [(u32, u32); 4] = [(0, 1), (8, 0), (16, 1), (24, 0)];

/// Instructions of the list that the decoder still refuses.
const MISSING: &[&str] = &[
    "cmeq", "cmgt", "cmle", "cmlt", "cmtst", "fabd", "facge", "facgt", "fcvt", "fcvtas", "fcvtau",
    "fcvtl", "fcvtms", "fcvtmu", "fcvtn", "fcvtns", "fcvtnu", "fcvtps", "fcvtpu", "fcvtxn",
    "fmaxnmp", "fmaxnmv", "fmaxp", "fmaxv", "fminnmp", "fminnmv", "fminp", "fminv", "fmulx",
    "frecpe", "frecps", "frecpx", "frsqrte", "frsqrts", "pmul", "pmull", "rbit", "saba", "sabal",
    "sabd", "sabdl", "scvtf", "shadd", "shsub", "sli", "smlal", "smlsl", "smull", "sqabs",
    "sqdmlal", "sqdmlsl", "sqdmulh", "sqdmull", "sqneg", "sqrdmulh", "sqrshl", "sqrshrn",
    "sqrshrun", "sqshl", "sqshlu", "sqshrn", "sqshrun", "sqsub", "sqxtun", "srhadd", "sri",
    "srshl", "srshr", "srsra", "sshl", "suqadd", "uaba", "uabal", "uabd", "uabdl", "ucvtf",
    "uhadd", "uhsub", "umlal", "umlsl", "umull", "uqrshl", "uqrshrn", "uqshl", "uqshrn", "uqsub",
    "uqxtn", "urecpe", "urhadd", "urshl", "urshr", "ursqrte", "ursra", "ushl", "usqadd",
];

#[test]
fn arm_decoder_takes_the_floating_point_and_simd_of_armv8() {
    let mut refused = BTreeMap::new();
    let mut invented = BTreeSet::new();
    for (rd, rn) in REGISTERS {
        for upper in 0..1u32 << 22 {
            let word = upper << 10 | rn << 5 | rd;
            // Data processing with these registers, and their loads and stores.
            if word >> 25 & 6 != 6 {
                continue;
            }
            let taken = decode(Arm, 0, &word.to_le_bytes()).is_ok();
            match form(word) {
                Some(form) if !taken => {
                    refused.entry(form.name).or_insert((0, word)).0 += 1;
                }
                None if taken => {
                    invented.insert(word);
                }
                _ => {}
            }
        }
    }
    assert!(
        invented.is_empty(),
        "{} words outside the list, from {:08x?}",
        invented.len(),
        invented.iter().take(16).collect::<Vec<_>>()
    );
    assert_eq!(
        refused.keys().copied().collect::<Vec<_>>(),
        MISSING,
        "refused, with a count and an example: {refused:x?}"
    );
}
