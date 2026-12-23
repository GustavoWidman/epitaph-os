//! How a virtual machine on Arm finds where its host counts the time that it
//! takes from a CPU, as Arm DEN0057 has it.

const PSCI_VERSION: u32 = 0x8400_0000;
const PSCI_FEATURES: u32 = 0x8400_000a;
const SMCCC_VERSION: u32 = 0x8000_0000;
const SMCCC_ARCH_FEATURES: u32 = 0x8000_0001;
const PV_TIME_FEATURES: u32 = 0xc500_0020;
const PV_TIME_ST: u32 = 0xc500_0021;

/// Where every address that a machine may have ends.
const ADDRESS_END: i64 = 1 << 48;
/// What the count of a CPU is aligned to.
const ALIGNMENT: i64 = 64;

/// The physical address of the count for the CPU that asks, if the host keeps
/// one. `call` makes a call to the host: a function and what it is about.
///
/// An older host may do anything with a function that it does not know, so
/// each call is about whether the next one may be made, as in Linux. Any
/// answer but the one hoped for means that there is no count.
pub fn find(call: impl Fn(u32, u32) -> i64) -> Option<u64> {
    // These answer with 32 bits, whatever the others of the register are.
    let ask = |function, about| call(function, about) as i32;
    let may_ask = ask(PSCI_VERSION, 0) >= 0x1_0000
        && ask(PSCI_FEATURES, SMCCC_VERSION) >= 0
        && ask(SMCCC_VERSION, 0) >= 0x1_0001
        && ask(SMCCC_ARCH_FEATURES, PV_TIME_FEATURES) == 0
        && call(PV_TIME_FEATURES, PV_TIME_ST) == 0;
    if !may_ask {
        return None;
    }
    let address = call(PV_TIME_ST, 0);
    let is_fit = (1..ADDRESS_END).contains(&address) && address % ALIGNMENT == 0;
    is_fit.then_some(address as u64)
}

/// Whether a count with this `revision` and these `attributes` is one of
/// nanoseconds, in the eight bytes after them.
pub fn is_known(revision: u32, attributes: u32) -> bool {
    (revision, attributes) == (0, 0)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::cell::RefCell;
    use std::vec::Vec;

    use super::*;

    const AREA: i64 = 0x090a_0040;
    const REFUSED: i64 = -1;

    /// What a host with a count is asked and answers.
    const TALK: [((u32, u32), i64); 6] = [
        ((PSCI_VERSION, 0), 0x1_0001),
        ((PSCI_FEATURES, SMCCC_VERSION), 0),
        ((SMCCC_VERSION, 0), 0x1_0001),
        ((SMCCC_ARCH_FEATURES, PV_TIME_FEATURES), 0),
        ((PV_TIME_FEATURES, PV_TIME_ST), 0),
        ((PV_TIME_ST, 0), AREA),
    ];

    /// What comes of it if the host gives `answer` to the question at `at`,
    /// and how many it was asked.
    fn with(at: usize, answer: i64) -> (Option<u64>, usize) {
        let asked = RefCell::new(Vec::new());
        let found = find(|function, about| {
            let mut asked = asked.borrow_mut();
            let (question, usual) = TALK[asked.len()];
            assert_eq!((function, about), question);
            asked.push(question);
            match asked.len() - 1 == at {
                true => answer,
                false => usual,
            }
        });
        (found, asked.into_inner().len())
    }

    #[test]
    fn a_count_is_found() {
        assert_eq!(with(5, AREA), (Some(AREA as u64), 6));
        // Newer versions of both conventions.
        assert_eq!(with(0, 0x1_0003), (Some(AREA as u64), 6));
        assert_eq!(with(2, 0x1_0005), (Some(AREA as u64), 6));
    }

    #[test]
    fn a_refusal_ends_the_questions() {
        // A refusal of 32 bits comes with or without its sign in the others.
        for refused in [REFUSED, 0xffff_ffff] {
            for at in 0..5 {
                assert_eq!(with(at, refused), (None, at + 1), "{at}");
            }
        }
        assert_eq!(with(5, REFUSED), (None, 6));
    }

    #[test]
    fn older_hosts_are_not_asked_more() {
        assert_eq!(with(0, 0x2), (None, 1));
        assert_eq!(with(2, 0x1_0000), (None, 3));
    }

    #[test]
    fn odd_answers_are_refusals() {
        for at in [3, 4] {
            assert_eq!(with(at, 1), (None, at + 1));
        }
        assert_eq!(with(4, 1 << 32), (None, 5));
        for address in [0, 0x090a_0008, 1 << 48, i64::MIN, -64] {
            assert_eq!(with(5, address), (None, 6), "{address:#x}");
        }
    }

    #[test]
    fn other_layouts_are_not_known() {
        assert!(is_known(0, 0));
        assert!(!is_known(1, 0));
        assert!(!is_known(0, 1));
    }
}
