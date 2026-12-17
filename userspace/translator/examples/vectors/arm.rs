//! Replay the register inventory against emitted code on either host.
use super::{host, Arch, Code, Exit, State, HOST};
use arm_host::{Registers, INVENTORY};

#[cfg_attr(test, test)]
pub(super) fn replay() {
    let mut recorded = include_str!("../../../../tests/translate/arm.txt").lines();
    let mut bad = 0;
    for &(word, name) in INVENTORY {
        let (encoding, expected) = recorded.next().unwrap().split_once(' ').unwrap();
        assert_eq!(word, u32::from_str_radix(encoding, 16).unwrap());
        let text = translate::translate(Arch::Arm, HOST, host::features(), 0, &word.to_le_bytes())
            .unwrap();
        let code = Code::new(&text.code);
        let mut expected = expected.split_whitespace();
        for index in 0..16 {
            let mut r = Registers::input(word, index);
            let mut state = State {
                r: r.r,
                v: r.v,
                fpcr: r.fpcr,
                fpsr: r.fpsr,
                ..Default::default()
            };
            state.flags[..4].copy_from_slice(&r.flags);
            // SAFETY: the built-in inventory consists solely of register
            // operations. The executable mapping outlives each invocation.
            unsafe {
                code.run(&mut state);
            }
            match text.exit {
                Exit::Fma(op) => op.complete(&mut state),
                Exit::Direct(4) => {}
                other => panic!("{name} {other:?}"),
            }
            assert_eq!(state.pc, 4, "{name}");
            r.r = state.r;
            r.v = state.v;
            r.fpcr = state.fpcr;
            r.fpsr = state.fpsr;
            r.flags.copy_from_slice(&state.flags[..4]);
            let want = u64::from_str_radix(expected.next().unwrap(), 16).unwrap();
            if r.digest(word.into()) != want {
                let got = r.fpsr;
                let flags = (0..256).find(|mask| {
                    r.fpsr = (got & !255) | mask;
                    r.digest(word.into()) == want
                });
                if bad < 12 {
                    eprintln!(
                        "{name} {index} fpsr {got:x} expected {flags:?}, v0 {:x?} source {:x?}",
                        r.v[0], r.v[1]
                    );
                }
                bad += 1;
            }
        }
        assert_eq!(expected.next(), None);
    }
    assert_eq!(bad, 0);
    assert_eq!(recorded.next(), None);
}
