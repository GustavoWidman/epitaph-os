//! Arm SIMD lanes, reductions and floating-point instructions.

use super::*;

#[test]
fn arm_immediate_float_and_conditional_compare() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    for (word, bits) in [
        (0x1e601000u32, 2f64.to_bits()),
        (0x1e2c1000, u64::from(0.5f32.to_bits())),
    ] {
        cpu.run(Arm, &word.to_le_bytes()).unwrap();
        assert_eq!(cpu.slots[first], bits)
    }
    cpu.slots[Z as usize] = 0;
    cpu.run(Arm, &0x1e20042au32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[C as usize..=V as usize], &[1, 0, 1, 0])
}

#[test]
fn arm_count_reduces_each_byte_independently() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    let source = 0x80f1_01ff_070e_aa00_u64;
    for wide in [true, false] {
        cpu.slots[first] = source;
        cpu.slots[first + 1] = !source;
        let cnt = 0x0e205800 | (u32::from(wide) << 30);
        cpu.run(Arm, &cnt.to_le_bytes()).unwrap();
        let counts = |x: u64| u64::from_le_bytes(x.to_le_bytes().map(|b| b.count_ones() as u8));
        assert_eq!(cpu.slots[first], counts(source));
        assert_eq!(cpu.slots[first + 1], if wide { counts(!source) } else { 0 });
    }
}

#[test]
fn arm_load_replicate_reads_each_field_once() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    cpu.slots[1] = 32;
    cpu.memory[32..40].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    cpu.run(Arm, &0x4d40cc3fu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[first + 62..first + 64], [0x0807060504030201; 2]);
    // LD2R {V31.16B,V0.16B}, [X1], #2 wraps the vector register list.
    cpu.run(Arm, &0x4dffc03fu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[first + 62..first + 64], [0x0101010101010101; 2]);
    assert_eq!(cpu.slots[first..first + 2], [0x0202020202020202; 2]);
    assert_eq!(cpu.slots[1], 34);
}

#[test]
fn arm_shift_accumulate_rotates_both_words() {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    let values = [0x8000_5555_aaaa_0180u64, 0xfedc_ba98_7654_3210];
    cpu.slots[first + 60..first + 62].copy_from_slice(&values);
    for op in [0x4f5157ddu32, 0x6f5117dd] {
        cpu.run(Arm, &op.to_le_bytes()).unwrap();
    }
    assert_eq!(
        cpu.slots[first + 58..first + 60],
        values.map(|v| v.rotate_left(17))
    );
}

#[test]
fn arm_single_lane_and_pairwise_sums() {
    let mut cpu = Cpu::new();
    let vector = crate::VECTOR as usize;
    cpu.slots[2] = 32;
    cpu.memory[32] = 0xab;
    cpu.slots[vector + 60] = u64::MAX;
    // LD1 {V30.B}[1],[X2] leaves every other lane unchanged.
    cpu.run(Arm, &0x0d40045eu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[vector + 60], 0xffff_ffff_ffff_abff);
    // REV32 V30.8B,V30.8B
    cpu.run(Arm, &0x2e200bdeu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[vector + 60], 0xffff_ffff_ffab_ffff);
    // UADDLP V14.8H,V31.16B
    cpu.slots[vector + 62] = 0x0807060504030201;
    cpu.slots[vector + 63] = u64::MAX;
    cpu.run(Arm, &0x6e202beeu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[vector + 28], 0x000f_000b_0007_0003);
    assert_eq!(cpu.slots[vector + 29], 0x01fe_01fe_01fe_01fe);
}

#[test]
fn arm_fused_addend_can_alias_the_destination() {
    let mut cpu = Cpu::new();
    for (change, expected) in [
        (0, 17.0f64),
        (1 << 15, 5.0),
        (1 << 21, -17.0),
        ((1 << 21) | (1 << 15), -5.0),
    ] {
        let code = (0x1f420020u32 | change).to_le_bytes();
        let Exit::Fma(fma) = cpu.run(Arm, &code).unwrap() else {
            panic!()
        };
        let mut state = State::default();
        for (i, value) in [11.0f64, 2.0, 3.0].into_iter().enumerate() {
            state.v[i] = [value.to_bits(), u64::MAX];
        }
        fma.complete(&mut state);
        assert_eq!(state.v[0], [expected.to_bits(), 0]);
    }
}

#[test]
fn arm_move_lane_and_multiply_long() {
    let mut cpu = Cpu::new();
    let vector = crate::VECTOR as usize;
    cpu.slots[vector + 48] = 1;
    // MOV V30.B[7],V24.B[0]
    cpu.run(Arm, &0x6e0f071eu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[vector + 60], 1 << 56);
    cpu.slots[vector + 24] = 0xffff_0000_0000_0000;
    // UMULL V30.4S,V12.4H,V30.4H
    cpu.run(Arm, &0x2e7ec19eu32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[vector + 61], 0x00ffff00_00000000);
}

#[test]
fn arm_vector_reductions_and_conversions() {
    let mut cpu = Cpu::new();
    let v = crate::VECTOR as usize;
    cpu.slots[v] = u64::MAX;
    // UADDLV H0,V0.8B
    cpu.run(Arm, &0x2e303800u32.to_le_bytes()).unwrap();
    assert_eq!(cpu.slots[v], 8 * 255);
    cpu.slots[v + 62] = 1;
    cpu.slots[v + 63] = 2;
    // ADDP D30,V31.2D
    cpu.run(Arm, &0x5ef1bbfeu32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[v + 60..v + 62], &[3, 0]);
    cpu.slots[v] = (-2.75f64).to_bits();
    // FCVTZS D31,D0
    cpu.run(Arm, &0x5ee1b81fu32.to_le_bytes()).unwrap();
    assert_eq!(&cpu.slots[v + 62..v + 64], &[(-2i64) as u64, 0]);
}

#[test]
fn arm_convert_ties_away_from_zero() {
    let mut cpu = Cpu::new();
    for (instruction, value, want) in [
        (0x9e640000u32, (-2.5f64).to_bits(), (-3i64) as u64), // FCVTAS X0,D0
        (0x1e250000, 0.5f32.to_bits().into(), 1),             // FCVTAU W0,S0
    ] {
        cpu.slots[crate::VECTOR as usize] = value;
        cpu.run(Arm, &instruction.to_le_bytes()).unwrap();
        assert_eq!(cpu.slots[0], want);
    }
}

#[test]
fn arm_float_extrema_distinguish_zeros_and_quiet_nan_inputs() {
    let v = crate::VECTOR as usize;
    let mut cpu = Cpu::new();
    for (op, a, b, want, invalid) in [
        (0x1e615800u32, 0, 1u64 << 63, 1u64 << 63, 0), // FMIN
        (0x1e614800, 1u64 << 63, 0, 0, 0),             // FMAX
        (
            0x1e617800,
            f64::NAN.to_bits(),
            3f64.to_bits(),
            3f64.to_bits(),
            0,
        ), // FMINNM
        (
            0x1e614800,
            1f64.to_bits(),
            0x7ff0000000000005,
            0x7ff8000000000005,
            1,
        ),
    ] {
        cpu.slots[v] = a;
        cpu.slots[v + 2] = b;
        cpu.run(Arm, &op.to_le_bytes()).unwrap();
        assert_eq!(
            (cpu.slots[v], cpu.slots[crate::FPSR as usize]),
            (want, invalid)
        );
    }
}

#[test]
fn indexed_multiply_selects_the_register_and_lane_by_element_size() {
    let mut cpu = Cpu::new();
    let v = VECTOR as usize;
    cpu.slots[v + 14] = 0xffff_ffff_0000_0002;
    cpu.slots[v + 26] = 3;
    cpu.run(Arm, &0x4f8d80e7u32.to_le_bytes()).unwrap(); // MUL V7.4S,V7.4S,V13.S[0]
    assert_eq!(cpu.slots[v + 14], 0xffff_fffd_0000_0006);
    cpu.slots[v + 4] = 0x0002_0003_0000_ffff;
    cpu.slots[v + 27] = 0x0004_0000_0000_0000;
    cpu.slots[v + 10] = 1;
    cpu.run(Arm, &0x6f7d0845u32.to_le_bytes()).unwrap(); // MLA V5.8H,V2.8H,V13.H[7]
    assert_eq!(cpu.slots[v + 10], 0x0008_000c_0000_fffd);
}

#[test]
fn exact_rounding_records_discarded_fractions() {
    for (instruction, flags) in [(0x1e674000u32, 16), (0x1e67c000, 0)] {
        let mut cpu = Cpu::new();
        cpu.slots[VECTOR as usize] = 1.25f64.to_bits();
        cpu.slots[crate::FPCR as usize] = 1 << 22; // toward positive infinity
        cpu.run(Arm, &instruction.to_le_bytes()).unwrap();
        assert_eq!(cpu.slots[VECTOR as usize], 2f64.to_bits());
        assert_eq!(cpu.slots[crate::FPSR as usize], flags);
    }
}

#[test]
fn scalar_integer_comparisons_use_the_selected_signedness() {
    let mut cpu = Cpu::new();
    let v = VECTOR as usize;
    cpu.slots[v] = u64::MAX;
    for (instruction, rhs, mask) in [
        (0x7ee13402u32, 1, u64::MAX),     // CMHI
        (0x5ee13402, 1, 0),               // CMGT
        (0x7ee13c02, u64::MAX, u64::MAX), // CMHS
        (0x5ee13c02, u64::MAX, u64::MAX), // CMGE
    ] {
        cpu.slots[v + 2] = rhs;
        cpu.slots[v + 5] = 1;
        cpu.run(Arm, &instruction.to_le_bytes()).unwrap();
        assert_eq!(&cpu.slots[v + 4..v + 6], &[mask, 0]);
    }
}

#[test]
fn arm_conversion_exceptions() {
    for (word, input, output, flags) in [
        (0x9e780000u32, -1.25f64, u64::MAX, 16),
        (0x9e790000, -0.25, 0, 16),
        (0x9e710000, -1.25, 0, 1),
        (0x9e780000, i64::MIN as f64, 1 << 63, 0),
        (0x9e780000, -(i64::MIN as f64), i64::MAX as u64, 1),
        (0x9e790000, f64::INFINITY, u64::MAX, 1),
        (0x9e780000, f64::NAN, 0, 1),
    ] {
        let mut cpu = Cpu::new();
        cpu.slots[VECTOR as usize] = input.to_bits();
        cpu.slots[FPSR as usize] = 2;
        cpu.run(Arm, &word.to_le_bytes()).unwrap();
        assert_eq!(
            (cpu.slots[0], cpu.slots[FPSR as usize]),
            (output, flags | 2),
            "{word:x} {input}"
        );
    }
}

#[test]
fn arm_comparisons_and_rounding_observe_fpcr() {
    let mut cpu = Cpu::new();
    let v = VECTOR as usize;
    cpu.slots[FPCR as usize] = 3 << 24;
    for (word, input, want) in [
        (0x1e612000u32, f64::NAN.to_bits(), 0),
        (0x1e612010, f64::NAN.to_bits(), 1),
        (0x1e612000, 0x7ff0000000000001, 1),
        (0x1e610410, f64::NAN.to_bits(), 0), // FCCMPE EQ, condition false
        (0x1e611410, f64::NAN.to_bits(), 1),
        (0x1e64c000, 1, 128),
        (0x1e615800, 1, 128),
        (0x1e67c000, 0xfff0000000000001, 1),
    ] {
        cpu.slots[Z as usize] = 0;
        cpu.slots[v] = input;
        cpu.slots[FPSR as usize] = 0;
        cpu.run(Arm, &word.to_le_bytes()).unwrap();
        assert_eq!(cpu.slots[FPSR as usize], want, "{word:x}");
        if want == 128 {
            assert_eq!(cpu.slots[v], 0);
        }
        if word == 0x1e67c000 {
            assert_eq!(cpu.slots[v], 0x7ff8000000000000);
        }
    }
}

#[test]
fn fused_element_reads_the_old_destination() {
    for (word, want) in [
        (0x4f801020u32, [3., 4., 5., 6.]),
        (0x4f805020, [-1., 0., 1., 2.]),
        (0x4e21cc20, [5., 6., 7., 8.]),
    ] {
        let mut cpu = Cpu::new();
        let Exit::Fma(op) = cpu.run(Arm, &word.to_le_bytes()).unwrap() else {
            panic!()
        };
        let mut state = State::default();
        let pack = |v: [f32; 4]| {
            [0, 2].map(|n| u64::from(v[n].to_bits()) | u64::from(v[n + 1].to_bits()) << 32)
        };
        state.v[0] = pack([1., 2., 3., 4.]);
        state.v[1] = pack([2.; 4]);
        op.complete(&mut state);
        assert_eq!(state.v[0], pack(want));
    }
}
