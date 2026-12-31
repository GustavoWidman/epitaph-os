use thermal::{is_zen, tctl, Target};

#[test]
fn a_zen_processor_counts_in_eighths_of_a_degree() {
    assert_eq!(tctl(691 << 21), 86_375);
    assert_eq!(tctl(0), 0);
    assert_eq!(tctl(0x7ff << 21), 255_875);
}

#[test]
fn a_zen_processor_has_a_range_that_begins_below_zero() {
    let raw = ((45_000 + 49_000) / 125) << 21;
    for range in [1 << 19, 0b11 << 16, 1 << 19 | 0b11 << 16] {
        assert_eq!(tctl(raw | range), 45_000);
    }
    // One of the two bits alone means something else.
    assert_eq!(tctl(raw | 0b01 << 16), 94_000);
    assert_eq!(tctl(raw | 0b10 << 16), 94_000);
    assert_eq!(tctl(1 << 19), 0);
}

#[test]
fn an_intel_processor_counts_down_from_its_most() {
    let target = Target::read(100 << 16 | 10 << 8).unwrap();
    assert_eq!((target.fan, target.most), (90_000, 100_000));
    // The bits around the reading are flags.
    assert_eq!(target.package(0xff80_ffff | 57 << 16), 43_000);
    assert_eq!(Target::read(10 << 8), None);
}

#[test]
fn only_the_functions_of_zen_have_the_register() {
    assert!(is_zen(0x1022, 0x166d));
    assert!(!is_zen(0x8086, 0x166d));
    assert!(!is_zen(0x1022, 0x1603));
}
