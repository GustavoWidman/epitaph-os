use super::sample;
use crate::{
    parts::{PciFunction, PciRegion},
    Record,
};

fn after(change: impl FnOnce(&mut Vec<PciFunction>)) -> String {
    let mut record = sample::x86();
    change(&mut record.pci_functions);
    let checked = sample::check(&record);
    checked.map_or_else(|error| error.to_string(), |()| "fits".into())
}

#[test]
fn functions_are_in_order_with_regions_that_can_be() {
    assert_eq!(after(|_| ()), "fits");
    assert_eq!(after(|all| all[0].regions.clear()), "fits");
    let region = |change: fn(&mut PciRegion)| after(|all| change(&mut all[0].regions[1]));
    let wanted = "PCI function: a region that cannot be";
    assert_eq!(region(|own| own.len = 0), wanted);
    assert_eq!(region(|own| own.len = 0x3000), wanted);
    assert_eq!(region(|own| own.len = 0x8000), wanted);
    assert_eq!(region(|own| own.start = 0), wanted);
    assert_eq!(region(|own| own.register = 1), wanted);
    assert_eq!(region(|own| own.register = 6), wanted);
    let first = |all: &mut Vec<PciFunction>| {
        let bridge = PciFunction {
            address: 0,
            model: 0x29c0_8086,
            regions: Vec::new(),
        };
        all.insert(0, bridge);
    };
    assert_eq!(after(first), "fits");
    let twice = |all: &mut Vec<PciFunction>| all.push(all[0].clone());
    assert_eq!(after(twice), "PCI function: functions out of order");
}

#[test]
fn a_region_is_as_long_as_it_was_where_it_was() {
    let Record { pci_functions, .. } = sample::x86();
    let own = &pci_functions[0];
    assert_eq!(own.len_of(1, 0xfebd_5000, 0), Some(0x1000));
    assert_eq!(own.len_of(4, 0x70_0000_c000, 0b1100), Some(0x4000));
    assert_eq!(own.len_of(4, 0x70_0001_0000, 0b1100), None);
    assert_eq!(own.len_of(4, 0x70_0000_c000, 0b0100), None);
    assert_eq!(own.len_of(0, 0xfebd_5000, 0), None);
}
