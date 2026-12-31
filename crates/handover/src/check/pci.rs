//! Whether the PCI functions of a record may be as it says.

use super::each;
use crate::{
    parts::{PciFunction, PciRegion},
    section::Section,
    Error, Record, Why,
};

/// The registers that say where a function answers.
const REGISTERS: u32 = 6;

pub(super) fn check(record: &Record) -> Result<(), Error> {
    // The first one of a machine is mostly at 0.
    let rise = |one: &PciFunction, next: &PciFunction| one.address < next.address;
    if !record.pci_functions.is_sorted_by(rise) {
        return Err(Why::Value("functions out of order").of(PciFunction::NAME));
    }
    each(&record.pci_functions, |function: &PciFunction| {
        let regions = &function.regions;
        let is_there = |own: &PciRegion| {
            let is_whole = own.len.is_power_of_two() && own.start.is_multiple_of(own.len);
            own.register < REGISTERS && own.start != 0 && is_whole
        };
        let rise = |one: &PciRegion, next: &PciRegion| one.register < next.register;
        match regions.iter().all(is_there) && regions.is_sorted_by(rise) {
            true => Ok(()),
            false => Err("a region that cannot be"),
        }
    })
}
