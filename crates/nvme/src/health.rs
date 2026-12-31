//! The log page in which a controller says how it is.

/// A temperature as sysfs has it, in thousandths of a degree Celsius, from
/// kelvin.
pub fn celsius(kelvin: u16) -> i32 {
    i32::from(kelvin) * 1000 - 273_150
}

/// The temperatures of a controller, in kelvin: the one that stands for it
/// as a whole and those of its sensors, 0 for one that it does not have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Temperatures(pub [u16; 9]);

impl Temperatures {
    /// Reads them from the page that [`crate::Query::health`] brings.
    pub fn read(page: &[u8; 4096]) -> Temperatures {
        const WHOLE: usize = 1;
        const SENSORS: usize = 200;
        Temperatures(core::array::from_fn(|index| {
            let at = match index {
                0 => WHOLE,
                _ => SENSORS + 2 * (index - 1),
            };
            u16::from_le_bytes([page[at], page[at + 1]])
        }))
    }
}
