//! The temperatures of the machine's parts. Each part that has sensors is a
//! device `hwmonN`, whose files programs find under `/sys/class/hwmon`.

use alloc::{boxed::Box, format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};

use abi::Errno;

use crate::{
    device::{self, Device, What},
    sysfs::file::{Files, PAGE},
};

static COUNT: AtomicU32 = AtomicU32::new(0);

/// A sensor, with what it says never changes. Temperatures are in thousandths
/// of a degree Celsius.
pub struct Sensor {
    /// The number in the names of its files, from 1.
    pub number: usize,
    pub label: String,
    /// Where it gets too hot.
    pub max: Option<i32>,
    /// Where the part may break or stops.
    pub crit: Option<i32>,
}

/// Has the sensor of a number say how hot it is.
type Read = Box<dyn Fn(usize) -> Result<i32, Errno> + Send + Sync>;

/// The sensors of one part.
pub struct Monitor {
    /// What kind of part it is, by the name of Linux's driver.
    name: &'static str,
    sensors: Vec<Sensor>,
    read: Read,
}

/// Adds the `sensors` of the device `on`.
pub fn add(on: &Arc<Device>, name: &'static str, sensors: Vec<Sensor>, read: Read) {
    let number = COUNT.fetch_add(1, Ordering::Relaxed);
    let monitor = Monitor {
        name,
        sensors,
        read,
    };
    device::add(Some(on), format!("hwmon{number}"), What::Monitor(monitor));
}

impl Monitor {
    /// What the file `item` of `sensor` says.
    fn say(&self, sensor: &Sensor, item: &str) -> Option<Result<String, Errno>> {
        let number = match item {
            "input" => (self.read)(sensor.number),
            "label" => return Some(Ok(format!("{}\n", sensor.label))),
            "max" => Ok(sensor.max?),
            "crit" => Ok(sensor.crit?),
            _ => return None,
        };
        Some(number.map(|number| format!("{number}\n")))
    }
}

impl Files for Monitor {
    fn directory(&self) -> &str {
        ""
    }

    fn list(&self, emit: &mut dyn FnMut(&str, u32, u64)) {
        emit("name", 0o444, PAGE);
        for sensor in &self.sensors {
            let has = [
                ("crit", sensor.crit.is_some()),
                ("input", true),
                ("label", true),
                ("max", sensor.max.is_some()),
            ];
            for (item, _) in has.iter().filter(|(_, is_there)| *is_there) {
                emit(&format!("temp{}_{item}", sensor.number), 0o444, PAGE);
            }
        }
    }

    fn read(&self, name: &str) -> Option<Result<Vec<u8>, Errno>> {
        if name == "name" {
            return Some(Ok(format!("{}\n", self.name).into_bytes()));
        }
        let (number, item) = name.strip_prefix("temp")?.split_once('_')?;
        let number = number.parse().ok()?;
        let sensor = self.sensors.iter().find(|it| it.number == number)?;
        Some(self.say(sensor, item)?.map(String::into_bytes))
    }

    fn write(&self, _name: &str, _text: &[u8]) -> Option<Result<(), Errno>> {
        None
    }
}
