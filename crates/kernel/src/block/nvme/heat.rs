//! How hot an SSD is, from its health log.

use ::nvme::{celsius, Query, Temperatures};
use abi::Errno;

use super::*;
use crate::{
    hwmon::{self, Sensor},
    time::Instant,
};

/// How long what the controller said last is good for, as on Linux. Everybody
/// may read the files, and each time would be a command.
const FRESH: Duration = Duration::from_secs(1);

/// What the controller said last, and when.
struct Last(Instant, Temperatures);

/// Adds the sensors of the controller that is the device `on`, if it has a
/// health log.
pub(super) fn watch(on: &Arc<Device>, controller: &Arc<Controller>, limits: &nvme::Controller) {
    let Ok(first) = controller.temperatures() else {
        return;
    };
    let composite = Sensor {
        number: 1,
        label: "Composite".into(),
        max: limits.warm.map(celsius),
        crit: limits.hot.map(celsius),
    };
    let others = (1..first.0.len()).filter(|&index| first.0[index] != 0);
    let others = others.map(|index| Sensor {
        number: index + 1,
        label: format!("Sensor {index}"),
        max: None,
        crit: None,
    });
    let sensors = core::iter::once(composite).chain(others).collect();
    let last = Mutex::new(Last(time::now(), first));
    let controller = controller.clone();
    let read = move |number: usize| {
        let mut last = last.lock();
        if time::now().saturating_duration_since(last.0) > FRESH {
            let new = controller.temperatures()?;
            *last = Last(time::now(), new);
        }
        Ok(celsius(last.1 .0[number - 1]))
    };
    hwmon::add(on, "nvme", sensors, Box::new(read));
}

impl Controller {
    fn temperatures(&self) -> Result<Temperatures, Errno> {
        let (done, page) = self.answer(&Query::health())?;
        match done.status {
            0 => Ok(Temperatures::read(&page)),
            _ => Err(Errno::EIO),
        }
    }
}
