//! What the tests do to controllers.

use super::*;
use crate::sync::SpinLock;

/// The controller that was found last.
pub(super) static FOUND: SpinLock<Option<Arc<Controller>>> = SpinLock::new(None);

/// Gives up the machine's controller, whose disk fails from then on, and
/// finds it and its disk once more.
pub fn find_again() -> Result<(), &'static str> {
    let old = FOUND.lock().take().ok_or("no NVMe controller")?;
    old.give_up("a test finds it again");
    let devices = device::all().into_iter();
    let mut functions = devices.filter_map(|device| match &device.what {
        What::Pci(function) if function.class() == CLASS => {
            let function = function.clone();
            Some((device, function))
        }
        _ => None,
    });
    let (device, function) = functions.next().ok_or("no NVMe function")?;
    probe(&device, function)
}
