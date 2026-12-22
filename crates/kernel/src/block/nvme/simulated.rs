//! What the tests do to controllers.

use alloc::vec;

use super::*;
use crate::{pci, sync::SpinLock};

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

/// A disk, and the controller it is on.
pub type Attached = (Arc<dyn Driver>, Arc<dyn Watched>);

/// A disk of a controller that was unplugged while it ran: its registers read
/// as ones. It says that it may take two seconds to stop.
pub fn unplugged() -> Result<Attached, &'static str> {
    const ENTRIES: u16 = 8;
    const TWO_SECONDS: u64 = 4 << 24;
    let config: &'static Shared = Box::leak(Box::new(Shared::new(nvme::PAGE as usize)?));
    let registers = pci::nowhere().ok_or("a device in every place")?;
    let (pair, memory) = allocate_pair(ENTRIES)?;
    let queue = Queue {
        state: State::Live,
        ..Queue::new(ENTRIES)?
    };
    let controller = Arc::new(Controller {
        function: Function::simulated(config),
        // No number of one that was found.
        index: u32::MAX,
        registers: registers.clone(),
        doorbells: registers,
        capabilities: Capabilities(TWO_SECONDS | u64::from(ENTRIES - 1)),
        admin: Mutex::new(Admin {
            pair,
            memory,
            page: Shared::new(nvme::PAGE as usize)?,
        }),
        queues: Once::initialized(vec![IrqSpinLock::new(queue)]),
        shutdown: Once::new(),
        is_shut_down: AtomicBool::new(false),
    });
    let disk = Namespace {
        controller: controller.clone(),
        id: 1,
        block_shift: 0,
    };
    Ok((Arc::new(disk), controller))
}
