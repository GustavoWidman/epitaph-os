//! What the tests do to controllers.

use alloc::vec;

use super::*;
use crate::{dma, pci, sched, sync::SpinLock};

/// The controller that was found last.
pub(super) static FOUND: SpinLock<Option<Arc<Controller>>> = SpinLock::new(None);

/// Gives up the machine's controller, whose disk fails from then on, and
/// finds it and its disk once more.
pub fn find_again() -> Result<(), &'static str> {
    let old = FOUND.lock().take().ok_or("no NVMe controller")?;
    old.give_up("a test finds it again");
    let devices = device::all();
    let mut functions = devices.iter().filter_map(|device| match &device.what {
        What::Pci(function) if function.class == CLASS => {
            let function = function.clone();
            Some((device, function))
        }
        _ => None,
    });
    let (device, function) = functions.next().ok_or("no NVMe function")?;
    probe(device, function)
}

/// A disk, and the controller it is on.
pub type Attached = (Arc<dyn Driver>, Arc<dyn Watched>);

/// A disk of a controller that was unplugged while it ran: its registers read
/// as ones. It says that it may take two seconds to stop.
pub fn unplugged() -> Result<Attached, &'static str> {
    let registers = pci::nowhere().ok_or("a device in every place")?;
    let controller = attached(registers.clone(), registers)?;
    let disk = Namespace {
        controller: controller.clone(),
        id: 1,
        block_shift: 0,
    };
    Ok((Arc::new(disk), controller))
}

/// A controller with one queue, which has these registers. It says that it may
/// take two seconds to stop.
fn attached(registers: Registers, doorbells: Registers) -> Result<Arc<Controller>, &'static str> {
    const ENTRIES: u16 = 8;
    const TWO_SECONDS: u64 = 4 << 24;
    let config: &'static Shared = Box::leak(Box::new(Shared::new(nvme::PAGE as usize)?));
    let (pair, memory) = allocate_pair(ENTRIES)?;
    let queue = Queue {
        state: State::Live,
        ..Queue::new(ENTRIES)?
    };
    Ok(Arc::new(Controller {
        function: Function::simulated(config),
        // No number of one that was found.
        index: u32::MAX,
        registers,
        doorbells,
        capabilities: Capabilities(TWO_SECONDS | u64::from(ENTRIES - 1)),
        admin: Mutex::new(Admin {
            pair,
            memory,
            page: Shared::new(nvme::PAGE as usize)?,
            lent: None,
        }),
        queues: Once::initialized(vec![IrqSpinLock::new(queue)]),
        shutdown: Once::new(),
        is_shut_down: AtomicBool::new(false),
    }))
}

/// What a controller that a test plays is told.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Told {
    Lent {
        is_returned: bool,
        pages: u32,
        /// The address and the pages of each block.
        blocks: Vec<[u64; 2]>,
    },
    TakenBack,
    ShutDown,
}

/// A controller that a test plays. It has every admin command succeed, or
/// refuses memory, and knows no others.
struct Played {
    registers: &'static Shared,
    refuses: bool,
    told: SpinLock<Vec<Told>>,
    is_over: AtomicBool,
}

impl Played {
    fn run(&self) {
        // Where the admin queue is, its size, what was read of it, and the
        // phase of what is written.
        let (mut queue, mut size, mut head, mut phase) = ([0; 2], 1, 0, 1);
        let mut before = 0;
        while !self.is_over.load(Ordering::Acquire) {
            let control: u32 = self.registers.load(CC);
            let is_new = |bit| control & bit != 0 && before & bit == 0;
            if is_new(CC_ENABLE) {
                queue = [ASQ, ACQ].map(|register| {
                    let halves = [0, 4].map(|half| self.registers.load::<u32>(register + half));
                    u64::from(halves[0]) | u64::from(halves[1]) << 32
                });
                size = (self.registers.load::<u32>(AQA) & 0xfff) + 1;
                (head, phase) = (0, 1);
                self.registers.store(DOORBELLS, 0u32);
            }
            let mut status = control & CC_ENABLE;
            if is_new(CC_SHUTDOWN) {
                self.told.lock().push(Told::ShutDown);
            }
            if control & CC_SHUTDOWN != 0 {
                status |= CSTS_SHUTDOWN_DONE;
            }
            self.registers.store(CSTS, status);
            before = control;
            while control & CC_ENABLE != 0 && head != self.registers.load::<u32>(DOORBELLS) {
                let at = queue[0] + 64 * u64::from(head);
                let command: [u32; 16] =
                    core::array::from_fn(|word| dma::device_load(at + 4 * word as u64));
                let status = u32::from(!self.takes(&command));
                let at = queue[1] + 16 * u64::from(head);
                dma::device_store(at, 0u32);
                dma::device_store(at + 12, command[0] >> 16 | phase << 16 | status << 17);
                head = (head + 1) % size;
                phase ^= u32::from(head == 0);
            }
            sched::sleep(Duration::from_micros(100));
        }
    }

    fn takes(&self, command: &[u32; 16]) -> bool {
        const SET_FEATURES: u32 = 0x09;
        const HOST_MEMORY: u32 = 0x0d;
        if (command[0] & 0xff, command[10]) != (SET_FEATURES, HOST_MEMORY) {
            return true;
        }
        let list = u64::from(command[13]) | u64::from(command[14]) << 32;
        let words = |at| [0, 8].map(|word| dma::device_load(list + 16 * at + word));
        self.told.lock().push(match command[11] & 1 {
            0 => Told::TakenBack,
            _ => Told::Lent {
                is_returned: command[11] & 2 != 0,
                pages: command[12],
                blocks: (0..u64::from(command[15])).map(words).collect(),
            },
        });
        !self.refuses
    }
}

/// A controller gets the memory that it asks for, gets the same once more after
/// a reset, and has given it back before it is told to shut down. One that
/// refuses it goes on without.
pub fn lends_memory() -> Result<(), &'static str> {
    let ends = [false, true].map(|refuses| {
        let memory = Shared::new(DOORBELLS + nvme::PAGE as usize)?;
        let registers: &'static Shared = Box::leak(Box::new(memory));
        let played = Arc::new(Played {
            registers,
            refuses,
            told: SpinLock::new(Vec::new()),
            is_over: AtomicBool::new(false),
        });
        let device = played.clone();
        sched::spawn("ktest", move || device.run()).map_err(|_| "cannot spawn a thread")?;
        let end = lends_to(&played);
        played.is_over.store(true, Ordering::Release);
        end
    });
    ends.into_iter().collect()
}

fn lends_to(played: &Played) -> Result<(), &'static str> {
    const WANTED: HostMemory = HostMemory {
        preferred: 1500,
        least: 100,
        least_block: 4,
        most_blocks: 0,
    };
    let registers = Registers::simulated(played.registers);
    let doorbells = registers.window(DOORBELLS, nvme::PAGE as usize)?;
    let controller = attached(registers, doorbells)?;
    {
        let mut admin = controller.admin.lock();
        controller.enable(&mut admin)?;
        admin.lent = Lent::new(&WANTED);
        controller.lend(&mut admin, false)?;
        if admin.lent.is_none() != played.refuses {
            return Err("whether the memory stays lent");
        }
    }
    controller.reset(&mut controller.admin.lock(), &|_| false);
    if controller.queues()[0].lock().state != State::Live {
        return Err("the controller does not come back");
    }
    let disk = Namespace {
        controller: controller.clone(),
        id: 1,
        block_shift: 0,
    };
    disk.shut_down(crate::block::Shutdown::NextKernel);
    if controller.admin.lock().lent.is_some() {
        return Err("the memory stays lent after the end");
    }

    let told = played.told.lock().clone();
    let is_right = |lent: &Told, is_again| match lent {
        Told::Lent {
            is_returned,
            pages,
            blocks,
        } => {
            let sum: u64 = blocks.iter().map(|block| block[1]).sum();
            let is_whole = |&[at, pages]: &[u64; 2]| at != 0 && at % (pages * nvme::PAGE) == 0;
            *is_returned == is_again
                && (*pages, sum) == (WANTED.preferred, WANTED.preferred.into())
                && blocks.iter().all(is_whole)
        }
        _ => false,
    };
    let is_right = match &told[..] {
        [first, Told::ShutDown] if played.refuses => is_right(first, false),
        [first, second, Told::TakenBack, Told::ShutDown] if !played.refuses => {
            let blocks = |told: &Told| match told {
                Told::Lent { blocks, .. } => blocks.clone(),
                _ => Vec::new(),
            };
            is_right(first, false) && is_right(second, true) && blocks(first) == blocks(second)
        }
        _ => false,
    };
    if !is_right {
        kprintln!("the controller was told {told:x?}");
        return Err("the controller was told something else");
    }
    Ok(())
}
