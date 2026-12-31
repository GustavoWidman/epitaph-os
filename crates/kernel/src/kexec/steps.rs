//! How long each step of the way to the next kernel takes while programs stand
//! still. Both kernels read the same counter of the CPU, and the last one leaves
//! what its steps took in the page that leads to the programs. So the log of
//! the next one has all of them once its programs run.

use handover::{page::Page, steps::Steps};

use crate::{
    arch::{CurrentArch, Platform},
    block, log,
    sync::IrqSpinLock,
    time,
};

static WAY: IrqSpinLock<Way> = IrqSpinLock::new(Way {
    steps: Steps::NONE,
    requests: [0; 2],
    whole: false,
});

struct Way {
    steps: Steps,
    /// The reads and writes that the disks were done with at the last step.
    requests: [u64; 2],
    /// Those of the last kernel are among them.
    whole: bool,
}

/// The first step begins, as programs come to rest or this kernel starts.
pub fn begin() {
    let requests = block::finished();
    let mut way = WAY.lock();
    way.steps.start(CurrentArch::clock_ticks());
    way.requests = requests;
}

/// The step `name` is over, and the next one begins. This works from the first
/// line of the kernel to the last one.
pub fn end(name: &str) {
    let requests = block::finished();
    let mut way = WAY.lock();
    let since = |at: usize| requests[at].saturating_sub(way.requests[at]) as u32;
    let done = [since(0), since(1)];
    way.steps.add(name, CurrentArch::clock_ticks(), done);
    way.requests = requests;
}

/// Leaves them to the next kernel, which gets `page`.
pub fn leave(page: &mut Page) {
    WAY.lock().steps.write(page);
}

/// Goes on from what the last kernel left in `page`. The first step of this one
/// began as it got control.
pub fn go_on_from(page: &Page) {
    let mut way = WAY.lock();
    let entered = way.steps.begin();
    way.whole = way.steps.go_on_from(page).is_some();
    if way.whole {
        way.steps.add("next kernel entered", entered, [0; 2]);
    }
}

/// Writes them to the log. No console shows each of them: they would push what
/// the programs have there out of sight.
pub fn tell() {
    let us_of = |ticks| time::ticks_to_nanos(ticks) / 1000;
    let step = |at| WAY.lock().steps.took(at);
    for took in (0..).map_while(step) {
        log!(
            Debug,
            "Epitaph took {} us for \"{}\", with {} reads and {} writes of disks",
            us_of(took.ticks),
            took.name(),
            took.reads,
            took.writes
        );
    }
    let whole = {
        let way = WAY.lock();
        way.whole.then(|| way.steps.ticks())
    };
    if let Some(ticks) = whole {
        let us = us_of(ticks);
        log!(Info, "Epitaph had its programs stand still for {us} us");
    }
}
