//! The receive threads of the machine's Intel cards.

use core::sync::atomic::Ordering;

use super::CARDS;
use crate::{
    sched,
    test::{
        check,
        sched::{shares_cpu_in_flood, shares_cpu_with_interrupts},
        Test, TestResult,
    },
};

pub(crate) const TESTS: &[Test] = &[
    ("flood_beside_a_program", flood_beside_a_program),
    ("interrupts_beside_a_program", interrupts_beside_a_program),
];

/// While frames never end, the thread of a card that takes them shares its CPU
/// with a thread that never rests, and neither has it for itself.
fn flood_beside_a_program() -> TestResult {
    let cards = CARDS.lock().clone();
    check(!cards.is_empty(), "no Intel network card")?;
    for card in &cards {
        let pair = card.pairs.first().ok_or("no queues")?;
        let receiver = pair.worker.get().ok_or("no receive thread")?;
        shares_cpu_in_flood(receiver, pair.cpu, || {
            pair.scheduled.store(true, Ordering::Release);
            sched::wake(receiver);
        })?;
    }
    Ok(())
}

/// A program gets a part of the CPU that serves the interrupts of a card.
fn interrupts_beside_a_program() -> TestResult {
    let card = CARDS
        .lock()
        .first()
        .cloned()
        .ok_or("no Intel network card")?;
    let pair = card.pairs.first().ok_or("no queues")?;
    let receiver = pair.worker.get().ok_or("no receive thread")?;
    let net = card.clone();
    shares_cpu_with_interrupts(receiver, pair.cpu, move || {
        net.receive(0);
        !net.pairs[0].polling.load(Ordering::Acquire)
    })
}
