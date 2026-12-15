//! A queue pair against a controller simulated in the test.

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::ptr::NonNull;

use nvme::{Command, Completion, Pair};

const SIZE: u16 = 8;

/// The controller's half: it reads commands from the head of the
/// submission queue and writes completions with the phase it is in.
struct Controller {
    areas: [(NonNull<u8>, Layout); 2],
    size: u16,
    read: u16,
    written: u16,
    phase: bool,
}

impl Controller {
    fn new(size: u16) -> (Controller, Pair) {
        let areas = Pair::bytes(size).map(|len| {
            let layout = Layout::from_size_align(len, 4096).unwrap();
            // SAFETY: the layout is not empty.
            let area = NonNull::new(unsafe { alloc_zeroed(layout) }).unwrap();
            (area, layout)
        });
        // SAFETY: the areas are as `Pair::new` asks and outlive the pair.
        let pair = unsafe { Pair::new(size, areas[0].0, areas[1].0) };
        let controller = Controller {
            areas,
            size,
            read: 0,
            written: 0,
            phase: true,
        };
        (controller, pair)
    }

    /// The IDs of the commands up to the doorbell's `tail`.
    fn take(&mut self, tail: u16) -> Vec<u16> {
        let mut ids = Vec::new();
        while self.read != tail {
            // SAFETY: the entry lies in the submission queue.
            let command = unsafe {
                self.areas[0]
                    .0
                    .as_ptr()
                    .cast::<Command>()
                    .add(usize::from(self.read))
                    .read_volatile()
            };
            ids.push((command.0[0] >> 16) as u16);
            self.read = (self.read + 1) % self.size;
        }
        ids
    }

    /// Writes a completion of command `id` with `status` in its 15 bits.
    fn finish(&mut self, id: u16, result: u32, status: u16) {
        // SAFETY: the entry lies in the completion queue.
        unsafe {
            let entry = self.areas[1].0.as_ptr().cast::<[u32; 4]>();
            entry.add(usize::from(self.written)).write_volatile([
                result,
                0,
                0,
                u32::from(status) << 17 | u32::from(self.phase) << 16 | u32::from(id),
            ]);
        }
        self.written += 1;
        if self.written == self.size {
            self.written = 0;
            self.phase = !self.phase;
        }
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        for (area, layout) in self.areas {
            // SAFETY: allocated in `new` with this layout.
            unsafe { dealloc(area.as_ptr(), layout) };
        }
    }
}

fn submit(pair: &mut Pair) -> Option<u16> {
    pair.submit(Command::flush(1))
}

#[test]
fn commands_complete_in_any_order_many_times_around() {
    let (mut controller, mut pair) = Controller::new(SIZE);
    for round in 0..1000u32 {
        let count = 1 + round as usize % (usize::from(SIZE) - 1);
        let slots: Vec<u16> = (0..count).map(|_| submit(&mut pair).unwrap()).collect();
        assert_eq!(pair.complete(), None);
        let mut ids = controller.take(pair.tail());
        assert_eq!(ids.len(), count);
        ids.reverse();
        for &id in &ids {
            controller.finish(id, round, 0);
        }
        for &slot in slots.iter().rev() {
            assert_eq!(
                pair.complete(),
                Some(Completion {
                    slot,
                    result: round,
                    status: 0,
                    permanent: false
                })
            );
        }
        assert_eq!(pair.complete(), None);
        assert_eq!(pair.head(), controller.written);
    }
}

#[test]
fn a_full_queue_takes_no_more_until_a_command_completes() {
    let (mut controller, mut pair) = Controller::new(SIZE);
    for _ in 1..SIZE {
        submit(&mut pair).unwrap();
    }
    assert_eq!((pair.next_slot(), submit(&mut pair)), (None, None));
    let ids = controller.take(pair.tail());
    controller.finish(ids[3], 0, 1 << 14 | 2 << 8 | 0x81);
    let done = pair.complete().unwrap();
    assert_eq!((done.status, done.permanent), (0x281, true));
    assert_eq!(pair.next_slot(), Some(done.slot));
    assert_eq!(submit(&mut pair), Some(done.slot));
}

#[test]
fn completions_that_name_no_command_in_flight_are_dropped() {
    let (mut controller, mut pair) = Controller::new(SIZE);
    submit(&mut pair).unwrap();
    let id = controller.take(pair.tail())[0];
    // A slot past the queue, one never used, and a use that has passed.
    for wrong in [0xffff, SIZE, 3, id.wrapping_sub(0x100), id ^ 0x8000] {
        controller.finish(wrong, 0, 0);
    }
    controller.finish(id, 7, 0);
    assert_eq!(pair.complete().unwrap().result, 7);
    // The same completion once more.
    controller.finish(id, 8, 0);
    assert_eq!(pair.complete(), None);
    assert_eq!(pair.head(), controller.written);
}

#[test]
fn a_queue_of_stray_completions_does_not_hold_the_driver() {
    let (controller, mut pair) = Controller::new(SIZE);
    let entries = controller.areas[1].0.as_ptr().cast::<[u32; 4]>();
    let mut phase = 1;
    for _ in 0..10 {
        // Every entry always new, as a controller that never stops writes.
        for entry in 0..usize::from(SIZE) {
            // SAFETY: the entry lies in the completion queue.
            unsafe { entries.add(entry).write_volatile([0, 0, 0, phase << 16]) };
        }
        phase ^= 1;
        assert_eq!(pair.complete(), None);
    }
}

#[test]
fn a_reset_forgets_every_command() {
    let (mut controller, mut pair) = Controller::new(SIZE);
    for _ in 0..5 {
        submit(&mut pair).unwrap();
    }
    let before = controller.take(pair.tail());
    pair.reset();
    (controller.read, controller.written, controller.phase) = (0, 0, true);
    assert_eq!((pair.tail(), pair.head()), (0, 0));
    let slot = submit(&mut pair).unwrap();
    let after = controller.take(pair.tail());
    assert!(!before.contains(&after[0]), "an ID came back at once");
    controller.finish(before[usize::from(slot)], 0, 0);
    assert_eq!(pair.complete(), None);
    controller.finish(after[0], 0, 0);
    assert_eq!(pair.complete().unwrap().slot, slot);
}
