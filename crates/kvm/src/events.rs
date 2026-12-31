//! Which interrupt or exception a CPU of a guest gets next, and what the
//! kernel has to wait for if it cannot get it yet.

use abi::Errno;

/// Vectors that the CPU treats in ways of their own.
const DOUBLE_FAULT: u8 = 8;
const PAGE_FAULT: u8 = 14;

/// Something that the CPU goes to a handler for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Interrupt(u8),
    Nmi,
    /// With its error code, if it has one.
    Exception(u8, Option<u32>),
}

/// Three exceptions, each while the CPU went to the handler of the one before.
/// A real CPU stops there, and a board resets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shutdown;

/// Whether the guest takes interrupts, by its own registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Open {
    /// `RFLAGS.IF`.
    pub interrupts: bool,
    /// After `sti` and a load of SS, no interrupt comes for one instruction.
    pub shadow: bool,
}

/// How to enter the guest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub event: Option<Event>,
    /// Leave it once it takes interrupts.
    pub until_open: bool,
    /// Leave it when it is about to return from an NMI.
    pub until_return: bool,
    /// Leave it after one instruction.
    pub one_step: bool,
    /// Leave it as soon as it has the event, as another waits.
    pub at_once: bool,
}

/// What waits for one CPU of a guest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Events {
    /// The guest was left on the way to its handler.
    broken_off: Option<Event>,
    exception: Option<(u8, Option<u32>)>,
    interrupt: Option<u8>,
    nmis: u8,
    /// From the start of an NMI's handler until it returned.
    in_nmi: bool,
    /// Where the `iret` is with which it is about to.
    returning: Option<u64>,
}

/// [`Events`] as an owner reads and sets them, to move a guest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Waiting {
    pub exception: Option<(u8, Option<u32>)>,
    pub interrupt: Option<u8>,
    /// An NMI on the way to its handler.
    pub has_nmi: bool,
    /// How many more there are.
    pub nmis: u8,
    pub in_nmi: bool,
}

impl Events {
    pub fn waiting(&self) -> Waiting {
        let mut waiting = Waiting {
            exception: self.exception,
            interrupt: self.interrupt,
            has_nmi: false,
            nmis: self.nmis,
            in_nmi: self.in_nmi,
        };
        match self.broken_off {
            Some(Event::Exception(vector, error)) => waiting.exception = Some((vector, error)),
            Some(Event::Interrupt(vector)) => waiting.interrupt = Some(vector),
            Some(Event::Nmi) => waiting.has_nmi = true,
            None => {}
        }
        waiting
    }

    /// Has the guest get these and nothing else.
    pub fn set_waiting(&mut self, waiting: &Waiting) {
        *self = Events {
            broken_off: waiting.has_nmi.then_some(Event::Nmi),
            exception: waiting.exception,
            interrupt: waiting.interrupt,
            nmis: waiting.nmis.min(2),
            in_nmi: waiting.in_nmi || waiting.has_nmi,
            returning: None,
        };
    }

    /// The owner sends an interrupt. Its controller has only one at a time on
    /// the way.
    pub fn interrupt(&mut self, vector: u8) -> Result<(), Errno> {
        if self.interrupt.is_some() || matches!(self.broken_off, Some(Event::Interrupt(_))) {
            return Err(Errno::EEXIST);
        }
        self.interrupt = Some(vector);
        Ok(())
    }

    /// A CPU notes one more while it handles an NMI, and no third.
    pub fn nmi(&mut self) {
        let most = if self.in_nmi { 1 } else { 2 };
        self.nmis = most.min(self.nmis + 1);
    }

    /// The guest did something that gets it an exception. If it was on the way
    /// to the handler of another, both together may be a double fault.
    pub fn raise(&mut self, vector: u8, error: Option<u32>) -> Result<(), Shutdown> {
        let before = match self.broken_off.take() {
            Some(Event::Exception(vector, _)) => Some(vector),
            // These come again after the exception.
            Some(Event::Interrupt(vector)) => {
                // None waits, as this one was the only one.
                self.interrupt = Some(vector);
                None
            }
            Some(Event::Nmi) => {
                self.in_nmi = false;
                self.nmi();
                None
            }
            None => self.exception.map(|(vector, _)| vector),
        };
        let is_double = match before {
            Some(DOUBLE_FAULT) => return Err(Shutdown),
            Some(PAGE_FAULT) => is_of_segments(vector) || vector == PAGE_FAULT,
            Some(before) => is_of_segments(before) && is_of_segments(vector),
            None => false,
        };
        self.exception = Some(match is_double {
            true => (DOUBLE_FAULT, Some(0)),
            false => (vector, error),
        });
        Ok(())
    }

    /// What the guest gets now. `asks_for_open` has it left once it takes
    /// interrupts, as its owner has one.
    pub fn enter(&mut self, open: Open, asks_for_open: bool) -> Plan {
        let event = self.next(open);
        let waits = self.exception.is_some();
        // Behind the end of the last NMI's handler, or behind the event.
        let nmi_waits = self.nmis > 0 && (!self.in_nmi || self.returning.is_some());
        Plan {
            event,
            until_open: asks_for_open || self.interrupt.is_some(),
            until_return: self.in_nmi && self.returning.is_none(),
            // The flag for it would be on the stack of the event's handler.
            one_step: nmi_waits && event.is_none(),
            at_once: event.is_some() && (waits || nmi_waits),
        }
    }

    fn next(&mut self, open: Open) -> Option<Event> {
        if let Some(event) = self.broken_off.take() {
            return Some(event);
        }
        if let Some((vector, error)) = self.exception.take() {
            return Some(Event::Exception(vector, error));
        }
        if self.nmis > 0 && !self.in_nmi && !open.shadow {
            self.nmis -= 1;
            self.in_nmi = true;
            self.returning = None;
            return Some(Event::Nmi);
        }
        if open.interrupts && !open.shadow {
            return self.interrupt.take().map(Event::Interrupt);
        }
        None
    }

    /// The guest was left before the instruction at `rip`, and maybe on the
    /// way to the handler of an event. Not one that an instruction made, such
    /// as `int3`, as that one runs again.
    pub fn left(&mut self, rip: u64, broken_off: Option<Event>) {
        self.broken_off = broken_off;
        if self.returning.is_some_and(|iret| iret != rip) {
            self.returning = None;
            self.in_nmi = false;
        }
    }

    /// The guest was left before the `iret` at `rip`, for
    /// [`Plan::until_return`].
    pub fn returns(&mut self, rip: u64) {
        self.returning = Some(rip);
    }

    /// Whether the owner may send an interrupt that the guest gets at once.
    pub fn takes_interrupt(&self, open: Open) -> bool {
        let is_free = self.broken_off.is_none() && self.exception.is_none();
        is_free && self.interrupt.is_none() && open.interrupts && !open.shadow
    }

    /// Whether something ends a `hlt`.
    pub fn wakes(&self, interrupts: bool) -> bool {
        self.nmis > 0 && !self.in_nmi || self.interrupt.is_some() && interrupts
    }
}

/// Division, and all that is wrong with a segment: two of these in a row are a
/// double fault.
fn is_of_segments(vector: u8) -> bool {
    matches!(vector, 0 | 10..=13)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPEN: Open = Open {
        interrupts: true,
        shadow: false,
    };
    const MASKED: Open = Open {
        interrupts: false,
        shadow: false,
    };
    const SHADOW: Open = Open {
        interrupts: true,
        shadow: true,
    };
    const NOTHING: Plan = Plan {
        event: None,
        until_open: false,
        until_return: false,
        one_step: false,
        at_once: false,
    };

    fn with(event: Event) -> Plan {
        Plan {
            event: Some(event),
            ..NOTHING
        }
    }

    #[test]
    fn an_interrupt_waits_until_the_guest_takes_it() {
        let mut events = Events::default();
        assert!(events.takes_interrupt(OPEN));
        assert!(!events.takes_interrupt(MASKED) && !events.takes_interrupt(SHADOW));
        events.interrupt(0x30).unwrap();
        assert_eq!(events.interrupt(0x31), Err(Errno::EEXIST));
        assert!(!events.takes_interrupt(OPEN));
        assert!(events.wakes(true) && !events.wakes(false));
        let waits = Plan {
            until_open: true,
            ..NOTHING
        };
        assert_eq!(events.enter(MASKED, false), waits);
        assert_eq!(events.enter(SHADOW, false), waits);
        assert_eq!(events.enter(OPEN, false), with(Event::Interrupt(0x30)));
        assert_eq!(events.enter(OPEN, false), NOTHING);
        assert_eq!(events.enter(MASKED, true), waits);
    }

    #[test]
    fn what_was_broken_off_comes_first() {
        let mut events = Events::default();
        events.interrupt(0x30).unwrap();
        let fault = Event::Exception(PAGE_FAULT, Some(2));
        events.left(0x1000, Some(fault));
        let plan = Plan {
            until_open: true,
            ..with(fault)
        };
        // Whether the guest takes interrupts says nothing of what it has begun.
        assert_eq!(events.enter(MASKED, false), plan);
        let interrupt = Some(Event::Interrupt(0x30));
        assert_eq!(events.enter(OPEN, false).event, interrupt);
        events.left(0x1000, interrupt);
        assert_eq!(events.interrupt(0x31), Err(Errno::EEXIST));
        assert_eq!(events.enter(MASKED, false).event, interrupt);
        assert_eq!(events.interrupt(0x31), Ok(()));
    }

    #[test]
    fn an_nmi_waits_for_the_end_of_the_last() {
        let mut events = Events::default();
        events.nmi();
        assert!(events.wakes(false));
        let step = Plan {
            one_step: true,
            ..NOTHING
        };
        assert_eq!(events.enter(SHADOW, false), step);
        let handles = Plan {
            until_return: true,
            ..NOTHING
        };
        let nmi = Plan {
            event: Some(Event::Nmi),
            ..handles
        };
        assert_eq!(events.enter(MASKED, false), nmi);
        (0..3).for_each(|_| events.nmi());
        assert!(!events.wakes(false));
        assert_eq!(events.enter(MASKED, false), handles);
        events.returns(0x2000);
        assert_eq!(events.enter(MASKED, false), step);
        // Still before it, such as for an interrupt of the machine.
        events.left(0x2000, None);
        assert_eq!(events.enter(MASKED, false), step);
        events.left(0x3000, None);
        assert_eq!(events.enter(MASKED, false), nmi);
        // One was noted, whatever came.
        events.returns(0x2000);
        events.left(0x3000, None);
        assert_eq!(events.enter(MASKED, false), NOTHING);
    }

    #[test]
    fn two_that_wait_come_one_after_the_other() {
        let mut events = Events::default();
        events.nmi();
        events.raise(13, Some(0)).unwrap();
        let plan = events.enter(MASKED, false);
        assert_eq!(plan.event, Some(Event::Exception(13, Some(0))));
        assert!(plan.at_once && !plan.one_step);
        events.left(0x1000, None);
        assert_eq!(events.enter(MASKED, false).event, Some(Event::Nmi));
    }

    #[test]
    fn faults_on_the_way_to_a_handler_add_up() {
        const GP: u8 = 13;
        const DOUBLE: Result<Event, Shutdown> = Ok(Event::Exception(DOUBLE_FAULT, Some(0)));
        let raised = |vector: u8| Ok(Event::Exception(vector, Some(7)));
        for (first, second, wanted) in [
            (GP, GP, DOUBLE),
            (0, 11, DOUBLE),
            (PAGE_FAULT, GP, DOUBLE),
            (PAGE_FAULT, PAGE_FAULT, DOUBLE),
            (GP, PAGE_FAULT, raised(PAGE_FAULT)),
            (1, GP, raised(GP)),
            (GP, 1, raised(1)),
            (6, 17, raised(17)),
            (DOUBLE_FAULT, GP, Err(Shutdown)),
        ] {
            let mut events = Events::default();
            events.left(0, Some(Event::Exception(first, Some(1))));
            let raised = events.raise(second, Some(7));
            let found = raised.map(|()| events.enter(OPEN, false).event.unwrap());
            assert_eq!(found, wanted, "{first} and {second}");
            assert_eq!(events.enter(OPEN, false), NOTHING);
        }
    }

    #[test]
    fn a_fault_on_the_way_to_an_interrupt_goes_before_it() {
        for (event, fault_waits) in [(Event::Interrupt(0x30), false), (Event::Nmi, true)] {
            let mut events = Events::default();
            events.left(0, Some(event));
            events.raise(17, Some(0)).unwrap();
            let plan = events.enter(MASKED, false);
            assert_eq!(plan.event, Some(Event::Exception(17, Some(0))));
            assert_eq!(plan.at_once, fault_waits);
            events.left(0, None);
            assert_eq!(events.enter(OPEN, false).event, Some(event));
        }
    }

    /// What an owner reads before the guest had everything, and sets on
    /// another CPU, gets there in the same order.
    #[test]
    fn events_move_to_another_cpu() {
        let mut events = Events::default();
        assert_eq!(events.interrupt(0x30), Ok(()));
        events.nmi();
        events.nmi();
        assert_eq!(events.enter(OPEN, false).event, Some(Event::Nmi));
        // The CPU left the guest on the way to the handler.
        events.left(0, Some(Event::Nmi));
        let mut other = Events::default();
        other.set_waiting(&events.waiting());
        for events in [&mut events, &mut other] {
            let plan = events.enter(OPEN, false);
            assert_eq!(plan.event, Some(Event::Nmi));
            events.left(0, None);
            assert_eq!(events.enter(MASKED, false).event, None);
            events.returns(7);
            events.left(8, None);
            assert_eq!(events.enter(OPEN, false).event, Some(Event::Nmi));
            events.left(0, None);
            assert_eq!(
                events.enter(OPEN, false).event,
                Some(Event::Interrupt(0x30))
            );
            assert_eq!(events.raise(14, Some(2)), Ok(()));
        }
        assert_eq!(events.waiting(), other.waiting());
        assert_eq!(other.waiting().exception, Some((14, Some(2))));
    }
}
