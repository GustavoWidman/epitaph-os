//! The local interrupt controller of a guest's CPU: its registers, which
//! interrupt comes next, its timer, and what CPUs send each other. Whoever has
//! it brings the interrupts to the CPU and wakes it when the timer is due.
//!
//! Times are nanoseconds of any clock that does not go back. The timer counts
//! one in each, before it divides, as Linux's does.

use crate::Refused;

/// Where every CPU has it at first, and the size of its registers there.
pub const BASE: u64 = 0xfee0_0000;
pub const SIZE: u64 = 0x1000;
/// The registers that there are, each at a multiple of 16 bytes.
pub const REGISTERS: usize = 64;

const ID: usize = 0x02;
const VERSION: usize = 0x03;
const TASK_RANK: usize = 0x08;
const ARBITRATION: usize = 0x09;
const RANK: usize = 0x0a;
const END: usize = 0x0b;
const REMOTE: usize = 0x0c;
const LOGICAL_ID: usize = 0x0d;
const MODEL: usize = 0x0e;
const SPURIOUS: usize = 0x0f;
/// Three sets of 256 bits, by vector: those that the CPU serves, those whose
/// line stays up until they are over, and those that wait.
const SERVED: usize = 0x10;
const LEVEL: usize = 0x18;
const WAITING: usize = 0x20;
const ERRORS: usize = 0x28;
const COMMAND: usize = 0x30;
const COMMAND_TO: usize = 0x31;
const TIMER: usize = 0x32;
const LINE_0: usize = 0x35;
const LINE_1: usize = 0x36;
const ERROR: usize = 0x37;
const TIMER_START: usize = 0x38;
const TIMER_COUNT: usize = 0x39;
const TIMER_DIVIDE: usize = 0x3e;

/// Its generation, and the number of the last entry from [`TIMER`] on.
const VERSION_VALUE: u32 = 0x14 | 5 << 16;
const MASKED: u32 = 1 << 16;
const IS_ON: u32 = 1 << 8;
/// In an entry: a pin that brings what the older controller has.
const EXTERNAL: u32 = 0b111 << 8;
const KIND: u32 = 0b111 << 8;
/// The timer's modes.
const PERIODIC: u32 = 0b01;
const DEADLINE: u32 = 0b10;

/// How often a timer ends at most, if it starts itself again. The guest has the
/// interrupts of a shorter one less often, and does not keep the machine busy.
const SHORTEST_PERIOD: u64 = 200_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Fixed,
    /// For the one that does the least important things of those named.
    Lowest,
    Nmi,
    Init,
    /// The vector is the page to start at.
    Startup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum To {
    Physical(u8),
    Logical(u8),
    /// The CPU that sends it, all of them, and all others.
    Own,
    All,
    Others,
}

/// What a CPU or a device sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    pub kind: Kind,
    pub vector: u8,
    pub to: To,
    /// The line stays up until the CPU says that it is over.
    pub is_level: bool,
}

impl Message {
    /// What a device sends that stores `data` at `address`, if it is one for a
    /// CPU.
    pub fn of_device(address: u64, data: u32) -> Option<Message> {
        if address >> 20 != BASE >> 20 {
            return None;
        }
        let to = (address >> 12) as u8;
        Message::new(
            data,
            if address & 1 << 2 != 0 {
                To::Logical(to)
            } else {
                To::Physical(to)
            },
        )
    }

    fn new(data: u32, to: To) -> Option<Message> {
        let kind = match data >> 8 & 7 {
            0 => Kind::Fixed,
            1 => Kind::Lowest,
            4 => Kind::Nmi,
            5 => Kind::Init,
            6 => Kind::Startup,
            _ => return None,
        };
        let is_level = data & 1 << 15 != 0;
        // The end of the signal that starts CPUs, which none waits for.
        if kind == Kind::Init && is_level && data & 1 << 14 == 0 {
            return None;
        }
        Some(Message {
            kind,
            vector: data as u8,
            to,
            is_level,
        })
    }
}

/// What is to be done after a store to a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    None,
    /// [`Apic::due`] is another.
    Timer,
    Send(Message),
    /// The CPU is through with this interrupt, whose line may still be up.
    Ended(u8),
}

/// When the timer ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    At(u64),
    /// When the guest's TSC is there.
    Tsc(u64),
}

/// What a CPU got beside interrupts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Signals {
    pub nmis: u8,
    pub init: bool,
    pub startup: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Apic {
    registers: [u32; REGISTERS],
    /// By the CPU's own switch, beside the one among the registers.
    is_there: bool,
    /// When the count is at its end, in the modes that count.
    end: Option<u64>,
    /// The TSC that the timer waits for in the other mode, or 0.
    deadline: u64,
    signals: Signals,
}

impl Apic {
    /// As after a reset, for the CPU with the number `id`. That of the first
    /// has the older controller at a pin.
    pub fn new(id: u8, is_first: bool) -> Apic {
        let mut registers = [0; REGISTERS];
        registers[ID] = u32::from(id) << 24;
        registers[VERSION] = VERSION_VALUE;
        registers[MODEL] = u32::MAX;
        registers[SPURIOUS] = 0xff;
        registers[TIMER..=ERROR].fill(MASKED);
        if is_first {
            registers[LINE_0] = EXTERNAL;
        }
        Apic {
            registers,
            is_there: true,
            end: None,
            deadline: 0,
            signals: Signals::default(),
        }
    }

    /// What another CPU does to this one before it starts it.
    pub fn reset(&mut self, is_first: bool) {
        let id = self.id();
        let is_there = self.is_there;
        let signals = self.signals;
        *self = Apic::new(id, is_first);
        (self.is_there, self.signals) = (is_there, signals);
    }

    pub fn id(&self) -> u8 {
        (self.registers[ID] >> 24) as u8
    }

    /// The CPU has it or not from here on.
    pub fn turn(&mut self, is_there: bool) {
        self.is_there = is_there;
    }

    /// Whether it takes interrupts from others than the older controller.
    fn is_on(&self) -> bool {
        self.is_there && self.registers[SPURIOUS] & IS_ON != 0
    }

    // Interrupts.

    fn highest(&self, set: usize) -> Option<u8> {
        let words = self.registers[set..set + 8].iter().enumerate();
        let (at, word) = words.rev().find(|(_, word)| **word != 0)?;
        Some((at * 32) as u8 + word.ilog2() as u8)
    }

    fn has(&self, set: usize, vector: u8) -> bool {
        self.registers[set + usize::from(vector / 32)] & 1 << (vector % 32) != 0
    }

    fn put(&mut self, set: usize, vector: u8, is_there: bool) {
        let word = &mut self.registers[set + usize::from(vector / 32)];
        let bit = 1 << (vector % 32);
        *word = if is_there { *word | bit } else { *word & !bit };
    }

    /// Only interrupts above this come: of what the CPU does and of what it
    /// says that it does, the more important.
    pub fn rank(&self) -> u8 {
        let own = self.registers[TASK_RANK] as u8;
        let served = self.highest(SERVED).unwrap_or(0) & 0xf0;
        if own & 0xf0 >= served {
            own
        } else {
            served
        }
    }

    /// The interrupt that comes next, if the CPU takes any.
    pub fn next(&self) -> Option<u8> {
        let vector = self.highest(WAITING).filter(|_| self.is_on())?;
        (vector & 0xf0 > self.rank() & 0xf0).then_some(vector)
    }

    /// The CPU goes to the handler of [`Apic::next`].
    pub fn take(&mut self) -> Option<u8> {
        let vector = self.next()?;
        self.put(WAITING, vector, false);
        self.put(SERVED, vector, true);
        Some(vector)
    }

    /// Whether an interrupt only waits for the CPU to say that it does
    /// something less important.
    pub fn waits_for_rank(&self) -> bool {
        let vector = self.highest(WAITING).filter(|_| self.is_on());
        let served = self.highest(SERVED).unwrap_or(0) & 0xf0;
        vector.is_some_and(|vector| vector & 0xf0 > served) && self.next().is_none()
    }

    /// Whether the CPU takes the interrupts of the older controller.
    pub fn takes_external(&self) -> bool {
        let line = self.registers[LINE_0];
        !self.is_there || line & (MASKED | KIND) == EXTERNAL
    }

    /// The rank as `CR8` has it, which is the upper half.
    pub fn cr8(&self) -> u64 {
        u64::from(self.registers[TASK_RANK] >> 4 & 0xf)
    }

    /// `cr8` is below 16.
    pub fn set_cr8(&mut self, cr8: u64) {
        if self.cr8() != cr8 {
            self.registers[TASK_RANK] = (cr8 as u32) << 4;
        }
    }

    // Messages.

    /// Whether `to` names this CPU. `is_sender` says whether it sends it.
    pub fn is_named(&self, to: To, is_sender: bool) -> bool {
        match to {
            _ if !self.is_there => false,
            To::Own => is_sender,
            To::All | To::Physical(u8::MAX) | To::Logical(u8::MAX) => true,
            To::Others => !is_sender,
            To::Physical(id) => id == self.id(),
            To::Logical(to) => {
                let own = (self.registers[LOGICAL_ID] >> 24) as u8;
                match self.registers[MODEL] >> 28 {
                    0xf => own & to != 0,
                    0 => own >> 4 == to >> 4 && own & to & 0xf != 0,
                    _ => false,
                }
            }
        }
    }

    /// Whether it may get a [`Kind::Lowest`]. The one with the lowest rank
    /// does.
    pub fn takes_lowest(&self) -> bool {
        self.is_on()
    }

    /// Something comes for the CPU. Returns whether that is new to it.
    pub fn accept(&mut self, message: &Message) -> bool {
        if !self.is_there {
            return false;
        }
        match message.kind {
            Kind::Fixed | Kind::Lowest => {
                if !self.is_on() {
                    return false;
                }
                self.put(LEVEL, message.vector, message.is_level);
                let is_new = !self.has(WAITING, message.vector);
                self.put(WAITING, message.vector, true);
                is_new
            }
            Kind::Nmi => {
                self.signals.nmis = 2.min(self.signals.nmis + 1);
                true
            }
            Kind::Init => {
                (self.signals.init, self.signals.startup) = (true, None);
                true
            }
            Kind::Startup => {
                self.signals.startup = Some(message.vector);
                true
            }
        }
    }

    pub fn signals(&self) -> Signals {
        self.signals
    }

    pub fn take_signals(&mut self) -> Signals {
        core::mem::take(&mut self.signals)
    }

    /// An entry of its own has something for the CPU.
    fn serve(&mut self, entry: usize) {
        let entry = self.registers[entry];
        if entry & MASKED != 0 {
            return;
        }
        let message = Message::new(entry & (KIND | 0xff), To::Own);
        if let Some(
            message @ Message {
                kind: Kind::Fixed | Kind::Nmi,
                ..
            },
        ) = message
        {
            self.accept(&message);
        }
    }

    // The timer.

    fn mode(&self) -> u32 {
        self.registers[TIMER] >> 17 & 0b11
    }

    fn shift(&self) -> u32 {
        let divide = self.registers[TIMER_DIVIDE];
        ((divide & 0b11 | divide >> 1 & 0b100) + 1) & 0b111
    }

    fn period(&self) -> u64 {
        let period = u64::from(self.registers[TIMER_START]) << self.shift();
        match self.mode() {
            PERIODIC if period != 0 => period.max(SHORTEST_PERIOD),
            _ => period,
        }
    }

    /// What is left of the count.
    fn count(&self, now: u64) -> u32 {
        let left = self.end.map_or(0, |end| end.saturating_sub(now));
        let count = match self.mode() {
            PERIODIC if self.period() != 0 && left == 0 => self.passed(now).0 - now,
            _ => left,
        };
        (count >> self.shift()).min(self.registers[TIMER_START].into()) as u32
    }

    /// The first end after `now`, and whether there was one until then.
    fn passed(&self, now: u64) -> (u64, bool) {
        let (end, period) = (self.end.unwrap_or(now), self.period());
        match now.checked_sub(end) {
            Some(late) => (end + (late / period + 1) * period, true),
            None => (end, false),
        }
    }

    /// When [`Apic::expire`] has something to do.
    pub fn due(&self) -> Option<Due> {
        if self.registers[TIMER] & MASKED != 0 {
            return None;
        }
        match self.mode() {
            DEADLINE => (self.deadline != 0).then_some(Due::Tsc(self.deadline)),
            _ => self.end.map(Due::At),
        }
    }

    /// Has the timer bring its interrupt if it is due at `now`, when the
    /// guest's TSC is `tsc`. Returns whether it was.
    pub fn expire(&mut self, now: u64, tsc: u64) -> bool {
        let is_due = match self.due() {
            Some(Due::At(end)) => end <= now,
            Some(Due::Tsc(deadline)) => deadline <= tsc,
            None => false,
        };
        if is_due {
            self.skip(now);
            self.deadline = 0;
            self.serve(TIMER);
        }
        is_due
    }

    /// Goes on with the count from where it is at `now`, with no interrupt for
    /// the ends that there were.
    fn skip(&mut self, now: u64) {
        if self.end.is_some_and(|end| end <= now) {
            let goes_on = self.mode() == PERIODIC && self.period() != 0;
            self.end = goes_on.then(|| self.passed(now).0);
        }
    }

    fn start(&mut self, left: u64, now: u64) {
        let counts = self.mode() != DEADLINE && self.registers[TIMER_START] != 0;
        self.end = counts.then(|| now.saturating_add(left));
    }

    /// The register with which the guest says when its timer ends by the TSC.
    /// It is 0 in the other modes.
    pub fn deadline(&self) -> u64 {
        self.deadline
    }

    pub fn set_deadline(&mut self, tsc: u64) {
        if self.is_there && self.mode() == DEADLINE {
            self.deadline = tsc;
        }
    }

    fn set_timer(&mut self, value: u32, now: u64) {
        self.skip(now);
        let was_deadline = self.mode() == DEADLINE;
        self.registers[TIMER] = value;
        if was_deadline != (self.mode() == DEADLINE) {
            self.registers[TIMER_START] = 0;
            (self.end, self.deadline) = (None, 0);
        }
    }

    // Its registers for the guest.

    /// The four bytes at `offset`, which has them whole or a part of them.
    pub fn load(&self, offset: u64, now: u64) -> u32 {
        let value = match offset as usize >> 4 {
            // None of the CPUs that have 64 bits has these.
            ARBITRATION | REMOTE | END => 0,
            RANK => self.rank().into(),
            TIMER_COUNT => self.count(now),
            at => self.registers.get(at).copied().unwrap_or(0),
        };
        // Between two registers there is nothing.
        match offset & 0xf {
            place @ 0..4 => value >> (8 * place),
            _ => 0,
        }
    }

    /// The guest stores all four bytes of the register at `offset`.
    pub fn store(&mut self, offset: u64, value: u32, now: u64) -> Effect {
        let at = offset as usize >> 4;
        if offset & 0xf != 0 || at >= REGISTERS {
            return Effect::None;
        }
        match at {
            ID | LOGICAL_ID => self.registers[at] = value & 0xff << 24,
            TASK_RANK => self.registers[at] = value & 0xff,
            MODEL => self.registers[at] = value | 0x0fff_ffff,
            END => return self.end_served(),
            SPURIOUS => {
                self.registers[at] = value & 0x3ff;
                if value & IS_ON == 0 {
                    self.skip(now);
                    for entry in &mut self.registers[TIMER..=ERROR] {
                        *entry |= MASKED;
                    }
                    return Effect::Timer;
                }
            }
            ERRORS => self.registers[at] = 0,
            COMMAND => {
                // It is sent at once.
                self.registers[at] = value & !(1 << 12);
                let to = (self.registers[COMMAND_TO] >> 24) as u8;
                let to = match value >> 18 & 0b11 {
                    0 if value & 1 << 11 != 0 => To::Logical(to),
                    0 => To::Physical(to),
                    1 => To::Own,
                    2 => To::All,
                    _ => To::Others,
                };
                return Message::new(value, to).map_or(Effect::None, Effect::Send);
            }
            COMMAND_TO => self.registers[at] = value & 0xff << 24,
            TIMER..=ERROR => {
                let known = match at {
                    TIMER => 0b11 << 17 | 0xff,
                    LINE_0 | LINE_1 => 0b101 << 13 | KIND | 0xff,
                    ERROR => 0xff,
                    _ => KIND | 0xff,
                };
                let is_off = self.registers[SPURIOUS] & IS_ON == 0;
                let value = value & (known | MASKED) | if is_off { MASKED } else { 0 };
                if at == TIMER {
                    self.set_timer(value, now);
                    return Effect::Timer;
                }
                self.registers[at] = value;
            }
            TIMER_START if self.mode() != DEADLINE => {
                self.registers[at] = value;
                self.start(self.period(), now);
                return Effect::Timer;
            }
            TIMER_DIVIDE => {
                let left = self.count(now);
                self.registers[at] = value & 0b1011;
                if self.end.is_some() {
                    self.start(u64::from(left) << self.shift(), now);
                }
                return Effect::Timer;
            }
            _ => {}
        }
        Effect::None
    }

    fn end_served(&mut self) -> Effect {
        let Some(vector) = self.highest(SERVED) else {
            return Effect::None;
        };
        self.put(SERVED, vector, false);
        match self.has(LEVEL, vector) {
            true => Effect::Ended(vector),
            false => Effect::None,
        }
    }

    // Its registers for the owner.

    /// All registers, as the guest would read them.
    pub fn registers(&self, now: u64) -> [u32; REGISTERS] {
        let mut registers = self.registers;
        registers[RANK] = self.rank().into();
        registers[TIMER_COUNT] = self.count(now);
        registers
    }

    /// Has it go on with `registers`, which may come from another machine. If
    /// nothing is left of the count, the timer is due, or starts itself again.
    pub fn set_registers(&mut self, registers: &[u32; REGISTERS], now: u64) {
        self.registers = *registers;
        self.registers[VERSION] = VERSION_VALUE;
        self.registers[ID] &= 0xff << 24;
        for at in [RANK, ARBITRATION, REMOTE, END, TIMER_COUNT] {
            self.registers[at] = 0;
        }
        let left = u64::from(registers[TIMER_COUNT]) << self.shift();
        let left = match (left, self.mode()) {
            (0, PERIODIC) => self.period(),
            (left, _) => left.min(self.period()),
        };
        self.deadline = 0;
        self.start(left, now);
    }
}

/// What a CPU does, as [`Signals`] change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activity {
    Runs,
    /// It waits for an interrupt.
    Halted,
    /// It is off and waits for another CPU to reset it, and after that to say
    /// where it starts.
    Off,
    Reset,
}

/// What a CPU has to do before it runs its guest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Start {
    pub is_reset: bool,
    /// The page to start at.
    pub at: Option<u8>,
}

impl Activity {
    /// Another CPU sent `signals`. The first goes on after a reset, as nobody
    /// starts it.
    pub fn follow(&mut self, signals: &Signals, is_first: bool) -> Start {
        let mut start = Start::default();
        if signals.init {
            start.is_reset = true;
            *self = if is_first {
                Activity::Runs
            } else {
                Activity::Reset
            };
        }
        if *self == Activity::Reset {
            if let Some(page) = signals.startup {
                start.at = Some(page);
                *self = Activity::Runs;
            }
        }
        start
    }

    /// By the numbers of `KVM_SET_MP_STATE`.
    pub fn of(number: u32) -> Result<Activity, Refused> {
        match number {
            0 => Ok(Activity::Runs),
            1 => Ok(Activity::Off),
            2 => Ok(Activity::Reset),
            3 => Ok(Activity::Halted),
            _ => Err(Refused),
        }
    }

    pub fn number(self) -> u32 {
        match self {
            Activity::Runs => 0,
            Activity::Off => 1,
            Activity::Reset => 2,
            Activity::Halted => 3,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const TASK_RANK_AT: u64 = 0x80;
    const END_AT: u64 = 0xb0;
    const TIMER_AT: u64 = 0x320;
    const START_AT: u64 = 0x380;
    const COUNT_AT: u64 = 0x390;
    const DIVIDE_AT: u64 = 0x3e0;
    /// Counts each nanosecond.
    const UNDIVIDED: u32 = 0b1011;

    fn message(kind: Kind, vector: u8) -> Message {
        Message {
            kind,
            vector,
            to: To::Own,
            is_level: false,
        }
    }

    fn on(id: u8) -> Apic {
        let mut apic = Apic::new(id, false);
        assert_eq!(apic.store(0xf0, 0x1ff, 0), Effect::None);
        apic
    }

    fn get(apic: &mut Apic, vector: u8) -> bool {
        apic.accept(&message(Kind::Fixed, vector))
    }

    #[test]
    fn the_most_important_interrupt_comes_first() {
        let mut apic = on(0);
        assert!([0x31, 0x52, 0x55].map(|vector| get(&mut apic, vector)) == [true; 3]);
        assert!(!get(&mut apic, 0x31));
        assert_eq!(apic.take(), Some(0x55));
        // One of the same rank waits until the first is over.
        assert_eq!((apic.take(), apic.rank()), (None, 0x50));
        assert!(!apic.waits_for_rank());
        assert!(get(&mut apic, 0x61));
        assert_eq!(apic.take(), Some(0x61));
        assert_eq!(apic.store(END_AT, 0, 0), Effect::None);
        assert_eq!(apic.rank(), 0x50);
        assert_eq!(apic.store(END_AT, 0, 0), Effect::None);
        assert_eq!(apic.take(), Some(0x52));
        apic.store(END_AT, 0, 0);

        apic.store(TASK_RANK_AT, 0x3f, 0);
        assert_eq!((apic.next(), apic.rank(), apic.cr8()), (None, 0x3f, 3));
        assert!(apic.waits_for_rank());
        // The lower half stays if the rank is the same.
        apic.set_cr8(3);
        assert_eq!(apic.load(TASK_RANK_AT, 0), 0x3f);
        apic.set_cr8(2);
        assert_eq!(apic.load(TASK_RANK_AT, 0), 0x20);
        assert_eq!(apic.take(), Some(0x31));
        // Nothing is left to say that an interrupt is over for.
        apic.store(END_AT, 0, 0);
        assert_eq!(apic.store(END_AT, 0, 0), Effect::None);
    }

    #[test]
    fn a_line_hears_that_its_interrupt_is_over() {
        let mut apic = on(0);
        let line = Message {
            is_level: true,
            ..message(Kind::Fixed, 0x41)
        };
        assert!(apic.accept(&line));
        assert_eq!(apic.take(), Some(0x41));
        assert_eq!(apic.store(END_AT, 0, 0), Effect::Ended(0x41));
        // The same vector from something else.
        assert!(get(&mut apic, 0x41));
        assert_eq!(apic.take(), Some(0x41));
        assert_eq!(apic.store(END_AT, 0, 0), Effect::None);
    }

    #[test]
    fn a_controller_that_is_off_takes_only_signals() {
        let mut apic = Apic::new(1, false);
        assert!(!get(&mut apic, 0x40) && !apic.takes_lowest());
        assert!(apic.accept(&message(Kind::Nmi, 0)));
        assert!(!apic.takes_external());
        assert!(Apic::new(0, true).takes_external());
        // Its entries are masked, whatever the guest stores.
        apic.store(TIMER_AT, 0x40, 0);
        assert_eq!(apic.load(TIMER_AT, 0), 0x1_0040);
        apic.store(0xf0, 0x1ff, 0);
        apic.store(TIMER_AT, 0x40, 0);
        assert_eq!(apic.load(TIMER_AT, 0), 0x40);
        apic.store(0xf0, 0xff, 0);
        assert_eq!(apic.load(TIMER_AT, 0), 0x1_0040);

        apic.turn(false);
        assert!(!apic.accept(&message(Kind::Nmi, 0)));
        assert!(!apic.is_named(To::All, false));
        assert!(apic.takes_external());
    }

    #[test]
    fn a_message_goes_to_those_that_it_names() {
        let mut cpus: Vec<Apic> = (0..4).map(on).collect();
        for (id, apic) in (0..).zip(&mut cpus) {
            apic.store(0xd0, 1 << (24 + id), 0);
        }
        let named = |cpus: &[Apic], to: To| -> Vec<u8> {
            let named = cpus.iter().filter(|apic| apic.is_named(to, apic.id() == 1));
            named.map(Apic::id).collect()
        };
        for (to, wanted) in [
            (To::Own, &[1][..]),
            (To::Others, &[0, 2, 3]),
            (To::All, &[0, 1, 2, 3]),
            (To::Physical(2), &[2]),
            (To::Physical(9), &[]),
            (To::Physical(0xff), &[0, 1, 2, 3]),
            (To::Logical(0b0101), &[0, 2]),
            (To::Logical(0xff), &[0, 1, 2, 3]),
        ] {
            assert_eq!(named(&cpus, to), wanted, "{to:?}");
        }
        // In groups of up to four.
        for (id, apic) in (0..).zip(&mut cpus) {
            apic.store(0xd0, (id / 2) << 28 | 1 << (24 + id % 2), 0);
            apic.store(0xe0, 0, 0);
        }
        assert_eq!(named(&cpus, To::Logical(0x13)), [2, 3]);
        assert_eq!(named(&cpus, To::Logical(0x02)), [1]);
    }

    #[test]
    fn a_cpu_sends_what_it_writes() {
        let mut apic = on(0);
        apic.store(0x310, 3 << 24, 0);
        let mut send = |value: u32| apic.store(0x300, value, 0);
        let fixed = message(Kind::Fixed, 0x40);
        let sent = |kind, vector, to| {
            let message = message(kind, vector);
            Effect::Send(Message { to, ..message })
        };
        assert_eq!(send(0x40), sent(Kind::Fixed, 0x40, To::Physical(3)));
        assert_eq!(send(0x840), sent(Kind::Fixed, 0x40, To::Logical(3)));
        assert_eq!(send(0x4_0040), Effect::Send(fixed));
        assert_eq!(send(0xc_4500), sent(Kind::Init, 0, To::Others));
        assert_eq!(send(0x8500), Effect::None);
        assert_eq!(send(0x4608), sent(Kind::Startup, 8, To::Physical(3)));
        assert_eq!(send(0x4200), Effect::None);
        assert_eq!(send(0x1040), sent(Kind::Fixed, 0x40, To::Physical(3)));
        // Nobody has to wait until it is sent.
        assert_eq!(apic.load(0x300, 0), 0x40);
    }

    #[test]
    fn a_device_sends_what_it_stores() {
        let device = |address, data| Message::of_device(address, data);
        let wanted = Message {
            to: To::Physical(5),
            is_level: true,
            ..message(Kind::Fixed, 0x51)
        };
        assert_eq!(device(BASE | 5 << 12, 0xc051), Some(wanted));
        let wanted = Message {
            to: To::Logical(3),
            ..message(Kind::Lowest, 0x52)
        };
        assert_eq!(device(BASE | 3 << 12 | 0b1100, 0x152), Some(wanted));
        assert_eq!(device(0xfed0_0000, 0x52), None);
        assert_eq!(device(BASE | 1 << 32, 0x52), None);
    }

    fn timed(entry: u32, start: u32, divide: u32) -> Apic {
        let mut apic = on(0);
        apic.store(TIMER_AT, entry, 0);
        apic.store(DIVIDE_AT, divide, 0);
        assert_eq!(apic.store(START_AT, start, 1000), Effect::Timer);
        apic
    }

    #[test]
    fn a_timer_ends_once() {
        // By 2, which is what 0 stands for.
        let mut apic = timed(0x40, 500, 0);
        assert_eq!(apic.due(), Some(Due::At(2000)));
        assert_eq!(apic.load(COUNT_AT, 1500), 250);
        assert!(!apic.expire(1999, 0));
        assert!(apic.expire(2000, 0));
        assert_eq!((apic.due(), apic.take()), (None, Some(0x40)));
        assert_eq!(apic.load(COUNT_AT, 2001), 0);
        // It counts as well with nobody to tell.
        let mut apic = timed(0x1_0040, 500, UNDIVIDED);
        assert_eq!(apic.due(), None);
        assert_eq!(apic.load(COUNT_AT, 1100), 400);
        // Whoever unmasks it after the end hears nothing of that.
        apic.store(TIMER_AT, 0x40, 1500);
        assert_eq!((apic.due(), apic.next()), (None, None));
        // The count goes on at another speed.
        let mut apic = timed(0x40, 500, UNDIVIDED);
        apic.store(DIVIDE_AT, 0b1010, 1100);
        assert_eq!(apic.load(COUNT_AT, 1100), 400);
        assert_eq!(apic.due(), Some(Due::At(1100 + 400 * 128)));
        apic.store(START_AT, 0, 1200);
        assert_eq!(apic.due(), None);
    }

    #[test]
    fn a_timer_starts_itself_again() {
        let mut apic = timed(0x2_0040, 1_000_000, UNDIVIDED);
        assert_eq!(apic.due(), Some(Due::At(1_001_000)));
        // Whoever comes late gets one for all.
        assert!(apic.expire(3_001_500, 0));
        assert_eq!(apic.due(), Some(Due::At(4_001_000)));
        assert_eq!(apic.load(COUNT_AT, 4_000_990), 10);
        assert_eq!(apic.load(COUNT_AT, 4_001_010), 999_990);
        assert_eq!((apic.take(), apic.next()), (Some(0x40), None));
        apic.store(TIMER_AT, 0x3_0040, 4_000_000);
        apic.store(TIMER_AT, 0x2_0040, 6_000_000);
        assert_eq!(apic.due(), Some(Due::At(6_001_000)));
        // One that ends all the time.
        let mut apic = timed(0x2_0040, 1, UNDIVIDED);
        assert_eq!(apic.due(), Some(Due::At(1000 + SHORTEST_PERIOD)));
        assert_eq!(apic.load(COUNT_AT, 1000), 1);
        apic.expire(1000 + SHORTEST_PERIOD, 0);
        assert_eq!(apic.due(), Some(Due::At(1000 + 2 * SHORTEST_PERIOD)));
    }

    #[test]
    fn a_timer_ends_by_the_tsc() {
        let mut apic = timed(0x40, 500, UNDIVIDED);
        apic.set_deadline(7);
        assert_eq!(apic.deadline(), 0);
        apic.store(TIMER_AT, 0x4_0040, 1000);
        assert_eq!((apic.due(), apic.load(START_AT, 0)), (None, 0));
        apic.store(START_AT, 500, 1000);
        assert_eq!(apic.due(), None);
        apic.set_deadline(7);
        assert_eq!(apic.due(), Some(Due::Tsc(7)));
        assert!(!apic.expire(u64::MAX, 6) && apic.expire(0, 7));
        assert_eq!((apic.deadline(), apic.take()), (0, Some(0x40)));
        apic.set_deadline(9);
        apic.store(TIMER_AT, 0x40, 1000);
        assert_eq!((apic.due(), apic.deadline()), (None, 0));
    }

    #[test]
    fn registers_go_on_elsewhere() {
        let mut apic = timed(0x2_0040, 1_000_000, UNDIVIDED);
        get(&mut apic, 0x51);
        get(&mut apic, 0x52);
        apic.take();
        let mut other = Apic::new(7, true);
        other.set_registers(&apic.registers(401_000), 50);
        assert_eq!(other.due(), Some(Due::At(600_050)));
        assert_eq!((other.id(), other.rank(), other.next()), (0, 0x50, None));
        assert_eq!(other.registers(50), apic.registers(401_000));
        // QEMU does not know the count.
        let mut registers = apic.registers(0);
        registers[TIMER_COUNT] = 0;
        other.set_registers(&registers, 50);
        assert_eq!(other.due(), Some(Due::At(1_000_050)));
        registers[TIMER] = 0x40;
        other.set_registers(&registers, 50);
        assert_eq!(other.due(), Some(Due::At(50)));
    }

    #[test]
    fn parts_of_a_register_are_there() {
        let mut apic = on(0);
        apic.store(TIMER_AT, 0x3_0040, 0);
        assert_eq!(apic.load(TIMER_AT + 2, 0), 3);
        assert_eq!(apic.load(TIMER_AT + 4, 0), 0);
        assert_eq!(apic.load(SIZE - 1, 0), 0);
        assert_eq!(apic.store(TIMER_AT + 1, 0, 0), Effect::None);
        assert_eq!(apic.load(TIMER_AT, 0), 0x3_0040);
        assert_eq!(apic.load(0x30, 0), VERSION_VALUE);
        apic.store(0x30, 0, 0);
        assert_eq!(apic.load(0x30, 0), VERSION_VALUE);
    }

    #[test]
    fn a_cpu_starts_another() {
        let mut apic = on(1);
        let mut activity = Activity::Off;
        let mut follow = |apic: &mut Apic, kinds: &[Kind]| {
            for kind in kinds {
                apic.accept(&message(*kind, 8));
            }
            let start = activity.follow(&apic.take_signals(), false);
            (start.is_reset, start.at, activity)
        };
        let startup = &[Kind::Startup][..];
        assert_eq!(follow(&mut apic, startup), (false, None, Activity::Off));
        let init = &[Kind::Init][..];
        assert_eq!(follow(&mut apic, init), (true, None, Activity::Reset));
        let runs = (false, Some(8), Activity::Runs);
        assert_eq!(follow(&mut apic, startup), runs);
        // The second that every kernel sends does nothing.
        assert_eq!(follow(&mut apic, startup), (false, None, Activity::Runs));
        // Both before the CPU looks, and in the wrong order.
        let both = [Kind::Init, Kind::Startup];
        let runs = (true, Some(8), Activity::Runs);
        assert_eq!(follow(&mut apic, &both), runs);
        let turned = [Kind::Startup, Kind::Init];
        assert_eq!(follow(&mut apic, &turned), (true, None, Activity::Reset));

        let mut first = Activity::Halted;
        let signals = Signals {
            init: true,
            ..Signals::default()
        };
        assert!(first.follow(&signals, true).is_reset);
        assert_eq!(first, Activity::Runs);
        for number in 0..4 {
            assert_eq!(Activity::of(number).unwrap().number(), number);
        }
        assert_eq!(Activity::of(4), Err(Refused));
    }
}
