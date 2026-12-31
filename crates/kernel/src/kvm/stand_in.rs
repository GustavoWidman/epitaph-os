//! Stands in for an instruction of a guest that wants something of a device or
//! of a page that takes no stores from it. Its owner has the device, so each
//! access to that ends the call of the owner, which comes back with the answer.
//!
//! The CPU tried the instruction before and stopped at the page. So it checked
//! what comes before the pages, which are the limits and kinds of segments.

use ::kvm::{
    control::{Control, EFER_LMA},
    decode::{
        self, BitOperation, Code, ControlWrite, Instruction, Operation, Segment, StringOperation,
        Unread, What, LONGEST,
    },
    is_canonical,
    run::{Need, Registers, Run, Segments},
    svm::{exit, At, Segment as Description},
    walk::{self, Access, Found, Kind, Tables},
    Refused,
};
use abi::Errno;

use super::cpu::{Cpu, Exit, PROTECTION};
use crate::{
    mm::{nested::Memory, PAGE_SIZE},
    process::Mm,
    uaccess,
};

const INVALID_OPCODE: u8 = 6;
const STACK_FAULT: u8 = 12;
/// The guest's kernel reads what is its programs' on purpose.
const FLAGS_AC: u64 = 1 << 18;
const PAGE: u64 = PAGE_SIZE as u64;
/// As much as one access to a device has.
const WORD: u64 = 8;
/// Of an access of 16 bytes: three if a page ends within a word of it.
const MOST_PIECES: usize = 3;

/// What becomes of an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The guest goes on, behind the instruction or once more at it.
    Guest,
    /// Its owner has to do this, and the instruction is not over.
    Ask(Asked),
    /// The same as if the guest itself had come to it.
    Exit(Exit),
    /// Nobody here knows how to do these bytes.
    Unknown(Bytes),
}

/// What a device gets or is to give.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    Memory {
        guest: u64,
        size: u8,
        store: Option<u64>,
    },
    Port {
        number: u16,
        size: u8,
        store: Option<u32>,
    },
}

/// The start of an instruction, as far as the guest has it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bytes {
    pub bytes: [u8; LONGEST],
    pub len: usize,
}

impl Bytes {
    fn get(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Why it does not go on as it should.
pub enum Stop {
    /// The guest gets this with its error code.
    Exception(u8, u32),
    PageFault(u64, u32),
    /// Another CPU of the guest changed the way there.
    Changed,
    /// The way there is through a device.
    Lost,
    Failed(Errno),
}

impl From<Errno> for Stop {
    fn from(why: Errno) -> Stop {
        Stop::Failed(why)
    }
}

/// Memory that is one after the other for the guest and for its owner.
#[derive(Clone, Copy, Default)]
struct Piece {
    guest: u64,
    size: u8,
    /// Where the owner has it, unless a device does.
    owner: Option<u64>,
    /// The guest can do that itself.
    is_ordinary: bool,
}

/// The parts of one access.
#[derive(Clone, Copy, Default)]
struct Pieces {
    all: [Piece; MOST_PIECES],
    len: usize,
}

/// An instruction that is not over.
pub struct Standing {
    instruction: Instruction,
    run: Run,
    need: Need,
    /// Those of the need, once somebody looked.
    pieces: Option<Pieces>,
    /// The piece that comes next, and how many bytes were before it.
    next: usize,
    moved: u32,
    loaded: u128,
    is_first: bool,
}

/// The machine around the CPU.
#[derive(Clone, Copy)]
pub struct Around<'a> {
    pub memory: &'a Memory,
    pub mm: &'a Mm,
}

impl Tables for Around<'_> {
    type Error = Stop;

    fn read(&mut self, at: u64, is_wide: bool) -> Result<u64, Stop> {
        let entry = self.memory.read_entry(self.mm, at, is_wide)?;
        entry.ok_or(Stop::Lost)
    }

    fn replace(&mut self, at: u64, is_wide: bool, old: u64, new: u64) -> Result<bool, Stop> {
        let entry = [old, new];
        let done = self.memory.replace_entry(self.mm, at, is_wide, entry)?;
        done.ok_or(Stop::Lost)
    }
}

/// How the CPU reads code and addresses.
struct Mode {
    control: Control,
    code: Code,
    segments: Segments,
    is_program: bool,
    address_bits: u32,
}

impl Mode {
    fn of(cpu: &Cpu) -> Mode {
        let special = cpu.special();
        let attributes = special.segments[At::Cs as usize].attributes;
        let is_long =
            attributes & Description::IS_LONG != 0 && special.control.efer & EFER_LMA != 0;
        Mode {
            control: special.control,
            code: match attributes & Description::IS_32_BITS != 0 {
                _ if is_long => Code::Bits64,
                true => Code::Bits32,
                false => Code::Bits16,
            },
            segments: Segments {
                bases: core::array::from_fn(|at| special.segments[at].base),
                is_long,
            },
            is_program: cpu.level() == 3,
            address_bits: cpu.told().allowed.address_bits,
        }
    }

    /// Where `at` is in the guest's memory.
    fn find(&self, cpu: &Cpu, around: Around, at: u64, kind: Kind) -> Result<u64, Stop> {
        let access = Access {
            kind,
            is_program: self.is_program,
            reaches_programs: cpu.registers().flags & FLAGS_AC != 0,
        };
        let mut tables = around;
        let found = walk::walk(&self.control, self.address_bits, at, access, &mut tables)?;
        match found {
            Found::At(guest) => Ok(guest),
            Found::Fault(error) => Err(Stop::PageFault(at, error)),
            Found::Changed => Err(Stop::Changed),
        }
    }

    /// Adds the bytes from where the guest is to the end of that page.
    fn fetch(&self, cpu: &Cpu, around: Around, bytes: &mut Bytes) -> Result<(), Stop> {
        let rip = cpu.registers().rip.wrapping_add(bytes.len as u64);
        let at = match self.segments.is_long {
            true => rip,
            false => rip.wrapping_add(self.segments.bases[Segment::Cs as usize]) as u32 as u64,
        };
        if self.segments.is_long && !is_canonical(at) {
            return Err(Stop::Exception(PROTECTION, 0));
        }
        let guest = self.find(cpu, around, at, Kind::Code)?;
        let slot = around.memory.slot_at(guest).ok_or(Stop::Lost)?;
        let len = (LONGEST - bytes.len).min((PAGE - at % PAGE) as usize);
        let end = bytes.len + len;
        uaccess::copy_from_user(slot.owner_of(guest), &mut bytes.bytes[bytes.len..end])?;
        bytes.len = end;
        Ok(())
    }

    /// Reads the instruction that the guest is at with `decode`, or nothing if
    /// that does not know it.
    fn read<T>(
        &self,
        cpu: &Cpu,
        around: Around,
        bytes: &mut Bytes,
        decode: impl Fn(&[u8], Code) -> Result<T, Unread>,
    ) -> Result<Option<T>, Stop> {
        loop {
            self.fetch(cpu, around, bytes)?;
            match decode(bytes.get(), self.code) {
                Ok(instruction) => return Ok(Some(instruction)),
                Err(Unread::Short) if bytes.len < LONGEST => {}
                Err(_) => return Ok(None),
            }
        }
    }
}

/// What the CPU does once `stop` came between.
fn stopped(cpu: &mut Cpu, stop: Stop, bytes: Bytes) -> Result<Outcome, Errno> {
    let exit = match stop {
        Stop::Exception(vector, error) => cpu.raise(vector, Some(error)),
        Stop::PageFault(at, error) => cpu.fault(at, error),
        Stop::Changed => None,
        Stop::Lost => return Ok(unknown(cpu, bytes)),
        Stop::Failed(why) => return Err(why),
    };
    Ok(gone_on(exit))
}

fn gone_on(exit: Option<Exit>) -> Outcome {
    exit.map_or(Outcome::Guest, Outcome::Exit)
}

/// A program of the guest may have a device of its own, and does not end the
/// machine with an instruction that nobody here knows.
fn unknown(cpu: &mut Cpu, bytes: Bytes) -> Outcome {
    match cpu.level() {
        3 => gone_on(cpu.raise(INVALID_OPCODE, None)),
        _ => Outcome::Unknown(bytes),
    }
}

/// The guest is before an instruction that wants a device. `standing` has the
/// instruction if it is not over after this.
pub fn begin(
    cpu: &mut Cpu,
    around: Around,
    standing: &mut Option<Standing>,
) -> Result<Outcome, Errno> {
    let mode = Mode::of(cpu);
    let mut bytes = Bytes::default();
    let instruction = match mode.read(cpu, around, &mut bytes, decode::decode) {
        Ok(Some(instruction)) => instruction,
        Ok(None) => return Ok(unknown(cpu, bytes)),
        Err(stop) => return stopped(cpu, stop, bytes),
    };
    let registers = *cpu.registers();
    let mut run = Run::new(instruction, registers, mode.segments, |number| {
        cpu.vector(number)
    });
    let need = run.next(0);
    *standing = Some(Standing {
        instruction,
        run,
        need,
        pieces: None,
        next: 0,
        moved: 0,
        loaded: 0,
        is_first: true,
    });
    go_on(cpu, around, standing)
}

/// Goes on with an instruction as far as it goes without the owner.
pub fn go_on(
    cpu: &mut Cpu,
    around: Around,
    standing: &mut Option<Standing>,
) -> Result<Outcome, Errno> {
    let Some(this) = standing else {
        return Ok(Outcome::Guest);
    };
    let outcome = match this.steps(cpu, around) {
        Ok(outcome @ Outcome::Ask(_)) => return Ok(outcome),
        // It is made again, where it was.
        Err(Stop::Failed(Errno::EINTR)) => return Err(Errno::EINTR),
        Ok(outcome) => Ok(outcome),
        Err(stop) => stopped(cpu, stop, Bytes::default()),
    };
    *standing = None;
    outcome
}

impl Standing {
    /// The owner gives the guest these at the same place, while it is asked.
    pub fn set_registers(&mut self, registers: &Registers) {
        self.run.set_registers(registers);
    }

    /// The owner did what was asked of it, and `value` is what it gave.
    pub fn answer(&mut self, value: u64) {
        match (self.need, &self.pieces) {
            (Need::In { .. }, _) => self.loaded = value.into(),
            (Need::Load { .. }, Some(pieces)) => {
                let size = pieces.all[self.next].size;
                self.take(value & (!0 >> (64 - 8 * u32::from(size))), size);
                return;
            }
            (Need::Store { .. }, Some(pieces)) => {
                let size = pieces.all[self.next].size;
                self.take(0, size);
                return;
            }
            _ => {}
        }
        self.advance();
    }

    fn take(&mut self, value: u64, size: u8) {
        self.loaded |= u128::from(value) << self.moved;
        self.moved += 8 * u32::from(size);
        self.next += 1;
    }

    /// The need is fulfilled.
    fn advance(&mut self) {
        self.need = self.run.next(self.loaded);
        (self.pieces, self.next, self.moved, self.loaded) = (None, 0, 0, 0);
        self.is_first = false;
    }

    fn steps(&mut self, cpu: &mut Cpu, around: Around) -> Result<Outcome, Stop> {
        loop {
            let (at, size, store) = match self.need {
                Need::Load { at, size } => (at, size, None),
                Need::Store { at, size, value } => (at, size, Some(value)),
                Need::In { port, size } => {
                    return Ok(Outcome::Ask(Asked::Port {
                        number: port,
                        size,
                        store: None,
                    }))
                }
                Need::Out { port, size, value } => {
                    return Ok(Outcome::Ask(Asked::Port {
                        number: port,
                        size,
                        store: Some(value),
                    }))
                }
                // It takes its interrupts here.
                Need::More => return Ok(gone_on(cpu.did(self.run.registers(), None))),
                Need::Done(vector) => {
                    return Ok(gone_on(cpu.did(self.run.registers(), vector)));
                }
            };
            let pieces = match self.pieces {
                Some(pieces) => pieces,
                None => {
                    let pieces = self.look(cpu, around, at, size, store.is_some())?;
                    let is_string = matches!(self.instruction.what, What::String { .. });
                    // For the guest it may be one step, which it is not here.
                    if self.is_first && !is_string && pieces.are_ordinary() {
                        return Ok(Outcome::Guest);
                    }
                    self.pieces = Some(pieces);
                    pieces
                }
            };
            while let Some(piece) = pieces.all[..pieces.len].get(self.next) {
                let value = store.map(|value| (value >> self.moved) as u64);
                let Some(owner) = piece.owner else {
                    return Ok(Outcome::Ask(Asked::Memory {
                        guest: piece.guest,
                        size: piece.size,
                        store: value,
                    }));
                };
                let mut bytes = value.unwrap_or(0).to_le_bytes();
                let part = &mut bytes[..piece.size.into()];
                match store {
                    Some(_) => uaccess::copy_to_user(owner, part)?,
                    None => uaccess::copy_from_user(owner, part)?,
                }
                let value = match store {
                    Some(_) => 0,
                    None => u64::from_le_bytes(bytes),
                };
                self.take(value, piece.size);
            }
            self.advance();
        }
    }

    /// Where the guest has the `size` bytes at `at`. All of them are there, or
    /// it gets a fault with nothing done.
    fn look(
        &self,
        cpu: &Cpu,
        around: Around,
        at: u64,
        size: u8,
        is_store: bool,
    ) -> Result<Pieces, Stop> {
        let mode = Mode::of(cpu);
        let last = at.wrapping_add(u64::from(size) - 1);
        if mode.segments.is_long && !(is_canonical(at) && is_canonical(last)) {
            return Err(Stop::Exception(self.unreachable(is_store), 0));
        }
        let kind = match is_store || self.stores_later() {
            true => Kind::Write,
            false => Kind::Read,
        };
        let mut pieces = Pieces::default();
        let mut done = 0;
        while done < u64::from(size) {
            let here = at.wrapping_add(done);
            let guest = mode.find(cpu, around, here, kind)?;
            let in_page = (u64::from(size) - done).min(PAGE - guest % PAGE);
            pieces.add(around.memory, guest, in_page, is_store);
            done += in_page;
        }
        Ok(pieces)
    }

    /// Whether the instruction stores where it loads from. The CPU looks for
    /// that right before the load.
    fn stores_later(&self) -> bool {
        match self.instruction.what {
            What::Change(operation, _) => {
                !matches!(operation, Operation::Compare | Operation::Test)
            }
            What::Bit(operation, _) => operation != BitOperation::Test,
            What::Exchange(_) => true,
            _ => false,
        }
    }

    /// What the guest gets for an address that no page can have.
    fn unreachable(&self, is_store: bool) -> u8 {
        let is_elsewhere = match self.instruction.what {
            // It stores at ES, whatever it loads from.
            What::String { operation, .. } => {
                is_store && !matches!(operation, StringOperation::Load | StringOperation::Out)
            }
            _ => false,
        };
        match self.instruction.address.segment {
            Segment::Ss if !is_elsewhere => STACK_FAULT,
            _ => PROTECTION,
        }
    }
}

impl Pieces {
    /// Adds `size` bytes of one page, in words if a device has them.
    fn add(&mut self, memory: &Memory, guest: u64, size: u64, is_store: bool) {
        let slot = memory.slot_at(guest);
        let is_ordinary = slot.is_some_and(|slot| !slot.is_read_only);
        let slot = slot.filter(|slot| !(is_store && slot.is_read_only));
        for done in (0..size).step_by(WORD as usize) {
            let guest = guest + done;
            self.all[self.len] = Piece {
                guest,
                size: (size - done).min(WORD) as u8,
                owner: slot.map(|slot| slot.owner_of(guest)),
                is_ordinary,
            };
            self.len += 1;
        }
    }

    fn are_ordinary(&self) -> bool {
        self.all[..self.len].iter().all(|piece| piece.is_ordinary)
    }
}

/// The guest is before an instruction that the CPU leaves it for with `code`,
/// as it writes a control register or goes to another task.
pub fn control(cpu: &mut Cpu, around: Around, code: u64) -> Result<Outcome, Errno> {
    let mut bytes = Bytes::default();
    if code == exit::TASK_SWITCH {
        return Ok(Outcome::Unknown(bytes));
    }
    let mode = Mode::of(cpu);
    let read = mode.read(cpu, around, &mut bytes, decode::decode_control_write);
    let (write, length) = match read {
        Ok(Some(read)) => read,
        Ok(None) => return Ok(unknown(cpu, bytes)),
        Err(stop) => return stopped(cpu, stop, bytes),
    };
    let (number, from) = match write {
        ControlWrite::All { control, from } => (control, from),
        ControlWrite::Word { from } => (0, from),
    };
    let wanted = match code {
        exit::WRITE_CR0 => 0,
        code => code - exit::WRITE_CR,
    };
    // Another CPU wrote something else there meanwhile.
    if u64::from(number) != wanted {
        return Ok(Outcome::Guest);
    }
    let is_long = mode.segments.is_long;
    let value = cpu.registers().general[usize::from(from)];
    let value = if is_long { value } else { value & 0xffff_ffff };
    let old = mode.control;
    let rip = cpu.registers().rip.wrapping_add(length.into());
    let rip = if is_long { rip } else { rip & 0xffff_ffff };
    let new = match number {
        8 if value < 16 => return Ok(gone_on(cpu.write_cr8(value, rip))),
        8 => Err(Refused),
        0 => old.write_cr0(write.new_cr0(old.cr0, value), is_long),
        _ => old
            .write_cr4(value, &cpu.told().allowed)
            .map(|cr4| Control { cr4, ..old }),
    };
    Ok(gone_on(match new {
        Ok(new) => cpu.write_control(&new, rip),
        Err(Refused) => cpu.raise(PROTECTION, Some(0)),
    }))
}
