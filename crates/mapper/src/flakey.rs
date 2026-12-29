//! `flakey`: a part of a device that fails or forgets writes, always or for
//! some seconds out of so many.

use core::fmt;

use abi::Errno;

use crate::Words;

/// `<device> <first sector> <seconds up> <seconds down> [<count> <fault>...]`.
#[derive(Debug, PartialEq, Eq)]
pub struct Flakey<'a> {
    pub device: &'a str,
    pub start: u64,
    pub faults: Faults,
}

/// What goes wrong, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Faults {
    /// For how many seconds all goes well, and for how many it does not. Not
    /// both are 0, and their sum fits.
    pub up: u32,
    pub down: u32,
    pub reads_fail: bool,
    pub writes: Writes,
}

/// What becomes of writes, discards and flushes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Writes {
    Pass,
    Vanish,
    Fail,
}

impl<'a> Flakey<'a> {
    /// Takes `error_reads`, `drop_writes` and `error_writes`; without any,
    /// everything fails. `EINVAL` for the faults of Linux that change data.
    pub fn parse(line: &'a str) -> Result<Flakey<'a>, Errno> {
        let mut words = Words::new(line);
        let device = words.word()?;
        let start = words.number()?;
        let (up, down) = (small(&mut words)?, small(&mut words)?);
        if up.checked_add(down).is_none_or(|all| all == 0) {
            return Err(Errno::EINVAL);
        }
        let count = match words.word() {
            Ok(count) => crate::line::number(count)?,
            Err(_) => 0,
        };
        let mut faults = Faults {
            up,
            down,
            reads_fail: count == 0,
            writes: match count {
                0 => Writes::Fail,
                _ => Writes::Pass,
            },
        };
        for _ in 0..count {
            faults.add(words.word()?)?;
        }
        words.end()?;
        Ok(Flakey {
            device,
            start,
            faults,
        })
    }
}

fn small(words: &mut Words<'_>) -> Result<u32, Errno> {
    words.number()?.try_into().map_err(|_| Errno::EINVAL)
}

impl Faults {
    /// `EINVAL` for one that is there already or that another rules out.
    fn add(&mut self, fault: &str) -> Result<(), Errno> {
        let is = |name: &str| fault.eq_ignore_ascii_case(name);
        if is("error_reads") && !self.reads_fail {
            self.reads_fail = true;
        } else if is("drop_writes") && self.writes == Writes::Pass {
            self.writes = Writes::Vanish;
        } else if is("error_writes") && self.writes == Writes::Pass {
            self.writes = Writes::Fail;
        } else {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }

    /// How a request ends that comes `seconds` after the table was made,
    /// without the device: whether it goes well. `None` if the device is to
    /// serve it. Everything but a read counts as a write.
    pub fn end(&self, seconds: u64, is_read: bool) -> Option<bool> {
        let all = u64::from(self.up) + u64::from(self.down);
        if seconds % all < u64::from(self.up) {
            return None;
        }
        match (is_read, self.writes) {
            (true, _) => self.reads_fail.then_some(false),
            (false, Writes::Pass) => None,
            (false, Writes::Vanish) => Some(true),
            (false, Writes::Fail) => Some(false),
        }
    }
}

/// The line from the seconds on.
impl fmt::Display for Faults {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let writes = match self.writes {
            Writes::Pass => None,
            Writes::Vanish => Some("drop_writes"),
            Writes::Fail => Some("error_writes"),
        };
        let faults = [self.reads_fail.then_some("error_reads"), writes];
        let count = faults.iter().flatten().count();
        write!(f, "{} {} {count}", self.up, self.down)?;
        faults
            .iter()
            .flatten()
            .try_for_each(|fault| write!(f, " {fault}"))
    }
}
