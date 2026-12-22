//! The device or file behind a swap unit and the flags for swapon(2).

use super::exec::Exec;
use super::service::Kill;
use super::{number, only_read, timeout, Outcome, Scope};
use crate::name::{normalize_path, Kind, Name};
use crate::value::Usec;
use swap::{
    SWAP_FLAG_DISCARD, SWAP_FLAG_DISCARD_ONCE, SWAP_FLAG_DISCARD_PAGES, SWAP_FLAG_PREFER,
    SWAP_FLAG_PRIO_MASK,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Swap {
    pub what: String,
    pub priority: Option<i32>,
    pub options: String,
    pub timeout: Option<Usec>,
    discard: u32,
}

impl Swap {
    pub(super) fn set(
        &mut self,
        key: &str,
        value: &str,
        scope: &Scope<'_>,
    ) -> Result<Outcome, String> {
        match key {
            "What" => {
                let path = crate::generate::source(&scope.expand(value)?);
                self.what = normalize_path(&path).ok_or("not an absolute path")?;
            }
            "Priority" => self.priority = Some(priority(value)?),
            "Options" => self.options = scope.expand(value)?,
            "TimeoutSec" => self.timeout = Some(timeout(value)?),
            _ => {
                let (mut kill, mut exec) = (Kill::default(), Exec::default());
                return only_read(&mut kill, &mut exec, key, value, scope);
            }
        }
        Ok(Outcome::Applied)
    }

    pub(super) fn check(&mut self, name: &Name) -> Option<String> {
        if self.what.is_empty() {
            return Some("no What=".into());
        }
        if Name::from_path(&self.what, Kind::Swap).as_ref() != Some(name) {
            return Some(format!("What={} does not match the unit name", self.what));
        }
        self.apply_options().err()
    }

    /// A pri= in Options= wins regardless of the order of the two settings.
    fn apply_options(&mut self) -> Result<(), String> {
        for option in self.options.split(',') {
            match option {
                "discard" => self.discard |= SWAP_FLAG_DISCARD,
                "discard=once" => self.discard |= SWAP_FLAG_DISCARD | SWAP_FLAG_DISCARD_ONCE,
                "discard=pages" => self.discard |= SWAP_FLAG_DISCARD | SWAP_FLAG_DISCARD_PAGES,
                _ if option.starts_with("discard=") => return Err(format!("invalid {option}")),
                _ => {
                    if let Some(value) = option.strip_prefix("pri=") {
                        self.priority = Some(priority(value)?);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn flags(&self) -> u32 {
        match self.priority {
            Some(priority) if priority >= 0 => self.discard | SWAP_FLAG_PREFER | priority as u32,
            _ => self.discard,
        }
    }
}

fn priority(value: &str) -> Result<i32, String> {
    number(value, -1, SWAP_FLAG_PRIO_MASK as i32)
}
