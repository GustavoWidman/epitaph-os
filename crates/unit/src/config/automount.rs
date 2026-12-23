//! `[Automount]`: a directory that a mount unit is started for once somebody
//! goes there.

use super::{timeout, Outcome, Scope};
use crate::name::{normalize_path, Name};
use crate::value::{self, Usec, INFINITY, SEC};

/// The options that the manager gives the autofs itself.
const RESERVED: [&str; 6] = ["fd", "pgrp", "minproto", "maxproto", "direct", "indirect"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Automount {
    /// Where the unit's name says, which `Where=` has to agree with.
    pub place: String,
    /// `ExtraOptions=`, for the autofs and not for what is mounted on it.
    pub options: String,
    pub directory_mode: u32,
    /// After how long without a use the mount goes away. 0 for never, as an
    /// infinite time is.
    pub idle_timeout: Usec,
}

impl Automount {
    pub(super) fn new(name: &Name) -> Automount {
        Automount {
            place: name.path().unwrap_or_default(),
            options: String::new(),
            directory_mode: 0o755,
            idle_timeout: 0,
        }
    }

    pub(super) fn set(
        &mut self,
        key: &str,
        value: &str,
        scope: &Scope<'_>,
    ) -> Result<Outcome, String> {
        match key {
            "Where" => {
                let path = scope.expand(value)?;
                self.place = normalize_path(&path).ok_or("not an absolute path")?;
            }
            "ExtraOptions" => self.options = scope.expand(value)?,
            "DirectoryMode" => {
                self.directory_mode = value::mode(value).ok_or("not a file mode")?;
            }
            "TimeoutIdleSec" => self.idle_timeout = timeout(value)?,
            _ => return Ok(Outcome::Unknown),
        }
        Ok(Outcome::Applied)
    }

    pub(super) fn check(&self, name: &Name) -> Option<String> {
        if self.place == "/" {
            return Some("the root directory cannot have an automount".to_string());
        }
        if name.path().as_ref() != Some(&self.place) {
            return Some(format!("Where={} does not match the unit name", self.place));
        }
        let names = self.options.split(',').map(|option| {
            let (name, _) = option.split_once('=').unwrap_or((option, ""));
            name.trim()
        });
        let reserved = names.into_iter().find(|name| RESERVED.contains(name));
        reserved.map(|name| format!("ExtraOptions= must not contain {name}"))
    }

    /// The idle time in whole seconds, as the kernel counts it. `None` if
    /// the mount stays.
    pub fn idle_seconds(&self) -> Option<u64> {
        let stays = matches!(self.idle_timeout, 0 | INFINITY);
        (!stays).then(|| self.idle_timeout.div_ceil(SEC))
    }

    /// How long to wait between two looks at whether the mount is idle.
    pub fn look_interval(&self) -> Option<Usec> {
        self.idle_seconds()?;
        Some((self.idle_timeout / 3).max(SEC))
    }
}
