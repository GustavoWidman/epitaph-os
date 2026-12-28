//! `[Timer]` and `[Path]`: units that start another.

use std::collections::VecDeque;

use super::{flag, number, span, Outcome, Scope};
use crate::calendar::Calendar;
use crate::value::{self, Usec, MINUTE, SEC};

/// `TriggerLimitIntervalSec=` and `TriggerLimitBurst=`: how often a unit may
/// start another before it counts as stuck.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TriggerLimit {
    pub interval: Usec,
    pub burst: Option<usize>,
    pub default_burst: usize,
}

impl TriggerLimit {
    pub(crate) fn new(default_burst: usize) -> TriggerLimit {
        TriggerLimit {
            interval: 2 * SEC,
            burst: None,
            default_burst,
        }
    }

    /// Adds a start at `now` to those before it, and says whether it is
    /// within the limit. The first start begins an interval, and the first one
    /// after that the next.
    pub fn count(&self, starts: &mut VecDeque<Usec>, now: Usec) -> bool {
        let burst = self.burst.unwrap_or(self.default_burst);
        if self.interval == 0 || burst == 0 {
            return true;
        }
        let first = starts.front().copied().unwrap_or(now);
        if now.saturating_sub(first) > self.interval {
            starts.clear();
        }
        let is_within = starts.len() < burst;
        if is_within {
            starts.push_back(now);
        }
        is_within
    }
}

/// What a monotonic timer counts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base {
    /// The timer unit became active.
    Active,
    Boot,
    /// The service manager started.
    Startup,
    /// The triggered unit was last activated, or deactivated.
    UnitActive,
    UnitInactive,
}

impl Base {
    /// Whether it is due again after it elapsed.
    pub fn repeats(self) -> bool {
        matches!(self, Base::UnitActive | Base::UnitInactive)
    }

    /// What systemd's bus calls the setting.
    pub fn as_str(self) -> &'static str {
        match self {
            Base::Active => "OnActiveUSec",
            Base::Boot => "OnBootUSec",
            Base::Startup => "OnStartupUSec",
            Base::UnitActive => "OnUnitActiveUSec",
            Base::UnitInactive => "OnUnitInactiveUSec",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Timer {
    pub monotonic: Vec<(Base, Usec)>,
    pub calendar: Vec<Calendar>,
    pub unit: Option<String>,
    pub persistent: bool,
    pub accuracy: Usec,
    pub random_delay: Usec,
    pub fixed_random_delay: bool,
    pub remain_after_elapse: bool,
}

impl Default for Timer {
    fn default() -> Self {
        Timer {
            monotonic: Vec::new(),
            calendar: Vec::new(),
            unit: None,
            persistent: false,
            accuracy: MINUTE,
            random_delay: 0,
            fixed_random_delay: false,
            remain_after_elapse: true,
        }
    }
}

impl Timer {
    pub(super) fn set(
        &mut self,
        key: &str,
        value: &str,
        scope: &Scope<'_>,
    ) -> Result<Outcome, String> {
        let base = match key {
            "OnActiveSec" => Some(Base::Active),
            "OnBootSec" => Some(Base::Boot),
            "OnStartupSec" => Some(Base::Startup),
            "OnUnitActiveSec" => Some(Base::UnitActive),
            "OnUnitInactiveSec" => Some(Base::UnitInactive),
            _ => None,
        };
        if value.is_empty() && (base.is_some() || key == "OnCalendar") {
            self.monotonic.clear();
            self.calendar.clear();
            return Ok(Outcome::Applied);
        }
        if let Some(base) = base {
            self.monotonic.push((base, span(value)?));
            return Ok(Outcome::Applied);
        }
        match key {
            "OnCalendar" => {
                let text = scope.expand(value)?;
                self.calendar.push(
                    Calendar::parse(&text, &scope.host().zones)
                        .ok_or("not a calendar expression")?,
                );
            }
            "Unit" => self.unit = Some(scope.expand(value)?),
            "Persistent" => self.persistent = flag(value)?,
            "AccuracySec" => self.accuracy = span(value)?,
            "RandomizedDelaySec" => self.random_delay = span(value)?,
            "RemainAfterElapse" => self.remain_after_elapse = flag(value)?,
            "FixedRandomDelay" => self.fixed_random_delay = flag(value)?,
            "RandomizedOffsetSec"
            | "WakeSystem"
            | "OnClockChange"
            | "OnTimezoneChange"
            | "DeferReactivation" => {
                return Ok(match value::boolean(value) {
                    Some(false) => Outcome::Applied,
                    _ => Outcome::NotApplied,
                });
            }
            _ => return Ok(Outcome::Unknown),
        }
        Ok(Outcome::Applied)
    }

    pub(super) fn check(&mut self) -> Option<String> {
        (self.monotonic.is_empty() && self.calendar.is_empty())
            .then(|| "no On*= setting".to_string())
    }
}

/// What a path unit looks for at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Watch {
    Exists,
    ExistsGlob,
    DirectoryNotEmpty,
    /// Closed after a write, renamed, or given other attributes.
    Changed,
    /// Also every write.
    Modified,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathWatch {
    pub watches: Vec<(Watch, String)>,
    pub unit: Option<String>,
    pub make_directory: bool,
    pub directory_mode: u32,
    pub trigger_limit: TriggerLimit,
}

impl Default for PathWatch {
    fn default() -> Self {
        PathWatch {
            watches: Vec::new(),
            unit: None,
            make_directory: false,
            directory_mode: 0o755,
            trigger_limit: TriggerLimit::new(200),
        }
    }
}

impl PathWatch {
    pub(super) fn set(
        &mut self,
        key: &str,
        value: &str,
        scope: &Scope<'_>,
    ) -> Result<Outcome, String> {
        let watch = match key {
            "PathExists" => Some(Watch::Exists),
            "PathExistsGlob" => Some(Watch::ExistsGlob),
            "DirectoryNotEmpty" => Some(Watch::DirectoryNotEmpty),
            "PathChanged" => Some(Watch::Changed),
            "PathModified" => Some(Watch::Modified),
            _ => None,
        };
        if let Some(watch) = watch {
            let path = scope.expand(value)?;
            if path.is_empty() {
                self.watches.clear();
            } else if path.starts_with('/') {
                self.watches.push((watch, path));
            } else {
                return Err("not an absolute path".to_string());
            }
            return Ok(Outcome::Applied);
        }
        match key {
            "Unit" => self.unit = Some(scope.expand(value)?),
            "MakeDirectory" => self.make_directory = flag(value)?,
            "DirectoryMode" => {
                self.directory_mode = value::mode(value).ok_or("not a file mode")?;
            }
            "TriggerLimitIntervalSec" => self.trigger_limit.interval = span(value)?,
            "TriggerLimitBurst" => {
                self.trigger_limit.burst = Some(number(value, 0, i32::MAX)? as usize);
            }
            _ => return Ok(Outcome::Unknown),
        }
        Ok(Outcome::Applied)
    }

    pub(super) fn check(&mut self) -> Option<String> {
        self.watches
            .is_empty()
            .then(|| "no path to watch".to_string())
    }
}
