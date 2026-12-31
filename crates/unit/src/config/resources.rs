//! What a unit may use of the machine: the settings `systemd.resource-control(5)`
//! describes, which the kernel keeps through the unit's cgroup.

use super::networks::{BindRules, Interfaces};
use super::{flag, span, Outcome, Scope};
use crate::name::{normalize_path, Kind};
use crate::system_conf::UnitDefaults;
use crate::value::{self, cpu_ranges, Usec, INFINITY, MSEC, SEC};
use crate::words;

/// A part of the kernel that limits and counts one kind of resource. A group
/// has one if every group above hands it down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Controller {
    Cpu,
    Cpuset,
    Io,
    Memory,
    Pids,
}

impl Controller {
    pub const ALL: [Controller; 5] = [
        Controller::Cpu,
        Controller::Cpuset,
        Controller::Io,
        Controller::Memory,
        Controller::Pids,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Controller::Cpu => "cpu",
            Controller::Cpuset => "cpuset",
            Controller::Io => "io",
            Controller::Memory => "memory",
            Controller::Pids => "pids",
        }
    }
}

/// `OOMPolicy=`: what becomes of a service when the kernel ends one of its
/// processes for lack of memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OomPolicy {
    Continue,
    Stop,
    /// The kernel ends the others along with it.
    Kill,
}

impl OomPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            OomPolicy::Continue => "continue",
            OomPolicy::Stop => "stop",
            OomPolicy::Kill => "kill",
        }
    }
}

/// `ManagedOOMSwap=` and `ManagedOOMMemoryPressure=`: whether `systemd-oomd`
/// monitors this unit's cgroup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ManagedOomMode {
    #[default]
    Auto,
    Kill,
}

impl ManagedOomMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ManagedOomMode::Auto => "auto",
            ManagedOomMode::Kill => "kill",
        }
    }
}

/// `ManagedOOMPreference=`: how `systemd-oomd` ranks this unit's cgroup as a
/// kill candidate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ManagedOomPreference {
    #[default]
    None,
    Avoid,
    Omit,
}

impl ManagedOomPreference {
    pub fn as_str(self) -> &'static str {
        match self {
            ManagedOomPreference::None => "none",
            ManagedOomPreference::Avoid => "avoid",
            ManagedOomPreference::Omit => "omit",
        }
    }
}

/// `ManagedOOM*=` and `OOMRules=` settings reported to `systemd-oomd` and
/// applied via cgroup extended attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedOom {
    pub swap: ManagedOomMode,
    pub memory_pressure: ManagedOomMode,
    /// Memory pressure threshold scaled so `u32::MAX` == 100%, or `0` to use
    /// `oomd.conf`'s default.
    pub memory_pressure_limit: u32,
    /// Memory pressure duration in microseconds, or [`INFINITY`] to use
    /// `oomd.conf`'s default.
    pub memory_pressure_duration: Usec,
    pub preference: ManagedOomPreference,
    pub rules: Vec<String>,
}

impl Default for ManagedOom {
    fn default() -> ManagedOom {
        ManagedOom {
            swap: ManagedOomMode::Auto,
            memory_pressure: ManagedOomMode::Auto,
            memory_pressure_limit: 0,
            memory_pressure_duration: INFINITY,
            preference: ManagedOomPreference::None,
            rules: Vec::new(),
        }
    }
}

impl ManagedOom {
    /// Whether `systemd-oomd` should actively monitor this unit's cgroup.
    pub fn is_monitored(&self) -> bool {
        self.swap == ManagedOomMode::Kill
            || self.memory_pressure == ManagedOomMode::Kill
            || !self.rules.is_empty()
    }
}

/// Unit types that systemd allows to configure `ManagedOOMSwap=`,
/// `ManagedOOMMemoryPressure=`, `ManagedOOMMemoryPressureLimit=`,
/// `ManagedOOMMemoryPressureDurationSec=` and `OOMRules=`.
pub const fn can_set_managed_oom(kind: Kind) -> bool {
    matches!(kind, Kind::Service | Kind::Slice | Kind::Scope)
}

/// Validates an `OOMRules=` rule name against systemd's
/// `string_is_safe(STRING_FILENAME)`.
pub fn valid_oom_rule(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !matches!(name, "." | "..")
        && !name.bytes().any(|b| {
            b < 0x20 || b == 0x7f || matches!(b, b'\\' | b'"' | b'\'' | b'*' | b'?' | b'[' | b'/')
        })
}

/// Which pressure notifications a service should request from its cgroup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PressureWatch {
    #[default]
    Auto,
    On,
    Off,
    Skip,
}

impl PressureWatch {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "" | "auto" => Some(Self::Auto),
            "skip" => Some(Self::Skip),
            _ => value::boolean(value).map(|on| if on { Self::On } else { Self::Off }),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "yes",
            Self::Off => "no",
            Self::Skip => "skip",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pressure {
    pub watch: PressureWatch,
    pub threshold: Usec,
}

impl Default for Pressure {
    fn default() -> Self {
        Self {
            watch: PressureWatch::Auto,
            threshold: 200 * MSEC,
        }
    }
}

impl Pressure {
    fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        if key.ends_with("Watch") {
            self.watch = PressureWatch::parse(value).ok_or("not a boolean, auto or skip")?;
        } else {
            self.threshold = match value {
                "" | "infinity" => Self::default().threshold,
                _ => span(value)?,
            };
        }
        Ok(())
    }
}

/// What takes the place of a unit's other limits while the system starts and
/// while it stops, where the unit says so.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Startup {
    pub cpu_weight: Option<u64>,
    pub cpus: Vec<u32>,
    pub nodes: Vec<u32>,
    pub memory_low: Option<u64>,
    pub memory_high: Option<u64>,
    pub memory_max: Option<u64>,
    pub memory_swap_max: Option<u64>,
}

/// The limits of a unit's cgroup. [`INFINITY`] is none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resources {
    /// The part of the CPUs it gets when others want them too, of 100 each.
    pub cpu_weight: Option<u64>,
    pub ip: IpFilter,
    pub binds: BindRules,
    pub interfaces: Interfaces,
    pub devices: DeviceFilter,
    /// The CPU time it gets per second.
    pub cpu_quota: Usec,
    /// How often it gets its part of that.
    pub cpu_period: Usec,
    /// The CPUs and the memory nodes it may use, in order; none for all of
    /// its slice's.
    pub cpus: Vec<u32>,
    pub nodes: Vec<u32>,
    /// How much of its memory is never reclaimed for others, and how much
    /// only when nothing else is left.
    pub memory_min: u64,
    pub memory_low: u64,
    /// Where its memory is reclaimed and its processes slowed down.
    pub memory_high: u64,
    /// Where its processes end.
    pub memory_max: u64,
    /// How much of its memory may be in swap.
    pub memory_swap_max: u64,
    pub startup: Startup,
    pub io_accounting: bool,
    pub memory_accounting: bool,
    pub memory_pressure: Pressure,
    pub cpu_pressure: Pressure,
    pub io_pressure: Pressure,
    // Some controllers are unavailable, but their settings still decide
    // whether systemd enables an automatic pressure watch.
    pressure_inputs: std::collections::BTreeSet<String>,
    /// How many processes and threads it may have, if the unit says.
    pub tasks_max: Option<u64>,
    pub tasks_accounting: bool,
    /// The controllers the unit gets to divide its group with, if that is
    /// left to it.
    pub delegate: Option<Vec<Controller>>,
    /// The group below its own that its main process is put in.
    pub subgroup: Option<String>,
    pub managed_oom: ManagedOom,
    oom_policy: Option<OomPolicy>,
}

impl Default for Resources {
    fn default() -> Resources {
        Resources {
            cpu_weight: None,
            ip: IpFilter::default(),
            binds: BindRules::default(),
            interfaces: Interfaces::default(),
            devices: DeviceFilter::default(),
            cpu_quota: INFINITY,
            cpu_period: 100 * MSEC,
            cpus: Vec::new(),
            nodes: Vec::new(),
            memory_min: 0,
            memory_low: 0,
            memory_high: INFINITY,
            memory_max: INFINITY,
            memory_swap_max: INFINITY,
            startup: Startup::default(),
            io_accounting: false,
            memory_accounting: true,
            memory_pressure: Pressure::default(),
            cpu_pressure: Pressure::default(),
            io_pressure: Pressure::default(),
            pressure_inputs: Default::default(),
            tasks_max: None,
            tasks_accounting: true,
            delegate: None,
            subgroup: None,
            managed_oom: ManagedOom::default(),
            oom_policy: None,
        }
    }
}

/// The settings for which the kernel has no controller, or the manager does
/// nothing. The unit runs without them.
pub const NOT_APPLIED: &[&str] = &[
    "BPFProgram",
    "BindNetworkInterface",
    "CPUSetPartition",
    "CoredumpReceive",
    "DefaultMemoryLow",
    "DefaultMemoryMin",
    "DefaultStartupMemoryLow",
    "DelegateNamespaces",
    "DisableControllers",
    "IODeviceLatencyTargetSec",
    "IODeviceWeight",
    "IOReadBandwidthMax",
    "IOReadIOPSMax",
    "IOWeight",
    "IOWriteBandwidthMax",
    "IOWriteIOPSMax",
    "IPAccounting",
    "IPEgressFilterPath",
    "IPIngressFilterPath",
    "NFTSet",
    "StartupIOWeight",
];

impl Resources {
    /// Applies `key`, if it is one of the resource controls of `kind`.
    pub(super) fn set(
        &mut self,
        key: &str,
        value: &str,
        kind: Kind,
        scope: &Scope<'_>,
    ) -> Result<Outcome, String> {
        let host = scope.host();
        if NOT_APPLIED.binary_search(&key).is_ok() {
            if key == "StartupIOWeight" || key.starts_with("IO") {
                match value.is_empty() {
                    true => self.pressure_inputs.remove(key),
                    false => self.pressure_inputs.insert(key.into()),
                };
            }
            return Ok(match super::asks_nothing(value) {
                true => Outcome::Applied,
                false => Outcome::NotApplied,
            });
        }
        // A share of the memory is a number of pages, an amount what it says.
        let any_memory = |value: &str| match amount(value, host.memory) {
            Some(bytes) if value.ends_with('%') => Ok(bytes / PAGE * PAGE),
            Some(bytes) => Ok(bytes),
            None => Err("not an amount of memory".to_string()),
        };
        // No protection, or nothing in swap, is a setting too, but no memory
        // is none.
        let memory = |value: &str| match any_memory(value)? {
            0 => Err("no memory at all".to_string()),
            bytes => Ok(bytes),
        };
        let protection = |value: &str| match value {
            "" => Ok(0),
            value => any_memory(value),
        };
        match key {
            "MemoryPressureWatch" | "MemoryPressureThresholdSec" => {
                self.memory_pressure.set(key, value)?
            }
            "CPUPressureWatch" | "CPUPressureThresholdSec" => self.cpu_pressure.set(key, value)?,
            "IOPressureWatch" | "IOPressureThresholdSec" => self.io_pressure.set(key, value)?,
            "DevicePolicy" => {
                self.devices.policy = match value {
                    "auto" => DevicePolicy::Auto,
                    "closed" => DevicePolicy::Closed,
                    "strict" => DevicePolicy::Strict,
                    _ => return Err("not auto, closed or strict".to_string()),
                };
            }
            "DeviceAllow" => return self.set_device_allow(value, scope),
            "SocketBindAllow" | "SocketBindDeny" => return self.binds.set(key, value),
            "RestrictNetworkInterfaces" => return self.interfaces.set(value),
            "IPAddressDeny" | "IPAddressAllow" => {
                let list = if key == "IPAddressDeny" {
                    &mut self.ip.deny
                } else {
                    &mut self.ip.allow
                };
                if value.is_empty() {
                    list.clear();
                }
                let mut invalid = Vec::new();
                for word in value.split_whitespace() {
                    let host = word.trim_end_matches('.').to_ascii_lowercase();
                    let prefixes = match word {
                        "any" => "0.0.0.0/0 ::/0",
                        "link-local" => "169.254.0.0/16 fe80::/64",
                        "multicast" => "224.0.0.0/4 ff00::/8",
                        _ if matches!(host.as_str(), "localhost" | "localhost.localdomain")
                            || host.ends_with(".localhost")
                            || host.ends_with(".localhost.localdomain") =>
                        {
                            "127.0.0.0/8 ::1"
                        }
                        _ => word,
                    };
                    for prefix in prefixes.split_whitespace() {
                        match prefix_address(prefix) {
                            Some(addr) => list.push(addr),
                            None => invalid.push(prefix),
                        }
                    }
                }
                if !invalid.is_empty() {
                    return Ok(Outcome::Partly(format!(
                        "invalid address prefixes: {}",
                        invalid.join(" ")
                    )));
                }
            }
            "CPUWeight" | "StartupCPUWeight" => {
                if value == "idle" {
                    self.pressure_inputs.insert(key.into());
                    return Ok(Outcome::NotApplied);
                }
                self.pressure_inputs.remove(key);
                let weight = match value {
                    "" => None,
                    _ => {
                        let weight = value.parse().ok();
                        let valid = weight.filter(|weight| (1..=10_000).contains(weight));
                        Some(valid.ok_or("not a weight from 1 to 10000")?)
                    }
                };
                match key {
                    "CPUWeight" => self.cpu_weight = weight,
                    _ => self.startup.cpu_weight = weight,
                }
            }
            "CPUQuota" => {
                self.cpu_quota = match value {
                    "" => INFINITY,
                    _ => {
                        let share = value::share(value).filter(|share| *share > 0);
                        let quota = share.and_then(|share| share.checked_mul(SEC / 10_000));
                        quota.ok_or("not a percentage above 0")?
                    }
                };
            }
            "CPUQuotaPeriodSec" => {
                self.cpu_period = match value {
                    "" => Resources::default().cpu_period,
                    _ => span(value)?.clamp(MSEC, SEC),
                };
            }
            "AllowedCPUs"
            | "AllowedMemoryNodes"
            | "StartupAllowedCPUs"
            | "StartupAllowedMemoryNodes" => {
                let more = value::cpus(value)?;
                let set = match key {
                    "AllowedCPUs" => &mut self.cpus,
                    "AllowedMemoryNodes" => &mut self.nodes,
                    "StartupAllowedCPUs" => &mut self.startup.cpus,
                    _ => &mut self.startup.nodes,
                };
                if value.is_empty() {
                    set.clear();
                }
                set.extend(more);
                set.sort_unstable();
                set.dedup();
            }
            // The scheduler counts it for every group.
            "CPUAccounting" => drop(flag(value)?),
            "IOAccounting" => self.io_accounting = flag(value)?,
            "MemoryMin" => self.memory_min = protection(value)?,
            "MemoryLow" => self.memory_low = protection(value)?,
            "MemoryHigh" => self.memory_high = memory(value)?,
            "MemoryMax" => self.memory_max = memory(value)?,
            "MemoryAccounting" => self.memory_accounting = flag(value)?,
            "MemorySwapMax" => self.memory_swap_max = any_memory(value)?,
            "StartupMemoryLow" => self.startup.memory_low = Some(protection(value)?),
            "StartupMemoryHigh" => self.startup.memory_high = Some(memory(value)?),
            "StartupMemoryMax" => self.startup.memory_max = Some(memory(value)?),
            "StartupMemorySwapMax" => self.startup.memory_swap_max = Some(any_memory(value)?),
            // The kernel does not compress what goes to swap.
            "MemoryZSwapMax" | "MemoryZSwapWriteback" | "StartupMemoryZSwapMax" => {}
            "TasksMax" => {
                self.tasks_max = match value {
                    "" => None,
                    _ => {
                        let tasks = match value.ends_with('%') {
                            true => amount(value, host.tasks),
                            false if value == "infinity" => Some(INFINITY),
                            false => value.parse().ok(),
                        };
                        let valid = tasks.filter(|tasks| *tasks > 0);
                        Some(valid.ok_or("not a number of tasks")?)
                    }
                };
            }
            "TasksAccounting" => self.tasks_accounting = flag(value)?,
            "ManagedOOMSwap" | "ManagedOOMMemoryPressure" => {
                if !can_set_managed_oom(kind) {
                    return Err("not supported for this unit type".to_string());
                }
                let mode = match value {
                    "" | "auto" => ManagedOomMode::Auto,
                    "kill" => ManagedOomMode::Kill,
                    _ => return Err("not auto or kill".to_string()),
                };
                if key == "ManagedOOMSwap" {
                    self.managed_oom.swap = mode;
                } else {
                    self.managed_oom.memory_pressure = mode;
                }
            }
            "ManagedOOMMemoryPressureLimit" => {
                if !can_set_managed_oom(kind) {
                    return Err("not supported for this unit type".to_string());
                }
                self.managed_oom.memory_pressure_limit = match value {
                    "" => 0,
                    _ => value::permyriad(value)
                        .map(value::scale_from_permyriad)
                        .ok_or("not a percentage from 0% to 100%")?,
                };
            }
            "ManagedOOMMemoryPressureDurationSec" => {
                if !can_set_managed_oom(kind) {
                    return Err("not supported for this unit type".to_string());
                }
                self.managed_oom.memory_pressure_duration = match value {
                    "" => INFINITY,
                    _ => {
                        let usec = span(value)?;
                        if usec < SEC || usec == INFINITY {
                            return Err("must be at least 1s and less than infinity".to_string());
                        }
                        usec
                    }
                };
            }
            "ManagedOOMPreference" => {
                self.managed_oom.preference = match value {
                    "" | "none" => ManagedOomPreference::None,
                    "avoid" => ManagedOomPreference::Avoid,
                    "omit" => ManagedOomPreference::Omit,
                    _ => return Err("not none, avoid or omit".to_string()),
                };
            }
            "OOMRules" => {
                if !can_set_managed_oom(kind) {
                    return Err("not supported for this unit type".to_string());
                }
                if value.is_empty() {
                    self.managed_oom.rules.clear();
                    return Ok(Outcome::Applied);
                }
                let parsed = words::split(value).map_err(|error| error.to_string())?;
                let mut invalid = Vec::new();
                for word in parsed {
                    if !valid_oom_rule(&word) {
                        invalid.push(word);
                        continue;
                    }
                    if !self.managed_oom.rules.contains(&word) {
                        self.managed_oom.rules.push(word);
                    }
                }
                if !invalid.is_empty() {
                    return Ok(Outcome::Partly(format!(
                        "invalid rule names: {}",
                        invalid.join(" ")
                    )));
                }
            }
            "OOMPolicy" if matches!(kind, Kind::Service | Kind::Scope) => {
                self.oom_policy = Some(match value {
                    "continue" => OomPolicy::Continue,
                    "stop" => OomPolicy::Stop,
                    "kill" => OomPolicy::Kill,
                    _ => return Err("not continue, stop or kill".to_string()),
                });
            }
            "Delegate" | "DelegateSubgroup" if matches!(kind, Kind::Service | Kind::Scope) => {
                return self.set_delegation(key, value)
            }
            _ => return Ok(Outcome::Unknown),
        }
        Ok(Outcome::Applied)
    }

    pub(crate) fn valid_subgroup(value: &str) -> bool {
        let taken = [
            "cgroup", "cpu", "cpuset", "memory", "pids", "io", "irq", "misc",
        ];
        let prefix = value.split_once('.').map(|(prefix, _)| prefix);
        value.len() <= 255
            && !value.contains('/')
            && !matches!(value, "." | ".." | CONTROL)
            && !prefix.is_some_and(|prefix| taken.contains(&prefix))
    }

    pub(super) fn set_delegation(&mut self, key: &str, value: &str) -> Result<Outcome, String> {
        match key {
            "Delegate" => return self.set_delegate(value),
            "DelegateSubgroup" => {
                if !Self::valid_subgroup(value) {
                    return Err("not the name of a group".to_string());
                }
                self.subgroup = Some(value.to_string()).filter(|name| !name.is_empty());
            }
            _ => return Ok(Outcome::Unknown),
        }
        Ok(Outcome::Applied)
    }

    fn set_device_allow(&mut self, value: &str, scope: &Scope<'_>) -> Result<Outcome, String> {
        if value.is_empty() {
            self.devices.allow.clear();
            return Ok(Outcome::Applied);
        }
        let mut words = words::Words::new(value);
        let Some(first) = words.next_word().map_err(|error| error.to_string())? else {
            self.devices.allow.clear();
            return Ok(Outcome::Applied);
        };
        let resolved = scope.expand(&first.text)?;
        let target = if let Some(name) = resolved.strip_prefix("block-") {
            DeviceTarget::Block(name.to_string())
        } else if let Some(name) = resolved.strip_prefix("char-") {
            DeviceTarget::Char(name.to_string())
        } else {
            let path = normalize_path(&resolved)
                .filter(|path| {
                    path.starts_with("/dev/") || path.starts_with("/run/systemd/inaccessible/")
                })
                .ok_or("not a device node path")?;
            DeviceTarget::Path(path)
        };
        let rights = words.rest().trim_start();
        let access = DeviceAccess::parse(rights).ok_or("not device rights (r, w, m)")?;
        if let Some(existing) = self
            .devices
            .allow
            .iter_mut()
            .find(|rule| rule.target == target)
        {
            existing.access = access;
        } else {
            self.devices.allow.push(DeviceRule { target, access });
        }
        Ok(Outcome::Applied)
    }

    fn set_delegate(&mut self, value: &str) -> Result<Outcome, String> {
        if value.is_empty() {
            self.delegate = Some(Vec::new());
            return Ok(Outcome::Applied);
        }
        if let Some(all) = value::boolean(value) {
            self.delegate = all.then(|| Controller::ALL.to_vec());
            return Ok(Outcome::Applied);
        }
        let controllers = self.delegate.get_or_insert_default();
        let mut missing = Vec::new();
        for name in value.split_whitespace() {
            match Controller::ALL.into_iter().find(|it| it.as_str() == name) {
                Some(controller) if controllers.contains(&controller) => {}
                Some(controller) => controllers.push(controller),
                None => missing.push(name),
            }
        }
        match missing.is_empty() {
            true => Ok(Outcome::Applied),
            false => Ok(Outcome::Partly(format!(
                "no such controllers: {}",
                missing.join(" ")
            ))),
        }
    }

    /// Fills in what the unit leaves to the manager.
    pub(super) fn settle(&mut self, kind: Kind, defaults: &UnitDefaults) {
        if self.memory_pressure.watch == PressureWatch::On {
            self.memory_accounting = true;
        }
        if kind != Kind::Slice {
            self.tasks_max = self.tasks_max.or(defaults.tasks_max);
        }
        // Who divides its group knows which part of it ran out.
        if self.delegate.is_none() {
            self.oom_policy = self.oom_policy.or(Some(defaults.oom_policy));
        }
    }

    /// The PSI files and whether auto mode requests each of them.
    pub fn pressure_watches(&self) -> [(&'static str, Pressure, bool); 3] {
        let cpu = self.cpu_weight.is_some()
            || self.startup.cpu_weight.is_some()
            || self.cpu_quota != INFINITY
            || self.pressure_inputs.contains("CPUWeight")
            || self.pressure_inputs.contains("StartupCPUWeight");
        let mut inputs = self.pressure_inputs.iter();
        let io = self.io_accounting
            || inputs.any(|key| key.starts_with("IO") || key == "StartupIOWeight");
        [
            ("memory", self.memory_pressure, self.memory_accounting),
            ("cpu", self.cpu_pressure, cpu),
            ("io", self.io_pressure, io),
        ]
    }

    pub fn oom_policy(&self) -> OomPolicy {
        // Who divides its group knows which part of it ran out.
        self.oom_policy.unwrap_or(match self.delegate {
            Some(_) => OomPolicy::Continue,
            None => OomPolicy::Stop,
        })
    }

    /// The group below the unit's own for a process: none but for a unit that
    /// divides its group, where only the groups without others below may have
    /// processes.
    pub fn subgroup(&self, main: bool) -> Option<&str> {
        self.delegate.as_ref()?;
        match main {
            true => self.subgroup.as_deref(),
            false => Some(CONTROL),
        }
    }

    /// Puts the limits for the start and the stop of the system in the place
    /// of the others.
    pub fn use_startup(&mut self) {
        let startup = &self.startup;
        self.cpu_weight = startup.cpu_weight.or(self.cpu_weight);
        if !startup.cpus.is_empty() {
            self.cpus.clone_from(&startup.cpus);
        }
        if !startup.nodes.is_empty() {
            self.nodes.clone_from(&startup.nodes);
        }
        self.memory_low = startup.memory_low.unwrap_or(self.memory_low);
        self.memory_high = startup.memory_high.unwrap_or(self.memory_high);
        self.memory_max = startup.memory_max.unwrap_or(self.memory_max);
        self.memory_swap_max = startup.memory_swap_max.unwrap_or(self.memory_swap_max);
    }

    /// The controllers that the unit's group needs, which are the same during
    /// the start of the system and after it.
    pub fn controllers(&self) -> Vec<Controller> {
        let delegated = self.delegate.as_deref().unwrap_or_default();
        let limited = |files: &[&str]| {
            let none = Resources::default().files();
            let mut own = self.files().into_iter().zip(none);
            own.any(|(own, none)| own != none && files.contains(&own.0))
        };
        let needs = |controller| match controller {
            Controller::Cpu => {
                let weight = self.cpu_weight.or(self.startup.cpu_weight);
                weight.is_some() || limited(&["cpu.max"])
            }
            Controller::Cpuset => {
                let startup = &self.startup;
                let sets = [&self.cpus, &self.nodes, &startup.cpus, &startup.nodes];
                sets.iter().any(|set| !set.is_empty())
            }
            Controller::Io => self.io_accounting,
            Controller::Memory => {
                let files = [
                    "memory.min",
                    "memory.low",
                    "memory.high",
                    "memory.max",
                    "memory.swap.max",
                    "memory.oom.group",
                ];
                let startup = &self.startup;
                self.memory_accounting
                    || startup.memory_low.is_some()
                    || startup.memory_high.is_some()
                    || startup.memory_max.is_some()
                    || startup.memory_swap_max.is_some()
                    || limited(&files)
            }
            Controller::Pids => self.tasks_accounting || limited(&["pids.max"]),
        };
        let all = Controller::ALL.into_iter();
        all.filter(|it| delegated.contains(it) || needs(*it))
            .collect()
    }

    /// What the files of the unit's group have to say. Without any setting
    /// that is what those of a new group do.
    pub fn files(&self) -> [(&'static str, String); 11] {
        let limit = |limit: u64| match limit {
            INFINITY => "max".to_string(),
            limit => limit.to_string(),
        };
        // The kernel counts pages. A limit below one leaves room for nothing.
        let memory = |bytes: u64| match bytes {
            INFINITY => limit(bytes),
            _ => limit(bytes / PAGE * PAGE),
        };
        let quota = match self.cpu_quota {
            INFINITY => format!("max {}", self.cpu_period),
            quota => {
                // The kernel hands out 1 ms and more.
                let least = (MSEC * SEC).div_ceil(quota).min(SEC);
                let period = self.cpu_period.max(least);
                format!(
                    "{} {period}",
                    (u128::from(quota) * u128::from(period) / u128::from(SEC))
                        .max(u128::from(MSEC))
                )
            }
        };
        let together = self.oom_policy() == OomPolicy::Kill;
        [
            ("cpu.weight", self.cpu_weight.unwrap_or(100).to_string()),
            ("cpu.max", quota),
            ("cpuset.cpus", cpu_ranges(self.cpus.iter().copied())),
            ("cpuset.mems", cpu_ranges(self.nodes.iter().copied())),
            ("memory.min", memory(self.memory_min)),
            ("memory.low", memory(self.memory_low)),
            ("memory.high", memory(self.memory_high)),
            ("memory.max", memory(self.memory_max)),
            ("memory.swap.max", memory(self.memory_swap_max)),
            ("memory.oom.group", u8::from(together).to_string()),
            ("pids.max", limit(self.tasks_max.unwrap_or(INFINITY))),
        ]
    }
}

/// The group of the processes beside the main one of a unit that divides its
/// own.
const CONTROL: &str = ".control";

const PAGE: u64 = 4096;

/// A size, or a percentage of what there is. Empty stands for no limit.
fn amount(value: &str, all: u64) -> Option<u64> {
    if value.is_empty() {
        return Some(INFINITY);
    }
    match value::share(value) {
        Some(share) => Some((u128::from(all) * u128::from(share) / 10_000) as u64),
        None => value::size(value),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpFilter {
    pub allow: Vec<(std::net::IpAddr, u8)>,
    pub deny: Vec<(std::net::IpAddr, u8)>,
}

/// `DevicePolicy=`: how a unit's cgroup filters device access.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DevicePolicy {
    /// Allows all devices unless `DeviceAllow=` is set, in which case the
    /// implicit pseudo-devices and the allow list apply.
    #[default]
    Auto,
    /// Allows the implicit pseudo-devices and any `DeviceAllow=` entries.
    Closed,
    /// Allows only what `DeviceAllow=` lists.
    Strict,
}

impl DevicePolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            DevicePolicy::Auto => "auto",
            DevicePolicy::Closed => "closed",
            DevicePolicy::Strict => "strict",
        }
    }
}

/// Device access permissions, matching Linux's `BPF_DEVCG_ACC_*` bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceAccess(u8);

impl DeviceAccess {
    pub const MKNOD: u8 = 1;
    pub const READ: u8 = 2;
    pub const WRITE: u8 = 4;
    pub const ALL: DeviceAccess = DeviceAccess(Self::MKNOD | Self::READ | Self::WRITE);

    pub const fn from_bits(bits: u8) -> DeviceAccess {
        DeviceAccess(bits & Self::ALL.0)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub fn is_all(self) -> bool {
        self.0 == Self::ALL.0
    }

    /// The letters of `DeviceAllow=`.
    pub fn letters(self) -> String {
        let letters = [(Self::READ, 'r'), (Self::WRITE, 'w'), (Self::MKNOD, 'm')];
        let set = letters.into_iter().filter(|(bit, _)| self.0 & bit != 0);
        set.map(|(_, letter)| letter).collect()
    }

    /// Parses a combination of `r`, `w`, and `m`. An empty string means all
    /// three (`rwm`), as in systemd's `DeviceAllow=`.
    pub fn parse(text: &str) -> Option<DeviceAccess> {
        if text.is_empty() {
            return Some(DeviceAccess::ALL);
        }
        let mut bits = 0u8;
        for byte in text.bytes() {
            match byte {
                b'r' => bits |= Self::READ,
                b'w' => bits |= Self::WRITE,
                b'm' => bits |= Self::MKNOD,
                _ => return None,
            }
        }
        Some(DeviceAccess(bits))
    }
}

/// What a `DeviceAllow=` entry names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceTarget {
    /// A normalized path under `/dev/` or `/run/systemd/inaccessible/`.
    Path(String),
    /// `char-<pattern>`: `*`, a major number, or a `/proc/devices` pattern.
    Char(String),
    /// `block-<pattern>`: `*`, a major number, or a `/proc/devices` pattern.
    Block(String),
}

impl std::fmt::Display for DeviceTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeviceTarget::Path(path) => f.write_str(path),
            DeviceTarget::Char(pattern) => write!(f, "char-{pattern}"),
            DeviceTarget::Block(pattern) => write!(f, "block-{pattern}"),
        }
    }
}

/// One `DeviceAllow=` rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRule {
    pub target: DeviceTarget,
    pub access: DeviceAccess,
}

/// `DevicePolicy=` and `DeviceAllow=` settings of a unit's cgroup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceFilter {
    pub policy: DevicePolicy,
    pub allow: Vec<DeviceRule>,
}

impl DeviceFilter {
    /// Whether this unit needs a cgroup device BPF program.
    pub fn is_active(&self) -> bool {
        self.policy != DevicePolicy::Auto || !self.allow.is_empty()
    }
}

fn prefix_address(word: &str) -> Option<(std::net::IpAddr, u8)> {
    let (ip, prefix) = match word.split_once('/') {
        Some((ip, len)) => (ip, Some(len.parse().ok()?)),
        None => (word, None),
    };
    let ip: std::net::IpAddr = ip.parse().ok()?;
    let width = if ip.is_ipv4() { 32 } else { 128 };
    let bits = prefix.unwrap_or(width);
    (bits <= width).then_some((ip, bits))
}
