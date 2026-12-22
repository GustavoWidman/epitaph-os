//! Presets: the lists of a system that say which units are enabled on it.

use std::collections::BTreeMap;

use abi::Errno;

use super::find::{Search, Units};
use super::{gather, Disk, Flags, Installer, Outcome, Stat};
use crate::devices::fnmatch;
use crate::name::Name;

/// Where presets are, the first directory with a file of a name winning.
pub(crate) const DIRECTORIES: [&str; 4] = [
    "/etc/systemd/system-preset",
    "/run/systemd/system-preset",
    "/usr/local/lib/systemd/system-preset",
    "/usr/lib/systemd/system-preset",
];

/// Which part of the presets to apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Full,
    EnableOnly,
    DisableOnly,
}

impl Mode {
    pub fn parse(text: &str) -> Option<Mode> {
        match text {
            "" | "full" => Some(Mode::Full),
            "enable-only" => Some(Mode::EnableOnly),
            "disable-only" => Some(Mode::DisableOnly),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Enable,
    Disable,
    Ignore,
}

pub(crate) struct Rule {
    action: Action,
    pattern: String,
    /// For a template, which of its instances the rule is about.
    instances: Vec<String>,
}

fn parse_line(line: &str) -> Option<Rule> {
    let (action, pattern) = line.trim().split_once(char::is_whitespace)?;
    let pattern = pattern.trim_start();
    let whole = |action| Rule {
        action,
        pattern: pattern.to_string(),
        instances: Vec::new(),
    };
    match action {
        "enable" => {
            let mut words = pattern.split_whitespace().map(str::to_string);
            let rule = Rule {
                action: Action::Enable,
                pattern: words.next()?,
                instances: words.collect(),
            };
            let template = Name::parse(&rule.pattern).is_some_and(|name| name.is_template());
            (rule.instances.is_empty() || template).then_some(rule)
        }
        "disable" => Some(whole(Action::Disable)),
        "ignore" => Some(whole(Action::Ignore)),
        _ => None,
    }
}

pub(crate) fn parse(text: &str) -> impl Iterator<Item = Rule> + '_ {
    text.lines().filter_map(parse_line)
}

/// What the first rule for a unit says, and the instances if it names some
/// of the template. A unit that no rule is about is enabled.
pub(crate) fn decide(rules: impl IntoIterator<Item = Rule>, name: &str) -> (Action, Vec<Name>) {
    let unit = Name::parse(name);
    for rule in rules {
        let of_rule = |unit: &&Name| {
            let template = unit.template();
            template.as_ref().unwrap_or(unit).as_str() == rule.pattern
        };
        if let Some(unit) = unit.as_ref().filter(of_rule) {
            if unit.is_template() && !rule.instances.is_empty() {
                let instances = rule.instances.iter();
                let named = instances.filter_map(|instance| unit.with_instance(instance));
                return (rule.action, named.collect());
            }
            if rule
                .instances
                .iter()
                .any(|it| Some(it.as_str()) == unit.instance())
            {
                return (rule.action, Vec::new());
            }
        }
        if fnmatch(&rule.pattern.replace('\\', "\\\\"), name) {
            return (rule.action, Vec::new());
        }
    }
    (Action::Enable, Vec::new())
}

/// Mistakes in one unit, which do not stop the others.
fn is_about_the_unit(error: Errno) -> bool {
    use Errno::*;
    matches!(
        error,
        EEXIST
            | ERFKILL
            | EADDRNOTAVAIL
            | ETXTBSY
            | EBADSLT
            | EIDRM
            | EUCLEAN
            | ELOOP
            | EXDEV
            | ENOENT
            | ENOLINK
            | EUNATCH
    )
}

/// The units to enable and those to disable.
#[derive(Default)]
struct Plan {
    enable: Units,
    disable: Units,
}

impl<D: Disk> Installer<'_, D> {
    pub fn preset(&mut self, flags: Flags, mode: Mode, names: &[String]) -> Outcome {
        let texts = self.read_presets()?;
        let mut plan = Plan::default();
        for name in names {
            self.plan(&mut plan, &texts, name)?;
        }
        self.carry_out(plan, flags, mode)
    }

    pub fn preset_all(&mut self, flags: Flags, mode: Mode) -> Outcome {
        let texts = self.read_presets()?;
        let mut plan = Plan::default();
        for directory in self.search {
            let entries = match self.disk.list(directory) {
                Err(Errno::ENOENT) => continue,
                entries => entries?,
            };
            for (name, stat) in entries {
                let file = matches!(stat, Stat::File | Stat::Empty | Stat::Link);
                if file && Name::parse(&name).is_some() {
                    self.plan(&mut plan, &texts, &name)?;
                }
            }
        }
        self.carry_out(plan, flags, mode)
    }

    fn read_presets(&self) -> Result<Vec<String>, Errno> {
        let mut files = BTreeMap::new();
        for directory in DIRECTORIES {
            for (name, _) in self.disk.list(directory).unwrap_or_default() {
                if name.ends_with(".preset") {
                    let path = format!("{directory}/{name}");
                    files.entry(name).or_insert(path);
                }
            }
        }
        let mut texts = Vec::new();
        for path in files.values() {
            match self.disk.read(path) {
                Err(Errno::ENOENT) => {}
                text => texts.push(text?),
            }
        }
        Ok(texts)
    }

    fn plan(&mut self, plan: &mut Plan, texts: &[String], name: &str) -> Result<(), Errno> {
        match self.plan_one(plan, texts, name) {
            Err(error) if !is_about_the_unit(error) => Err(error),
            _ => Ok(()),
        }
    }

    fn plan_one(&mut self, plan: &mut Plan, texts: &[String], name: &str) -> Result<(), Errno> {
        if plan.enable.find(name).is_some() || plan.disable.find(name).is_some() {
            return Ok(());
        }
        let mut units = Units::default();
        let at = self.discover(&mut units, name, Search::FOLLOW)?;
        if units[at].name.as_str() != name {
            // The unit it is an alias of has a rule of its own.
            return Ok(());
        }
        match decide(texts.iter().flat_map(|text| parse(text)), name) {
            (Action::Enable, instances) if instances.is_empty() => {
                self.discover_and_check(&mut plan.enable, name, Search::LOAD_AND_FOLLOW)?;
            }
            (Action::Enable, instances) => {
                for name in instances {
                    let (units, search) = (&mut plan.enable, Search::LOAD_AND_FOLLOW);
                    self.discover_and_check(units, name.as_str(), search)?;
                }
            }
            (Action::Disable, _) => {
                self.discover(&mut plan.disable, name, Search::FOLLOW)?;
            }
            (Action::Ignore, _) => {}
        }
        Ok(())
    }

    fn carry_out(&mut self, mut plan: Plan, flags: Flags, mode: Mode) -> Outcome {
        let mut outcome = Ok(false);
        if mode != Mode::EnableOnly {
            let mut marked = self.mark_for_removal(&mut plan.disable)?;
            let removed = self.remove_links(&mut marked, flags.config(), false);
            gather(&mut outcome, removed.map(|()| false));
        }
        if mode != Mode::DisableOnly {
            self.lenient = true;
            let enabled = self.apply(&mut plan.enable, flags, Search::LOAD);
            self.lenient = false;
            gather(&mut outcome, enabled);
        }
        outcome
    }
}
