//! What `systemctl is-enabled` and the presets say of a unit's file, and
//! whether the unit's files changed since they were read.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};

use super::{Files, Loader, PERSISTENT_CONTROL, RUNTIME_CONTROL, TRANSIENT};
use crate::config::{Load, Unit};
use crate::install::presets;
use crate::name::{normalize_path, Kind, Name};

/// Where `systemctl enable` makes its links.
const CONFIGURATION: &str = "/etc/systemd/system";

const GENERATED: [&str; 3] = [
    "/run/systemd/generator.early",
    "/run/systemd/generator",
    "/run/systemd/generator.late",
];

/// More links in a row than a unit file is behind.
const LINKS: usize = 64;

/// How far a unit is linked from one directory of the search path.
#[derive(Clone, Copy, Default)]
struct Linked {
    /// As `systemctl enable` does it.
    enabled: bool,
    /// The unit's own name is a link to a file of that name elsewhere.
    same_name: bool,
    /// By a name that `[Install]` does not have.
    other_name: bool,
}

/// `UnitFileState` and `UnitFilePreset` of a unit, once somebody asked for
/// them, and which reading of the directories they are from.
#[derive(Debug, Default)]
pub(crate) struct FileStates {
    reading: Cell<u64>,
    state: Cell<Option<&'static str>>,
    preset: Cell<Option<&'static str>>,
}

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn is_runtime(directory: &str) -> bool {
    directory.starts_with("/run/")
}

impl<F: Files> Loader<F> {
    /// The unit's main file, which a masked unit has too.
    fn fragment(&self, unit: &Unit) -> Option<String> {
        if unit.load != Load::Masked {
            return unit.source.clone();
        }
        let names = std::iter::once(unit.name.clone()).chain(unit.name.template());
        let mut found = names.filter_map(|name| {
            let dir = *self.index().entries.get(name.as_str())?.first()?;
            Some(format!("{}/{name}", self.paths[dir]))
        });
        found.next()
    }

    /// `enabled`, `static`, `masked` or another word of `systemctl
    /// is-enabled` for the name of a unit, or nothing if it has no file. It is
    /// `bad` when what has the name cannot be read as one.
    ///
    /// The answer is of the files as they are, whatever the manager has read.
    pub fn file_state(&self, name: &Name) -> Option<&'static str> {
        let index = self.index();
        let file = std::iter::once(name.clone())
            .chain(name.template())
            .find(|file| {
                let found = index.entries.get(file.as_str());
                found.is_some_and(|directories| !directories.is_empty())
            })?;
        let templates = [
            Kind::Service,
            Kind::Socket,
            Kind::Target,
            Kind::Timer,
            Kind::Path,
        ];
        if file.is_template() && !templates.contains(&name.kind()) {
            return Some("bad");
        }
        let unit = self.load_file(name);
        Some(match self.fragment(&unit) {
            Some(path) => self.state_of(&unit, path),
            None => "bad",
        })
    }

    fn current<'a>(&self, states: &'a FileStates) -> &'a FileStates {
        if states.reading.replace(self.reading) != self.reading {
            states.state.set(None);
            states.preset.set(None);
        }
        states
    }

    /// The `UnitFileState` of a unit in the manager, which has `states`.
    pub(crate) fn unit_state(&self, unit: &Unit, states: &FileStates) -> &'static str {
        let kept = &self.current(states).state;
        let state = kept.get().unwrap_or_else(|| self.read_state(unit));
        kept.set(Some(state));
        state
    }

    /// The same for `UnitFilePreset`.
    pub(crate) fn unit_preset(&self, unit: &Unit, states: &FileStates) -> &'static str {
        let kept = &self.current(states).preset;
        let preset = kept.get().unwrap_or_else(|| self.file_preset(unit));
        kept.set(Some(preset));
        preset
    }

    /// Nothing when no file describes the unit, and `bad` when its file is no
    /// longer there.
    fn read_state(&self, unit: &Unit) -> &'static str {
        if self.fragment(unit).is_none() && !self.provides(&unit.name) {
            return "";
        }
        if unit.transient {
            return "transient";
        }
        let gone = match self.provides(&unit.name) {
            true => "",
            false => "bad",
        };
        self.file_state(&unit.name).unwrap_or(gone)
    }

    fn state_of(&self, unit: &Unit, mut path: String) -> &'static str {
        if unit.load == Load::Masked {
            return match is_runtime(&path) {
                true => "masked-runtime",
                false => "masked",
            };
        }
        for _ in 0..LINKS {
            let Some(target) = self.files.link(&path) else {
                break;
            };
            let absolute = match target.starts_with('/') {
                true => normalize_path(&target),
                false => normalize_path(&format!("{}/{target}", split(&path).0)),
            };
            match absolute {
                Some(absolute) => path = absolute,
                None => break,
            }
        }
        let (directory, file) = split(&path);
        if unit.name.instance().is_none() && file != unit.name.as_str() {
            return "alias";
        }
        if GENERATED.contains(&directory) {
            return "generated";
        }
        if directory == TRANSIENT {
            return "transient";
        }
        let links = self.links(unit, directory);
        let any = |found: fn(&Linked) -> bool, within: fn(&str) -> bool| {
            (links.iter().zip(&self.paths)).any(|(linked, path)| within(path) && found(linked))
        };
        let configured = |path: &str| path == CONFIGURATION;
        let install = &unit.install;
        if any(|it| it.enabled, configured) {
            "enabled"
        } else if any(|it| it.enabled, is_runtime) {
            "enabled-runtime"
        } else if unit.name.instance().is_some() && any(|it| it.enabled, |_| true) {
            // An instance that a package links is wanted for good.
            "static"
        } else if any(|it| it.same_name, configured) {
            "linked"
        } else if any(|it| it.same_name, is_runtime) {
            "linked-runtime"
        } else if any(|it| it.other_name, configured) || any(|it| it.other_name, is_runtime) {
            "indirect"
        } else if !(install.wanted_by.is_empty()
            && install.required_by.is_empty()
            && install.upheld_by.is_empty()
            && install.alias.is_empty())
        {
            "disabled"
        } else if !install.also.is_empty() {
            "indirect"
        } else {
            "static"
        }
    }

    /// The links to a unit in each directory of the search path. Its file is
    /// in `home`, and links of its name in later directories do not count.
    fn links(&self, unit: &Unit, home: &str) -> Vec<Linked> {
        let name = unit.name.as_str();
        let index = self.index();
        let mut links = vec![Linked::default(); self.paths.len()];
        for (entry, directories) in &index.entries {
            if ![".wants", ".requires", ".upholds"]
                .iter()
                .any(|suffix| entry.ends_with(suffix))
            {
                continue;
            }
            for &dir in directories {
                let link = format!("{}/{entry}/{name}", self.paths[dir]);
                links[dir].enabled |= self.files.link(&link).is_some();
            }
        }
        for alias in index.aliases.get(name).into_iter().flatten() {
            for &dir in index.entries.get(alias).into_iter().flatten() {
                let target = self.files.link(&format!("{}/{alias}", self.paths[dir]));
                if target.is_some_and(|target| split(&target).1 == name) {
                    match unit.install.alias.contains(alias) {
                        true => links[dir].enabled = true,
                        false => links[dir].other_name = true,
                    }
                }
            }
        }
        for &dir in index.entries.get(name).into_iter().flatten() {
            let path = &self.paths[dir];
            let hidden = self.paths[..dir].iter().any(|path| path == home);
            if let Some(target) = self.files.link(&format!("{path}/{name}")) {
                match (split(&target).1 == name, hidden) {
                    (true, false) => links[dir].same_name = true,
                    (false, true) => {}
                    _ => links[dir].enabled = true,
                }
            }
        }
        links
    }

    /// `enabled`, `disabled` or `ignored`: what `systemctl preset` would make
    /// of the unit. The first rule that matches counts, and without one
    /// everything is enabled.
    pub fn file_preset(&self, unit: &Unit) -> &'static str {
        let Some(path) = self.fragment(unit).filter(|_| !unit.transient) else {
            return "";
        };
        let name = split(&path).1;
        let mut files = BTreeMap::new();
        for directory in presets::DIRECTORIES {
            for file in self.files.list(directory) {
                if file.ends_with(".preset") {
                    let path = format!("{directory}/{file}");
                    files.entry(file).or_insert(path);
                }
            }
        }
        let texts = files.values().filter_map(|path| self.files.read(path));
        let texts: Vec<String> = texts.collect();
        let rules = texts.iter().flat_map(|text| presets::parse(text));
        match presets::decide(rules, name).0 {
            presets::Action::Enable => "enabled",
            presets::Action::Disable => "disabled",
            presets::Action::Ignore => "ignored",
        }
    }

    /// One number for when the files of a unit were last written.
    ///
    /// What the manager itself writes is not on the disk yet when it reads it,
    /// and nobody else changes it.
    pub(super) fn written(&self, unit: &Unit) -> u64 {
        // Without a file it is as it was made, with nothing written.
        if unit.source.is_none() && unit.drop_ins.is_empty() {
            return 0;
        }
        let mut hasher = DefaultHasher::new();
        watched_source(unit)
            .map(|path| self.files.stamp(path))
            .hash(&mut hasher);
        for path in unit.source.iter().chain(&unit.drop_ins) {
            let own = [TRANSIENT, RUNTIME_CONTROL, PERSISTENT_CONTROL]
                .iter()
                .any(|directory| std::path::Path::new(path).starts_with(directory));
            if !own {
                self.files.stamp(path).hash(&mut hasher);
            }
        }
        hasher.finish()
    }

    /// Whether `daemon-reload` would read other files for the unit, or the
    /// same ones with something else in them.
    pub fn is_outdated(&self, unit: &Unit) -> bool {
        match unit.load {
            Load::NotFound => return false,
            Load::Masked => {
                let text = self.fragment(unit).and_then(|path| self.read(&path));
                return text.is_none_or(|text| !text.is_empty());
            }
            // A scope that is not transient has no file to go by.
            Load::Bad(_) if unit.source.is_none() => return false,
            Load::Loaded | Load::Bad(_) => {}
        }
        if self.provides(&unit.name) {
            return false;
        }
        // As in systemd, a source that is gone counts as changed.
        if watched_source(unit).is_some_and(|path| self.files.stamp(path) == 0) {
            return true;
        }
        let everywhere: Vec<usize> = (0..self.paths.len()).collect();
        let drop_ins = self.drop_ins(&self.names(&unit.name), &|_| &everywhere);
        self.written(unit) != unit.written || !drop_ins.iter().map(|it| &it.path).eq(&unit.drop_ins)
    }
}

/// The source of a unit whose changes make it outdated. What the kernel makes
/// up counts as watched all the time.
fn watched_source(unit: &Unit) -> Option<&str> {
    let path = unit.source_path.as_deref()?;
    let kernel = ["/proc", "/sys"];
    let made_up = kernel
        .iter()
        .any(|directory| std::path::Path::new(path).starts_with(directory));
    (!made_up).then_some(path)
}
