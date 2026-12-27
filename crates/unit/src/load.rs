//! Finding a unit's files: the search path and its precedence, drop-ins,
//! templates, aliases, masks and the `.wants` and `.requires` directories.

mod install;
pub mod snapshot;

pub(crate) use install::FileStates;

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};

use crate::config::{Body, Dep, Load, Source, Unit};
use crate::name::{Kind, Name};
use crate::specifier::Host;
use crate::system_conf::UnitDefaults;

pub const PERSISTENT_CONTROL: &str = "/etc/systemd/system.control";
pub const RUNTIME_CONTROL: &str = "/run/systemd/system.control";
pub const TRANSIENT: &str = "/run/systemd/transient";

/// The directories unit files are in, the first winning. What generators
/// write comes before, between and after the units people and packages wrote.
pub const SEARCH_PATH: [&str; 13] = [
    PERSISTENT_CONTROL,
    RUNTIME_CONTROL,
    TRANSIENT,
    "/run/systemd/generator.early",
    "/etc/systemd/system",
    // The units of images that `portablectl` attached.
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.late",
];

/// Where to look for unit files if the manager's environment has `extra` for
/// `SYSTEMD_UNIT_PATH`: in its directories alone, or, if it ends with a colon,
/// in them first and then in the usual ones.
pub fn search_path(extra: Option<&str>) -> Vec<String> {
    let extra = extra.unwrap_or_default();
    let mut paths: Vec<String> = Vec::new();
    for path in extra.split(':').filter(|path| !path.is_empty()) {
        let path = format!("/{}", path.trim_matches('/'));
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    if paths.is_empty() || extra.ends_with(':') {
        for path in SEARCH_PATH {
            if !paths.iter().any(|other| other == path) {
                paths.push(path.to_string());
            }
        }
    }
    paths
}

/// The directory beside the unit files with the programs for their scripts,
/// each at `UNIT/LINE.json`. The files of the units do not mention them.
const PROGRAMS: &str = ".epitaph-programs";

/// The filesystem as the loader needs it.
pub trait Files: 'static {
    /// Drop any data that belongs to the previous search index.
    fn rescan(&mut self) {}

    /// The text of a file, following links. `None` if there is none.
    fn read(&self, path: &str) -> Option<String>;
    /// Read at most the service program size limit plus one byte.
    fn read_program(&self, path: &str) -> Option<String> {
        self.read(path)
    }
    /// The names in a directory, or none if it does not exist.
    fn list(&self, path: &str) -> Vec<String>;
    /// Where a symbolic link points, if `path` is one.
    fn link(&self, path: &str) -> Option<String>;
    /// What becomes another number when a directory gets or loses a name, or
    /// when a file is written.
    fn stamp(&self, path: &str) -> u128;
}

pub struct Loader<F> {
    files: F,
    host: Host,
    defaults: UnitDefaults,
    paths: Vec<String>,
    index: OnceCell<Index>,
    /// How often the states of the unit files were forgotten, from one on.
    reading: u64,
    /// Files the manager is about to ask the supervisor to write.
    staged: Vec<Source>,
    provided: &'static [&'static str],
}

/// What the search path holds.
struct Index {
    /// The stamp of each directory when it was read.
    stamps: Vec<u128>,
    /// Each name in any directory, with the directories that have it, in
    /// search order.
    entries: HashMap<String, Vec<usize>>,
    /// The name a unit's link points at.
    alias_of: HashMap<String, String>,
    /// The names linked to a unit.
    aliases: HashMap<String, Vec<String>>,
    /// The paths of the unit files with programs.
    compiled: HashSet<String>,
}

impl<F: Files> Loader<F> {
    pub fn new(files: F, host: Host, paths: Vec<String>) -> Loader<F> {
        Loader {
            files,
            defaults: UnitDefaults::of(host.tasks),
            host,
            paths,
            index: OnceCell::new(),
            reading: 1,
            staged: Vec::new(),
            provided: &[],
        }
    }

    /// These services and sockets are part of the manager. They take
    /// precedence over unit files, including masks and drop-ins.
    pub fn providing(mut self, names: &'static [&'static str]) -> Self {
        self.provided = names;
        self.rescan();
        self
    }

    fn provides(&self, name: &Name) -> bool {
        self.provided.contains(&name.as_str())
            || name
                .template()
                .is_some_and(|t| self.provided.contains(&t.as_str()))
    }

    /// Takes what units have of the manager, which those read from then on
    /// start from.
    pub fn set_defaults(&mut self, defaults: UnitDefaults) {
        self.defaults = defaults;
    }

    pub fn defaults(&self) -> &UnitDefaults {
        &self.defaults
    }

    /// A unit of which no file says anything.
    pub(crate) fn empty(&self, name: Name) -> Unit {
        let mut unit = Unit::empty(name);
        unit.start_from(&self.defaults);
        unit.fill_in(&self.defaults);
        unit
    }

    pub fn files(&self) -> &F {
        &self.files
    }

    pub fn host(&self) -> &Host {
        &self.host
    }

    /// Another kernel runs from here on, for the units that are read then.
    pub fn set_kernel_release(&mut self, release: String) {
        self.host.kernel_release = release;
    }

    /// The directories unit files are in, the first winning.
    pub fn paths(&self) -> &[String] {
        &self.paths
    }

    /// Reads the machine's zone again. Returns whether it is another one.
    pub(crate) fn refresh_zone(&mut self) -> bool {
        self.host.zones.refresh()
    }

    /// Forgets what the directories held, as `daemon-reload` asks.
    pub fn rescan(&mut self) {
        self.files.rescan();
        self.index = OnceCell::new();
        self.reading += 1;
    }

    /// Reads the directories again if any of them has changed.
    pub fn refresh(&mut self) {
        let changed = |index: &Index| index.stamps != self.stamps();
        if self.index.get().is_some_and(changed) {
            self.rescan();
        }
    }

    /// Read a whole batch together, including dependencies between files
    /// in the batch. After loading, give the files back to the supervisor.
    pub(crate) fn stage(&mut self, files: Vec<Source>) -> Vec<Source> {
        self.rescan();
        std::mem::replace(&mut self.staged, files)
    }

    fn list(&self, path: &str) -> Vec<String> {
        let mut names = self.files.list(path);
        if !self.staged.is_empty() {
            let prefix = format!("{path}/");
            for file in &self.staged {
                if let Some(rest) = file.path.strip_prefix(&prefix) {
                    names.push(rest.split_once('/').map_or(rest, |(name, _)| name).into());
                }
            }
            names.sort_unstable();
            names.dedup();
        }
        names
    }

    fn stamps(&self) -> Vec<u128> {
        self.paths
            .iter()
            .map(|path| self.files.stamp(path))
            .collect()
    }

    fn index(&self) -> &Index {
        self.index.get_or_init(|| {
            let mut index = Index {
                stamps: self.stamps(),
                entries: HashMap::new(),
                alias_of: HashMap::new(),
                aliases: HashMap::new(),
                compiled: HashSet::new(),
            };
            for (dir, path) in self.paths.iter().enumerate() {
                for name in self.list(path) {
                    index.entries.entry(name).or_default().push(dir);
                }
            }
            for &dir in index.entries.get(PROGRAMS).into_iter().flatten() {
                let dir = &self.paths[dir];
                for name in self.files.list(&format!("{dir}/{PROGRAMS}")) {
                    index.compiled.insert(format!("{dir}/{name}"));
                }
            }
            for name in self.provided {
                index.entries.entry((*name).into()).or_default();
            }
            for (name, dirs) in &index.entries {
                let Some(unit) = Name::parse(name) else {
                    continue;
                };
                // A swap's name must match its own What=, even for links.
                if unit.kind() == Kind::Swap || self.provides(&unit) {
                    continue;
                }
                let path = format!("{}/{name}", self.paths[dirs[0]]);
                if self.staged.iter().any(|file| file.path == path) {
                    continue;
                }
                let Some(target) = self.files.link(&path) else {
                    continue;
                };
                let target = target.rsplit('/').next().unwrap_or_default();
                // A link to a file of another name is an alias when that name
                // is a unit here too, of the same type and shape.
                let same_shape = Name::parse(target).is_some_and(|other| {
                    other.kind() == unit.kind()
                        && other.stem().contains('@') == unit.stem().contains('@')
                });
                if target != name && same_shape && index.entries.contains_key(target) {
                    index.alias_of.insert(name.clone(), target.to_string());
                }
            }
            let mut pairs: Vec<_> = index.alias_of.keys().cloned().collect();
            pairs.sort_unstable();
            for name in pairs {
                let target = resolve(&index.alias_of, &name);
                index.aliases.entry(target).or_default().push(name);
            }
            index
        })
    }

    /// The names of every unit with a file, templates included, sorted.
    pub fn known(&self) -> Vec<Name> {
        let mut names: Vec<Name> = self
            .index()
            .entries
            .keys()
            .filter_map(|name| Name::parse(name))
            .collect();
        names.sort_unstable();
        names
    }

    /// The name a unit goes by when `name` is an alias of it.
    pub fn canonical(&self, name: &Name) -> Name {
        let aliases = &self.index().alias_of;
        if aliases.contains_key(name.as_str()) {
            let target = resolve(aliases, name.as_str());
            let target = Name::new(&target);
            return match target.is_template() {
                true => self.default_instance(&target).unwrap_or(target),
                false => target,
            };
        }
        let through_template = || {
            let template = name.template()?;
            let target = aliases
                .contains_key(template.as_str())
                .then(|| resolve(aliases, template.as_str()))?;
            Name::new(&target).with_instance(name.instance()?)
        };
        through_template().unwrap_or_else(|| name.clone())
    }

    fn default_instance(&self, template: &Name) -> Option<Name> {
        let unit = self.load(template);
        template.with_instance(unit.install.default_instance.as_deref()?)
    }

    /// Whether `name` has a file of its own or of its template.
    pub fn exists(&self, name: &Name) -> bool {
        let entries = &self.index().entries;
        let name = self.canonical(name);
        entries.contains_key(name.as_str())
            || name
                .template()
                .is_some_and(|template| entries.contains_key(template.as_str()))
    }

    /// Reads a unit by its canonical name.
    pub fn load(&self, name: &Name) -> Unit {
        let unit = self.load_fragment(name);
        // A fragment left in the transient directory has no process
        // references. Only a staged request can introduce a new scope.
        if name.kind() == Kind::Scope
            && unit.transient
            && !self
                .staged
                .iter()
                .any(|file| Some(&file.path) == unit.source.as_ref())
        {
            return self.failed(name, Load::Bad("scope units must be transient".into()));
        }
        unit
    }

    /// A unit that [`Unit::failed`] stands for.
    fn failed(&self, name: &Name, load: Load) -> Unit {
        Unit {
            load,
            ..self.empty(name.clone())
        }
    }

    pub(crate) fn load_fragment(&self, name: &Name) -> Unit {
        if self.provides(name) {
            let mut unit = Unit::empty(name.clone());
            unit.body = Body::Provided;
            unit.description = format!("{name}, provided by the service manager");
            unit.default_dependencies = false;
            unit.ignore_on_isolate = true;
            unit.refuse_manual_stop = true;
            return unit;
        }
        self.load_file(name)
    }

    /// What the files say of a unit, even of one that the manager provides.
    fn load_file(&self, name: &Name) -> Unit {
        let index = self.index();
        let mut fragment = None;
        for file in std::iter::once(name.clone()).chain(name.template()) {
            let Some(dirs) = index.entries.get(file.as_str()) else {
                continue;
            };
            let path = format!("{}/{file}", self.paths[dirs[0]]);
            match self.read(&path) {
                Some(text) if !text.is_empty() => fragment = Some(Source { path, text }),
                // A link to /dev/null or an empty file.
                Some(_) => return self.failed(name, Load::Masked),
                None => continue,
            }
            break;
        }
        let names = self.names(name);
        let entries = &self.index().entries;
        let drop_ins = self.drop_ins(&names, &|dir| entries.get(dir).map_or(&[], Vec::as_slice));
        // These always exist. A target such as `time-set.target` exists only
        // when someone ships it, though ordering against it is harmless.
        let built_in = matches!(name.kind(), Kind::Device | Kind::Slice);
        if fragment.is_none() && drop_ins.is_empty() && !built_in {
            return self.failed(name, Load::NotFound);
        }
        let programs = fragment.as_ref().and_then(|file| self.programs(&file.path));
        let mut unit = Unit::parse_with_programs(
            name.clone(),
            fragment.as_ref(),
            &drop_ins,
            &self.host,
            &self.defaults,
            &|line| {
                let (dir, files) = programs.as_ref()?;
                let file = files.iter().find(|file| **file == format!("{line}.json"))?;
                self.files.read_program(&format!("{dir}/{file}"))
            },
        );
        unit.aliases = names
            .iter()
            .filter(|other| *other != name && !other.is_template())
            .cloned()
            .collect();
        for (suffix, dep) in [
            ("wants", Dep::Wants),
            ("requires", Dep::Requires),
            ("upholds", Dep::Upholds),
        ] {
            for wanted in self.linked(&names, suffix, name) {
                unit.add_dep(dep, wanted);
            }
        }
        unit.written = self.written(&unit);
        unit
    }

    /// The directory with the programs for the unit file at `path` and the
    /// names in it. Few units have one, so the others cost no lookup.
    fn programs(&self, path: &str) -> Option<(String, Vec<String>)> {
        let path = self.index().compiled.get(path)?;
        let (dir, unit) = path.rsplit_once('/')?;
        let dir = format!("{dir}/{PROGRAMS}/{unit}");
        let files = self.files.list(&dir);
        Some((dir, files))
    }

    fn read(&self, path: &str) -> Option<String> {
        if let Some(file) = self.staged.iter().rev().find(|file| file.path == path) {
            return Some(file.text.clone());
        }
        if self.files.link(path).as_deref() == Some("/dev/null") {
            return Some(String::new());
        }
        self.files.read(path)
    }

    /// Every name whose drop-ins and `.wants` apply to `name`: itself, its
    /// aliases, and the templates of each.
    fn names(&self, name: &Name) -> Vec<Name> {
        let aliases = &self.index().aliases;
        let mut names = vec![name.clone()];
        let named = |name: &Name| aliases.get(name.as_str()).into_iter().flatten();
        names.extend(named(name).filter_map(|alias| Name::parse(alias)));
        if let (Some(template), Some(instance)) = (name.template(), name.instance()) {
            for alias in named(&template) {
                names.extend(Name::parse(alias).and_then(|alias| alias.with_instance(instance)));
            }
        }
        let templates: Vec<Name> = names.iter().filter_map(Name::template).collect();
        names.extend(templates);
        names.dedup();
        names
    }

    /// The drop-ins of `names`, in the order they apply: by file name, each
    /// from the first directory that has it. `roots` says which directories of
    /// the search path have a directory of a name.
    fn drop_ins<'a>(&self, names: &[Name], roots: &dyn Fn(&str) -> &'a [usize]) -> Vec<Source> {
        let mut dirs: Vec<String> = Vec::new();
        for name in names {
            dirs.push(format!("{name}.d"));
            // `a-b-c.service` also takes `a-b-.service.d` and `a-.service.d`.
            let suffix = name.kind().suffix();
            let prefix = name.prefix();
            let dashes = prefix.rmatch_indices('-').map(|(at, _)| at);
            dirs.extend(
                dashes
                    .filter(|at| *at + 1 < prefix.len())
                    .map(|at| format!("{}.{suffix}.d", &prefix[..=at])),
            );
        }
        dirs.push(format!("{}.d", names[0].kind().suffix()));
        let mut found: HashMap<String, String> = HashMap::new();
        for dir in dirs {
            for &root in roots(&dir) {
                let path = format!("{}/{dir}", self.paths[root]);
                for file in self.list(&path) {
                    if file.ends_with(".conf") {
                        let path = format!("{path}/{file}");
                        found.entry(file).or_insert(path);
                    }
                }
            }
        }
        let mut files: Vec<(String, String)> = found.into_iter().collect();
        files.sort_unstable();
        files
            .into_iter()
            .filter_map(|(_, path)| {
                let text = self.read(&path)?;
                Some(Source { path, text }).filter(|source| !source.text.is_empty())
            })
            .collect()
    }

    /// The units linked from the `.wants` or like directories of `names`. A
    /// template there stands for the instance of `name`.
    fn linked(&self, names: &[Name], suffix: &str, name: &Name) -> Vec<Name> {
        let entries = &self.index().entries;
        let mut linked = Vec::new();
        for owner in names {
            let dir = format!("{owner}.{suffix}");
            for &root in entries.get(&dir).into_iter().flatten() {
                let path = format!("{}/{dir}", self.paths[root]);
                let mut files = self.files.list(&path);
                files.sort_unstable();
                for file in files {
                    let Some(mut wanted) = Name::parse(&file) else {
                        continue;
                    };
                    if wanted.is_template() {
                        let instance = name.instance().unwrap_or_default();
                        match wanted.with_instance(instance) {
                            Some(instance) if !instance.is_template() => wanted = instance,
                            _ => continue,
                        }
                    }
                    let masked =
                        self.files.link(&format!("{path}/{file}")).as_deref() == Some("/dev/null");
                    if !masked {
                        linked.push(wanted);
                    }
                }
            }
        }
        linked
    }
}

/// Follows aliases to the end, or to where they turn in a circle.
fn resolve(alias_of: &HashMap<String, String>, name: &str) -> String {
    let mut current = name;
    for _ in 0..alias_of.len() {
        match alias_of.get(current) {
            Some(target) => current = target,
            None => break,
        }
    }
    current.to_string()
}
