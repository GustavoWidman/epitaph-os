//! What `systemctl enable`, `disable`, `mask` and the like change: the links
//! in the configuration directories that a unit's `[Install]` section asks
//! for, or that hide a unit.
//!
//! The rules are those of systemd's `install.c`, down to which mistakes stop
//! a request and which only leave a part of it out, as its clients show the
//! changes and the errors to people.

mod find;
mod links;
pub(crate) mod presets;
mod revert;

pub use presets::Mode as PresetMode;

use abi::Errno;

use crate::load::TRANSIENT;
use crate::name::{Kind, Name};
use crate::specifier::Host;
use find::{Mode, Search, Units};

const PERSISTENT: &str = "/etc/systemd/system";
const RUNTIME: &str = "/run/systemd/system";
const PERSISTENT_ATTACHED: &str = "/etc/systemd/system.attached";
const RUNTIME_ATTACHED: &str = "/run/systemd/system.attached";
const GENERATED: [&str; 3] = [
    "/run/systemd/generator",
    "/run/systemd/generator.early",
    "/run/systemd/generator.late",
];
const DEFAULT_TARGET: &str = "default.target";

/// What is at a path, without following a link there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stat {
    File,
    /// An empty file, or a device such as `/dev/null`: what masks a unit.
    Empty,
    Link,
    Directory,
    Other,
}

/// The filesystem as the changes need it. Every path is absolute.
pub trait Disk {
    fn stat(&self, path: &str) -> Result<Stat, Errno>;
    fn read(&self, path: &str) -> Result<String, Errno>;
    /// The names in a directory, in the order the directory has them.
    fn list(&self, path: &str) -> Result<Vec<(String, Stat)>, Errno>;
    /// Where a link points.
    fn link(&self, path: &str) -> Result<String, Errno>;
    fn make_directory(&self, path: &str) -> Result<(), Errno>;
    fn make_link(&self, target: &str, path: &str) -> Result<(), Errno>;
    /// Puts a link in the place of what is at `path`, with no moment between.
    fn replace_link(&self, target: &str, path: &str) -> Result<(), Errno>;
    fn remove(&self, path: &str) -> Result<(), Errno>;
    fn remove_directory(&self, path: &str) -> Result<(), Errno>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    /// Change `/run` instead of `/etc`.
    pub runtime: bool,
    /// Replace links to something else.
    pub force: bool,
    /// Change the directories for the units of attached images.
    pub portable: bool,
    /// Only tell what would change.
    pub dry_run: bool,
}

/// What a request did, or came across.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    Symlink,
    Unlink,
    Masked,
    MaskedByGenerator,
    Dangling,
    DestinationNotPresent,
    AuxiliaryFailed,
}

impl Done {
    pub fn as_str(self) -> &'static str {
        match self {
            Done::Symlink => "symlink",
            Done::Unlink => "unlink",
            Done::Masked => "masked",
            Done::MaskedByGenerator => "masked by generator",
            Done::Dangling => "dangling",
            Done::DestinationNotPresent => "destination not present",
            Done::AuxiliaryFailed => "auxiliary unit failed",
        }
    }
}

/// One step of a request, with what it was about: a path, or the name of a
/// unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub what: Result<Done, Errno>,
    pub path: String,
    pub source: Option<String>,
}

/// Whether the units had anything in their `[Install]` sections.
pub type Outcome = Result<bool, Errno>;

/// Keeps the first error, and whether any part had something to install.
fn gather(total: &mut Outcome, part: Outcome) {
    match (&mut *total, part) {
        (Ok(any), Ok(one)) => *any |= one,
        (Ok(_), Err(error)) => *total = Err(error),
        (Err(_), _) => {}
    }
}

/// Carries out one request and keeps account of its steps.
pub struct Installer<'a, D> {
    disk: &'a D,
    host: &'a Host,
    /// The directories unit files are in, the first winning.
    search: &'a [String],
    pub changes: Vec<Change>,
    /// Leave out the links that cannot be made, as presets do.
    lenient: bool,
}

impl<'a, D: Disk> Installer<'a, D> {
    pub fn new(disk: &'a D, host: &'a Host, search: &'a [String]) -> Self {
        Installer {
            disk,
            host,
            search,
            changes: Vec::new(),
            lenient: false,
        }
    }

    /// Whether anything on the disk is another than before.
    pub fn changed(&self) -> bool {
        let changed = |change: &Change| matches!(change.what, Ok(Done::Symlink | Done::Unlink));
        self.changes.iter().any(changed)
    }

    fn did(&mut self, done: Done, path: impl Into<String>, source: Option<&str>) {
        self.changes.push(Change {
            what: Ok(done),
            path: links::simplify(&path.into()),
            source: source.map(links::simplify),
        });
    }

    /// Notes a step that failed and gives its error back.
    fn failed(&mut self, error: Errno, path: impl Into<String>, source: Option<&str>) -> Errno {
        self.changes.push(Change {
            what: Err(error),
            path: links::simplify(&path.into()),
            source: source.map(links::simplify),
        });
        error
    }

    pub fn enable(&mut self, flags: Flags, names_or_paths: &[String]) -> Outcome {
        let mut units = Units::default();
        for name in names_or_paths {
            self.discover_and_check(&mut units, name, Search::LOAD_AND_FOLLOW)?;
        }
        self.apply(&mut units, flags, Search::LOAD)
    }

    pub fn disable(&mut self, flags: Flags, names: &[String]) -> Outcome {
        let mut units = Units::default();
        let mut any = false;
        for name in names {
            let Some(unit) = Name::parse(name) else {
                return Err(self.failed(Errno::EUCLEAN, name, None));
            };
            let at = units.add(unit, None, false);
            if let Err(error) = self.traverse(&mut units, at, Search::LOAD_AND_FOLLOW) {
                self.failed(error, name, None);
                // The links to a unit that is gone are still to go.
                if error != Errno::ENOENT {
                    return Err(error);
                }
            }
            any |= units[at].has_rules() || !units[at].also.is_empty();
        }
        let mut marked = self.mark_for_removal(&mut units)?;
        self.remove_links(&mut marked, flags.directory(), flags.dry_run)?;
        Ok(any || self.changed())
    }

    /// Makes the links anew, also those of a file elsewhere.
    pub fn reenable(&mut self, flags: Flags, names_or_paths: &[String]) -> Outcome {
        let names = names_or_paths.iter().map(|name| links::file_name(name));
        let names: Vec<String> = names.map(str::to_string).collect();
        self.disable(flags, &names)?;
        self.enable(flags, names_or_paths)
    }

    /// Links files elsewhere into the directory of units, and no more.
    pub fn link(&mut self, flags: Flags, paths: &[String]) -> Outcome {
        let mut files: Vec<&String> = Vec::new();
        for path in paths {
            let stat = match path.starts_with('/') {
                true if Name::parse(links::file_name(path)).is_some() => self.disk.stat(path),
                true => Err(Errno::EUCLEAN),
                false => Err(Errno::EINVAL),
            };
            let checked = match stat {
                Ok(Stat::File | Stat::Empty) if self.is_in_search_path(path) => continue,
                Ok(Stat::File | Stat::Empty) if self.is_underneath_search_path(path) => {
                    Err(Errno::ETXTBSY)
                }
                Ok(Stat::File | Stat::Empty) => Ok(()),
                Ok(Stat::Link) => Err(Errno::ELOOP),
                Ok(Stat::Directory) => Err(Errno::EISDIR),
                Ok(Stat::Other) => Err(Errno::EBADF),
                Err(error) => Err(error),
            };
            checked.map_err(|error| self.failed(error, path, None))?;
            if !files.contains(&path) {
                files.push(path);
            }
        }
        let mut outcome = Ok(false);
        for path in files {
            let link = format!("{}/{}", flags.config(), links::file_name(path));
            let made = self.create_link(path, &link, flags.force);
            gather(&mut outcome, made.map(|()| false));
        }
        outcome
    }

    /// Has the unit `target` want or require others.
    pub fn add_dependency(
        &mut self,
        flags: Flags,
        names: &[String],
        target: &str,
        requires: bool,
    ) -> Outcome {
        if Name::parse(target).is_none() {
            return Err(self.failed(Errno::EUCLEAN, target, None));
        }
        let mut units = Units::default();
        let at = self.discover_and_check(&mut units, target, Search::FOLLOW)?;
        let target = units[at].name.to_string();
        for name in names {
            let at = self.discover_and_check(&mut units, name, Search::FOLLOW)?;
            let list = match requires {
                true => &mut units[at].required_by,
                false => &mut units[at].wanted_by,
            };
            *list = vec![target.clone()];
        }
        self.apply(&mut units, flags, Search::FOLLOW)
    }

    pub fn mask(&mut self, flags: Flags, names: &[String]) -> Outcome {
        let mut outcome = Ok(false);
        for name in names {
            let made = match Name::parse(name) {
                Some(_) => {
                    let path = format!("{}/{name}", flags.config());
                    self.create_link("/dev/null", &path, flags.force)
                }
                None => Err(Errno::EINVAL),
            };
            gather(&mut outcome, made.map(|()| true));
        }
        outcome
    }

    pub fn unmask(&mut self, flags: Flags, names: &[String]) -> Outcome {
        let mut masks: Vec<String> = Vec::new();
        for name in names {
            let unit = Name::parse(name).ok_or(Errno::EINVAL)?;
            let mut units = Units::default();
            let at = units.add(unit, None, false);
            if self.search(&mut units, at, Search::default()).is_ok() {
                let info = &units[at];
                let path = info.path.as_deref().unwrap_or_default();
                if info.mode == Some(Mode::Masked) && GENERATED.contains(&links::parent(path)) {
                    self.did(Done::MaskedByGenerator, name, Some(path));
                }
            }
            let path = format!("{}/{name}", flags.config());
            match self.is_empty(&path) {
                Ok(true) if !masks.contains(&path) => masks.push(path),
                Ok(_) | Err(Errno::ENOENT) => {}
                Err(error) => return Err(error),
            }
        }
        let mut outcome = Ok(false);
        let mut marked = Vec::new();
        for path in masks {
            if !flags.dry_run {
                match self.disk.remove(&path) {
                    Ok(()) => {}
                    Err(Errno::ENOENT) => continue,
                    Err(error) => {
                        let error = self.failed(error, path, None);
                        gather(&mut outcome, Err(error));
                        continue;
                    }
                }
            }
            self.did(Done::Unlink, path.clone(), None);
            marked.push(path);
        }
        let removed = self.remove_links(&mut marked, flags.config(), flags.dry_run);
        gather(&mut outcome, removed.map(|()| false));
        outcome
    }

    pub fn set_default(&mut self, force: bool, name: &str) -> Outcome {
        let target = Name::parse(name).filter(|name| name.kind() == Kind::Target);
        if target.is_none() || name == DEFAULT_TARGET {
            return Err(Errno::EINVAL);
        }
        let mut units = Units::default();
        let at = self.discover_and_check(&mut units, name, Search::default())?;
        let source = units[at].path.clone().unwrap_or_default();
        self.create_link(&source, &format!("{PERSISTENT}/{DEFAULT_TARGET}"), force)?;
        Ok(true)
    }

    /// The name of the target that a boot starts.
    pub fn default_target(&self) -> Result<Name, Errno> {
        let mut units = Units::default();
        let at = units.add(Name::new(DEFAULT_TARGET), None, false);
        let at = self.traverse(&mut units, at, Search::FOLLOW)?;
        Ok(units[at].name.clone())
    }

    fn discover(&mut self, units: &mut Units, name: &str, search: Search) -> Result<usize, Errno> {
        units
            .add_name_or_path(name)
            .and_then(|at| self.traverse(units, at, search))
            .map_err(|error| self.failed(error, name, None))
    }

    /// Finds a unit that is neither masked nor made by a program, as links
    /// for those have no effect.
    fn discover_and_check(
        &mut self,
        units: &mut Units,
        name: &str,
        search: Search,
    ) -> Result<usize, Errno> {
        let at = self.discover(units, name, search)?;
        let path = units[at].path.clone().unwrap_or_default();
        let parent = links::parent(&path);
        if units[at].mode == Some(Mode::Masked) {
            return Err(self.failed(Errno::ERFKILL, path, None));
        }
        if GENERATED.contains(&parent) || parent == TRANSIENT {
            return Err(self.failed(Errno::EADDRNOTAVAIL, path, None));
        }
        Ok(at)
    }

    /// Makes the links for each unit and for those its `Also=` names.
    fn apply(&mut self, units: &mut Units, flags: Flags, search: Search) -> Outcome {
        let mut outcome = Ok(false);
        while let Some(at) = units.next() {
            if let Err(error) = self.traverse(units, at, search) {
                let name = units[at].name.to_string();
                if units[at].auxiliary {
                    self.did(Done::AuxiliaryFailed, name, None);
                    continue;
                }
                return Err(self.failed(error, name, None));
            }
            let done = match units[at].mode {
                Some(Mode::Masked) => {
                    let path = units[at].path.clone().unwrap_or_default();
                    self.did(Done::Masked, path, None);
                    Ok(true)
                }
                Some(Mode::Regular) => self.install(&units[at], flags),
                _ => continue,
            };
            gather(&mut outcome, done);
        }
        outcome
    }

    /// The names whose links are to go, from the units and their `Also=`.
    fn mark_for_removal(&mut self, units: &mut Units) -> Result<Vec<String>, Errno> {
        let mut marked = Vec::new();
        while let Some(at) = units.next() {
            let found = self.traverse(units, at, Search::LOAD_AND_FOLLOW);
            let info = &units[at];
            let place = info.path.clone().unwrap_or_else(|| info.name.to_string());
            match (found, info.mode) {
                (Err(Errno::ENOLINK), _) => self.did(Done::Dangling, place, None),
                (Err(Errno::ENOENT), _) if info.auxiliary => {}
                (Err(error), _) => {
                    self.failed(error, place, None);
                }
                (Ok(_), Some(Mode::Masked)) => {
                    self.did(Done::Masked, place, None);
                    continue;
                }
                (Ok(_), Some(Mode::Regular)) => {}
                (Ok(_), _) => continue,
            }
            marked.push(info.name.to_string());
        }
        Ok(marked)
    }
}

impl Flags {
    /// The directory of the units that people configure.
    fn config(self) -> &'static str {
        match self.runtime {
            true => RUNTIME,
            false => PERSISTENT,
        }
    }

    /// The directory that enabling and disabling changes.
    fn directory(self) -> &'static str {
        match (self.portable, self.runtime) {
            (false, _) => self.config(),
            (true, true) => RUNTIME_ATTACHED,
            (true, false) => PERSISTENT_ATTACHED,
        }
    }
}
