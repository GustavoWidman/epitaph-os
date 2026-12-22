//! Finding the file of a unit and its `[Install]` section, through the links
//! that stand for it.

use std::ops::{Index, IndexMut};

use abi::Errno;

use super::links::{file_name, join, parent};
use super::{Disk, Installer, Stat, PERSISTENT, RUNTIME};
use crate::file;
use crate::name::{Kind, Name};
use crate::specifier::{Context, Error};
use crate::words::{split_with, Syntax};

/// How many links lead to a unit at most.
const LINKS_MAX: usize = 64;

/// What the file of a unit is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    Regular,
    /// A link to a file outside the search path.
    Linked,
    /// A link to another unit in it.
    Alias,
    Masked,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Search {
    /// Read the files as well.
    load: bool,
    /// Follow links in the directories that people configure.
    follow: bool,
}

impl Search {
    pub const LOAD: Search = Search {
        load: true,
        follow: false,
    };
    pub const FOLLOW: Search = Search {
        load: false,
        follow: true,
    };
    pub const LOAD_AND_FOLLOW: Search = Search {
        load: true,
        follow: true,
    };
}

/// A unit and what its `[Install]` section says, before specifiers.
pub(super) struct Info {
    pub name: Name,
    pub path: Option<String>,
    pub mode: Option<Mode>,
    /// Where the link at `path` leads.
    target: Option<String>,
    /// Only an `Also=` asked for it.
    pub auxiliary: bool,
    processed: bool,
    pub alias: Vec<String>,
    pub wanted_by: Vec<String>,
    pub required_by: Vec<String>,
    pub upheld_by: Vec<String>,
    pub also: Vec<String>,
    pub default_instance: Option<String>,
}

impl Info {
    pub fn has_rules(&self) -> bool {
        [
            &self.alias,
            &self.wanted_by,
            &self.required_by,
            &self.upheld_by,
        ]
        .iter()
        .any(|names| !names.is_empty())
    }
}

/// The units of a request, in the order it came to them.
#[derive(Default)]
pub(super) struct Units(Vec<Info>);

impl Index<usize> for Units {
    type Output = Info;

    fn index(&self, at: usize) -> &Info {
        &self.0[at]
    }
}

impl IndexMut<usize> for Units {
    fn index_mut(&mut self, at: usize) -> &mut Info {
        &mut self.0[at]
    }
}

impl Units {
    pub fn find(&self, name: &str) -> Option<usize> {
        self.0.iter().position(|info| info.name.as_str() == name)
    }

    /// The unit of that name, which is new unless it is there.
    pub fn add(&mut self, name: Name, path: Option<String>, auxiliary: bool) -> usize {
        if let Some(at) = self.find(name.as_str()) {
            self.0[at].auxiliary &= auxiliary;
            return at;
        }
        self.0.push(Info {
            name,
            path,
            mode: None,
            target: None,
            auxiliary,
            processed: false,
            alias: Vec::new(),
            wanted_by: Vec::new(),
            required_by: Vec::new(),
            upheld_by: Vec::new(),
            also: Vec::new(),
            default_instance: None,
        });
        self.0.len() - 1
    }

    pub fn add_name_or_path(&mut self, name: &str) -> Result<usize, Errno> {
        let path = name.starts_with('/').then(|| name.to_string());
        let name = match &path {
            Some(path) => file_name(path),
            None => name,
        };
        let name = Name::parse(name).ok_or(Errno::EINVAL)?;
        Ok(self.add(name, path, false))
    }

    /// The first unit this has not given yet.
    pub fn next(&mut self) -> Option<usize> {
        let at = self.0.iter().position(|info| !info.processed)?;
        self.0[at].processed = true;
        Some(at)
    }
}

pub(super) fn may_alias(kind: Kind) -> bool {
    use Kind::*;
    matches!(kind, Service | Socket | Target | Device | Timer | Path)
}

pub(super) fn may_template(kind: Kind) -> bool {
    use Kind::*;
    matches!(kind, Service | Socket | Target | Timer | Path)
}

/// Whether the link `source` can be another name of the unit `target`.
/// `ELOOP` says that it is the same name.
pub(super) fn check_alias(source: &str, target: &str) -> Result<(), Errno> {
    let source = Name::parse(source).ok_or(Errno::EINVAL)?;
    let plain = !source.stem().contains('@');
    if !may_alias(source.kind()) || !plain && !may_template(source.kind()) {
        return Err(Errno::EINVAL);
    }
    if source.as_str() == target {
        return Err(Errno::ELOOP);
    }
    let target = Name::parse(target).ok_or(Errno::EXDEV)?;
    let shape = |name: &Name| (name.stem().contains('@'), name.is_template());
    let same_shape = shape(&source) == shape(&target);
    let instance_of_template = source.instance().is_some() && target.is_template();
    let same_instance = target.instance().is_none() || source.instance() == target.instance();
    if (same_shape || instance_of_template) && same_instance && source.kind() == target.kind() {
        Ok(())
    } else {
        Err(Errno::EXDEV)
    }
}

impl<D: Disk> Installer<'_, D> {
    /// Expands the specifiers of a value in the unit's `[Install]` section.
    /// Those of a template speak of its default instance.
    pub(super) fn expand(&self, info: &Info, text: &str) -> Result<String, Errno> {
        let default = info.default_instance.as_deref();
        let instance = default
            .filter(|_| info.name.is_template())
            .and_then(|instance| info.name.with_instance(instance));
        let context = Context {
            host: self.host,
            name: instance.as_ref().unwrap_or(&info.name),
            source: info.path.as_deref().unwrap_or_default(),
        };
        context.expand(text).map_err(|error| match error {
            Error::Unknown(_) => Errno::EBADSLT,
            Error::Unresolved(_) => Errno::EINVAL,
        })
    }

    /// Takes in what the text of a unit file or a drop-in says of
    /// installation. A setting with a mistake counts up to it.
    fn read_install(&self, units: &mut Units, at: usize, text: &str) -> Result<(), Errno> {
        let (assignments, _) = file::parse(text);
        for assignment in assignments.iter().filter(|a| a.section == "Install") {
            let value = assignment.value.as_str();
            let info = &mut units[at];
            let list = match assignment.key.as_str() {
                "Alias" if !may_alias(info.name.kind()) => continue,
                "Alias" => &mut info.alias,
                "WantedBy" => &mut info.wanted_by,
                "RequiredBy" => &mut info.required_by,
                "UpheldBy" => &mut info.upheld_by,
                "Also" => {
                    for word in split_with(value, Syntax::Backslash).unwrap_or_default() {
                        let Ok(name) = self.expand(&units[at], &word) else {
                            break;
                        };
                        let also = Name::parse(&name).ok_or(Errno::EINVAL)?;
                        units.add(also, None, true);
                        units[at].also.push(name);
                    }
                    continue;
                }
                "DefaultInstance" => {
                    if info.name.is_template() {
                        if let Ok(instance) = self.expand(&units[at], value) {
                            let name = &units[at].name;
                            if instance.is_empty() {
                                units[at].default_instance = None;
                            } else if name.with_instance(&instance).is_some() {
                                units[at].default_instance = Some(instance);
                            }
                        }
                    }
                    continue;
                }
                _ => continue,
            };
            if value.is_empty() {
                list.clear();
            }
            list.extend(split_with(value, Syntax::Unquote).unwrap_or_default());
        }
        Ok(())
    }

    /// Reads the file at `path` as that of the unit. `ELOOP` is a link.
    fn load(
        &self,
        units: &mut Units,
        at: usize,
        path: &str,
        search: Search,
    ) -> Result<Mode, Errno> {
        let name = &units[at].name;
        if name.stem().contains('@') && !may_template(name.kind()) {
            return Err(Errno::EINVAL);
        }
        match self.disk.stat(path)? {
            Stat::Empty => return Ok(Mode::Masked),
            Stat::File => {}
            Stat::Link => return Err(Errno::ELOOP),
            Stat::Directory => return Err(Errno::EISDIR),
            Stat::Other => return Err(Errno::ENOTTY),
        }
        if search.load {
            self.read_install(units, at, &self.disk.read(path)?)?;
        }
        Ok(Mode::Regular)
    }

    fn load_or_follow(
        &self,
        units: &mut Units,
        at: usize,
        path: &str,
        search: Search,
    ) -> Result<(), Errno> {
        let mode = match self.load(units, at, path, search) {
            Err(Errno::ELOOP) => {
                let (target, inside) = self.resolve_link(path)?;
                let masked = match self.is_empty(&target) {
                    Err(Errno::ENOENT) => false,
                    empty => empty?,
                };
                units[at].target = Some(target);
                match inside {
                    _ if masked => Mode::Masked,
                    true => Mode::Alias,
                    false => Mode::Linked,
                }
            }
            mode => mode?,
        };
        units[at].mode = Some(mode);
        Ok(())
    }

    /// Where the link at `path` leads, and whether to another unit in the
    /// search path.
    fn resolve_link(&self, path: &str) -> Result<(String, bool), Errno> {
        let target = join(parent(path), &self.disk.link(path)?);
        let (target, _) = self.chase(&target, false)?;
        let inside = self.is_underneath_search_path(&target);
        if inside {
            check_alias(file_name(path), file_name(&target))?;
        }
        Ok((target, inside))
    }

    /// Looks for the file of a unit, or of its template, and its drop-ins.
    pub(super) fn search(&self, units: &mut Units, at: usize, search: Search) -> Result<(), Errno> {
        if units[at].mode.is_some() {
            return Ok(());
        }
        if let Some(path) = units[at].path.clone() {
            return self.load_or_follow(units, at, &path, search);
        }
        let name = units[at].name.clone();
        let files: Vec<Name> = std::iter::once(name.clone())
            .chain(name.template())
            .collect();
        let mut paths = files
            .iter()
            .flat_map(|file| self.search.iter().map(move |dir| format!("{dir}/{file}")));
        let path = loop {
            let path = paths.next().ok_or(Errno::ENOENT)?;
            match self.load_or_follow(units, at, &path, search) {
                Ok(()) => break path,
                Err(Errno::ENOENT | Errno::ENOTDIR | Errno::EACCES) => {}
                Err(error) => return Err(error),
            }
        };
        units[at].path = Some(path);
        if units[at].mode == Some(Mode::Masked) || !search.load {
            return Ok(());
        }
        let mut drop_ins: Vec<(String, String)> = Vec::new();
        for file in &files {
            for dir in self.search {
                let dir = format!("{dir}/{file}.d");
                for (name, _) in self.disk.list(&dir).unwrap_or_default() {
                    if name.ends_with(".conf") && drop_ins.iter().all(|(held, _)| *held != name) {
                        let path = format!("{dir}/{name}");
                        drop_ins.push((name, path));
                    }
                }
            }
        }
        drop_ins.sort_unstable();
        for (_, path) in drop_ins {
            let (path, _) = self.chase(&path, true)?;
            match self.disk.stat(&path)? {
                Stat::Empty => {}
                Stat::Directory => return Err(Errno::EISDIR),
                _ => self.read_install(units, at, &self.disk.read(&path)?)?,
            }
        }
        Ok(())
    }

    /// Goes on at the target of the unit's link, unless that has another
    /// name.
    fn follow(
        &self,
        units: &mut Units,
        at: usize,
        search: Search,
        any_name: bool,
    ) -> Result<(), Errno> {
        let info = &mut units[at];
        let target = info.target.as_deref().ok_or(Errno::EINVAL)?;
        if !any_name && file_name(target) != info.name.as_str() {
            return Err(Errno::EXDEV);
        }
        let target = target.to_string();
        info.target = None;
        info.mode = None;
        info.path = Some(target.clone());
        self.load_or_follow(units, at, &target, search)
    }

    /// Looks for a unit and follows its links to the unit that they are
    /// names of. Returns that one.
    pub(super) fn traverse(
        &self,
        units: &mut Units,
        start: usize,
        search: Search,
    ) -> Result<usize, Errno> {
        self.search(units, start, search)?;
        let mut at = start;
        for _ in 0..=LINKS_MAX {
            let linked = match units[at].mode {
                Some(Mode::Alias) => false,
                Some(Mode::Linked) => true,
                _ => return Ok(at),
            };
            let place = parent(units[at].path.as_deref().unwrap_or_default());
            if !search.follow && matches!(place, PERSISTENT | RUNTIME) {
                return Err(Errno::ELOOP);
            }
            match self.follow(units, at, search, linked) {
                Err(Errno::EXDEV) if units[at].target.is_some() => {}
                followed => {
                    followed?;
                    continue;
                }
            }
            let target = file_name(units[at].target.as_deref().unwrap_or_default());
            let target = Name::parse(target).ok_or(Errno::EINVAL)?;
            let name = &units[at].name;
            let other = match name.instance().filter(|_| target.is_template()) {
                Some(instance) => target.with_instance(instance).ok_or(Errno::EINVAL)?,
                None => target,
            };
            if other == *name {
                self.follow(units, at, search, true)?;
                continue;
            }
            at = units.add(other, None, false);
            self.search(units, at, search)
                .map_err(|error| match error {
                    Errno::ENOENT => Errno::ENOLINK,
                    error => error,
                })?;
        }
        Err(Errno::ELOOP)
    }

    /// Whether a unit has a file. Links in the configured directories are an
    /// error, which is not the same as no.
    pub(super) fn exists(&self, name: Name) -> Result<bool, Errno> {
        let mut units = Units::default();
        let at = units.add(name, None, false);
        match self.traverse(&mut units, at, Search::default()) {
            Ok(_) => Ok(true),
            Err(Errno::ENOENT) => Ok(false),
            Err(error) => Err(error),
        }
    }
}
