//! Making and removing links to units.

use abi::Errno;

use super::find::{check_alias, Info, Mode, Search, Units};
use super::{gather, Disk, Done, Flags, Installer, Outcome, Stat};
use crate::name::Name;

/// How many links a path leads through at most, as in the kernel.
const LINKS_MAX: usize = 40;

/// The path without empty and `.` components and without a slash at the end.
pub(super) fn simplify(path: &str) -> String {
    let parts = path.split('/').filter(|part| !matches!(*part, "" | "."));
    let simple = parts.collect::<Vec<_>>().join("/");
    match path.starts_with('/') {
        true => format!("/{simple}"),
        false => simple,
    }
}

pub(super) fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

pub(super) fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// `path` as seen from the directory `from`.
pub(super) fn join(from: &str, path: &str) -> String {
    match path.starts_with('/') {
        true => path.to_string(),
        false => format!("{from}/{path}"),
    }
}

/// Whether the link `link` in a directory of dependencies can stand for the
/// unit `target`. In one of a template the instance comes from there.
fn may_stand_for(link: &str, target: &Name, in_template: bool) -> bool {
    let Some(link) = Name::parse(link) else {
        return false;
    };
    if link == *target {
        return !link.is_template() || in_template;
    }
    target.is_template() && link.template().as_ref() == Some(target)
}

impl<D: Disk> Installer<'_, D> {
    pub(super) fn is_in_search_path(&self, path: &str) -> bool {
        self.search.iter().any(|dir| dir == parent(path))
    }

    pub(super) fn is_underneath_search_path(&self, path: &str) -> bool {
        let underneath = |dir: &String| {
            path.strip_prefix(dir.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
        };
        self.search.iter().any(underneath)
    }

    /// The path with every link on the way followed, the last one if
    /// `last` says so, and whether anything is there.
    pub(super) fn chase(&self, path: &str, last: bool) -> Result<(String, bool), Errno> {
        let parts = |path: &str| -> Vec<String> {
            let parts = path.split('/').filter(|part| !matches!(*part, "" | "."));
            parts.rev().map(str::to_string).collect()
        };
        let mut left = parts(path);
        let mut done = String::new();
        let mut links = 0;
        while let Some(part) = left.pop() {
            if part == ".." {
                done.truncate(done.rfind('/').unwrap_or(0));
                continue;
            }
            let next = format!("{done}/{part}");
            match self.disk.stat(&next) {
                Ok(Stat::Link) if last || !left.is_empty() => {
                    links += 1;
                    if links > LINKS_MAX {
                        return Err(Errno::ELOOP);
                    }
                    let target = self.disk.link(&next)?;
                    if target.starts_with('/') {
                        done.clear();
                    }
                    left.extend(parts(&target));
                }
                Ok(Stat::Directory) => done = next,
                Ok(_) if !left.is_empty() => return Err(Errno::ENOTDIR),
                Ok(_) => done = next,
                Err(Errno::ENOENT) => {
                    if left.iter().any(|part| part == "..") {
                        return Err(Errno::ENOENT);
                    }
                    left.push(next);
                    left.reverse();
                    return Ok((left.join("/"), false));
                }
                Err(error) => return Err(error),
            }
        }
        Ok((if done.is_empty() { "/".into() } else { done }, true))
    }

    /// Whether what `path` leads to is empty or a device.
    pub(super) fn is_empty(&self, path: &str) -> Result<bool, Errno> {
        match self.chase(path, true)? {
            (path, true) => Ok(self.disk.stat(&path)? == Stat::Empty),
            (_, false) => Err(Errno::ENOENT),
        }
    }

    /// Whether two targets of a link in `dir` are the same for a unit: one
    /// file, or one name in the search path.
    fn are_equivalent(&self, dir: &str, one: &str, other: &str) -> bool {
        let (one, other) = (join(dir, one), join(dir, other));
        let file = |path: &str| self.chase(path, true).ok().filter(|(_, there)| *there);
        simplify(&one) == simplify(&other)
            || file(&one).is_some_and(|held| file(&other) == Some(held))
            || file_name(&one) == file_name(&other)
                && self.is_underneath_search_path(&one)
                && self.is_underneath_search_path(&other)
    }

    /// Links `path` to `target` unless it leads there already.
    pub(super) fn create_link(
        &mut self,
        target: &str,
        path: &str,
        force: bool,
    ) -> Result<(), Errno> {
        let ends = path.match_indices('/').map(|(at, _)| at).skip(1);
        for end in ends {
            // What keeps the directory from being made keeps the link too.
            let _ = self.disk.make_directory(&path[..end]);
        }
        match self.disk.make_link(target, path) {
            Ok(()) => {
                self.did(Done::Symlink, path, Some(target));
                return Ok(());
            }
            Err(Errno::EEXIST) => {}
            Err(error) => return Err(self.failed(error, path, None)),
        }
        let held = match self.disk.link(path) {
            Ok(held) => held,
            Err(Errno::EINVAL) => return Err(self.failed(Errno::EEXIST, path, None)),
            Err(error) => return Err(self.failed(error, path, None)),
        };
        if self.are_equivalent(parent(path), &held, target) {
            return Ok(());
        }
        if !force {
            return Err(self.failed(Errno::EEXIST, path, Some(&held)));
        }
        if let Err(error) = self.disk.replace_link(target, path) {
            return Err(self.failed(error, path, None));
        }
        self.did(Done::Unlink, path, None);
        self.did(Done::Symlink, path, Some(target));
        Ok(())
    }

    /// Removes the links in `config` and below it whose name or target is
    /// marked, and then those that led to them. `marked` has names and paths.
    pub(super) fn remove_links(
        &mut self,
        marked: &mut Vec<String>,
        config: &str,
        dry_run: bool,
    ) -> Result<(), Errno> {
        if marked.is_empty() {
            return Ok(());
        }
        let mut result = Ok(());
        let mut again = true;
        while again {
            again = false;
            let entries = match self.disk.list(config) {
                Err(Errno::ENOENT) => return result,
                entries => entries?,
            };
            let removed = self.remove_links_in(entries, marked, config, config, dry_run);
            match removed {
                Ok(more) => again = more,
                Err(error) => result = result.and(Err(error)),
            }
        }
        result
    }

    fn remove_links_in(
        &mut self,
        entries: Vec<(String, Stat)>,
        marked: &mut Vec<String>,
        dir: &str,
        config: &str,
        dry_run: bool,
    ) -> Result<bool, Errno> {
        let mut result = Ok(false);
        let failed = |result: &mut Outcome, error| gather(result, Err(error));
        for (name, stat) in entries {
            let path = format!("{dir}/{name}");
            if stat == Stat::Directory {
                let below = match self.disk.list(&path) {
                    Ok(entries) => self.remove_links_in(entries, marked, &path, config, dry_run),
                    Err(Errno::ENOENT) => continue,
                    Err(error) => Err(error),
                };
                gather(&mut result, below);
                continue;
            }
            let Some(unit) = Name::parse(&name).filter(|_| stat == Stat::Link) else {
                continue;
            };
            let is_marked = |name: &str| marked.iter().any(|held| held == name);
            let mut found =
                is_marked(&name) || unit.template().is_some_and(|name| is_marked(name.as_str()));
            if !found {
                match self.chase(&path, true) {
                    Ok((target, _)) => found = is_marked(&target) || is_marked(file_name(&target)),
                    Err(Errno::ENOENT) => {}
                    Err(error) => failed(&mut result, self.failed(error, path.clone(), None)),
                }
            }
            if !found {
                continue;
            }
            if !dry_run {
                match self.disk.remove(&path) {
                    Ok(()) | Err(Errno::ENOENT) => {}
                    Err(error) => {
                        failed(&mut result, self.failed(error, path, None));
                        continue;
                    }
                }
                let mut dir = dir;
                while dir != config && self.disk.remove_directory(dir).is_ok() {
                    dir = parent(dir);
                }
            }
            self.did(Done::Unlink, path.clone(), None);
            if !is_marked(&path) {
                marked.push(path);
                gather(&mut result, Ok(!dry_run));
            }
        }
        result
    }

    /// Makes the links that the unit's `[Install]` section asks for.
    pub(super) fn install(&mut self, info: &Info, flags: Flags) -> Outcome {
        let config = flags.directory();
        let path = info.path.as_deref().unwrap_or_default();
        let inside = self.is_in_search_path(path);
        if !inside {
            // Other links to a file that is not where units are would point
            // at the wrong unit or at none.
            self.create_link(path, &format!("{config}/{}", info.name), flags.force)?;
        }
        let target = match inside {
            true => path.to_string(),
            false => format!("{config}/{}", info.name),
        };
        let mut outcome = self.link_aliases(info, flags, &target);
        for (list, suffix) in [
            (&info.wanted_by, "wants"),
            (&info.required_by, "requires"),
            (&info.upheld_by, "upholds"),
        ] {
            let linked = self.link_dependencies(info, flags, list, suffix);
            gather(&mut outcome, linked);
        }
        outcome
    }

    fn link_aliases(&mut self, info: &Info, flags: Flags, target: &str) -> Outcome {
        let mut outcome = Ok(false);
        for alias in &info.alias {
            let linked = self.link_alias(info, flags, target, alias);
            gather(&mut outcome, linked);
        }
        outcome
    }

    fn link_alias(&mut self, info: &Info, flags: Flags, target: &str, alias: &str) -> Outcome {
        let alias = match self.expand(info, alias) {
            Ok(alias) => alias,
            Err(error) => return Err(self.failed(error, alias, None)),
        };
        let Some(alias) = self.check_alias_of(info, alias)? else {
            return Ok(false);
        };
        let path = format!("{}/{alias}", flags.directory());
        let there = match self.chase(&path, true) {
            Ok((_, there)) => there,
            Err(Errno::ENOENT) => true,
            Err(error) => return Err(error),
        };
        match self.create_link(target, &path, flags.force || !there) {
            Err(Errno::EEXIST) if self.lenient => Ok(false),
            made => made.map(|()| true),
        }
    }

    /// The name of the link for an alias of the unit, or none for its own
    /// name. `multi-user.target.wants/name` is an alias too.
    fn check_alias_of(&mut self, info: &Info, alias: String) -> Result<Option<String>, Errno> {
        if let Some((dir, link)) = alias.rsplit_once('/') {
            let owner = dir
                .strip_suffix(".wants")
                .or_else(|| dir.strip_suffix(".requires"))
                .and_then(Name::parse);
            let Some(owner) = owner else {
                return Err(self.failed(Errno::EXDEV, alias, None));
            };
            if !may_stand_for(link, &info.name, owner.is_template()) {
                return Err(self.failed(Errno::EXDEV, alias, Some(info.name.as_str())));
            }
            return Ok(Some(alias));
        }
        let instance = Name::parse(&alias)
            .filter(Name::is_template)
            .and_then(|alias| alias.with_instance(info.name.instance()?));
        let alias = instance.map_or(alias, |name| name.to_string());
        match check_alias(&alias, info.name.as_str()) {
            Ok(()) => Ok(Some(alias)),
            Err(Errno::ELOOP) => Ok(None),
            Err(_) => Err(self.failed(Errno::EXDEV, alias, Some(info.name.as_str()))),
        }
    }

    fn link_dependencies(
        &mut self,
        info: &Info,
        flags: Flags,
        list: &[String],
        suffix: &str,
    ) -> Outcome {
        if list.is_empty() {
            return Ok(false);
        }
        let mut link = info.name.clone();
        let mut only_templates = false;
        if info.name.is_template() {
            if let Some(instance) = &info.default_instance {
                link = link.with_instance(instance).ok_or(Errno::EINVAL)?;
                let mut units = Units::default();
                let at = units.add(link.clone(), None, false);
                self.search(&mut units, at, Search::FOLLOW)?;
                if units[at].mode == Some(Mode::Masked) {
                    let path = units[at].path.clone().unwrap_or_default();
                    return Err(self.failed(Errno::ERFKILL, path, None));
                }
            } else {
                // The instance is that of the unit which wants this one.
                only_templates = true;
            }
        }
        let path = info.path.as_deref().unwrap_or_default();
        let mut outcome = Ok(false);
        for owner in list {
            let owner = match self.expand(info, owner) {
                Ok(owner) => owner,
                Err(error) => {
                    let error = self.failed(error, owner.as_str(), None);
                    gather(&mut outcome, Err(error));
                    continue;
                }
            };
            let name = Name::parse(&owner);
            let suits = |name: &Name| !only_templates || name.stem().contains('@');
            if self.lenient && !name.as_ref().is_some_and(suits) {
                continue;
            }
            let Some(name) = name else {
                let error = self.failed(Errno::EUCLEAN, owner, None);
                gather(&mut outcome, Err(error));
                continue;
            };
            if !suits(&name) {
                let error = self.failed(Errno::EIDRM, owner, Some(link.as_str()));
                gather(&mut outcome, Err(error));
                continue;
            }
            let place = format!("{}/{owner}.{suffix}/{link}", flags.directory());
            let made = self.create_link(path, &place, true);
            gather(&mut outcome, made.map(|()| true));
            if self.exists(name) == Ok(false) {
                self.did(Done::DestinationNotPresent, owner, Some(path));
            }
        }
        outcome
    }
}
