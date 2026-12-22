//! `systemd-tmpfiles`: makes, adjusts, cleans and removes what `tmpfiles.d`
//! says.

mod attributes;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{
    symlink, DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use unit::name::{normalize_path, Name};
use unit::specifier::{Context, Host, User};
use unit::tmpfiles::{self, device, path_matches, Item, Kind, DIRECTORIES};
use unit::words;

use crate::held::{self, gather, Held, Visitor};
use crate::sys::{self, c_string, check};
use crate::users;

/// Systemd's statuses for a configuration with mistakes, and for something
/// that could not be made.
const MISTAKES: i32 = 65;
const NOT_MADE: i32 = 73;

const HELP: &str = "systemd-tmpfiles [OPTIONS…] [CONFIGURATION FILE…]

  --create                  Create and adjust files and directories
  --clean                   Clean up files and directories
  --remove                  Remove files and directories marked for removal
  --cat-config              Print the configuration files
  --dry-run                 Say what would be done and change nothing
  --user                    Execute user configuration
  --boot                    Execute actions only safe at boot
  --graceful                Quietly ignore unknown users or groups
  --prefix=PATH             Only apply rules with the specified prefix
  --exclude-prefix=PATH     Ignore rules with the specified prefix
  -h --help                 Show this help
  --version                 Show package version";

pub fn run(name: &str, arguments: &[String]) -> i32 {
    let request = match tmpfiles::request(arguments) {
        Ok(request) => request,
        Err(problem) => {
            eprintln!("{name}: {problem}");
            return 1;
        }
    };
    if request.help {
        println!("{HELP}");
        return 0;
    }
    if request.version {
        println!("{}", super::VERSION);
        return 0;
    }
    let user = request.user.then(current_user);
    let directories = match &user {
        Some(user) => user_directories(user),
        None => DIRECTORIES.map(String::from).into(),
    };
    let files = read(&request.files, &directories);
    if request.cat_config {
        return cat(&files);
    }
    let (items, problems) = tmpfiles::parse_as(&files, &host(), user.as_ref());
    let mut status = 0;
    for problem in &problems {
        eprintln!("<4>{problem}");
        // A path that two files make is no mistake of either.
        if !problem.ends_with("already configured") {
            status = MISTAKES;
        }
    }
    let mut items: Vec<Item> = items
        .into_iter()
        .filter(|item| request.scope.admits(item))
        .collect();
    // Resolve both fields before making anything. A bad rule must not
    // leave a new root-owned node behind, even for a recursive operation.
    let mut users = HashMap::new();
    let mut groups = HashMap::new();
    items.retain_mut(|item| {
        for (owner, known, what) in [
            (&mut item.user, &mut users, "user"),
            (&mut item.group, &mut groups, "group"),
        ] {
            let Some(field) = owner else { continue };
            let name = &field.name;
            if known.contains_key(name) {
                continue;
            }
            let id = tmpfiles::numeric_id(name).or_else(|| {
                if name.parse::<u32>().is_ok() {
                    None
                } else if what == "user" {
                    users::user(name).map(|user| user.uid)
                } else {
                    users::group(name)
                }
            });
            if let Some(id) = id {
                known.insert(name.clone(), id);
            } else if request.graceful {
                *owner = None;
                if let Some(mode) = &mut item.mode {
                    mode.bits &= 0o777;
                }
            } else {
                eprintln!("<3>{}: there is no {what} {name}", item.path);
                status = MISTAKES;
                return false;
            }
        }
        true
    });
    let mut run = Run {
        items: &items,
        users,
        groups,
    };
    for (wanted, step) in [
        (request.remove, Step::Remove),
        (request.clean, Step::Clean),
        (request.create, Step::Create),
    ] {
        if !wanted {
            continue;
        }
        for item in &items {
            let done = match request.dry_run {
                true => run.foresee(item, step),
                false => run.step(item, step, request.graceful),
            };
            if let Err(error) = done {
                eprintln!("<3>{}: {error}", item.path);
                status = NOT_MADE;
            }
        }
    }
    status
}

/// Prints the files of the configuration, each under its path.
fn cat(files: &[(String, String)]) -> i32 {
    let mut out = String::new();
    for (path, text) in files {
        if !out.is_empty() {
            out.push('\n');
        }
        let end = if text.is_empty() || text.ends_with('\n') {
            ""
        } else {
            "\n"
        };
        out += &format!("# {path}\n{text}{end}");
    }
    // Who reads a part and closes the pipe has made no mistake.
    let _ = io::stdout().write_all(out.as_bytes());
    0
}

/// The manifest contains the same items as the command. Resolve names
/// after activation has installed the account files. The remaining specifiers
/// use the identity PID 1 selected, even on the first boot.
pub(crate) fn boot(mut items: Vec<Item>, host: &Host, problems: &mut Vec<String>) {
    boot_at(&mut items, host, Path::new("/"), problems)
}

fn boot_at(items: &mut Vec<Item>, host: &Host, root: &Path, problems: &mut Vec<String>) {
    let name = Name::new("systemd-tmpfiles.service");
    let context = Context {
        host,
        name: &name,
        source: "",
    };
    let mut users = HashMap::new();
    let mut groups = HashMap::new();
    let mut resolve = |item: &mut Item| -> Result<(), String> {
        for (owner, ids, what) in [
            (&item.user, &mut users, "user"),
            (&item.group, &mut groups, "group"),
        ] {
            if let Some(owner) = owner {
                if ids.contains_key(&owner.name) {
                    continue;
                }
                let id = tmpfiles::numeric_id(&owner.name)
                    .or_else(|| {
                        if what == "user" {
                            users::user(&owner.name).map(|u| u.uid)
                        } else {
                            users::group(&owner.name)
                        }
                    })
                    .ok_or_else(|| format!("there is no {what} {}", owner.name))?;
                ids.insert(owner.name.clone(), id);
            }
        }
        if item.path.contains('%') {
            let path = context.expand(&item.path).map_err(|e| e.to_string())?;
            item.path = normalize_path(&path).ok_or_else(|| format!("invalid path {path}"))?;
        }
        if let Some(arg) = &mut item.argument {
            if arg.contains('%') {
                *arg = context.expand(arg).map_err(|e| e.to_string())?;
            }
        }
        if root != Path::new("/") {
            item.path = format!("{}{}", root.display(), item.path);
            if item.kind == Kind::Copy {
                if let Some(source) = &mut item.argument {
                    *source = format!("{}{source}", root.display());
                }
            }
        }
        Ok(())
    };
    items.retain_mut(|item| {
        if let Err(error) = resolve(item) {
            problems.push(format!("tmpfiles: {}: {error}", item.path));
            return false;
        }
        true
    });

    let mut run = Run {
        items,
        users,
        groups,
    };
    let devices = root.join("dev");
    // Both device passes are create-only. In particular, don't remove
    // devices or empty /dev directories. A w+ rule runs in both passes.
    for (dev, step, graceful) in [
        (true, Step::Create, true),
        (true, Step::Create, false),
        (false, Step::Remove, false),
        (false, Step::Create, false),
    ] {
        for item in items.iter() {
            if Path::new(&item.path).starts_with(&devices) == dev {
                if let Err(error) = run.step(item, step, graceful) {
                    problems.push(format!("tmpfiles: {}: {error}", item.path));
                }
            }
        }
    }
}

fn absolute(variable: &str) -> Option<String> {
    std::env::var(variable).ok().filter(|s| s.starts_with('/'))
}

fn home_dir(home: Option<&str>, variable: &str, suffix: &str) -> Option<String> {
    absolute(variable).or_else(|| home.map(|h| format!("{}/{suffix}", h.trim_end_matches('/'))))
}

fn current_user() -> User {
    let (uid, gid) = sys::ids();
    let account = users::user(&uid.to_string());
    let home = absolute("HOME").or_else(|| {
        account
            .as_ref()
            .map(|u| u.home.clone())
            .filter(|h| h.starts_with('/'))
    });
    User {
        name: account.map(|u| u.name).unwrap_or_else(|| uid.to_string()),
        uid,
        group: users::group_name(gid).unwrap_or_else(|| gid.to_string()),
        gid,
        runtime: absolute("XDG_RUNTIME_DIR"),
        cache: home_dir(home.as_deref(), "XDG_CACHE_HOME", ".cache"),
        state: home_dir(home.as_deref(), "XDG_STATE_HOME", ".local/state"),
        data: home_dir(home.as_deref(), "XDG_DATA_HOME", ".local/share"),
        home,
    }
}

/// As in systemd's user_config_paths, configuration takes precedence
/// over the runtime directory, which takes precedence over data.
fn user_directories(user: &User) -> Vec<String> {
    let config = home_dir(user.home.as_deref(), "XDG_CONFIG_HOME", ".config");
    let config_dirs = std::env::var("XDG_CONFIG_DIRS").unwrap_or_else(|_| "/etc".into());
    let data_dirs =
        std::env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".into());
    config
        .as_deref()
        .into_iter()
        .chain(config_dirs.split(':'))
        .chain(user.runtime.as_deref())
        .chain(user.data.as_deref())
        .chain(data_dirs.split(':'))
        .filter(|path| path.starts_with('/'))
        .map(|path| format!("{}/user-tmpfiles.d", path.trim_end_matches('/')))
        .collect()
}

/// The configuration: the files named, or all there are, where a file takes
/// the place of those of the same name in later directories.
fn read(named: &[String], directories: &[String]) -> Vec<(String, String)> {
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    if named.is_empty() {
        for directory in directories {
            for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(".conf") {
                    files
                        .entry(name)
                        .or_insert_with(|| entry.path().to_string_lossy().into_owned());
                }
            }
        }
    }
    for name in named {
        let path = match name.contains('/') {
            true => Some(name.clone()),
            false => directories
                .iter()
                .map(|directory| format!("{directory}/{name}"))
                .find(|path| Path::new(path).exists()),
        };
        files.insert(name.clone(), path.unwrap_or_else(|| name.clone()));
    }
    files
        .into_values()
        .filter_map(|path| match fs::read_to_string(&path) {
            Ok(text) => Some((path, text)),
            Err(error) => {
                eprintln!("<3>{path}: {error}");
                None
            }
        })
        .collect()
}

fn host() -> Host {
    let line = |path: &str| {
        let text = fs::read_to_string(path).unwrap_or_default();
        text.trim().to_string()
    };
    let release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    Host {
        boot_id: line("/proc/sys/kernel/random/boot_id").replace('-', ""),
        machine_id: line("/etc/machine-id"),
        hostname: sys::hostname(),
        kernel_release: line("/proc/sys/kernel/osrelease"),
        os_release: words::environment_file(&release),
        ..Host::default()
    }
}

#[derive(Clone, Copy)]
enum Step {
    Remove,
    Clean,
    Create,
}

struct Run<'a> {
    items: &'a [Item],
    users: HashMap<String, u32>,
    groups: HashMap<String, u32>,
}

fn problem(text: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, text)
}

/// Where an item is, inside a directory that is held, so that its path leads
/// there whatever the users on the way to it do.
struct Place {
    path: PathBuf,
    _above: Held,
}

impl Place {
    /// Finds the directory `path` is in, or makes it with `make`.
    fn find(path: &str, make: bool) -> io::Result<Place> {
        let path = Path::new(path);
        let above = path.parent().unwrap_or(Path::new("/"));
        let above = held::reach(above, make.then_some(0o755))?;
        Ok(Place {
            // `/` itself is in no directory.
            path: path
                .file_name()
                .map_or(PathBuf::from("/"), |name| above.path().join(name)),
            _above: above,
        })
    }
}

/// A concurrent creator may win between make_way and the exclusive create.
/// Only accept the requested kind, without following a substituted symlink.
/// `None` means another creator made it, so it is not new to this run.
fn created<T>(
    result: io::Result<T>,
    path: &Path,
    matches: impl FnOnce(&fs::Metadata) -> bool,
) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error)
            if error.kind() == io::ErrorKind::AlreadyExists
                && matches(&fs::symlink_metadata(path)?) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

impl Run<'_> {
    fn step(&mut self, item: &Item, step: Step, graceful: bool) -> io::Result<()> {
        let result = match step {
            Step::Remove => self.remove(item),
            Step::Clean => self.clean(item),
            Step::Create => self.create(item),
        };
        match result {
            Err(error)
                if item.may_fail
                    || graceful && error.kind() == io::ErrorKind::Unsupported
                    || error.raw_os_error() == Some(libc::EROFS) =>
            {
                eprintln!("<6>{}: {error}", item.path);
                Ok(())
            }
            other => other,
        }
    }

    fn matches(&self, item: &Item) -> Vec<String> {
        match item.kind.globs() {
            true => sys::glob(&item.path),
            false => vec![item.path.clone()],
        }
    }

    /// Does something about each file that matches an item, whatever becomes
    /// of the others. Returns the first error.
    fn each(
        &mut self,
        item: &Item,
        mut act: impl FnMut(&mut Self, &Path) -> io::Result<()>,
    ) -> io::Result<()> {
        self.each_named(item, |run, path, _| act(run, path))
    }

    /// The same, with the name that a file goes by.
    fn each_named(
        &mut self,
        item: &Item,
        mut act: impl FnMut(&mut Self, &Path, &str) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut outcome = Ok(());
        for name in self.matches(item) {
            let done = Place::find(&name, false).and_then(|place| act(self, &place.path, &name));
            gather(&mut outcome, done);
        }
        outcome
    }

    // Saying. None of this may change anything, so it shares nothing with
    // what does but the walk that cleans, which is told to remove nothing.

    fn foresee(&mut self, item: &Item, step: Step) -> io::Result<()> {
        match step {
            Step::Clean => self.clean_as(item, true),
            Step::Remove => self.foresee_removal(item),
            Step::Create => {
                self.foresee_creation(item);
                Ok(())
            }
        }
    }

    fn foresee_removal(&self, item: &Item) -> io::Result<()> {
        if !matches!(
            item.kind,
            Kind::Remove | Kind::RemoveTree | Kind::EmptiedDirectory
        ) {
            return Ok(());
        }
        for name in self.matches(item) {
            let Ok(found) = fs::symlink_metadata(&name) else {
                continue;
            };
            if found.is_dir() && item.kind != Kind::Remove {
                let place = Place::find(&name, false)?;
                let held = Held::open(&place.path)?;
                Cleaner::new(self.items, &held, None, false, true)?.clean(held, &name)?;
            }
            if item.kind != Kind::EmptiedDirectory {
                eprintln!("Would remove \"{name}\".");
            }
        }
        Ok(())
    }

    fn foresee_creation(&self, item: &Item) {
        let path = item.path.as_str();
        let kind = match item.kind {
            Kind::File => "file",
            Kind::Directory | Kind::EmptiedDirectory => "directory",
            Kind::Pipe => "FIFO",
            Kind::Device { .. } => "device node",
            Kind::Link => "symlink",
            Kind::Copy => "copy",
            Kind::Write => {
                for path in self.matches(item) {
                    if fs::symlink_metadata(&path).is_ok() {
                        eprintln!("Would write to \"{path}\".");
                    }
                }
                return;
            }
            Kind::Adjust | Kind::AdjustTree | Kind::Attributes(_) | Kind::ExistingDirectory => {
                for path in self.matches(item) {
                    self.foresee_change(item, &path);
                }
                return;
            }
            Kind::Exclude | Kind::ExcludeAlone | Kind::Remove | Kind::RemoveTree => return,
        };
        let factory = format!("/usr/share/factory{path}");
        let from = item.argument.as_deref().unwrap_or(&factory);
        if fs::symlink_metadata(path).is_ok() {
            if item.kind == Kind::Link && fs::read_link(path).is_ok_and(|to| to != Path::new(from))
            {
                if item.force || item.replace {
                    eprintln!("Would replace \"{path}\".");
                }
                return;
            }
            return self.foresee_change(item, path);
        }
        let above = Path::new(path).parent().unwrap_or(Path::new("/"));
        match item.kind {
            Kind::Copy if Path::new(from).exists() => {
                eprintln!("Would copy \"{from}\" to \"{path}\".")
            }
            Kind::Copy => {}
            Kind::Link if item.if_target && !above.join(from).exists() => {}
            Kind::File
                if item.credential && item.argument.as_deref().and_then(credential).is_none() => {}
            _ => eprintln!("Would create {kind} \"{path}\"."),
        }
    }

    /// What would become of a file that is there.
    fn foresee_change(&self, item: &Item, path: &str) {
        let Ok(found) = fs::symlink_metadata(path) else {
            return;
        };
        if let Kind::Attributes(_) = item.kind {
            eprintln!("Would set attributes of \"{path}\".");
            return;
        }
        let (user, group, mode) = self.wanted(item, &found, false, 0);
        if user.is_some_and(|uid| uid != found.uid()) || group.is_some_and(|id| id != found.gid()) {
            let owner = user.unwrap_or(found.uid());
            let group = group.unwrap_or(found.gid());
            eprintln!("Would change \"{path}\" to owner {owner}:{group}.");
        }
        if !found.is_symlink() && mode != found.mode() & 0o7777 {
            eprintln!("Would change \"{path}\" to mode {mode:o}.");
        }
        if item.kind == Kind::AdjustTree && found.is_dir() {
            eprintln!("Would adjust what is below \"{path}\".");
        }
    }

    // Making.

    fn create(&mut self, item: &Item) -> io::Result<()> {
        let path = item.path.as_str();
        match item.kind {
            Kind::File => {
                let place = Place::find(path, true)?;
                let path = &place.path;
                let new = self.make_way(item, path, |kind| kind.is_file())?;
                if new || item.force {
                    let contents = match (&item.argument, item.credential) {
                        (Some(id), true) => match credential(id) {
                            Some(contents) => contents,
                            // Made only for a credential that there is.
                            None => return Ok(()),
                        },
                        (argument, _) => argument.clone().unwrap_or_default().into_bytes(),
                    };
                    let mode = item.mode.map_or(0o644, |mode| mode.bits);
                    let opened = OpenOptions::new()
                        .write(true)
                        .create_new(!item.force)
                        .create(item.force)
                        .truncate(item.force)
                        .mode(mode)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(path);
                    let Some(mut file) = created(opened, path, fs::Metadata::is_file)? else {
                        return self.adjust(item, path, false, 0o644);
                    };
                    file.write_all(&contents)?;
                }
                self.adjust(item, path, new, 0o644)
            }
            Kind::Write => self.each(item, |run, path| {
                let found = fs::symlink_metadata(path)?;
                // It may be reached through a link of root's.
                let follow = found.is_symlink() && found.uid() == 0;
                // A FIFO in the place of the file has nobody at its other
                // end, and PID 1 does not wait for one.
                let flags = libc::O_NONBLOCK | libc::O_NOCTTY;
                let flags = flags | if follow { 0 } else { libc::O_NOFOLLOW };
                let mut file = OpenOptions::new()
                    .append(item.force)
                    .write(true)
                    .custom_flags(flags)
                    .open(path)?;
                let text = item.argument.as_deref().unwrap_or_default();
                file.write_all(text.as_bytes())?;
                let held = Held::from(file);
                run.adjust_held(item, &held, false, 0)
            }),
            Kind::Directory | Kind::EmptiedDirectory => {
                let place = Place::find(path, true)?;
                let path = &place.path;
                let mut new = self.make_way(item, path, |kind| kind.is_dir())?;
                if new {
                    new = created(
                        fs::DirBuilder::new().mode(0o755).create(path),
                        path,
                        fs::Metadata::is_dir,
                    )?
                    .is_some();
                }
                self.adjust(item, path, new, 0o755)
            }
            Kind::ExistingDirectory => self.each(item, |run, path| match path.is_dir() {
                true => run.adjust(item, path, false, 0o755),
                false => Ok(()),
            }),
            Kind::Pipe => {
                let place = Place::find(path, true)?;
                let path = &place.path;
                let mut new = self.make_way(item, path, |kind| kind.is_fifo())?;
                if new {
                    let name = c_string(&path.to_string_lossy());
                    // SAFETY: `name` outlives the call.
                    let made = check(unsafe { libc::mkfifo(name.as_ptr(), 0o644) });
                    new = created(made, path, |m| m.file_type().is_fifo())?.is_some();
                }
                self.adjust(item, path, new, 0o644)
            }
            Kind::Device { block } => {
                let place = Place::find(path, true)?;
                let path = &place.path;
                let mut new = self.make_way(item, path, |kind| match block {
                    true => kind.is_block_device(),
                    false => kind.is_char_device(),
                })?;
                if new {
                    let numbers = item.argument.as_deref().and_then(device);
                    let (major, minor) = numbers.unwrap_or_default();
                    let kind = if block { libc::S_IFBLK } else { libc::S_IFCHR };
                    let name = c_string(&path.to_string_lossy());
                    let dev = libc::makedev(major, minor);
                    // SAFETY: `name` outlives the call.
                    let made = check(unsafe { libc::mknod(name.as_ptr(), kind | 0o600, dev) });
                    new = created(made, path, |m| {
                        m.mode() & libc::S_IFMT == kind && m.rdev() == dev
                    })?
                    .is_some();
                }
                self.adjust(item, path, new, 0o644)
            }
            Kind::Link => {
                // Without a target it is where the system came with it.
                let factory = format!("/usr/share/factory{path}");
                let target = item.argument.as_deref().unwrap_or(&factory);
                let above = Path::new(path).parent().unwrap_or(Path::new("/"));
                if item.if_target && !above.join(target).exists() {
                    return Ok(());
                }
                let place = Place::find(path, true)?;
                let path = &place.path;
                if fs::read_link(path).is_ok_and(|held| held == Path::new(target)) {
                    return self.adjust(item, path, false, 0);
                }
                if let Ok(found) = fs::symlink_metadata(path) {
                    if !item.force && (!item.replace || found.is_symlink()) {
                        return Ok(());
                    }
                    held::remove_at(path)?;
                }
                created(symlink(target, path), path, |_| {
                    fs::read_link(path).is_ok_and(|link| link == Path::new(target))
                })?;
                self.adjust(item, path, true, 0o777)
            }
            Kind::Copy => {
                let factory = format!("/usr/share/factory{path}");
                let source = item.argument.as_deref().unwrap_or(&factory);
                if !Path::new(source).exists() {
                    return Ok(());
                }
                let place = Place::find(path, true)?;
                let path = &place.path;
                if item.replace {
                    let kind = fs::symlink_metadata(source)?.file_type();
                    self.make_way(item, path, |found| *found == kind)?;
                }
                let mut owner = item.clone();
                owner.mode = None;
                self.copy(&owner, Path::new(source), path)?;
                let source = fs::symlink_metadata(source)?;
                if fs::symlink_metadata(path)?.file_type() == source.file_type() {
                    self.adjust(item, path, false, 0)?;
                }
                Ok(())
            }
            Kind::Adjust => self.each(item, |run, path| run.adjust(item, path, false, 0)),
            Kind::AdjustTree => self.each(item, |run, path| run.adjust_tree(item, path)),
            Kind::Attributes(letter) => self.each(item, |_, path| {
                attributes::apply(item, Held::open(path)?, letter)
            }),
            Kind::Exclude | Kind::ExcludeAlone | Kind::Remove | Kind::RemoveTree => Ok(()),
        }
    }

    /// Looks at what is at the path of an item. Returns whether it is free.
    /// Something of another type stays, as an error, unless it is to be
    /// replaced.
    fn make_way(
        &self,
        item: &Item,
        path: &Path,
        fits: impl Fn(&fs::FileType) -> bool,
    ) -> io::Result<bool> {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error),
            Ok(found) if fits(&found.file_type()) => Ok(false),
            // A directory may be reached through a link.
            Ok(found) if found.is_symlink() && !item.replace => {
                let through = fs::metadata(path)?;
                match fits(&through.file_type()) {
                    true => Ok(false),
                    false => Err(problem("something else is there".to_string())),
                }
            }
            Ok(_) if item.replace => held::remove_at(path).map(|()| true),
            Ok(_) => Err(problem("something else is there".to_string())),
        }
    }

    /// Sets mode and owner as the item has them. `usual` is the mode of what
    /// is new, if the item has none.
    fn adjust(&mut self, item: &Item, path: &Path, new: bool, usual: u32) -> io::Result<()> {
        self.adjust_held(item, &Held::open(path)?, new, usual)
    }

    fn adjust_held(&mut self, item: &Item, held: &Held, new: bool, usual: u32) -> io::Result<()> {
        let found = held.metadata()?;
        // A user may have given somebody else's file a name here.
        if !found.is_dir() && found.nlink() > 1 && !links_are_protected() {
            return Err(problem("the file has other names".to_string()));
        }
        let (user, group, mode) = self.wanted(item, &found, new, usual);
        let bits = found.mode() & 0o7777;
        let moves = user.is_some_and(|uid| uid != found.uid())
            || group.is_some_and(|gid| gid != found.gid());
        if moves {
            if !found.is_symlink() && bits & mode != bits {
                fs::set_permissions(held.path(), Permissions::from_mode(bits & mode))?;
            }
            held.chown(user, group)?;
        }
        // A new owner loses the special bits.
        if !found.is_symlink() && (mode != bits || moves) {
            fs::set_permissions(held.path(), Permissions::from_mode(mode))?;
        }
        Ok(())
    }

    /// The owner, group and mode that an item wants a file to have. Without
    /// one of the first two, the file keeps what it has.
    fn wanted(
        &self,
        item: &Item,
        found: &fs::Metadata,
        new: bool,
        usual: u32,
    ) -> (Option<u32>, Option<u32>, u32) {
        let user = item
            .user
            .as_ref()
            .filter(|owner| new || !owner.if_new)
            .map(|owner| self.users[&owner.name]);
        let group = item
            .group
            .as_ref()
            .filter(|owner| new || !owner.if_new)
            .map(|owner| self.groups[&owner.name]);
        let bits = found.mode() & 0o7777;
        let mode = match item.mode.filter(|mode| new || !mode.if_new) {
            Some(mode) if mode.masked => masked(mode.bits, bits, found.is_dir()),
            Some(mode) => mode.bits,
            None if new => usual,
            None => bits,
        };
        (user, group, mode)
    }

    fn adjust_tree(&mut self, item: &Item, path: &Path) -> io::Result<()> {
        let held = Held::open(path)?;
        let mut outcome = self.adjust_held(item, &held, false, 0);
        if held.metadata()?.is_dir() {
            let below = held.each_below(|file| self.adjust_held(item, file, false, 0));
            gather(&mut outcome, below);
        }
        outcome
    }

    /// C+ merges trees, retaining existing files. New entries inherit
    /// source ownership unless the rule specifies a replacement.
    fn copy(&mut self, item: &Item, from: &Path, to: &Path) -> io::Result<()> {
        let source = fs::symlink_metadata(from)?;
        // C and C+ both keep existing files. Only merge directories.
        let made = if source.is_symlink() {
            symlink(fs::read_link(from)?, to)
        } else if source.is_dir() {
            fs::DirBuilder::new().mode(0o700).create(to)
        } else {
            // Its mode comes last, when the owner is right.
            let mut options = OpenOptions::new();
            let options = options.write(true).create_new(true).mode(0o600);
            options
                .open(to)
                .and_then(|mut file| io::copy(&mut File::open(from)?, &mut file).map(drop))
        };
        let exists = match made {
            Ok(()) => false,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => true,
            Err(error) => return Err(error),
        };
        let held = Held::open(to)?;
        if exists
            && (!source.is_dir()
                || !held.metadata()?.is_dir()
                || !item.force && fs::read_dir(held.path())?.next().is_some())
        {
            return Ok(());
        }
        if source.is_dir() && held.metadata()?.is_dir() {
            for entry in fs::read_dir(from)? {
                let entry = entry?;
                self.copy(item, &entry.path(), &held.path().join(entry.file_name()))?;
            }
        }
        if !exists {
            held.chown(Some(source.uid()), Some(source.gid()))?;
            self.adjust_held(item, &held, true, source.mode() & 0o7777)?;
        }
        Ok(())
    }

    // Removing.

    fn remove(&mut self, item: &Item) -> io::Result<()> {
        match item.kind {
            Kind::Remove => self.each(item, |_, path| unless_in_use(remove_one(path))),
            Kind::RemoveTree => self.each_named(item, |run, path, name| {
                let held = Held::open(path)?;
                if !held.metadata()?.is_dir() {
                    return fs::remove_file(path);
                }
                let mut outcome = run.empty(held, name);
                gather(&mut outcome, unless_in_use(fs::remove_dir(path)));
                outcome
            }),
            Kind::EmptiedDirectory => self.each_named(item, |run, path, name| {
                let held = Held::open(path)?;
                match held.metadata()?.is_dir() {
                    true => run.empty(held, name),
                    false => Ok(()),
                }
            }),
            _ => Ok(()),
        }
    }

    /// Removes what is in a directory, except for what other items are about.
    fn empty(&self, directory: Held, name: &str) -> io::Result<()> {
        Cleaner::new(self.items, &directory, None, false, false)?.clean(directory, name)
    }

    fn clean(&mut self, item: &Item) -> io::Result<()> {
        self.clean_as(item, false)
    }

    /// Cleans for an item, or with `dry` only says what would go.
    fn clean_as(&mut self, item: &Item, dry: bool) -> io::Result<()> {
        // An X rule can name a directory below an x exclusion. The
        // enclosing cleanup never enters it, so run its own age pass.
        let inherited = if item.kind == Kind::ExcludeAlone {
            self.items
                .iter()
                .filter(|parent| {
                    matches!(parent.kind, Kind::Directory | Kind::EmptiedDirectory)
                        && (Path::new(&item.path).starts_with(&parent.path)
                            || path_matches(&item.path, &parent.path))
                })
                .max_by_key(|parent| parent.path.len())
                .and_then(|parent| parent.age)
        } else {
            None
        };
        let Some(age) = inherited.or(item.age) else {
            return Ok(());
        };
        let before = SystemTime::now() - Duration::from_micros(age);
        self.each_named(item, |run, path, name| {
            let held = Held::open(path)?;
            if !held.metadata()?.is_dir() {
                return Ok(());
            }
            let keep = item.keep_first_level;
            Cleaner::new(run.items, &held, Some(before), keep, dry)?.clean(held, name)
        })
    }
}

/// Removes files from a directory.
struct Cleaner<'a> {
    items: &'a [Item],
    /// Only what is older than that, if it is set.
    before: Option<SystemTime>,
    /// Not what is in the directory itself, only what is below that.
    keep_first_level: bool,
    /// Say what would go and remove nothing.
    dry: bool,
    device: u64,
    mount: Option<u64>,
    /// Whether the directory is where its filesystem is mounted.
    is_mount_point: bool,
    /// The paths of the sockets there are, once one was found.
    sockets: Option<HashSet<String>>,
}

impl<'a> Cleaner<'a> {
    fn new(
        items: &'a [Item],
        directory: &Held,
        before: Option<SystemTime>,
        keep_first_level: bool,
        dry: bool,
    ) -> io::Result<Cleaner<'a>> {
        let mount = directory.mount();
        let above = Held::open(directory.path().join(".."))?;
        Ok(Cleaner {
            items,
            before,
            keep_first_level,
            dry,
            device: directory.metadata()?.dev(),
            mount,
            is_mount_point: above.mount() != mount,
            sockets: None,
        })
    }

    fn clean(mut self, directory: Held, name: &str) -> io::Result<()> {
        held::walk(directory, PathBuf::from(name), &mut self)
    }

    /// The item that a file belongs to, as its path or its pattern.
    fn claim(&self, name: &Path) -> Option<&Item> {
        // No pattern is that long, and a user can nest directories for ever.
        if name.as_os_str().len() > libc::PATH_MAX as usize {
            return None;
        }
        let name = name.to_string_lossy();
        self.items.iter().find(|item| {
            path_matches(&item.path, &name)
                && !matches!(
                    item.kind,
                    Kind::Adjust | Kind::AdjustTree | Kind::Attributes(_)
                )
        })
    }

    fn is_old(&self, time: i64) -> bool {
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(time.max(0) as u64);
        self.before.is_none_or(|before| time < before)
    }

    /// Whether a program may still wait at a socket. One that is only old
    /// stays in any case.
    fn is_live(&mut self, name: &Path) -> bool {
        self.before.is_some()
            || self
                .sockets
                .get_or_insert_with(bound_sockets)
                .contains(&*name.to_string_lossy())
    }

    /// Whether a file goes, leaving aside what it belongs to.
    fn may_go(&mut self, step: &held::Step) -> bool {
        let found = step.found;
        let kind = found.file_type();
        let is_quota = self.is_mount_point
            && step.depth == 1
            && found.uid() == 0
            && ["aquota.user", "aquota.group", ".journal"]
                .iter()
                .any(|name| step.path.ends_with(name));
        !(self.keep_first_level && step.depth == 1)
            && !kind.is_char_device()
            && !kind.is_block_device()
            // What is marked with the sticky bit stays.
            && found.mode() & 0o1000 == 0
            && !is_quota
            && [found.atime(), found.mtime(), found.ctime()]
                .into_iter()
                .all(|time| self.is_old(time))
            && !(kind.is_socket() && self.is_live(step.name))
    }
}

impl Visitor for Cleaner<'_> {
    fn meet(&mut self, file: &Held, step: &held::Step) -> io::Result<bool> {
        let claim = self.claim(step.name).map(|item| item.kind);
        // What another item is about is its business. An X rule leaves what
        // is in its directory to grow old, but not to be removed with a tree.
        let is_entered = match claim {
            None => true,
            Some(kind) => kind == Kind::ExcludeAlone && self.before.is_some(),
        };
        if step.found.dev() != self.device || !is_entered {
            return Ok(false);
        }
        if step.found.is_dir() {
            let recovers = self.is_mount_point
                && step.depth == 1
                && step.found.uid() == 0
                && step.path.ends_with("lost+found");
            return Ok(!recovers && file.mount() == self.mount && !is_locked(file));
        }
        if claim.is_none() && self.may_go(step) {
            match self.dry {
                true => eprintln!("Would remove \"{}\".", step.name.display()),
                false => unless_in_use(fs::remove_file(step.path))?,
            }
        }
        Ok(false)
    }

    fn leave(&mut self, step: &held::Step) -> io::Result<()> {
        let stays = self.keep_first_level && step.depth == 1;
        if stays || self.claim(step.name).is_some() || !self.is_old(step.found.mtime()) {
            return Ok(());
        }
        if self.dry {
            eprintln!("Would remove directory \"{}\".", step.name.display());
            return Ok(());
        }
        unless_in_use(fs::remove_dir(step.path))
    }
}

/// The paths that sockets are bound to.
fn bound_sockets() -> HashSet<String> {
    let table = fs::read_to_string("/proc/net/unix").unwrap_or_default();
    let paths = table
        .lines()
        .filter_map(|line| line.find(" /").map(|at| &line[at + 1..]));
    paths.map(String::from).collect()
}

/// It is no error that a directory has files left in it or that something is
/// mounted there.
fn unless_in_use(removed: io::Result<()>) -> io::Result<()> {
    match removed {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::ResourceBusy
            ) =>
        {
            Ok(())
        }
        removed => removed,
    }
}

/// Whether somebody holds a lock on a directory, as those who use it do to
/// keep it from being cleaned.
fn is_locked(directory: &Held) -> bool {
    use std::os::fd::AsRawFd;
    let Ok(directory) = File::open(directory.path()) else {
        return false;
    };
    // SAFETY: no pointers. Closing the descriptor lets go of the lock.
    let result = unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    check(result).is_err()
}

/// `~`: the bits of a mode that make sense for what is there.
fn masked(mode: u32, held: u32, is_directory: bool) -> u32 {
    let mut mode = mode;
    if held & 0o111 == 0 {
        mode &= !0o111;
    }
    if held & 0o222 == 0 {
        mode &= !0o222;
    }
    if held & 0o444 == 0 {
        mode &= !0o444;
    }
    if !is_directory {
        mode &= !0o7000;
    }
    mode
}

/// Whether the kernel lets users link only to files they may write.
fn links_are_protected() -> bool {
    fs::read_to_string("/proc/sys/fs/protected_hardlinks").is_ok_and(|text| text.trim() == "1")
}

/// Removes a file or an empty directory.
fn remove_one(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path)?.is_dir() {
        true => fs::remove_dir(path),
        false => fs::remove_file(path),
    }
}

/// A credential given to this service or to the system.
fn credential(id: &str) -> Option<Vec<u8>> {
    std::env::var("CREDENTIALS_DIRECTORY")
        .into_iter()
        .chain(["/run/credentials/@system".to_string()])
        .find_map(|place| fs::read(Path::new(&place).join(id)).ok())
}
