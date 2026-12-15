//! The mount options of an overlay: their text, what they ask for, and how
//! the mount shows them.

use alloc::{format, string::String, vec::Vec};

use cred::{Capability, Cred};
use vfs::{Errno, Path, Result};

/// The most lower layers a mount takes, `OVL_MAX_STACK`.
const MAX_LOWER: usize = 500;

/// What is done with the names that a renamed directory, or a file without
/// its data, has in the layers below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Redirect {
    /// They are followed, and left behind by a rename.
    On,
    Follow,
    NoFollow,
}

/// Whether the number of the filesystem a file is from goes into the high
/// bits of its inode number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Xino {
    Off,
    Auto,
    On,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Uuid {
    Off,
    Null,
    Auto,
    On,
}

/// What is on the disk before a name leads to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Durable {
    /// Nothing, and `fsync` does nothing either.
    Volatile,
    /// The data of a file that is copied up.
    Auto,
    /// Its metadata as well, and that of directories.
    Strict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verity {
    Off,
    On,
    Require,
}

/// The settings of a mount, but for its layers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub default_permissions: bool,
    pub redirect: Redirect,
    pub index: bool,
    pub uuid: Uuid,
    pub nfs_export: bool,
    pub xino: Xino,
    pub metacopy: bool,
    pub durable: Durable,
    pub userxattr: bool,
    pub verity: Verity,
}

impl Config {
    /// What a mount without options has, as Linux is configured by default.
    pub const DEFAULT: Config = Config {
        default_permissions: false,
        redirect: Redirect::Follow,
        index: false,
        uuid: Uuid::Auto,
        nfs_export: false,
        xino: Xino::Off,
        metacopy: false,
        durable: Durable::Auto,
        userxattr: false,
        verity: Verity::Off,
    };

    pub fn follows_redirects(&self) -> bool {
        self.redirect != Redirect::NoFollow
    }
}

/// The value of an option.
pub enum Value<'a> {
    None,
    Text(&'a [u8]),
    /// A descriptor of the file at the path, and the name it has.
    File(Path, Vec<u8>),
}

/// A layer as the mounter named it.
pub struct Named {
    pub name: Vec<u8>,
    pub path: Path,
}

/// What the options given so far ask for.
pub struct Asked {
    /// The text of `lowerdir`, which gave all the lower layers.
    pub whole: Option<Vec<u8>>,
    /// From the top one down.
    pub lower: Vec<Named>,
    /// How many of them, the last ones, hold nothing but data that a file
    /// above points to.
    pub data_only: usize,
    pub upper: Option<Named>,
    pub work: Option<Named>,
    pub config: Config,
    /// Whether the files of the layers are used with the rights of who
    /// changes the overlay rather than of who mounted it, said with
    /// `nooverride_creds`.
    pub own_rights: bool,
    given: Given,
}

/// Which options were given at all, as opposed to following from others.
#[derive(Default)]
struct Given {
    redirect: bool,
    metacopy: bool,
    index: bool,
    nfs_export: bool,
}

/// How a path in an option is found.
pub type Find<'a> = &'a dyn Fn(&[u8]) -> Result<Path>;

/// The options in `text`, which commas separate that no backslash is before,
/// each with its value. The backslashes stay.
pub fn split(text: &[u8]) -> impl Iterator<Item = (&[u8], Option<&[u8]>)> {
    let mut escaped = false;
    let options = text.split(move |&byte| {
        let ends = byte == b',' && !escaped;
        escaped = byte == b'\\' && !escaped;
        ends
    });
    options.filter(|option| !option.is_empty()).map(|option| {
        match option.iter().position(|&byte| byte == b'=') {
            Some(at) => (&option[..at], Some(&option[at + 1..])),
            None => (option, None),
        }
    })
}

/// The paths in the value of `lowerdir`, with their backslashes, and whether
/// each is of a layer with nothing but data. One colon separates two of
/// them, and two colons one with nothing but data from what is before it.
pub fn split_lower(text: &[u8]) -> Result<Vec<(Vec<u8>, bool)>> {
    let mut layers = Vec::new();
    let mut path = Vec::new();
    let mut data_only = false;
    let mut bytes = text.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' => {
                path.push(byte);
                path.extend(bytes.next());
            }
            b':' => {
                let double = bytes.next_if_eq(&b':').is_some();
                if path.is_empty() || matches!(bytes.peek(), None | Some(b':')) {
                    return Err(Errno::EINVAL);
                }
                if data_only && !double {
                    return Err(Errno::EINVAL);
                }
                layers.push((core::mem::take(&mut path), data_only));
                data_only = double;
            }
            _ => path.push(byte),
        }
    }
    layers.push((path, data_only));
    match layers.len() > MAX_LOWER {
        true => Err(Errno::EINVAL),
        false => Ok(layers),
    }
}

fn unescape(text: &[u8]) -> Vec<u8> {
    let mut bytes = text.iter().copied();
    let mut path = Vec::with_capacity(text.len());
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' => path.extend(bytes.next()),
            _ => path.push(byte),
        }
    }
    path
}

fn choice<T: Copy>(value: &Value, choices: &[(&str, T)]) -> Result<T> {
    let Value::Text(text) = value else {
        return Err(Errno::EINVAL);
    };
    let chosen = choices.iter().find(|(name, _)| name.as_bytes() == *text);
    chosen.map(|&(_, value)| value).ok_or(Errno::EINVAL)
}

const SWITCH: &[(&str, bool)] = &[("on", true), ("off", false)];

impl Default for Asked {
    fn default() -> Asked {
        Asked {
            whole: None,
            lower: Vec::new(),
            data_only: 0,
            upper: None,
            work: None,
            config: Config::DEFAULT,
            own_rights: false,
            given: Given::default(),
        }
    }
}

impl Asked {
    /// The options in the text that `mount` passes.
    pub fn parse(text: &[u8], find: Find<'_>) -> Result<Asked> {
        let mut asked = Asked::default();
        for (key, value) in split(text) {
            asked.take(key, value.map_or(Value::None, Value::Text), find)?;
        }
        Ok(asked)
    }

    /// Takes the option `key`. `EINVAL` for one an overlay does not have
    /// and a value that is none.
    pub fn take(&mut self, key: &[u8], value: Value<'_>, find: Find<'_>) -> Result<()> {
        let config = &mut self.config;
        let flag = matches!(value, Value::None);
        match key {
            b"lowerdir" => return self.take_lower(&value, find),
            b"lowerdir+" | b"datadir+" | b"upperdir" | b"workdir" => {
                return self.take_layer(key, value, find);
            }
            b"redirect_dir" => {
                let choices = [
                    ("off", Redirect::Follow),
                    ("follow", Redirect::Follow),
                    ("nofollow", Redirect::NoFollow),
                    ("on", Redirect::On),
                ];
                config.redirect = choice(&value, &choices)?;
                self.given.redirect = true;
            }
            b"index" => {
                config.index = choice(&value, SWITCH)?;
                self.given.index = true;
            }
            b"uuid" => {
                let choices = [
                    ("off", Uuid::Off),
                    ("null", Uuid::Null),
                    ("auto", Uuid::Auto),
                    ("on", Uuid::On),
                ];
                config.uuid = choice(&value, &choices)?;
            }
            b"nfs_export" => {
                config.nfs_export = choice(&value, SWITCH)?;
                self.given.nfs_export = true;
            }
            b"xino" => {
                let choices = [("off", Xino::Off), ("auto", Xino::Auto), ("on", Xino::On)];
                config.xino = choice(&value, &choices)?;
            }
            b"metacopy" => {
                config.metacopy = choice(&value, SWITCH)?;
                self.given.metacopy = true;
            }
            b"verity" => {
                let choices = [
                    ("off", Verity::Off),
                    ("on", Verity::On),
                    ("require", Verity::Require),
                ];
                config.verity = choice(&value, &choices)?;
            }
            b"fsync" => {
                let choices = [
                    ("volatile", Durable::Volatile),
                    ("auto", Durable::Auto),
                    ("strict", Durable::Strict),
                ];
                config.durable = choice(&value, &choices)?;
            }
            b"volatile" if flag => config.durable = Durable::Volatile,
            b"userxattr" if flag => config.userxattr = true,
            b"default_permissions" if flag => config.default_permissions = true,
            b"override_creds" if flag => self.own_rights = false,
            b"nooverride_creds" if flag => self.own_rights = true,
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }

    /// `lowerdir`: all the lower layers, in place of those given before.
    fn take_lower(&mut self, value: &Value, find: Find<'_>) -> Result<()> {
        let text = match value {
            Value::Text(text) => *text,
            _ => return Err(Errno::EINVAL),
        };
        (self.whole, self.data_only) = (None, 0);
        self.lower.clear();
        if text.is_empty() {
            return Ok(());
        }
        for (name, data_only) in split_lower(text)? {
            let path = find(&unescape(&name))?;
            self.add_lower(Named { name, path }, data_only)?;
        }
        self.whole = Some(text.to_vec());
        Ok(())
    }

    fn add_lower(&mut self, layer: Named, data_only: bool) -> Result<()> {
        let after_data = self.data_only > 0 && !data_only;
        if !layer.path.is_dir() || after_data || self.lower.len() == MAX_LOWER {
            return Err(Errno::EINVAL);
        }
        self.lower.push(layer);
        self.data_only += usize::from(data_only);
        Ok(())
    }

    /// An option that names one layer.
    fn take_layer(&mut self, key: &[u8], value: Value<'_>, find: Find<'_>) -> Result<()> {
        let adds = key.ends_with(b"+");
        let layer = match value {
            Value::None => return Err(Errno::EINVAL),
            Value::Text(b"") => return Err(Errno::EINVAL),
            Value::Text(name) => Named {
                path: match adds {
                    true => find(name)?,
                    false => find(&unescape(name))?,
                },
                name: name.to_vec(),
            },
            Value::File(path, name) => Named { name, path },
        };
        if adds {
            return match self.whole {
                Some(_) => Err(Errno::EINVAL),
                None => self.add_lower(layer, key == b"datadir+"),
            };
        }
        // An overlay takes part in none of what a layer that changes needs.
        let nested = layer.path.filesystem_name() == crate::NAME;
        if !layer.path.is_dir() || nested || layer.path.read_only() {
            return Err(Errno::EINVAL);
        }
        match key {
            b"upperdir" => self.upper = Some(layer),
            _ => self.work = Some(layer),
        }
        Ok(())
    }

    /// Settles what the options imply and refuses those that contradict
    /// each other, or that `cred` may not ask for.
    pub fn settle(&mut self, cred: &Cred) -> Result<()> {
        let Asked { config, given, .. } = self;
        if self.upper.is_none() {
            self.work = None;
            (config.index, given.index) = (false, false);
            if config.durable == Durable::Volatile {
                config.durable = Durable::Auto;
            }
            if config.uuid == Uuid::On {
                config.uuid = Uuid::Null;
            }
            if config.redirect == Redirect::Follow {
                config.redirect = Redirect::On;
            }
        }
        if config.metacopy && config.redirect != Redirect::On {
            match (given.metacopy, given.redirect) {
                (true, true) => return Err(Errno::EINVAL),
                (_, true) => config.metacopy = false,
                _ => config.redirect = Redirect::On,
            }
        }
        if config.nfs_export && !config.index {
            if self.upper.is_none() && config.redirect != Redirect::NoFollow {
                config.nfs_export = false;
            } else if given.nfs_export && given.index {
                return Err(Errno::EINVAL);
            } else {
                config.index = !given.index && self.upper.is_some();
                config.nfs_export = config.index;
            }
        }
        if config.nfs_export && config.metacopy {
            match (given.nfs_export, given.metacopy) {
                (true, true) => return Err(Errno::EINVAL),
                (_, true) => config.nfs_export = false,
                _ => config.metacopy = false,
            }
        }
        if config.userxattr {
            let redirects = given.redirect && config.redirect != Redirect::NoFollow;
            if redirects || config.metacopy && given.metacopy {
                return Err(Errno::EINVAL);
            }
            config.redirect = Redirect::NoFollow;
            config.metacopy = false;
        } else if !cred.capable(Capability::SysAdmin) {
            let redirects = given.redirect && config.redirect != Redirect::NoFollow;
            if redirects
                || config.metacopy && given.metacopy
                || config.verity != Verity::Off
                || self.data_only > 0
            {
                return Err(Errno::EPERM);
            }
        }
        // Nothing here hands out the handles of files that it needs.
        config.nfs_export = false;
        Ok(())
    }
}

/// The value of an option as `/proc/mounts` shows it, where what would end
/// the value is in octal.
fn escaped(value: &[u8]) -> String {
    let mut shown = String::new();
    for &byte in value {
        match byte {
            b',' | b' ' | b'\t' | b'\n' | b'\\' => shown += &format!("\\{byte:03o}"),
            b' '..=b'~' => shown.push(byte.into()),
            _ => shown += &format!("\\{byte:03o}"),
        }
    }
    shown
}

/// The options of a mount as `/proc/mounts` shows them, each after a comma.
/// `same_fs` says that all layers are on one filesystem.
pub fn show(asked: &Asked, config: &Config, same_fs: bool) -> String {
    let mut text = String::new();
    let mut layer = |key: &str, name: &[u8]| text += &format!(",{key}={}", escaped(name));
    match &asked.whole {
        Some(whole) => layer("lowerdir", whole),
        None => {
            let merged = asked.lower.len() - asked.data_only;
            for (at, lower) in asked.lower.iter().enumerate() {
                let key = if at < merged { "lowerdir+" } else { "datadir+" };
                layer(key, &lower.name);
            }
        }
    }
    if let (Some(upper), Some(work)) = (&asked.upper, &asked.work) {
        layer("upperdir", &upper.name);
        layer("workdir", &work.name);
    }
    let default = Config::DEFAULT;
    let switch = |on: bool| if on { "on" } else { "off" };
    if config.default_permissions {
        text += ",default_permissions";
    }
    if config.redirect != default.redirect {
        text += match config.redirect {
            Redirect::On => ",redirect_dir=on",
            Redirect::Follow => ",redirect_dir=follow",
            Redirect::NoFollow => ",redirect_dir=nofollow",
        };
    }
    if config.index != default.index {
        text += &format!(",index={}", switch(config.index));
    }
    text += match config.uuid {
        Uuid::Off => ",uuid=off",
        Uuid::Null => ",uuid=null",
        Uuid::Auto => "",
        Uuid::On => ",uuid=on",
    };
    if !same_fs {
        text += match config.xino {
            Xino::Off => "",
            Xino::Auto => ",xino=auto",
            Xino::On => ",xino=on",
        };
    }
    if config.metacopy != default.metacopy {
        text += &format!(",metacopy={}", switch(config.metacopy));
    }
    text += match config.durable {
        Durable::Volatile => ",fsync=volatile",
        Durable::Auto => "",
        Durable::Strict => ",fsync=strict",
    };
    if config.userxattr {
        text += ",userxattr";
    }
    text += match config.verity {
        Verity::Off => "",
        Verity::On => ",verity=on",
        Verity::Require => ",verity=require",
    };
    text
}
