//! What `mount` says of a mount: the source and the options that nfs(5)
//! describes, as `mount.nfs` hands them to the kernel.

use alloc::{
    format,
    string::{String, ToString},
};
use core::net::{IpAddr, Ipv6Addr};

use abi::Errno;

const PORT: u16 = 2049;
/// How long a client waits for a reply before it does something, in tenths of
/// a second, and the longest that it can be told to, with all its retries.
const PATIENCE: u32 = 600;
const MOST_PATIENCE: u32 = 6000;
const RETRIES: u32 = 2;
const PAGE_SIZE: u32 = 4096;
/// The most data in one request.
pub const MOST_IO: u32 = 1 << 20;
const LEAST_IO: u32 = 1024;
const MOST_CONNECTIONS: u32 = 16;

/// An option that no mount can have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub why: Why,
    /// It with its value.
    pub option: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Nobody knows it.
    Unknown,
    /// It does not take this value.
    BadValue,
    /// It means something that this client does not do.
    Unsupported,
    /// A version of the protocol that this client does not speak.
    Version,
}

impl Refusal {
    pub fn errno(&self) -> Errno {
        match self.why {
            // `mount.nfs` tries an older one then.
            Why::Version => Errno::EPROTONOSUPPORT,
            _ => Errno::EINVAL,
        }
    }
}

/// What a request does that the server does not answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Recovery {
    /// Waits for the server, however long it takes.
    #[default]
    Hard,
    /// Fails with `EIO`.
    Soft,
    /// Fails with `ETIMEDOUT`.
    SoftError,
}

impl Recovery {
    /// The error for one who waited for long enough.
    pub fn error(self) -> Option<Errno> {
        match self {
            Recovery::Hard => None,
            Recovery::Soft => Some(Errno::EIO),
            Recovery::SoftError => Some(Errno::ETIMEDOUT),
        }
    }
}

/// Which names are taken for right while the directory's attributes are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NameCache {
    #[default]
    All,
    /// Those that exist.
    Positive,
    None,
}

/// Whether listing a directory brings the attributes of its files along.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ListAttributes {
    /// Where they were of use.
    #[default]
    Auto,
    Never,
    Always,
}

/// Which locks of files the server hears nothing of, and so nobody on another
/// machine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LocalLock {
    #[default]
    None,
    /// Those of `flock`.
    Whole,
    /// Those of `fcntl`.
    Ranges,
    All,
}

impl LocalLock {
    /// Whether that is so for locks of `flock`, if they are of the `whole` file,
    /// or for those of `fcntl`.
    pub fn has(self, whole: bool) -> bool {
        match self {
            LocalLock::None => false,
            LocalLock::Whole => whole,
            LocalLock::Ranges => !whole,
            LocalLock::All => true,
        }
    }

    fn name(self) -> &'static str {
        match self {
            LocalLock::None => "none",
            LocalLock::Whole => "flock",
            LocalLock::Ranges => "posix",
            LocalLock::All => "all",
        }
    }
}

/// In whose name requests are made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Security {
    /// In that of a user, by number.
    #[default]
    Sys,
    /// In nobody's.
    None,
}

/// How long attributes are taken for right, in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ages {
    /// For a file that has just changed.
    pub least: u32,
    /// For one that has not changed for long. It may be less than `least`.
    pub most: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The version is 4 and this. `None` leaves it to the client.
    pub minor: Option<u32>,
    pub address: Option<IpAddr>,
    /// The name or the number of the interface, for an address that needs one.
    pub scope: Option<String>,
    pub port: u16,
    /// Only shown: a server calls back over the connection of the client.
    pub client_address: Option<IpAddr>,
    pub recovery: Recovery,
    /// How long a reply may take, in tenths of a second, before the client
    /// counts it as late, and how often it may be that before it has taken too
    /// long. See [`limit`](Options::limit).
    pub patience: u32,
    pub retries: u32,
    /// The most data in one read. `None` leaves it to the server.
    pub read_size: Option<u32>,
    pub write_size: Option<u32>,
    pub caches_attributes: bool,
    pub file_ages: Ages,
    pub directory_ages: Ages,
    /// Opening a file finds what others wrote before they closed it.
    pub close_to_open: bool,
    pub names: NameCache,
    pub list: ListAttributes,
    pub security: Security,
    /// Connects from a port that only a privileged program can have.
    pub reserved_port: bool,
    /// Shares what is cached with other mounts of the same files.
    pub shares_cache: bool,
    pub local_lock: LocalLock,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            minor: None,
            address: None,
            scope: None,
            port: PORT,
            client_address: None,
            recovery: Recovery::Hard,
            patience: PATIENCE,
            retries: RETRIES,
            read_size: None,
            write_size: None,
            caches_attributes: true,
            file_ages: Ages { least: 3, most: 60 },
            directory_ages: Ages {
                least: 30,
                most: 60,
            },
            close_to_open: true,
            names: NameCache::All,
            list: ListAttributes::Auto,
            security: Security::Sys,
            reserved_port: true,
            shares_cache: true,
            local_lock: LocalLock::None,
        }
    }
}

type Outcome<T> = Result<T, Why>;

/// Reads options one after the other.
#[derive(Clone, Debug, Default)]
pub struct Parser {
    options: Options,
    version: Option<u32>,
    minor: Option<u32>,
    /// Passes over options that nobody knows.
    is_sloppy: bool,
    /// The address has to be one of IPv6.
    is_v6: bool,
}

impl Parser {
    pub fn new() -> Parser {
        Parser::default()
    }

    /// Takes one option, with its value if it has one.
    pub fn set(&mut self, key: &str, value: Option<&str>) -> Result<(), Refusal> {
        let outcome = match value {
            Some(value) => self.set_value(key, value),
            None => self.set_flag(key),
        };
        match outcome {
            Err(Why::Unknown) if self.is_sloppy => Ok(()),
            Err(why) => Err(Refusal {
                why,
                option: match value {
                    Some(value) => format!("{key}={value}"),
                    None => key.to_string(),
                },
            }),
            Ok(()) => Ok(()),
        }
    }

    fn set_flag(&mut self, key: &str) -> Outcome<()> {
        let options = &mut self.options;
        match key {
            "hard" => options.recovery = Recovery::Hard,
            "soft" => options.recovery = Recovery::Soft,
            "softerr" => options.recovery = Recovery::SoftError,
            "ac" => options.caches_attributes = true,
            "noac" => options.caches_attributes = false,
            "cto" => options.close_to_open = true,
            "nocto" => options.close_to_open = false,
            "resvport" => options.reserved_port = true,
            "noresvport" => options.reserved_port = false,
            "sharecache" => options.shares_cache = true,
            "nosharecache" => options.shares_cache = false,
            "rdirplus" => options.list = ListAttributes::Auto,
            "nordirplus" => options.list = ListAttributes::Never,
            "sloppy" => self.is_sloppy = true,
            // What the client does anyway.
            "tcp" | "nosoftreval" | "nofsc" | "notrunkdiscovery" => {}
            // Writes have the bytes that programs wrote, and no others.
            "alignwrite" | "noalignwrite" => {}
            // Means the same as none.
            "noposix" => {}
            // Means something to `mount.nfs`, to other versions of the
            // protocol or to nobody any more.
            "bg" | "fg" | "intr" | "nointr" | "lock" | "nolock" | "acl" | "noacl" | "migration"
            | "nomigration" => {}
            // The flags of the mount say these.
            "ro" | "rw" | "sync" | "async" | "dirsync" | "lazytime" | "nolazytime" | "nomand" => {}
            "softreval" | "fsc" | "trunkdiscovery" | "rdma" | "udp" | "posix" => {
                return Err(Why::Unsupported)
            }
            _ => return Err(Why::Unknown),
        }
        Ok(())
    }

    fn set_value(&mut self, key: &str, value: &str) -> Outcome<()> {
        let options = &mut self.options;
        match key {
            "vers" | "nfsvers" => {
                let (version, minor) = match value.split_once('.') {
                    Some((version, minor)) => (version, Some(number(minor)?)),
                    None => (value, None),
                };
                self.version = Some(number(version)?);
                self.minor = minor.or(self.minor);
            }
            "minorversion" => self.minor = Some(number(value)?),
            "addr" => (options.address, options.scope) = address(value)?,
            "clientaddr" => options.client_address = address(value)?.0,
            "port" => {
                let port = number(value)?;
                let port = u16::try_from(port).map_err(|_| Why::BadValue)?;
                options.port = if port == 0 { PORT } else { port };
            }
            "proto" => match value {
                "tcp" => self.is_v6 = false,
                "tcp6" => self.is_v6 = true,
                "rdma" | "rdma6" | "udp" | "udp6" => return Err(Why::Unsupported),
                _ => return Err(Why::BadValue),
            },
            "timeo" => {
                let patience = number(value)?;
                if patience == 0 {
                    return Err(Why::BadValue);
                }
                options.patience = patience.min(MOST_PATIENCE);
            }
            "retrans" => options.retries = number(value)?,
            "rsize" => options.read_size = io_size(number(value)?),
            "wsize" => options.write_size = io_size(number(value)?),
            "acregmin" => options.file_ages.least = number(value)?,
            "acregmax" => options.file_ages.most = number(value)?,
            "acdirmin" => options.directory_ages.least = number(value)?,
            "acdirmax" => options.directory_ages.most = number(value)?,
            "actimeo" => {
                let age = number(value)?;
                let ages = Ages {
                    least: age,
                    most: age,
                };
                (options.file_ages, options.directory_ages) = (ages, ages);
            }
            "lookupcache" => {
                options.names = match value {
                    "all" => NameCache::All,
                    "none" => NameCache::None,
                    "pos" | "positive" => NameCache::Positive,
                    _ => return Err(Why::BadValue),
                }
            }
            "rdirplus" => {
                options.list = match value {
                    "none" => ListAttributes::Never,
                    "force" => ListAttributes::Always,
                    _ => return Err(Why::BadValue),
                }
            }
            "local_lock" => {
                options.local_lock = match value {
                    "none" => LocalLock::None,
                    "flock" => LocalLock::Whole,
                    "posix" => LocalLock::Ranges,
                    "all" => LocalLock::All,
                    _ => return Err(Why::BadValue),
                }
            }
            "write" => match value {
                "lazy" => {}
                "eager" | "wait" => return Err(Why::Unsupported),
                _ => return Err(Why::BadValue),
            },
            "sec" => options.security = security(value)?,
            "xprtsec" => match value {
                "none" => {}
                "tls" | "mtls" => return Err(Why::Unsupported),
                _ => return Err(Why::BadValue),
            },
            "nconnect" => match number(value)? {
                1 => {}
                2..=MOST_CONNECTIONS => return Err(Why::Unsupported),
                _ => return Err(Why::BadValue),
            },
            // There is one, whatever the limit is.
            "max_connect" => match number(value)? {
                1..=MOST_CONNECTIONS => {}
                _ => return Err(Why::BadValue),
            },
            // `mount.nfs` tries again by itself.
            "retry" | "source" => {}
            // The server says how long a name can be. The others are about
            // another service, which version 4 does without.
            "namlen" | "mountport" | "mountproto" | "mounthost" | "mountvers" | "mountaddr" => {}
            "fsc" | "bsize" => return Err(Why::Unsupported),
            _ => return Err(Why::Unknown),
        }
        Ok(())
    }

    /// The options, if they go together.
    pub fn finish(self) -> Result<Options, Refusal> {
        let mut options = self.options;
        let refuse = |why, option| Err(Refusal { why, option });
        options.minor = match (self.version, self.minor) {
            (None, None) => None,
            (None | Some(4), Some(minor @ (1 | 2))) => Some(minor),
            // Without a second number it is the first version 4.
            (Some(4), None) | (None | Some(4), Some(0)) => {
                return refuse(Why::Version, "vers=4.0".to_string())
            }
            (Some(version @ (2 | 3)), None) => {
                return refuse(Why::Version, format!("vers={version}"))
            }
            (version, minor) => {
                let (version, minor) = (version.unwrap_or(4), minor.unwrap_or(0));
                return refuse(Why::BadValue, format!("vers={version}.{minor}"));
            }
        };
        if self.is_v6 && matches!(options.address, Some(IpAddr::V4(_))) {
            return refuse(Why::BadValue, "proto=tcp6".to_string());
        }
        if !options.caches_attributes {
            let ages = Ages { least: 0, most: 0 };
            (options.file_ages, options.directory_ages) = (ages, ages);
        }
        Ok(options)
    }
}

/// How long a server may say nothing that it should have said before the
/// connection to it counts as dead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Silence {
    /// It is asked whether it is there each time after so many milliseconds.
    pub probe: u32,
    /// So often.
    pub times: u32,
}

impl Silence {
    /// All of it, in milliseconds.
    pub fn whole(&self) -> u32 {
        let whole = self.probe.saturating_mul(self.times);
        whole.min(MOST_PATIENCE * 100)
    }
}

impl Options {
    pub fn silence(&self) -> Silence {
        Silence {
            probe: self.patience.saturating_mul(100),
            times: self.retries.saturating_add(1),
        }
    }

    /// After how many nanoseconds a request fails if the server is away then. If
    /// it is not, the request waits for as long again. `None` for one that waits
    /// for ever.
    pub fn limit(&self) -> Option<u64> {
        const TENTH: u64 = 100_000_000;
        let times = self.retries.saturating_add(1);
        let tenths = self.patience.saturating_mul(times).min(MOST_PATIENCE);
        self.recovery.error().map(|_| u64::from(tenths) * TENTH)
    }

    /// Reads the text that `mount` takes, options with commas between them.
    pub fn parse(text: &[u8]) -> Result<Options, Refusal> {
        let mut parser = Parser::new();
        let text = core::str::from_utf8(text).map_err(|_| Refusal {
            why: Why::BadValue,
            option: String::from_utf8_lossy(text).into_owned(),
        })?;
        // It counts for the options in front of it too.
        parser.is_sloppy = text.split(',').any(|item| item == "sloppy");
        for item in text.split(',').filter(|item| !item.is_empty()) {
            match item.split_once('=') {
                Some((key, value)) => parser.set(key, Some(value))?,
                None => parser.set(item, None)?,
            }
        }
        parser.finish()
    }
}

/// A number, decimal, octal after `0` or hexadecimal after `0x`.
fn number(text: &str) -> Outcome<u32> {
    let (digits, radix) = match text.strip_prefix("0x").or(text.strip_prefix("0X")) {
        Some(digits) => (digits, 16),
        None if text.len() > 1 && text.starts_with('0') => (&text[1..], 8),
        None => (text, 10),
    };
    // Rust would take a sign.
    match digits.starts_with(|digit: char| digit.is_digit(radix)) {
        true => u32::from_str_radix(digits, radix).map_err(|_| Why::BadValue),
        false => Err(Why::BadValue),
    }
}

/// The nearest size that a request can have. A 0 says nothing.
fn io_size(size: u32) -> Option<u32> {
    match size {
        0 => None,
        1..LEAST_IO => Some(PAGE_SIZE),
        LEAST_IO..PAGE_SIZE => Some(1 << size.ilog2()),
        _ => Some((size - size % PAGE_SIZE).min(MOST_IO)),
    }
}

/// An address, with its interface behind a `%`.
fn address(text: &str) -> Outcome<(Option<IpAddr>, Option<String>)> {
    let bad = |_| Why::BadValue;
    match text.split_once('%') {
        Some((_, "")) => Err(Why::BadValue),
        Some((address, scope)) => {
            let address: Ipv6Addr = address.parse().map_err(bad)?;
            Ok((Some(address.into()), Some(scope.to_string())))
        }
        None => Ok((Some(text.parse().map_err(bad)?), None)),
    }
}

/// The first of a list with colons between them that this client has.
fn security(list: &str) -> Outcome<Security> {
    let mut found = None;
    for flavor in list.split(':') {
        let known = match flavor {
            "sys" | "unix" => Some(Security::Sys),
            "none" | "null" => Some(Security::None),
            "krb5" | "krb5i" | "krb5p" | "lkey" | "lkeyi" | "lkeyp" | "spkm3" | "spkm3i"
            | "spkm3p" => None,
            _ => return Err(Why::BadValue),
        };
        found = found.or(known);
    }
    found.ok_or(Why::Unsupported)
}

/// Splits what is mounted into the server and the path of the directory there,
/// which starts at the server's root with or without a slash. The address of an
/// IPv6 server is in brackets.
pub fn split_source(source: &[u8]) -> Option<(&[u8], &[u8])> {
    match source.strip_prefix(b"[") {
        Some(rest) => {
            let end = rest.iter().position(|&byte| byte == b']')?;
            Some((&rest[..end], rest[end + 1..].strip_prefix(b":")?))
        }
        None => {
            let end = source.iter().position(|&byte| byte == b':')?;
            Some((&source[..end], &source[end + 1..]))
        }
    }
}

/// The names that lead from the server's root to `path`.
pub fn names(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.split(|&byte| byte == b'/')
        .filter(|name| !name.is_empty() && *name != b".")
}

/// What the server and the client agreed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Agreed {
    pub minor: u32,
    pub read_size: u32,
    pub write_size: u32,
    pub most_name: u32,
}

impl Options {
    /// The options as `/proc/mounts` shows them, each after a comma.
    pub fn show(&self, agreed: &Agreed) -> String {
        let mut text = format!(
            ",vers=4.{},rsize={},wsize={},namlen={}",
            agreed.minor, agreed.read_size, agreed.write_size, agreed.most_name
        );
        let ages = [
            ("acregmin", self.file_ages.least, 3),
            ("acregmax", self.file_ages.most, 60),
            ("acdirmin", self.directory_ages.least, 30),
            ("acdirmax", self.directory_ages.most, 60),
        ];
        for (name, age, usual) in ages {
            if age != usual {
                text += &format!(",{name}={age}");
            }
        }
        text += match self.recovery {
            Recovery::Hard => ",hard",
            Recovery::Soft => ",soft",
            Recovery::SoftError => ",softerr",
        };
        let flags = [
            (!self.close_to_open, ",nocto"),
            (!self.caches_attributes, ",noac"),
            (self.list == ListAttributes::Never, ",nordirplus"),
            (self.list == ListAttributes::Always, ",rdirplus=force"),
            (!self.shares_cache, ",nosharecache"),
            (!self.reserved_port, ",noresvport"),
        ];
        for (_, flag) in flags.into_iter().filter(|&(is_set, _)| is_set) {
            text += flag;
        }
        text += match self.address {
            Some(IpAddr::V6(_)) => ",proto=tcp6",
            _ => ",proto=tcp",
        };
        if self.port != PORT {
            text += &format!(",port={}", self.port);
        }
        text += &format!(",timeo={},retrans={}", self.patience, self.retries);
        text += match self.security {
            Security::Sys => ",sec=sys",
            Security::None => ",sec=null",
        };
        if let Some(address) = self.client_address {
            text += &format!(",clientaddr={address}");
        }
        text += match self.names {
            NameCache::All => "",
            NameCache::Positive => ",lookupcache=pos",
            NameCache::None => ",lookupcache=none",
        };
        text += ",local_lock=";
        text += self.local_lock.name();
        if let Some(address) = self.address {
            text += &format!(",addr={address}");
            if let Some(scope) = &self.scope {
                text += &format!("%{scope}");
            }
        }
        text
    }
}
