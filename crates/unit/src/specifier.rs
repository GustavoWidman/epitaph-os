//! The `%` specifiers of unit files.

use crate::name::{unescape, unescape_path, Name};
use crate::zone::Zones;

/// The calling user's identity and XDG directories for user tmpfiles.
pub struct User {
    pub name: String,
    pub uid: u32,
    pub group: String,
    pub gid: u32,
    pub home: Option<String>,
    pub runtime: Option<String>,
    pub cache: Option<String>,
    pub state: Option<String>,
    pub data: Option<String>,
}

impl User {
    fn value(&self, letter: char) -> Result<Option<String>, Error> {
        let value = match letter {
            'u' => Some(self.name.clone()),
            'U' => Some(self.uid.to_string()),
            'g' => Some(self.group.clone()),
            'G' => Some(self.gid.to_string()),
            'h' => self.home.clone(),
            't' => self.runtime.clone(),
            'C' => self.cache.clone(),
            'S' => self.state.clone(),
            'L' => self.state.as_ref().map(|path| format!("{path}/log")),
            'D' => self.data.clone(),
            // User tmpfiles share the system and temporary directory
            // specifiers. Unit names and their fragments have no meaning here.
            c if c.is_ascii_alphanumeric() && !"aAbBHlqmMovwWTV".contains(c) => {
                return Err(Error::Unknown(c));
            }
            _ => return Ok(None),
        };
        value.map(Some).ok_or(Error::Unresolved(letter))
    }
}

/// What the specifiers that do not depend on the unit stand for.
#[derive(Clone, Debug, Default)]
pub struct Host {
    /// `%a`, as `ConditionArchitecture=` names it.
    pub architecture: String,
    pub boot_id: String,
    pub machine_id: String,
    pub hostname: String,
    pub pretty_hostname: String,
    pub kernel_release: String,
    /// The memory of the machine in bytes, which percentages are of.
    pub memory: u64,
    /// How many processes and threads it can have.
    pub tasks: u64,
    /// `/etc/os-release`, for `%A`, `%B`, `%M`, `%o`, `%w` and `%W`.
    pub os_release: Vec<(String, String)>,
    pub zones: Zones,
    /// The name of the hypervisor or the container manager, or nothing.
    pub virtualization: &'static str,
    /// `/proc/self/coredump_filter` of the manager, which every process has
    /// that no setting gives another.
    pub coredump_filter: u64,
}

impl Host {
    fn release(&self, key: &str) -> String {
        self.os_release
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
            .unwrap_or_default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No specifier has this letter.
    Unknown(char),
    /// The unit has nothing for the specifier to name, as a name whose escapes
    /// are malformed has no unescaped form.
    Unresolved(char),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unknown(letter) => write!(f, "unknown specifier %{letter}"),
            Error::Unresolved(letter) => write!(f, "specifier %{letter} has no value here"),
        }
    }
}

/// Where a value stands: the unit it belongs to and its fragment's path.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub host: &'a Host,
    pub name: &'a Name,
    pub source: &'a str,
}

impl Context<'_> {
    /// Expands every specifier. A `%` with no letter or
    /// digit after it stays as it is.
    pub fn expand(&self, text: &str) -> Result<String, Error> {
        self.expand_as(text, None)
    }

    pub(crate) fn expand_as(&self, text: &str, user: Option<&User>) -> Result<String, Error> {
        let value = |letter| {
            if let Some(user) = user {
                if let Some(value) = user.value(letter)? {
                    return Ok(Some(value));
                }
            }
            self.value(letter)
        };
        if !text.contains('%') {
            return Ok(text.to_string());
        }
        let mut expanded = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find('%') {
            expanded.push_str(&rest[..at]);
            let mut chars = rest[at + 1..].chars();
            match chars.next().map(value).transpose()? {
                Some(Some(value)) => {
                    expanded.push_str(&value);
                    rest = chars.as_str();
                }
                _ => {
                    expanded.push('%');
                    rest = &rest[at + 1..];
                }
            }
        }
        expanded.push_str(rest);
        Ok(expanded)
    }

    /// What `letter` stands for, if it is a specifier.
    fn value(&self, letter: char) -> Result<Option<String>, Error> {
        let host = self.host;
        let name = self.name;
        let prefix = name.prefix();
        let instance = name.instance().unwrap_or_default();
        let last = prefix.rsplit('-').next().unwrap_or(prefix);
        let unescaped = |text: &str| unescape(text).ok_or(Error::Unresolved(letter));
        Ok(Some(match letter {
            '%' => "%".to_string(),
            'a' => host.architecture.clone(),
            'A' => host.release("IMAGE_VERSION"),
            'b' => host.boot_id.clone(),
            'B' => host.release("BUILD_ID"),
            'C' => "/var/cache".to_string(),
            'd' => format!("/run/credentials/{name}"),
            'D' => "/usr/share".to_string(),
            'E' => "/etc".to_string(),
            'f' => {
                let text = name.instance().unwrap_or(prefix);
                unescape_path(text).ok_or(Error::Unresolved(letter))?
            }
            // The manager runs as root, and these name its own user.
            'g' | 'u' => "root".to_string(),
            'G' | 'U' => "0".to_string(),
            'h' => "/root".to_string(),
            's' => "/bin/sh".to_string(),
            'H' => host.hostname.clone(),
            'i' => instance.to_string(),
            'I' => unescaped(instance)?,
            'j' => last.to_string(),
            'J' => unescaped(last)?,
            'l' => host
                .hostname
                .split('.')
                .next()
                .unwrap_or_default()
                .to_string(),
            'L' => "/var/log".to_string(),
            'm' => host.machine_id.clone(),
            'M' => host.release("IMAGE_ID"),
            'n' => name.to_string(),
            'N' => name.stem().to_string(),
            'o' => host.release("ID"),
            'p' => prefix.to_string(),
            'P' => unescaped(prefix)?,
            'q' => host.pretty_hostname.clone(),
            'S' => "/var/lib".to_string(),
            't' => "/run".to_string(),
            'T' => "/tmp".to_string(),
            'v' => host.kernel_release.clone(),
            'V' => "/var/tmp".to_string(),
            'w' => host.release("VERSION_ID"),
            'W' => host.release("VARIANT_ID"),
            'y' => self.source.to_string(),
            'Y' => self
                .source
                .rsplit_once('/')
                .map(|(dir, _)| dir.to_string())
                .unwrap_or_default(),
            letter if letter.is_ascii_alphanumeric() => return Err(Error::Unknown(letter)),
            _ => return Ok(None),
        }))
    }
}
