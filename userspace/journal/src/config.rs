//! Settings shared by admission and the journal storage process.
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use unit::config::exec::{priority, LogRate};
use unit::value::{boolean, size, span, MINUTE, SEC};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Persistent,
    Auto,
    Volatile,
    None,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_use: Option<u64>,
    pub max_size: Option<u64>,
    pub keep_free: Option<u64>,
    pub max_files: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub compress: Option<u64>,
    pub storage: Mode,
    pub split_uid: bool,
    pub system: Limits,
    pub runtime: Limits,
    pub sync_interval: u64,
    pub max_file_age: u64,
    pub retention: u64,
    pub read_kmsg: bool,
    pub max_level_store: u8,
    pub forward_console: bool,
    pub max_level_console: u8,
    /// The terminal that what is forwarded goes to.
    pub console: String,
    pub rate: LogRate,
}

/// Where what is forwarded goes unless `TTYPath=` names another terminal.
pub const CONSOLE: &str = "/dev/console";

impl Default for Config {
    fn default() -> Self {
        Self {
            compress: Some(512),
            storage: Mode::Persistent,
            split_uid: true,
            system: Limits::default(),
            runtime: Limits::default(),
            sync_interval: 5 * MINUTE,
            max_file_age: 2_629_800 * SEC,
            retention: 0,
            read_kmsg: true,
            max_level_store: 7,
            forward_console: false,
            max_level_console: 6,
            console: CONSOLE.into(),
            rate: LogRate::default(),
        }
    }
}

/// Whether the journal is written to files: what the last
/// `epitaph.journal-writer` of the kernel's command line says, and where
/// none says, whether the system has a reader for them.
pub fn writes_files(cmdline: &str, reader: bool) -> bool {
    cmdline
        .split_whitespace()
        .filter_map(|word| match word.strip_prefix("epitaph.journal-writer")? {
            "" | "=1" | "=yes" | "=true" => Some(true),
            "=0" | "=no" | "=false" => Some(false),
            _ => None,
        })
        .next_back()
        .unwrap_or(reader)
}

impl Config {
    /// The manager needs the same forwarding policy as the writer before
    /// the writer starts, and also when no journal files are requested.
    pub fn for_boot(root: &Path, cmdline: &str) -> (Self, Vec<String>) {
        let initrd = root.join("etc/initrd-release").exists();
        let (mut config, mut notices) = Self::read(root, initrd);
        // systemd 262 has credentials for storage and socket forwarding,
        // but neither console setting has a credential.
        let words = unit::words::split(cmdline)
            .unwrap_or_else(|_| cmdline.split_whitespace().map(str::to_owned).collect());
        for word in words {
            let word = if initrd {
                word.strip_prefix("rd.").unwrap_or(&word)
            } else {
                &word
            };
            let Some(option) = word.strip_prefix("systemd.journald.") else {
                continue;
            };
            let (key, value) = option
                .split_once('=')
                .map_or((option, None), |(k, v)| (k, Some(v)));
            let (setting, value) = match key.replace('-', "_").as_str() {
                "forward_to_console" => ("ForwardToConsole", value.unwrap_or("yes")),
                "max_level_console" => ("MaxLevelConsole", value.unwrap_or("")),
                _ => continue,
            };
            if config.apply(setting, value).is_none() {
                notices.push(format!("ignoring invalid systemd.journald.{key}"));
            }
        }
        (config, notices)
    }

    fn apply(&mut self, key: &str, v: &str) -> Option<()> {
        match key {
            "Storage" => {
                self.storage = match v {
                    "persistent" => Mode::Persistent,
                    "auto" => Mode::Auto,
                    "volatile" => Mode::Volatile,
                    "none" => Mode::None,
                    _ => return None,
                }
            }
            "SplitMode" => {
                self.split_uid = match v {
                    "uid" => true,
                    "none" => false,
                    _ => return None,
                }
            }
            "Compress" => {
                self.compress = match boolean(v) {
                    Some(false) => None,
                    Some(true) => Self::default().compress,
                    None => Some(size(v)?.max(8)),
                }
            }
            "Seal" if boolean(v) == Some(false) => {}
            "ReadKMsg" => self.read_kmsg = boolean(v)?,
            "MaxLevelStore" => self.max_level_store = priority(v).ok()?,
            "ForwardToConsole" => self.forward_console = boolean(v)?,
            "MaxLevelConsole" => self.max_level_console = priority(v).ok()?,
            "TTYPath" => {
                self.console = match v {
                    "" => CONSOLE.into(),
                    _ if Path::new(v).is_absolute() => v.into(),
                    _ => return None,
                }
            }
            "RateLimitInterval" | "RateLimitIntervalSec" => self.rate.interval = span(v)?,
            "RateLimitBurst" => self.rate.burst = v.parse().ok()?,
            "SyncIntervalSec" => self.sync_interval = span(v)?,
            "MaxFileSec" => self.max_file_age = span(v)?,
            "MaxRetentionSec" => self.retention = span(v)?,
            _ => {
                let (limits, part) = if let Some(part) = key.strip_prefix("Runtime") {
                    (&mut self.runtime, part)
                } else {
                    (&mut self.system, key.strip_prefix("System")?)
                };
                match part {
                    "MaxUse" => limits.max_use = Some(size(v)?),
                    "MaxFileSize" => limits.max_size = Some(size(v)?),
                    "KeepFree" => limits.keep_free = Some(size(v)?),
                    "MaxFiles" => limits.max_files = Some(v.parse().ok()?),
                    _ => return None,
                }
            }
        }
        Some(())
    }

    /// Read the main file once and select drop-ins by basename before
    /// applying them in lexical order. A /dev/null link wins selection too.
    pub fn read(root: &Path, initrd: bool) -> (Self, Vec<String>) {
        let mut config = Self::default();
        let mut notices = Vec::new();
        let mut main = None;
        let mut extra = BTreeMap::new();
        for prefix in ["etc", "run", "usr/local/lib", "usr/lib"] {
            let dir = root.join(prefix).join("systemd");
            let file = dir.join("journald.conf");
            if main.is_none() && fs::symlink_metadata(&file).is_ok() {
                main = Some(file)
            }
            let path = dir.join("journald.conf.d");
            let entries = match fs::read_dir(&path) {
                Ok(e) => e,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    notices.push(format!("{}: {e}", path.display()));
                    continue;
                }
            };
            for entry in entries {
                match entry {
                    Ok(e)
                        if e.path().extension().is_some_and(|ext| ext == "conf")
                            && !e.file_name().as_encoded_bytes().starts_with(b".") =>
                    {
                        extra.entry(e.file_name()).or_insert_with(|| e.path());
                    }
                    Ok(_) => {}
                    Err(e) => notices.push(format!("{}: {e}", path.display())),
                }
            }
        }
        for file in main.into_iter().chain(extra.into_values()) {
            if fs::read_link(&file).ok() == Some(PathBuf::from("/dev/null")) {
                continue;
            }
            let path = file.display();
            let text = match fs::read_to_string(&file) {
                Ok(text) => text,
                Err(e) => {
                    notices.push(format!("{path}: {e}"));
                    continue;
                }
            };
            let (items, bad) = unit::file::parse(&text);
            for error in bad {
                notices.push(format!("{path}:{}: {}", error.line, error.problem));
            }
            for a in items {
                if a.section != "Journal" || config.apply(&a.key, &a.value).is_none() {
                    notices.push(format!(
                        "{path}:{}: invalid or unsupported {}",
                        a.line, a.key
                    ));
                }
            }
        }
        if initrd && matches!(config.storage, Mode::Auto | Mode::Persistent) {
            config.storage = Mode::Volatile
        }
        // A zero sync interval selects the default. A zero age disables rotation by time.
        if config.sync_interval == 0 {
            config.sync_interval = Self::default().sync_interval
        }
        (config, notices)
    }
}
