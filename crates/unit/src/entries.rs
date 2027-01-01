//! Which kernel systemd-boot would start by itself, from its files on the
//! EFI system partition, for a start of that kernel without the firmware.

use crate::pattern;

/// On the command line of a kernel that was started this way. systemd-boot did
/// not see that start, and took no try from the entry.
pub const MARK: &str = "epitaph.kexec";

/// What names a generation of a system or the files of its entry.
const NAMES: [&str; 6] = [
    "init=",
    "initrd=",
    "epitaph.entry=",
    "epitaph.initramfs=",
    "epitaph.kernel=",
    "epitaph.system=",
];

/// A file in `loader/entries`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The name of the file without its count of tries, in small letters, as
    /// systemd-boot compares it.
    pub id: String,
    /// The tries that are left, if they are counted.
    tries: Option<u32>,
    /// The program that it starts.
    program: String,
    /// The files that systemd-boot has in memory for the program.
    initrds: Vec<String>,
    options: String,
}

/// What `kexec_file_load` takes for an entry. The paths start at the
/// partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kernel {
    /// The kernel's file, or an EFI program that has the kernel in it.
    pub kernel: String,
    pub initramfs: String,
    /// Whether the entry names the initramfs, which must be there then.
    pub needs_initramfs: bool,
    pub command_line: String,
}

/// The settings in a file of systemd-boot.
fn settings(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines().filter_map(|line| {
        let line = line.trim();
        let (key, value) = line.split_once(char::is_whitespace)?;
        (!key.starts_with('#')).then_some((key, value.trim()))
    })
}

/// What the last line with `key` says, which counts for systemd-boot.
fn setting<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let (_, value) = settings(text).filter(|(name, _)| *name == key).last()?;
    Some(value)
}

/// The name of an entry's file as its id and the tries that are left:
/// `x+1-2.conf` is the entry `x.conf`, with one try left after two.
fn id(file: &str) -> Option<(String, Option<u32>)> {
    let stem = file.strip_suffix(".conf")?;
    let counted = stem.rsplit_once('+').and_then(|(name, count)| {
        let (left, done) = count.split_once('-').unwrap_or((count, "0"));
        done.parse::<u32>().ok()?;
        Some((name, left.parse().ok()?))
    });
    let (name, tries) = match counted {
        Some((name, left)) => (name, Some(left)),
        None => (stem, None),
    };
    Some((format!("{name}.conf").to_lowercase(), tries))
}

impl Entry {
    /// Reads the file of the name `file`. One that starts nothing is no entry.
    pub fn parse(file: &str, text: &str) -> Option<Entry> {
        let (id, tries) = id(file)?;
        let program = settings(text).find(|(key, _)| matches!(*key, "linux" | "efi" | "uki"))?;
        let all = |key| {
            let settings = settings(text).filter(move |(name, _)| *name == key);
            settings.map(|(_, value)| value)
        };
        Some(Entry {
            id,
            tries,
            program: program.1.to_string(),
            initrds: all("initrd").map(String::from).collect(),
            options: all("options").collect::<Vec<_>>().join(" "),
        })
    }

    /// The files that Epitaph's loader would read for the entry on `arch`, and
    /// the command line that it would pass. `has_kernel` tells whether the EFI
    /// program at a path has Epitaph's kernel in it. Fails for an entry of
    /// another system, which this kernel cannot start.
    pub fn kernel(
        &self,
        arch: &str,
        has_kernel: impl FnOnce(&str) -> bool,
    ) -> Result<Kernel, String> {
        let own = || self.options.split(' ').take_while(|&word| word != "--");
        let path = |key: &str| {
            own()
                .filter_map(|word| word.strip_prefix(key)?.strip_prefix('='))
                .last()
                .map(|path| path.replace('\\', "/"))
        };
        let program = self.program.replace('\\', "/");
        // The kernel of the NixOS to return to is in the same directory.
        let is_loader = {
            let program = program.to_lowercase();
            program.starts_with("/efi/epitaph/") && program.ends_with(".efi")
        };
        let (kernel, default) = match path("epitaph.kernel") {
            Some(kernel) => (kernel, true),
            None if is_loader => (format!("/EFI/epitaph/kernel-{arch}.elf"), true),
            None if has_kernel(&program) => (program, false),
            None => {
                return Err(format!(
                    "The default boot entry {} does not start Epitaph, and only the firmware can \
                     start another system. Use systemctl reboot.",
                    self.id
                ));
            }
        };
        let (initramfs, needs_initramfs) = match (path("epitaph.initramfs"), &self.initrds[..]) {
            (Some(path), _) => (path, true),
            (None, [path]) => (path.replace('\\', "/"), true),
            (None, []) if default => (format!("/EFI/epitaph/initramfs-{arch}.cpio"), false),
            (None, _) => {
                return Err(format!(
                    "The boot entry {} does not name one initrd, and only the firmware can start \
                     it. Use systemctl reboot.",
                    self.id
                ));
            }
        };
        let mut words: Vec<&str> = self.options.split(' ').collect();
        words.insert(own().count(), MARK);
        Ok(Kernel {
            kernel,
            initramfs,
            needs_initramfs,
            command_line: words.join(" "),
        })
    }
}

impl Kernel {
    /// The system that the kernel is to start, if the entry names one.
    pub fn system(&self) -> Option<&str> {
        system(&self.command_line)
    }
}

/// The words on a command line that are for the kernel.
fn words(command_line: &str) -> impl Iterator<Item = &str> {
    let words = command_line.split_whitespace();
    words.take_while(|&word| word != "--")
}

/// The system that a kernel with this command line starts, if that names one: by
/// itself, or as NixOS does by its `init`.
pub fn system(command_line: &str) -> Option<&str> {
    let value = |key| {
        words(command_line)
            .filter_map(|word| word.strip_prefix(key))
            .last()
    };
    value("epitaph.system=").or_else(|| value("init=")?.strip_suffix("/init"))
}

/// Whether another kernel started the one with this command line.
pub fn is_from_a_kernel(command_line: &str) -> bool {
    words(command_line).any(|word| word == MARK)
}

/// What the command line `next` sets in another way than `running`, but for the
/// names of a generation and its files.
pub fn other_settings(running: &str, next: &str) -> Option<String> {
    let is_set = |word: &&str| *word != MARK && !NAMES.iter().any(|name| word.starts_with(name));
    let [running, next] =
        [running, next].map(|line| words(line).filter(is_set).collect::<Vec<_>>());
    if running == next {
        return None;
    }
    let only = |these: &[&str], others: &[&str]| {
        let only = these.iter().copied().filter(|word| !others.contains(word));
        only.collect::<Vec<_>>().join(" ")
    };
    Some(match (only(&next, &running), only(&running, &next)) {
        (new, gone) if new.is_empty() && gone.is_empty() => "the same in another order".into(),
        (new, gone) if gone.is_empty() => new,
        (new, gone) if new.is_empty() => format!("no {gone}"),
        (new, gone) => format!("{new} in place of {gone}"),
    })
}

/// The entry that systemd-boot starts with `config` as its `loader.conf`:
/// the preferred one if it has a try left, else the default one. Fails where
/// that depends on more than those two, as on the order of the menu.
pub fn default<'a>(config: &str, entries: &'a [Entry]) -> Result<&'a Entry, String> {
    for (key, needs_try) in [("preferred", true), ("default", false)] {
        let Some(glob) = setting(config, key) else {
            continue;
        };
        if glob.starts_with('@') {
            return Err(format!(
                "loader.conf has {key} {glob}, which only systemd-boot can tell the entry of."
            ));
        }
        let glob = glob.to_lowercase();
        let mut matching = entries
            .iter()
            .filter(|entry| !needs_try || entry.tries != Some(0))
            .filter(|entry| pattern::matches(&glob, &entry.id));
        match (matching.next(), matching.next()) {
            (Some(entry), None) => return Ok(entry),
            (Some(_), Some(_)) => {
                return Err(format!(
                    "Several boot entries match {key} {glob} in loader.conf, refusing to guess."
                ));
            }
            (None, _) => {}
        }
    }
    Err("loader.conf names no boot entry that is there, refusing to guess.".to_string())
}

/// The entry that `config` prefers and that systemd-boot passes over, as it has
/// no try left.
pub fn spent<'a>(config: &str, entries: &'a [Entry]) -> Option<&'a Entry> {
    let glob = setting(config, "preferred")?.to_lowercase();
    entries
        .iter()
        .find(|entry| entry.tries == Some(0) && pattern::matches(&glob, &entry.id))
}
