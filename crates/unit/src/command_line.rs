//! What the kernel's command line asks of the service manager, beyond the
//! settings of the manager itself: the unit to boot to, and the units that
//! `systemd-debug-generator` and `systemd-run-generator` write.

use crate::generate::Generated;
use crate::name::{escape_path, Name};

/// The words of the line as systemd takes them: quotes hold spaces and go,
/// backslashes stay. What is meant for the initrd alone is left out.
pub fn words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut characters = line.chars();
    while let Some(character) = characters.next() {
        match (character, quote) {
            ('\\', _) => {
                let word = word.get_or_insert_default();
                word.push(character);
                word.extend(characters.next());
            }
            (_, Some(open)) if character == open => quote = None,
            ('"' | '\'', None) => {
                word.get_or_insert_default();
                quote = Some(character);
            }
            (_, None) if character.is_ascii_whitespace() => words.extend(word.take()),
            _ => word.get_or_insert_default().push(character),
        }
    }
    words.extend(word);
    words.retain(|word| !word.starts_with("rd."));
    words
}

/// The target that a word of SysV's runlevels stands for.
fn runlevel(word: &str) -> Option<&'static str> {
    Some(match word {
        "emergency" | "-b" => "emergency.target",
        "rescue" | "single" | "-s" | "s" | "S" | "1" => "rescue.target",
        "2" | "3" | "4" => "multi-user.target",
        "5" => "graphical.target",
        _ => return None,
    })
}

/// The unit the line says to boot to. The last `systemd.unit=` or word of a
/// runlevel counts.
pub fn default_unit(line: &str) -> Option<Name> {
    let words = words(line);
    words
        .iter()
        .rev()
        .find_map(|word| match word.split_once('=') {
            Some(("systemd.unit", name)) => Name::parse(name),
            Some(_) => None,
            None => runlevel(word).map(Name::new),
        })
}

/// The files the line asks for, relative to `generator.early` and to
/// `generator`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Written {
    pub early: Vec<Generated>,
    pub normal: Vec<Generated>,
    pub problems: Vec<String>,
}

/// The name of a unit as a person writes it: a path stands for its mount or
/// device, and a name without a type for a service.
fn unit_name(text: &str) -> Option<Name> {
    if text.is_empty() {
        return None;
    }
    if let Some(name) = Name::parse(text) {
        return Some(name);
    }
    if text.starts_with('/') {
        let device = text.starts_with("/dev/") || text.starts_with("/sys/");
        let suffix = if device { "device" } else { "mount" };
        return Name::parse(&format!("{}.{suffix}", escape_path(text)?));
    }
    let mut name = String::new();
    for character in text.chars() {
        match character {
            '/' => name.push('-'),
            _ if character.is_ascii_alphanumeric() || ":-_.\\@".contains(character) => {
                name.push(character)
            }
            _ => {
                let mut bytes = [0; 4];
                for byte in character.encode_utf8(&mut bytes).bytes() {
                    name.push_str(&format!("\\x{byte:02x}"));
                }
            }
        }
    }
    Name::parse(&name).or_else(|| Name::parse(&format!("{name}.service")))
}

/// Where systemd has its own units, which the links of its generators name.
const UNITS: &str = "/usr/lib/systemd/system";

fn wants(target: &str, name: &str) -> Generated {
    Generated::Link {
        path: format!("{target}.wants/{name}"),
        target: format!("{UNITS}/{name}"),
    }
}

/// What `fstab=` and `systemd.swap=` leave of an fstab, and what is wrong with
/// them.
pub fn fstab(line: &str, text: &str) -> (String, Vec<String>) {
    let (mut mounts, mut swap) = (true, true);
    let mut problems = Vec::new();
    for word in words(line) {
        let (key, value) = word.split_once('=').unwrap_or((&word, "yes"));
        let switch = match key {
            "fstab" => &mut mounts,
            "systemd.swap" => &mut swap,
            _ => continue,
        };
        match crate::value::boolean(value) {
            Some(on) => *switch = on,
            None => problems.push(format!("{word}: not a boolean")),
        }
    }
    let is_left = |entry: &&str| {
        let is_swap = entry.split_whitespace().nth(2) == Some("swap");
        mounts && (swap || !is_swap)
    };
    let left: Vec<&str> = text.lines().filter(is_left).collect();
    (left.join("\n"), problems)
}

/// `systemd.mask=`, `systemd.wants=` and `systemd.debug_shell`.
pub fn debug(line: &str) -> Written {
    let mut written = Written::default();
    let mut wanted = Vec::new();
    let mut shell = false;
    let (mut tty, mut default_tty) = (None, None);
    for word in words(line) {
        let (key, value) = match word.split_once('=') {
            Some((key, value)) => (key, Some(value)),
            None => (word.as_str(), None),
        };
        match (key, key.replace('-', "_").as_str()) {
            ("systemd.mask" | "systemd.wants", _) => {
                let Some(name) = value.and_then(unit_name) else {
                    written.problems.push(format!("{word}: not a unit name"));
                    continue;
                };
                if key == "systemd.wants" {
                    wanted.push(name);
                } else {
                    written.early.push(Generated::Link {
                        path: name.to_string(),
                        target: "/dev/null".to_string(),
                    });
                }
            }
            (_, "systemd.debug_shell") => match value.map(crate::value::boolean) {
                None => shell = true,
                Some(Some(on)) => shell = on,
                Some(None) => {
                    shell = true;
                    tty = value.map(without_dev);
                }
            },
            (_, "systemd.default_debug_tty") => default_tty = value.map(without_dev),
            _ => {}
        }
    }
    if shell {
        wanted.push(Name::new("debug-shell.service"));
        let tty = tty.or(default_tty).filter(|tty| tty != "tty9");
        if let Some(tty) = tty {
            written.early.push(Generated::File {
                path: "debug-shell.service.d/50-tty.conf".to_string(),
                text: format!(
                    "# Automatically generated by systemd-debug-generator\n\n\
                     [Unit]\n\
                     Description=Early root shell on /dev/{tty} FOR DEBUGGING ONLY\n\
                     ConditionPathExists=\n\n\
                     [Service]\n\
                     TTYPath=/dev/{tty}\n"
                ),
            });
        }
    }
    let target = default_unit(line).unwrap_or_else(|| Name::new("default.target"));
    let links = wanted.iter();
    written
        .early
        .extend(links.map(|name| wants(target.as_str(), name.as_str())));
    written
}

fn without_dev(path: &str) -> String {
    path.strip_prefix("/dev/").unwrap_or(path).to_string()
}

/// `systemd.run=`: the commands become a service that the boot is for, and
/// that ends the system.
pub fn run(line: &str) -> Written {
    let mut written = Written::default();
    let mut commands = Vec::new();
    let (mut success, mut failure) = (None, None);
    for word in words(line) {
        let Some((key, value)) = word.split_once('=') else {
            continue;
        };
        match (key, key.replace('-', "_").as_str()) {
            ("systemd.run", _) => commands.push(value.to_string()),
            (_, "systemd.run_success_action") => success = Some(value.to_string()),
            (_, "systemd.run_failure_action") => failure = Some(value.to_string()),
            _ => {}
        }
    }
    if commands.is_empty() && success.is_none() {
        return written;
    }
    let header = "# Automatically generated by systemd-run-generator\n\n";
    let description = "[Unit]\n\
         Description=Command from Kernel Command Line\n\
         Documentation=man:systemd-run-generator(8)\n\
         SourcePath=/proc/cmdline\n";
    let mut service = format!("{header}{description}");
    for (setting, action) in [("SuccessAction", success), ("FailureAction", failure)] {
        let action = action.unwrap_or_else(|| "exit".to_string());
        if action != "none" {
            service.push_str(&format!("{setting}={action}\n"));
        }
    }
    service.push_str("\n[Service]\nType=oneshot\nStandardOutput=journal+console\n");
    for command in commands {
        service.push_str(&format!("ExecStart={}\n", command.replace('%', "%%")));
    }
    written.normal = vec![
        Generated::File {
            path: "kernel-command-line.service".to_string(),
            text: service,
        },
        Generated::File {
            path: "kernel-command-line.target".to_string(),
            text: format!(
                "{header}{description}\
                 Requires=kernel-command-line.service\n\
                 After=kernel-command-line.service\n"
            ),
        },
        Generated::Link {
            path: "default.target".to_string(),
            target: "kernel-command-line.target".to_string(),
        },
    ];
    written
}
