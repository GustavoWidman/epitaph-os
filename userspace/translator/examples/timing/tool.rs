//! What runs the programs of the other architecture, and how.
use std::fs::{self, DirBuilder, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::DirBuilderExt;
use std::process::Command;

use super::OTHER;

/// Where the translator and the emulators keep the code that they save.
const SAVED: &str = "/tmp/saved";
const BINFMT: &str = "/proc/sys/fs/binfmt_misc";

/// The code that a process finds saved by those before it.
#[derive(Clone, Copy, PartialEq)]
pub enum Saved {
    /// Nothing is saved.
    Off,
    /// Each process saves its code and finds none.
    Cold,
    /// One process has run on the same input before the first that counts.
    Warm,
}

pub struct Tool {
    pub name: &'static str,
    pub saved: Saved,
    /// Whether it is Epitaph's own, all of whose answers have to be right.
    pub own: bool,
    /// The program that takes the other's path as its first argument, or the
    /// translator to install.
    file: String,
    env: &'static [(&'static str, &'static str)],
}

const TRANSLATOR: &str = "/bin/translator";
/// The translator that keeps the order of x86 memory accesses even while a
/// program has one thread and shares no memory.
const ORDERED: &str = "/bin/translator-ordered";

/// Every way to run them that this machine has. Workloads long enough for
/// startup not to matter leave out the runs without saved code and add those
/// that keep the memory order of x86 throughout, unless the image names the
/// ones to run.
pub fn all(workloads: bool) -> Vec<Tool> {
    let own = |name, saved, file: &str| Tool {
        name,
        saved,
        own: true,
        file: file.into(),
        env: match saved {
            Saved::Off => &[],
            _ => &[("EPITAPH_TRANSLATOR_CACHE", SAVED)],
        },
    };
    let emulator = |name, saved, file: &str, env| Tool {
        name,
        saved,
        own: false,
        file: format!("/nix/profile/bin/{file}"),
        env,
    };
    let mut tools = if fs::exists(TRANSLATOR).unwrap() {
        vec![
            own("off", Saved::Off, TRANSLATOR),
            own("cold", Saved::Cold, TRANSLATOR),
            own("warm", Saved::Warm, TRANSLATOR),
            own("ordered", Saved::Warm, ORDERED),
        ]
    } else {
        vec![
            emulator("qemu", Saved::Off, &format!("qemu-{OTHER}"), &[]),
            emulator(
                "box64_off",
                Saved::Off,
                "box64",
                &[("BOX64_NOBANNER", "1"), ("BOX64_DYNACACHE", "0")],
            ),
            emulator("box64", Saved::Warm, "box64", &[("BOX64_NOBANNER", "1")]),
            emulator(
                "box64_strong1",
                Saved::Warm,
                "box64",
                &[("BOX64_NOBANNER", "1"), ("BOX64_DYNAREC_STRONGMEM", "1")],
            ),
            emulator(
                "box64_strong4",
                Saved::Warm,
                "box64",
                &[("BOX64_NOBANNER", "1"), ("BOX64_DYNAREC_STRONGMEM", "4")],
            ),
            emulator("fex", Saved::Off, "FEX", &[("FEX_ROOTFS", "/")]),
        ]
    };
    let chosen = fs::read_to_string("/bin/tools").unwrap();
    let chosen: Vec<&str> = chosen.split_whitespace().collect();
    if !chosen.is_empty() {
        tools.retain(|tool| chosen.contains(&tool.name));
        return tools;
    }
    tools.retain(|tool| {
        let ordered = matches!(tool.name, "ordered" | "box64_strong1" | "box64_strong4");
        let off = matches!(tool.name, "off" | "box64_off");
        fs::exists(&tool.file).unwrap() && if workloads { !off } else { !ordered }
    });
    tools
}

impl Tool {
    /// Has the programs of the other architecture run under it, those too
    /// that they start.
    pub fn enter(&self) {
        if self.own {
            let file = File::open(&self.file).unwrap();
            epitaph::translation::install(Some(file.as_raw_fd())).unwrap();
        } else if self.name == "qemu" {
            // The other emulators see to what their programs start.
            if !fs::exists(format!("{BINFMT}/register")).unwrap() {
                let mount = Command::new("/bin/busybox")
                    .args(["mount", "-t", "binfmt_misc", "none", BINFMT])
                    .status();
                assert!(mount.unwrap().success());
            }
            let machine = if OTHER == "x86_64" { "3e" } else { "b7" };
            let header = format!(
                r"\x7fELF\x02\x01\x01{}\x02\x00\x{machine}\x00",
                r"\x00".repeat(9)
            );
            let mask =
                r"\xff\xff\xff\xff\xff\xfe\xfe\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff";
            let rule = format!(":qemu:M::{header}:{mask}:{}:", self.file);
            fs::write(format!("{BINFMT}/register"), rule).unwrap();
        }
    }

    pub fn leave(&self) {
        if self.name == "qemu" {
            fs::write(format!("{BINFMT}/qemu"), "-1").unwrap();
        }
    }

    /// Runs `program` with the arguments that the caller adds.
    pub fn command(&self, program: &str) -> Command {
        let mut command = self.words(program).into_iter();
        let mut cmd = Command::new(command.next().unwrap());
        cmd.args(command);
        self.environment(&mut cmd);
        cmd
    }

    pub fn words(&self, program: &str) -> Vec<String> {
        match self.own {
            true => vec![program.into()],
            false => vec![self.file.clone(), program.into()],
        }
    }

    pub fn environment(&self, cmd: &mut Command) {
        cmd.env("HOME", SAVED).envs(self.env.iter().copied());
    }

    /// Forgets the code of the processes before.
    pub fn forget(&self) {
        let _ = fs::remove_dir_all(SAVED);
        DirBuilder::new().mode(0o700).create(SAVED).unwrap();
    }
}
