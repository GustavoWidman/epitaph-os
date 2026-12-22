//! A machine that Epitaph is installed on beside NixOS, from the switch that
//! installs it to the boots that fail: one disk and one set of firmware
//! variables through all boots, each of which systemd-boot chooses. A
//! service of the machine, `tests/nixos/installed.sh`, checks what started
//! and leads to the next step. After each boot the host checks the root with
//! `e2fsck`, whose journal it first replays on a copy if the boot crashed.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use super::boot::{Report, Session};
use super::catalog::{Boot, Kernel};
use super::crash::{tail, Console};
use super::report::Raw;
use crate::commands::{drive_args, prepare_firmware_vars, qemu_command, scaled, Drive, RNG_ARGS};
use crate::disk;
use crate::installed::disk_path;
use crate::net::Card;
use crate::utils::copy_file;

const BOOT_TIMEOUT: Duration = Duration::from_secs(120);
const MEMORY: &str = "2G";

/// The step whose boot stops at the menu of systemd-boot. The entries of
/// Epitaph's two generations come first there, then the newest of NixOS.
const MENU: &str = "menu";
const MENU_ENTRY: &str = "Epitaph (NixOS";
const NEWEST_NIXOS: &[u8] = b"jj\r";

/// How a boot is to end.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// In a shutdown, after the step of this name.
    Shutdown(&'static str),
    /// In a crash, after the step of this name.
    Crash(&'static str),
    /// Before any step, in a way that the first names. The console shows the
    /// second then.
    Failure(&'static str, &'static str),
}

/// The boots in order. Only systemd-boot and the state of the machine say
/// which system each one starts; the steps check it.
const BOOTS: [End; 16] = [
    End::Shutdown("install"),
    End::Shutdown("first"),
    End::Crash("second"),
    End::Shutdown("crashed"),
    End::Shutdown(MENU),
    End::Failure("an init that exits", "Epitaph init exited status=0"),
    End::Shutdown("exits"),
    End::Failure("an entry with two files", "Epitaph init exited status=0"),
    End::Shutdown("twice"),
    End::Failure("a kernel that panics", "Epitaph panic: a crash"),
    End::Shutdown("panics"),
    End::Failure("a target that never comes", "epitaph-root: mounted"),
    End::Shutdown("waits"),
    End::Shutdown("stays"),
    End::Shutdown("uncounted"),
    End::Shutdown("back"),
];

pub(super) fn run(boot: &Boot, work_dir: &Path, log: &Path) -> Report {
    let start = Instant::now();
    let mut output = String::new();
    let result = boots(boot, work_dir, &mut output);
    let _ = fs::write(log, &output);
    let interrupted = super::soak::interrupted();
    let (results, tail) = match result {
        _ if interrupted => (Vec::new(), None),
        Ok(()) => (vec![Raw::pass(boot.name(), start.elapsed())], None),
        Err(reason) => (
            vec![Raw::fail(boot.name(), Some(start.elapsed()), reason)],
            Some(tail(&output)),
        ),
    };
    Report {
        results,
        tail,
        interrupted,
    }
}

fn boots(boot: &Boot, work_dir: &Path, output: &mut String) -> Result<(), String> {
    fs::create_dir_all(work_dir)
        .map_err(|err| format!("failed to create {}: {err}", work_dir.display()))?;
    let image = work_dir.join("disk.img");
    copy_file(&disk_path(boot.target), &image)?;
    let vars = prepare_firmware_vars(boot.target, work_dir)?;
    for end in BOOTS {
        let start = Instant::now();
        let name = match end {
            End::Shutdown(name) | End::Crash(name) | End::Failure(name, _) => name,
        };
        let _ = writeln!(output, "== {name}");
        let console = until_reset(boot, &image, &vars, name == MENU, output)
            .map_err(|err| format!("{name}: {err}"))?;
        let passed = match end {
            End::Shutdown(step) | End::Crash(step) => {
                console.has(&format!("installed: {step} passed"))
            }
            End::Failure(_, cause) => console.has(cause) && !console.has("installed: "),
        };
        if !passed {
            return Err(format!("{name}: the boot did not go as it should"));
        }
        match end {
            End::Shutdown(_) => disk::fsck(&image),
            End::Crash(_) | End::Failure(..) => disk::recover_copy(&image, work_dir),
        }
        .map_err(|err| format!("{name}: e2fsck found the disk damaged: {err}"))?;
        let _ = writeln!(output, "== {name}: {:.1} s", start.elapsed().as_secs_f32());
    }
    Ok(())
}

/// Runs the machine until it resets or turns off, either of which ends QEMU.
fn until_reset(
    boot: &Boot,
    image: &Path,
    vars: &Path,
    mut menu: bool,
    output: &mut String,
) -> Result<Console, String> {
    let drive = Drive {
        id: "disk",
        image,
        faults: None,
        boots: true,
        flushes: false,
        mib_a_second: None,
    };
    let mut command = qemu_command(
        boot.machine(MEMORY),
        vars,
        &drive_args(boot.target, boot.disk, &[drive])?,
    )?;
    let card = Card {
        isolated: true,
        ..Card::default()
    };
    command.args(card.args()).args(RNG_ARGS);
    let mut session = Session::launch(command, Kernel::Epitaph)?;
    let mut console = Console::default();
    let start = Instant::now();
    let stopped = loop {
        if super::soak::interrupted() {
            break Err("interrupted".to_string());
        }
        let open = console.poll(&session.rx);
        if menu && console.text().contains(MENU_ENTRY) {
            menu = false;
            if let Err(err) = session.stdin.write_all(NEWEST_NIXOS) {
                break Err(format!("cannot type into the boot menu: {err}"));
            }
        }
        if console.has("installed-test failed:") {
            break Err("a check of the step failed".to_string());
        }
        if let Ok(Some(_)) = session.child.try_wait() {
            if !open {
                break Ok(());
            }
        } else if start.elapsed() > scaled(BOOT_TIMEOUT) {
            break Err("the machine neither reset nor turned off".to_string());
        }
    };
    let _ = session.child.kill();
    let _ = session.child.wait();
    while console.poll(&session.rx) {}
    output.push_str(&console.text());
    stopped.map(|()| console)
}
