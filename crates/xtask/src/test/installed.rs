//! A machine that gets Epitaph, from the day it runs NixOS on Linux on, or one
//! that turns Secure Boot on: one disk and one set of firmware variables through
//! all boots, each of which the boot loader chooses. A service of the machine,
//! `tests/nixos/installed.sh`, checks what started and leads to the next step.
//! After each boot the host checks the root with `e2fsck`, whose journal it first
//! replays on a copy if the boot crashed.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::io::{BufRead as _, BufReader};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::boot::{Report, Session};
use super::catalog::{Boot, Kernel};
use super::console::Console;
use super::crash::tail;
use super::report::Raw;
use crate::commands::{
    drive_args, prepare_firmware_vars, qemu_command, scaled, Drive, HEADLESS, RNG_ARGS,
};
use crate::disk;
use crate::installed::Installation;
use crate::monitor::Monitor;
use crate::net::{free_port, Card};
use crate::utils::copy_file;

const BOOT_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the console may say nothing until QEMU is asked where the CPUs are.
/// That also wakes one that QEMU 11.1 left asleep under KVM.
const QUIET: Duration = Duration::from_secs(15);
const MEMORY: &str = "2G";
/// What the firmware and the boot loader take before a kernel starts, and
/// what the machine takes to reset.
const FIRMWARE: Duration = Duration::from_secs(20);
/// How long the next system takes from the reset until it answers, with the
/// firmware.
const RETURN: Duration = Duration::from_secs(60);
/// How long sshd may keep others waiting once it has answered, also while it
/// goes on under another kernel.
const SILENCE: Duration = Duration::from_secs(20);

/// How a boot is to end.
#[derive(Clone, Copy)]
enum End {
    /// In a shutdown, after the step of this name.
    Shutdown(&'static str),
    /// In a crash, after the step of this name.
    Crash(&'static str),
    /// Before any step, in a way that the first names. The console shows the
    /// second then. The third bounds the time from the start of the kernel to
    /// the reset, in seconds.
    Failure(&'static str, &'static str, u32),
}

/// The boots in order. Only the boot loader and the state of the machine say
/// which system each one starts; the steps check it.
fn order(which: Installation) -> &'static [End] {
    match which {
        Installation::Upgrades => &UPGRADES,
        Installation::SecureBoot => &SECURE_BOOT,
    }
}

const UPGRADES: [End; 7] = [
    End::Shutdown("install"),
    // The kernel resets the machine.
    End::Failure("an init that hangs", "epitaph-root: mounted", 30),
    End::Shutdown("fallen"),
    End::Crash("settled"),
    End::Shutdown("swaps"),
    // The service manager restarts it.
    End::Failure("a check that never passes", "epitaph-root: mounted", 30),
    End::Shutdown("spared"),
];

const SECURE_BOOT: [End; 6] = [
    End::Shutdown("enroll"),
    End::Shutdown("signed"),
    End::Shutdown("other-kernel"),
    End::Shutdown("other-entry"),
    End::Shutdown("other-initramfs"),
    End::Shutdown("whole"),
];

pub(super) fn run(boot: &Boot, which: Installation, work_dir: &Path, log: &Path) -> Report {
    let start = Instant::now();
    let mut output = String::new();
    let result = boots(boot, which, work_dir, &mut output);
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

fn boots(
    boot: &Boot,
    which: Installation,
    work_dir: &Path,
    output: &mut String,
) -> Result<(), String> {
    fs::create_dir_all(work_dir)
        .map_err(|err| format!("failed to create {}: {err}", work_dir.display()))?;
    let image = work_dir.join("disk.img");
    copy_file(&which.disk_path(boot.target), &image)?;
    let vars = prepare_firmware_vars(boot.target, work_dir)?;
    // How long the machine was away already, and since when.
    let mut away: Option<(String, Duration)> = None;
    for &end in order(which) {
        let start = Instant::now();
        let name = match end {
            End::Shutdown(name) | End::Crash(name) | End::Failure(name, ..) => name,
        };
        let done = format!("installed: {name} passed");
        let _ = writeln!(output, "== {name}");
        let (mut console, answers) =
            until_reset(boot, &image, &vars, output).map_err(|err| format!("{name}: {err}"))?;
        let took = start.elapsed();
        let passed = match end {
            End::Shutdown(_) | End::Crash(_) => console.has(&done),
            End::Failure(_, cause, _) => console.has(cause) && !console.has("installed: "),
        };
        if !passed {
            return Err(format!("{name}: the boot did not go as it should"));
        }
        if let Some(silence) = answers.silence {
            let _ = writeln!(
                output,
                "== {name}: sshd answered after {:.1} s and was never silent for more than {:.1} s",
                answers.first.unwrap_or_default().as_secs_f32(),
                silence.as_secs_f32()
            );
        }
        if let End::Failure(_, _, limit) = end {
            let limit = Duration::from_secs(limit.into()) + scaled(FIRMWARE);
            if took > limit {
                return Err(format!(
                    "{name}: the machine reset after {took:.1?}, and not within {limit:.0?}"
                ));
            }
            away = Some((format!("the start of {name}"), took));
        } else {
            if let Some((since, gone)) = away.take() {
                let first = answers
                    .first
                    .ok_or(format!("{name}: sshd never answered"))?;
                let _ = writeln!(
                    output,
                    "== the machine answers {:.1} s after {since}: {:.1} s to the reset and {:.1} s to boot",
                    (gone + first).as_secs_f32(),
                    gone.as_secs_f32(),
                    first.as_secs_f32()
                );
                if first > scaled(RETURN) {
                    return Err(format!("{name}: the machine took {first:.1?} to answer"));
                }
            }
            let silence = answers.silence.unwrap_or_default();
            if silence > scaled(SILENCE) {
                return Err(format!("{name}: sshd was silent for {silence:.1?}"));
            }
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
    output: &mut String,
) -> Result<(Console, Answers), String> {
    let drive = Drive {
        id: "disk",
        image,
        faults: None,
        boots: true,
        flushes: false,
        limit: None,
    };
    let mut command = qemu_command(
        boot.machine(MEMORY),
        vars,
        &drive_args(boot.target, boot.disk, &[drive])?,
    )?;
    let port = free_port()?;
    let card = Card {
        isolated: true,
        hostfwd: Some((port, 22)),
        ..Card::default()
    };
    let monitor = Monitor::new();
    command
        .args(card.args())
        .args(RNG_ARGS)
        .args(monitor.args()?);
    let mut session = Session::launch(command, Kernel::Epitaph, &HEADLESS)?;
    let probe = Probe::start(port);
    let mut console = Console::default();
    let start = Instant::now();
    let mut heard = (console.heard(), start);
    let mut registers = None;
    let stopped = loop {
        if super::soak::interrupted() {
            break Err("interrupted".to_string());
        }
        let open = console.poll(&session.rx);
        if console.heard() != heard.0 {
            heard = (console.heard(), Instant::now());
        } else if heard.1.elapsed() > scaled(QUIET) {
            let answer = monitor.connect().and_then(|mut qmp| qmp.registers());
            registers = Some(answer.unwrap_or_else(|err| err));
            heard.1 = Instant::now();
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
    output.push_str(&console.log());
    if let (Err(_), Some(registers)) = (&stopped, registers) {
        let _ = writeln!(output, "== the CPUs when it last was silent:\n{registers}");
    }
    let answers = probe.stop();
    stopped.map(|()| (console, answers))
}

/// When sshd answered during a boot, as somebody at another machine sees it.
#[derive(Default)]
struct Answers {
    /// From the start of the machine to the first answer.
    first: Option<Duration>,
    /// The longest time between two answers.
    silence: Option<Duration>,
}

/// Asks the machine's sshd for its greeting, over and over.
struct Probe {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<Answers>,
}

impl Probe {
    /// `port` of the host leads to that of sshd.
    fn start(port: u16) -> Probe {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            let start = Instant::now();
            let mut answers = Answers::default();
            let mut last = None;
            while !stopped.load(Ordering::Relaxed) {
                if greets(port) {
                    let now = start.elapsed();
                    answers.first.get_or_insert(now);
                    let silence = now - last.replace(now).unwrap_or(now);
                    answers.silence = answers.silence.max(Some(silence));
                }
                thread::sleep(Duration::from_millis(200));
            }
            answers
        });
        Probe { stop, thread }
    }

    fn stop(self) -> Answers {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.join().unwrap_or_default()
    }
}

/// QEMU takes the connection in any case, so only sshd's words count. The
/// reply is no protocol that sshd knows, so its log says that it was heard.
fn greets(port: u16) -> bool {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let wait = Duration::from_secs(1);
    let mut greeting = String::new();
    TcpStream::connect_timeout(&address, wait)
        .and_then(|stream| {
            stream.set_read_timeout(Some(wait))?;
            BufReader::new(&stream).read_line(&mut greeting)?;
            (&stream).write_all(b"heard\r\n")
        })
        .is_ok_and(|()| greeting.starts_with("SSH-"))
}
