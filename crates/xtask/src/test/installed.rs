//! A machine that Epitaph is installed on beside NixOS, from the switch that
//! installs it to the boots that fail: one disk and one set of firmware
//! variables through all boots, each of which systemd-boot chooses. A
//! service of the machine, `tests/nixos/installed.sh`, checks what started
//! and leads to the next step. After each boot the host checks the root with
//! `e2fsck`, whose journal it first replays on a copy if the boot crashed.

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
use super::crash::{tail, Console};
use super::report::Raw;
use crate::commands::{drive_args, prepare_firmware_vars, qemu_command, scaled, Drive, RNG_ARGS};
use crate::disk;
use crate::installed::disk_path;
use crate::net::{free_port, Card};
use crate::utils::copy_file;

const BOOT_TIMEOUT: Duration = Duration::from_secs(120);
const MEMORY: &str = "2G";
/// What the firmware and the boot loader take before a kernel starts, and
/// what the machine takes to reset.
const FIRMWARE: Duration = Duration::from_secs(20);
/// How long NixOS takes from the reset until it answers, with the firmware.
const NIXOS: Duration = Duration::from_secs(60);
/// How long a switch may keep sshd from answering. dhcpcd of NixOS alone waits
/// up to two seconds and then checks for several whether its address is free.
const SILENCE: Duration = Duration::from_secs(20);

/// The step whose boot stops at the menu of systemd-boot. The newest entry of
/// NixOS is the first there, above the selected one of Epitaph. More steps up
/// than the menu has entries end there.
const MENU: &str = "menu";
const MENU_ENTRY: &str = "Epitaph (NixOS";
const NEWEST_NIXOS: &[u8] = b"kkkkkkkk\r";

/// How a boot is to end.
#[derive(Clone, Copy, PartialEq, Eq)]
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

/// What happens to the machine after the installation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Life {
    /// It stays on Epitaph, through generations that fail.
    Stay,
    /// Its configuration leaves Epitaph and comes back, and gets another
    /// release.
    Leave,
}

impl Life {
    pub(crate) const ALL: [Life; 2] = [Life::Stay, Life::Leave];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Life::Stay => "nixos-installed",
            Life::Leave => "nixos-installed-leave",
        }
    }

    /// The step after the installation.
    fn first(self) -> &'static str {
        match self {
            Life::Stay => "first",
            Life::Leave => "leave",
        }
    }

    /// The boots in order. Only systemd-boot and the state of the machine say
    /// which system each one starts; the steps check it.
    fn boots(self) -> &'static [End] {
        match self {
            Life::Stay => &[
                End::Shutdown("install"),
                End::Shutdown("first"),
                End::Crash("second"),
                End::Shutdown("crashed"),
                End::Shutdown("deaf"),
                End::Shutdown("unheard"),
                End::Shutdown(MENU),
                End::Failure("an init that exits", "Epitaph init exited status=0", 10),
                End::Shutdown("exits"),
                End::Failure(
                    "an entry with two files",
                    "Epitaph init exited status=0",
                    10,
                ),
                End::Shutdown("twice"),
                End::Failure("a kernel that panics", "Epitaph panic: a crash", 20),
                End::Shutdown("panics"),
                End::Failure("a target that never comes", "epitaph-root: mounted", 30),
                End::Shutdown("waits"),
                End::Failure("a mount that fails", "You are in emergency mode", 40),
                End::Shutdown("unmounted"),
                End::Shutdown("stays"),
                End::Shutdown("uncounted"),
                End::Shutdown("back"),
            ],
            Life::Leave => &[
                End::Shutdown("install"),
                End::Crash("leave"),
                End::Shutdown("left"),
                End::Shutdown("stayed"),
                End::Shutdown("returned"),
                End::Shutdown("newer"),
                End::Failure("a release whose init hangs", "epitaph-root: mounted", 30),
                End::Shutdown("hung"),
            ],
        }
    }
}

pub(super) fn run(boot: &Boot, life: Life, work_dir: &Path, log: &Path) -> Report {
    let start = Instant::now();
    let mut output = String::new();
    let result = boots(boot, life, work_dir, &mut output);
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

fn boots(boot: &Boot, life: Life, work_dir: &Path, output: &mut String) -> Result<(), String> {
    fs::create_dir_all(work_dir)
        .map_err(|err| format!("failed to create {}: {err}", work_dir.display()))?;
    let image = work_dir.join("disk.img");
    copy_file(&disk_path(boot.target), &image)?;
    let step = format!("{}\n", life.first());
    disk::set_etc(&image, work_dir, &[("installed-life", step.as_bytes())])?;
    let vars = prepare_firmware_vars(boot.target, work_dir)?;
    // How long the machine was away already, and why.
    let mut away: Option<(&str, Duration)> = None;
    for &end in life.boots() {
        let start = Instant::now();
        let name = match end {
            End::Shutdown(name) | End::Crash(name) | End::Failure(name, ..) => name,
        };
        let _ = writeln!(output, "== {name}");
        let (console, answers) = until_reset(boot, &image, &vars, name == MENU, output)
            .map_err(|err| format!("{name}: {err}"))?;
        let took = start.elapsed();
        let passed = match end {
            End::Shutdown(step) | End::Crash(step) => {
                console.has(&format!("installed: {step} passed"))
            }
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
            away = Some((name, took));
        } else {
            if let Some((why, gone)) = away.take() {
                let first = answers
                    .first
                    .ok_or(format!("{name}: sshd never answered"))?;
                let _ = writeln!(
                    output,
                    "== NixOS answers {:.1} s after the start of {why}: {:.1} s to the reset and {:.1} s to boot",
                    (gone + first).as_secs_f32(),
                    gone.as_secs_f32(),
                    first.as_secs_f32()
                );
                if first > scaled(NIXOS) {
                    return Err(format!("{name}: NixOS took {first:.1?} to answer"));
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
    mut menu: bool,
    output: &mut String,
) -> Result<(Console, Answers), String> {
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
    let port = free_port()?;
    let card = Card {
        isolated: true,
        hostfwd: Some((port, 22)),
        ..Card::default()
    };
    command.args(card.args()).args(RNG_ARGS);
    let mut session = Session::launch(command, Kernel::Epitaph)?;
    let probe = Probe::start(port);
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
                    let now = Instant::now();
                    answers.first.get_or_insert(now - start);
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
