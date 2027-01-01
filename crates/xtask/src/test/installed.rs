//! A machine that Epitaph is installed on beside NixOS, from the switch that
//! installs it to the boots that fail: one disk and one set of firmware
//! variables through all boots, each of which the boot loader chooses. A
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
use super::console::Console;
use super::crash::tail;
use super::report::Raw;
use crate::commands::{
    drive_args, prepare_firmware_vars, qemu_command, scaled, Drive, HEADLESS, RNG_ARGS,
};
use crate::disk;
use crate::installed::{disk_path, removable, systemd_boot_path};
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
/// How long NixOS takes from the reset until it answers, with the firmware.
const NIXOS: Duration = Duration::from_secs(60);
/// How long a switch may keep sshd from answering. dhcpcd of NixOS alone waits
/// up to two seconds and then checks for several whether its address is free.
const SILENCE: Duration = Duration::from_secs(20);

/// The step whose boot stops at the menu of surtr. The selected entry, which
/// starts by itself, is the first there, and it is Epitaph's. The next one has
/// all generations of NixOS and starts the newest.
const MENU: &str = "menu";
const MENU_ENTRY: &str = "(epitaph 1.2.3)";
const NEWEST_NIXOS: &[u8] = b"j\r";

/// How long after a hang the machine resets at the latest: the watchdog of the
/// generation `strict`, and what the kernel grants after it.
const WATCHDOG: Duration = Duration::from_secs(30 + 30);
/// How long the host may still hear of a machine whose kernel hangs.
const ECHO: Duration = Duration::from_secs(2);

/// How a boot is to end.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// In a shutdown, after the step of this name.
    Shutdown(&'static str),
    /// In a shutdown, after the step of this name. The kernel of the step
    /// before it started this one's without a reset.
    Jump(&'static str),
    /// In a crash, after the step of this name.
    Crash(&'static str),
    /// In a hang after the step of this name, of what the second names, which
    /// the watchdog ends.
    Hang(&'static str, Hung),
    /// Before any step, in a way that the first names. The console shows the
    /// second then. The third bounds the time from the start of the kernel to
    /// the reset, in seconds.
    Failure(&'static str, &'static str, u32),
}

/// What hangs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hung {
    /// PID 1 alone.
    Manager,
    /// Every CPU, with interrupts masked.
    Kernel,
}

impl Hung {
    fn as_str(self) -> &'static str {
        match self {
            Hung::Manager => "PID 1",
            Hung::Kernel => "the kernel",
        }
    }
}

/// What happens to the machine after the installation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Life {
    /// Its boots of Epitaph are confirmed, and it stays there when one crashes
    /// or loses sshd after that.
    Confirmed,
    /// After a boot of Epitaph that was confirmed come some that end at once,
    /// and each has to lead back to NixOS.
    Failed,
    /// Its first boots of Epitaph come up in part only, and each has to lead
    /// back to NixOS.
    Stuck,
    /// Its configuration leaves Epitaph and comes back, and gets another
    /// release.
    Leave,
    /// It hangs after its boots were confirmed, and has to return to NixOS.
    Hang,
    /// Other kernels start under its services, and the boot of the last one
    /// is never confirmed.
    Onward,
    /// It leaves Linux, and returns from a generation that fails to the one
    /// before, until Epitaph runs beside NixOS again.
    Alone,
}

impl Life {
    pub(crate) const ALL: [Life; 7] = [
        Life::Confirmed,
        Life::Failed,
        Life::Stuck,
        Life::Leave,
        Life::Hang,
        Life::Onward,
        Life::Alone,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Life::Confirmed => "nixos-installed-confirmed",
            Life::Failed => "nixos-installed-failed",
            Life::Stuck => "nixos-installed-stuck",
            Life::Leave => "nixos-installed-leave",
            Life::Hang => "nixos-installed-hang",
            Life::Onward => "nixos-installed-onward",
            Life::Alone => "nixos-installed-alone",
        }
    }

    /// The step after the installation.
    fn first(self) -> &'static str {
        match self {
            Life::Confirmed => "first",
            Life::Failed => "good",
            Life::Stuck => "waits",
            Life::Leave => "leave",
            Life::Hang => "strict",
            Life::Onward => "onward",
            Life::Alone => "enter",
        }
    }

    /// Whether the firmware starts systemd-boot and not surtr, as on a machine
    /// that has no other boot loader than that of NixOS.
    fn has_systemd_boot(self) -> bool {
        matches!(self, Life::Failed | Life::Stuck | Life::Hang | Life::Alone)
    }

    /// The boots in order. Only the boot loader and the state of the machine say
    /// which system each one starts; the steps check it.
    fn boots(self) -> &'static [End] {
        match self {
            Life::Confirmed => &[
                End::Shutdown("install"),
                End::Shutdown("first"),
                End::Crash("second"),
                End::Shutdown("crashed"),
                End::Shutdown("deaf"),
                // The kernel of `unheard` starts that of `jumped`.
                End::Jump("jumped"),
                End::Shutdown(MENU),
                End::Shutdown("written"),
            ],
            Life::Failed => &[
                End::Shutdown("install"),
                End::Shutdown("good"),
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
                End::Shutdown("stays"),
            ],
            Life::Stuck => &[
                End::Shutdown("install"),
                End::Failure("a target that never comes", "epitaph-root: mounted", 30),
                End::Shutdown("waits"),
                // What systemd says before that may be lost, as sulogin first
                // throws away what a serial line has not sent yet.
                End::Failure("a mount that fails", "the root account is locked", 40),
                End::Shutdown("unmounted"),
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
            Life::Hang => &[
                End::Shutdown("install"),
                End::Shutdown("strict"),
                End::Hang("frozen", Hung::Manager),
                End::Shutdown("thawed"),
                End::Hang("locked", Hung::Kernel),
                End::Shutdown("unlocked"),
            ],
            Life::Onward => &[
                End::Shutdown("install"),
                End::Crash("onward"),
                End::Shutdown("again"),
                End::Shutdown("last"),
                End::Failure("a check that never passes", "epitaph-root: mounted", 60),
                End::Shutdown("rejected"),
            ],
            Life::Alone => &[
                End::Shutdown("install"),
                End::Shutdown("enter"),
                End::Crash("lone"),
                End::Shutdown("swaps"),
                End::Failure("a check that never passes", "epitaph-root: mounted", 30),
                End::Shutdown("spared"),
                End::Shutdown("beside"),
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
    if life.has_systemd_boot() {
        let program = systemd_boot_path(boot.target);
        disk::replace_on_esp(&image, &program, &removable(boot.target))?;
    }
    let vars = prepare_firmware_vars(boot.target, work_dir)?;
    // How long the machine was away already, and since when.
    let mut away: Option<(String, Duration)> = None;
    for &end in life.boots() {
        let start = Instant::now();
        let name = match end {
            End::Shutdown(name)
            | End::Jump(name)
            | End::Crash(name)
            | End::Hang(name, _)
            | End::Failure(name, ..) => name,
        };
        let done = match end {
            End::Hang(..) => format!("installed: {name} hangs"),
            _ => format!("installed: {name} passed"),
        };
        let _ = writeln!(output, "== {name}");
        let ran = until_reset(boot, &image, &vars, name, &done, output)
            .map_err(|err| format!("{name}: {err}"))?;
        let (mut console, answers) = (ran.console, ran.answers);
        let took = start.elapsed();
        let passed = match end {
            End::Shutdown(_) | End::Jump(_) | End::Crash(_) => console.has(&done),
            End::Hang(..) => {
                console.has(&done)
                    && console.has("Epitaph resets, as PID 1 no longer says that it runs")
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
            away = Some((format!("the start of {name}"), took));
        } else if let End::Hang(_, hung) = end {
            let since = ran.done.unwrap_or_default();
            let gone = ran.took.saturating_sub(since);
            let heard = answers.last.unwrap_or_default().saturating_sub(since);
            let _ = writeln!(
                output,
                "== {name}: the machine reset {:.1} s after {} hung, and sshd answered for {:.1} s of them",
                gone.as_secs_f32(),
                hung.as_str(),
                heard.as_secs_f32()
            );
            let limit = WATCHDOG + scaled(FIRMWARE);
            if gone > limit {
                return Err(format!(
                    "{name}: the machine reset after {gone:.1?}, and not within {limit:.0?}"
                ));
            }
            if hung == Hung::Kernel && heard > ECHO {
                return Err(format!("{name}: sshd answered while the kernel hung"));
            }
            away = Some((format!("{} hung", hung.as_str()), gone));
        } else {
            if let Some((since, gone)) = away.take() {
                let first = answers
                    .first
                    .ok_or(format!("{name}: sshd never answered"))?;
                let _ = writeln!(
                    output,
                    "== NixOS answers {:.1} s after {since}: {:.1} s to the reset and {:.1} s to boot",
                    (gone + first).as_secs_f32(),
                    gone.as_secs_f32(),
                    first.as_secs_f32()
                );
                if first > scaled(NIXOS) {
                    return Err(format!("{name}: NixOS took {first:.1?} to answer"));
                }
            }
            let silence = answers.silence.unwrap_or_default();
            // A start without the firmware takes no longer than one with it.
            let limit = if matches!(end, End::Jump(_)) {
                NIXOS
            } else {
                SILENCE
            };
            if silence > scaled(limit) {
                return Err(format!("{name}: sshd was silent for {silence:.1?}"));
            }
        }
        match end {
            End::Shutdown(_) | End::Jump(_) => disk::fsck(&image),
            End::Crash(_) | End::Hang(..) | End::Failure(..) => {
                disk::recover_copy(&image, work_dir)
            }
        }
        .map_err(|err| format!("{name}: e2fsck found the disk damaged: {err}"))?;
        let _ = writeln!(output, "== {name}: {:.1} s", start.elapsed().as_secs_f32());
    }
    Ok(())
}

/// One boot of the machine.
struct Ran {
    console: Console,
    answers: Answers,
    /// From the start of the machine until its step said that it was done.
    done: Option<Duration>,
    /// From the start of the machine to its reset.
    took: Duration,
}

/// Runs the machine until it resets or turns off, either of which ends QEMU.
/// The step `name` says `done` on the console.
fn until_reset(
    boot: &Boot,
    image: &Path,
    vars: &Path,
    name: &str,
    done: &str,
    output: &mut String,
) -> Result<Ran, String> {
    let mut menu = name == MENU;
    let mut done_after = None;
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
        if done_after.is_none() && console.has(done) {
            done_after = Some(start.elapsed());
        }
        if menu && console.has(MENU_ENTRY) {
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
    let took = start.elapsed();
    let _ = session.child.kill();
    let _ = session.child.wait();
    while console.poll(&session.rx) {}
    output.push_str(&console.log());
    if let (Err(_), Some(registers)) = (&stopped, registers) {
        let _ = writeln!(output, "== the CPUs when it last was silent:\n{registers}");
    }
    let answers = probe.stop();
    stopped.map(|()| Ran {
        console,
        answers,
        done: done_after,
        took,
    })
}

/// When sshd answered during a boot, as somebody at another machine sees it.
#[derive(Default)]
struct Answers {
    /// From the start of the machine to the first answer.
    first: Option<Duration>,
    /// To the last one.
    last: Option<Duration>,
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
            while !stopped.load(Ordering::Relaxed) {
                if greets(port) {
                    let now = start.elapsed();
                    answers.first.get_or_insert(now);
                    let silence = now - answers.last.replace(now).unwrap_or(now);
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
