//! One boot: QEMU with the serial console on stdio, its protocol records
//! parsed and its console scripts driven as output arrives.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::beside::{self, Beside};
use super::build::{
    image_path, initramfs_path, kernel_path, manager_path, other_kernel_path, paths_of, Kernels,
    PROXY_BENCH,
};
use super::catalog::{
    nfs_waits, Boot, BootKind, Image, Kernel, BPF_TEST, CONFINED_TEST, CONSOLE_TEST,
    CONTAINER_TEST, DAMAGE_TEST, DATABASES_TEST, DISKS_TEST, EVENT_LOOP_TEST, FAMILY_TEST,
    FAR_END_TEST, FILTER_TEST, FULL_STORE_TEST, GROUPS_TEST, INTERFACES_TEST, KEXEC_APART,
    KEXEC_CAIRN_TEST, KEXEC_DISKS, KEXEC_FUSE_TEST, KEXEC_NFS_TEST, KEXEC_SLOW_MIB_A_SECOND,
    KEXEC_SWAP_TEST, LAST_LINES_TEST, LOGIN_TEST, MADE_DISKS_TEST, MAIL_RESETS, MARIADB_TEST,
    MEMORY_FILES_TEST, MOMENTS_TEST, MOUNTS_TEST, NAMESPACES_TEST, NETWORKS_TEST, NETWORK_TEST,
    NFS_CARRIED_TEST, NFS_SERVES_TEST, NFS_SILENT_TEST, NFS_WATCHED_TEST, NO_SCREEN, OPENED_TEST,
    OVERLAYS_TEST, PAUSE_TEST, PIDFDS_TEST, PIDS_TEST, PIPELINE_TEST, PROGRAM_TEST, QUEUES_TEST,
    RESTART_TEST, RINGS_TEST, SCREEN_PANIC, SECRETS_TEST, SHUTDOWN_TEST, SOCKETS_TEST,
    SWAP_DISK_MIB, SWAP_FAILED_READS, SWAP_FAILED_WRITES, SWAP_FAULTY_MIB, SWAP_SLOW_MIB,
    SWAP_SLOW_MIB_A_SECOND, TAILNET_TEST, TIMERS_TEST, UNITS_TEST, VOLUME_TEST, WIREGUARD_TEST,
    XFSTESTS_DISKS,
};
use super::console::Console;
use super::expect::{Script, Step};
use super::far_end::{self, FarEnd, Serve};
use super::flood;
use super::hang;
use super::host_console::{self, HostConsole, LAST_WORDS_TEST};
use super::memory;
use super::net::Host;
use super::protocol::{self, End, Suite};
use super::report::{Raw, Status};
use super::secrets::{self, Search};
use super::stacks;
use super::touched;
use super::usb;
use crate::commands::{
    behind_bridges, boot_disk_args, drive_args, firmware_args, linux_command, null_drive_args,
    prepare_firmware_vars, prepare_runtime_image, qemu_command, run_exception_test, scaled,
    spawn_stderr_reader, spawn_stdout_reader, DiskDevice, Drive, Limit, QemuOutput, DEFAULT_MEMORY,
    HEADLESS, HOST_CONSOLE, RNG_ARGS,
};
use crate::disk::{
    self, spare_faults_path, spare_image_path, RootFs, ROOT_LABEL, ROOT_PARTUUID, ROOT_UUID,
};
use crate::elf::loadable_kernel;
use crate::gdbstub::GdbSocket;
use crate::image::set_kernel_options;
use crate::monitor::Monitor;
use crate::names::Names;
use crate::net::{tap_args, Cable, Card, Model};
use crate::platform::{Accel, Board};
use crate::stop::{describe_stop, Description, STOPPED};
use crate::utils::{copy_file, path_as_str, sync, workspace_root};

/// How long a machine may take to finish printing after a fatal line, and to
/// list its tasks.
const GRACE: Duration = Duration::from_secs(3);
/// How much later than the machine printed it xtask may see a line, for lack of
/// a CPU. Between two lines it then sees less time than passed.
const SEEN_LATE: Duration = Duration::from_millis(250);
const TAIL_LINES: usize = 15;
/// What the stack that a CPU of Epitaph serves interrupts on, of 64 KiB, has
/// left at the end of a boot.
const SPARE_INTERRUPT_STACK: usize = 16 << 10;
/// The same of the stack, of 20 KiB, of a thread that starts the next kernel.
/// How much of it an optimized kernel takes differs with what the compiler
/// inlines.
const SPARE_LEAVING_STACK: usize = 8 << 10;

/// Console lines after which the boot cannot go on. A user process the
/// kernel kills is not one: tests kill their own children on purpose, and
/// PID 1 dying prints `Epitaph init exited`.
const FATAL: &[(Kernel, &str)] = &[
    (Kernel::Epitaph, "Epitaph panic:"),
    (Kernel::Epitaph, "Epitaph boot failed:"),
    (Kernel::Epitaph, "Epitaph exception kind="),
    (Kernel::Epitaph, "Epitaph init failed:"),
    (Kernel::Epitaph, "Epitaph init exited"),
    (Kernel::Linux, "Kernel panic - not syncing"),
    (Kernel::Linux, LINUX_LOST_TIMER),
];

/// What Linux prints about a CPU whose timer interrupt never came. Linux
/// arms the timer for nothing later than the event it still waits for, so
/// all that sleeps on the CPU sleeps for good. This befalls one Linux boot
/// in some hundreds on an emulated x86_64 and says nothing about what the
/// boot tests.
const LINUX_LOST_TIMER: &str = "Possible timer handling issue on cpu=";

/// Has the first CPU find an uncorrected error at the address 0x1234000, in
/// bank 2.
const MACHINE_CHECK: &str = r#"{"execute":"human-monitor-command","arguments":{"command-line":"mce 0 2 0xbe00000000000005 5 0x1234000 0x8c"}}"#;

pub(crate) struct Report {
    pub(crate) results: Vec<Raw>,
    /// The end of the log, when the boot failed.
    pub(crate) tail: Option<String>,
    /// Stopped early because the host asked to interrupt the run.
    pub(crate) interrupted: bool,
}

/// Boots once, and once more if Linux failed for a timer interrupt it lost.
pub(crate) fn run(boot: &Boot, work_dir: &Path, log: &Path) -> Report {
    let report = run_once(boot, work_dir, log);
    if report.interrupted {
        return report;
    }
    let failed = report.results.iter().any(|raw| raw.status == Status::Fail);
    let lost_timer = || {
        fs::read(log)
            .is_ok_and(|output| String::from_utf8_lossy(&output).contains(LINUX_LOST_TIMER))
    };
    if !failed || !lost_timer() {
        return report;
    }
    let kept = log.with_extension("lost-timer.log");
    println!(
        "Linux lost a timer interrupt in {}, which starts over; see {}",
        boot.id(),
        kept.display()
    );
    let _ = fs::rename(log, kept);
    let _ = fs::remove_dir_all(work_dir);
    run_once(boot, work_dir, log)
}

fn run_once(boot: &Boot, work_dir: &Path, log: &Path) -> Report {
    let start = Instant::now();
    let (result, output) = match boot.kind {
        BootKind::Exception(kind) => run_exception_test(
            boot.machine(DEFAULT_MEMORY),
            kind,
            &image_path(boot.target, boot.kind),
            &kernel_path(boot.target, boot.kind),
            work_dir,
        ),
        BootKind::Image(Image::Firmware) if boot.variant.firmware_vars.is_none() => {
            return run_with_firmware(boot, work_dir, log);
        }
        BootKind::Image(Image::Default) if boot.console().panic => {
            let mut ordinary = boot.clone();
            ordinary.expected.retain(|name| name != SCREEN_PANIC);
            let mut report = if ordinary.scripts.is_empty() {
                Report {
                    results: Vec::new(),
                    tail: None,
                    interrupted: false,
                }
            } else {
                run_once(&ordinary, work_dir, log)
            };
            if report.interrupted {
                return report;
            }
            let mut screen = boot.clone();
            screen.variant.options = Some("console=tty0 TERM=linux".into());
            let mut output = String::new();
            let result = Session::start(&screen, work_dir).and_then(|mut machine| {
                let result = super::vt::panic(
                    &machine.monitor,
                    work_dir,
                    &mut output,
                    boot.target == crate::platform::Target::Aarch64,
                );
                let _ = machine.child.kill();
                let _ = machine.child.wait();
                result
            });
            if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(log) {
                let _ = file.write_all(output.as_bytes());
            }
            let name = SCREEN_PANIC.to_string();
            report.results.push(match result {
                Ok(()) => Raw::pass(name, start.elapsed()),
                Err(why) => Raw::fail(name, Some(start.elapsed()), why),
            });
            return report;
        }
        BootKind::Image(Image::Kexec) if boot.variant.alone.is_some() => {
            return run_kexec_alone(boot, work_dir, log);
        }
        BootKind::Image(_)
            if boot
                .variant
                .alone
                .is_some_and(|name| MAIL_RESETS.contains(&name)) =>
        {
            return super::crash::reset(boot, work_dir, log);
        }
        BootKind::Image(_) if boot.has_other_beside() && boot.variant.cable.is_none() => {
            return beside::run(boot, work_dir, log);
        }
        BootKind::Image(_) => {
            let mut report = match Session::start(boot, work_dir) {
                Ok(session) => session.run(boot, work_dir, log),
                Err(reason) => Report {
                    results: vec![Raw::fail(boot.name(), None, reason)],
                    tail: None,
                    interrupted: false,
                },
            };
            if !report.interrupted && boot.disk_path().is_some() {
                report.results.extend(check_disk(boot, work_dir));
            }
            return report;
        }
        BootKind::Crash(crash) => return super::crash::run(boot, crash, work_dir, log),
        BootKind::Replay(crash) => return super::replay::run(boot, crash, work_dir, log),
        BootKind::Installed(life) => return super::installed::run(boot, life, work_dir, log),
    };
    let _ = fs::write(log, &output);
    let elapsed = start.elapsed();
    match result {
        Ok(()) => Report {
            results: vec![Raw::pass(boot.name(), elapsed)],
            tail: None,
            interrupted: false,
        },
        Err(reason) => Report {
            results: vec![Raw::fail(boot.name(), Some(elapsed), reason)],
            tail: Some(tail(&output)),
            interrupted: false,
        },
    }
}

/// Runs the one test of the kexec boot that the machine is for.
fn run_kexec_alone(boot: &Boot, work_dir: &Path, log: &Path) -> Report {
    type Run = fn(&Boot, &Path, &Path) -> Result<(), String>;
    let runs: [(&str, Run); KEXEC_APART.len()] = [
        (DAMAGE_TEST, run_damaged),
        (PROGRAM_TEST, run_program),
        (FAMILY_TEST, run_family),
        (DISKS_TEST, run_disks_again),
        (PIPELINE_TEST, run_pipeline),
        (EVENT_LOOP_TEST, run_event_loop),
        (QUEUES_TEST, run_queues),
        (RINGS_TEST, run_rings),
        (TIMERS_TEST, run_timers),
        (PIDFDS_TEST, run_pidfds),
        (SOCKETS_TEST, run_sockets),
        (MEMORY_FILES_TEST, run_memory_files),
        (MOUNTS_TEST, run_mounts),
        (NETWORK_TEST, run_network),
        (OPENED_TEST, run_opened),
        (KEXEC_CAIRN_TEST, run_opened),
        (VOLUME_TEST, run_volume),
        (KEXEC_SWAP_TEST, run_swap),
        (LOGIN_TEST, run_login),
        (MADE_DISKS_TEST, run_made_disks),
        (PAUSE_TEST, run_pause),
        (GROUPS_TEST, run_groups),
        (PIDS_TEST, run_pids),
        (NETWORKS_TEST, run_networks),
        (WIREGUARD_TEST, run_wireguard),
        (KEXEC_NFS_TEST, run_nfs),
        (NFS_WATCHED_TEST, run_nfs_watched),
        (NFS_CARRIED_TEST, run_nfs_carried),
        (NFS_SILENT_TEST, run_nfs_silent),
        (NFS_SERVES_TEST, run_nfs_serves),
        (INTERFACES_TEST, run_interfaces),
        (FAR_END_TEST, run_far_end),
        (FILTER_TEST, run_filter),
        (BPF_TEST, run_bpf),
        (CONFINED_TEST, run_confined),
        (NAMESPACES_TEST, run_namespaces),
        (OVERLAYS_TEST, run_overlays),
        (KEXEC_FUSE_TEST, run_fuse),
        (CONTAINER_TEST, run_container),
        (TAILNET_TEST, run_tailnet),
        (DATABASES_TEST, run_databases),
        (MARIADB_TEST, run_mariadb),
        (UNITS_TEST, run_units),
        (MOMENTS_TEST, run_moments),
        (SECRETS_TEST, run_secrets),
    ];
    let run = runs
        .iter()
        .find(|(test, _)| Some(*test) == boot.variant.alone);
    let (test, run) = run.expect("a kexec boot is for a test that nobody knows");
    // The first process of the machine is the test, and asks for no other.
    let mut machine = boot.clone();
    machine.expected.clear();
    machine.only.clear();
    let start = Instant::now();
    let result = run(&machine, work_dir, log);
    let text = fs::read(log).map(|text| String::from_utf8_lossy(&text).into_owned());
    let result = result.and_then(|()| {
        let text = text
            .as_ref()
            .map_err(|err| format!("failed to read {}: {err}", log.display()))?;
        starts_every_cpu(text)?;
        spares_leaving_stacks(text)
    });
    let failed = result.is_err();
    let name = test.to_string();
    Report {
        results: vec![match result {
            Ok(()) => Raw::pass(name, start.elapsed()),
            Err(why) => Raw::fail(name, Some(start.elapsed()), why),
        }],
        tail: text.ok().filter(|_| failed).map(|text| tail(&text)),
        interrupted: false,
    }
}

/// Has the first process go on under one kernel after another. It looks
/// itself whether it has all that it had, and says so in the end.
fn run_program(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: the program went on under 10 kernels";
    let mut boot = boot.clone();
    // It fills all memory, and some hosts take long to find a page that the
    // machine uses for the first time.
    boot.variant.memory = Some("1G");
    if boot.target == crate::platform::Target::X86_64 {
        boot.variant.board = Some(Board::HighMemory);
    }
    // If it fails, the machine is off at once.
    let options = "init=/libexec/goes_on panic=1";
    run_until(&boot, options, DONE, work_dir, log).map(drop)
}

/// The same with many processes and threads.
fn run_family(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: a family went on under 6 kernels";
    let options = "init=/libexec/family panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// The same with programs that have pipes and the like between them.
fn run_pipeline(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: pipes went on under 6 kernels";
    let options = "init=/libexec/pipeline panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// The same with programs that wait at epolls.
fn run_event_loop(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: epolls went on under 6 kernels";
    let options = "init=/libexec/event_loop panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// The same with programs that serve connections with queues of Epitaph's own.
fn run_queues(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: queues went on under 6 kernels";
    let options = "init=/libexec/queue_stays panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// The same with programs that have rings of `io_uring`.
fn run_rings(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: rings went on under 6 kernels";
    let options = "init=/libexec/rings_stay panic=1";
    run_until(boot, options, DONE, work_dir, log)?;
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// The same with timers of `timer_create`.
fn run_timers(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: timers went on under 4 kernels";
    let options = "init=/libexec/timers panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// The same with pidfds.
fn run_pidfds(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: pidfds went on under 4 kernels";
    let options = "init=/libexec/pidfds panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// The same with UNIX sockets.
fn run_sockets(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: sockets went on under 6 kernels";
    let options = "init=/libexec/sockets panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// Changes the disks of a machine while it runs, whose kernels go on with them
/// one after another, and checks what they leave there.
fn run_disks_again(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: disks went on under 4 kernels";
    const MIB: u64 = 1 << 20;
    let image = |device: DiskDevice| work_dir.join(format!("{}.img", device.as_str()));
    let stick = image(DiskDevice::Usb);
    let resize = format!(
        r#"{{"execute":"block_resize","arguments":{{"device":"{}","size":{}}}}}"#,
        DiskDevice::VirtioScsi.as_str(),
        24 * MIB
    );
    let take = r#"{"execute":"device_del","arguments":{"id":"usb0"}}"#;
    // QEMU forgets the drive with the device.
    let open = format!(
        r#"{{"execute":"blockdev-add","arguments":{{"node-name":"again","driver":"raw","file":{{"driver":"file","filename":"{}"}}}}}}"#,
        path_as_str(&stick)?
    );
    let put = r#"{"execute":"device_add","arguments":{"driver":"usb-storage","id":"usb1","bus":"xhci.0","port":"1","drive":"again"}}"#;
    let steps: [(&str, &[&str]); 4] = [
        ("kexec: make the disk larger", &[&resize]),
        ("kexec: take the stick", &[take]),
        ("kexec: put the stick back", &[&open, put]),
        (DONE, &[]),
    ];

    let mut boot = boot.clone();
    boot.variant.options = Some("init=/libexec/disks_again panic=1".to_string());
    let mut machine = Session::start(&boot, work_dir)?;
    let mut console = Console::default();
    let result = steps.iter().try_for_each(|(asked, commands)| {
        machine.wait_for(&boot, asked, &mut console)?;
        let mut commands = commands.iter();
        commands.try_for_each(|command| machine.monitor.connect()?.run(command))
    });
    let _ = machine.child.kill();
    let _ = machine.child.wait();
    fs::write(log, console.log())
        .map_err(|err| format!("failed to write {}: {err}", log.display()))?;
    result?;
    let filesystems = [
        (DiskDevice::Usb, 0),
        (DiskDevice::VirtioScsi, 0),
        (DiskDevice::Nvme, 1),
        (DiskDevice::Nvme, 9),
        (DiskDevice::Sata, 1),
    ];
    let mut filesystems = filesystems.into_iter();
    filesystems.try_for_each(|(device, start)| disk::fsck_at(&image(device), start * MIB))
}

/// Has a machine start one kernel after another with secrets that it is given,
/// and looks for them in all of its memory.
fn run_secrets(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    /// What the machine says, and whether it has the secrets then that it told
    /// of since the last look. It has none that it had before.
    const LOOKS: [(&str, bool); 4] = [
        ("kexec: kernel 1 has secrets", true),
        ("kexec: kernel 2 has none", false),
        ("kexec: kernel 2 has secrets", true),
        ("kexec: kernel 3 has none", false),
    ];
    /// Each look goes through all of it.
    const MEMORY: &str = "512M";
    let mut boot = boot.clone();
    boot.variant.options = Some("init=/libexec/secrets panic=1".to_string());
    boot.variant.memory = Some(MEMORY);
    let mut machine = Session::start(&boot, work_dir)?;
    let mut console = Console::default();
    let (mut seen, mut wrong) = (0, Vec::new());
    let result = LOOKS.iter().try_for_each(|(says, has)| {
        machine.wait_for(&boot, says, &mut console)?;
        let known = secrets::told(console.text());
        let mut search = Search::new(&known);
        memory::look(
            &machine.monitor,
            boot.target,
            MEMORY,
            work_dir,
            |at, piece| {
                search.go_through(at, piece);
            },
        )?;
        let found = match has {
            true => search.missing(seen),
            false => search.left(boot.cpus as usize),
        };
        seen = known.len();
        wrong.extend(found.iter().map(|it| format!("{says}: {it}")));
        let told = machine.stdin.write_all(b"\n");
        told.map_err(|err| format!("no word to the machine: {err}"))
    });
    let _ = machine.child.kill();
    let _ = machine.child.wait();
    fs::write(log, format!("{}\n{}\n", console.log(), wrong.join("\n")))
        .map_err(|err| format!("failed to write {}: {err}", log.display()))?;
    result?;
    match wrong.is_empty() {
        true => Ok(()),
        false => Err(wrong.join("\n")),
    }
}

/// Has the files of an initramfs go on under one kernel after another. The
/// first process of each looks at them.
fn run_memory_files(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: the files went on under 6 kernels";
    let options = "init=/libexec/files_stay panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// Has mounts and programs that are in odd places of them go on.
fn run_mounts(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: the mounts went on under 6 kernels";
    let options = "init=/libexec/mounts_stay panic=1";
    run_until(boot, options, DONE, work_dir, log)?;
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// Has programs with sockets of TCP go on under one kernel after another.
fn run_network(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: sockets went on under 6 kernels";
    let options = "init=/libexec/network panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// Has programs go on with files that they have open, on whatever the root is.
fn run_opened(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: files stayed open under 6 kernels";
    let options = "init=/libexec/opened_stay panic=1";
    run_until(boot, options, DONE, work_dir, log)?;
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// Has programs go on with files of a FAT volume.
fn run_volume(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: a volume went on under 6 kernels";
    let options = "init=/libexec/volume_stays panic=1";
    run_until(boot, options, DONE, work_dir, log)?;
    let volume = work_dir.join(format!("{}.img", DiskDevice::Nvme.as_str()));
    disk::fsck_volume(&volume)?;
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// Has programs go on with pages in swap.
fn run_swap(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: pages in swap went on under 6 kernels";
    let options = "init=/libexec/swap_stays panic=1";
    run_until(boot, options, DONE, work_dir, log)?;
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// Has somebody who is logged in on a virtual console go on. What the kernel
/// says is to appear on one as well.
fn run_login(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: somebody was logged in under 6 kernels";
    let serial = boot.target.serial_console();
    let options = format!("console=tty0 {serial} init=/libexec/login_stays panic=1");
    let mut boot = boot.clone();
    // The other target's machine has a screen anyway.
    if boot.target == crate::platform::Target::Aarch64 {
        boot.variant.board = Some(Board::Screen);
    }
    run_until(&boot, &options, DONE, work_dir, log).map(drop)
}

/// Has the disks go on that are made of others, one of which has the root. No
/// kernel but the first starts a program, and none asks for a passphrase.
fn run_made_disks(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: made disks went on under 3 kernels";
    let options = "init=/libexec/made_disks panic=1";
    let console = run_until(boot, options, DONE, work_dir, log)?;
    if console.to_lowercase().contains("passphrase") {
        return Err("somebody asks for a passphrase".to_string());
    }
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// Has programs go on with files in hundreds of directories, while the next
/// kernel reads none of those from the disk.
fn run_pause(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: no program waited for the disk under 4 kernels";
    let options = "init=/libexec/pause panic=1";
    run_until(boot, options, DONE, work_dir, log)?;
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// Has control groups go on with those in them.
fn run_groups(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: groups went on under 6 kernels";
    let options = "init=/libexec/groups_stay panic=1";
    run_until(boot, options, DONE, work_dir, log)?;
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// Has programs go on in PID namespaces.
fn run_pids(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: processes kept their numbers under 6 kernels";
    let options = "init=/libexec/pids_stay panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// Has programs go on in network namespaces.
fn run_networks(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: programs kept their networks under 6 kernels";
    let options = "init=/libexec/networks_stay panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// Has tunnels of WireGuard go on, with packets in them all the while.
fn run_wireguard(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: tunnels went on under 6 kernels";
    let options = "init=/libexec/wireguard_stays panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// Has programs go on with files that the machine beside serves.
fn run_nfs(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: files of a server went on under 6 kernels";
    run_beside("nfs_stays", boot, DONE, work_dir, log)
}

/// Has units and a program watch files that the machine beside serves.
fn run_nfs_watched(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: watches on files of a server went on under 6 kernels";
    run_beside("nfs_watched", boot, DONE, work_dir, log)
}

/// Has programs use files that the machine beside serves, to which a program is
/// the way.
fn run_nfs_carried(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: a program carried packets under 10 kernels";
    run_beside("nfs_carried", boot, DONE, work_dir, log)
}

/// Has kernels start while programs wait for a server that says nothing.
fn run_nfs_silent(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: calls went on under 2 kernels while a server was silent";
    run_beside("nfs_hangs", boot, DONE, work_dir, log)
}

/// Has servers of NFS go on with what their clients have.
fn run_nfs_serves(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: clients kept what they had at a server under 5 kernels";
    let options = "init=/libexec/nfs_server_stays panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// As [`run_until`] with `program` as the first process, which serves files
/// on another machine meanwhile.
fn run_beside(
    program: &str,
    boot: &Boot,
    last: &str,
    work_dir: &Path,
    log: &Path,
) -> Result<(), String> {
    let init = format!("init=/libexec/{program}");
    let server = Beside::start(boot, &format!("{init} serves"), work_dir, log)?;
    let mut boot = boot.clone();
    boot.variant.cable = Some(server.cable());
    let result = run_until(&boot, &format!("{init} panic=1"), last, work_dir, log);
    server.end(log);
    result.map(drop)
}

/// Has the cards of a machine go on as somebody set them up.
fn run_interfaces(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: the interfaces went on under 6 kernels";
    let options = "init=/libexec/interfaces panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// Has connections with another machine go on.
fn run_far_end(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: connections by a card went on under 6 kernels";
    let options = "init=/libexec/far_end panic=1";
    run_with(far_end::echo, boot, options, DONE, work_dir, log)
}

/// Has a machine keep out what its rules drop, which another one sends all the
/// while.
fn run_filter(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: the packet filter went on under 7 kernels";
    let options = "init=/libexec/filter_stays panic=1";
    run_with(flood::flood, boot, options, DONE, work_dir, log)?;
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// As [`run_until`], with another machine at the end of the cable of the first
/// card, which `serve` is.
fn run_with(
    serve: Serve,
    boot: &Boot,
    options: &str,
    last: &str,
    work_dir: &Path,
    log: &Path,
) -> Result<(), String> {
    let far_end = FarEnd::start(serve)?;
    let mut boot = boot.clone();
    boot.variant.cable = Some(Cable::Port(far_end.port()));
    let result = run_until(&boot, options, last, work_dir, log);
    match (result, far_end.end()) {
        (Ok(text), Ok(seen)) => fs::write(log, format!("{text}\n{seen}\n"))
            .map_err(|err| format!("failed to write {}: {err}", log.display())),
        (Ok(_), Err(wrong)) => Err(wrong),
        (Err(why), Ok(seen) | Err(seen)) => Err(format!("{why}; {seen}")),
    }
}

/// Has the BPF programs of control groups go on, with their maps.
fn run_bpf(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: BPF programs went on under 6 kernels";
    let options = "init=/libexec/bpf_stays panic=1";
    run_until(boot, options, DONE, work_dir, log)?;
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// Has programs go on with their keys and filters.
fn run_confined(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: programs kept their keys and limits under 6 kernels";
    let options = "init=/libexec/confined panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// Has the units of a service manager go on, as `epitaph-next-kernel` does it.
fn run_units(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: units stopped in order before the trial ended";
    let options = "init=/libexec/units_stay panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// Has programs hold for a moment what no kernel takes over.
fn run_moments(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: nothing stopped for what ended by itself";
    let options = "init=/libexec/moments_pass panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// Has programs go on in namespaces of their own.
fn run_namespaces(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: programs kept their namespaces under 6 kernels";
    let options = "init=/libexec/namespaces panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// Has files of overlays go on, some with their layers on the disk.
fn run_overlays(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: overlays went on under 6 kernels";
    let options = "init=/libexec/overlays_stay panic=1";
    run_until(boot, options, DONE, work_dir, log)?;
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// Has filesystems go on that programs serve, with their servers.
fn run_fuse(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: files of programs went on under 4 kernels";
    let options = "init=/libexec/fuse_stays panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// Has a container go on with its image on the disk.
fn run_container(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: a container went on under 6 kernels";
    let options = "init=/libexec/container_stays panic=1";
    run_until(boot, options, DONE, work_dir, log)?;
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// Has the daemons of Tailscale go on, with a connection through their tunnel.
fn run_tailnet(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: Tailscale went on under 6 kernels";
    let options = "init=/libexec/tailnet_stays panic=1";
    run_until(boot, options, DONE, work_dir, log).map(drop)
}

/// Has programs with rings of `io_uring` go on, and their files on the disk.
fn run_databases(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: databases went on under 6 kernels";
    let options = "init=/libexec/databases_stay panic=1";
    run_until(boot, options, DONE, work_dir, log)?;
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// The same with MariaDB.
fn run_mariadb(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const DONE: &str = "kexec: MariaDB went on under 6 kernels";
    let options = "init=/libexec/mariadb_stays panic=1";
    run_until(boot, options, DONE, work_dir, log)?;
    boot.root_fs().fsck(&work_dir.join(DISK))
}

/// Boots `boot` with the `options` until it prints `last`, and returns what
/// it printed, which goes to `log` as well.
fn run_until(
    boot: &Boot,
    options: &str,
    last: &str,
    work_dir: &Path,
    log: &Path,
) -> Result<String, String> {
    run_to(boot, options, last, |_| Ok(()), work_dir, log)
}

/// The same, where `then` may still look at the machine after that.
fn run_to(
    boot: &Boot,
    options: &str,
    last: &str,
    then: fn(&mut Child) -> Result<(), String>,
    work_dir: &Path,
    log: &Path,
) -> Result<String, String> {
    let mut boot = boot.clone();
    boot.variant.options = Some(options.to_string());
    let mut machine = Session::start(&boot, work_dir)?;
    let mut console = Console::default();
    let result = machine.wait_for(&boot, last, &mut console);
    let result = result.and_then(|()| then(&mut machine.child));
    let _ = machine.child.kill();
    let _ = machine.child.wait();
    fs::write(log, console.log())
        .map_err(|err| format!("failed to write {}: {err}", log.display()))?;
    result.map(|()| console.text().to_string())
}

/// The build of the kernel that said last on `console` where its first function
/// is. The programs of a kexec boot choose which one they start.
fn running_kernel(boot: &Boot, console: &str) -> PathBuf {
    const ENTRY: &str = " entry=0x";
    let first = kernel_path(boot.target, boot.kind);
    let digits = console
        .rsplit_once(ENTRY)
        .and_then(|(_, rest)| rest.get(..16));
    let entry = digits.and_then(|digits| u64::from_str_radix(digits, 16).ok());
    let is_of = |kernel: &Path, entry| {
        let names = Names::find(kernel, [entry].into());
        names.function(entry).ends_with("kernel_main")
    };
    let other = other_kernel_path(boot.target);
    match entry {
        Some(entry) if !is_of(&first, entry) && is_of(&other, entry) => other,
        _ => first,
    }
}

/// Has the second kernel of the machine leave a damaged bitmap to the third,
/// which must stop with the reason and before it has an allocator, as any page
/// that it writes to may be a program's. Nobody said what comes after a panic,
/// and still the machine resets, which ends QEMU.
fn run_damaged(boot: &Boot, work_dir: &Path, log: &Path) -> Result<(), String> {
    const STARTS: &str = "Epitaph starts the next kernel";
    const STOPS: &str =
        "Epitaph boot failed: the last kernel left something else: bitmap: wrong checksum";
    /// What a kernel prints once it has one.
    const ENTERED: &str = "Epitaph kernel entered";
    const RESETS: &str = "Epitaph resets in 5 s";
    let options = "epitaph.handover=damaged";
    let text = run_to(boot, options, RESETS, wait_for_reset, work_dir, log)?;
    if !text.contains(STOPS) {
        return Err("the third kernel fails for another reason".into());
    }
    let kernels: Vec<&str> = text.split(STARTS).collect();
    let entered: Vec<bool> = kernels.iter().map(|it| it.contains(ENTERED)).collect();
    match entered[..] {
        [true, true, false] => Ok(()),
        _ => Err(format!("which kernels went past their memory: {entered:?}")),
    }
}

fn wait_for_reset(machine: &mut Child) -> Result<(), String> {
    let deadline = Instant::now() + scaled(Duration::from_secs(30));
    while Instant::now() < deadline {
        match machine.try_wait() {
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Ok(Some(_)) => return Ok(()),
            Err(err) => return Err(format!("failed to poll QEMU: {err}")),
        }
    }
    Err("the machine does not reset".into())
}

/// Boots twice with variables that the firmware keeps. [`RESTART_TEST`]
/// looks in the second boot for what it left in the first, and
/// [`FULL_STORE_TEST`] runs in the second alone: the firmware would clear the
/// store that it leaves as the machine starts again, which takes minutes.
fn run_with_firmware(boot: &Boot, work_dir: &Path, log: &Path) -> Report {
    let kept = work_dir.join("kept");
    let vars = prepare_firmware_vars(boot.target, &kept)
        .and_then(|vars| super::firmware::fill(&vars).map(|()| vars));
    let vars = match vars {
        Ok(vars) => vars,
        Err(reason) => {
            return Report {
                results: vec![Raw::fail(boot.name(), None, reason)],
                tail: None,
                interrupted: false,
            };
        }
    };
    let mut first = boot.clone();
    first.variant.firmware_vars = Some(vars);
    let mut second = first.clone();
    let fails_first = |name: &str| boot.kernel == Kernel::Epitaph && name == LAST_LINES_TEST;
    for name in [FULL_STORE_TEST, LAST_LINES_TEST] {
        if name == FULL_STORE_TEST || fails_first(name) {
            first.expected.retain(|expected| expected != name);
            first.without.push(name.to_string());
        }
    }
    second
        .expected
        .retain(|name| name == RESTART_TEST || name == FULL_STORE_TEST);
    second.only = second.expected.clone();

    let mut report = if first.expected.is_empty() && second.expected.is_empty() {
        Report {
            results: Vec::new(),
            tail: None,
            interrupted: false,
        }
    } else {
        run_once(&first, &work_dir.join("first"), log)
    };
    if !report.interrupted && boot.expected.iter().any(|name| fails_first(name)) {
        let last = run_after_failures(boot, &work_dir.join("failed"), log);
        report.results.extend(last.results);
        report.tail = report.tail.or(last.tail);
        report.interrupted = last.interrupted;
    }
    if report.interrupted || second.expected.is_empty() {
        return report;
    }
    let again = run_once(
        &second,
        &work_dir.join("again"),
        &log.with_extension("again.log"),
    );
    for raw in again.results {
        // A test that ran in both boots has to pass in both.
        let before = report.results.iter().position(|old| old.name == raw.name);
        match before {
            Some(at) if raw.status == Status::Fail => report.results[at] = raw,
            Some(_) => {}
            None => report.results.push(raw),
        }
    }
    report.tail = report.tail.or(again.tail);
    report.interrupted = again.interrupted;
    report
}

/// Has two boots fail, with a store of variables that is empty at first, and
/// then [`LAST_LINES_TEST`] look for what they left. It leads to each failure
/// itself.
fn run_after_failures(boot: &Boot, work_dir: &Path, log: &Path) -> Report {
    let log = |name: &str| log.with_extension(format!("{name}.log"));
    let mut boot = boot.clone();
    boot.expected = vec![LAST_LINES_TEST.to_string()];
    boot.only = boot.expected.clone();
    let failed = prepare_firmware_vars(boot.target, &work_dir.join("kept")).and_then(|vars| {
        boot.variant.firmware_vars = Some(vars);
        for (name, options, last) in [
            ("panic", "panic=1", "Epitaph resets in 1 s"),
            (
                "trial",
                "epitaph.trial=15",
                "nobody confirmed this boot in time",
            ),
        ] {
            run_to(
                &boot,
                options,
                last,
                wait_for_reset,
                &work_dir.join(name),
                &log(name),
            )
            .map_err(|err| format!("{name}: {err}"))?;
        }
        Ok(())
    });
    match failed {
        Ok(()) => run_once(&boot, &work_dir.join("last"), &log("last")),
        Err(reason) => Report {
            results: vec![Raw::fail(LAST_LINES_TEST.to_string(), None, reason)],
            tail: None,
            interrupted: super::soak::interrupted(),
        },
    }
}

/// A running QEMU, its console and stderr arriving on `rx`.
pub(super) struct Session {
    pub(super) child: Child,
    pub(super) stdin: ChildStdin,
    pub(super) rx: mpsc::Receiver<QemuOutput>,
    /// The machine's gdbstub, when it runs Epitaph.
    gdb: Option<GdbSocket>,
    pub(super) monitor: Monitor,
    hooks: Vec<Hook>,
    /// The servers its network card reaches, until the boot ends.
    _host: Option<Host>,
    host_console: HostConsole,
}

/// Why a boot did not go to its end.
enum Stop {
    Failed(String),
    /// The machine went on running without getting anywhere.
    Hung(String),
    /// Stopped early by a host signal (for example Ctrl-C during a soak).
    Interrupted,
}

impl Session {
    pub(super) fn start(boot: &Boot, work_dir: &Path) -> Result<Self, String> {
        let BootKind::Image(image) = boot.kind else {
            unreachable!("exception and crash boots have their own drivers")
        };
        fs::create_dir_all(work_dir)
            .map_err(|err| format!("failed to create {}: {err}", work_dir.display()))?;
        let host = image
            .card()
            .map(|_| Host::start(image == Image::UsbNet))
            .transpose()?;
        let mut disks = Vec::new();
        if image == Image::Ktest {
            disks = null_drive_args(boot.target);
            disks.extend(RNG_ARGS.map(str::to_string));
            // The `virt` machine of aarch64 has none.
            if boot.target == crate::platform::Target::X86_64 {
                disks.extend(["-device", "vmgenid,guid=auto"].map(str::to_string));
            }
        }
        if image == Image::Services
            && boot
                .expected
                .iter()
                .any(|name| matches!(name.as_str(), "services::swap" | "services::disk_links"))
        {
            // The services root is an initramfs. Give mkswap a scratch
            // device before the firmware disk, just as in the swap boot.
            let swap = work_dir.join("swap.img");
            blank_file(&swap, 16 << 20)?;
            let mut drives = vec![data_drive(&swap)];
            let esp = work_dir.join("esp.img");
            if boot
                .expected
                .iter()
                .any(|name| name == "services::disk_links")
            {
                disk::test_esp(&esp)?;
                drives.push(Drive {
                    id: "test-esp",
                    ..data_drive(&esp)
                });
            }
            disks = drive_args(boot.target, DiskDevice::VirtioBlk, &drives)?;
        }
        if let Some(kind) = boot.variant.disks {
            disks = kind.make(boot.target, work_dir)?;
        }
        if let Some(made) = boot.disk_path() {
            let disk = copy_disk(boot, &made, work_dir)?;
            let mut etc = image.etc(&boot.expected);
            etc.push(("logical-block", format!("{}\n", boot.disk.logical_block())));
            if let Some(host) = &host {
                etc.push(("test-net", host.etc()));
            }
            if boot.variant.journal.is_some() {
                etc.push(("machine-id", "4171a4cd908c4112b8033784ff400513\n".into()));
            }
            let etc: Vec<(&str, &[u8])> = etc
                .iter()
                .map(|(name, text)| (*name, text.as_bytes()))
                .collect();
            boot.root_fs().set_etc(&disk, work_dir, &etc)?;
            if image == Image::Kexec {
                set_next_kernels(boot, &disk, work_dir)?;
            }
            let spare = work_dir.join("spare.img");
            let faults = spare_faults_path(boot.target);
            let mut drives = Vec::new();
            if image.has_spare() {
                copy_file(&spare_image_path(boot.target), &spare)?;
                drives.push(Drive {
                    id: "spare",
                    image: &spare,
                    faults: Some(&faults),
                    boots: false,
                    flushes: false,
                    limit: None,
                });
            }
            let flushes = image == Image::Bench;
            if flushes {
                // The first flush of a benchmark would write all of the copy,
                // and the host could write the image itself in the middle.
                sync(&made)?;
                sync(&disk)?;
            }
            drives.push(Drive {
                flushes,
                ..data_drive(&disk)
            });
            if let Some(volume) = &boot.variant.journal {
                drives.push(Drive {
                    id: "journal",
                    flushes: true,
                    ..data_drive(volume)
                });
            }
            let esp = work_dir.join("esp.img");
            if matches!(
                image,
                Image::Disk
                    | Image::Nixos
                    | Image::NixosSystemd
                    | Image::NixosMixed
                    | Image::NixosMixedBash
                    | Image::NixosBeside
                    | Image::NixosFallback
                    | Image::Server
            ) {
                disk::test_esp(&esp)?;
                drives.push(Drive {
                    id: "test-esp",
                    ..data_drive(&esp)
                });
            }
            let swap = work_dir.join("swap.img");
            let faulty = work_dir.join("faulty.img");
            let slow = work_dir.join("slow.img");
            let faulty_faults = work_dir.join("faulty-faults.conf");
            if image == Image::Swap {
                blank_file(&swap, SWAP_DISK_MIB << 20)?;
                drives.push(Drive {
                    id: "swap",
                    ..data_drive(&swap)
                });
                blank_file(&faulty, SWAP_FAULTY_MIB << 20)?;
                fs::write(&faulty_faults, faulty_swap_faults())
                    .map_err(|err| format!("failed to write {}: {err}", faulty_faults.display()))?;
                drives.push(Drive {
                    id: "faulty",
                    faults: Some(&faulty_faults),
                    ..data_drive(&faulty)
                });
                blank_file(&slow, SWAP_SLOW_MIB << 20)?;
                drives.push(Drive {
                    id: "slow",
                    limit: Some(Limit::KibASecond(SWAP_SLOW_MIB_A_SECOND << 10)),
                    ..data_drive(&slow)
                });
            }
            let blank = XFSTESTS_DISKS.map(|(id, gib)| {
                let path = work_dir.join(format!("{id}.img"));
                (id, gib, path)
            });
            if image == Image::Xfstests {
                for (id, gib, path) in &blank {
                    blank_file(path, gib << 30)?;
                    drives.push(Drive {
                        id,
                        ..data_drive(path)
                    });
                }
            }
            disks = drive_args(boot.target, boot.disk, &drives)?;
            if image == Image::Usb && boot.target == crate::platform::Target::X86_64 {
                // The spare stays on the root hub. Exercise the route string
                // and downstream port reset on the root filesystem.
                let at = disks.len() - 2;
                disks[at + 1] = disks[at + 1].replace("port=2,", "port=2.1,");
                disks.splice(
                    at..at,
                    ["-device".into(), "usb-hub,bus=xhci.0,port=2".into()],
                );
            }
        }
        if image == Image::Kexec {
            for (device, mib) in KEXEC_DISKS {
                let blank = work_dir.join(format!("{}.img", device.as_str()));
                blank_file(&blank, mib << 20)?;
                // One that a write to swap is on its way to at any time.
                let is_slow =
                    boot.variant.alone == Some(KEXEC_SWAP_TEST) && device == DiskDevice::Nvme;
                let drive = Drive {
                    id: device.as_str(),
                    limit: is_slow.then_some(Limit::KibASecond(KEXEC_SLOW_MIB_A_SECOND << 10)),
                    ..data_drive(&blank)
                };
                disks.extend(drive_args(boot.target, device, &[drive])?);
            }
            let mut cards: Vec<Card> = every_card().collect();
            if let Some(Cable::At(_)) = boot.variant.cable {
                // Two machines on a cable have different addresses, and this
                // one needs no more than that card.
                cards.truncate(1);
                cards[0].index = 1;
            }
            cards[0].cable = boot.variant.cable.clone();
            disks.extend(cards.iter().flat_map(Card::args));
        }
        if image == Image::Usb {
            let stick = work_dir.join("hotplug.img");
            copy_file(&spare_image_path(boot.target), &stick)?;
            crate::utils::run_command(
                crate::utils::unsynced("tune2fs")
                    .args(["-L", "USB stick"])
                    .arg(&stick),
                "label the removable disk",
            )?;
            disks.extend([
                "-drive".to_string(),
                format!(
                    "if=none,id=stick,format=raw,file={}",
                    crate::utils::image_path_as_str(&stick)?
                ),
            ]);
        }
        if image == Image::Store && boot.expected.iter().any(|test| test == "store::usb_tools") {
            disks.extend(
                [
                    "-device",
                    "qemu-xhci,id=input",
                    "-device",
                    "usb-kbd,bus=input.0,port=1",
                ]
                .map(str::to_string),
            );
        }
        let host_console = HostConsole::new();
        if host_console::is_needed(&boot.expected) {
            disks.extend(host_console.args()?);
        }
        if boot.expected.iter().any(|test| test == PROXY_BENCH) {
            disks.extend(tap_args());
        }
        if image == Image::Ktest {
            // QEMU gives such a card no vectors.
            let nic = "user,restrict=on,model=virtio-net-pci,mac=52:54:00:12:34:57";
            disks.extend(["-nic", nic].map(str::to_string));
            let others = (2..).zip([Model::E1000e, Model::Igb, Model::UsbNet]);
            disks.extend(others.flat_map(|(index, model)| {
                let card = Card {
                    model,
                    index,
                    isolated: true,
                    ..Card::default()
                };
                card.args()
            }));
        }
        let card = match image {
            // Its driver's tests need no more than the gateway.
            Image::Ktest => Some(Card {
                isolated: true,
                ..Card::default()
            }),
            // For udev to name. What its services ask of the world would
            // leave the host otherwise.
            Image::Nixos
            | Image::NixosBeside
            | Image::NixosFallback
            | Image::NixosMixed
            | Image::NixosMixedBash
            | Image::NixosLogin
            | Image::NixosSystemd
            | Image::Server
            | Image::ServerEpitaph
            | Image::Mail
            | Image::MailEpitaph
            | Image::Containers => Some(Card {
                isolated: true,
                ..Card::default()
            }),
            Image::User | Image::Disk | Image::Services => {
                boot.variant.cable.as_ref().map(|cable| Card {
                    // Two machines on a cable have different addresses.
                    index: matches!(cable, Cable::At(_)).into(),
                    cable: Some(cable.clone()),
                    ..Card::default()
                })
            }
            _ => host
                .as_ref()
                .map(|host| host.card(image.card().expect("network image"))),
        };
        let mut session = Self::spawn(
            boot.kernel,
            boot,
            disks,
            card.as_ref(),
            &boot
                .variant
                .memory
                .map_or_else(|| image.memory(), str::to_string),
            work_dir,
        )?;
        session.hooks = host
            .as_ref()
            .filter(|_| {
                boot.expected
                    .iter()
                    .any(|name| name == image.host_tests()[0])
            })
            .map(|host| host.hooks(image.host_tests()[0]))
            .unwrap_or_default();
        session._host = host;
        session.host_console = host_console;
        Ok(session)
    }

    /// Boots `kernel` with the image `boot` runs, the disks `disks` attaches
    /// before its own, and `card` if any.
    pub(super) fn spawn(
        kernel: Kernel,
        boot: &Boot,
        mut disks: Vec<String>,
        card: Option<&Card>,
        memory: &str,
        work_dir: &Path,
    ) -> Result<Self, String> {
        let root = boot.uses_disk().then(|| {
            if matches!(boot.kind, BootKind::Image(Image::Usb))
                && kernel == Kernel::Epitaph
                && boot.target == crate::platform::Target::X86_64
            {
                format!("root=PARTUUID={ROOT_PARTUUID}")
            } else if boot.root_fs() != boot.kind.root_fs() {
                // busybox finds the labels of what it knows alone.
                let kind = boot.root_fs().as_str();
                format!("root=PARTUUID={ROOT_PARTUUID} rootfstype={kind}")
            } else {
                root_option(kernel, boot.disk)
            }
        });
        let option = |name: &str, filters: &[String]| {
            (!filters.is_empty()).then(|| format!("{name}={}", filters.join(",")))
        };
        let tests = option("tests", &boot.only);
        let without = option("without", &boot.without);
        // Some of what QEMU emulates does not work, which a test may want to
        // know.
        let emulated = (boot.accel == Accel::Tcg).then(|| "emulated".to_string());
        // The headless serial console is a pipe. Tell systemd it cannot
        // answer terminal queries. An interactive boot has its own TERM.
        let terminal = matches!(
            boot.kind,
            BootKind::Image(Image::NixosSystemd | Image::Server | Image::Mail)
        )
        .then(|| "systemd.tty.term.console=dumb".to_string());
        let kexec = boot.kind == BootKind::Image(Image::Kexec);
        // Its third kernel leaves a record without a program, whatever runs.
        let first = kexec.then(|| "init=/libexec/kexec epitaph.handover=nothing".to_string());
        let rests = boot
            .variant
            .rests
            .then(|| "epitaph.handover=rest".to_string());
        let handover = boot
            .variant
            .handover
            .map(|seed| format!("epitaph.handover=suite:{seed}"));
        let more = boot.variant.options.clone();
        let options = root.into_iter().chain(tests).chain(without);
        // The services fixture is no NixOS system, which would have journal
        // files without being asked.
        let journal = (boot.kind == BootKind::Image(Image::Services))
            .then(|| "epitaph.journal-writer=1".to_string());
        // Linux copies a tree before it counts its mounts, and no kill frees
        // them. Twice as many as a namespace may have by default are more than
        // the memory of this boot, and Linux panics.
        let mounts = (kernel == Kernel::Linux && boot.kind == BootKind::Image(Image::Pressure))
            .then(|| "sysctl.fs.mount-max=50000".to_string());
        let options = options
            .chain(emulated)
            .chain(terminal)
            .chain(journal)
            .chain(first)
            .chain(mounts)
            .chain(rests)
            .chain(handover)
            .chain(more);
        let options: Vec<String> = options.collect();
        let mut options = options.join(" ");
        if boot.expected.iter().any(|name| name == CONSOLE_TEST) {
            options.push_str(
                " systemd.journald.forward_to_console systemd.journald.max_level_console=err",
            );
        }
        if boot.expected.iter().any(|name| name == LAST_WORDS_TEST) {
            // The runner reports on the serial port, which comes last for it.
            // Its messages are to come as fast as it writes them.
            let serial = boot.target.serial_console();
            options.push_str(&format!(
                " console=hvc0 {serial} printk.devkmsg=on last-words"
            ));
        }
        if boot.kind == BootKind::Image(Image::NixosBeside) {
            options.push_str(
                " rw panic=5 epitaph.trial=270 init=/usr/lib/epitaph/sh -- \
                 /usr/lib/epitaph/boot /nix/var/nix/profiles/system",
            );
        } else if boot.kind.starts_on_root(kernel) {
            if boot.root_fs() == RootFs::Cairn {
                options.push_str(" rootfstype=cairn");
            }
            options.push_str(" rw init=/init");
        } else if boot.kind.direct_root(kernel) {
            options.push_str(
                " rw init=/usr/lib/epitaph/init -- --epitaph-activation \
                 /nix/var/nix/profiles/system/epitaph-activation",
            );
        }
        let mut consoles = options
            .split_whitespace()
            .filter(|o| o.starts_with("console="));
        let has_serial_port = consoles.next_back() != Some("console=hvc0");
        let mut command = match kernel {
            Kernel::Epitaph => {
                let vars = match &boot.variant.firmware_vars {
                    Some(vars) => vars.clone(),
                    None => prepare_firmware_vars(boot.target, work_dir)?,
                };
                let built = boot.variant.image.clone();
                let built = built.unwrap_or_else(|| paths_of(boot).1);
                let image = prepare_runtime_image(work_dir, &built)?;
                let has_console = options
                    .split_whitespace()
                    .any(|s| s.starts_with("console="));
                let options = if has_console || boot.variant.board == Some(Board::Screen) {
                    options
                } else {
                    format!("{} {options}", boot.target.serial_console())
                };
                set_kernel_options(boot.target, &image, &options, work_dir)?;
                disks.extend(boot_disk_args(boot.target, boot.variant.board, &image)?);
                qemu_command(boot.machine(memory), &vars, &disks)?
            }
            Kernel::Linux => linux_command(
                boot.machine(memory),
                &initramfs_path(boot.target, kernel, boot.kind).expect("Linux boots an initramfs"),
                &options,
                &disks,
            )?,
        };
        if let (Kernel::Linux, Some(vars)) = (kernel, &boot.variant.firmware_vars) {
            command.args(firmware_args(boot.target, vars)?);
        }
        let console = boot.console();
        if boot.variant.alone == Some(NO_SCREEN) {
            command.args(["-vga", "none"]);
        }
        if boot.target == crate::platform::Target::Aarch64 {
            if console.screen || boot.variant.board == Some(Board::Screen) {
                command.args(["-device", "ramfb"]);
            }
            if console.keyboard() {
                command.args([
                    "-device",
                    "qemu-xhci,id=input",
                    "-device",
                    "usb-kbd,bus=input.0,port=1",
                ]);
            }
        }
        if let Some(card) = card {
            command.args(card.args());
        }
        // The devices of the boots that test disks and the network on PCI
        // sit behind bridges, as in the virtual machines of clouds and
        // hypervisors.
        if matches!(boot.kind, BootKind::Image(Image::Scsi | Image::Net)) {
            command = behind_bridges(&command, boot.target);
        }
        let console: &[&str] = match has_serial_port {
            true => &HEADLESS,
            false => &HOST_CONSOLE,
        };
        Self::launch(command, kernel, console)
    }

    /// Starts QEMU as `command` has it, for a machine that runs `kernel` and
    /// whose console is on QEMU's stdin and stdout by `console`.
    pub(super) fn launch(
        mut command: Command,
        kernel: Kernel,
        console: &[&str],
    ) -> Result<Self, String> {
        let gdb = (kernel == Kernel::Epitaph).then(GdbSocket::new);
        if let Some(gdb) = &gdb {
            command.args(gdb.args()?);
        }
        let monitor = Monitor::new();
        command.args(monitor.args()?);
        command
            .args(console)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(marker) = std::env::var_os("EPITAPH_VM_QUIET") {
            while Path::new(&marker).exists() {
                thread::sleep(Duration::from_secs(2));
            }
        }
        let mut child = command
            .spawn()
            .map_err(|err| format!("failed to start qemu: {err}"))?;
        let (tx, rx) = mpsc::channel();
        spawn_stdout_reader(child.stdout.take().expect("piped stdout"), tx.clone());
        spawn_stderr_reader(child.stderr.take().expect("piped stderr"), tx);
        let stdin = child.stdin.take().expect("piped stdin");
        Ok(Self {
            child,
            stdin,
            rx,
            gdb,
            monitor,
            hooks: Vec::new(),
            _host: None,
            host_console: HostConsole::new(),
        })
    }

    /// What the machine is doing, if it runs Epitaph. What it prints
    /// meanwhile is added to `console`.
    fn describe(&mut self, kernel: &Path, console: &mut Console) -> Option<Description> {
        let start = console.text().len();
        let snapshot = hang::snapshot(self.gdb.as_ref()?, kernel);
        if snapshot.is_ok() {
            let _ = self.stdin.write_all(hang::TASKS_KEY);
            let deadline = Instant::now() + scaled(GRACE);
            while Instant::now() < deadline && !hang::has_tasks(&console.text()[start..]) {
                if !console.poll(&self.rx) {
                    break;
                }
            }
        }
        Some(hang::describe(snapshot, &console.text()[start..], kernel))
    }

    /// Waits until the machine has printed `text`. If it takes longer than the
    /// boot may, `console` gets what the machine is doing instead.
    fn wait_for(&mut self, boot: &Boot, text: &str, console: &mut Console) -> Result<(), String> {
        let limit = scaled(boot.time_limit());
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            let is_open = console.poll(&self.rx);
            if console.has(text) {
                return Ok(());
            }
            if !is_open {
                let tail = tail(console.text());
                return Err(format!(
                    "QEMU ended before the console said {text:?}\n{tail}"
                ));
            }
        }
        let kernel = running_kernel(boot, console.text());
        let mut why = format!(
            "the console did not say {text:?} within {} s\n{}",
            limit.as_secs(),
            tail(console.text())
        );
        if let Some(Description { summary, report }) = self.describe(&kernel, console) {
            console.hear(format!("\nThe machine hung:\n{report}").as_bytes());
            why.push_str(&format!("\n{}", summary.trim_end()));
        }
        Err(why)
    }

    pub(super) fn run(mut self, boot: &Boot, work_dir: &Path, log: &Path) -> Report {
        let start = Instant::now();
        let BootKind::Image(image) = boot.kind else {
            unreachable!("exception and crash boots have their own drivers")
        };
        let limit = scaled(boot.time_limit());
        let kernels = Kernels::of(boot);
        let mut idle = scaled(image.idle_timeout());
        let mut shutdown = scaled(image.shutdown_timeout());
        if let Some(name) = boot.variant.alone.filter(|_| boot.has_other_beside()) {
            idle += nfs_waits(name);
            shutdown += nfs_waits(name);
        }
        // A boot that a script has for itself never comes to the end of the
        // suite if the script ends in a reset.
        let is_cut_short =
            boot.variant.options.is_some() && boot.scripts.iter().any(|script| script.resets());
        let mut suite = image.suite().filter(|_| !is_cut_short).map(Suite::new);
        let mut driver = Driver::new(&boot.scripts, start);
        let mut hooks = Hooks::new(std::mem::take(&mut self.hooks));
        let mut console = Console::default();
        let mut parsed = 0;
        let mut last_output = start;
        let mut fatal: Option<(String, Instant)> = None;
        let mut done_at = None;
        let mut drained = false;
        let mut looks = String::new();

        let stopped: Result<(), Stop> = loop {
            if super::soak::interrupted() {
                break Err(Stop::Interrupted);
            }
            let heard = console.heard();
            drained |= !console.poll(&self.rx);
            let now = Instant::now();
            if console.heard() != heard {
                last_output = now;
            }
            let text = console.text();
            let complete = text.rfind('\n').map_or(0, |end| end + 1);
            for line in text[parsed..complete].lines() {
                if let Some(suite) = suite.as_mut() {
                    match protocol::parse(line) {
                        Some(Ok(record)) => suite.apply(record),
                        Some(Err(err)) => suite.errors.push(err),
                        None => suite.hear(line),
                    }
                }
                if fatal.is_none() && is_fatal(boot.kernel, line) && !driver.resets() {
                    fatal = Some((line.trim().to_string(), now));
                }
                hooks.see(line);
                if line.trim_end().ends_with("vt-test login") && boot.console().login {
                    if let Err(why) = super::vt::login(&self.monitor, work_dir, &mut looks) {
                        fatal = Some((why, now));
                    }
                }
                if line.trim() == "vt-test key" && boot.console().key {
                    let send = r#"{"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":"a"}],"hold-time":40}}"#;
                    if let Err(why) = self.monitor.connect().and_then(|mut qmp| qmp.run(send)) {
                        fatal = Some((why, now));
                    }
                }
                let inject = match line.trim() {
                    "mce-test" => Some(MACHINE_CHECK),
                    "nmi-test" => Some(r#"{"execute":"inject-nmi"}"#),
                    _ => None,
                };
                if let Some(send) = inject {
                    if let Err(why) = self.monitor.connect().and_then(|mut qmp| qmp.run(send)) {
                        fatal = Some((why, now));
                    }
                }
                if let Some(step) =
                    usb::asked(line).filter(|_| matches!(image, Image::Usb | Image::UsbNet))
                {
                    if let Err(why) = usb::run(&self.monitor, step) {
                        fatal = Some((why, now));
                    }
                }
                if let Some(step) = host_console::asked(line) {
                    if let Err(why) = self.host_console.run(step, &self.child) {
                        fatal = Some((why, now));
                    }
                }
                if image.card().is_some() {
                    if let Some(change) = line.strip_prefix("net: set_link ") {
                        let (state, card) = change.split_once(' ').unwrap_or((change, "0"));
                        if let ("up" | "down", Ok(card)) = (state, card.parse::<u8>()) {
                            let up = state == "up";
                            let cmd = format!(
                                r#"{{"execute":"set_link","arguments":{{"name":"nic{card}","up":{up}}}}}"#
                            );
                            if let Err(err) = self.monitor.connect().and_then(|mut m| m.run(&cmd)) {
                                fatal = Some((err, now));
                            }
                        }
                    }
                }
                if let Some(name) = touched::asked(line) {
                    let memory = image.memory();
                    match touched::report(&self.monitor, boot.target, &memory, name, work_dir) {
                        Ok(report) => looks.push_str(&report),
                        Err(why) => looks.push_str(&format!("host: no look at {name}: {why}\n")),
                    }
                    last_output = Instant::now();
                }
            }
            parsed = complete;
            if driver.poll(text, &mut self.stdin, now) {
                if let Some(Description { report, .. }) =
                    self.describe(kernels.last(text), &mut console)
                {
                    console.hear(format!("\n{report}").as_bytes());
                }
                last_output = Instant::now();
                driver.advance(last_output);
                continue;
            }

            if let Ok(Some(status)) = self.child.try_wait() {
                if super::soak::interrupted() {
                    break Err(Stop::Interrupted);
                }
                // QEMU may exit with console output its readers have not
                // passed on yet: judge the boot once they reach the end of
                // its pipes.
                if !drained && now.duration_since(start) <= limit {
                    continue;
                }
                driver.ended(text, now);
                if image == Image::NixosLogin && !status.success() {
                    break Err(Stop::Failed(format!("QEMU exited with {status}")));
                }
                // What a script that ends with the machine did not see of the
                // suite does not count.
                let finished = boot.scripts.iter().any(|script| script.resets())
                    || suite.as_ref().is_none_or(|suite| suite.end().is_some());
                break if finished && driver.done() {
                    Ok(())
                } else {
                    Err(Stop::Failed(format!(
                        "QEMU exited ({status}) before the boot finished"
                    )))
                };
            }
            if let Some((line, at)) = &fatal {
                if now.duration_since(*at) > scaled(GRACE) {
                    break Err(Stop::Failed(line.clone()));
                }
                continue;
            }
            if driver.done() && suite.as_ref().is_none_or(|suite| suite.end().is_some()) {
                // The NixOS login script asks the machine to power off.
                // Other console boots finish with the shell still running.
                if suite.is_none() && image != Image::NixosLogin {
                    break Ok(());
                }
                let since = *done_at.get_or_insert(now);
                if now.duration_since(since) > shutdown {
                    break Err(Stop::Hung(
                        "the machine did not power off after the suite ended".into(),
                    ));
                }
            }
            if now.duration_since(start) > limit {
                break Err(Stop::Hung(format!(
                    "the boot took longer than {} s",
                    limit.as_secs()
                )));
            }
            let records_due = suite.as_ref().is_some_and(Suite::in_progress);
            if (records_due || !driver.waiting(now))
                && done_at.is_none()
                && now.duration_since(last_output) > idle
            {
                break Err(Stop::Hung(format!(
                    "the console was silent for {} s",
                    idle.as_secs()
                )));
            }
        };

        if matches!(stopped, Err(Stop::Interrupted)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            return Report {
                results: Vec::new(),
                tail: None,
                interrupted: true,
            };
        }

        let mut hung = None;
        if let Err(Stop::Hung(_)) = &stopped {
            let tail = tail(console.text());
            let kernel = kernels.last(console.text());
            hung = self
                .describe(kernel, &mut console)
                .map(|description| (tail, description));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        while console.poll(&self.rx) {}
        let mut output = console.raw().into_owned();
        output.push_str(&looks);
        let hooked = hooks.finish();
        for (_, note) in hooked.iter().filter(|(_, note)| !note.is_empty()) {
            output.push_str(&format!("{note}\n"));
        }
        output.push_str(console.stderr());
        let (mut tail, heading, description) = match hung {
            Some((tail, description)) => (tail, "The machine hung:", Some(description)),
            None => {
                let aborted = matches!(suite.as_ref().and_then(Suite::end), Some(End::Aborted(_)));
                let failed = (stopped.is_err() || fatal.is_some() || aborted)
                    && boot.kernel == Kernel::Epitaph;
                let stop = failed.then(|| describe_stop(&output, kernels.last(&output)));
                (tail(&output), "The kernel stopped in:", stop.flatten())
            }
        };
        if let Some(Description { summary, report }) = description {
            output.push_str(&format!("\n{heading}\n{report}"));
            tail.push_str(&format!("\n{}", summary.trim_end()));
        }
        let reports: String = kernels
            .turns(&output)
            .filter_map(|(console, kernel)| hang::describe_tests(console, kernel))
            .collect();
        if !reports.is_empty() {
            let report = format!("Tests of {} that took too long:\n{reports}", boot.name());
            println!("{report}");
            output.push_str(&format!("\n{report}"));
        }
        let _ = fs::write(log, &output);

        let stopped = stopped.map_err(|stop| match stop {
            Stop::Failed(why) | Stop::Hung(why) => why,
            Stop::Interrupted => unreachable!("interrupted boots return early"),
        });
        let stopped = stopped.and_then(|()| match suite.as_ref().and_then(Suite::end) {
            Some(End::Aborted(reason)) => Err(format!("suite aborted: {reason}")),
            _ => match suite.as_ref().and_then(|suite| suite.errors.first()) {
                Some(error) => Err(error.clone()),
                None => Ok(()),
            },
        });
        let stopped = stopped.and_then(|()| spares_interrupt_stacks(&output));
        // A test of the kernel's own puts a CPU off, in a boot with one kernel.
        let stopped = stopped.and_then(|()| match boot.variant.handover {
            Some(_) => starts_every_cpu(&output),
            None => Ok(()),
        });
        let stopped = stopped.and_then(|()| match boot.variant.disks {
            Some(kind) => kind.check(work_dir, &output),
            None => Ok(()),
        });
        let why = stopped.as_ref().err().cloned().unwrap_or_default();
        let mut results: Vec<Raw> = hooked.into_iter().map(|(raw, _)| raw).collect();
        if let Some(suite) = suite {
            results.extend(suite.finish(&why));
        }
        for name in &boot.expected {
            if image.host_checks().contains(&name.as_str()) {
                continue;
            }
            if !results.iter().any(|result| &result.name == name) {
                results.push(Raw::fail(
                    name.clone(),
                    None,
                    format!("not run: {}", or_unreported(&why)),
                ));
            }
        }
        results.extend(driver.finish(&why));
        for name in &boot.expected {
            match name.as_str() {
                SHUTDOWN_TEST => results.push(check_shutdown(&output)),
                CONSOLE_TEST => results.push(check_console_level(&output)),
                LAST_WORDS_TEST => results.push(self.host_console.check_last_words()),
                _ => {}
            }
        }
        let elapsed = start.elapsed();
        let tail = stopped.is_err().then_some(tail);
        results.push(match stopped {
            Ok(()) => Raw::pass(boot.name(), elapsed),
            Err(reason) => Raw::fail(boot.name(), Some(elapsed), reason),
        });
        Report {
            results,
            tail,
            interrupted: false,
        }
    }
}

/// A host action that a console line starts while the boot runs, reported
/// as the test `name`.
pub(super) struct Hook {
    pub(super) name: &'static str,
    /// Text of the console line that starts it.
    pub(super) line: &'static str,
    /// The action, on a thread of its own: a line for the boot's log, or
    /// why it failed.
    pub(super) action: Box<dyn FnOnce() -> Result<String, String> + Send>,
}

/// A boot's hooks: those waiting for their line, and the threads of those
/// it started, each of which returns the hook's result and a line for the
/// log.
struct Hooks {
    waiting: Vec<Hook>,
    started: Vec<(&'static str, JoinHandle<(Raw, String)>)>,
}

impl Hooks {
    fn new(hooks: Vec<Hook>) -> Self {
        Self {
            waiting: hooks,
            started: Vec::new(),
        }
    }

    /// Starts each waiting hook whose line `line` is.
    fn see(&mut self, line: &str) {
        while let Some(at) = self
            .waiting
            .iter()
            .position(|hook| line.contains(hook.line))
        {
            let Hook { name, action, .. } = self.waiting.remove(at);
            let thread = thread::spawn(move || {
                let start = Instant::now();
                match action() {
                    Ok(note) => (Raw::pass(name.to_string(), start.elapsed()), note),
                    Err(reason) => {
                        let note = format!("host: {name} failed: {reason}");
                        (
                            Raw::fail(name.to_string(), Some(start.elapsed()), reason),
                            note,
                        )
                    }
                }
            });
            self.started.push((name, thread));
        }
    }

    /// Each hook's result and the line it adds to the log, once the
    /// threads end. A hook whose line never came failed.
    fn finish(self) -> Vec<(Raw, String)> {
        let mut results: Vec<(Raw, String)> = self
            .waiting
            .into_iter()
            .map(|hook| {
                let reason = format!("not run: the console never said `{}`", hook.line);
                (
                    Raw::fail(hook.name.to_string(), None, reason),
                    String::new(),
                )
            })
            .collect();
        results.extend(self.started.into_iter().map(|(name, thread)| {
            thread.join().unwrap_or_else(|_| {
                let reason = "the host's action panicked".to_string();
                (Raw::fail(name.to_string(), None, reason), String::new())
            })
        }));
        results
    }
}

/// The host's checks of the disk `boot` leaves, those `Image::host_checks`
/// names that the boot is to report: that `e2fsck -fn` finds it clean,
/// that the files the tests wrote under `/written` hold what they say, and
/// that the inodes under `/meta` show what they were set to.
fn check_disk(boot: &Boot, work_dir: &Path) -> Vec<Raw> {
    let BootKind::Image(image) = boot.kind else {
        return Vec::new();
    };
    let disk = work_dir.join(DISK);
    let root = boot.root_fs();
    image
        .host_checks()
        .iter()
        .filter(|&&name| boot.expected.iter().any(|expected| expected == name))
        .map(|&name| {
            let start = Instant::now();
            let checked = if name == "disk::vfat_host" {
                disk::check_esp(work_dir)
            } else if name == "nixos::beside_disk" {
                disk::check_beside(&disk)
            } else if name.ends_with("::fsck") {
                root.fsck(&disk)
            } else if name.ends_with("::metadata") {
                disk::check_meta(&disk, &work_dir.join("meta"))
            } else {
                disk::check_written(root, &disk, "/written", &work_dir.join("written"))
            };
            match checked {
                Ok(()) => Raw::pass(name.to_string(), start.elapsed()),
                Err(reason) => Raw::fail(name.to_string(), Some(start.elapsed()), reason),
            }
        })
        .collect()
}

/// Fails if a CPU of Epitaph used more of its stack for interrupts than it
/// should. Linux and a kernel without debug assertions say nothing of it.
fn spares_interrupt_stacks(output: &str) -> Result<(), String> {
    match stacks::least_left(output.lines(), "interrupt") {
        Some(left) if left < SPARE_INTERRUPT_STACK => {
            Err(format!("a CPU left {left} bytes of its interrupt stack"))
        }
        _ => Ok(()),
    }
}

/// Fails if a kernel had to do without one of the machine's CPUs: the tests
/// may pass on fewer, but not for the machine that they are said to pass on.
fn starts_every_cpu(output: &str) -> Result<(), String> {
    let failure = |line: &str| {
        let (_, failure) = line.split_once("Epitaph cpu ")?;
        let (number, why) = failure.split_once(" failed ")?;
        number.parse::<usize>().ok()?;
        Some(format!("CPU {number} failed: {}", why.trim_end()))
    };
    match output.lines().find_map(failure) {
        Some(failure) => Err(failure),
        None => Ok(()),
    }
}

/// Fails if a thread that started the next kernel came close to the end of its
/// stack, by what the `log` of the boot says.
fn spares_leaving_stacks(log: &str) -> Result<(), String> {
    match stacks::least_left(log.lines(), "leaving") {
        Some(left) if left < SPARE_LEAVING_STACK => Err(format!(
            "a thread that started the next kernel left {left} bytes of its stack"
        )),
        Some(_) => Ok(()),
        None => Err("no kernel says what its last thread left of its stack".into()),
    }
}

/// Two adjacent priorities straddle the forwarding threshold, and a burst past
/// it is longer than what the terminal of the console holds.
fn check_console_level(output: &str) -> Raw {
    let name = CONSOLE_TEST.to_string();
    if !output.contains("console-level-error") {
        Raw::fail(name, None, "missing error on the console".into())
    } else if output.contains("console-level-warning") {
        Raw::fail(name, None, "warning exceeded the console level".into())
    } else if let Some(line) = (1001..=2000)
        .map(|number| format!("console-burst-{number}-end"))
        .find(|line| !output.contains(line))
    {
        Raw::fail(name, None, format!("{line} is not on the console"))
    } else {
        Raw::pass(name, Duration::ZERO)
    }
}

/// Whether the units of `userspace/tests/services` that say so on the
/// console as they stop did it in the reverse of the order they started in,
/// whether the processes of `leftover.service` ended by themselves, and
/// whether its program for the end of the system ran after them.
fn check_shutdown(output: &str) -> Raw {
    let name = SHUTDOWN_TEST.to_string();
    let said = |what: &str| -> Vec<&str> {
        let lines = output.lines();
        lines
            .filter_map(|line| line.trim().strip_prefix(what))
            .collect()
    };
    let stopped = said("stopped: ");
    let mut ended = said("ended: ");
    ended.sort_unstable();
    let last = said("last: ");
    if stopped != ["second", "first"] {
        Raw::fail(name, None, format!("the units that stopped: {stopped:?}"))
    } else if ended != ["shell", "suspended"] {
        Raw::fail(name, None, format!("the processes that ended: {ended:?}"))
    } else if last != ["poweroff", "marked", "survivor"] {
        Raw::fail(name, None, format!("what was there at the end: {last:?}"))
    } else {
        Raw::pass(name, Duration::ZERO)
    }
}

/// The disk image's file in a boot's work directory.
pub(super) const DISK: &str = "disk.img";

/// How the command line names the root partition. A machine's disks need
/// not come up in the order they are attached in, on Linux above all, so it
/// goes by what is on them. Between them the boots use each name Epitaph's
/// `/init` takes. A boot without a data disk gets no `root=`, for which Linux
/// would unpack the initramfs to a ramfs, which has no extended attributes,
/// instead of a tmpfs.
fn root_option(kernel: Kernel, disk: DiskDevice) -> String {
    match (kernel, disk) {
        (Kernel::Epitaph, DiskDevice::VirtioBlk) => format!("root=LABEL={ROOT_LABEL}"),
        (Kernel::Epitaph, DiskDevice::VirtioScsi) => format!("root=PARTUUID={ROOT_PARTUUID}"),
        _ => format!("root=UUID={ROOT_UUID}"),
    }
}

/// A card for each network driver, none of which reaches the host.
fn every_card() -> impl Iterator<Item = Card> {
    (0..).zip(Model::ALL).map(|(index, model)| Card {
        model,
        index,
        isolated: true,
        ..Card::default()
    })
}

/// Puts the kernels and the initramfs that `/libexec/kexec` starts into
/// `/etc` of `disk`, with the service manager that one of them runs and what
/// tells the devices of the machine apart.
fn set_next_kernels(boot: &Boot, disk: &Path, work_dir: &Path) -> Result<(), String> {
    let read = |path: &Path| {
        fs::read(path).map_err(|err| format!("failed to read {}: {err}", path.display()))
    };
    // Their debug information would be most of what each start reads.
    let load = |path: &Path| loadable_kernel(&read(path)?);
    let kernel = load(&kernel_path(boot.target, boot.kind))?;
    let other = load(&other_kernel_path(boot.target))?;
    let initramfs =
        initramfs_path(boot.target, boot.kernel, boot.kind).expect("a disk boot has an initramfs");
    let manager = manager_path(boot.target);
    let mut units = String::new();
    let dir = workspace_root().join("userspace/init/units");
    for entry in fs::read_dir(&dir)
        .map_err(|err| format!("failed to list {}: {err}", dir.display()))?
        .flatten()
    {
        let text = String::from_utf8_lossy(&read(&entry.path())?).into_owned();
        units += &format!("== {}\n{text}", entry.file_name().to_string_lossy());
    }
    let disks: String = KEXEC_DISKS
        .iter()
        .map(|(_, mib)| format!("{}\n", mib << 11))
        .collect();
    let cards: String = every_card().map(|card| card.mac() + "\n").collect();
    let small = work_dir.join("small.img");
    disk::make_small(&small, 7 << 20)?;
    let volume = work_dir.join("volume.img");
    disk::make_volume(&volume, 14 << 20)?;
    boot.root_fs().set_etc(
        disk,
        work_dir,
        &[
            ("kexec-kernel", &kernel),
            ("kexec-other-kernel", &other),
            ("kexec-initramfs", &read(&initramfs)?),
            ("kexec-manager", &read(&manager)?),
            ("kexec-units", units.as_bytes()),
            ("kexec-disks", disks.as_bytes()),
            ("kexec-cards", cards.as_bytes()),
            ("kexec-filesystem", &read(&small)?),
            // The rest of it is empty, as the disk is that gets it.
            ("kexec-volume", &read(&volume)?[..1 << 20]),
        ],
    )
}

/// The data disk at `image`.
pub(super) fn data_drive(image: &Path) -> Drive<'_> {
    Drive {
        id: "data",
        image,
        faults: None,
        boots: false,
        flushes: false,
        limit: None,
    }
}

/// The `blkdebug` configuration of the swap boot's small disk: writes of
/// the pages of `SWAP_FAILED_WRITES` fail, and reads of those of
/// `SWAP_FAILED_READS`, each request that covers the first sector of one.
fn faulty_swap_faults() -> String {
    let rule = |event: &str, page: u64| {
        format!(
            "[inject-error]\nevent = \"{event}\"\nerrno = \"5\"\nsector = \"{}\"\n",
            page * 8
        )
    };
    let writes = SWAP_FAILED_WRITES.map(|page| rule("write_aio", page));
    let reads = SWAP_FAILED_READS.map(|page| rule("read_aio", page));
    writes.chain(reads).collect()
}

/// A new file at `path` of `bytes` zeros, which take no room on the host
/// until written.
pub(super) fn blank_file(path: &Path, bytes: u64) -> Result<(), String> {
    let _ = fs::remove_file(path);
    fs::File::create(path)
        .and_then(|file| file.set_len(bytes))
        .map_err(|err| format!("failed to make {}: {err}", path.display()))
}

/// A copy of the disk image `from` in `work_dir`, for `boot` alone to write.
pub(super) fn copy_disk(boot: &Boot, from: &Path, work_dir: &Path) -> Result<PathBuf, String> {
    let disk = work_dir.join(DISK);
    copy_file(from, &disk)?;
    if boot.disk.logical_block() != 512 {
        disk::write_table(&disk, boot.disk.logical_block())?;
    }
    Ok(disk)
}

fn or_unreported(why: &str) -> &str {
    if why.is_empty() {
        "the suite never reported it"
    } else {
        why
    }
}

fn is_fatal(kernel: Kernel, line: &str) -> bool {
    FATAL
        .iter()
        .any(|&(k, pattern)| k == kernel && line.contains(pattern))
}

/// The end of `output`, without the line of addresses that the names of a
/// stopped kernel's calls stand for.
fn tail(output: &str) -> String {
    let lines: Vec<&str> = output
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| !line.trim().is_empty() && !line.starts_with(STOPPED))
        .collect();
    lines[lines.len().saturating_sub(TAIL_LINES)..]
        .iter()
        .map(|line| line.replace('\x1e', ""))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Runs the boot's scripts one after another against the console.
struct Driver<'a> {
    scripts: &'a [&'a Script],
    script: usize,
    step: usize,
    /// When the current step became current.
    step_since: Instant,
    /// What the script's time counts from: the start of a boot of its own, or
    /// its first step that was met in a boot that has other tests as well.
    script_since: Instant,
    /// Console text that earlier `expect` steps matched.
    consumed: usize,
    failure: Option<String>,
    results: Vec<Raw>,
}

impl<'a> Driver<'a> {
    fn new(scripts: &'a [&'a Script], now: Instant) -> Self {
        Self {
            scripts,
            script: 0,
            step: 0,
            step_since: now,
            script_since: now,
            consumed: 0,
            failure: None,
            results: Vec::new(),
        }
    }

    fn done(&self) -> bool {
        self.script == self.scripts.len()
    }

    /// Whether a step is waiting within its own timeout, which then governs
    /// instead of the idle timeout.
    fn waiting(&self, now: Instant) -> bool {
        match self.current() {
            Some(Step::Expect { timeout, .. } | Step::Reset { timeout, .. }) => {
                now.duration_since(self.step_since) <= scaled(*timeout)
            }
            _ => false,
        }
    }

    fn current(&self) -> Option<&Step> {
        self.scripts.get(self.script)?.steps.get(self.step)
    }

    /// Runs steps up to one that has to wait. True at a `report`, which the
    /// caller adds to the console's text before it goes on to the next step.
    fn poll(&mut self, text: &str, stdin: &mut ChildStdin, now: Instant) -> bool {
        while let Some(step) = self.current() {
            match step {
                Step::Send(bytes) => {
                    if let Err(err) = stdin.write_all(bytes).and_then(|()| stdin.flush()) {
                        self.failure = Some(format!("cannot type into the console: {err}"));
                    }
                }
                Step::Expect {
                    pattern,
                    least,
                    timeout,
                    line,
                } => {
                    let unread = &text[self.consumed.min(text.len())..];
                    let waited = now.duration_since(self.step_since);
                    match pattern.find_end(unread) {
                        Some(_) if waited + SEEN_LATE < *least => {
                            self.failure = Some(format!(
                                "line {line}: /{}/ came after {:.1} s, less than {} s",
                                pattern.as_str(),
                                waited.as_secs_f64(),
                                least.as_secs_f64()
                            ));
                        }
                        Some(end) => self.consumed += end,
                        None if waited > scaled(*timeout) => {
                            self.failure = Some(format!(
                                "line {line}: no output matched /{}/ within {} s{}",
                                pattern.as_str(),
                                scaled(*timeout).as_secs_f64(),
                                last_line(unread)
                            ));
                        }
                        None => return false,
                    }
                }
                Step::Report => return true,
                Step::Reset { timeout, line } => {
                    if now.duration_since(self.step_since) <= scaled(*timeout) {
                        return false;
                    }
                    self.failure = Some(format!(
                        "line {line}: no reset within {} s",
                        scaled(*timeout).as_secs_f64()
                    ));
                }
            }
            self.advance(now);
        }
        false
    }

    /// Whether the machine is to end in the current script.
    fn resets(&self) -> bool {
        self.scripts
            .get(self.script)
            .is_some_and(|script| script.resets())
    }

    /// Takes note that the machine ended, having printed `text`.
    fn ended(&mut self, text: &str, now: Instant) {
        let Some(Step::Reset { line, .. }) = self.current() else {
            return;
        };
        let unread = text[self.consumed.min(text.len())..].trim();
        if let Some(first) = unread.lines().next() {
            self.failure = Some(format!(
                "line {line}: printed before the reset: {}",
                first.trim()
            ));
        }
        self.advance(now);
    }

    fn advance(&mut self, now: Instant) {
        let script = self.scripts[self.script];
        if self.step == 0 && self.failure.is_none() && !script.is_alone() {
            self.script_since = now;
        }
        self.step += 1;
        self.step_since = now;
        if let Some(reason) = self.failure.take() {
            self.results.push(Raw::fail(
                script.name.clone(),
                Some(now.duration_since(self.script_since)),
                reason,
            ));
        } else if self.step < script.steps.len() {
            return;
        } else {
            self.results.push(Raw::pass(
                script.name.clone(),
                now.duration_since(self.script_since),
            ));
        }
        self.script += 1;
        self.step = 0;
        self.script_since = now;
    }

    /// The results, with scripts the boot did not get to failed by `why`.
    fn finish(mut self, why: &str) -> Vec<Raw> {
        for (index, script) in self.scripts.iter().enumerate().skip(self.script) {
            let reason = if index == self.script {
                format!("did not finish: {}", or_ended(why))
            } else {
                format!("not run: {}", or_ended(why))
            };
            self.results
                .push(Raw::fail(script.name.clone(), None, reason));
        }
        self.results
    }
}

fn or_ended(why: &str) -> &str {
    if why.is_empty() {
        "the boot ended"
    } else {
        why
    }
}

fn last_line(text: &str) -> String {
    text.lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .map(|line| format!("; last line: {}", line.trim().replace('\x1e', "")))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::super::expect::parse;
    use super::{starts_every_cpu, Driver};

    /// How long a script of two steps took, met 100 and 103 seconds after the
    /// start of its boot.
    fn time_of(script: &str) -> Option<Duration> {
        let script = parse("x", script, true).unwrap();
        let scripts = [&script];
        let start = Instant::now();
        let mut driver = Driver::new(&scripts, start);
        driver.advance(start + Duration::from_secs(100));
        driver.advance(start + Duration::from_secs(103));
        assert!(driver.done());
        driver.results[0].duration
    }

    #[test]
    fn a_script_beside_other_tests_does_not_count_the_time_of_those() {
        let beside = time_of("boot ktest\nexpect ready\nexpect echo\n");
        assert_eq!(beside, Some(Duration::from_secs(3)));
        let alone = time_of("boot ktest\noptions panic=1\nexpect ready\nexpect echo\n");
        assert_eq!(alone, Some(Duration::from_secs(103)));
    }

    #[test]
    fn says_which_cpu_is_missing() {
        let up = "[    0.1] Epitaph cpu 1 up hardware_id=0x1 clock_skew_ns=0\r\n";
        assert_eq!(starts_every_cpu(up), Ok(()));
        let failed = "[    1.2] Epitaph cpu 2 failed hardware_id=0x2: it did not start\r\n";
        let why = "CPU 2 failed: hardware_id=0x2: it did not start";
        assert_eq!(starts_every_cpu(&[up, failed].concat()), Err(why.into()));
    }
}
