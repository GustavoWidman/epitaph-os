use std::env;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::Duration;

use clap::Args;

use super::disk::{drive_args, DiskDevice, Drive, RNG_ARGS};
use crate::commands::build::{build_service_manager, Compilers};
use crate::commands::image::{image, image_with};
use crate::commands::Flavor;
use crate::disk::{build_packages_disk, ROOT_LABEL};
use crate::image::set_kernel_options;
use crate::initramfs::build_disk_initramfs;
use crate::net::Card;
use crate::nix_store::fetch_packages;
use crate::nixos;
use crate::platform::{Accel, AccelChoice, Board, Target};
use crate::ssh;
use crate::stop::{describe_stop, stands_still};
use crate::utils::cli::bytes_of;
use crate::utils::{
    build_dir, copy_file, image_path_as_str, make_writable, path_as_str, required_env, sync,
};

/// The memory of a machine, as QEMU's `-m` takes it, unless its image needs
/// more.
pub(crate) const DEFAULT_MEMORY: &str = "512M";

/// The memory of a machine that boots from a root disk.
const DISK_MEMORY: &str = "4G";

/// The CPUs of a machine, as QEMU's `-smp` takes it, unless a boot asks for
/// another count.
pub(crate) const DEFAULT_CPUS: u32 = 4;

/// A machine for either kernel, but for its devices.
#[derive(Clone, Copy)]
pub(crate) struct Machine<'a> {
    pub(crate) target: Target,
    pub(crate) accel: Accel,
    /// The board, if not the usual one.
    pub(crate) board: Option<Board>,
    pub(crate) cpus: u32,
    /// As QEMU's `-m` takes it.
    pub(crate) memory: &'a str,
    /// The host finds all of it before the machine starts, not page by page
    /// as the machine uses it.
    pub(crate) memory_is_ready: bool,
}

impl Machine<'_> {
    /// QEMU with the machine's board, CPUs and memory.
    fn command(self) -> Command {
        let (program, board, emulated) = match self.target {
            Target::X86_64 => ("qemu-system-x86_64", "q35", X86_64_CPU),
            Target::Aarch64 => ("qemu-system-aarch64", "virt,gic-version=3", AARCH64_CPU),
        };
        let board = self.board.map_or(board, Board::machine);
        let accel = match self.board.is_some_and(Board::is_emulated) {
            true => Accel::Tcg,
            false => self.accel,
        };
        let memory = self.board.and_then(Board::memory).unwrap_or(self.memory);
        let cpu = match accel {
            Accel::Tcg => emulated,
            Accel::Kvm | Accel::Hvf => "host",
        };
        let mut command = Command::new(program);
        command
            .args(["-machine", board, "-accel", accel.qemu_option()])
            .args(["-cpu", cpu, "-smp", &self.cpus.to_string()])
            .args(["-m", memory])
            .args(self.memory_is_ready.then_some("-mem-prealloc"))
            .args(EXIT_WITH_XTASK);
        command
    }
}

/// The emulated x86_64 CPU of both kernels' machines. RDRAND lets Linux seed its
/// random pool at boot; without it, getrandom blocks for seconds after boot.
/// Epitaph reads its clock with RDTSCP. SMEP and SMAP keep each kernel from
/// running or touching user pages outside its user-access routines. The rest
/// makes it x86-64-v3, which programs are built for.
const X86_64_CPU: &str = concat!(
    "qemu64,+rdrand,+rdtscp,+smep,+smap",
    ",+ssse3,+sse4.1,+sse4.2,+popcnt,+cx16,+lahf-lm",
    ",+avx,+avx2,+bmi1,+bmi2,+f16c,+fma,+abm,+movbe,+xsave,+xsaveopt"
);
/// The emulated aarch64 CPU of both kernels' machines: an Armv8.2 core, which has
/// Privileged Access Never.
const AARCH64_CPU: &str = "neoverse-n1";

/// The serial console on this terminal, with what it shows in `log` too, and
/// QEMU's monitor behind Ctrl-A: `x` quits, `b` sends a break and `c` switches
/// to the monitor. Every other key, Ctrl-C too, goes to the machine.
fn interactive_args(log: &Path) -> Result<Vec<String>, String> {
    let chardev = format!(
        "stdio,id=console,mux=on,signal=off,logfile={}",
        path_as_str(log)?
    );
    let args = ["-chardev", &chardev];
    let console = ["-serial", "chardev:console", "-mon", "chardev=console"];
    Ok(args
        .into_iter()
        .chain(console)
        .map(str::to_string)
        .collect())
}

/// No window, the serial console on QEMU's stdin and stdout, and a machine
/// that exits instead of rebooting.
pub(crate) const HEADLESS: [&str; 5] = ["-display", "none", "-serial", "stdio", "-no-reboot"];

/// The same with a virtio console in place of the serial port, as some
/// hypervisors have it.
pub(crate) const HOST_CONSOLE: [&str; 11] = [
    "-display",
    "none",
    "-serial",
    "none",
    "-device",
    "virtio-serial-pci",
    "-chardev",
    "stdio,id=host",
    "-device",
    "virtconsole,chardev=host",
    "-no-reboot",
];

/// What gives a machine a screen that the firmware sets up. The board of
/// x86_64 has one of its own.
pub(super) fn screen_args(target: Target) -> &'static [&'static str] {
    match target {
        Target::X86_64 => &[],
        Target::Aarch64 => &["-device", "ramfb"],
    }
}

/// What `cargo xtask run` boots, and on which machine.
#[derive(Args)]
pub(crate) struct RunOptions {
    target: Target,
    /// Whether the machine runs on the host's own CPUs.
    #[arg(long, value_enum, default_value_t)]
    accel: AccelChoice,
    /// CPUs of the machine.
    #[arg(long, default_value_t = DEFAULT_CPUS, value_parser = clap::value_parser!(u32).range(1..))]
    smp: u32,
    /// Memory of the machine, as `2G` or `512M`: 512M, or 4G with packages or NixOS.
    #[arg(long)]
    memory: Option<String>,
    /// Size of the root filesystem with NixOS or --with, as `512M` or `16G`.
    #[arg(long, value_name = "SIZE", value_parser = bytes_of, requires = "root")]
    disk_size: Option<u64>,
    /// The device the disks are on, when the boot disk is not on the
    /// machine's own.
    #[arg(long, value_enum)]
    disk: Option<DiskDevice>,
    /// Give the machine a network card on QEMU's user network. With
    /// NixOS, also forward a port on localhost to port 22.
    #[arg(long)]
    net: bool,
    /// Choose the PCI network card. Implies --net.
    #[arg(long, value_enum)]
    card: Option<crate::net::Model>,
    /// Boot into a disk with these packages of nixpkgs, as in
    /// `--with python3,curl`.
    #[arg(long, value_delimiter = ',', value_name = "PACKAGES", group = "root")]
    with: Vec<String>,
    /// Boot a fresh NixOS disk on every run. Repeat for more module files.
    #[arg(long, value_name = "FILE", group = "root", conflicts_with = "ssh")]
    nixos: Vec<PathBuf>,
    /// Boot a fresh disk from a prebuilt NixOS system (system.build.toplevel).
    #[arg(long, value_name = "PATH", group = "root", conflicts_with = "ssh")]
    nixos_system: Option<PathBuf>,
    /// Run sshd, for this host alone to log in as root without a password.
    /// Implies `--net` and `--with openssh`, and the machine says how to
    /// reach it.
    #[arg(long)]
    ssh: bool,
    /// Show the machine's screen in a window.
    #[arg(long)]
    screen: bool,
    /// Build the kernel without its debug assertions.
    #[arg(long)]
    release: bool,
}

/// Builds the boot image from the current tree, then boots it with the
/// serial console on this terminal. With packages or NixOS the machine
/// mounts a second disk as its root.
pub(crate) fn run_qemu(options: &RunOptions) -> Result<(), String> {
    let target = options.target;
    let mut packages = options.with.clone();
    if options.ssh {
        packages.push(ssh::PACKAGE.to_string());
    }
    let has_nixos = options.nixos_system.is_some() || !options.nixos.is_empty();
    let has_root = has_nixos || !packages.is_empty();
    let memory = match has_root {
        true => DISK_MEMORY,
        false => DEFAULT_MEMORY,
    };
    let machine = Machine {
        target,
        accel: options.accel.of(target)?,
        board: None,
        cpus: options.smp,
        memory: options.memory.as_deref().unwrap_or(memory),
        memory_is_ready: false,
    };
    let flavor = match options.release {
        true => Flavor::Release,
        false => Flavor::Debug,
    };
    let mut kernel_options = if options.screen {
        vec!["console=tty0".to_string(), "TERM=linux".to_string()]
    } else {
        let mut options = terminal_options();
        options.push(target.serial_console().to_string());
        options
    };
    let mut card = options.net.then(Card::default);
    if let Some(model) = options.card {
        card.get_or_insert_default().model = model;
    }
    let root = if has_root {
        let initramfs = build_disk_initramfs(target, "run", &[])?;
        let compilers = Compilers::new(target, Flavor::Release);
        let root = if has_nixos {
            let image = build_dir(target).join("run-nixos.img");
            let profile = match &options.nixos_system {
                Some(path) => nixos::prebuilt(path)?,
                None => nixos::build_profile(target, &options.nixos, card.is_some())?,
            };
            nixos::build_machine(&compilers, profile, &image, options.disk_size)?;
            image
        } else {
            let store = fetch_packages(target, &packages)?;
            let host_key = options.ssh.then(ssh::host_key).transpose()?;
            let manager = build_service_manager(&compilers, &[])?;
            build_packages_disk(
                target,
                &manager,
                &store,
                host_key.as_deref(),
                options.disk_size,
            )?
        };
        sync(&root)?;
        image_with(target, flavor, &initramfs)?;
        kernel_options.push(format!("root=LABEL={ROOT_LABEL}"));
        Some(root)
    } else {
        image(target, flavor)?;
        None
    };

    if options.ssh || (has_nixos && card.is_some()) {
        let port = ssh::host_port()?;
        if has_nixos {
            eprintln!(
                "forwarding 127.0.0.1:{port} to guest port {}",
                ssh::GUEST_PORT
            );
        } else {
            kernel_options.push(format!("ssh={port}"));
        }
        card.get_or_insert_default().hostfwd = Some((port, ssh::GUEST_PORT));
    }

    let dir = build_dir(target);
    let firmware_vars = prepare_firmware_vars(target, &dir)?;
    let runtime_image = prepare_runtime_image(&dir, &target.image_path())?;
    set_kernel_options(target, &runtime_image, &kernel_options.join(" "), &dir)?;

    let boot = Drive {
        id: "boot",
        image: &runtime_image,
        faults: None,
        boots: true,
        flushes: true,
        limit: None,
    };
    let root = root.as_deref().map(|image| Drive {
        id: "root",
        image,
        boots: false,
        flushes: false,
        ..boot
    });
    let disks = match options.disk {
        Some(device) => {
            let mut boot = boot;
            let mut disks = Vec::new();
            if target == Target::Aarch64 && device == DiskDevice::Sata {
                // The virt board's firmware cannot boot from AHCI. Give it a
                // private copy of the ESP on virtio-mmio, as in test boots.
                let esp = dir.join("sata-esp.img");
                copy_file(&runtime_image, &esp)?;
                disks = boot_disk_args(target, None, &esp)?;
                boot.boots = false;
            }
            let drives: Vec<Drive> = [Some(boot), root].into_iter().flatten().collect();
            disks.extend(drive_args(target, device, &drives)?);
            disks
        }
        None => {
            let mut disks = boot_disk_args(target, None, &runtime_image)?;
            disks.extend(drive_args(target, DiskDevice::VirtioBlk, root.as_slice())?);
            disks
        }
    };
    let mut command = qemu_command(machine, &firmware_vars, &disks)?;
    if let Some(card) = card {
        command.args(card.args());
    } else if has_nixos {
        // QEMU would otherwise supply a network of its own to dhcpcd.
        command.args(["-nic", "none"]);
    }
    command.args(RNG_ARGS);
    if options.screen && target == Target::Aarch64 {
        command.args([
            "-device",
            "qemu-xhci,id=input",
            "-device",
            "usb-kbd,bus=input.0,port=1",
        ]);
    }
    match options.screen {
        true => command.args(screen_args(target)),
        false => command.args(["-display", "none"]),
    };
    // A build while the machine runs replaces the kernel that its addresses
    // are from.
    let kernel = dir.join("kernel-running.elf");
    copy_file(&target.kernel_output_path(flavor), &kernel)?;
    let console = dir.join("console.log");
    match run_interactive(command, &console)? {
        End::Exited(status) if status.success() => Ok(()),
        End::Exited(status) => Err(format!("qemu exited with {status}")),
        End::Stopped(said) => {
            let calls = describe_stop(&said, &kernel).map(|stop| stop.report);
            Err(format!(
                "the kernel stopped in\n{}and {} has what the console showed",
                calls.unwrap_or_default(),
                console.display()
            ))
        }
    }
}

/// Why a machine is no more.
enum End {
    Exited(ExitStatus),
    /// Its kernel stopped, with this at the end of the console.
    Stopped(String),
}

/// Runs the machine of `command` on this terminal until QEMU exits, or the
/// kernel stops for good. The console goes to `log` too.
fn run_interactive(mut command: Command, log: &Path) -> Result<End, String> {
    let read = |err| format!("failed to read {}: {err}", log.display());
    let wait = |err| format!("failed to wait for qemu: {err}");
    // QEMU empties the file and writes to it, so it is there to be read.
    let mut printed = File::create(log)
        .and_then(|_| File::open(log))
        .map_err(read)?;
    let mut qemu = command
        .args(interactive_args(log)?)
        .spawn()
        .map_err(|err| format!("failed to start qemu: {err}"))?;
    let mut end = Vec::new();
    loop {
        if let Some(status) = qemu.try_wait().map_err(wait)? {
            return Ok(End::Exited(status));
        }
        thread::sleep(CONSOLE_POLL);
        let grown = printed.read_to_end(&mut end).map_err(read)? > 0;
        end.drain(..end.len().saturating_sub(CONSOLE_END));
        let said = String::from_utf8_lossy(&end);
        if !grown && stands_still(&said) {
            // On this signal, QEMU gives the terminal its settings back.
            // SAFETY: no memory is involved, and the child was not waited
            // for, so the pid is still its own.
            unsafe { libc::kill(qemu.id() as libc::pid_t, libc::SIGTERM) };
            qemu.wait().map_err(wait)?;
            return Ok(End::Stopped(said.into_owned()));
        }
    }
}

/// How often the console is looked at for a stopped kernel.
const CONSOLE_POLL: Duration = Duration::from_millis(200);
/// How much of its end is.
const CONSOLE_END: usize = 16 << 10;

/// What the kernel's command line tells `/init` of this terminal: its type
/// and its size, which a serial console knows nothing of.
fn terminal_options() -> Vec<String> {
    let term = env::var("TERM")
        .ok()
        .filter(|term| !term.is_empty() && !term.contains(char::is_whitespace));
    let size = Command::new("stty")
        .arg("size")
        .stdin(Stdio::inherit())
        .stderr(Stdio::null())
        .output()
        .ok()
        .and_then(|output| {
            let text = String::from_utf8(output.stdout).ok()?;
            let (rows, columns) = text.trim().split_once(' ')?;
            let (rows, columns): (u16, u16) = (rows.parse().ok()?, columns.parse().ok()?);
            (rows > 0 && columns > 0).then(|| format!("terminal={rows}x{columns}"))
        });
    term.map(|term| format!("TERM={term}"))
        .into_iter()
        .chain(size)
        .collect()
}

/// Copies `source` into `dir`, since QEMU writes to the image it boots.
pub(crate) fn prepare_runtime_image(dir: &Path, source: &Path) -> Result<PathBuf, String> {
    let destination = dir.join("qemu-epitaph.img");
    if destination.exists() {
        fs::remove_file(&destination)
            .map_err(|err| format!("failed to remove {}: {err}", destination.display()))?;
    }
    fs::copy(source, &destination).map_err(|err| {
        format!(
            "failed to copy {} to {}: {err}",
            source.display(),
            destination.display()
        )
    })?;
    Ok(destination)
}

pub(crate) fn prepare_firmware_vars(target: Target, dir: &Path) -> Result<PathBuf, String> {
    let destination = dir.join(target.firmware_vars_name());
    let source = required_env(target.firmware_vars_env())?;
    fs::create_dir_all(dir).map_err(|err| format!("failed to create {}: {err}", dir.display()))?;

    if destination.exists() {
        make_writable(&destination)?;
        fs::remove_file(&destination)
            .map_err(|err| format!("failed to remove {}: {err}", destination.display()))?;
    }

    fs::copy(&source, &destination).map_err(|err| {
        format!(
            "failed to copy firmware vars from {} to {}: {err}",
            source.display(),
            destination.display()
        )
    })?;
    make_writable(&destination)?;

    Ok(destination)
}

/// The firmware of a machine, which keeps its variables in `vars`.
pub(crate) fn firmware_args(target: Target, vars: &Path) -> Result<Vec<String>, String> {
    let code = required_env(target.firmware_code_env())?;
    Ok(vec![
        "-drive".into(),
        format!(
            "if=pflash,format=raw,readonly=on,file={}",
            path_as_str(&code)?
        ),
        "-drive".into(),
        format!("if=pflash,format=raw,file={}", path_as_str(vars)?),
    ])
}

/// QEMU booting `machine` through the firmware from one of the disks that
/// `disks` attaches.
pub(crate) fn qemu_command(
    machine: Machine,
    firmware_vars: &Path,
    disks: &[String],
) -> Result<Command, String> {
    let mut command = machine.command();
    let work_dir = firmware_vars.parent().unwrap_or(Path::new("."));
    let firmware = match machine.board {
        Some(board) => board.firmware_args(work_dir)?,
        None => None,
    };
    command.args(match firmware {
        Some(args) => args,
        None => firmware_args(machine.target, firmware_vars)?,
    });
    command.args(disks);
    command.args(NO_BOOT_MENU);
    Ok(command)
}

/// The boot image at `image_path` on a device of the machine's own: on
/// aarch64's `virt` one that is not on PCI, which Epitaph does not see, and on
/// `sbsa-ref` a disk of its SATA controller, which is not on PCI either.
pub(crate) fn boot_disk_args(
    target: Target,
    board: Option<Board>,
    image_path: &Path,
) -> Result<Vec<String>, String> {
    let model = match (target, board) {
        (_, Some(Board::SbsaRef)) => "ide-hd",
        (Target::X86_64, _) => "virtio-blk-pci",
        (Target::Aarch64, _) => "virtio-blk-device",
    };
    Ok(vec![
        "-drive".into(),
        format!(
            "if=none,format=raw,file={},id=esp",
            image_path_as_str(image_path)?
        ),
        "-device".into(),
        format!("{model},drive=esp,bootindex=0"),
    ])
}

/// QEMU exits when xtask does, however it dies: a killed xtask runs none of
/// its own cleanup.
const EXIT_WITH_XTASK: [&str; 2] = ["-run-with", "exit-with-parent=on"];

/// The aarch64 firmware otherwise waits five seconds for a key that opens its
/// menu.
const NO_BOOT_MENU: [&str; 2] = ["-boot", "menu=on,splash-time=0"];

/// Every test timeout is multiplied by `EPITAPH_TIMEOUT_SCALE`, for hosts
/// whose QEMU runs slower.
pub(crate) fn scaled(duration: Duration) -> Duration {
    let scale = env::var("EPITAPH_TIMEOUT_SCALE")
        .ok()
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|scale| *scale > 0.0)
        .unwrap_or(1.0);
    duration.mul_f64(scale)
}

/// QEMU booting Linux directly on `machine`, with `initramfs` as its root,
/// `options` added to its command line and the disks that `disks` attaches.
pub(crate) fn linux_command(
    machine: Machine,
    initramfs: &Path,
    options: &str,
    disks: &[String],
) -> Result<Command, String> {
    let kernel = required_env(machine.target.linux_kernel_env())?;
    // Apple's CPUs have streaming vectors and no others, where gdb fails to
    // read a program's vector registers and shows none of its frames.
    let console = match machine.target {
        Target::X86_64 => "ttyS0",
        Target::Aarch64 => "ttyAMA0 arm64.nosme",
    };
    let mut command = machine.command();
    command.args([
        "-kernel",
        path_as_str(&kernel)?,
        "-initrd",
        path_as_str(initramfs)?,
        "-append",
        // A panic reboots at once, which `-no-reboot` turns into an exit.
        // Nothing less goes to the console, where it would land amid the
        // lines of a test. No namespace gets a tunnel that nobody made.
        &format!("console={console} panic=-1 loglevel=3 fb_tunnels=none {options}"),
    ]);
    command.args(disks);
    Ok(command)
}
