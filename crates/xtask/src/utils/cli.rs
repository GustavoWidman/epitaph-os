use clap::{Parser, Subcommand};

use crate::test;

use crate::commands;
use crate::gen_abi;
use crate::platform::{AccelChoice, Target};

#[derive(Parser)]
#[command(disable_version_flag = true, arg_required_else_help = true)]
pub(crate) struct Cli {
    #[command(subcommand)]
    command: CommandLine,
}

impl Cli {
    pub(crate) fn run(self) -> Result<(), String> {
        match self.command {
            CommandLine::Build { target } => commands::build(target),
            CommandLine::Initramfs { target } => commands::initramfs(target),
            CommandLine::Image { target } => commands::image(target),
            CommandLine::Flash {
                target,
                destination,
                force,
            } => commands::flash(target, &destination, force),
            CommandLine::Run {
                target,
                accel,
                smp,
                disk,
                net,
            } => commands::run_qemu(target, accel, smp, disk, net),
            CommandLine::Test(options) => test::run(options),
            CommandLine::Lint => commands::lint(),
            CommandLine::GenAbi => gen_abi::gen_abi(),
        }
    }
}

#[derive(Subcommand)]
enum CommandLine {
    #[command(about = "Build the kernel for an architecture")]
    Build { target: Target },
    #[command(about = "Build the initramfs archive for an architecture")]
    Initramfs { target: Target },
    #[command(about = "Build a bootable systemd-boot disk image")]
    Image { target: Target },
    #[command(about = "Copy a built disk image to a file or block device")]
    Flash {
        target: Target,
        destination: String,
        #[arg(long)]
        force: bool,
    },
    #[command(about = "Build the boot image and run it in QEMU")]
    Run {
        target: Target,
        /// Whether the machine runs on the host's own CPUs.
        #[arg(long, value_enum, default_value_t)]
        accel: AccelChoice,
        /// CPUs of the machine.
        #[arg(long, default_value_t = commands::DEFAULT_CPUS, value_parser = clap::value_parser!(u32).range(1..))]
        smp: u32,
        /// The device the boot disk is on, when not the machine's own.
        #[arg(long, value_enum)]
        disk: Option<commands::DiskDevice>,
        /// Give the machine a network card on QEMU's user network.
        #[arg(long)]
        net: bool,
    },
    #[command(about = "Run the QEMU test suites on Epitaph and Linux")]
    Test(test::Options),
    #[command(about = "Check the format and the lints of every crate, workflow and script")]
    Lint,
    #[command(
        name = "gen-abi",
        about = "Generate the abi crate tables from the Linux headers"
    )]
    GenAbi,
}
