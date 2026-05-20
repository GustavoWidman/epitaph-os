use clap::{Parser, Subcommand};

use crate::commands;
use crate::platform::Target;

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
            CommandLine::Image { target } => commands::image(target),
            CommandLine::Flash {
                target,
                destination,
                force,
            } => commands::flash(target, &destination, force),
            CommandLine::Run { target } => commands::run_qemu(target),
            CommandLine::TestBoot { target } => commands::test_boot(target),
            CommandLine::TestException { target } => commands::test_exception(target),
            CommandLine::TestZombie { target } => commands::test_zombie(target),
        }
    }
}

#[derive(Subcommand)]
enum CommandLine {
    #[command(about = "Build the kernel for an architecture")]
    Build { target: Target },
    #[command(about = "Build a bootable systemd-boot disk image")]
    Image { target: Target },
    #[command(about = "Copy a built disk image to a file or block device")]
    Flash {
        target: Target,
        destination: String,
        #[arg(long)]
        force: bool,
    },
    #[command(about = "Run a bootable disk image in QEMU")]
    Run { target: Target },
    #[command(
        name = "test-boot",
        about = "Boot in QEMU and wait for the target boot marker"
    )]
    TestBoot { target: Target },
    #[command(
        name = "test-exception",
        about = "Boot in QEMU with exception-test and wait for the exception marker"
    )]
    TestException { target: Target },
    #[command(
        name = "test-zombie",
        about = "Boot in QEMU with zombie-test and complete the serial handshake"
    )]
    TestZombie { target: Target },
}
