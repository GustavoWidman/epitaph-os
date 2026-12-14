use clap::{Parser, Subcommand};

use crate::tests;

use crate::commands;
use crate::gen_abi;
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
            CommandLine::Initramfs { target } => commands::initramfs(target),
            CommandLine::Image { target } => commands::image(target),
            CommandLine::Flash {
                target,
                destination,
                force,
            } => commands::flash(target, &destination, force),
            CommandLine::Run { target } => commands::run_qemu(target),
            CommandLine::Test { filters, list } => tests::run(&filters, list),
            CommandLine::TestBoot { target } => tests::run_boot_alias(target),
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
    #[command(about = "Run a bootable disk image in QEMU")]
    Run { target: Target },
    #[command(about = "Run the QEMU end-to-end test suite")]
    Test {
        #[arg(long)]
        list: bool,
        filters: Vec<String>,
    },
    #[command(name = "test-boot", about = "Alias for `test boot::<target>`")]
    TestBoot { target: Target },
    #[command(
        name = "gen-abi",
        about = "Generate the abi crate tables from the Linux headers"
    )]
    GenAbi,
}
