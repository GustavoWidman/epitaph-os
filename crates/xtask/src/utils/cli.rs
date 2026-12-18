use clap::{Parser, Subcommand};

use crate::test;

use crate::commands::{self, Flavor};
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
            CommandLine::Image { target } => commands::image(target, Flavor::Debug),
            CommandLine::Flash {
                target,
                destination,
                force,
            } => commands::flash(target, &destination, force),
            CommandLine::Run(options) => commands::run_qemu(&options),
            CommandLine::Test(options) => test::run(options),
            CommandLine::Bench(options) => test::bench(options),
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
    Run(commands::RunOptions),
    #[command(about = "Run the QEMU test suites on Epitaph and Linux")]
    Test(test::Options),
    #[command(about = "Take the timings of tests on several kernels in turn and compare them")]
    Bench(test::BenchOptions),
    #[command(about = "Check the format and the lints of every crate, workflow and script")]
    Lint,
    #[command(
        name = "gen-abi",
        about = "Generate the abi crate tables from the Linux headers"
    )]
    GenAbi,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    #[test]
    fn nixos_takes_multiple_modules_but_no_package_disk() {
        let run = ["xtask", "run", "aarch64", "--nixos", "machine.nix"];
        let parse = |more: &[&str]| Cli::try_parse_from(run.iter().chain(more));
        assert!(parse(&["--nixos", "users.nix", "--net", "--screen"]).is_ok());
        for args in [&["--ssh"][..], &["--with", "curl"]] {
            assert_eq!(
                parse(args).err().unwrap().kind(),
                ErrorKind::ArgumentConflict
            );
        }
    }
}
