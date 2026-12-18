use clap::{Parser, Subcommand};

use crate::test;

use crate::commands::{self, Flavor};
use crate::gen_abi;
use crate::platform::Target;

/// Bytes in a QEMU size such as `512M` or `2G`.
pub(crate) fn bytes_of(size: &str) -> Result<u64, String> {
    let bad = || format!("expected a positive size such as 512M or 16G, got {size}");
    let (number, unit) = size
        .split_at_checked(size.len().saturating_sub(1))
        .ok_or_else(bad)?;
    let factor = match unit {
        "M" => 1 << 20,
        "G" => 1 << 30,
        _ => return Err(bad()),
    };
    let number: u64 = number.parse().map_err(|_| bad())?;
    number
        .checked_mul(factor)
        .filter(|&n| n > 0)
        .ok_or_else(bad)
}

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
    fn disk_size_requires_a_root_disk() {
        let run = ["xtask", "run", "aarch64", "--disk-size"];
        let parse = |more: &[&str]| Cli::try_parse_from(run.iter().chain(more));
        assert!(parse(&["16G", "--nixos", "machine.nix"]).is_ok());
        assert!(parse(&["512M", "--with", "curl"]).is_ok());
        assert_eq!(
            parse(&["16G"]).err().unwrap().kind(),
            ErrorKind::MissingRequiredArgument
        );
        for value in ["", "0G", "1.5G", "M", "512MB", "18446744073709551615G"] {
            assert_eq!(
                parse(&[value, "--with", "curl"]).err().unwrap().kind(),
                ErrorKind::ValueValidation
            );
        }
    }

    #[test]
    fn prebuilt_nixos_takes_its_own_root_disk() {
        let run = ["xtask", "run", "aarch64", "--nixos-system", "./result"];
        let parse = |more: &[&str]| Cli::try_parse_from(run.iter().chain(more));
        assert!(parse(&["--disk-size", "8G", "--net"]).is_ok());
        for args in [
            &["--ssh"][..],
            &["--with", "curl"],
            &["--nixos", "machine.nix"],
        ] {
            assert_eq!(
                parse(args).err().unwrap().kind(),
                ErrorKind::ArgumentConflict
            );
        }
    }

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
