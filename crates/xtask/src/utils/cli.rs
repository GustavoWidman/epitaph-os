use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::test;

use crate::commands::{self, Compilers, Flavor};
use crate::gen_abi;
use crate::numbers;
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
            CommandLine::Image {
                target,
                with,
                package,
            } => match with.as_slice() {
                [] => commands::image(target, Flavor::Debug),
                packages => commands::disk(target, packages, package.as_deref()),
            },
            CommandLine::Flash {
                target,
                destination,
                force,
            } => commands::flash(target, &destination, force),
            CommandLine::Package {
                target,
                directory,
                part,
            } => commands::package(&Compilers::new(target, Flavor::Release), &part, &directory),
            CommandLine::Run(options) => commands::run_qemu(&options),
            CommandLine::Test(options) => test::run(options),
            CommandLine::Products {
                directory,
                boots_on,
                share,
                options,
            } => test::products(options, boots_on, share, &directory),
            CommandLine::Bench(options) => test::bench(options),
            CommandLine::Lint { quick } => commands::lint(quick),
            CommandLine::Host {
                part,
                names,
                no_run,
            } => commands::host(part, &names, no_run),
            CommandLine::GenAbi => gen_abi::gen_abi(),
            CommandLine::Numbers => numbers::numbers(),
        }
    }
}

#[derive(Subcommand)]
enum CommandLine {
    #[command(about = "Build the kernel for an architecture")]
    Build { target: Target },
    #[command(about = "Build the initramfs archive for an architecture")]
    Initramfs { target: Target },
    #[command(about = "Build a bootable disk image")]
    Image {
        target: Target,
        /// Build one disk that boots into a shell with these packages of
        /// nixpkgs, as in `--with nix,curl`.
        #[arg(long, value_delimiter = ',', value_name = "PACKAGES")]
        with: Vec<String>,
        /// Take what `cargo xtask package` put in this directory, and build no kernel.
        #[arg(long, value_name = "DIR", requires = "with")]
        package: Option<PathBuf>,
    },
    #[command(about = "Copy a built disk image to a file or block device")]
    Flash {
        target: Target,
        destination: String,
        #[arg(long)]
        force: bool,
    },
    #[command(about = "Build what an installed machine takes, into a directory")]
    Package {
        target: Target,
        directory: PathBuf,
        /// Build this part alone. Repeat for more.
        #[arg(long, value_enum)]
        part: Vec<commands::Part>,
    },
    #[command(about = "Build the boot image and run it in QEMU")]
    Run(commands::RunOptions),
    #[command(about = "Run the QEMU test suites on Epitaph and Linux")]
    Test(test::Options),
    /// Make what the compilers make for tests, into a directory from which `cargo
    /// xtask test --products` boots them.
    Products {
        directory: PathBuf,
        /// The machine that boots them, if it is not this one: Linux on this
        /// architecture.
        #[arg(long, value_name = "ARCH")]
        boots_on: Option<Target>,
        /// Make this share alone. The files of all shares together are the
        /// products.
        #[arg(long, value_enum, default_value = "all")]
        share: test::Share,
        /// The tests, as `cargo xtask test` takes them.
        #[command(flatten)]
        options: test::Options,
    },
    #[command(about = "Take the timings of tests on several kernels in turn and compare them")]
    Bench(test::BenchOptions),
    #[command(about = "Check the format and the lints of every crate, workflow and script")]
    Lint {
        /// Check the kernel with no feature and with all of them, instead of
        /// with each set of features that it is built with.
        #[arg(long)]
        quick: bool,
    },
    #[command(about = "Run every test that runs on the host, as CI does")]
    Host {
        /// Run this part alone, as each machine of CI does.
        #[arg(long, value_enum)]
        part: Option<commands::HostPart>,
        /// Run the tests of these crates and these scripts in Python alone.
        names: Vec<String>,
        /// Build the tests and run none.
        #[arg(long)]
        no_run: bool,
    },
    #[command(
        name = "gen-abi",
        about = "Generate the abi crate tables from the Linux headers"
    )]
    GenAbi,
    #[command(about = "Write the tables and charts of the documents from their numbers")]
    Numbers,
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

    #[test]
    fn soak_options_parse_and_validate_combinations() {
        let base = ["xtask", "test", "disk::uring_stress"];
        let parse = |more: &[&str]| Cli::try_parse_from(base.iter().chain(more));

        assert!(parse(&["--repeat", "16"]).is_ok());
        assert!(parse(&["--for", "30m"]).is_ok());
        assert!(parse(&["--for", "8h", "--vary-smp"]).is_ok());
        assert!(parse(&["--repeat", "16", "--for", "1h30m", "--vary-smp"]).is_ok());
        assert!(parse(&[
            "--arch",
            "aarch64",
            "--kernel",
            "epitaph",
            "--accel",
            "native",
            "--repeat",
            "16",
            "--vary-smp"
        ])
        .is_ok());
        assert!(parse(&["--repeat", "5", "--cpus", "2"]).is_ok());

        // --vary-smp requires --repeat or --for.
        assert_eq!(
            parse(&["--vary-smp"]).err().unwrap().kind(),
            ErrorKind::MissingRequiredArgument
        );
        // --vary-smp conflicts with --cpus.
        assert_eq!(
            parse(&["--repeat", "4", "--vary-smp", "--cpus", "4"])
                .err()
                .unwrap()
                .kind(),
            ErrorKind::ArgumentConflict
        );
        // --profile conflicts with soak options.
        assert_eq!(
            parse(&["--repeat", "4", "--profile"]).err().unwrap().kind(),
            ErrorKind::ArgumentConflict
        );
        assert_eq!(
            parse(&["--for", "10m", "--profile"]).err().unwrap().kind(),
            ErrorKind::ArgumentConflict
        );
        // Zero and malformed values are rejected.
        for bad in [&["--repeat", "0"][..], &["--for", "0m"], &["--for", "abc"]] {
            assert_eq!(
                parse(bad).err().unwrap().kind(),
                ErrorKind::ValueValidation,
                "expected value validation error for {bad:?}"
            );
        }
    }
}
