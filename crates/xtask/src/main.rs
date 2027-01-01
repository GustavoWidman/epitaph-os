mod commands;
mod disk;
mod elf;
mod gdbstub;
mod gen_abi;
mod image;
mod initramfs;
mod installed;
mod linux_modules;
mod monitor;
mod names;
mod net;
mod nix_store;
mod nixos;
mod numbers;
mod pe;
mod picture;
mod platform;
mod products;
mod ssh;
mod stop;
mod test;
mod tree;
mod utils;

use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    match utils::Cli::try_parse() {
        Ok(cli) => match cli.run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            let code = match err.kind() {
                clap::error::ErrorKind::DisplayHelp
                | clap::error::ErrorKind::DisplayVersion
                | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
                    ExitCode::SUCCESS
                }
                _ => ExitCode::FAILURE,
            };
            err.print().expect("failed to print clap error");
            code
        }
    }
}
