//! `fsck.cairn`: checks a volume that is not mounted, and with `-r` does
//! first what a mount would: replays the log and frees what no name and no
//! process keeps.
#![forbid(unsafe_code)]

use cairn::Volume;
use cairn_tools::{explain, Image};
use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

const USAGE: &str = "\
usage: fsck.cairn [OPTION...] DEVICE
Checks every block of a Cairn volume and changes nothing.

  -r           recover from a crash first, as a mount does
  -o OFFSET    the volume starts so many bytes into the device
  -s SIZE      the volume has so many bytes
  -q           say nothing of a good volume
  -a, -n, -p, -y   accepted, and ignored";

/// What `fsck` says with its status.
const CORRECTED: u8 = 1;
const DAMAGED: u8 = 4;
const FAILED: u8 = 8;
const MISUSED: u8 = 16;

#[derive(Default)]
struct Options {
    recovers: bool,
    offset: u64,
    size: Option<u64>,
    quiet: bool,
    device: PathBuf,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut options = Options::default();
    let mut device = None;
    while let Some(arg) = args.next() {
        let mut number = || {
            let text = args.next().ok_or(format!("{arg} needs a value"))?;
            text.parse()
                .map_err(|_| format!("{text} is no number of bytes"))
        };
        match arg.as_str() {
            "-r" => options.recovers = true,
            "-o" => options.offset = number()?,
            "-s" => options.size = Some(number()?),
            "-q" => options.quiet = true,
            "-a" | "-n" | "-p" | "-y" => {}
            _ if arg.starts_with('-') => return Err(format!("there is no option {arg}")),
            _ if device.is_some() => return Err("there is more than one device".into()),
            _ => device = Some(arg.into()),
        }
    }
    options.device = device.ok_or("there is no device")?;
    Ok(options)
}

/// Returns whether there was anything to recover.
fn recover(image: Image) -> Result<bool, String> {
    let mut volume = Volume::mount(image).map_err(explain)?;
    volume.now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos() as i64);
    volume.release_orphans().map_err(explain)?;
    let was_saved = volume.is_saved();
    if !was_saved {
        volume.checkpoint().map_err(explain)?;
    }
    Ok(!was_saved)
}

fn main() -> ExitCode {
    let options = match parse(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(err) => {
            eprintln!("fsck.cairn: {err}\n{USAGE}");
            return ExitCode::from(MISUSED);
        }
    };
    let device = options.device.display();
    let path: &Path = &options.device;
    let open = |writes| Image::open(path, options.offset, options.size, writes);
    let mut status = 0;
    if options.recovers {
        let recovered = open(true)
            .map_err(|err| (FAILED, err.to_string()))
            .and_then(|image| recover(image).map_err(|err| (DAMAGED, err)));
        match recovered {
            Ok(false) => {}
            Ok(true) => {
                status = CORRECTED;
                if !options.quiet {
                    println!("{device}: recovered");
                }
            }
            Err((status, err)) => {
                eprintln!("fsck.cairn: {device}: {err}");
                return ExitCode::from(status);
            }
        }
    }
    let mut image = match open(false) {
        Ok(image) => image,
        Err(err) => {
            eprintln!("fsck.cairn: {device}: {err}");
            return ExitCode::from(FAILED);
        }
    };
    let report = cairn_check::check(&mut image);
    for error in &report.errors {
        eprintln!("{device}: {error}");
    }
    if !report.errors.is_empty() {
        return ExitCode::from(status | DAMAGED);
    }
    for part in &report.interrupted {
        // Of a commit that was on its way. A record or a superblock that went
        // bad looks the same, which only who knows about a crash can tell.
        println!("{device}: a write was cut off, which does no harm: {part}");
    }
    if report.is_clean() && !options.quiet {
        println!("{device}: clean");
    }
    ExitCode::from(status)
}
