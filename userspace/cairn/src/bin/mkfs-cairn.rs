//! `mkfs.cairn`: makes an empty volume, or one with the files of an archive.
#![forbid(unsafe_code)]

use cairn::{Format, Volume};
use cairn_tools::{explain, fill, Image};
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

const USAGE: &str = "\
usage: mkfs.cairn [OPTION...] DEVICE
Makes an empty Cairn volume on a block device or in a file.

  -L LABEL     name the volume
  -U UUID      identify the volume by UUID instead of at random
  -d ARCHIVE   put the files of a cpio archive (newc) on the volume
  -o OFFSET    start so many bytes into the device
  -s SIZE      take so many bytes instead of the rest of the device
  -f           overwrite whatever the device has
  -q           say nothing if all goes well";

#[derive(Default)]
struct Options {
    label: String,
    uuid: Option<[u8; 16]>,
    archive: Option<PathBuf>,
    offset: u64,
    size: Option<u64>,
    force: bool,
    quiet: bool,
    device: PathBuf,
}

/// 32 hexadecimal digits with dashes anywhere, or nowhere.
fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let digits: String = text.chars().filter(|&c| c != '-').collect();
    if digits.len() != 32 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(u128::from_str_radix(&digits, 16).ok()?.to_be_bytes())
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut options = Options::default();
    let mut device = None;
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        let number = |text: String| {
            text.parse()
                .map_err(|_| format!("{text} is no number of bytes"))
        };
        match arg.as_str() {
            "-L" => options.label = value()?,
            "-U" => {
                let text = value()?;
                let uuid = parse_uuid(&text).ok_or(format!("{text} is no UUID"))?;
                options.uuid = Some(uuid);
            }
            "-d" => options.archive = Some(value()?.into()),
            "-o" => options.offset = number(value()?)?,
            "-s" => options.size = Some(number(value()?)?),
            "-f" => options.force = true,
            "-q" => options.quiet = true,
            _ if arg.starts_with('-') => return Err(format!("there is no option {arg}")),
            _ if device.is_some() => return Err("there is more than one device".into()),
            _ => device = Some(arg.into()),
        }
    }
    options.device = device.ok_or("there is no device")?;
    Ok(options)
}

fn random() -> Result<[u8; 16], String> {
    let mut bits = [0; 16];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bits))
        .map_err(|err| format!("/dev/urandom: {err}"))?;
    Ok(bits)
}

/// A UUID of random bits, as RFC 9562 has version 4.
fn random_uuid() -> Result<[u8; 16], String> {
    let mut uuid = random()?;
    uuid[6] = uuid[6] & 0x0f | 0x40;
    uuid[8] = uuid[8] & 0x3f | 0x80;
    Ok(uuid)
}

fn dashed(uuid: [u8; 16]) -> String {
    let digits = format!("{:032x}", u128::from_be_bytes(uuid));
    let parts = [0..8, 8..12, 12..16, 16..20, 20..32];
    parts.map(|part| &digits[part]).join("-")
}

fn make(options: &Options) -> Result<(), String> {
    let device = options.device.display();
    let system = |err: std::io::Error| format!("{device}: {err}");
    let read = |path: &PathBuf| fs::read(path).map_err(|err| format!("{}: {err}", path.display()));
    let archive = options.archive.as_ref().map(read).transpose()?;
    let uuid = match options.uuid {
        Some(uuid) => uuid,
        None => random_uuid()?,
    };
    let path: &Path = &options.device;
    let image = Image::open(path, options.offset, options.size, true).map_err(system)?;
    if !options.force && image.is_in_use().map_err(system)? {
        return Err(format!(
            "{device} has something on it; -f makes a volume over it"
        ));
    }
    image.clear().map_err(system)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos() as i64);
    let bytes = image.bytes();
    let format = Format {
        uuid,
        label: options.label.as_bytes(),
        secret: random()?,
        now,
    };
    let mut volume = Volume::format(image, &format).map_err(|err| match err {
        cairn::Error::Corrupt | cairn::Error::Full => {
            format!("{device} is too small for a volume: it has {bytes} bytes")
        }
        cairn::Error::Invalid => format!("a label has at most {} bytes", cairn::LABEL),
        err => format!("{device}: {}", explain(err)),
    })?;
    if let Some(archive) = archive {
        fill(&mut volume, &archive)?;
    }
    volume
        .checkpoint()
        .map_err(|err| format!("{device}: {}", explain(err)))?;
    if !options.quiet {
        let usage = volume.usage();
        println!(
            "{device}: Cairn volume {} of {} MiB, {} MiB of them for files",
            dashed(uuid),
            bytes >> 20,
            (usage.available * cairn::BLOCK) >> 20
        );
    }
    Ok(())
}

fn main() -> ExitCode {
    let options = match parse(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(err) => {
            eprintln!("mkfs.cairn: {err}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match make(&options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("mkfs.cairn: {err}");
            ExitCode::FAILURE
        }
    }
}
