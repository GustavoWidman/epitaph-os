#![forbid(unsafe_code)]

use cairn_device::{Device, Error, Result};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    process::ExitCode,
};

struct Image(File, u32);

impl Device for Image {
    type Block = cairn_device::HeapBlock;

    fn blocks(&self) -> u32 {
        self.1
    }
    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()> {
        self.0
            .seek(SeekFrom::Start(sector * 512))
            .map_err(|_| Error::Io)?;
        self.0.read_exact(data).map_err(|_| Error::Io)
    }
    fn write_sectors(&mut self, _: u64, _: &[u8]) -> Result<()> {
        Err(Error::Io)
    }
    fn flush(&mut self) -> Result<()> {
        Err(Error::Io)
    }
}

fn main() -> std::io::Result<ExitCode> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [path] = args.as_slice() else {
        eprintln!("usage: cairn-check IMAGE");
        return Ok(ExitCode::from(2));
    };
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    if !len.is_multiple_of(4096) || len / 4096 > u64::from(u32::MAX) {
        eprintln!("invalid device length {len}");
        return Ok(ExitCode::FAILURE);
    }
    let report = cairn_check::check(&mut Image(file, (len / 4096) as u32));
    for issue in report.errors.iter().chain(&report.interrupted) {
        eprintln!("{issue}");
    }
    Ok(if report.is_clean() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
