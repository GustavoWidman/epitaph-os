//! `/dev/null`, `/dev/zero` and `/dev/urandom` have no size and no position:
//! `lseek` works on them and stays at 0.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};

use cases::fail;
use cases::identity::expect;

fn main() {
    for (path, has) in [("/dev/null", 0), ("/dev/zero", 8), ("/dev/urandom", 8)] {
        let mut options = OpenOptions::new();
        let opened = options.read(true).write(true).open(path);
        let mut file = opened.unwrap_or_else(|err| fail(format!("opening {path}: {err}")));
        expect(file.write(b"words").ok(), Some(5), path);
        for to in [SeekFrom::Start(0), SeekFrom::End(0), SeekFrom::Current(0)] {
            let at = file.seek(to).map_err(|err| err.raw_os_error());
            expect(at, Ok(0), &format!("{path} after seeking to {to:?}"));
        }
        let mut bytes = [1; 8];
        expect(file.read(&mut bytes).ok(), Some(has), path);
    }
}
