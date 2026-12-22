//! `/dev/null`, `/dev/zero`, `/dev/full` and `/dev/urandom` have no size and
//! no position: `lseek` works on them and stays at 0, and `pread` and `pwrite`
//! work at any offset but a negative one. `/dev/full` has no room.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

use cases::fail;
use cases::identity::expect;
use cases::raw::{call, Sys};

const EINVAL: i32 = 22;
const ENOSPC: i32 = 28;

fn main() {
    for (path, has) in [
        ("/dev/null", 0),
        ("/dev/zero", 8),
        ("/dev/full", 8),
        ("/dev/urandom", 8),
    ] {
        let mut options = OpenOptions::new();
        let opened = options.read(true).write(true).open(path);
        let mut file = opened.unwrap_or_else(|err| fail(format!("opening {path}: {err}")));
        let written = file.write(b"words").map_err(|err| err.raw_os_error());
        let takes = match path {
            "/dev/full" => Err(Some(ENOSPC)),
            _ => Ok(5),
        };
        expect(written, takes, path);
        for to in [SeekFrom::Start(0), SeekFrom::End(0), SeekFrom::Current(0)] {
            let at = file.seek(to).map_err(|err| err.raw_os_error());
            expect(at, Ok(0), &format!("{path} after seeking to {to:?}"));
        }
        let mut bytes = [1; 8];
        expect(file.read(&mut bytes).ok(), Some(has), path);
        for offset in [0, 1 << 40] {
            let what = format!("{path} at {offset}");
            let written = file.write_at(b"words", offset);
            expect(written.map_err(|err| err.raw_os_error()), takes, &what);
            let read = file.read_at(&mut bytes, offset);
            expect(read.map_err(|err| err.raw_os_error()), Ok(has), &what);
        }
        let args = [file.as_raw_fd() as u64, bytes.as_mut_ptr() as u64, 8, !0];
        expect(call(Sys::pread64, args), Err(EINVAL), "a negative offset");
    }
}
