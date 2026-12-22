//! `RWF_NOWAIT` on a file of a tmpfs and of an overlay: `EOPNOTSUPP` for
//! reads and writes, by a call and in a ring, with nothing written.

use std::fs::{self, OpenOptions};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::namespaces::{mount, umount};
use cases::overlays::Layers;
use cases::raw::{call, Sys, EOPNOTSUPP};
use cases::uring::{Op, Ring, Sqe, Vector};

const RWF_NOWAIT: u32 = 8;
const DIR: &str = "/tmp/nowait_tmpfs";

fn refuses(path: &str) {
    let what = |step: &str| format!("{step} of {path}");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(true);
    let file = must(options.open(path), path);
    let told = |sys, bytes: &[u8]| {
        let vector = Vector::of(bytes);
        let [fd, vector] = [file.as_raw_fd() as u64, &raw const vector as u64];
        call(sys, [fd, vector, 1, 0, 0, u64::from(RWF_NOWAIT)])
    };
    let ring = Ring::new(1);
    let mut buffer = *b"data";

    let write = Sqe::new(Op::WRITE, 1).on(&file).from(&buffer);
    let got = told(Sys::pwritev2, &buffer);
    expect(got, Err(EOPNOTSUPP), &what("pwritev2"));
    let got = ring.run(write.op_flags(RWF_NOWAIT));
    expect(got, -EOPNOTSUPP, &what("a write in a ring"));
    let size = must(file.metadata(), "fstat").len();
    expect(size, 0, &what("the size"));
    expect(ring.run(write), 4, &what("a write that may wait"));

    let got = told(Sys::preadv2, &buffer);
    expect(got, Err(EOPNOTSUPP), &what("preadv2"));
    let read = Sqe::new(Op::READ, 1).on(&file).into(&mut buffer);
    let got = ring.run(read.op_flags(RWF_NOWAIT));
    expect(got, -EOPNOTSUPP, &what("a read in a ring"));
    expect(ring.run(read), 4, &what("a read that may wait"));
}

fn main() {
    must(fs::create_dir_all(DIR), DIR);
    must(mount("tmpfs", DIR, "tmpfs", 0), "mount a tmpfs");
    refuses(&format!("{DIR}/file"));
    let layers = Layers::new(DIR);
    layers.mount("");
    refuses(&layers.at("merged/file"));
    layers.unmount();
    must(umount(DIR, 0), "umount");
    must(fs::remove_dir(DIR), "remove");
}
