//! What `kexec_file_load` takes for no kernel, and that nothing is loaded
//! after it. The kexec boot loads kernels that are some.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;

use cases::fail;
use cases::raw::{at, call, text, Sys, EBADF, EINVAL};

const UNLOAD: u64 = 1;
const ON_CRASH: u64 = 2;
const NO_INITRAMFS: u64 = 4;
/// Epitaph's own, which Linux does not know.
const KEEP_PROGRAMS: u64 = 1 << 31;
const CMD_KEXEC: u64 = 0x4558_4543;
const NO_KERNEL: i32 = if cfg!(target_arch = "aarch64") {
    EINVAL
} else {
    8 // ENOEXEC
};
const ETXTBSY: i32 = 26;

fn load(kernel: i64, flags: u64) -> Result<u64, i32> {
    let line = text("");
    let none = u64::MAX;
    call(
        Sys::kexec_file_load,
        [kernel as u64, none, 1, at(&line), flags],
    )
}

fn expect(what: &str, got: Result<u64, i32>, wanted: Result<u64, i32>) {
    if got != wanted {
        fail(format!("{what} gave {got:?}, not {wanted:?}"));
    }
    let loaded = fs::read_to_string("/sys/kernel/kexec_loaded");
    if loaded.as_deref().ok() != Some("0\n") {
        fail(format!("after {what}, kexec_loaded is {loaded:?}"));
    }
}

fn fd(file: &File) -> i64 {
    file.as_raw_fd().into()
}

fn main() {
    cases::namespaces::with_sys(|| {
        let path = "/tmp/kernel";
        fs::write(path, [0x55; 8192]).unwrap();
        let file = File::open(path).unwrap();
        expect("no kernel", load(fd(&file), NO_INITRAMFS), Err(NO_KERNEL));
        expect("a flag of nobody's", load(fd(&file), 1 << 20), Err(EINVAL));

        let writer = OpenOptions::new().write(true).open(path).unwrap();
        expect(
            "a file that somebody writes",
            load(fd(&file), 4),
            Err(ETXTBSY),
        );
        expect("a file not to read", load(fd(&writer), 4), Err(EBADF));
        drop(writer);

        fs::write(path, []).unwrap();
        expect("an empty file", load(fd(&file), NO_INITRAMFS), Err(EINVAL));
        fs::remove_file(path).unwrap();
        let directory = File::open("/tmp").unwrap();
        expect("a directory", load(fd(&directory), 4), Err(EINVAL));
        expect("no file", load(-1, NO_INITRAMFS), Err(EBADF));

        expect("an unload of nothing", load(-1, UNLOAD), Ok(0));
        let unload = load(-1, UNLOAD | KEEP_PROGRAMS);
        expect("an unload that keeps programs", unload, Err(EINVAL));
        let crash = load(fd(&directory), ON_CRASH | KEEP_PROGRAMS);
        expect("a crash that keeps programs", crash, Err(EINVAL));
        let restart = call(Sys::reboot, [0xfee1_dead, 672_274_793, CMD_KEXEC, 0]);
        expect("a start of nothing", restart, Err(EINVAL));
    });
}
