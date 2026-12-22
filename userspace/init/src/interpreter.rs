//! Re-enter the static service manager after the kernel applies exec-time
//! credentials. Neither the image nor the program needs a path in the unit.
use crate::sys;
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use unit::config::program::{Program, MAX_BYTES};
use unit::words::Environment;

pub const FLAG: &str = "--epitaph-service-program";

pub struct Image {
    binary: OwnedFd,
    data: OwnedFd,
}

impl Image {
    pub fn prepare(program: &Program, above: RawFd) -> io::Result<Self> {
        let binary = sys::dup_above(File::open("/proc/self/exe")?.as_raw_fd(), above)?;
        let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
        // SAFETY: the name is NUL-terminated and the result is a new fd.
        let fd = sys::owned(unsafe { libc::memfd_create(c"service-program".as_ptr(), flags) })?;
        let mut file = File::from(fd);
        file.write_all(program.encoded().as_bytes())?;
        file.rewind()?;
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        // SAFETY: F_ADD_SEALS takes an integer mask.
        sys::check(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) })?;
        let data = sys::dup_above(file.as_raw_fd(), above)?;
        sys::set_cloexec(data.as_raw_fd(), false)?;
        Ok(Self { binary, data })
    }

    pub fn execute(self, wrapper: &str, env: &Environment, ignore_sigpipe: bool) {
        let argv = [
            sys::c_string(wrapper),
            sys::c_string(FLAG),
            sys::c_string(&self.data.as_raw_fd().to_string()),
            sys::c_string(if ignore_sigpipe { "ignore" } else { "default" }),
        ];
        let env: Vec<_> = env
            .iter()
            .map(|(k, v)| sys::c_string(&format!("{k}={v}")))
            .collect();
        let pointers = |strings: &[std::ffi::CString]| {
            strings
                .iter()
                .map(|s| s.as_ptr())
                .chain([std::ptr::null()])
                .collect::<Vec<_>>()
        };
        // SAFETY: both terminated pointer arrays and their C strings are
        // live for the call. musl has no execveat wrapper.
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                self.binary.as_raw_fd(),
                c"".as_ptr(),
                pointers(&argv).as_ptr(),
                pointers(&env).as_ptr(),
                libc::AT_EMPTY_PATH,
            );
        }
    }
}

fn load(fd: RawFd) -> io::Result<Program> {
    let file = File::from(sys::inherited_fd(fd)?);
    let mut data = String::new();
    file.take(MAX_BYTES as u64 + 1).read_to_string(&mut data)?;
    Program::from_handoff(&data).ok_or_else(|| io::Error::other("invalid service program"))
}

pub fn run() -> ! {
    let mut args = std::env::args();
    let wrapper = args.next().unwrap_or_default();
    let name = sys::c_string(wrapper.rsplit('/').next().unwrap_or_default());
    // SAFETY: PR_SET_NAME copies at most 16 bytes of the live C string.
    unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr(), 0, 0, 0) };
    let result = args
        .nth(1)
        .and_then(|s| s.parse().ok())
        .filter(|fd| *fd >= 3)
        .ok_or_else(|| io::Error::other("missing service program descriptor"))
        .and_then(load);
    let program = match result {
        Ok(program) => program,
        Err(error) => {
            eprintln!("{wrapper}: {error}");
            sys::exit(203);
        }
    };
    // Rust startup ignores SIGPIPE. Restore the unit's requested default.
    if args.next().as_deref() == Some("default") {
        if let Err(failure) = service_script::default_sigpipe() {
            eprintln!("{wrapper}: {}", failure.problem);
            sys::exit(failure.status);
        }
    }
    match service_script::run_named(&program, std::env::vars_os(), &wrapper) {
        Ok(status) => sys::exit(status),
        Err(failure) => {
            if !failure.problem.is_empty() {
                eprintln!("{wrapper}: {}", failure.problem);
            }
            sys::exit(failure.status);
        }
    }
}
