//! `systemctl kexec` without a loaded kernel: loads the one that systemd-boot
//! would start by itself.

use std::env::consts::ARCH;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::path::Path;

use unit::entries::{self, Entry};

/// Where the EFI system partition may be mounted, in systemd's order.
const PARTITIONS: [&str; 3] = ["/efi", "/boot", "/boot/efi"];
const UNLOAD: libc::c_ulong = 1 << 0;
const NO_INITRAMFS: libc::c_ulong = 1 << 2;
/// `libc` has the number for x86_64 alone.
const KEXEC_FILE_LOAD: libc::c_long = if cfg!(target_arch = "x86_64") {
    320
} else {
    294
};

/// Whether the kernel has another one ready to start.
pub fn is_loaded() -> bool {
    fs::read_to_string("/sys/kernel/kexec_loaded").is_ok_and(|text| text.trim() == "1")
}

pub fn load_default() -> Result<(), String> {
    let partition = PARTITIONS
        .map(Path::new)
        .into_iter()
        .find(|path| path.join("loader/loader.conf").is_file())
        .ok_or("No kexec kernel loaded, and no partition of systemd-boot is mounted.")?;
    let read = |path: &Path| {
        fs::read_to_string(path).map_err(|error| format!("Cannot read {}: {error}", path.display()))
    };
    let config = read(&partition.join("loader/loader.conf"))?;
    let directory = partition.join("loader/entries");
    let mut found = Vec::new();
    for file in fs::read_dir(&directory)
        .map_err(|error| format!("Cannot list {}: {error}", directory.display()))?
        .flatten()
    {
        let name = file.file_name();
        if let Some(name) = name.to_str().filter(|name| name.ends_with(".conf")) {
            found.extend(Entry::parse(name, &read(&file.path())?));
        }
    }
    let entry = entries::default(&config, &found)?;
    let next = entry.kernel(ARCH)?;

    let at = |path: &str| partition.join(path.trim_start_matches('/'));
    let open = |path: &Path| {
        File::open(path).map_err(|error| format!("Cannot open {}: {error}", path.display()))
    };
    let kernel = open(&at(&next.kernel))?;
    let initramfs = match File::open(at(&next.initramfs)) {
        Err(error) if error.kind() == ErrorKind::NotFound && !next.needs_initramfs => None,
        _ => Some(open(&at(&next.initramfs))?),
    };
    load(&kernel, initramfs.as_ref(), next.command_line)
        .map_err(|error| format!("Cannot load {} of {}: {error}", next.kernel, entry.id))?;
    println!("Loaded the kernel of the boot entry {}.", entry.id);
    Ok(())
}

/// Forgets the loaded kernel.
pub fn unload() {
    // SAFETY: the call takes nothing but the flag.
    let result = unsafe { libc::syscall(KEXEC_FILE_LOAD, -1, -1, 0, 0, UNLOAD) };
    if result != 0 {
        let error = io::Error::last_os_error();
        eprintln!("Cannot unload the kernel: {error}");
    }
}

fn load(kernel: &File, initramfs: Option<&File>, command_line: String) -> io::Result<()> {
    let line = CString::new(command_line)?;
    let flags = if initramfs.is_some() { 0 } else { NO_INITRAMFS };
    // SAFETY: the pointer and the length are those of the command line.
    let result = unsafe {
        libc::syscall(
            KEXEC_FILE_LOAD,
            kernel.as_raw_fd(),
            initramfs.map_or(-1, AsRawFd::as_raw_fd),
            line.as_bytes_with_nul().len(),
            line.as_ptr(),
            flags,
        )
    };
    match result {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}
