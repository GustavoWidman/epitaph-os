//! Loads the kernel that systemd-boot would start by itself: for `systemctl
//! kexec` without a loaded one, which ends the programs, and for
//! `epitaph-next-kernel`, under which they go on.

use std::env::consts::ARCH;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read as _, Seek as _, Write as _};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use epitaph_boot::pe::{self, Place};
use unit::entries::{self, Entry};

use crate::sys;

/// Where the EFI system partition may be mounted, in systemd's order.
const PARTITIONS: [&str; 3] = ["/efi", "/boot", "/boot/efi"];
const UNLOAD: libc::c_ulong = 1 << 0;
const NO_INITRAMFS: libc::c_ulong = 1 << 2;
/// Epitaph's own.
const KEEP_PROGRAMS: libc::c_ulong = 1 << 31;
/// `libc` has the number for x86_64 alone.
const KEXEC_FILE_LOAD: libc::c_long = if cfg!(target_arch = "x86_64") {
    320
} else {
    294
};

/// What becomes of the running programs when the kernel starts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Programs {
    End,
    GoOn,
}

/// Whether the kernel has another one ready to start.
pub fn is_loaded() -> bool {
    fs::read_to_string("/sys/kernel/kexec_loaded").is_ok_and(|text| text.trim() == "1")
}

/// The kernel of the entry that systemd-boot would start.
pub struct Next {
    entry: String,
    options: entries::Kernel,
    partition: &'static Path,
}

pub fn load_default(programs: Programs) -> Result<(), String> {
    let next = find_default().map_err(|problem| format!("No kexec kernel loaded. {problem}"))?;
    next.load(programs)?;
    println!("Loaded the kernel of the boot entry {}.", next.entry);
    Ok(())
}

pub fn find_default() -> Result<Next, String> {
    let menu = Menu::read()?;
    let entry = entries::default(&menu.config, &menu.entries);
    let next = entry.and_then(|entry| menu.next(entry));
    next.map_err(|problem| {
        let Some(spent) = entries::spent(&menu.config, &menu.entries) else {
            return problem;
        };
        let id = &spent.id;
        let way = match id.starts_with("nixos-") {
            true => format!("`bootctl set-oneshot {id}` has the firmware start it once more."),
            false => "On an installed machine, nixos-rebuild switch gives it one.".to_string(),
        };
        format!("{problem}\nThe entry {id} would come first, but it has no try left. {way}")
    })
}

/// The kernel of the entry that systemd-boot passes over, as it has no try left.
pub fn find_spent() -> Option<Next> {
    let menu = Menu::read().ok()?;
    menu.next(entries::spent(&menu.config, &menu.entries)?).ok()
}

/// What systemd-boot reads.
struct Menu {
    partition: &'static Path,
    config: String,
    entries: Vec<Entry>,
}

impl Menu {
    fn read() -> Result<Self, String> {
        let partition = PARTITIONS
            .map(Path::new)
            .into_iter()
            .find(|path| path.join("loader/loader.conf").is_file())
            .ok_or("No partition of systemd-boot is mounted.")?;
        let read = |path: &Path| {
            fs::read_to_string(path)
                .map_err(|error| format!("Cannot read {}: {error}", path.display()))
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
        Ok(Self {
            partition,
            config,
            entries: found,
        })
    }

    fn next(&self, entry: &Entry) -> Result<Next, String> {
        let has_kernel = |path: &str| {
            let program = fs::read(at(self.partition, path));
            program.is_ok_and(|program| pe::section(&program, pe::KERNEL, Place::File).is_some())
        };
        Ok(Next {
            entry: entry.id.clone(),
            options: entry.kernel(ARCH, has_kernel)?,
            partition: self.partition,
        })
    }
}

/// The file that a boot entry names by `path`.
fn at(partition: &Path, path: &str) -> PathBuf {
    partition.join(path.trim_start_matches('/'))
}

/// A file with the kernel of `program`, if that is an EFI program with one in
/// it, and else `program` itself.
fn kernel_of(mut program: File) -> io::Result<File> {
    let mut bytes = Vec::new();
    program.read_to_end(&mut bytes)?;
    let Some(kernel) = pe::section(&bytes, pe::KERNEL, Place::File) else {
        program.rewind()?;
        return Ok(program);
    };
    let mut file = File::from(sys::memfd("kernel")?);
    file.write_all(kernel)?;
    file.rewind()?;
    Ok(file)
}

impl Next {
    /// The name of the boot entry.
    pub fn entry(&self) -> &str {
        &self.entry
    }

    /// The system that the kernel starts at a boot, if the entry names one.
    pub fn system(&self) -> Option<&str> {
        self.options.system()
    }

    /// What the kernel gets as its command line.
    pub fn command_line(&self) -> &str {
        &self.options.command_line
    }

    /// Its own file and that of its initramfs.
    pub fn files(&self) -> Result<(File, Option<File>), String> {
        let options = &self.options;
        let open = |path: &str| {
            let path = at(self.partition, path);
            File::open(&path).map_err(|error| format!("Cannot open {}: {error}", path.display()))
        };
        let kernel = kernel_of(open(&options.kernel)?)
            .map_err(|error| format!("Cannot read {}: {error}", options.kernel))?;
        let initramfs = match File::open(at(self.partition, &options.initramfs)) {
            Err(error) if error.kind() == ErrorKind::NotFound && !options.needs_initramfs => None,
            _ => Some(open(&options.initramfs)?),
        };
        Ok((kernel, initramfs))
    }

    pub fn load(&self, programs: Programs) -> Result<(), String> {
        let options = &self.options;
        let (kernel, initramfs) = self.files()?;
        let line = options.command_line.clone();
        let loaded = load(&kernel, initramfs.as_ref(), line, programs);
        loaded.map_err(|error| {
            let hint = match error.raw_os_error() {
                Some(libc::EOPNOTSUPP) if programs == Programs::GoOn => {
                    "\nIt does not take the programs of the running one."
                }
                _ => "",
            };
            let (kernel, entry) = (&options.kernel, &self.entry);
            format!("Cannot load {kernel} of {entry}: {error}{hint}")
        })
    }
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

/// Has the loaded kernel start. It returns under that one if programs go on.
pub fn start() -> io::Result<()> {
    // SAFETY: the call takes no pointers.
    match unsafe { libc::reboot(libc::LINUX_REBOOT_CMD_KEXEC) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

fn load(
    kernel: &File,
    initramfs: Option<&File>,
    command_line: String,
    programs: Programs,
) -> io::Result<()> {
    let line = CString::new(command_line)?;
    let mut flags = if initramfs.is_some() { 0 } else { NO_INITRAMFS };
    if programs == Programs::GoOn {
        flags |= KEEP_PROGRAMS;
    }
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
