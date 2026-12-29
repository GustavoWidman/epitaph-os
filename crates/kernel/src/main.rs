// Built for a hosted target, as `cargo check --workspace` does, the binary is
// an empty program: host-only features such as `cpio/std` link `std` into the
// dependency graph, and its panic handler would collide with the kernel's.
#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(target_os = "none")]
use kernel::LINUX;

/// What `kernel::release` returns. A version that changes nothing else compiles
/// this file alone, and not the library.
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
static EPITAPH_RELEASE: &str = {
    const BYTES: [u8; LINUX.len() + VERSION.len()] = {
        let mut bytes = [0; LINUX.len() + VERSION.len()];
        let (linux, version) = bytes.split_at_mut(LINUX.len());
        linux.copy_from_slice(LINUX.as_bytes());
        version.copy_from_slice(VERSION.as_bytes());
        bytes
    };
    match core::str::from_utf8(&BYTES) {
        Ok(release) => release,
        Err(_) => unreachable!(),
    }
};

/// The version of the project, which the manifest of the workspace has.
#[cfg(target_os = "none")]
const VERSION: &str = {
    let manifest = include_str!("../../../Cargo.toml");
    let package = after(manifest, "\n[workspace.package]\n");
    let version = after(package, "\nversion = \"");
    version.split_at(find(version, "\"")).0
};

/// What follows the first `what` in `text`.
#[cfg(target_os = "none")]
const fn after(text: &'static str, what: &str) -> &'static str {
    text.split_at(find(text, what) + what.len()).1
}

/// Where `what` begins in `text`. It does not compile where that is nowhere.
#[cfg(target_os = "none")]
const fn find(text: &str, what: &str) -> usize {
    let (text, what) = (text.as_bytes(), what.as_bytes());
    let mut at = 0;
    loop {
        let mut same = 0;
        while same < what.len() && text[at + same] == what[same] {
            same += 1;
        }
        if same == what.len() {
            return at;
        }
        at += 1;
    }
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    kernel::panic(info)
}

#[cfg(not(any(target_os = "none", test)))]
fn main() {}
