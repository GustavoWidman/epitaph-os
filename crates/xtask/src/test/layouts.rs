//! Kernels that differ only in where their functions and data lie. A kernel
//! is compiled once and then linked in the order that a seed gives.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::platform::Target;
use crate::utils::{path_as_str, run_command, run_for_output};

/// The sections that hold one function, constant or variable each. Nothing in
/// the kernel depends on their order.
const SHUFFLED: [&str; 4] = [".text.*", ".rodata.*", ".data.*", ".bss.*"];

/// What the linker makes a kernel of.
pub(super) struct Inputs {
    dir: PathBuf,
    linker: PathBuf,
}

impl Inputs {
    /// Compiles the optimized kernel of the checkout in `root`.
    pub(super) fn of(root: &Path, target: Target) -> Result<Inputs, String> {
        let root = root
            .canonicalize()
            .map_err(|err| format!("failed to open {}: {err}", root.display()))?;
        if !root.join("crates/kernel").is_dir() {
            return Err(format!(
                "{} is no checkout, whose kernel --layouts could link",
                root.display()
            ));
        }
        let triple = target.kernel_target();
        let dir = root.join("target").join(triple).join("release/inputs");
        // Where cargo has nothing to do, the archive of the last time is
        // still right: it goes when the rest of `target` does.
        let archive = dir.with_extension("tar");
        let mut cargo = Command::new("cargo");
        cargo
            .current_dir(&root)
            .args(["rustc", "-p", "kernel", "--bin", "kernel", "--release"])
            .args(["--target", triple, "--target-dir", "target", "--"])
            .arg(format!("-Clink-arg=--reproduce={}", path_as_str(&archive)?));
        run_command(&mut cargo, &format!("build kernel of {}", root.display()))?;

        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)
            .map_err(|err| format!("failed to create {}: {err}", dir.display()))?;
        let mut tar = Command::new("tar");
        tar.arg("-xf").arg(&archive).arg("-C").arg(&dir);
        run_command(&mut tar, "unpack what the linker got")?;
        Ok(Inputs {
            // The archive holds one directory of its own name.
            dir: dir.join("inputs"),
            linker: linker()?,
        })
    }

    /// Links the kernel into `file`, in the order that `seed` gives.
    pub(super) fn link(&self, seed: u32, file: &Path) -> Result<(), String> {
        let mut linker = Command::new(&self.linker);
        linker
            .current_dir(&self.dir)
            .args(["-flavor", "gnu", "@response.txt"])
            .args(SHUFFLED.map(|sections| format!("--shuffle-sections={sections}={seed}")))
            .arg("-o")
            .arg(file);
        run_command(&mut linker, &format!("link layout {seed}"))
    }
}

/// The linker that comes with the compiler.
fn linker() -> Result<PathBuf, String> {
    let ask = |args: &[&str]| -> Result<String, String> {
        let output = run_for_output(Command::new("rustc").args(args), "ask rustc")?;
        Ok(String::from_utf8_lossy(&output).trim().to_string())
    };
    let sysroot = PathBuf::from(ask(&["--print", "sysroot"])?);
    let host = ask(&["--print", "host-tuple"])?;
    Ok(sysroot
        .join("lib/rustlib")
        .join(host)
        .join("bin")
        .join("rust-lld"))
}
