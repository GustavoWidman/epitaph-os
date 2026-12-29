//! Build both sets of inputs from the same source. The runner starts
//! each program by execve, with a translator installed for the foreign set.
use super::Kernel;
use crate::{
    commands::build::{build_translator, translator_with, Compilers, Made},
    initramfs::TestFile,
    nix_store::{fetch_only, Store},
    platform::Target,
    products::Part,
    utils::{build_dir, run_command, workspace_root},
};
use std::{fs, path::PathBuf, process::Command};

pub(super) fn programs(compilers: &Compilers, files: &mut Vec<TestFile>) -> Result<(), String> {
    files.push(TestFile::Tool(
        "translator".into(),
        build_translator(compilers)?,
    ));
    let guests = guests(compilers)?;
    for file in guest_names() {
        files.push(TestFile::Tool(file.clone(), guests.join(file)));
    }
    Ok(())
}

/// The programs that the translator runs in the tests.
fn guest_names() -> Vec<String> {
    const EACH: [&str; 22] = [
        "c",
        "rust",
        "std",
        "atomic",
        "clock",
        "rounding",
        "signals",
        "threads",
        "code",
        "alias",
        "stack",
        "trampoline",
        "float",
        "simd",
        "files",
        "sandboxed",
        "fault",
        "illegal",
        "library",
        "misaligned",
        "parts",
        "mapped",
    ];
    const ONE: [&str; 4] = [
        "lse-aarch64",
        "alignment-x86_64",
        "divide-x86_64",
        "loops-x86_64",
    ];
    let both = ["aarch64", "x86_64"].into_iter();
    both.flat_map(|arch| EACH.map(|name| format!("{name}-{arch}")))
        .chain(ONE.map(str::to_string))
        .collect()
}

/// Builds the programs that the translator runs in the tests and returns
/// their directory.
pub(super) fn guests(compilers: &Compilers) -> Result<PathBuf, String> {
    compilers.permit(Made::Guests)?;
    let target = compilers.target;
    let made = build_dir(target).join("test/guests");
    let names = guest_names();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut build = Command::new(workspace_root().join("tests/translate/build"));
    build.arg(&made);
    Part::new(target, "guests", made, &names)
        .make(|| run_command(&mut build, "build translation inputs"))
}

pub(super) fn example(compilers: &Compilers, name: &'static str) -> Result<PathBuf, String> {
    compilers.permit(Made::Example(name))?;
    let target = compilers.target;
    let dir = workspace_root().join("userspace/translator");
    let mut build = Command::new("cargo");
    build.current_dir(&dir).args([
        "build",
        "--release",
        "--locked",
        "--example",
        name,
        "--target",
        target.linux_target(),
    ]);
    let made = dir
        .join("target")
        .join(target.linux_target())
        .join("release/examples");
    let built = Part::new(target, "translator-examples", made, &[name])
        .make(|| run_command(&mut build, "build translator support program"))?;
    Ok(built.join(name))
}

pub(super) fn vectors(compilers: &Compilers, files: &mut Vec<TestFile>) -> Result<(), String> {
    let target = compilers.target;
    let program = example(compilers, "vectors")?;
    let count = std::env::var("EPITAPH_TRANSLATE_CASES")
        .unwrap_or_else(|_| "512".into())
        .parse::<usize>()
        .map_err(|e| e.to_string())?;
    let dir = build_dir(target).join("test");
    fs::create_dir_all(&dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    let config = dir.join("vector-count");
    fs::write(&config, format!("{count}\n")).map_err(|e| e.to_string())?;
    files.push(TestFile::Tool("vectors".into(), program));
    files.push(TestFile::Tool("vector-count".into(), config));
    files.push(TestFile::Tool(
        "x86_64.txt".into(),
        workspace_root().join("tests/translate/x86_64.txt"),
    ));
    Ok(())
}

/// A small closure for the dynamic loader tests and the commands script.
pub(super) fn commands(target: Target) -> Result<Store, String> {
    crate::nix_store::foreign(match target {
        Target::Aarch64 => "EPITAPH_TRANSLATED_X86_64",
        Target::X86_64 => "EPITAPH_TRANSLATED_AARCH64",
    })
}

/// What the image of `user::translator_bench` has for either kernel.
pub(super) struct Bench {
    compilers: Compilers,
    files: Vec<(String, PathBuf)>,
    /// The packages of both architectures, which are not in the profile.
    packages: Vec<PathBuf>,
}

/// Builds what `EPITAPH_TRANSLATE_WORK` names, or else all workloads, for the
/// translators that `EPITAPH_TRANSLATE_TOOLS` names, or else the usual ones.
pub(super) fn benchmark(compilers: Compilers) -> Result<Bench, String> {
    let target = compilers.target;
    const ALL: &str = "sqlite zstd sha256sum bzip2 dense gzip links vm mandelbrot strings lua json aes-ctr sha256";
    let dir = build_dir(target).join("test/guests");
    let work = std::env::var("EPITAPH_TRANSLATE_WORK").unwrap_or_else(|_| ALL.into());
    let work = work.trim();
    let names: Vec<&str> = work.split_whitespace().collect();
    let known = |name: &&str| *name == "exits" || ALL.split_whitespace().any(|n| n == *name);
    let programs = matches!(work, "startup" | "script" | "programs");
    if !programs && (names.is_empty() || !names.iter().all(known)) {
        return Err(format!(
            "choose startup, script, programs or workloads from {ALL} exits"
        ));
    }
    run_command(
        Command::new(workspace_root().join("tests/translate/build"))
            .env("EPITAPH_TRANSLATE_BENCH", "1")
            .arg(&dir),
        "build translation inputs",
    )?;
    let config = dir.join("workloads");
    fs::write(&config, work).map_err(|e| e.to_string())?;
    let tools = dir.join("tools");
    let chosen = std::env::var("EPITAPH_TRANSLATE_TOOLS").unwrap_or_default();
    fs::write(&tools, chosen).map_err(|e| e.to_string())?;
    let mut files = vec![
        ("workloads".to_string(), config),
        ("tools".to_string(), tools),
        ("timing".to_string(), example(&compilers, "timing")?),
    ];
    if !programs {
        run_command(
            Command::new(workspace_root().join("tests/translate/packages")).arg(&dir),
            "fetch translation benchmark programs",
        )?;
    }
    let mut packages = Vec::new();
    for (arch, of) in [("aarch64", Target::Aarch64), ("x86_64", Target::X86_64)] {
        let wanted: &[&str] = match work {
            "startup" | "script" => &["bash", "coreutils"],
            "programs" => &["python3", "nodejs"],
            _ if of == Target::Aarch64
                && names.iter().any(|n| matches!(*n, "aes-ctr" | "sha256")) =>
            {
                &["openssl.bin"]
            }
            _ => &[],
        };
        let store = match wanted {
            [] => Vec::new(),
            _ => fetch_only(of, wanted)?.programs,
        };
        let list: String = store.iter().map(|p| format!("{}\n", p.display())).collect();
        let name = format!("packages-{arch}");
        fs::write(dir.join(&name), list).map_err(|e| e.to_string())?;
        files.push((name.clone(), dir.join(name)));
        packages.extend(store);
        let own: &[&str] = match programs {
            true => &["ticks", "startup"],
            false => &[
                "work", "kernel", "json", "busybox", "sqlite", "lua", "zstd", "openssl",
            ],
        };
        files.extend(
            own.iter()
                .map(|name| format!("{name}-{arch}"))
                .map(|file| (file.clone(), dir.join(file)))
                .filter(|(_, path)| path.is_file()),
        );
    }
    Ok(Bench {
        compilers,
        files,
        packages,
    })
}

impl Bench {
    /// The files and the store of the image for `kernel`: Epitaph's has the
    /// translators, and Linux's the emulators of nixpkgs in its profile.
    pub(super) fn image(&self, kernel: Kernel) -> Result<(Vec<TestFile>, Store), String> {
        let mut files = self.files.clone();
        let mut store = Store {
            programs: Vec::new(),
            closure: Vec::new(),
        };
        let target = self.compilers.target;
        match (kernel, target) {
            (Kernel::Epitaph, target) => {
                if target == Target::Aarch64 {
                    let options = ["--features", "ordered"];
                    let ordered = translator_with(target, "target/ordered", &options)?;
                    files.push(("translator-ordered".into(), ordered));
                }
                files.push(("translator".into(), build_translator(&self.compilers)?));
            }
            (Kernel::Linux, Target::Aarch64) => {
                store = fetch_only(target, &["box64", "fex-headless", "qemu-user"])?;
            }
            (Kernel::Linux, Target::X86_64) => store = fetch_only(target, &["qemu-user"])?,
        }
        // Without a path, nix looks for the flake's own package.
        if !self.packages.is_empty() {
            let packages = crate::nix_store::closure(&self.packages)?;
            store.closure.extend(packages);
        }
        store.closure.sort();
        store.closure.dedup();
        let files = files
            .into_iter()
            .map(|(name, path)| TestFile::Tool(name, path))
            .collect();
        Ok((files, store))
    }
}
