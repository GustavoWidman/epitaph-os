//! Builds everything the selected boots need, once, before any boot starts.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;

use super::catalog::{userspace_dir, Boot, BootKind, Image, Kernel, Suites, UserTest};
use crate::commands::build::{build_kernel, build_loader, service_manager, Flavor};
use crate::commands::image::assemble;
use crate::disk::{
    build_disk, build_spare, build_store_disk, disk_image_path, store_image_path, write_file,
};
use crate::initramfs::{
    build_disk_initramfs, build_initramfs, build_services_initramfs, build_test_initramfs,
    test_initramfs_path,
};
use crate::linux_modules::{self, DISK, FILTER, USER, XTABLES};
use crate::nix_store;
use crate::nixos::{self, System};
use crate::platform::Target;
use crate::utils::{build_dir, copy_file, run_command, run_pair, workspace_root};

#[derive(Clone, Copy, PartialEq, Eq)]
enum KernelBuild {
    Default,
    Ktest,
}

impl KernelBuild {
    fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Ktest => "ktest",
        }
    }

    fn features(self) -> &'static [&'static str] {
        match self {
            Self::Default => &[],
            Self::Ktest => &["ktest"],
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Initramfs {
    Default,
    User,
    Translate,
    Nix,
    Disk,
    Services,
}

fn parts(kind: BootKind) -> (KernelBuild, Initramfs) {
    match kind {
        BootKind::Image(Image::Ktest) => (KernelBuild::Ktest, Initramfs::Default),
        BootKind::Image(Image::Translate) => (KernelBuild::Default, Initramfs::Translate),
        BootKind::Image(Image::User) => (KernelBuild::Default, Initramfs::User),
        BootKind::Image(Image::Nix) => (KernelBuild::Default, Initramfs::Nix),
        BootKind::Image(Image::Services) => (KernelBuild::Default, Initramfs::Services),
        BootKind::Image(
            Image::Disk
            | Image::Scsi
            | Image::Nvme
            | Image::Pressure
            | Image::Net
            | Image::Bench
            | Image::Store
            | Image::Hello
            | Image::Apps
            | Image::Debug
            | Image::Nixos
            | Image::NixosSystemd
            | Image::Server,
        )
        | BootKind::Crash(_) => (KernelBuild::Default, Initramfs::Disk),
        BootKind::Image(Image::Default) => (KernelBuild::Default, Initramfs::Default),
        BootKind::Exception(_) => (KernelBuild::Ktest, Initramfs::Default),
    }
}

fn test_dir(target: Target) -> PathBuf {
    build_dir(target).join("test")
}

pub(crate) fn kernel_path(target: Target, kind: BootKind) -> PathBuf {
    test_dir(target).join(format!("kernel-{}.elf", parts(kind).0.as_str()))
}

/// The initramfs `kernel` boots for `kind`. The user and disk boots' differ
/// by kernel: Linux's hold the modules their tests need, such as those that
/// read the disk.
pub(crate) fn initramfs_path(target: Target, kernel: Kernel, kind: BootKind) -> PathBuf {
    match (parts(kind).1, kernel) {
        (Initramfs::Default, _) => target.initramfs_path(),
        (Initramfs::Translate, _) => test_initramfs_path(target, "translate"),
        (Initramfs::User, Kernel::Linux) => test_initramfs_path(target, "user-linux"),
        (Initramfs::User, Kernel::Epitaph) => test_initramfs_path(target, "user"),
        (Initramfs::Nix, _) => test_initramfs_path(target, "nix"),
        (Initramfs::Services, _) => test_initramfs_path(target, "services"),
        (Initramfs::Disk, Kernel::Linux) => test_initramfs_path(target, "disk-linux"),
        (Initramfs::Disk, Kernel::Epitaph) => test_initramfs_path(target, "disk"),
    }
}

pub(crate) fn image_path(target: Target, kind: BootKind) -> PathBuf {
    let (kernel, initramfs) = parts(kind);
    let initramfs = match initramfs {
        Initramfs::Default => "default",
        Initramfs::User => "user",
        Initramfs::Translate => "translate",
        Initramfs::Nix => "nix",
        Initramfs::Disk => "disk",
        Initramfs::Services => "services",
    };
    test_dir(target).join(format!("{}-{initramfs}.img", kernel.as_str()))
}

/// Builds an image like the one of `boot`, which is built already, with
/// `kernel` in it, and returns its path, which has `name` in it.
pub(crate) fn image_with_kernel(boot: &Boot, kernel: &Path, name: &str) -> Result<PathBuf, String> {
    let like = image_path(boot.target, boot.kind);
    let file = like.file_name().expect("an image has a name");
    let image = like.with_file_name(format!("{name}-{}", file.to_string_lossy()));
    let initramfs = initramfs_path(boot.target, Kernel::Epitaph, boot.kind);
    assemble(boot.target, kernel, &initramfs, &image)?;
    Ok(image)
}

/// Builds every image `boots` need, with kernels of the given flavor.
pub(crate) fn build(boots: &[Boot], suites: &Suites, flavor: Flavor) -> Result<(), String> {
    let mut targets: Vec<Target> = boots.iter().map(|boot| boot.target).collect();
    targets.sort();
    targets.dedup();
    for target in targets {
        let boots: Vec<&Boot> = boots.iter().filter(|boot| boot.target == target).collect();
        build_initramfs(target)?;
        let needs = |initramfs, kernel: Option<Kernel>| {
            boots.iter().any(|boot| {
                parts(boot.kind).1 == initramfs
                    && kernel.is_none_or(|kernel| boot.kernels().contains(&kernel))
            })
        };
        let uses = |disk: PathBuf| {
            boots.iter().any(|boot| match boot.kind {
                BootKind::Image(image) => image.disk_path(target).as_ref() == Some(&disk),
                BootKind::Crash(_) => disk == disk_image_path(target),
                BootKind::Exception(_) => false,
            })
        };
        let systems: Vec<System> = System::ALL
            .into_iter()
            .filter(|&system| uses(nixos::disk_path(target, system)))
            .collect();
        let (user, nix, disk, store, hello, apps, debug, services) = (
            needs(Initramfs::User, None),
            needs(Initramfs::Nix, None),
            uses(disk_image_path(target)),
            uses(store_image_path(target, "store")),
            uses(store_image_path(target, "hello")),
            uses(store_image_path(target, "apps")),
            uses(store_image_path(target, "debug")),
            needs(Initramfs::Services, None),
        );
        let translate = needs(Initramfs::Translate, None);
        if translate
            || user
            || nix
            || disk
            || store
            || hello
            || apps
            || debug
            || services
            || !systems.is_empty()
        {
            let mut options = vec!["--locked", "-p", "runner"];
            for (needed, package) in [
                (user, "cases"),
                (disk, "disk"),
                (debug, "debug"),
                (services, "services"),
                (!systems.is_empty(), "nixos"),
            ] {
                if needed {
                    options.extend(["-p", package]);
                }
            }
            let (binaries, init) =
                build_programs(target, &options, services || !systems.is_empty())?;
            let runner = binaries.join("runner");
            let programs = |names: &[&str]| -> Vec<(String, PathBuf)> {
                let file = |name: &&str| (name.to_string(), binaries.join(name));
                names.iter().map(file).collect()
            };
            if let Some(init) = init {
                if services {
                    let dir = userspace_dir().join("services");
                    let mut programs = programs(&["runner", "peer", "probe"]);
                    programs.push(("lib".to_string(), dir.join("lib")));
                    build_services_initramfs(
                        target,
                        Image::Services.test_deadline(),
                        &init,
                        &programs,
                        &units(&dir.join("units"))?,
                        &dir.join("fstab"),
                        &files(&suites.services, &binaries),
                    )?;
                }
                let mut programs = programs(&["runner", "listening"]);
                programs.push(("init".to_string(), init));
                for system in systems {
                    let image = match system {
                        System::Epitaph => Image::Nixos,
                        System::Systemd => Image::NixosSystemd,
                        System::Server => Image::Server,
                    };
                    let tests = files(suites.of(image), &binaries);
                    nixos::build_disk(target, system, image.test_deadline(), &programs, &tests)?;
                }
            }
            if translate {
                let dir = workspace_root().join("userspace/translator");
                run_command(
                    Command::new("cargo").current_dir(&dir).args([
                        "build",
                        "--bins",
                        "--examples",
                        "--release",
                        "--target",
                        target.linux_target(),
                        "--features",
                        if std::env::var("EPITAPH_TRANSLATE_BENCH").as_deref() == Ok("profile") {
                            "profile"
                        } else {
                            ""
                        },
                    ]),
                    "build the translator",
                )?;
                let binary = dir
                    .join("target")
                    .join(target.linux_target())
                    .join("release/translator");
                let guests = test_dir(target).join("guests");
                run_command(
                    Command::new(workspace_root().join("tests/translate/build")).arg(&guests),
                    "build the guest programs",
                )?;
                let examples = binary.with_file_name("examples");
                let vectors = examples.join("vectors");
                let mut programs = vec![
                    ("translator".to_string(), binary),
                    ("vectors".to_string(), vectors),
                ];
                let count =
                    std::env::var("EPITAPH_TRANSLATE_CASES").unwrap_or_else(|_| "512".to_string());
                let count = count
                    .parse::<usize>()
                    .map_err(|e| format!("EPITAPH_TRANSLATE_CASES: {e}"))?;
                let config = guests.join("cases");
                fs::write(&config, format!("{count}\n")).map_err(|e| e.to_string())?;
                programs.push(("vector-count".to_string(), config));
                programs.push((
                    "x86_64.txt".to_string(),
                    workspace_root().join("tests/translate/x86_64.txt"),
                ));
                for name in [
                    "c-aarch64",
                    "c-x86_64",
                    "std-aarch64",
                    "std-x86_64",
                    "rust-aarch64",
                    "rust-x86_64",
                    "atomic-x86_64",
                    "atomic-aarch64",
                    "lse-aarch64",
                    "float-x86_64",
                    "float-aarch64",
                    "files-aarch64",
                    "files-x86_64",
                    "fault-aarch64",
                    "alignment-x86_64",
                    "divide-x86_64",
                    "fault-x86_64",
                    "illegal-aarch64",
                    "illegal-x86_64",
                ] {
                    programs.push((name.to_string(), guests.join(name)));
                }
                let bench = std::env::var("EPITAPH_TRANSLATE_BENCH").ok();
                if bench.is_some() {
                    programs.push(("timing".into(), examples.join("timing")));
                    let work = guests.join("workloads");
                    let request = std::env::var("EPITAPH_TRANSLATE_WORK").unwrap_or_default();
                    fs::write(&work, &request).map_err(|e| e.to_string())?;
                    programs.push(("workloads".into(), work));
                    for arch in [Target::X86_64, Target::Aarch64] {
                        if request.split_whitespace().any(|w| w == "json") {
                            let triple = arch.linux_target();
                            run_command(
                                Command::new("cargo")
                                    .current_dir(&dir)
                                    .env("RUSTFLAGS", "-C relocation-model=static")
                                    .args([
                                        "build",
                                        "--release",
                                        "--target",
                                        triple,
                                        "--example",
                                        "json",
                                        "--features",
                                        "serde_json",
                                    ]),
                                "build the JSON parser",
                            )?;
                            let json = dir
                                .join("target")
                                .join(triple)
                                .join("release/examples/json");
                            programs.push((format!("json-{}", arch.as_str()), json));
                        }
                        let names: std::collections::BTreeSet<_> = request
                            .split_whitespace()
                            .filter_map(|name| match name {
                                "zstd" | "xz" | "sqlite" | "jq" | "lua" | "rg" => Some(name),
                                "aes" | "sha" | "aes-ctr" | "sha256" => Some("openssl"),
                                _ => None,
                            })
                            .collect();
                        if !names.is_empty() {
                            let attrs: Vec<_> = names
                                .iter()
                                .map(|&name| match name {
                                    "lua" => "pkgsStatic.lua".to_owned(),
                                    "rg" => "pkgsStatic.ripgrep".to_owned(),
                                    _ => format!("pkgsStatic.{name}.bin"),
                                })
                                .collect();
                            let packages = nix_store::fetch_packages(arch, &attrs)?;
                            for name in names {
                                let bin = if name == "sqlite" { "sqlite3" } else { name };
                                let path = packages
                                    .programs
                                    .iter()
                                    .map(|p| p.join("bin").join(bin))
                                    .find(|p| p.is_file())
                                    .ok_or_else(|| {
                                        format!("missing static {bin} for {}", arch.as_str())
                                    })?;
                                programs.push((format!("{name}-{}", arch.as_str()), path));
                            }
                        }
                        let dir = std::env::var_os(arch.busybox_env())
                            .ok_or_else(|| format!("missing {}", arch.busybox_env()))?;
                        programs.push((
                            format!("busybox-{}", arch.as_str()),
                            PathBuf::from(dir).join("bin/busybox"),
                        ));
                    }
                    for name in [
                        "work-x86_64",
                        "work-aarch64",
                        "kernel-x86_64",
                        "kernel-aarch64",
                    ] {
                        programs.push((name.into(), guests.join(name)));
                    }
                }
                let mut store = None;
                if bench.as_deref() == Some("compare") {
                    let mut packages = vec!["qemu-user"];
                    if target == Target::Aarch64 {
                        packages.extend(["box64", "fex-headless"])
                    }
                    for package in packages {
                        match nix_store::fetch_packages(target, &[package.to_owned()]) {
                            Ok(other) => {
                                let store = store.get_or_insert_with(|| nix_store::Store {
                                    programs: Vec::new(),
                                    closure: Vec::new(),
                                });
                                store.programs.extend(other.programs);
                                store.closure.extend(other.closure);
                                store.closure.sort();
                                store.closure.dedup();
                            }
                            Err(e) => eprintln!("skipping {package}: {e}"),
                        }
                    }
                }
                crate::initramfs::build_translation_initramfs(
                    target,
                    Image::Translate.test_deadline(),
                    &runner,
                    &files(&suites.translate, &binaries),
                    &programs,
                    store.as_ref(),
                )?;
            }
            if user {
                let tests = files(&suites.user, &binaries);
                if needs(Initramfs::User, Some(Kernel::Linux)) {
                    let modules = linux_modules::modules(target, &[&USER[..], &FILTER].concat())?;
                    build_test_initramfs(
                        target,
                        "user",
                        Image::User.test_deadline(),
                        &runner,
                        &tests,
                        None,
                        Some(&modules),
                    )?;
                }
                if needs(Initramfs::User, Some(Kernel::Epitaph)) {
                    build_test_initramfs(
                        target,
                        "user",
                        Image::User.test_deadline(),
                        &runner,
                        &tests,
                        None,
                        None,
                    )?;
                }
            }
            if nix || disk {
                let store = nix_store::fetch(target.nix_programs_env())?;
                if nix {
                    let tests = files(&suites.nix, &binaries);
                    build_test_initramfs(
                        target,
                        "nix",
                        Image::Nix.test_deadline(),
                        &runner,
                        &tests,
                        Some(&store),
                        None,
                    )?;
                }
                if disk {
                    let mut programs = programs(&[
                        "crash",
                        "pressure",
                        "out_of_memory",
                        "fsync_append",
                        "direct_reads",
                    ]);
                    for (image, tests) in [(Image::Net, &suites.net), (Image::Bench, &suites.bench)]
                    {
                        programs.extend(tests.iter().filter_map(|test| match test {
                            UserTest::Script(name, path) => {
                                Some((format!("{}/{name}.sh", image.as_str()), path.clone()))
                            }
                            UserTest::Program(_) => None,
                        }));
                    }
                    build_disk(
                        target,
                        Image::Disk.test_deadline(),
                        &runner,
                        &files(&suites.disk, &binaries),
                        &programs,
                        &store,
                    )?;
                    build_spare(target)?;
                }
            }
            if apps {
                let mut paths = nix_store::fetch(target.apps_env())?;
                paths.add(liburing_tests(target)?)?;
                paths.add(nix_store::build(&format!("ltp-tests-{}", target.as_str()))?)?;
                build_store_disk(
                    target,
                    Image::Apps.as_str(),
                    Image::Apps.test_deadline(),
                    &runner,
                    &files(&suites.apps, &binaries),
                    &[(
                        "apps/setup.sh".to_string(),
                        userspace_dir().join("apps/lib/setup.sh"),
                    )],
                    &paths,
                )?;
            }
            if debug {
                build_store_disk(
                    target,
                    Image::Debug.as_str(),
                    Image::Debug.test_deadline(),
                    &runner,
                    &files(&suites.debug, &binaries),
                    &[
                        (
                            "debug/setup.sh".to_string(),
                            userspace_dir().join("debug/lib/setup.sh"),
                        ),
                        ("debug/target".to_string(), binaries.join("target")),
                    ],
                    &nix_store::fetch(target.debug_env())?,
                )?;
            }
            if store || hello {
                let lib = userspace_dir().join("store/lib");
                let mut programs = ["setup.sh", "run.nix"]
                    .map(|name| (format!("store/{name}"), lib.join(name)))
                    .to_vec();
                let mut paths = nix_store::fetch(target.store_programs_env())?;
                let build = |image: Image, tests, programs: &[_], paths: &_| {
                    build_store_disk(
                        target,
                        image.as_str(),
                        image.test_deadline(),
                        &runner,
                        &files(tests, &binaries),
                        programs,
                        paths,
                    )
                };
                if store {
                    let mut paths = paths.clone();
                    paths.add(liburing_tests(target)?)?;
                    build(Image::Store, &suites.store, &programs, &paths)?;
                }
                if hello {
                    let package = nix_store::fetch_inputs(target.hello_env())?;
                    paths.closure.extend(package.inputs);
                    paths.closure.sort();
                    paths.closure.dedup();
                    let file = test_dir(target).join("package");
                    write_file(&file, package.variables.as_bytes())?;
                    programs.push(("store/package".to_string(), file));
                    build(Image::Hello, &suites.hello, &programs, &paths)?;
                }
            }
        }
        if needs(Initramfs::Disk, Some(Kernel::Linux)) {
            let modules = linux_modules::modules(target, &[&DISK[..], &FILTER, &XTABLES].concat())?;
            build_disk_initramfs(target, "disk-linux", &modules)?;
        }
        if needs(Initramfs::Disk, Some(Kernel::Epitaph)) {
            build_disk_initramfs(target, "disk", &[])?;
        }

        let epitaph: Vec<BootKind> = boots
            .iter()
            .filter(|boot| boot.kernels().contains(&Kernel::Epitaph))
            .map(|boot| boot.kind)
            .collect();
        if epitaph.is_empty() {
            continue;
        }
        build_loader(target)?;
        fs::create_dir_all(test_dir(target))
            .map_err(|err| format!("failed to create {}: {err}", test_dir(target).display()))?;
        let mut built = Vec::new();
        for &kind in &epitaph {
            let (kernel, _) = parts(kind);
            if !built.contains(&kernel) {
                // Every feature set builds to the same output path, so each
                // build is copied away before the next.
                build_kernel(target, kernel.features(), flavor)?;
                copy_file(
                    &target.kernel_output_path(flavor),
                    &kernel_path(target, kind),
                )?;
                built.push(kernel);
            }
        }
        let mut images = Vec::new();
        for &kind in &epitaph {
            let image = image_path(target, kind);
            if !images.contains(&image) {
                assemble(
                    target,
                    &kernel_path(target, kind),
                    &initramfs_path(target, Kernel::Epitaph, kind),
                    &image,
                )?;
                images.push(image);
            }
        }
    }
    Ok(())
}

/// The store path of liburing's tests.
fn liburing_tests(target: Target) -> Result<PathBuf, String> {
    nix_store::build(&format!("liburing-tests-{}", target.as_str()))
}

/// Leave at least three jobs for the many independent test programs when
/// giving one to the service manager, whose release build has one codegen unit.
const PARALLEL_JOBS: usize = 4;

/// Builds the test programs and, when needed, the service manager. Returns
/// the directory of the programs and the path of the manager.
fn build_programs(
    target: Target,
    options: &[&str],
    manager: bool,
) -> Result<(PathBuf, Option<PathBuf>), String> {
    let tests = userspace_dir();
    let binaries = tests
        .join("target")
        .join(target.linux_target())
        .join("release");
    let mut programs = Command::new("cargo");
    programs
        .current_dir(&tests)
        .args(["build", "--release", "--target", target.linux_target()])
        .args(options);
    let tests_action = format!("build the userspace tests for {}", target.as_str());
    if !manager {
        run_command(&mut programs, &tests_action)?;
        return Ok((binaries, None));
    }

    let (mut service, init) = service_manager(target);
    let init_action = format!("build the service manager for {}", target.as_str());
    let jobs = thread::available_parallelism().map_or(1, usize::from);
    if jobs >= PARALLEL_JOBS && std::env::var_os("CARGO_BUILD_JOBS").is_none() {
        eprintln!(
            "building the userspace tests and the service manager for {}",
            target.as_str()
        );
        programs.arg("--jobs").arg((jobs - 1).to_string());
        service.arg("--jobs=1");
        run_pair([(&mut programs, &tests_action), (&mut service, &init_action)])?;
    } else {
        run_command(&mut programs, &tests_action)?;
        run_command(&mut service, &init_action)?;
    }
    Ok((binaries, Some(init)))
}

/// `(name in the image, file)` of each of `tests`, whose programs are in
/// `binaries`.
fn files(tests: &[UserTest], binaries: &Path) -> Vec<(String, PathBuf)> {
    tests
        .iter()
        .map(|test| match test {
            UserTest::Program(name) => (name.clone(), binaries.join(name)),
            UserTest::Script(name, path) => (format!("{name}.sh"), path.clone()),
        })
        .collect()
}

/// `(name, path)` of every unit file in `dir`.
fn units(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let failed = |err| format!("failed to list {}: {err}", dir.display());
    fs::read_dir(dir)
        .map_err(failed)?
        .map(|entry| {
            let entry = entry.map_err(failed)?;
            Ok((
                entry.file_name().to_string_lossy().into_owned(),
                entry.path(),
            ))
        })
        .collect()
}
