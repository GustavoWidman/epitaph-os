//! Builds everything the selected boots need, once, before any boot starts.

#[path = "translator.rs"]
mod translator;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::catalog::{
    userspace_dir, Boot, BootKind, Image, Kernel, Suites, UserTest, CONTAINER_TEST, TAILNET_TEST,
};
use crate::commands::build::{
    build_kernel, build_loader, build_translator, helpers, service_manager, Flavor,
};
use crate::commands::image::{assemble, loadable};
use crate::disk::{
    build_disk, build_spare, build_store_disk, store_image_path, write_file, RootFs,
};
use crate::initramfs::{
    add_files, build_disk_initramfs, build_initramfs, build_services_initramfs,
    build_test_initramfs, test_initramfs_path, TestFile,
};
use crate::installed;
use crate::linux_modules::{self, FILTER, USER};
use crate::nix_store;
use crate::nixos::{self, System};
use crate::platform::Target;
use crate::utils::{build_dir, copy_file, run_command, side_by_side, workspace_root};

#[derive(Clone, Copy, PartialEq, Eq)]
enum KernelBuild {
    Default,
    Ktest,
    /// One that says that programs can go on under it, with its functions in
    /// another order than the default, so that each is at another address.
    Other,
}

impl KernelBuild {
    fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Ktest => "ktest",
            Self::Other => "other",
        }
    }

    fn features(self) -> &'static [&'static str] {
        match self {
            Self::Default => &[],
            Self::Other => &["handover"],
            Self::Ktest => &["ktest"],
        }
    }

    fn linker_args(self) -> &'static [&'static str] {
        match self {
            Self::Other => &["--shuffle-sections=.text.*=1"],
            _ => &[],
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Initramfs {
    Direct,
    Default,
    User,
    Rust,
    Nix,
    Disk,
    Firmware,
    Services,
}

fn parts(kernel: Kernel, kind: BootKind) -> (KernelBuild, Initramfs) {
    if kind.direct_root(kernel) || kind.starts_on_root(kernel) {
        return (KernelBuild::Default, Initramfs::Direct);
    }
    match kind {
        BootKind::Image(Image::Ktest) => (KernelBuild::Ktest, Initramfs::Default),
        BootKind::Image(Image::User) => (KernelBuild::Default, Initramfs::User),
        BootKind::Image(Image::Rust) => (KernelBuild::Default, Initramfs::Rust),
        BootKind::Image(Image::Nix) => (KernelBuild::Default, Initramfs::Nix),
        BootKind::Image(Image::Services) => (KernelBuild::Default, Initramfs::Services),
        BootKind::Image(Image::Firmware) if kernel == Kernel::Linux => {
            (KernelBuild::Default, Initramfs::Firmware)
        }
        BootKind::Image(
            Image::Disk
            | Image::Cairn
            | Image::Scsi
            | Image::Nvme
            | Image::Sata
            | Image::Usb
            | Image::Pressure
            | Image::Swap
            | Image::Kexec
            | Image::Net
            | Image::E1000e
            | Image::Igb
            | Image::UsbNet
            | Image::Bench
            | Image::Store
            | Image::Hello
            | Image::Apps
            | Image::Xfstests
            | Image::Debug
            | Image::Firmware
            | Image::Nixos
            | Image::NixosBeside
            | Image::NixosFallback
            | Image::NixosMixed
            | Image::NixosMixedBash
            | Image::NixosLogin
            | Image::NixosSystemd
            | Image::Server
            | Image::ServerEpitaph
            | Image::Mail
            | Image::MailEpitaph,
        )
        | BootKind::Crash(_)
        | BootKind::Replay(_) => (KernelBuild::Default, Initramfs::Disk),
        BootKind::Installed(_) => unreachable!("its disk holds its kernels"),
        BootKind::Image(Image::Default) => (KernelBuild::Default, Initramfs::Default),
        BootKind::Exception(_) => (KernelBuild::Ktest, Initramfs::Default),
    }
}

fn test_dir(target: Target) -> PathBuf {
    build_dir(target).join("test")
}

fn build_path(target: Target, kernel: KernelBuild) -> PathBuf {
    test_dir(target).join(format!("kernel-{}.elf", kernel.as_str()))
}

pub(crate) fn kernel_path(target: Target, kind: BootKind) -> PathBuf {
    build_path(target, parts(Kernel::Epitaph, kind).0)
}

/// The kernel and the image of `boot`, unless its variant has an image.
pub(crate) fn paths_of(boot: &Boot) -> (PathBuf, PathBuf) {
    let image = image_path(boot.target, boot.kind);
    let kernel = kernel_path(boot.target, boot.kind);
    match (boot.variant.rests, boot.variant.handover) {
        (true, _) => (other_kernel_path(boot.target), resting(&image)),
        (false, Some(_)) => (kernel, changing(&image)),
        (false, None) => (kernel, image),
    }
}

/// The builds of the kernel that run in `boot`. The second one, if there is
/// one, takes turns with the first.
pub(crate) struct Kernels {
    first: PathBuf,
    second: Option<PathBuf>,
}

/// How the first line of each build of the kernel begins, after the line of
/// whoever started it.
const ENTERED: &str = "\nEpitaph kernel entered ";

impl Kernels {
    pub(crate) fn of(boot: &Boot) -> Self {
        Self {
            first: paths_of(boot).0,
            second: boot
                .variant
                .handover
                .map(|_| other_kernel_path(boot.target)),
        }
    }

    fn turn(&self, number: usize) -> &Path {
        match &self.second {
            Some(second) if number % 2 == 1 => second,
            _ => &self.first,
        }
    }

    /// The one that ran at the end of `console`.
    pub(crate) fn last(&self, console: &str) -> &Path {
        self.turn(console.matches(ENTERED).count().saturating_sub(1))
    }

    /// What was on `console` under each kernel in turn.
    pub(crate) fn turns<'a>(
        &'a self,
        console: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a Path)> {
        // Only the loader and the firmware speak before the first.
        let from = console.find(ENTERED).map_or(0, |at| at + ENTERED.len());
        let turns = console[from..].split(ENTERED).enumerate();
        turns.map(|(number, text)| (text, self.turn(number)))
    }
}

/// The image like `image` whose programs come to rest over and over.
fn resting(image: &Path) -> PathBuf {
    beside(image, "rests")
}

/// The image or initramfs like `file` with the kernels that take over from
/// each other.
fn changing(file: &Path) -> PathBuf {
    beside(file, "handover")
}

fn beside(file: &Path, what: &str) -> PathBuf {
    let name = file.file_name().expect("an image has a name");
    file.with_file_name(format!("{what}-{}", name.to_string_lossy()))
}

/// The kernel of another layout that the kexec boot starts as well.
pub(crate) fn other_kernel_path(target: Target) -> PathBuf {
    build_path(target, KernelBuild::Other)
}

/// The initramfs `kernel` boots for `kind`. The user and disk boots' differ
/// by kernel: Linux's hold the modules their tests need, such as those that
/// read the disk.
pub(crate) fn initramfs_path(target: Target, kernel: Kernel, kind: BootKind) -> Option<PathBuf> {
    Some(match (parts(kernel, kind).1, kernel) {
        (Initramfs::Direct, _) => return None,
        (Initramfs::Default, _) => target.initramfs_path(),
        (Initramfs::User, Kernel::Linux) => test_initramfs_path(target, "user-linux"),
        (Initramfs::User, Kernel::Epitaph) => test_initramfs_path(target, "user"),
        (Initramfs::Rust, _) => test_initramfs_path(target, "rust"),
        (Initramfs::Nix, _) => test_initramfs_path(target, "nix"),
        (Initramfs::Services, _) => test_initramfs_path(target, "services"),
        (Initramfs::Firmware, _) => test_initramfs_path(target, "firmware-linux"),
        (Initramfs::Disk, Kernel::Linux) => test_initramfs_path(target, "disk-linux"),
        (Initramfs::Disk, Kernel::Epitaph) => test_initramfs_path(target, "disk"),
    })
}

pub(crate) fn image_path(target: Target, kind: BootKind) -> PathBuf {
    let (kernel, initramfs) = parts(Kernel::Epitaph, kind);
    let initramfs = match initramfs {
        Initramfs::Direct => "direct",
        Initramfs::Default => "default",
        Initramfs::User => "user",
        Initramfs::Rust => "rust",
        Initramfs::Nix => "nix",
        Initramfs::Disk => "disk",
        Initramfs::Firmware => "firmware",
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
    assemble(boot.target, kernel, initramfs.as_deref(), &image)?;
    Ok(image)
}

/// Builds every image `boots` need, with kernels of the given flavor.
pub(crate) fn build(boots: &[Boot], suites: &Suites, flavor: Flavor) -> Result<(), String> {
    let mut targets: Vec<Target> = boots.iter().map(|boot| boot.target).collect();
    targets.sort();
    targets.dedup();
    for target in targets {
        fs::create_dir_all(test_dir(target))
            .map_err(|err| format!("failed to create {}: {err}", test_dir(target).display()))?;
        let (installed, boots): (Vec<&Boot>, Vec<&Boot>) = boots
            .iter()
            .filter(|boot| boot.target == target)
            .partition(|boot| matches!(boot.kind, BootKind::Installed(_)));
        if !installed.is_empty() {
            installed::build(target, flavor)?;
        }
        let mut epitaph: Vec<BootKind> = boots
            .iter()
            .filter(|boot| boot.kernels().contains(&Kernel::Epitaph))
            .map(|boot| boot.kind)
            .collect();
        let rests = boots.iter().any(|boot| boot.variant.rests);
        let changes = boots.iter().any(|boot| boot.variant.handover.is_some());
        side_by_side(vec![
            Box::new(|| build_roots(target, &boots, suites)),
            Box::new(|| build_kernels(target, &epitaph, flavor, rests, changes)),
        ])?;
        epitaph.sort_by_key(|&kind| image_path(target, kind));
        epitaph.dedup_by_key(|kind| image_path(target, *kind));
        for kind in epitaph {
            let (mut kernel, mut image) = (kernel_path(target, kind), image_path(target, kind));
            let mut initramfs = initramfs_path(target, Kernel::Epitaph, kind);
            if rests {
                (kernel, image) = (other_kernel_path(target), resting(&image));
            } else if let Some(plain) = initramfs.as_mut().filter(|_| changes) {
                let kernels = [
                    ("kernel", loadable(&kernel)?),
                    ("other-kernel", loadable(&other_kernel_path(target))?),
                ];
                let both = changing(plain);
                add_files(plain, &kernels, &both)?;
                (*plain, image) = (both, changing(&image));
            }
            assemble(target, &kernel, initramfs.as_deref(), &image)?;
        }
    }
    Ok(())
}

/// Whether one of `boots` starts from a copy of `disk`.
fn uses(boots: &[&Boot], target: Target, disk: &Path) -> bool {
    boots.iter().any(|boot| match boot.kind {
        BootKind::Image(image) => image.disk_path(target).as_deref() == Some(disk),
        BootKind::Crash(crash) => disk == crash.root.image_path(target),
        BootKind::Replay(_) => Image::Xfstests.disk_path(target).as_deref() == Some(disk),
        BootKind::Exception(_) | BootKind::Installed(_) => false,
    })
}

/// Builds the loader and every kernel that the boots of `kinds` need.
/// If they come to rest over and over, `rests`, they all have the one that
/// lets them. With `changes` that one takes turns with theirs.
fn build_kernels(
    target: Target,
    kinds: &[BootKind],
    flavor: Flavor,
    rests: bool,
    changes: bool,
) -> Result<(), String> {
    if kinds.is_empty() {
        return Ok(());
    }
    build_loader(target)?;
    let package = env::var_os("EPITAPH_PACKAGE").map(PathBuf::from);
    let mut built = Vec::new();
    let kexec = kinds.contains(&BootKind::Image(Image::Kexec));
    let other = kexec || rests || changes;
    let own = kinds.iter().filter(|_| !rests || kexec);
    let kernels = own.map(|&kind| parts(Kernel::Epitaph, kind).0);
    for kernel in kernels.chain(other.then_some(KernelBuild::Other)) {
        if !built.contains(&kernel) {
            // Every kernel is built to the same output path, so each build is
            // copied away before the next.
            let file = match &package {
                Some(package) if kernel == KernelBuild::Default => package.join("kernel.elf"),
                _ => {
                    build_kernel(target, kernel.features(), flavor, kernel.linker_args())?;
                    target.kernel_output_path(flavor)
                }
            };
            copy_file(&file, &build_path(target, kernel))?;
            built.push(kernel);
        }
    }
    Ok(())
}

/// Builds the initramfs and the disks that `boots` start from, with all they
/// hold.
fn build_roots(target: Target, boots: &[&Boot], suites: &Suites) -> Result<(), String> {
    let needs = |initramfs, kernel: Option<Kernel>| {
        boots.iter().any(|boot| {
            boot.kernels().into_iter().any(|k| {
                kernel.is_none_or(|wanted| k == wanted) && parts(k, boot.kind).1 == initramfs
            })
        })
    };
    let build_default = || match needs(Initramfs::Default, None) {
        true => build_initramfs(target).map(drop),
        false => Ok(()),
    };
    let uses = |disk: PathBuf| uses(boots, target, &disk);
    if let Some(image) = Image::NixosLogin
        .disk_path(target)
        .filter(|path| uses(path.clone()))
    {
        let module = workspace_root().join("tests/console/nixos-login.nix");
        let profile = nixos::build_profile(target, &[module], true)?;
        nixos::build_machine(target, profile, &image, None)?;
    }
    let systems: Vec<System> = System::ALL
        .into_iter()
        .filter(|&system| uses(nixos::disk_path(target, system)))
        .collect();
    let (user, nix, disk, store, hello, apps, xfstests, debug, firmware, services) = (
        needs(Initramfs::User, None),
        needs(Initramfs::Nix, None),
        uses(RootFs::Ext4.image_path(target)) || uses(RootFs::Cairn.image_path(target)),
        uses(store_image_path(target, "store")),
        uses(store_image_path(target, "hello")),
        uses(store_image_path(target, "apps")),
        uses(store_image_path(target, "xfstests")),
        uses(store_image_path(target, "debug")),
        uses(store_image_path(target, "firmware")),
        needs(Initramfs::Services, None),
    );
    let rust = needs(Initramfs::Rust, None);
    if rust
        || user
        || nix
        || disk
        || store
        || hello
        || apps
        || xfstests
        || debug
        || firmware
        || services
        || !systems.is_empty()
    {
        let mut bins = vec!["runner"];
        let replays = boots
            .iter()
            .any(|boot| matches!(boot.kind, BootKind::Replay(_)));
        let proxies = boots
            .iter()
            .any(|boot| boot.expected.iter().any(|test| test == PROXY_BENCH));
        let user_tests = user_tests(boots, &suites.user);
        if user {
            let is_applet = |test: &UserTest| matches!(test, UserTest::Applet(_));
            if user_tests.iter().any(is_applet) {
                bins.push("programs");
            }
            bins.extend(standalone(&user_tests));
        }
        if replays {
            bins.extend(REPLAY_PROGRAMS);
        }
        if disk {
            bins.extend(DISK_PROGRAMS);
            bins.extend(standalone(&suites.disk));
        }
        if debug {
            bins.push("target");
        }
        if services {
            bins.extend(["nfs_beside", "peer", "probe", "served"]);
        }
        if proxies {
            bins.push("origin");
        }
        if !systems.is_empty() {
            bins.extend(["listening", "journal-files"]);
            bins.extend(standalone(&suites.nixos));
        }
        let journal_bench = suites
            .nixos
            .iter()
            .any(|test| test.name() == "journal_bench");
        if journal_bench {
            bins.push("journal-bench");
        }
        let fences = suites
            .nixos
            .iter()
            .any(|test| test.name() == "journal_fences");
        if fences {
            bins.push("journal-fences");
        }
        let crash = suites
            .nixos
            .iter()
            .any(|test| test.name() == "journal_crash");
        let mut built = None;
        let mut profiles = Vec::new();
        let is_kexec = |boot: &&Boot| boot.kind == BootKind::Image(Image::Kexec);
        let manager = services || !systems.is_empty() || boots.iter().any(is_kexec);
        side_by_side(vec![
            Box::new(|| {
                build_default()?;
                built = Some(build_programs(target, &bins, manager, crash)?);
                Ok(())
            }),
            Box::new(|| {
                profiles = nixos::profiles(target, &systems)?;
                Ok(())
            }),
        ])?;
        let (binaries, init) = built.expect("the lane built the programs");
        let runner = binaries.join("runner");
        let programs = |names: &[&str]| -> Vec<(String, PathBuf)> {
            let file = |name: &&str| (name.to_string(), binaries.join(name));
            names.iter().map(file).collect()
        };
        if let Some(init) = init {
            if services {
                let dir = userspace_dir().join("services");
                let mut programs = programs(&["runner", "nfs_beside", "peer", "probe", "served"]);
                for script in ["lib", "last"] {
                    programs.push((script.to_string(), dir.join(script)));
                }
                let modules = match needs(Initramfs::Services, Some(Kernel::Linux)) {
                    true => linux_modules::modules(target, &linux_modules::SERVICES)?,
                    false => Vec::new(),
                };
                build_services_initramfs(
                    target,
                    Image::Services.test_deadline(),
                    &init,
                    &programs,
                    &units(&dir.join("units"))?,
                    &dir.join("fstab"),
                    &files(&suites.services, &binaries),
                    &modules,
                )?;
            }
            let mut programs = programs(&["runner", "listening", "journal-files"]);
            if journal_bench {
                programs.push(("journal-bench".into(), binaries.join("journal-bench")));
            }
            if fences {
                programs.push(("journal-fences".into(), binaries.join("journal-fences")));
            }
            programs.extend(helpers(&init));
            programs.push(("init".to_string(), init));
            for (system, profile) in systems.into_iter().zip(profiles) {
                let image = match system {
                    System::Epitaph => Image::Nixos,
                    System::Mixed => Image::NixosMixed,
                    System::MixedBash => Image::NixosMixedBash,
                    System::Systemd => Image::NixosSystemd,
                    System::Server => Image::Server,
                    System::ServerEpitaph => Image::ServerEpitaph,
                    System::Mail => Image::Mail,
                    System::MailEpitaph => Image::MailEpitaph,
                };
                let tests = files(suites.of(image), &binaries);
                nixos::build_test_disk(
                    target,
                    system,
                    profile,
                    if journal_bench || suites.nixos.iter().any(|test| test.name() == "fs_ops") {
                        std::time::Duration::from_secs(90)
                    } else {
                        image.test_deadline()
                    },
                    &programs,
                    &tests,
                )?;
            }
        }
        if rust {
            let binaries = rust_programs(target)?;
            build_test_initramfs(
                target,
                "rust",
                Image::Rust.test_deadline(),
                &runner,
                &files(&suites.rust, &binaries),
                None,
                None,
            )?;
        }
        if user {
            let mut tests = files(&user_tests, &binaries);
            if user_tests
                .iter()
                .any(|t| t.name().starts_with("translator_vectors_"))
            {
                translator::vectors(target, &mut tests)?;
            }
            let bench = user_tests
                .iter()
                .any(|t| t.name() == "translator_bench")
                .then(|| translator::benchmark(target))
                .transpose()?;
            if needs(Initramfs::User, Some(Kernel::Linux)) {
                let mut wanted = [&USER[..], &FILTER].concat();
                if target == Target::X86_64 {
                    wanted.extend(["i8042", "atkbd", "psmouse"]);
                }
                let mut tests = tests.clone();
                let mut store = None;
                if let Some(bench) = &bench {
                    // How QEMU's programs start others of their architecture.
                    wanted.push("binfmt_misc");
                    let (files, packages) = bench.image(Kernel::Linux)?;
                    tests.extend(files);
                    store = Some(packages);
                }
                let modules = linux_modules::modules(target, &wanted)?;
                build_test_initramfs(
                    target,
                    "user",
                    Image::User.test_deadline(),
                    &runner,
                    &tests,
                    store.as_ref(),
                    Some(&modules),
                )?;
            }
            if needs(Initramfs::User, Some(Kernel::Epitaph)) {
                if user_tests.iter().any(|t| {
                    t.name().starts_with("translator_")
                        && !t.name().starts_with("translator_vectors_")
                        && t.name() != "translator_bench"
                }) {
                    translator::programs(target, &mut tests)?;
                }
                let dynamic = user_tests.iter().any(|t| {
                    matches!(
                        t.name(),
                        "translator_dynamic"
                            | "translator_dynamic_cached"
                            | "translator_cache"
                            | "translator_cache_integrity"
                    )
                });
                let store = match &bench {
                    Some(bench) => {
                        let (files, packages) = bench.image(Kernel::Epitaph)?;
                        tests.extend(files);
                        Some(packages)
                    }
                    None => dynamic.then(|| translator::commands(target)).transpose()?,
                };
                build_test_initramfs(
                    target,
                    "user",
                    Image::User.test_deadline(),
                    &runner,
                    &tests,
                    store.as_ref(),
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
                let mut programs = programs(DISK_PROGRAMS);
                for (image, tests) in [(Image::Net, &suites.net), (Image::Bench, &suites.bench)] {
                    programs.extend(tests.iter().filter_map(|test| match test {
                        UserTest::Script(name, path) => {
                            Some((format!("{}/{name}.sh", image.as_str()), path.clone()))
                        }
                        UserTest::Program(_) | UserTest::Applet(_) => None,
                    }));
                }
                // Those of a test that is not run would take their room.
                let mut tools = vec![
                    (CONTAINER_TEST, target.containers_env(), "container"),
                    (TAILNET_TEST, target.tailnet_env(), "tailnet"),
                ];
                tools.retain(|(test, ..)| {
                    let expects = |boot: &&Boot| boot.expected.iter().any(|own| own == test);
                    boots.iter().any(expects)
                });
                let tools: Vec<_> = tools
                    .into_iter()
                    .map(|(_, variable, name)| (variable, name))
                    .collect();
                for root in [RootFs::Ext4, RootFs::Cairn] {
                    if !uses(root.image_path(target)) {
                        continue;
                    }
                    build_disk(
                        target,
                        root,
                        Image::Disk.test_deadline(),
                        &runner,
                        &files(&suites.disk, &binaries),
                        &programs,
                        &store,
                        &tools,
                    )?;
                }
                build_spare(target)?;
            }
        }
        if apps {
            let mut tools = vec![(
                "apps/setup.sh".into(),
                userspace_dir().join("apps/lib/setup.sh"),
            )];
            let foreign = std::env::var_os("EPITAPH_TRANSLATE_APPS").is_some();
            let arch = if foreign {
                tools.push(("apps/translator".into(), build_translator(target)?));
                tools.push((
                    "apps/install".into(),
                    translator::example(target, "install")?,
                ));
                match target {
                    Target::X86_64 => Target::Aarch64,
                    Target::Aarch64 => Target::X86_64,
                }
            } else {
                target
            };
            let selected = |name: &str| {
                boots
                    .iter()
                    .any(|boot| boot.expected.iter().any(|t| t == name))
            };
            let commands_only = suites.apps.iter().all(|test| {
                test.name() == "commands" || !selected(&format!("apps::{}", test.name()))
            });
            let mut paths = if foreign && commands_only {
                translator::commands(target)?
            } else if foreign {
                nix_store::foreign(arch.apps_env())?
            } else {
                nix_store::fetch(arch.apps_env())?
            };
            if foreign && selected("apps::podman") {
                // The container's filter checks the architecture of its calls.
                let busybox = nix_store::foreign(arch.busybox_env())?;
                tools.push((
                    "apps/busybox".into(),
                    busybox.programs[0].join("bin/busybox"),
                ));
            }
            if selected(PROXY_BENCH) {
                tools.push(("apps/origin".into(), binaries.join("origin")));
                for program in nix_store::fetch(arch.proxies_env())?.programs {
                    paths.add(program)?;
                }
            }
            if selected("apps::liburing") {
                paths.add(liburing_tests(arch)?)?;
            }
            if selected("apps::libfuse") {
                paths.add(nix_store::build(&format!(
                    "libfuse-tests-{}",
                    arch.as_str()
                ))?)?;
            }
            if selected("apps::ltp") {
                paths.add(nix_store::build(&format!("ltp-tests-{}", arch.as_str()))?)?;
            }
            build_store_disk(
                target,
                Image::Apps.as_str(),
                Image::Apps.test_deadline(),
                &runner,
                &files(&suites.apps, &binaries),
                &tools,
                &paths,
            )?;
        }
        if xfstests {
            let lib = userspace_dir().join("xfstests/lib");
            let mut programs: Vec<(String, PathBuf)> = fs::read_dir(&lib)
                .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                .map_err(|err| format!("failed to list {}: {err}", lib.display()))?
                .into_iter()
                .map(|file| {
                    let name = file.file_name().to_string_lossy().into_owned();
                    (format!("xfstests/{name}"), file.path())
                })
                .collect();
            let mut paths = nix_store::fetch(target.xfstests_env())?;
            paths.add(nix_store::build(&format!(
                "xfstests-uring-{}",
                target.as_str()
            ))?)?;
            if replays {
                programs
                    .extend(REPLAY_PROGRAMS.map(|name| (name.to_string(), binaries.join(name))));
            }
            build_store_disk(
                target,
                Image::Xfstests.as_str(),
                Image::Xfstests.test_deadline(),
                &runner,
                &files(&suites.xfstests, &binaries),
                &programs,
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
        if firmware {
            build_store_disk(
                target,
                Image::Firmware.as_str(),
                Image::Firmware.test_deadline(),
                &runner,
                &files(&suites.firmware, &binaries),
                &[(
                    "firmware/lib.py".to_string(),
                    userspace_dir().join("firmware/lib/lib.py"),
                )],
                &nix_store::fetch(target.firmware_env())?,
            )?;
        }
        if store || hello {
            let lib = userspace_dir().join("store/lib");
            let mut programs = ["setup.sh", "run.nix", "bridge.sh"]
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
                let mut programs = programs.clone();
                programs.push((
                    "store/ipset-tests".to_string(),
                    nix_store::build("ipset-tests")?,
                ));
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
    } else {
        build_default()?;
    }
    if needs(Initramfs::Disk, Some(Kernel::Linux)) {
        let modules = linux_modules::modules(target, &linux_modules::disk(target))?;
        build_disk_initramfs(target, "disk-linux", &modules)?;
    }
    if needs(Initramfs::Firmware, None) {
        let wanted = [&linux_modules::disk(target)[..], &["efivarfs"]].concat();
        let modules = linux_modules::modules(target, &wanted)?;
        build_disk_initramfs(target, "firmware-linux", &modules)?;
    }
    if needs(Initramfs::Disk, Some(Kernel::Epitaph)) {
        build_disk_initramfs(target, "disk", &[])?;
    }
    Ok(())
}

/// Only the Rust boot needs the standard library for Epitaph.
fn rust_programs(target: Target) -> Result<PathBuf, String> {
    let triple = format!("{}-unknown-epitaph", target.as_str());
    let tests = userspace_dir();
    let output = tests.join("target");
    let mut build = Command::new("nix");
    build
        .current_dir(crate::utils::workspace_root())
        .args([
            "develop",
            ".#epitaph",
            "-c",
            "cargo",
            "build",
            "--locked",
            "--manifest-path",
        ])
        .arg(tests.join("rust/Cargo.toml"))
        .arg("--target-dir")
        .arg(&output)
        .args(["--target", &triple]);
    run_command(&mut build, &format!("build the Rust tests for {triple}"))?;
    Ok(output.join(triple).join("debug"))
}

/// The only test that needs the proxies and the origin behind them.
pub(super) const PROXY_BENCH: &str = "apps::bench_proxy";

/// The store path of liburing's tests.
fn liburing_tests(target: Target) -> Result<PathBuf, String> {
    nix_store::build(&format!("liburing-tests-{}", target.as_str()))
}

const DISK_PROGRAMS: &[&str] = &[
    "crash",
    "pressure",
    "out_of_memory",
    "memory_low",
    "fsync_append",
    "direct_reads",
    "swap",
    "kexec",
    "goes_on",
    "family",
    "disks_again",
    "pipeline",
    "event_loop",
    "timers",
    "pidfds",
    "sockets",
    "files_stay",
    "mounts_stay",
    "network",
    "opened_stay",
    "volume_stays",
    "groups_stay",
    "networks_stay",
    "pids_stay",
    "interfaces",
    "far_end",
    "filter_stays",
    "bpf_stays",
    "confined",
    "namespaces",
    "overlays_stay",
    "container_stays",
    "tailnet_stays",
    "units_stay",
    "secrets",
];

/// What the replay boots run, on the disk of the xfstests boot, which has
/// `fsstress`.
const REPLAY_PROGRAMS: [&str; 2] = ["crash", "replay"];

/// Up to this many tests build faster one by one than with all others.
const FEW: usize = 8;

/// The tests the user boots run. A shard packs just its tests so the
/// command line need not list them. A few build faster as separate programs.
fn user_tests(boots: &[&Boot], all: &[UserTest]) -> Vec<UserTest> {
    let wanted = |test: &&UserTest| {
        let name = format!("{}::{}", Image::User.as_str(), test.name());
        boots.iter().any(|boot| boot.expected.contains(&name))
    };
    let wanted: Vec<&UserTest> = all.iter().filter(wanted).collect();
    if wanted.len() > FEW {
        return wanted.into_iter().cloned().collect();
    }
    let alone = |test: &UserTest| match test {
        UserTest::Applet(name) => UserTest::Program(name.clone()),
        test => test.clone(),
    };
    wanted.into_iter().map(alone).collect()
}

/// Cargo also discovers the sources of the applets as binary targets.
/// Only ask for those that need to be linked separately.
fn standalone(tests: &[UserTest]) -> impl Iterator<Item = &str> {
    tests.iter().filter_map(|test| match test {
        UserTest::Program(name) => Some(name.as_str()),
        _ => None,
    })
}

/// Builds the test programs and, when needed, the service manager. Returns
/// the directory of the programs and the path of the manager.
pub(super) fn build_programs(
    target: Target,
    bins: &[&str],
    manager: bool,
    journal_crash: bool,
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
        .args(["--locked", "--workspace"]);
    for bin in bins {
        programs.args(["--bin", bin]);
    }
    let tests_action = format!("build the userspace tests for {}", target.as_str());
    if !manager {
        run_command(&mut programs, &tests_action)?;
        return Ok((binaries, None));
    }

    let (mut service, init) = service_manager(target);
    service.args(["--features", "init/activation-test"]);
    if journal_crash {
        service.args(["--features", "journal/crash-test"]);
    }
    let init_action = format!("build the service manager for {}", target.as_str());
    side_by_side(vec![
        Box::new(|| run_command(&mut programs, &tests_action)),
        Box::new(|| run_command(&mut service, &init_action)),
    ])?;
    Ok((binaries, Some(init)))
}

/// The files of `tests` in the image, whose programs are in `binaries`.
fn files(tests: &[UserTest], binaries: &Path) -> Vec<TestFile> {
    tests
        .iter()
        .map(|test| match test {
            UserTest::Program(name) => TestFile::File(name.clone(), binaries.join(name)),
            UserTest::Applet(name) => TestFile::Applet(name.clone(), binaries.join("programs")),
            UserTest::Script(name, path) => TestFile::File(format!("{name}.sh"), path.clone()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernels_take_turns() {
        let kernels = |second: Option<&str>| Kernels {
            first: "a".into(),
            second: second.map(PathBuf::from),
        };
        let entered = |text| format!("start{ENTERED}{text}");
        let console = [
            entered("1"),
            entered("2\n    | Epitaph kernel entered"),
            entered("3"),
        ];
        let both = kernels(Some("b"));
        for (count, last) in [(0, "a"), (1, "a"), (2, "b"), (3, "a")] {
            assert_eq!(both.last(&console[..count].concat()), Path::new(last));
        }
        let turns = |kernels: &Kernels| {
            let console = console.concat();
            let turns = kernels.turns(&console).map(|(text, kernel)| {
                let first = text.chars().next().unwrap();
                (first, kernel.to_str().unwrap().to_string())
            });
            turns.collect::<Vec<_>>()
        };
        let named =
            |names: [&str; 3]| -> Vec<_> { "123".chars().zip(names.map(str::to_string)).collect() };
        assert_eq!(turns(&both), named(["a", "b", "a"]));
        assert_eq!(turns(&kernels(None)), named(["a", "a", "a"]));
        let linux: Vec<_> = both.turns("no such line").collect();
        assert_eq!(linux, [("no such line", Path::new("a"))]);
    }

    #[test]
    fn compiled_disks_share_an_efi_image_without_an_archive() {
        let target = Target::Aarch64;
        let direct = image_path(target, BootKind::Image(Image::Nixos));
        for image in [
            Image::Nixos,
            Image::NixosFallback,
            Image::ServerEpitaph,
            Image::MailEpitaph,
        ] {
            let kind = BootKind::Image(image);
            assert_eq!(image_path(target, kind), direct);
            assert!(initramfs_path(target, Kernel::Epitaph, kind).is_none());
            assert_eq!(
                initramfs_path(target, Kernel::Linux, kind),
                Some(test_initramfs_path(target, "disk-linux"))
            );
        }
        for image in [
            Image::Disk,
            Image::NixosLogin,
            Image::NixosSystemd,
            Image::Server,
            Image::Mail,
        ] {
            let kind = BootKind::Image(image);
            assert_ne!(image_path(target, kind), direct);
            assert_eq!(
                initramfs_path(target, Kernel::Epitaph, kind),
                Some(test_initramfs_path(target, "disk"))
            );
        }
    }
}
