//! Builds everything the selected boots need, once, before any boot starts.

#[path = "translator.rs"]
mod translator;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::catalog::{
    userspace_dir, Boot, BootKind, Image, Kernel, Suites, UserTest, CONTAINER_TEST, DATABASES_TEST,
    MARIADB_TEST, TAILNET_TEST,
};
use crate::commands::build::{
    build_kernel_with, build_program, build_service_manager, build_translator, helpers, loadable,
    program_of, Compilers, Flavor, Made,
};
use crate::commands::image::assemble;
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
use crate::platform::{Board, Target};
use crate::products::{self, Part};
use crate::utils::{
    build_dir, copy_file, copy_program, run_command, run_for_output, share_file, side_by_side,
    side_by_side_up_to, workspace_root, Lane,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum KernelBuild {
    Default,
    Ktest,
    /// One that says that programs can go on under it, with its functions in
    /// another order than the default, so that each is at another address.
    Other,
    /// One that has `/dev/kvm`.
    Guests,
}

impl KernelBuild {
    fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Ktest => "ktest",
            Self::Other => "other",
            Self::Guests => "guests",
        }
    }

    fn features(self) -> &'static [&'static str] {
        match self {
            Self::Default => &[],
            Self::Other => &["handover"],
            Self::Ktest => &["ktest"],
            Self::Guests => &["kvm"],
        }
    }

    fn linker_args(self) -> &'static [&'static str] {
        match self {
            Self::Other => &["--shuffle-sections=.text.*=1"],
            _ => &[],
        }
    }

    /// Whether cargo builds it in a directory of its own, and so beside the
    /// others. A kernel alone keeps a machine of four cores half busy.
    fn is_beside(self) -> bool {
        self == Self::Other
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
            | Image::NixosFallback
            | Image::NixosMixed
            | Image::NixosMixedBash
            | Image::NixosLogin
            | Image::NixosSystemd
            | Image::Server
            | Image::ServerEpitaph
            | Image::Mail
            | Image::MailEpitaph
            | Image::Containers,
        )
        | BootKind::Crash(_)
        | BootKind::Replay(_) => (KernelBuild::Default, Initramfs::Disk),
        BootKind::Installed => unreachable!("its disk holds its kernels"),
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
    if has_guests(boot) {
        let kernel = build_path(boot.target, KernelBuild::Guests);
        return (kernel, beside(&image, "guests"));
    }
    match (boot.variant.rests, boot.variant.handover) {
        (true, _) => (other_kernel_path(boot.target), resting(&image)),
        (false, Some(_)) => (kernel, changing(&image)),
        (false, None) => (kernel, image),
    }
}

/// Whether programs in `boot` have virtual machines of their own.
fn has_guests(boot: &Boot) -> bool {
    boot.variant.board == Some(Board::Guests) && boot.kind == BootKind::Image(Image::User)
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

/// The service manager of the boots, which one of the kexec boot starts.
pub(crate) fn manager_path(target: Target) -> PathBuf {
    test_dir(target).join("service-manager")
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
    let program = program_of(&image);
    build_program(boot.target, kernel, "target", &program)?;
    assemble(boot.target, &program, initramfs.as_deref(), &image)?;
    Ok(image)
}

/// The targets of `boots`.
fn targets(boots: &[Boot]) -> Vec<Target> {
    let mut targets: Vec<Target> = boots.iter().map(|boot| boot.target).collect();
    targets.sort();
    targets.dedup();
    targets
}

/// What a machine compiles for some boots, while others compile the rest.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Share {
    All,
    /// The kernel that takes over in the `kexec` boots.
    SecondKernel,
    /// All but the second kernel.
    Rest,
}

impl Share {
    fn has(self, kernel: KernelBuild) -> bool {
        match self {
            Self::All => true,
            Self::SecondKernel => kernel.is_beside(),
            Self::Rest => !kernel.is_beside(),
        }
    }
}

/// Makes what the compilers make for `boots`, or a share of it, with kernels of
/// the given flavor, and puts together no image of it. [`build`] then finds all
/// it asks for among the products.
pub(crate) fn compile(
    boots: &[Boot],
    suites: &Suites,
    flavor: Flavor,
    share: Share,
) -> Result<(), String> {
    for target in targets(boots) {
        let (installed, boots): (Vec<&Boot>, Vec<&Boot>) = boots
            .iter()
            .filter(|boot| boot.target == target)
            .partition(|boot| matches!(boot.kind, BootKind::Installed));
        let installed = !installed.is_empty();
        let needs = Needs::of(target, &boots, suites);
        let mut made = needs.made();
        if installed {
            made.extend(INSTALLED);
        }
        let compilers = Compilers::only(target, flavor, made.clone());
        let mut kernels = kernels_of(&boots);
        if installed && !kernels.contains(&KernelBuild::Default) {
            kernels.push(KernelBuild::Default);
        }
        kernels.retain(|&kernel| share.has(kernel));
        let compile_kernels = || {
            each_kernel(&kernels, |kernel| {
                compile_kernel(target, kernel, flavor).map(drop)
            })
        };
        if share == Share::SecondKernel {
            if kernels.is_empty() {
                return Err("none of these boots has a second kernel".to_string());
            }
            compile_kernels()?;
            continue;
        }
        side_by_side(vec![
            Box::new(compile_kernels),
            Box::new(|| {
                if made.contains(&Made::Manager) {
                    build_service_manager(&compilers, &[])?;
                }
                if needs.programs() {
                    build_programs(
                        &compilers,
                        &needs.bins(suites),
                        needs.manager,
                        needs.journal_crash,
                    )?;
                }
                Ok(())
            }),
            Box::new(|| {
                for &made in &made {
                    match made {
                        Made::Manager | Made::TestedManager => continue,
                        Made::Translator => build_translator(&compilers)?,
                        Made::Guests => translator::guests(&compilers)?,
                        Made::Example(name) => translator::example(&compilers, name)?,
                    };
                }
                Ok(())
            }),
            Box::new(|| match needs.rust {
                true => rust_programs(target, suites).map(drop),
                false => Ok(()),
            }),
            Box::new(|| match needs.systems.contains(&System::Epitaph) {
                true => unit_reader(target),
                false => Ok(()),
            }),
        ])?;
    }
    Ok(())
}

/// Builds every image `boots` need, with kernels of the given flavor.
pub(crate) fn build(boots: &[Boot], suites: &Suites, flavor: Flavor) -> Result<(), String> {
    for target in targets(boots) {
        fs::create_dir_all(test_dir(target))
            .map_err(|err| format!("failed to create {}: {err}", test_dir(target).display()))?;
        let (installed, boots): (Vec<&Boot>, Vec<&Boot>) = boots
            .iter()
            .filter(|boot| boot.target == target)
            .partition(|boot| matches!(boot.kind, BootKind::Installed));
        if !installed.is_empty() {
            let compilers = Compilers::only(target, flavor, INSTALLED.to_vec());
            installed::build(&compilers)?;
        }
        let mut epitaph: Vec<BootKind> = boots
            .iter()
            .filter(|boot| boot.kernels().contains(&Kernel::Epitaph))
            .map(|boot| boot.kind)
            .collect();
        let rests = boots.iter().any(|boot| boot.variant.rests);
        let changes = boots.iter().any(|boot| boot.variant.handover.is_some());
        side_by_side(vec![
            Box::new(|| build_roots(target, &boots, suites, flavor)),
            Box::new(|| build_kernels(target, &kernels_of(&boots), flavor)),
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
            assemble(target, &program_of(&kernel), initramfs.as_deref(), &image)?;
        }
        if let Some(boot) = boots.iter().find(|boot| has_guests(boot)) {
            let (kernel, image) = paths_of(boot);
            let initramfs = initramfs_path(target, Kernel::Epitaph, boot.kind);
            assemble(target, &program_of(&kernel), initramfs.as_deref(), &image)?;
        }
    }
    Ok(())
}

/// Whether one of `boots` starts from a copy of `disk`.
fn uses(boots: &[&Boot], target: Target, disk: &Path) -> bool {
    boots.iter().any(|boot| match boot.kind {
        BootKind::Image(_) => boot.disk_path().as_deref() == Some(disk),
        BootKind::Crash(crash) => disk == crash.root.image_path(target),
        BootKind::Replay(_) => Image::Xfstests.disk_path(target).as_deref() == Some(disk),
        BootKind::Exception(_) | BootKind::Installed => false,
    })
}

/// The kernels that `boots` need. If they come to rest over and over, they all
/// have the one that lets them. Where kernels take over from each other, that
/// one takes turns with theirs.
fn kernels_of(boots: &[&Boot]) -> Vec<KernelBuild> {
    let kinds = || {
        let epitaph = |boot: &&&Boot| boot.kernels().contains(&Kernel::Epitaph);
        boots.iter().filter(epitaph).map(|boot| boot.kind)
    };
    if kinds().next().is_none() {
        return Vec::new();
    }
    let rests = boots.iter().any(|boot| boot.variant.rests);
    let changes = boots.iter().any(|boot| boot.variant.handover.is_some());
    let kexec = kinds().any(|kind| kind == BootKind::Image(Image::Kexec));
    let own = kinds().filter(|_| !rests || kexec);
    let mut kernels = Vec::new();
    let guests = boots.iter().any(|boot| has_guests(boot));
    for kernel in own
        .map(|kind| parts(Kernel::Epitaph, kind).0)
        .chain((kexec || rests || changes).then_some(KernelBuild::Other))
        .chain(guests.then_some(KernelBuild::Guests))
    {
        if !kernels.contains(&kernel) {
            kernels.push(kernel);
        }
    }
    kernels
}

/// Runs `make` for each of `kernels`: for those that share a directory in turn,
/// and for the others beside them.
fn each_kernel(
    kernels: &[KernelBuild],
    make: impl Fn(KernelBuild) -> Result<(), String> + Sync,
) -> Result<(), String> {
    let make = &make;
    let (beside, in_turn): (Vec<KernelBuild>, Vec<KernelBuild>) =
        kernels.iter().partition(|kernel| kernel.is_beside());
    let mut lanes: Vec<Lane> = vec![Box::new(move || in_turn.into_iter().try_for_each(make))];
    for kernel in beside {
        lanes.push(Box::new(move || make(kernel)));
    }
    side_by_side(lanes)
}

fn compile_kernel(target: Target, kernel: KernelBuild, flavor: Flavor) -> Result<PathBuf, String> {
    let shared = flavor.target_dir();
    let dir = match kernel.is_beside() {
        true => format!("{shared}/{}", kernel.as_str()),
        false => shared.to_string(),
    };
    build_kernel_with(
        target,
        flavor,
        kernel.features(),
        kernel.linker_args(),
        &dir,
    )
}

/// Builds `kernels` with their EFI programs.
fn build_kernels(target: Target, kernels: &[KernelBuild], flavor: Flavor) -> Result<(), String> {
    let package = env::var_os("EPITAPH_PACKAGE").map(PathBuf::from);
    each_kernel(kernels, |kernel| {
        let to = build_path(target, kernel);
        if let Some(package) = package.as_ref().filter(|_| kernel == KernelBuild::Default) {
            return take_kernel(&package.join("kernel"), &to);
        }
        // Those of one directory are built to the same output path, where the
        // next build puts a file of its own.
        let file = compile_kernel(target, kernel, flavor)?;
        share_file(&program_of(&file), &program_of(&to))?;
        share_file(&file, &to)
    })
}

/// Has `kernel` be the one in the EFI program `from`, and its own program a copy.
fn take_kernel(from: &Path, kernel: &Path) -> Result<(), String> {
    let program = program_of(kernel);
    copy_file(from, &program)?;
    let bytes =
        fs::read(&program).map_err(|err| format!("failed to read {}: {err}", from.display()))?;
    let file = epitaph_boot::pe::kernel(&bytes)
        .ok_or_else(|| format!("{} has no kernel in it", from.display()))?;
    // The old file may be the compiler's own as well.
    let _ = fs::remove_file(kernel);
    write_file(kernel, file)
}

/// What the compilers make for the disk of the installed machine, beside the
/// kernel.
const INSTALLED: [Made; 2] = [Made::Manager, Made::Translator];

/// What the initramfs and disks that the boots of a target start from hold.
struct Needs {
    default: bool,
    user: bool,
    rust: bool,
    nix: bool,
    services: bool,
    disk: bool,
    store: bool,
    hello: bool,
    apps: bool,
    xfstests: bool,
    debug: bool,
    firmware: bool,
    login: bool,
    systems: Vec<System>,
    user_tests: Vec<UserTest>,
    replays: bool,
    proxies: bool,
    /// The service manager as the tests want it.
    manager: bool,
    journal_bench: bool,
    journal_fences: bool,
    journal_crash: bool,
}

impl Needs {
    fn of(target: Target, boots: &[&Boot], suites: &Suites) -> Self {
        let needs = |initramfs| needs(boots, initramfs, None);
        let uses = |disk: PathBuf| uses(boots, target, &disk);
        let journal = |name: &str| suites.nixos.iter().any(|test| test.name() == name);
        let systems: Vec<System> = System::ALL
            .into_iter()
            .filter(|&system| uses(nixos::disk_path(target, system)))
            .collect();
        let services = needs(Initramfs::Services);
        let is_kexec = |boot: &&Boot| boot.kind == BootKind::Image(Image::Kexec);
        Self {
            default: needs(Initramfs::Default),
            user: needs(Initramfs::User),
            rust: needs(Initramfs::Rust),
            nix: needs(Initramfs::Nix),
            services,
            disk: uses(RootFs::Ext4.image_path(target)) || uses(RootFs::Cairn.image_path(target)),
            store: uses(store_image_path(target, "store")),
            hello: uses(store_image_path(target, "hello")),
            apps: uses(store_image_path(target, "apps")),
            xfstests: uses(store_image_path(target, "xfstests")),
            debug: uses(store_image_path(target, "debug")),
            firmware: uses(store_image_path(target, "firmware")),
            login: Image::NixosLogin.disk_path(target).is_some_and(uses),
            user_tests: user_tests(boots, &suites.user),
            replays: boots
                .iter()
                .any(|boot| matches!(boot.kind, BootKind::Replay(_))),
            proxies: boots
                .iter()
                .any(|boot| boot.expected.iter().any(|test| test == PROXY_BENCH)),
            manager: services || !systems.is_empty() || boots.iter().any(is_kexec),
            systems,
            journal_bench: journal("journal_bench"),
            journal_fences: journal("journal_fences"),
            journal_crash: journal("journal_crash"),
        }
    }

    /// What the compilers make for the images, beside the programs of the tests.
    /// It is all that [`compile`] makes of it, and all that an image gets.
    fn made(&self) -> Vec<Made> {
        let foreign = self.apps && translates_apps();
        let translates =
            self.login || !self.systems.is_empty() || self.runs_translator() || foreign;
        let made = [
            (self.default || self.login, Made::Manager),
            (self.manager, Made::TestedManager),
            (translates, Made::Translator),
            (self.runs_translator(), Made::Guests),
            (self.runs_vectors(), Made::Example("vectors")),
            (foreign, Made::Example("install")),
        ];
        let wanted = made.into_iter().filter(|(is_wanted, _)| *is_wanted);
        wanted.map(|(_, made)| made).collect()
    }

    /// Whether any image has a program of `userspace/tests`.
    fn programs(&self) -> bool {
        self.rust
            || self.user
            || self.nix
            || self.disk
            || self.store
            || self.hello
            || self.apps
            || self.xfstests
            || self.debug
            || self.firmware
            || self.services
            || !self.systems.is_empty()
    }

    /// The programs of `userspace/tests` that the images have.
    fn bins<'a>(&'a self, suites: &'a Suites) -> Vec<&'a str> {
        let mut bins = vec!["runner"];
        if self.user {
            let is_applet = |test: &UserTest| matches!(test, UserTest::Applet(_));
            if self.user_tests.iter().any(is_applet) {
                bins.push("programs");
            }
            bins.extend(standalone(&self.user_tests));
        }
        if self.replays {
            bins.extend(REPLAY_PROGRAMS);
        }
        if self.disk {
            bins.extend(DISK_PROGRAMS);
            bins.extend(standalone(&suites.disk));
        }
        if self.debug {
            bins.push("target");
        }
        if self.services {
            bins.extend(SERVICES_PROGRAMS);
        }
        if self.proxies {
            bins.push("origin");
        }
        if !self.systems.is_empty() {
            bins.extend(MACHINE_PROGRAMS);
            bins.extend(standalone(&suites.nixos));
        }
        if self.journal_bench {
            bins.push("journal-bench");
        }
        if self.journal_fences {
            bins.push("journal-fences");
        }
        bins
    }

    /// Whether a test runs programs of the other architecture that are built
    /// for it.
    fn runs_translator(&self) -> bool {
        self.user_tests.iter().any(|test| {
            let name = test.name();
            name.starts_with("translator_")
                && !name.starts_with("translator_vectors_")
                && name != "translator_bench"
        })
    }

    fn runs_vectors(&self) -> bool {
        let is_vectors = |test: &UserTest| test.name().starts_with("translator_vectors_");
        self.user_tests.iter().any(is_vectors)
    }
}

/// Whether the programs of the `apps` boot are of the other architecture.
fn translates_apps() -> bool {
    env::var_os("EPITAPH_TRANSLATE_APPS").is_some()
}

/// Whether one of `boots` starts from `initramfs`, on `kernel` if one is given.
fn needs(boots: &[&Boot], initramfs: Initramfs, kernel: Option<Kernel>) -> bool {
    boots.iter().any(|boot| {
        boot.kernels()
            .into_iter()
            .any(|k| kernel.is_none_or(|wanted| k == wanted) && parts(k, boot.kind).1 == initramfs)
    })
}

/// The disks and initramfs made at once. Each has all of its files in memory, a
/// NixOS system a gigabyte of them.
const IMAGES_AT_ONCE: usize = 4;

/// Builds the initramfs and the disks that `boots` start from, with all they
/// hold.
fn build_roots(
    target: Target,
    boots: &[&Boot],
    suites: &Suites,
    flavor: Flavor,
) -> Result<(), String> {
    let needed = Needs::of(target, boots, suites);
    let needs = |initramfs, kernel| needs(boots, initramfs, kernel);
    let each = boots
        .iter()
        .map(|&boot| Needs::of(target, &[boot], suites))
        .collect::<Vec<_>>();
    let compilers = |starts: &dyn Fn(&Needs) -> bool| {
        let own = each.iter().filter(|needs| starts(needs));
        Compilers::only(target, flavor, own.flat_map(Needs::made).collect())
    };
    let build_default = || match needed.default {
        true => build_initramfs(&compilers(&|needs| needs.default)).map(drop),
        false => Ok(()),
    };
    let uses = |disk: PathBuf| uses(boots, target, &disk);
    if let Some(image) = Image::NixosLogin.disk_path(target).filter(|_| needed.login) {
        let module = workspace_root().join("tests/console/nixos-login.nix");
        let profile = nixos::build_profile(target, &[module], true)?;
        nixos::build_machine(&compilers(&|needs| needs.login), profile, &image, None)?;
    }
    if needed.programs() {
        let bins = needed.bins(suites);
        let (runs_translator, runs_vectors) = (needed.runs_translator(), needed.runs_vectors());
        let Needs {
            user,
            rust,
            nix,
            services,
            disk,
            store,
            hello,
            apps,
            xfstests,
            debug,
            firmware,
            ref systems,
            ref user_tests,
            replays,
            manager,
            journal_bench,
            journal_fences: fences,
            journal_crash: crash,
            ..
        } = needed;
        let mut built = None;
        let mut profiles = Vec::new();
        side_by_side(vec![
            Box::new(|| {
                build_default()?;
                let compilers = compilers(&|needs| needs.manager);
                built = Some(build_programs(&compilers, &bins, manager, crash)?);
                Ok(())
            }),
            Box::new(|| {
                profiles = nixos::profiles(target, systems)?;
                Ok(())
            }),
        ])?;
        let (binaries, init) = built.expect("the lane built the programs");
        if let Some(init) = &init {
            copy_file(init, &manager_path(target))?;
        }
        let runner = binaries.join("runner");
        let programs = |names: &[&str]| -> Vec<(String, PathBuf)> {
            let file = |name: &&str| (name.to_string(), binaries.join(name));
            names.iter().map(file).collect()
        };
        let mut machine = programs(&["runner"]);
        machine.extend(programs(&MACHINE_PROGRAMS));
        if journal_bench {
            machine.push(("journal-bench".into(), binaries.join("journal-bench")));
        }
        if fences {
            machine.push(("journal-fences".into(), binaries.join("journal-fences")));
        }
        if let Some(init) = &init {
            machine.extend(helpers(init));
            machine.push(("init".to_string(), init.clone()));
        }
        let shared = (nix || disk)
            .then(|| nix_store::fetch(target.nix_programs_env()))
            .transpose()?;
        let mut scripts = programs(DISK_PROGRAMS);
        for (image, tests) in [(Image::Net, &suites.net), (Image::Bench, &suites.bench)] {
            scripts.extend(tests.iter().filter_map(|test| match test {
                UserTest::Script(name, path) => {
                    Some((format!("{}/{name}.sh", image.as_str()), path.clone()))
                }
                UserTest::Program(_) | UserTest::Applet(_) => None,
            }));
        }
        let mut images: Vec<Lane> = Vec::new();
        if let Some(init) = &init {
            if services {
                images.push(Box::new(|| {
                    let dir = userspace_dir().join("services");
                    let mut programs =
                        [programs(&["runner"]), programs(&SERVICES_PROGRAMS)].concat();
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
                        init,
                        &programs,
                        &units(&dir.join("units"))?,
                        &dir.join("fstab"),
                        &files(&suites.services, &binaries),
                        &modules,
                    )
                    .map(drop)
                }));
            }
            for (&system, profile) in systems.iter().zip(profiles) {
                let (machine, binaries) = (&machine, &binaries);
                let compilers = compilers(&|needs| needs.systems.contains(&system));
                images.push(Box::new(move || {
                    let image = match system {
                        System::Epitaph => Image::Nixos,
                        System::Mixed => Image::NixosMixed,
                        System::MixedBash => Image::NixosMixedBash,
                        System::Systemd => Image::NixosSystemd,
                        System::Server => Image::Server,
                        System::ServerEpitaph => Image::ServerEpitaph,
                        System::Mail => Image::Mail,
                        System::MailEpitaph => Image::MailEpitaph,
                        System::Containers => Image::Containers,
                    };
                    let tests = files(suites.of(image), binaries);
                    nixos::build_test_disk(
                        &compilers,
                        system,
                        profile,
                        if journal_bench || suites.nixos.iter().any(|test| test.name() == "fs_ops")
                        {
                            std::time::Duration::from_secs(90)
                        } else {
                            image.test_deadline()
                        },
                        machine,
                        &tests,
                    )
                }));
            }
        }
        if rust {
            images.push(Box::new(|| {
                let binaries = rust_programs(target, suites)?;
                build_test_initramfs(
                    target,
                    "rust",
                    Image::Rust.test_deadline(),
                    &runner,
                    &files(&suites.rust, &binaries),
                    None,
                    None,
                )?;
                Ok(())
            }));
        }
        if user {
            images.push(Box::new(|| {
                let mut tests = files(user_tests, &binaries);
                let compilers = compilers(&|needs| needs.user);
                if runs_vectors {
                    translator::vectors(&compilers, &mut tests)?;
                }
                let bench = user_tests
                    .iter()
                    .any(|t| t.name() == "translator_bench")
                    .then(|| translator::benchmark(Compilers::new(target, flavor)))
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
                    if runs_translator {
                        translator::programs(&compilers, &mut tests)?;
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
                Ok(())
            }));
        }
        if let Some(store) = shared.as_ref().filter(|_| nix) {
            images.push(Box::new(|| {
                let tests = files(&suites.nix, &binaries);
                build_test_initramfs(
                    target,
                    "nix",
                    Image::Nix.test_deadline(),
                    &runner,
                    &tests,
                    Some(store),
                    None,
                )
                .map(drop)
            }));
        }
        if let Some(store) = shared.as_ref().filter(|_| disk) {
            // Those of a test that is not run would take their room.
            let mut tools = vec![
                (CONTAINER_TEST, target.containers_env(), "container"),
                (TAILNET_TEST, target.tailnet_env(), "tailnet"),
                (DATABASES_TEST, target.databases_env(), "databases"),
                (MARIADB_TEST, target.mariadb_env(), "mariadb"),
            ];
            tools.retain(|(test, ..)| {
                let expects = |boot: &&Boot| boot.expected.iter().any(|own| own == test);
                boots.iter().any(expects)
            });
            let tools: Vec<_> = tools
                .into_iter()
                .map(|(_, variable, name)| (variable, name))
                .collect();
            let used = [RootFs::Ext4, RootFs::Cairn].into_iter();
            for root in used.filter(|root| uses(root.image_path(target))) {
                let (suites, binaries, runner, scripts) = (&suites, &binaries, &runner, &scripts);
                let tools = tools.clone();
                images.push(Box::new(move || {
                    build_disk(
                        target,
                        root,
                        Image::Disk.test_deadline(),
                        runner,
                        &files(&suites.disk, binaries),
                        scripts,
                        store,
                        &tools,
                    )
                    .map(drop)
                }));
            }
            images.push(Box::new(|| build_spare(target)));
        }
        if apps {
            images.push(Box::new(|| {
                let mut tools = vec![(
                    "apps/setup.sh".into(),
                    userspace_dir().join("apps/lib/setup.sh"),
                )];
                let foreign = translates_apps();
                let compilers = compilers(&|needs| needs.apps);
                let arch = if foreign {
                    tools.push(("apps/translator".into(), build_translator(&compilers)?));
                    tools.push((
                        "apps/install".into(),
                        translator::example(&compilers, "install")?,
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
                Ok(())
            }));
        }
        if xfstests {
            images.push(Box::new(|| {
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
                    programs.extend(
                        REPLAY_PROGRAMS.map(|name| (name.to_string(), binaries.join(name))),
                    );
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
                Ok(())
            }));
        }
        if debug {
            images.push(Box::new(|| {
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
                Ok(())
            }));
        }
        if firmware {
            images.push(Box::new(|| {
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
                Ok(())
            }));
        }
        if store || hello {
            images.push(Box::new(|| {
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
                Ok(())
            }));
        }
        side_by_side_up_to(IMAGES_AT_ONCE, images)?;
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
fn rust_programs(target: Target, suites: &Suites) -> Result<PathBuf, String> {
    let triple = format!("{}-unknown-epitaph", target.as_str());
    let tests = userspace_dir();
    let output = tests.join("target");
    let cargo = |command: &str| {
        let mut cargo = Command::new("nix");
        cargo
            .current_dir(crate::utils::workspace_root())
            .args(["develop", ".#epitaph", "-c", "cargo", command, "--locked"])
            .arg("--manifest-path")
            .arg(tests.join("rust/Cargo.toml"))
            .arg("--target-dir")
            .arg(&output)
            .args(["--target", &triple]);
        cargo
    };
    let made = output.join(&triple).join("debug");
    let programs: Vec<&str> = standalone(&suites.rust).collect();
    Part::new(target, "rust", made, &programs).make(|| {
        let action = format!("build the Rust tests for {triple}");
        run_command(&mut cargo("build"), &action)?;
        // Over the one that counts nothing.
        let mut counted = cargo("rustc");
        counted.args(["--bin", "counted", "--", "-Cprofile-generate"]);
        run_command(&mut counted, &action)
    })
}

/// Adds `crates/unit/tests/nixos.rs` to the products, as the program
/// `unit-files/nixos`. No boot starts it: it reads the unit files of a system
/// on the host, for which the machine that boots the system has them.
fn unit_reader(target: Target) -> Result<(), String> {
    let made = test_dir(target).join("unit-files");
    let part = Part::new(target, "unit-files", made.clone(), &["nixos"]);
    let make = || {
        let mut build = Command::new("cargo");
        build
            .current_dir(workspace_root())
            .args(["test", "--locked", "-p", "unit", "--test", "nixos"])
            .args(products::host_arguments())
            .args(["--no-run", "--message-format=json"]);
        let action = "build the reader of unit files";
        let messages = run_for_output(&mut build, action)?;
        let messages = String::from_utf8_lossy(&messages);
        // Cargo gives the file a name of its own, and says it.
        let file = messages
            .lines()
            .filter_map(|line| line.split_once(r#""executable":""#)?.1.split_once('"'))
            .next_back();
        let (file, _) = file.ok_or("cargo does not say where the reader of unit files is")?;
        fs::create_dir_all(&made)
            .map_err(|err| format!("failed to create {}: {err}", made.display()))?;
        copy_program(Path::new(file), &made.join("nixos"))
    };
    part.make(make).map(drop)
}

/// The only test that needs the proxies and the origin behind them.
pub(super) const PROXY_BENCH: &str = "apps::bench_proxy";

/// The store path of liburing's tests.
fn liburing_tests(target: Target) -> Result<PathBuf, String> {
    nix_store::build(&format!("liburing-tests-{}", target.as_str()))
}

/// What the machine of the `services` boot has beside the runner.
const SERVICES_PROGRAMS: [&str; 4] = ["nfs_beside", "peer", "probe", "served"];

/// What each NixOS system has beside the runner.
const MACHINE_PROGRAMS: [&str; 2] = ["listening", "journal-files"];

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
    "queue_stays",
    "rings_stay",
    "timers",
    "pidfds",
    "sockets",
    "files_stay",
    "mounts_stay",
    "network",
    "opened_stay",
    "volume_stays",
    "swap_stays",
    "login_stays",
    "made_disks",
    "pause",
    "groups_stay",
    "networks_stay",
    "wireguard_stays",
    "nfs_stays",
    "fuse_stays",
    "nfs_watched",
    "nfs_carried",
    "nfs_hangs",
    "nfs_server_stays",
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
    "databases_stay",
    "mariadb_stays",
    "units_stay",
    "moments_pass",
    "secrets",
];

/// What the replay boots run, on the disk of the xfstests boot, which has
/// `fsstress`.
const REPLAY_PROGRAMS: [&str; 2] = ["crash", "replay"];

/// Up to this many tests build faster one by one than with all others.
const FEW: usize = 8;

/// The tests the user boots run. A shard packs just its tests so the
/// command line need not list them. One that a console script asks for is
/// among them, and the shard's other boots run it as well. A few build faster
/// as separate programs, but the products have the one with all of them.
fn user_tests(boots: &[&Boot], all: &[UserTest]) -> Vec<UserTest> {
    let wanted = |test: &&UserTest| {
        let name = format!("{}::{}", Image::User.as_str(), test.name());
        boots.iter().any(|boot| {
            boot.expected.contains(&name) || boot.scripts.iter().any(|script| script.runs(&name))
        })
    };
    let wanted: Vec<&UserTest> = all.iter().filter(wanted).collect();
    if wanted.len() > FEW || products::in_use() {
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

/// The features of the service manager that the tests run.
const TESTED: [&str; 1] = ["init/activation-test"];

/// Builds the test programs and, when needed, a service manager.
/// Returns the directory of the programs and the path of the manager.
pub(super) fn build_programs(
    compilers: &Compilers,
    bins: &[&str],
    manager: bool,
    journal_crash: bool,
) -> Result<(PathBuf, Option<PathBuf>), String> {
    let target = compilers.target;
    let tests = userspace_dir();
    let made = tests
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
    let action = format!("build the userspace tests for {}", target.as_str());
    let part = Part::new(target, "programs", made, bins);
    let mut features = TESTED.to_vec();
    if journal_crash {
        features.push("journal/crash-test");
    }
    let mut init = None;
    side_by_side(vec![
        Box::new(|| part.make(|| run_command(&mut programs, &action)).map(drop)),
        Box::new(|| {
            if manager {
                init = Some(build_service_manager(compilers, &features)?);
            }
            Ok(())
        }),
    ])?;
    Ok((part.dir(), init))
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
    fn each_image_gets_what_is_made_for_its_boots_alone() {
        use crate::platform::Accel;
        use crate::test::catalog;
        use Made::{Example, Guests, Manager, TestedManager, Translator};
        let suites = Suites::load().unwrap();
        let target = Target::X86_64;
        let kernels = [Kernel::Epitaph, Kernel::Linux];
        let scripts = catalog::scripts(Flavor::Quick).unwrap();
        let boots = catalog::boots(&[(target, Accel::Tcg)], &kernels, &scripts, &suites);
        let made = |image: Image| {
            let is_its = |boot: &&Boot| boot.kind == BootKind::Image(image);
            let its: Vec<&Boot> = boots.iter().filter(is_its).collect();
            assert!(!its.is_empty(), "{}", image.as_str());
            Needs::of(target, &its, &suites).made()
        };
        for (image, wanted) in [
            (Image::Store, &[][..]),
            (Image::Default, &[Manager]),
            (Image::Services, &[TestedManager]),
            (Image::Kexec, &[TestedManager]),
            (Image::NixosLogin, &[Manager, Translator]),
            (Image::NixosMixed, &[TestedManager, Translator]),
            (Image::User, &[Translator, Guests, Example("vectors")]),
        ] {
            let made = made(image);
            assert_eq!(made, wanted, "{}", image.as_str());
            let compilers = Compilers::only(target, Flavor::Quick, made);
            assert_eq!(
                compilers.permit(Translator).is_ok(),
                wanted.contains(&Translator)
            );
        }
        assert!(Compilers::new(target, Flavor::Quick).may_make(Translator));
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
            Image::Containers,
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
