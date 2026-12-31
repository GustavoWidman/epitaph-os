//! What can run: the boots, and the tests xtask knows of before booting.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::ValueEnum;

use super::disks::Disks;
use super::expect::{self, Script};
use super::host_console::LAST_WORDS_TEST;
use super::installed::Life;
use crate::commands::{scaled, DiskDevice, Flavor, Machine, DEFAULT_CPUS, DEFAULT_MEMORY};
use crate::disk::{disk_image_path, store_image_path, RootFs};
use crate::net::Cable;
use crate::nixos::{self, System};
use crate::platform::{Accel, Board, ExceptionKind, Target};
use crate::utils::workspace_root;

#[path = "../../../../userspace/tests/programs/standalone.rs"]
mod standalone;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ValueEnum)]
pub(crate) enum Kernel {
    Linux,
    Epitaph,
}

impl Kernel {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Epitaph => "epitaph",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        Self::value_variants()
            .iter()
            .copied()
            .find(|kernel| kernel.as_str() == text)
    }
}

/// What a boot runs: a kernel build and an optional initramfs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Image {
    /// The `ktest` kernel, which runs the kernel tests and powers off.
    Ktest,
    /// The test initramfs, whose `/init` runs the userspace tests and powers
    /// off.
    User,
    /// Static programs built with the Epitaph Rust targets.
    Rust,
    /// The test initramfs with a nix store of glibc programs from nixpkgs,
    /// whose `/init` runs the tests under `userspace/tests/nix`.
    Nix,
    /// A data disk with an ext4 root that holds the test runner, the tests
    /// under `userspace/tests/disk`, the nix store and fixtures, and an
    /// initramfs that mounts it read-write and switches to it. Each boot
    /// writes a copy of its own, which the host checks with `e2fsck` and
    /// against what the tests say they wrote once the machine is off.
    Disk,
    /// The same files in a Cairn volume, which Epitaph mounts as its root
    /// itself, running [`CAIRN_TESTS`]. The host checks the volume with
    /// `cairn-check`.
    Cairn,
    /// The disk image on a virtio-scsi disk, running the tests of
    /// [`DEVICE_TESTS`].
    Scsi,
    /// The same on an NVMe namespace with 4 KiB logical blocks.
    Nvme,
    /// The device tests on SATA disks behind an AHCI controller.
    Sata,
    /// The device tests on USB mass storage.
    Usb,
    /// The disk image on a small machine. `/libexec/pressure` takes most of
    /// its memory and then writes and reads back a file larger than what is
    /// left, `/libexec/out_of_memory` takes more than there is, and
    /// `/libexec/memory_low` as much as makes others give theirs up.
    Pressure,
    /// The disk image on a small machine with a blank disk beside it, which
    /// each case of `/libexec/swap` makes a swap area of, to run with more
    /// memory than the machine has.
    Swap,
    /// The disk image on a machine with a disk and a card for each driver,
    /// which the kernel hands to another kernel three times, under load,
    /// before `/libexec/kexec` looks at what is left.
    Kexec,
    /// The disk image with a network card on QEMU's user network, whose
    /// tests under `userspace/tests/net` lease an address over DHCP and
    /// reach the host's HTTP and DNS servers, and a server of their own
    /// through a forwarded port.
    Net,
    /// Network device tests on QEMU's Intel 82574.
    E1000e,
    /// Network device tests on QEMU's Intel 82576.
    Igb,
    /// CDC Ethernet and hot removal on xHCI.
    UsbNet,
    /// The disk image running the benchmarks of `userspace/tests/fsbench`
    /// against its ext4 root. Only runs when a filter names it, and is
    /// meant for `--release` kernels.
    Bench,
    /// A disk with nix and the database of its store, whose `/init` runs the
    /// tests under `userspace/tests/store`.
    Store,
    /// A disk with nix, a compiler and the derivation of a package, whose
    /// `/init` runs the tests under `userspace/tests/hello`. Only runs when a
    /// filter names it.
    Hello,
    /// A disk with programs people run on servers, databases and language
    /// runtimes among them, whose `/init` runs the tests under
    /// `userspace/tests/apps`. Only runs when a filter names it.
    Apps,
    /// A disk with the tests that Linux's filesystem developers share, and
    /// blank disks beside it for them to make filesystems on. `/init` runs the
    /// script under `userspace/tests/xfstests`. Only runs when a filter names
    /// it.
    Xfstests,
    /// A disk with gdb, perf and strace, whose `/init` runs the tests under
    /// `userspace/tests/debug`.
    Debug,
    /// A disk with programs that use the firmware, whose `/init` runs the
    /// tests under `userspace/tests/firmware`. Both kernels start through the
    /// firmware, and then once more with what it remembers, for
    /// [`RESTART_TEST`] and [`FULL_STORE_TEST`].
    Firmware,
    /// The units of `userspace/tests/services` under Epitaph's service
    /// manager, which is the `/init` of the image. One of them runs the
    /// tests beside them.
    Services,
    /// The compiled NixOS system of `nixos/`. Epitaph mounts its disk
    /// directly. A service runs the tests under `userspace/tests/nixos`.
    Nixos,
    /// The compiled disk with a temporary overlay and shared state.
    NixosBeside,
    /// A second copy of the compiled disk with a rejected firewall batch.
    NixosFallback,
    /// The activation compiler hands part of this boot to Bash.
    NixosMixed,
    NixosMixedBash,
    /// A login on the serial console of a machine built as by run --nixos.
    NixosLogin,
    /// The NixOS test system under systemd. Only runs when a filter names it.
    NixosSystemd,
    /// A NixOS server with databases, monitoring and containers on a disk
    /// of its own, under systemd. A service of it runs the tests under
    /// `userspace/tests/server`. Only runs when a filter names it.
    Server,
    /// The server under Epitaph's manager, with the container and monitoring tests.
    ServerEpitaph,
    /// Two mail servers on one machine, under systemd. A service of it runs
    /// the tests under `userspace/tests/mail`. Only runs when a filter names it.
    Mail,
    /// The mail servers under Epitaph's manager, with the same tests.
    MailEpitaph,
    /// A NixOS system with containers of Docker, Podman and NixOS, which go on
    /// under one kernel after another. A service of it runs the test under
    /// `userspace/tests/containers`. Only runs when a filter names it.
    Containers,
    /// What a user boots.
    Default,
}

impl Image {
    const ALL: [Self; 38] = [
        Self::Ktest,
        Self::User,
        Self::Rust,
        Self::Nix,
        Self::Disk,
        Self::Cairn,
        Self::Scsi,
        Self::Nvme,
        Self::Sata,
        Self::Usb,
        Self::Pressure,
        Self::Swap,
        Self::Kexec,
        Self::Net,
        Self::E1000e,
        Self::Igb,
        Self::UsbNet,
        Self::Bench,
        Self::Store,
        Self::Hello,
        Self::Apps,
        Self::Xfstests,
        Self::Debug,
        Self::Firmware,
        Self::Services,
        Self::Nixos,
        Self::NixosBeside,
        Self::NixosFallback,
        Self::NixosMixed,
        Self::NixosMixedBash,
        Self::NixosLogin,
        Self::NixosSystemd,
        Self::Server,
        Self::ServerEpitaph,
        Self::Mail,
        Self::MailEpitaph,
        Self::Containers,
        Self::Default,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ktest => "ktest",
            Self::User => "user",
            Self::Rust => "rust",
            Self::Nix => "nix",
            Self::Disk => "disk",
            Self::Cairn => "cairn",
            Self::Scsi => "scsi",
            Self::Nvme => "nvme",
            Self::Sata => "sata",
            Self::Usb => "usb",
            Self::Pressure => "pressure",
            Self::Swap => "swap",
            Self::Kexec => "kexec",
            Self::Net => "net",
            Self::E1000e => "e1000e",
            Self::Igb => "igb",
            Self::UsbNet => "usbnet",
            Self::Bench => "fsbench",
            Self::Store => "store",
            Self::Hello => "hello",
            Self::Apps => "apps",
            Self::Xfstests => "xfstests",
            Self::Debug => "debug",
            Self::Firmware => "firmware",
            Self::Services => "services",
            Self::Nixos => System::Epitaph.suite(),
            Self::NixosBeside => "nixos-beside",
            Self::NixosFallback => "nixos-fallback",
            Self::NixosMixed => System::Mixed.suite(),
            Self::NixosMixedBash => System::MixedBash.suite(),
            Self::NixosLogin => "nixos-login",
            Self::NixosSystemd => System::Systemd.suite(),
            Self::Server => System::Server.suite(),
            Self::ServerEpitaph => System::ServerEpitaph.suite(),
            Self::Mail => System::Mail.suite(),
            Self::MailEpitaph => System::MailEpitaph.suite(),
            Self::Containers => System::Containers.suite(),
            Self::Default => "default",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|image| image.as_str() == text)
    }

    /// The protocol suite the image reports, after which it powers off.
    pub(crate) fn suite(self) -> Option<&'static str> {
        match self {
            Self::Ktest => Some("ktest"),
            Self::User => Some("user"),
            Self::Rust => Some("rust"),
            Self::Nix => Some("nix"),
            Self::Disk => Some("disk"),
            Self::Cairn => Some("cairn"),
            Self::Scsi => Some("scsi"),
            Self::Nvme => Some("nvme"),
            Self::Sata => Some("sata"),
            Self::Usb => Some("usb"),
            Self::Pressure => Some("pressure"),
            Self::Swap => Some("swap"),
            Self::Kexec => Some("kexec"),
            Self::Net | Self::E1000e | Self::Igb | Self::UsbNet => Some(self.as_str()),
            Self::Bench => Some("fsbench"),
            Self::Store => Some("store"),
            Self::Hello => Some("hello"),
            Self::Apps => Some("apps"),
            Self::Xfstests => Some("xfstests"),
            Self::Debug => Some("debug"),
            Self::Firmware => Some("firmware"),
            Self::Services => Some("services"),
            Self::NixosBeside | Self::NixosFallback | Self::NixosMixed | Self::NixosMixedBash => {
                Some(System::Epitaph.suite())
            }
            Self::Nixos
            | Self::NixosSystemd
            | Self::Server
            | Self::ServerEpitaph
            | Self::Mail
            | Self::MailEpitaph
            | Self::Containers => Some(self.as_str()),
            Self::Default | Self::NixosLogin => None,
        }
    }

    /// Whether it runs only when a filter names one of its tests.
    pub(crate) fn on_request(self) -> bool {
        matches!(
            self,
            Self::Rust
                | Self::Bench
                | Self::Hello
                | Self::Apps
                | Self::Xfstests
                | Self::NixosLogin
                | Self::NixosSystemd
                | Self::Server
                | Self::ServerEpitaph
                | Self::Mail
                | Self::MailEpitaph
                | Self::Containers
        )
    }

    fn runs_on(self, kernel: Kernel) -> bool {
        match self {
            Self::Ktest
            | Self::Cairn
            | Self::Kexec
            | Self::NixosLogin
            | Self::NixosBeside
            | Self::Containers => kernel == Kernel::Epitaph,
            _ => true,
        }
    }

    /// The CPU counts it boots with on `kernel`. Epitaph also boots its
    /// tests on one CPU, to keep the uniprocessor path tested.
    fn cpu_counts(self, kernel: Kernel) -> &'static [u32] {
        match (self, kernel) {
            (Self::Ktest | Self::User, Kernel::Epitaph) => &[DEFAULT_CPUS, 1],
            _ => &[DEFAULT_CPUS],
        }
    }

    /// Whether the runner is `/init` of an initramfs that holds the tests.
    pub(super) fn runs_from_memory(self) -> bool {
        matches!(self, Self::User | Self::Rust | Self::Nix)
    }

    /// The memory of its machine, as QEMU's `-m` takes it. The nix image
    /// holds its store twice while booting: once as the archive and once
    /// unpacked. The disk image caches what it reads of its disk. Linux
    /// gives what it unpacks half of the memory beside the archive, and the
    /// user tests take some 140 MiB.
    pub(crate) fn memory(self) -> String {
        match self {
            Self::Nix
            | Self::Disk
            | Self::Cairn
            | Self::Scsi
            | Self::Nvme
            | Self::Sata
            | Self::Usb
            | Self::Net
            | Self::E1000e
            | Self::Igb
            | Self::UsbNet
            | Self::Bench
            | Self::Store
            | Self::Hello
            | Self::Apps
            | Self::Debug
            | Self::Firmware
            | Self::NixosBeside
            | Self::NixosFallback
            | Self::NixosMixed
            | Self::NixosMixedBash
            | Self::NixosLogin
            | Self::NixosSystemd
            | Self::Mail
            | Self::MailEpitaph => "2G".to_string(),
            Self::User => "1G".to_string(),
            Self::Containers => "6G".to_string(),
            Self::Server | Self::ServerEpitaph | Self::Xfstests => "3G".to_string(),
            // On `x86_64` a part of it is above 4 GiB.
            Self::Kexec => "3G".to_string(),
            Self::Pressure => format!("{PRESSURE_MEMORY_MIB}M"),
            Self::Swap => format!("{SWAP_MEMORY_MIB}M"),
            _ => DEFAULT_MEMORY.to_string(),
        }
    }

    /// How long a boot of it may run. The user, disk, services and nixos boots
    /// run the most tests; a hang in one shows long before, as a silent console
    /// or a test past its own limit.
    pub(crate) fn boot_timeout(self) -> Duration {
        match self {
            Self::User | Self::Disk | Self::Services | Self::Nixos => Duration::from_secs(180),
            Self::Ktest | Self::Pressure => Duration::from_secs(90),
            Self::Cairn | Self::Kexec | Self::Store | Self::Firmware | Self::NixosSystemd => {
                Duration::from_secs(120)
            }
            Self::Hello => Duration::from_secs(660),
            Self::Xfstests => XFSTESTS_DEADLINE + Duration::from_secs(60),
            Self::Containers => CONTAINERS_DEADLINE + Duration::from_secs(90),
            Self::Apps if asks_for_lists() => LTP_LISTS_DEADLINE + Duration::from_secs(60),
            Self::Apps
            | Self::Server
            | Self::ServerEpitaph
            | Self::Mail
            | Self::MailEpitaph
            | Self::Swap => Duration::from_secs(300),
            _ => Duration::from_secs(60),
        }
    }

    /// What runs the CPUs of its machine where `accel` runs the others'.
    fn accel(self, accel: Accel) -> Accel {
        match self {
            Self::Kexec => accel.of_many_kernels(),
            _ => accel,
        }
    }

    /// How long the runner gives one of its tests before it kills it. One of
    /// the store's starts nix and syncs its database dozens of times. One of
    /// the small machine's runs out of memory in many ways, before each of
    /// which Linux reads the same pages from the disk over and over, for ten
    /// seconds and at times for minutes when it is emulated. One of NixOS
    /// activates a home a dozen times, each with a call of nix after it, and
    /// one of the mixed system sets up many firewalls, each in several ways.
    pub(crate) fn test_deadline(self) -> Duration {
        match self {
            Self::Store | Self::Nixos | Self::NixosSystemd | Self::NixosMixed => {
                Duration::from_secs(20)
            }
            Self::Pressure | Self::Swap | Self::Firmware => Duration::from_secs(60),
            Self::Hello => Duration::from_secs(600),
            Self::Xfstests => XFSTESTS_DEADLINE,
            Self::Containers => CONTAINERS_DEADLINE,
            Self::Apps if asks_for_lists() => LTP_LISTS_DEADLINE,
            Self::Apps | Self::Server | Self::ServerEpitaph | Self::Mail | Self::MailEpitaph => {
                Duration::from_secs(60)
            }
            _ => Duration::from_secs(10),
        }
    }

    /// How long its console may stay silent while a test runs. A NixOS
    /// system says nothing between its activation and the tests, which start
    /// last.
    pub(crate) fn idle_timeout(self) -> Duration {
        match self {
            Self::Nixos
            | Self::NixosSystemd
            | Self::Server
            | Self::ServerEpitaph
            | Self::Mail
            | Self::MailEpitaph => Duration::from_secs(90),
            // The script ends one of the tests after two minutes, and says so.
            Self::Xfstests => Duration::from_secs(180),
            Self::Containers => Duration::from_secs(120),
            _ => self.test_deadline() + Duration::from_secs(5),
        }
    }

    /// How long the machine may take to power off once the suite has ended,
    /// with what the tests left in its caches to write to a disk of a host
    /// that may be busy.
    pub(crate) fn shutdown_timeout(self) -> Duration {
        match self {
            // Loki takes about 40 seconds to stop on either server.
            Self::NixosSystemd
            | Self::Server
            | Self::ServerEpitaph
            | Self::Mail
            | Self::Containers => Duration::from_secs(60),
            _ => Duration::from_secs(20),
        }
    }

    /// The disk of `target` that it boots from a copy of.
    pub(crate) fn disk_path(self, target: Target) -> Option<PathBuf> {
        match self {
            Self::Disk
            | Self::Scsi
            | Self::Nvme
            | Self::Sata
            | Self::Usb
            | Self::Pressure
            | Self::Swap
            | Self::Kexec
            | Self::Net
            | Self::E1000e
            | Self::Igb
            | Self::UsbNet
            | Self::Bench => Some(disk_image_path(target)),
            Self::Cairn => Some(RootFs::Cairn.image_path(target)),
            Self::Store
            | Self::Hello
            | Self::Apps
            | Self::Xfstests
            | Self::Debug
            | Self::Firmware => Some(store_image_path(target, self.as_str())),
            Self::Nixos | Self::NixosBeside | Self::NixosFallback => {
                Some(nixos::disk_path(target, System::Epitaph))
            }
            Self::NixosMixed => Some(nixos::disk_path(target, System::Mixed)),
            Self::NixosMixedBash => Some(nixos::disk_path(target, System::MixedBash)),
            Self::NixosLogin => Some(store_image_path(target, self.as_str())),
            Self::NixosSystemd => Some(nixos::disk_path(target, System::Systemd)),
            Self::Server => Some(nixos::disk_path(target, System::Server)),
            Self::ServerEpitaph => Some(nixos::disk_path(target, System::ServerEpitaph)),
            Self::Mail => Some(nixos::disk_path(target, System::Mail)),
            Self::MailEpitaph => Some(nixos::disk_path(target, System::MailEpitaph)),
            Self::Containers => Some(nixos::disk_path(target, System::Containers)),
            Self::Ktest | Self::User | Self::Rust | Self::Nix | Self::Services | Self::Default => {
                None
            }
        }
    }

    /// Whether the spare disk, with its bad blocks, comes before its data
    /// disk.
    pub(crate) fn has_spare(self) -> bool {
        matches!(
            self,
            Self::Disk | Self::Scsi | Self::Nvme | Self::Sata | Self::Usb
        )
    }

    /// What its disks are attached as, unless the caller asks for another
    /// device.
    fn disk(self) -> DiskDevice {
        match self {
            Self::Scsi => DiskDevice::VirtioScsi,
            Self::Nvme => DiskDevice::Nvme4k,
            Self::Sata => DiskDevice::Sata,
            Self::Usb => DiskDevice::Usb,
            _ => DiskDevice::VirtioBlk,
        }
    }

    /// The results the host adds once the machine is off, from its checks
    /// of the disk the boot leaves or of what it printed on its way down.
    pub(crate) fn host_checks(self) -> &'static [&'static str] {
        match self {
            Self::Disk => &[
                "disk::fsck",
                "disk::written",
                "disk::metadata",
                "disk::vfat_host",
            ],
            Self::User => &[LAST_WORDS_TEST],
            Self::Cairn => &["cairn::fsck", "cairn::written"],
            Self::Scsi => &["scsi::fsck", "scsi::written"],
            Self::Nvme => &["nvme::fsck", "nvme::written"],
            Self::Sata => &["sata::fsck", "sata::written"],
            Self::Usb => &["usb::fsck", "usb::written"],
            Self::Pressure => &["pressure::fsck"],
            Self::Swap => &["swap::fsck"],
            Self::Kexec => &["kexec::fsck"],
            Self::Bench => &["fsbench::fsck"],
            Self::Store => &["store::fsck"],
            Self::Hello => &["hello::fsck"],
            Self::Apps => &["apps::fsck"],
            Self::Xfstests => &["xfstests::fsck"],
            Self::Debug => &["debug::fsck"],
            Self::Firmware => &["firmware::fsck"],
            Self::Services => &[SHUTDOWN_TEST, CONSOLE_TEST],
            Self::Nixos => &["nixos::fsck"],
            Self::NixosBeside => &["nixos::beside_disk"],
            Self::Server => &["server::fsck"],
            Self::ServerEpitaph => &["server-epitaph::fsck"],
            Self::Mail => &["mail::fsck"],
            Self::MailEpitaph => &["mail-epitaph::fsck"],
            Self::Containers => &["containers::fsck"],
            _ => &[],
        }
    }

    /// The results the host makes while the boot runs, from what it does
    /// when the console says so.
    pub(crate) fn host_tests(self) -> &'static [&'static str] {
        match self {
            Self::Net => &[super::net::HOSTFWD_TEST],
            Self::E1000e => &["e1000e::hostfwd_host"],
            Self::Igb => &["igb::hostfwd_host"],
            Self::UsbNet => &["usbnet::hostfwd_host"],
            _ => &[],
        }
    }

    /// Files the host puts in `/etc` of the boot's disk before it boots:
    /// the suite, the tests the runner runs in place of `/tests`, of the
    /// `expected` ones, and how long one may take if the boots that share
    /// the disk have another limit.
    pub(crate) fn etc(self, expected: &[String]) -> Vec<(&'static str, String)> {
        let suite = self.as_str();
        match self {
            Self::NixosBeside => vec![
                ("test-beside.sh", include_str!("../../../../tests/nixos/beside.sh").into()),
                ("test-run", "beside /bin/sh /etc/test-beside.sh\n".into()),
            ],
            Self::NixosMixed => vec![
                ("test-program-invalid.json", "[1,".into()),
                (
                    "test-run",
                    "native_accounts /bin/sh /etc/test-mixed-activation\n\
                     legacy_binsh /bin/sh /etc/test-legacy-binsh\n\
                     iptables /bin/sh /etc/test-iptables\n\
                     iptables_batches /bin/sh /etc/test-iptables-batches other\n\
                     iptables_firewalls /bin/sh /etc/test-iptables-batches firewall\n\
                     iptables_random /bin/sh /etc/test-iptables-batches random\n".into(),
                ),
            ],
            Self::NixosMixedBash => vec![("test-run", "mixed_activation /bin/sh /etc/test-mixed-activation\n".into())],
            // Inject the conflict only into this disposable copy, after
            // the build has checked the ordinary rules. The second create
            // fails with EEXIST and must roll back the whole batch.
            Self::NixosFallback => vec![
                ("test-firewall-conflict.nft", "create table inet conflict\ncreate table inet conflict\n".into()),
                ("test-users-invalid.json", r#"{"users":false}"#.into()),
                ("test-users-fallback.sh", include_str!("../../../../tests/nixos/users-fallback.sh").into()),
                ("test-homes-stuck", String::new()),
                ("test-home-fallback.sh", include_str!("../../../../tests/nixos/home-fallback.sh").into()),
                (
                    "test-run",
                    "firewall_fallback /bin/sh /tests/firewall.sh fallback\n\
                     users_fallback /bin/sh /etc/test-users-fallback.sh\n\
                     home_fallback /bin/sh /etc/test-home-fallback.sh\n".into(),
                ),
            ],
            Self::Bench | Self::Net | Self::E1000e | Self::Igb | Self::UsbNet => {
                let mut scripts: Vec<&str> = expected
                    .iter()
                    .map(String::as_str)
                    .filter(|name| {
                        !self.host_checks().contains(name) && !self.host_tests().contains(name)
                    })
                    .filter_map(|name| name.strip_prefix(suite)?.strip_prefix("::"))
                    .collect();
                // The net boot's first test leases the address the others
                // use; the rest run in name order.
                scripts.sort_by_key(|&test| self.card().is_some() && test != super::net::FIRST_TEST);
                let dir = self.scripts_dir();
                let run: String = scripts
                    .iter()
                    .map(|test| match (self, *test) {
                        (Self::UsbNet, "ethtool") => "ethtool /bin/sh /etc/driver.sh\n".into(),
                        (Self::UsbNet, "dhcp") => "dhcp /bin/sh /etc/network.sh\n".into(),
                        // Linux uploads about 5 MiB/s through QEMU's adapter.
                        (Self::UsbNet, "bql") => format!("bql /bin/sh {dir}/bql.sh 1\n"),
                        (Self::UsbNet, "traffic" | "unplug") => {
                            format!("{test} /bin/sh /etc/{test}.sh\n")
                        }
                        _ => format!("{test} /bin/sh {dir}/{test}.sh\n"),
                    })
                    .collect();
                let mut etc = vec![("test-suite", format!("{suite}\n")), ("test-run", run)];
                if self == Self::UsbNet {
                    const DRIVER: &str = include_str!("../../../../userspace/tests/usb/driver.sh");
                    const NETWORK: &str = include_str!("../../../../userspace/tests/usb/network.sh");
                    const UNPLUG: &str = include_str!("../../../../userspace/tests/usb/unplug.sh");
                    const TRAFFIC: &str = include_str!("../../../../userspace/tests/usb/traffic.sh");
                    etc.push(("driver.sh", DRIVER.into()));
                    etc.push(("network.sh", NETWORK.into()));
                    etc.push(("unplug.sh", UNPLUG.into()));
                    etc.push(("traffic.sh", TRAFFIC.into()));
                }
                etc
            }
            Self::Cairn | Self::Scsi | Self::Nvme | Self::Sata | Self::Usb => {
                let mut run: String = self
                    .shared_tests()
                    .iter()
                    .map(|file| match file.strip_suffix(".sh") {
                        Some(name) => format!("{name} /bin/sh /tests/{file}\n"),
                        None => format!("{file} /tests/{file}\n"),
                    })
                    .collect();
                let mut etc = vec![("test-suite", format!("{}\n", self.as_str()))];
                if self == Self::Usb {
                    const HOTPLUG: &str = include_str!("../../../../userspace/tests/usb/hotplug.py");
                    const READ: &str = include_str!("../../../../userspace/tests/usb/sequential.py");
                    run.push_str("hotplug /nix/profile/bin/python3 /etc/hotplug.py\n");
                    run.push_str("sequential /nix/profile/bin/python3 /etc/sequential.py\n");
                    etc.push(("hotplug.py", HOTPLUG.into()));
                    etc.push(("sequential.py", READ.into()));
                }
                etc.push(("test-run",run));
                etc
            }
            Self::Apps => [
                ("test-ltp", "EPITAPH_LTP"),
                ("test-ltp-lists", LTP_LISTS),
            ]
            .into_iter()
            .filter_map(|(file, name)| Some((file, std::env::var(name).ok()?)))
            .collect(),
            Self::Xfstests => [
                ("test-xfstests", "EPITAPH_XFSTESTS"),
                ("test-xfstests-mkfs", "EPITAPH_XFSTESTS_MKFS"),
                ("test-xfstests-mount", "EPITAPH_XFSTESTS_MOUNT"),
            ]
            .into_iter()
            .filter_map(|(file, name)| Some((file, std::env::var(name).ok()?)))
            .collect(),
            Self::Pressure => vec![
                ("test-suite", "pressure\n".to_string()),
                (
                    "test-deadline-ms",
                    format!("{}\n", scaled(self.test_deadline()).as_millis()),
                ),
                (
                    "test-run",
                    format!(
                        "{PRESSURE_TEST} /libexec/pressure {PRESSURE_FILE_MIB} {PRESSURE_FREE_MIB}\n\
                         {LOOP_TEST} /bin/sh /tests/loop_mount.sh pressure\n\
                         {OUT_OF_MEMORY_TEST} /libexec/out_of_memory\n\
                         {MEMORY_LOW_TEST} /libexec/memory_low\n"
                    ),
                ),
            ],
            Self::Kexec => vec![
                ("test-suite", "kexec\n".to_string()),
                (
                    "test-run",
                    KEXEC_TESTS
                        .iter()
                        .filter(|test| expected.contains(&format!("kexec::{test}")))
                        .map(|test| format!("{test} /libexec/kexec {test}\n"))
                        .collect(),
                ),
            ],
            Self::Swap => vec![
                ("test-suite", "swap\n".to_string()),
                (
                    "test-deadline-ms",
                    format!("{}\n", scaled(self.test_deadline()).as_millis()),
                ),
                (
                    "test-run",
                    SWAP_TESTS
                        .iter()
                        .filter(|case| expected.contains(&format!("swap::{case}")))
                        .map(|case| {
                            let args = match *case {
                                "model" => swap_run("EPITAPH_SWAP_MODEL"),
                                "stress" => swap_run("EPITAPH_SWAP_STRESS"),
                                _ => None,
                            };
                            let args = args.unwrap_or_default();
                            let disk = match *case {
                                "hog" => SWAP_SLOW,
                                _ => SWAP_DISK,
                            };
                            format!("{case} /libexec/swap {case} {disk}{args}\n")
                        })
                        .collect(),
                ),
            ],
            _ => Vec::new(),
        }
    }

    /// Where its disk holds the scripts it runs through `/etc/test-run`.
    pub(crate) fn scripts_dir(self) -> String {
        format!(
            "/libexec/{}",
            if self.card().is_some() {
                "net"
            } else {
                self.as_str()
            }
        )
    }

    pub(crate) fn card(self) -> Option<crate::net::Model> {
        use crate::net::Model;
        match self {
            Self::Net => Some(Model::Virtio),
            Self::E1000e => Some(Model::E1000e),
            Self::Igb => Some(Model::Igb),
            Self::UsbNet => Some(Model::UsbNet),
            _ => None,
        }
    }

    /// Whether its machine has what the test `name` of its suite is about.
    fn has_hardware_for(self, name: &str) -> bool {
        match (self, name) {
            // usb-net has no cable switch. Its QMP test removes the adapter.
            (Self::UsbNet, "link") => false,
            // Only the card of the net boot has others beside it.
            (Self::E1000e | Self::Igb | Self::UsbNet, "vectors" | "default_qdisc") => false,
            _ => true,
        }
    }

    /// The files of the disk suite that it runs too.
    fn shared_tests(self) -> &'static [&'static str] {
        match self {
            Self::Cairn => &CAIRN_TESTS,
            _ => &DEVICE_TESTS,
        }
    }

    /// The protocol tests it runs that no suite of `userspace/tests` lists.
    fn own_tests(self) -> Vec<String> {
        match self {
            Self::NixosBeside => vec!["nixos::beside".into()],
            Self::NixosMixed => vec![
                "nixos::native_accounts".into(),
                "nixos::legacy_binsh".into(),
                "nixos::iptables".into(),
                "nixos::iptables_batches".into(),
                "nixos::iptables_firewalls".into(),
                "nixos::iptables_random".into(),
            ],
            Self::NixosMixedBash => vec!["nixos::mixed_activation".into()],
            Self::NixosFallback => vec![
                "nixos::firewall_fallback".into(),
                "nixos::users_fallback".into(),
                "nixos::home_fallback".into(),
            ],
            Self::UsbNet => vec!["usbnet::traffic".into(), "usbnet::unplug".into()],
            Self::Pressure => [
                PRESSURE_TEST,
                LOOP_TEST,
                OUT_OF_MEMORY_TEST,
                MEMORY_LOW_TEST,
            ]
            .iter()
            .map(|test| format!("pressure::{test}"))
            .collect(),
            Self::Kexec => KEXEC_TESTS
                .iter()
                .map(|test| format!("kexec::{test}"))
                .chain(KEXEC_APART.iter().map(|test| test.to_string()))
                .collect(),
            Self::Swap => SWAP_TESTS
                .iter()
                .map(|case| format!("swap::{case}"))
                .collect(),
            Self::Cairn | Self::Scsi | Self::Nvme | Self::Sata | Self::Usb => self
                .shared_tests()
                .iter()
                .map(|file| format!("{}::{}", self.as_str(), file.trim_end_matches(".sh")))
                .chain((self == Self::Usb).then(|| "usb::hotplug".to_string()))
                .chain((self == Self::Usb).then(|| "usb::sequential".to_string()))
                .collect(),
            _ => Vec::new(),
        }
    }
}

/// The host's check that the units of the services boot stop in order.
pub(crate) const SHUTDOWN_TEST: &str = "services::shutdown";
pub(crate) const CONSOLE_TEST: &str = "services::console_level";

/// The files of the disk suite that depend on the disk's device, which the
/// boots on other devices run too.
const DEVICE_TESTS: [&str; 13] = [
    "block_device.sh",
    "block_ioctls",
    "direct_io",
    "disk_errors.sh",
    "diskstats",
    "fitrim",
    "hashes.sh",
    "mapped_direct.sh",
    "mount.sh",
    "read_ahead",
    "sync_scope",
    "write_data",
    "write_sync",
];

/// The files of the disk suite that the boot on Cairn runs too: all but the
/// benchmarks and [`NOT_ON_CAIRN`].
const CAIRN_TESTS: [&str; 81] = [
    "access_lists_on_ext4",
    "access_times",
    "append_only_on_ext4",
    "atomic_writes",
    "big_dir.sh",
    "cached_files",
    "cachestat",
    "cgroup_cache",
    "cgroup_io",
    "cgroup_protection",
    "copied_ranges",
    "cpu_waits",
    "deep_links",
    "direct_aio",
    "direct_cached",
    "direct_holes",
    "direct_io",
    "dirty_periods",
    "fault_ahead",
    "file_ends",
    "files_give_way",
    "fitrim",
    "fresh_code_on_ext4",
    "full_disk",
    "fuse_stopped_ext4",
    "futex_file",
    "group_reclaim",
    "hashes.sh",
    "holes_on_ext4",
    "idmapped_on_ext4",
    "inline_grow.sh",
    "inode_flags",
    "least_dirty",
    "listings_beside_changes",
    "listings_while_removing",
    "loop.sh",
    "loop_direct.sh",
    "mapped_times",
    "meminfo.sh",
    "mmap_file",
    "mount.sh",
    "name_races",
    "name_storm_on_disk",
    "name_waiters",
    "nowait",
    "overlays_on_ext4",
    "pages_scanned",
    "programs.sh",
    "protected_writes",
    "psi_stalls",
    "random_reads",
    "range_writeback",
    "read_ahead",
    "read_bytes",
    "remount",
    "reopen",
    "running_from_disk",
    "sent_to_itself_on_ext4",
    "socket_xattrs_on_ext4",
    "sparse.sh",
    "starved_sync",
    "stores_in_order",
    "symlinks.sh",
    "sync_scope",
    "synchronous_files",
    "synchronous_mounts",
    "times_in_steps",
    "times_in_writeback",
    "truncated_by_two",
    "unnamed_on_ext4",
    "uring",
    "uring_stress",
    "watches",
    "write_bytes",
    "write_data",
    "write_meta",
    "write_over",
    "write_sync",
    "write_tree",
    "writeback_pieces",
    "xattrs",
];

/// The files of the disk suite that the boot on Cairn leaves out, and why.
#[cfg(test)]
const NOT_ON_CAIRN: [(&str, &str); 69] = [
    (
        "block_device.sh",
        "looks for ext4's superblock; the other devices run it",
    ),
    ("block_ioctls", "about the device, not its filesystem"),
    ("block_maps.sh", "files of ext4 without extents"),
    ("block_sizes", "ext4 with other sizes of blocks"),
    ("damaged_journal.sh", "the journal of ext4"),
    ("dirty_limit", "its own ext4, which it fills"),
    (
        "disk_errors.sh",
        "bad blocks of the spare disk, which has ext4",
    ),
    ("disk_line.sh", "its own filesystems of ext4, on each other"),
    ("disk_links.sh", "partitions of loop devices"),
    ("diskstats", "about the device, not its filesystem"),
    (
        "extent_queries",
        "`FS_IOC_FIEMAP`, which Cairn does not have",
    ),
    ("failed_journal.sh", "the journal of ext4"),
    ("failed_mount.sh", "a damaged ext4"),
    ("far_times", "the range of times of ext4's inodes"),
    ("fat_listings", "FAT"),
    ("fat_mappings", "FAT"),
    ("few_inodes", "runs out of inodes, which Cairn cannot"),
    ("file_caps.sh", "debugfs writes its attributes"),
    ("filesystem_names", "ext4 in a loop device"),
    ("found_damage", "a damaged ext4"),
    ("freeze", "`FIFREEZE`, which Cairn does not have"),
    ("full_names.sh", "the blocks of ext4's directories"),
    (
        "full_zero_range.sh",
        "`FALLOC_FL_ZERO_RANGE`, which Cairn does not have",
    ),
    ("grow.sh", "`EXT4_IOC_RESIZE_FS`, which Cairn does not have"),
    ("host_console", "a console that only the disk boot has"),
    ("kept_blocks", "the blocks that ext4 keeps for root"),
    ("large_files.sh", "the journal of ext4"),
    ("largest_file", "the largest file of ext4"),
    (
        "loop_errors.sh",
        "bad blocks of the spare disk, which has ext4",
    ),
    ("loop_mount.sh", "ext4 in loop devices"),
    ("loop_on_vfat.sh", "a file of FAT under a loop device"),
    ("loop_parts.sh", "partitions of loop devices"),
    ("lost_inline.sh", "an ext4 whose disk fails"),
    (
        "lost_syncfs",
        "bad blocks of the spare disk, which has ext4",
    ),
    (
        "lost_writes.sh",
        "bad blocks of the spare disk; `ktest::cairn::failed_write` is Cairn's",
    ),
    ("luks.sh", "encrypted disks"),
    ("luks_changes.sh", "encrypted disks"),
    ("many_orphans.sh", "the journal of ext4"),
    (
        "mapped_direct.sh",
        "bad blocks of the spare disk, which has ext4",
    ),
    ("mapper.sh", "mapped disks"),
    ("mount_options.sh", "the mount options of ext4"),
    (
        "mounted_during_unmount",
        "its own ext4 and FAT, on a disk that it suspends",
    ),
    ("nfs_silent", "about a server; the other disk suite runs it"),
    ("nowait_sync.sh", "the block bitmaps of ext4"),
    ("partition_numbers.sh", "partitions of loop devices"),
    ("quotactl", "ext4 with its quotas off; Cairn has none"),
    ("raw_disk_writes", "about the device, not its filesystem"),
    ("raw_names.sh", "ext4 in a loop device"),
    ("recovered.sh", "the journal of ext4"),
    (
        "removed_in_flight",
        "its own ext4, on a disk that it suspends",
    ),
    (
        "removed_in_overlay",
        "an overlay on its own ext4, which has few inodes",
    ),
    ("reserved_blocks.sh", "the blocks that ext4 keeps for root"),
    ("resized_partition.sh", "partitions of loop devices"),
    ("reused_blocks.sh", "ext4 in loop devices"),
    ("reused_inodes", "the inodes of ext4, which serve again"),
    (
        "room_for_one",
        "its own ext4, as large as the file it writes",
    ),
    (
        "room_for_two",
        "its own ext4, as large as the files it writes",
    ),
    ("setro.sh", "ext4 and FAT in loop devices"),
    (
        "shifted_stores",
        "takes blocks out of a file, which Cairn cannot",
    ),
    ("shutdown", "ext4 in a loop device"),
    ("small_blocks.sh", "ext4 with blocks smaller than a page"),
    ("stat.sh", "what mke2fs and debugfs wrote"),
    ("sync_flushes.sh", "FAT, and an overlay on ext4"),
    ("trim_loop.sh", "its own ext4 and FAT; `fitrim` is Cairn's"),
    ("umount_whole", "its own ext4 in a loop device"),
    (
        "unwritten_ends",
        "its own ext4; `ktest::cairn::unwritten_ends` is Cairn's",
    ),
    ("vfat.sh", "FAT"),
    (
        "zeroed_range",
        "`FALLOC_FL_ZERO_RANGE`, which Cairn does not have",
    ),
    ("zram.sh", "its own ext4 on a disk in memory"),
];

/// The pressure boot's memory, the file it writes and the memory its
/// program leaves free before it writes, all in MiB.
const PRESSURE_MEMORY_MIB: u32 = 256;
const PRESSURE_FILE_MIB: u32 = 48;
const PRESSURE_FREE_MIB: u32 = 24;
const LOOP_TEST: &str = "loop";
const PRESSURE_TEST: &str = "write_beyond_memory";
/// The boot's test that runs the machine out of memory.
const OUT_OF_MEMORY_TEST: &str = "out_of_memory";
/// Its test of what `memory.low` keeps while the machine runs short.
const MEMORY_LOW_TEST: &str = "memory_low";

/// The swap boot's memory and the size of its blank disk, in MiB: the
/// disk holds what `swap::timings` writes beyond three times the memory.
const SWAP_MEMORY_MIB: u32 = 256;
pub(crate) const SWAP_DISK_MIB: u64 = 768;
/// Where the swap boot finds its blank disk, after its root's.
const SWAP_DISK: &str = "/dev/vdb";
/// The swap boot's small disk, in MiB, which fails the writes of some of
/// its pages and the reads of others.
pub(crate) const SWAP_FAULTY_MIB: u64 = 4;
/// Where the swap boot finds its slow disk, after the small one, its size in
/// MiB, a third more than the memory, and how many it moves in a second.
const SWAP_SLOW: &str = "/dev/vdd";
pub(crate) const SWAP_SLOW_MIB: u64 = SWAP_MEMORY_MIB as u64 * 4 / 3;
pub(crate) const SWAP_SLOW_MIB_A_SECOND: u32 = 100;
/// The pages of the small disk whose writes fail, and those whose reads do:
/// `FAILED_WRITES` and `FAILED_READS` of `/libexec/swap`.
pub(crate) const SWAP_FAILED_WRITES: std::ops::Range<u64> = 1..257;
pub(crate) const SWAP_FAILED_READS: std::ops::Range<u64> = 257..513;

/// How long all tests of the xfstests boot may take together.
const XFSTESTS_DEADLINE: Duration = Duration::from_secs(1080);
/// How long the one of the containers boot may take.
const CONTAINERS_DEADLINE: Duration = Duration::from_secs(300);
/// The variable with the lists of LTP to run instead of the usual ones.
const LTP_LISTS: &str = "EPITAPH_LTP_LISTS";
/// How long `apps::ltp` may take with them.
const LTP_LISTS_DEADLINE: Duration = Duration::from_secs(420);

fn asks_for_lists() -> bool {
    std::env::var_os(LTP_LISTS).is_some()
}

/// The blank disks of the xfstests boot, in the order it finds them after its
/// root's, and their sizes in GiB: `TEST_DEV`, which keeps its filesystem from
/// one test to the next, `SCRATCH_DEV`, which each test makes anew, and
/// `LOGWRITES_DEV`, where a target of the device mapper logs writes.
pub(crate) const XFSTESTS_DISKS: [(&str, u64); 3] = [("test", 6), ("scratch", 8), ("log", 4)];

/// The seed and the number of steps of `swap::model` or `swap::stress`
/// that `variable` gives as `<seed>` or `<seed>:<steps>`, as arguments of
/// the case.
fn swap_run(variable: &str) -> Option<String> {
    let value = std::env::var(variable).ok()?;
    let (seed, steps) = value.split_once(':').unwrap_or((&value, ""));
    Some(format!(" {seed} {steps}").trim_end().to_string())
}

/// The tests of the kexec boot that have a machine of their own: one whose
/// last kernel must stop, those whose programs go on under each, one whose
/// disks change, two whose files in memory and mounts go on, one whose
/// interfaces do, one whose connections with another machine do, and one whose
/// packet filter does.
pub(super) const DAMAGE_TEST: &str = "kexec::damage";
pub(super) const PROGRAM_TEST: &str = "kexec::program";
pub(super) const FAMILY_TEST: &str = "kexec::family";
pub(super) const DISKS_TEST: &str = "kexec::disks_again";
pub(super) const PIPELINE_TEST: &str = "kexec::pipeline";
pub(super) const EVENT_LOOP_TEST: &str = "kexec::event_loop";
pub(super) const QUEUES_TEST: &str = "kexec::queues";
pub(super) const RINGS_TEST: &str = "kexec::rings";
pub(super) const TIMERS_TEST: &str = "kexec::timers";
pub(super) const PIDFDS_TEST: &str = "kexec::pidfds";
pub(super) const SOCKETS_TEST: &str = "kexec::sockets";
pub(super) const MEMORY_FILES_TEST: &str = "kexec::memory_files";
pub(super) const MOUNTS_TEST: &str = "kexec::mounts";
pub(super) const NETWORK_TEST: &str = "kexec::network";
pub(super) const OPENED_TEST: &str = "kexec::opened";
/// The same with the root in a Cairn volume.
pub(super) const KEXEC_CAIRN_TEST: &str = "kexec::cairn";
pub(super) const VOLUME_TEST: &str = "kexec::volume";
pub(super) const KEXEC_SWAP_TEST: &str = "kexec::swap";
pub(super) const LOGIN_TEST: &str = "kexec::login";
pub(super) const MADE_DISKS_TEST: &str = "kexec::made_disks";
pub(super) const PAUSE_TEST: &str = "kexec::pause";
pub(super) const GROUPS_TEST: &str = "kexec::groups";
pub(super) const PIDS_TEST: &str = "kexec::pids";
pub(super) const NETWORKS_TEST: &str = "kexec::networks";
pub(super) const WIREGUARD_TEST: &str = "kexec::wireguard";
pub(super) const KEXEC_NFS_TEST: &str = "kexec::nfs";
pub(super) const NFS_WATCHED_TEST: &str = "kexec::nfs_watched";
pub(super) const NFS_CARRIED_TEST: &str = "kexec::nfs_carried";
pub(super) const NFS_SILENT_TEST: &str = "kexec::nfs_silent";
pub(super) const NFS_SERVES_TEST: &str = "kexec::nfs_serves";
pub(super) const INTERFACES_TEST: &str = "kexec::interfaces";
pub(super) const FAR_END_TEST: &str = "kexec::far_end";
pub(super) const FILTER_TEST: &str = "kexec::filter";
pub(super) const BPF_TEST: &str = "kexec::bpf";
pub(super) const CONFINED_TEST: &str = "kexec::confined";
pub(super) const NAMESPACES_TEST: &str = "kexec::namespaces";
pub(super) const OVERLAYS_TEST: &str = "kexec::overlays";
pub(super) const KEXEC_FUSE_TEST: &str = "kexec::fuse";
pub(super) const CONTAINER_TEST: &str = "kexec::container";
pub(super) const TAILNET_TEST: &str = "kexec::tailnet";
pub(super) const DATABASES_TEST: &str = "kexec::databases";
pub(super) const MARIADB_TEST: &str = "kexec::mariadb";
pub(super) const UNITS_TEST: &str = "kexec::units";
pub(super) const MOMENTS_TEST: &str = "kexec::moments";
pub(super) const SECRETS_TEST: &str = "kexec::secrets";
/// The tests of the kexec boot that need another machine than the one the others
/// look at, so each has a boot of its own.
pub(super) const KEXEC_APART: &[&str] = &[
    DAMAGE_TEST,
    PROGRAM_TEST,
    FAMILY_TEST,
    DISKS_TEST,
    PIPELINE_TEST,
    EVENT_LOOP_TEST,
    QUEUES_TEST,
    RINGS_TEST,
    TIMERS_TEST,
    PIDFDS_TEST,
    SOCKETS_TEST,
    MEMORY_FILES_TEST,
    MOUNTS_TEST,
    NETWORK_TEST,
    OPENED_TEST,
    KEXEC_CAIRN_TEST,
    VOLUME_TEST,
    KEXEC_SWAP_TEST,
    LOGIN_TEST,
    MADE_DISKS_TEST,
    PAUSE_TEST,
    GROUPS_TEST,
    PIDS_TEST,
    NETWORKS_TEST,
    WIREGUARD_TEST,
    KEXEC_NFS_TEST,
    NFS_WATCHED_TEST,
    NFS_CARRIED_TEST,
    NFS_SILENT_TEST,
    NFS_SERVES_TEST,
    INTERFACES_TEST,
    FAR_END_TEST,
    FILTER_TEST,
    BPF_TEST,
    CONFINED_TEST,
    NAMESPACES_TEST,
    OVERLAYS_TEST,
    KEXEC_FUSE_TEST,
    CONTAINER_TEST,
    TAILNET_TEST,
    DATABASES_TEST,
    MARIADB_TEST,
    UNITS_TEST,
    MOMENTS_TEST,
    SECRETS_TEST,
];

/// What `/libexec/kexec` looks at once the last kernel has started.
const KEXEC_TESTS: [&str; 8] = [
    "starts", "memory", "devices", "cpus", "disks", "cards", "firmware", "files",
];
/// The kexec boot's disks beside its root, whose sizes in MiB tell them
/// apart.
pub(crate) const KEXEC_DISKS: [(DiskDevice, u64); 4] = [
    (DiskDevice::VirtioScsi, 16),
    (DiskDevice::Nvme, 17),
    (DiskDevice::Sata, 18),
    (DiskDevice::Usb, 15),
];

/// How many MiB the second of them moves in a second for `kexec::swap`.
pub(crate) const KEXEC_SLOW_MIB_A_SECOND: u32 = 16;

/// The cases of `/libexec/swap` that the swap boot runs, in order.
const SWAP_TESTS: [&str; 40] = [
    "tools",
    "encrypted",
    "touch",
    "fork",
    "advice",
    "remap",
    "truncate",
    "lock",
    "peek",
    "off",
    "short",
    "priority",
    "cgroup",
    "model",
    "small",
    "reach",
    "limited",
    "full",
    "small_blocks",
    "on_loop",
    "failing",
    "claim",
    "racing_off",
    "stress",
    "timings",
    "crypt_timings",
    "hog",
    "crowd",
    "crowd_beside_server",
    "streamed",
    "beside_idle",
    "crowded_files",
    "crowded_group",
    "killed",
    "low",
    "swappiness",
    "who_asks",
    "kept_free",
    "in_memory",
    "in_memory_hogs",
];

/// A crash test: `writer` runs `/libexec/crash` with `workload` on a copy
/// of the disk until the host kills the machine at a point `seed` picks;
/// `checker` then boots the same disk, which replays the journal, and
/// lists what survived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Crash {
    pub(crate) writer: Kernel,
    pub(crate) checker: Kernel,
    pub(crate) workload: Workload,
    pub(crate) root: RootFs,
    pub(crate) seed: u64,
    pub(crate) disk: DiskDevice,
}

/// What the writer of a crash test does until the kill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Workload {
    /// Files of every size made, changed and removed, some made durable.
    Mixed,
    /// Batches of small metadata changes each made durable, so commits
    /// follow each other in the log until it fills and is checkpointed.
    Journal,
    /// Files rewritten in place and appended, through the cache and
    /// `O_DIRECT`, each change made durable with `fdatasync`.
    Datasync,
    /// Files of the lower layer of overlays changed, each copied to the
    /// upper layer first.
    CopyUp,
    /// An ext4 filesystem in a file on the root disk.
    Loop,
    /// `Mixed` with a thread that discards the free blocks over and over.
    Trim,
    /// `Loop` with a LUKS volume between the file and the filesystem.
    Luks,
    /// Files of many times what a kernel writes back at once, appended, some
    /// of them made durable.
    Large,
    /// Changes to durable files that each need an order of their own, for a
    /// replay test only.
    Orders,
    /// `orders` beside `fsstress` of xfstests, for a replay test only.
    Fsstress,
}

impl Workload {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Mixed => "mixed",
            Self::Journal => "journal",
            Self::Datasync => "datasync",
            Self::CopyUp => "copy_up",
            Self::Loop => "loop",
            Self::Trim => "trim",
            Self::Luks => "luks",
            Self::Large => "large",
            Self::Orders => "orders",
            Self::Fsstress => "fsstress",
        }
    }
}

/// The crash tests on Cairn, workload and seeds, with Epitaph on both sides.
const CAIRN_CRASHES: [(Workload, u64); 5] = [
    (Workload::Mixed, 3),
    (Workload::Journal, 2),
    (Workload::Datasync, 2),
    (Workload::CopyUp, 1),
    (Workload::Trim, 2),
];

/// The crash tests of each kernel pair, workload and disk, by seed: each
/// kernel's own crashes, each replaying the other's, and Linux's own as a
/// baseline.
const CRASHES: [(Kernel, Kernel, Workload, DiskDevice, u64); 25] = {
    use DiskDevice::{Nvme, VirtioBlk, VirtioScsi};
    use Kernel::{Epitaph, Linux};
    use Workload::{CopyUp, Datasync, Journal, Large, Loop, Luks, Mixed, Trim};
    [
        (Epitaph, Epitaph, Mixed, VirtioBlk, 3),
        (Epitaph, Epitaph, Mixed, VirtioScsi, 1),
        (Epitaph, Epitaph, Mixed, Nvme, 1),
        (Epitaph, Epitaph, Journal, VirtioBlk, 2),
        (Epitaph, Epitaph, Datasync, VirtioBlk, 2),
        (Epitaph, Epitaph, CopyUp, VirtioBlk, 2),
        (Epitaph, Linux, Mixed, VirtioBlk, 2),
        (Epitaph, Linux, Journal, VirtioBlk, 1),
        (Linux, Epitaph, Mixed, VirtioBlk, 2),
        (Linux, Epitaph, Journal, VirtioBlk, 1),
        (Linux, Epitaph, CopyUp, VirtioBlk, 1),
        (Linux, Linux, Mixed, VirtioBlk, 1),
        (Linux, Linux, Loop, VirtioBlk, 1),
        (Epitaph, Linux, Loop, VirtioBlk, 1),
        (Epitaph, Epitaph, Loop, VirtioBlk, 1),
        (Epitaph, Epitaph, Trim, VirtioBlk, 3),
        (Epitaph, Epitaph, Trim, Nvme, 1),
        (Linux, Linux, Trim, VirtioBlk, 1),
        (Linux, Linux, Luks, VirtioBlk, 1),
        (Epitaph, Linux, Luks, VirtioBlk, 1),
        (Linux, Epitaph, Luks, VirtioBlk, 1),
        (Epitaph, Epitaph, Luks, VirtioBlk, 2),
        (Epitaph, Epitaph, Large, VirtioBlk, 2),
        (Epitaph, Linux, Large, VirtioBlk, 1),
        (Linux, Linux, Large, VirtioBlk, 1),
    ]
};

/// The replay tests, writer, checker, workload and filesystem. They run only
/// when a filter names them.
const REPLAYS: [(Kernel, Kernel, Workload, RootFs); 20] = {
    use Kernel::{Epitaph, Linux};
    use RootFs::{Cairn, Ext4};
    use Workload::{Fsstress, Journal, Mixed, Orders};
    [
        (Epitaph, Epitaph, Mixed, Ext4),
        (Epitaph, Epitaph, Journal, Ext4),
        (Epitaph, Epitaph, Orders, Ext4),
        (Epitaph, Epitaph, Fsstress, Ext4),
        (Epitaph, Linux, Mixed, Ext4),
        (Epitaph, Linux, Journal, Ext4),
        (Epitaph, Linux, Orders, Ext4),
        (Epitaph, Linux, Fsstress, Ext4),
        (Linux, Epitaph, Mixed, Ext4),
        (Linux, Epitaph, Journal, Ext4),
        (Linux, Epitaph, Orders, Ext4),
        (Linux, Epitaph, Fsstress, Ext4),
        (Linux, Linux, Mixed, Ext4),
        (Linux, Linux, Journal, Ext4),
        (Linux, Linux, Orders, Ext4),
        (Linux, Linux, Fsstress, Ext4),
        (Epitaph, Epitaph, Mixed, Cairn),
        (Epitaph, Epitaph, Journal, Cairn),
        (Epitaph, Epitaph, Orders, Cairn),
        (Epitaph, Epitaph, Fsstress, Cairn),
    ]
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BootKind {
    Image(Image),
    Exception(ExceptionKind),
    /// Two boots of one disk with a kill between them.
    Crash(Crash),
    /// Two boots, of which the second looks at what a power cut would have
    /// left after each flush of the first.
    Replay(Crash),
    /// A machine that boots NixOS and Epitaph in turn from its own disk.
    Installed(Life),
}

impl BootKind {
    /// What the partition of its data disk holds.
    pub(super) fn root_fs(self) -> RootFs {
        match self {
            Self::Image(Image::Cairn) => RootFs::Cairn,
            Self::Crash(crash) => crash.root,
            _ => RootFs::Ext4,
        }
    }

    /// Whether `kernel` mounts the root itself and starts with its `/init`,
    /// with no initramfs before.
    pub(super) fn starts_on_root(self, kernel: Kernel) -> bool {
        match self {
            Self::Crash(crash) if crash.workload == Workload::Journal => kernel == Kernel::Epitaph,
            _ => self.root_fs() == RootFs::Cairn,
        }
    }

    /// The compiled systems have a known root driver and activation manifest.
    pub(super) fn direct_root(self, kernel: Kernel) -> bool {
        kernel == Kernel::Epitaph
            && matches!(
                self,
                Self::Image(
                    Image::Nixos
                        | Image::NixosBeside
                        | Image::NixosFallback
                        | Image::NixosMixed
                        | Image::NixosMixedBash
                        | Image::ServerEpitaph
                        | Image::MailEpitaph
                        | Image::Containers
                )
            )
    }
}

/// This test needs a machine without a screen.
pub(super) const NO_SCREEN: &str = "user::headless_vt";

/// The tests that need another machine or another end of it than those beside
/// them, so each has a boot of its own.
pub(super) const OWN_BOOT: [&str; 19] = [
    NO_SCREEN,
    LAST_WORDS_TEST,
    NFS_TESTS[0],
    NFS_TESTS[1],
    NFS_TESTS[2],
    NFS_TESTS[3],
    NFS_TESTS[4],
    NFS_TESTS[5],
    NFS_TESTS[6],
    NFS_TESTS[7],
    NFS_TESTS[8],
    NFS_TESTS[9],
    NFS_TESTS[10],
    NFS_SERVED[0],
    NFS_SERVED[1],
    NFS_SERVED[2],
    NFS_SERVED[3],
    MAIL_RESETS[0],
    MAIL_RESETS[1],
];

/// These tests use the files of a server, which is Linux on a machine beside.
pub(super) const NFS_TESTS: [&str; 11] = [
    "disk::nfs_silent",
    "services::nfs_down",
    "user::nfs_away",
    "user::nfs_changes",
    "user::nfs_deep",
    "user::nfs_files",
    "user::nfs_locks",
    "user::nfs_losses",
    "user::nfs_lost_locks",
    "user::nfs_requests",
    "user::nfs_servers",
];

/// The same for a server that is Epitaph, whatever kernel the test runs on.
pub(super) const NFS_SERVED: [&str; 4] = [
    "user::nfs_served_changes",
    "user::nfs_served_files",
    "user::nfs_served_locks",
    "user::nfs_served_lost_locks",
];

/// How much longer than others such a test may take, as the runner has it too.
pub(super) fn nfs_waits(name: &str) -> Duration {
    Duration::from_secs(match name {
        "disk::nfs_silent" | "user::nfs_away" | "user::nfs_losses" => 150,
        // The server is away until the machine is off, and process 1 gives its
        // last `sync` and the unmount as long as [`nfs_options`] says.
        "services::nfs_down" => 40,
        _ => 20,
    })
}

/// What such a test needs on the kernel's command line.
pub(super) fn nfs_options(name: &str) -> Option<String> {
    (name == "services::nfs_down").then(|| "epitaph.disk-patience=5".into())
}

/// The host resets the machine in the middle of these, and they go on after
/// the next boot.
pub(super) const MAIL_RESETS: [&str; 2] = ["mail::reset", "mail-epitaph::reset"];

/// This test takes all the room of the firmware's variables.
pub(super) const FULL_STORE_TEST: &str = "firmware::full";

/// This test leaves a variable for itself on the next boot.
pub(super) const RESTART_TEST: &str = "firmware::restart";

/// This test has two boots of Epitaph before its own fail. Linux skips it.
pub(super) const LAST_LINES_TEST: &str = "firmware::last_lines";

/// This test boots with the display as its only console.
pub(super) const SCREEN_PANIC: &str = "console::screen_panic";

/// Local display and host input needed by the selected tests.
#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub(super) struct Console {
    pub screen: bool,
    pub key: bool,
    pub login: bool,
    pub panic: bool,
}

impl Console {
    fn include(&mut self, name: &str) {
        match name {
            "user::vt" => self.key = true,
            "user::console_throughput"
            | "store::kbd"
            | "nixos::vt_switch"
            | "nixos-systemd::vt_switch" => {}
            "nixos::vt_login" | "nixos-systemd::vt_login" => self.login = true,
            SCREEN_PANIC => self.panic = true,
            _ => return,
        }
        self.screen = true;
    }

    pub(super) fn keyboard(self) -> bool {
        self.key || self.login || self.panic
    }
}

/// One QEMU instance.
#[derive(Clone)]
pub(crate) struct Boot<'a> {
    pub(crate) kernel: Kernel,
    pub(crate) target: Target,
    pub(crate) accel: Accel,
    /// The machine's CPUs, as QEMU's `-smp` takes it.
    pub(crate) cpus: u32,
    /// What its data disk, if any, is attached as.
    pub(crate) disk: DiskDevice,
    pub(crate) kind: BootKind,
    /// The console scripts that drive it, in name order.
    pub(crate) scripts: Vec<&'a Script>,
    /// The protocol tests it must report, beyond any it reports unasked.
    pub(crate) expected: Vec<String>,
    /// The filters that say which of its tests it runs: all, if there are
    /// none.
    pub(crate) only: Vec<String>,
    /// The filters that say which it leaves out.
    pub(crate) without: Vec<String>,
    /// Prerequisites checked here whose results another shard counts.
    pub(super) shared: Vec<String>,
    pub(crate) variant: Variant,
}

/// What sets a boot apart from that of the catalog.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct Variant {
    /// Reused across the two journal boots.
    pub(super) journal: Option<PathBuf>,
    /// The variables of the firmware, if they are to outlive the boot.
    pub(super) firmware_vars: Option<PathBuf>,
    /// Epitaph's image, if not the one built for the boot's kind.
    pub(crate) image: Option<PathBuf>,
    /// More for the kernel's command line.
    pub(crate) options: Option<String>,
    /// The board, if not the usual one.
    pub(crate) board: Option<Board>,
    /// See [`Script::disks`].
    pub(crate) disks: Option<Disks>,
    /// The memory of the machine, if not its image's.
    pub(crate) memory: Option<&'static str>,
    /// See [`Machine::memory_is_ready`].
    pub(crate) memory_is_ready: bool,
    /// The one of [`OWN_BOOT`] or [`KEXEC_APART`] that the machine is for.
    pub(crate) alone: Option<&'static str>,
    /// Whether all programs come to rest over and over, which takes a kernel
    /// that lets them.
    pub(crate) rests: bool,
    /// Where the cable of its first card goes, if to another machine.
    pub(super) cable: Option<Cable>,
    /// The seed of the moments at which another kernel is to take over while
    /// tests run, if one is.
    pub(crate) handover: Option<u64>,
}

impl Boot<'_> {
    /// Leaves out the test of that name.
    pub(super) fn leave_out(&mut self, test: &str) {
        self.without.push(test.to_string());
        self.expected.retain(|name| name != test);
    }

    /// Whether only the number of CPUs sets it apart from `other`.
    pub(super) fn is_same_but_for_cpus(&self, other: &Boot<'_>) -> bool {
        // Whoever adds a field has to say here whether it counts.
        let Boot {
            kernel,
            target,
            accel,
            cpus: _,
            disk,
            kind,
            scripts,
            expected,
            only,
            without,
            shared,
            variant,
        } = self;
        let is_machine = (kernel, target, accel, disk, kind, variant)
            == (
                &other.kernel,
                &other.target,
                &other.accel,
                &other.disk,
                &other.kind,
                &other.variant,
            );
        let names = scripts.iter().map(|script| &script.name);
        let runs = names.eq(other.scripts.iter().map(|script| &script.name))
            && (expected, only, without, shared)
                == (&other.expected, &other.only, &other.without, &other.shared);
        is_machine && runs
    }

    /// How long it may take on a host of its own, which tells the long boots
    /// from the short ones.
    pub(super) fn time_limit(&self) -> Duration {
        match self.kind {
            BootKind::Image(image) => {
                // A test that ends soon starts again a few times.
                let times = if self.variant.handover.is_some() {
                    2
                } else {
                    1
                };
                let patience = self.variant.disks.map_or(Duration::ZERO, Disks::patience);
                times * image.boot_timeout() + patience
            }
            BootKind::Exception(_) | BootKind::Crash(_) | BootKind::Installed(_) => {
                Image::Default.boot_timeout()
            }
            BootKind::Replay(_) => Image::Xfstests.boot_timeout(),
        }
    }

    /// What it is likely to take, by which the longest starts first. The limit
    /// is for a whole suite, and a boot with one test of it ends much sooner.
    pub(super) fn likely_time(&self) -> Duration {
        let limit = self.time_limit();
        match self.variant.alone {
            Some(_) => limit.min(Image::Default.boot_timeout()),
            None => limit,
        }
    }

    /// Derive hardware after filtering, including on a second boot.
    pub(super) fn console(&self) -> Console {
        let mut console = Console::default();
        for name in &self.expected {
            console.include(name);
        }
        console
    }

    /// The machine it runs on, with `memory` as QEMU's `-m` takes it.
    pub(crate) fn machine<'a>(&self, memory: &'a str) -> Machine<'a> {
        Machine {
            target: self.target,
            accel: self.accel,
            board: self.variant.board,
            cpus: self.cpus,
            memory,
            memory_is_ready: self.variant.memory_is_ready,
        }
    }

    /// What the partition of its data disk holds.
    pub(super) fn root_fs(&self) -> RootFs {
        match self.variant.alone {
            Some(KEXEC_CAIRN_TEST) => RootFs::Cairn,
            _ => self.kind.root_fs(),
        }
    }

    /// The data disk that a boot of an image gets a copy of.
    pub(super) fn disk_path(&self) -> Option<PathBuf> {
        match (self.kind, self.variant.alone) {
            (BootKind::Image(_), Some(KEXEC_CAIRN_TEST)) => {
                Some(RootFs::Cairn.image_path(self.target))
            }
            (BootKind::Image(image), _) => image.disk_path(self.target),
            _ => None,
        }
    }

    /// Whether it boots from a copy of the data disk.
    pub(crate) fn uses_disk(&self) -> bool {
        match self.kind {
            BootKind::Image(_) => self.disk_path().is_some(),
            BootKind::Exception(_) => false,
            BootKind::Crash(_) | BootKind::Replay(_) | BootKind::Installed(_) => true,
        }
    }

    /// The result that says whether the boot itself went right.
    pub(crate) fn name(&self) -> String {
        match self.kind {
            BootKind::Image(image) => match self.variant.alone {
                Some(NO_SCREEN) => "boot::headless".to_string(),
                Some(test) if KEXEC_APART.contains(&test) => "boot::kexec".to_string(),
                // Two systems have a test of the same name.
                Some(test) if MAIL_RESETS.contains(&test) => {
                    format!("boot::{}", test.replace("::", "-"))
                }
                Some(test) => test.replace(image.as_str(), "boot"),
                None => format!("boot::{}", image.as_str()),
            },
            BootKind::Exception(kind) => format!("exception::{}", kind.as_str()),
            BootKind::Installed(life) => format!("boot::{}", life.as_str()),
            BootKind::Crash(crash) | BootKind::Replay(crash) => {
                // One boot of a replay test takes many seeds.
                let (kind, seed) = match self.kind {
                    BootKind::Replay(_) => ("replay", String::new()),
                    _ => ("crash", format!("-{}", crash.seed)),
                };
                let disk = match crash.disk {
                    DiskDevice::VirtioBlk => String::new(),
                    other => format!("{}::", other.as_str()),
                };
                let disk = match crash.root {
                    RootFs::Ext4 => disk,
                    RootFs::Cairn => format!("cairn::{disk}"),
                };
                format!(
                    "{kind}::{}-{}::{disk}{}{seed}",
                    crash.writer.as_str(),
                    crash.checker.as_str(),
                    crash.workload.as_str(),
                )
            }
        }
    }

    /// What its files are named after. A script with options of its own
    /// runs beside the ordinary boot of its image.
    pub(crate) fn id(&self) -> String {
        let script = self.scripts.iter().find(|script| script.is_alone());
        let name = match (script, self.variant.alone) {
            (Some(script), _) => script.name.clone(),
            // Its name says no more than the image.
            (_, Some(test)) if KEXEC_APART.contains(&test) => test.to_string(),
            _ => self.name(),
        };
        format!(
            "{}-{}-smp{}-{}",
            self.kernel.as_str(),
            self.target.as_str(),
            self.cpus,
            name.replace("::", "-")
        )
    }

    /// Every test name known before the boot runs.
    pub(crate) fn known_names(&self) -> impl Iterator<Item = String> + '_ {
        std::iter::once(self.name())
            .chain(self.expected.iter().cloned())
            .chain(self.scripts.iter().map(|script| script.name.clone()))
    }

    /// The kernels it boots.
    pub(crate) fn kernels(&self) -> Vec<Kernel> {
        match self.kind {
            BootKind::Crash(crash) | BootKind::Replay(crash) => {
                vec![crash.writer, crash.checker]
            }
            _ if self.has_other_beside() => vec![self.kernel, self.kernel_beside()],
            _ => vec![self.kernel],
        }
    }

    /// The kernel of the machine at the end of its cable, if there is one.
    pub(super) fn kernel_beside(&self) -> Kernel {
        match self.variant.alone {
            Some(name) if NFS_SERVED.contains(&name) => Kernel::Epitaph,
            _ => Kernel::Linux,
        }
    }

    /// Whether there is another machine at the end of its cable.
    pub(super) fn has_other_beside(&self) -> bool {
        let of_kexec = [
            KEXEC_NFS_TEST,
            NFS_WATCHED_TEST,
            NFS_CARRIED_TEST,
            NFS_SILENT_TEST,
        ];
        self.variant.alone.is_some_and(|name| {
            let all = [&of_kexec[..], &NFS_TESTS, &NFS_SERVED];
            all.iter().any(|some| some.contains(&name))
        })
    }

    /// How many machines it runs at once.
    pub(super) fn machines(&self) -> usize {
        1 + usize::from(self.has_other_beside())
    }

    /// What it takes of the room on the host, in halves of a machine. The one
    /// beside another has half as many CPUs.
    pub(super) fn halves(&self) -> usize {
        2 + usize::from(self.has_other_beside())
    }

    /// Whether it reports tests that only the guest knows of. A script with
    /// options of its own checks what its boot reports.
    pub(crate) fn reports_unknown(&self) -> bool {
        matches!(self.kind, BootKind::Image(Image::Ktest))
            && self.scripts.iter().all(|script| !script.is_alone())
    }
}

/// A userspace test and the file it is built from.
#[derive(Clone)]
pub(crate) enum UserTest {
    /// `<crate>/src/bin/<name>.rs` of a crate of the `userspace/tests`
    /// workspace.
    Program(String),
    /// A program linked into the shared test executable.
    Applet(String),
    /// `<name>.sh`, run by busybox `sh`.
    Script(String, PathBuf),
}

impl UserTest {
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Program(name) | Self::Applet(name) | Self::Script(name, _) => name,
        }
    }
}

pub(crate) fn userspace_dir() -> PathBuf {
    workspace_root().join("userspace").join("tests")
}

/// The userspace tests of each image that runs them.
pub(crate) struct Suites {
    /// The programs of `userspace/tests/cases` and the scripts of
    /// `userspace/tests/scripts`.
    pub(crate) user: Vec<UserTest>,
    pub(crate) rust: Vec<UserTest>,
    /// The scripts of `userspace/tests/nix`.
    pub(crate) nix: Vec<UserTest>,
    /// The programs and scripts of `userspace/tests/disk`.
    pub(crate) disk: Vec<UserTest>,
    /// The scripts of `userspace/tests/net`.
    pub(crate) net: Vec<UserTest>,
    /// The scripts of `userspace/tests/fsbench`.
    pub(crate) bench: Vec<UserTest>,
    /// The scripts of `userspace/tests/store`.
    pub(crate) store: Vec<UserTest>,
    /// The scripts of `userspace/tests/hello`.
    pub(crate) hello: Vec<UserTest>,
    /// The scripts of `userspace/tests/apps`.
    pub(crate) apps: Vec<UserTest>,
    /// The scripts of `userspace/tests/xfstests`.
    pub(crate) xfstests: Vec<UserTest>,
    /// The scripts of `userspace/tests/debug`.
    pub(crate) debug: Vec<UserTest>,
    /// The scripts of `userspace/tests/firmware`.
    pub(crate) firmware: Vec<UserTest>,
    /// The scripts of `userspace/tests/nixos`.
    pub(crate) nixos: Vec<UserTest>,
    /// The scripts of `userspace/tests/server`.
    pub(crate) server: Vec<UserTest>,
    /// The scripts of `userspace/tests/server-epitaph`.
    pub(crate) server_epitaph: Vec<UserTest>,
    /// The scripts of `userspace/tests/mail`.
    pub(crate) mail: Vec<UserTest>,
    /// The script of `userspace/tests/containers`.
    pub(crate) containers: Vec<UserTest>,
    /// The scripts of `userspace/tests/services`.
    pub(crate) services: Vec<UserTest>,
}

impl Suites {
    /// Keep the microbenchmarks out of ordinary test boots. The profiler
    /// and the benchmark runner use the same guest executable.
    pub(crate) fn for_filters(filters: &mut Vec<String>) -> Result<Self, String> {
        let mut suites = Self::load()?;
        for name in ["unix_ipc", "path_walk", "fd_table", "fs_ops", "fs_race"] {
            if filters.as_slice() == [format!("nixos::{name}")] {
                suites.nixos.push(UserTest::Program(name.into()));
                // Judge the image left by every boot of the ext4 workloads.
                if matches!(name, "fs_ops" | "fs_race") {
                    filters.push("nixos::fsck".into());
                }
            }
        }
        Ok(suites)
    }

    pub(crate) fn load() -> Result<Self, String> {
        let dir = userspace_dir();
        Ok(Self {
            user: suite(
                Some((&dir.join("cases/src/bin"), true)),
                &dir.join("scripts"),
            )?,
            rust: suite(Some((&dir.join("rust/src/bin"), false)), &dir.join("rust"))?,
            nix: suite(None, &dir.join("nix"))?,
            disk: suite(Some((&dir.join("disk/src/bin"), false)), &dir.join("disk"))?,
            net: suite(None, &dir.join("net"))?,
            bench: suite(None, &dir.join("fsbench"))?,
            store: suite(None, &dir.join("store"))?,
            hello: suite(None, &dir.join("hello"))?,
            apps: suite(None, &dir.join("apps"))?,
            xfstests: suite(None, &dir.join("xfstests"))?,
            debug: suite(None, &dir.join("debug"))?,
            firmware: suite(None, &dir.join("firmware"))?,
            nixos: suite(None, &dir.join("nixos"))?,
            server: suite(None, &dir.join("server"))?,
            server_epitaph: suite(None, &dir.join("server-epitaph"))?,
            mail: suite(None, &dir.join("mail"))?,
            containers: suite(None, &dir.join("containers"))?,
            services: suite(None, &dir.join("services"))?,
        })
    }

    pub(crate) fn of(&self, image: Image) -> &[UserTest] {
        match image {
            Image::User => &self.user,
            Image::Rust => &self.rust,
            Image::Nix => &self.nix,
            Image::Disk => &self.disk,
            Image::Net | Image::E1000e | Image::Igb | Image::UsbNet => &self.net,
            Image::Bench => &self.bench,
            Image::Store => &self.store,
            Image::Hello => &self.hello,
            Image::Apps => &self.apps,
            Image::Xfstests => &self.xfstests,
            Image::Debug => &self.debug,
            Image::Firmware => &self.firmware,
            Image::Services => &self.services,
            Image::Nixos | Image::NixosSystemd => &self.nixos,
            Image::Server => &self.server,
            Image::ServerEpitaph => &self.server_epitaph,
            Image::Mail | Image::MailEpitaph => &self.mail,
            Image::Containers => &self.containers,
            Image::Ktest
            | Image::Cairn
            | Image::Scsi
            | Image::Nvme
            | Image::Sata
            | Image::Usb
            | Image::Pressure
            | Image::Swap
            | Image::Kexec
            | Image::NixosLogin
            | Image::NixosBeside
            | Image::NixosFallback
            | Image::NixosMixed
            | Image::NixosMixedBash
            | Image::Default => &[],
        }
    }
}

/// The Rust programs in `programs` (with or without a shared executable)
/// and the scripts in `scripts`, by name.
fn suite(programs: Option<(&Path, bool)>, scripts: &Path) -> Result<Vec<UserTest>, String> {
    let mut tests = Vec::new();
    if let Some((dir, multicall)) = programs {
        for (name, path) in files(dir, "rs")? {
            if multicall {
                let source = fs::read_to_string(&path)
                    .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
                if !standalone::required(&source) {
                    tests.push(UserTest::Applet(name));
                    continue;
                }
            }
            tests.push(UserTest::Program(name));
        }
    }
    for (name, path) in files(scripts, "sh")? {
        tests.push(UserTest::Script(name, path));
    }
    tests.sort_by(|a, b| a.name().cmp(b.name()));
    if let Some(pair) = tests
        .windows(2)
        .find(|pair| pair[0].name() == pair[1].name())
    {
        return Err(format!(
            "two userspace tests are named {}: a program and a script",
            pair[0].name()
        ));
    }
    Ok(tests)
}

/// The console scripts, for kernels that are built as `flavor`.
pub(crate) fn scripts(flavor: Flavor) -> Result<Vec<Script>, String> {
    let dir = workspace_root().join("tests").join("console");
    files(&dir, "expect")?
        .into_iter()
        .map(|(stem, path)| {
            let text = fs::read_to_string(&path)
                .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
            expect::parse(&stem, &text, flavor.has_line_tables())
                .map_err(|err| format!("{}: {err}", path.display()))
        })
        .collect()
}

pub(crate) fn boots<'a>(
    targets: &[(Target, Accel)],
    kernels: &[Kernel],
    scripts: &'a [Script],
    suites: &Suites,
) -> Vec<Boot<'a>> {
    let mut boots = Vec::new();
    for &kernel in kernels {
        for &(target, accel) in targets {
            for image in Image::ALL.into_iter().filter(|image| image.runs_on(kernel)) {
                let (alone, mut scripts): (Vec<&Script>, Vec<&Script>) = scripts
                    .iter()
                    .filter(|script| script.image == image)
                    .filter(|script| script.kernel.is_none_or(|only| only == kernel))
                    .filter(|script| script.arch.is_none_or(|only| only == target))
                    .filter(|script| script.board.is_none_or(|board| board.target() == target))
                    .partition(|script| script.is_alone());
                // No script runs after the one that resets the machine.
                scripts.sort_by_key(|script| script.resets());
                let mut expected: Vec<String> = suites
                    .of(image)
                    .iter()
                    .filter(|test| image.has_hardware_for(test.name()))
                    .map(|test| format!("{}::{}", image.as_str(), test.name()))
                    .collect();
                if image == Image::Default && kernel == Kernel::Epitaph {
                    expected.push(SCREEN_PANIC.to_string());
                }
                expected.extend(image.own_tests());
                expected.extend(image.host_tests().iter().map(|name| name.to_string()));
                expected.extend(image.host_checks().iter().map(|name| name.to_string()));
                if image.suite().is_none() && scripts.is_empty() {
                    continue;
                }
                let boot = |cpus, scripts, expected, variant| Boot {
                    kernel,
                    target,
                    accel: image.accel(accel),
                    cpus,
                    disk: image.disk(),
                    kind: BootKind::Image(image),
                    scripts,
                    expected,
                    only: Vec::new(),
                    without: Vec::new(),
                    shared: Vec::new(),
                    variant,
                };
                let own: Vec<&'static str> = OWN_BOOT
                    .iter()
                    .chain(KEXEC_APART)
                    .copied()
                    .filter(|own| expected.extract_if(.., |name| name == own).count() > 0)
                    .collect();
                // The guest has no test of the names in `KEXEC_APART`.
                let without: Vec<String> = match image {
                    Image::Kexec => Vec::new(),
                    _ => own.iter().map(|name| name.to_string()).collect(),
                };
                for &cpus in image.cpu_counts(kernel) {
                    let usual = Variant::default();
                    let mut ordinary = boot(cpus, scripts.clone(), expected.clone(), usual);
                    ordinary.without = without.clone();
                    boots.push(ordinary);
                    boots.extend(own.iter().map(|&name| {
                        let variant = Variant {
                            alone: Some(name),
                            ..Variant::default()
                        };
                        let only = vec![name.to_string()];
                        Boot {
                            only: only.clone(),
                            ..boot(cpus, Vec::new(), only, variant)
                        }
                    }));
                    boots.extend(alone.iter().map(|&script| {
                        let variant = Variant {
                            options: script.options.clone(),
                            board: script.board,
                            disks: script.disks,
                            ..Variant::default()
                        };
                        boot(cpus, vec![script], Vec::new(), variant)
                    }));
                }
            }
            let on_ext4 = CRASHES
                .into_iter()
                .map(|(writer, checker, workload, disk, seeds)| {
                    (writer, checker, workload, RootFs::Ext4, disk, seeds)
                });
            let on_cairn = CAIRN_CRASHES.into_iter().map(|(workload, seeds)| {
                let kernel = Kernel::Epitaph;
                (
                    kernel,
                    kernel,
                    workload,
                    RootFs::Cairn,
                    DiskDevice::VirtioBlk,
                    seeds,
                )
            });
            let crashes = on_ext4
                .chain(on_cairn)
                .map(|run| (BootKind::Crash as fn(_) -> _, run));
            let replays = REPLAYS
                .into_iter()
                .map(|(writer, checker, workload, root)| {
                    let disk = DiskDevice::VirtioBlk;
                    let run = (writer, checker, workload, root, disk, 1);
                    (BootKind::Replay as fn(_) -> _, run)
                });
            for (kind, (writer, checker, workload, root, disk, seeds)) in crashes.chain(replays) {
                // A pair runs once, under Epitaph's name if it boots Epitaph.
                let owner = if writer == Kernel::Epitaph || checker == Kernel::Epitaph {
                    Kernel::Epitaph
                } else {
                    Kernel::Linux
                };
                if owner != kernel || !kernels.contains(&writer) || !kernels.contains(&checker) {
                    continue;
                }
                boots.extend((1..=seeds).map(|seed| Boot {
                    kernel,
                    target,
                    accel,
                    cpus: DEFAULT_CPUS,
                    disk,
                    kind: kind(Crash {
                        writer,
                        checker,
                        workload,
                        root,
                        seed,
                        disk,
                    }),
                    scripts: Vec::new(),
                    expected: Vec::new(),
                    only: Vec::new(),
                    without: Vec::new(),
                    shared: Vec::new(),
                    variant: Variant::default(),
                }));
            }
            if kernel == Kernel::Epitaph {
                boots.extend(Life::ALL.map(|life| Boot {
                    kernel,
                    target,
                    accel,
                    cpus: DEFAULT_CPUS,
                    disk: DiskDevice::VirtioBlk,
                    kind: BootKind::Installed(life),
                    scripts: Vec::new(),
                    expected: Vec::new(),
                    only: Vec::new(),
                    without: Vec::new(),
                    shared: Vec::new(),
                    variant: Variant::default(),
                }));
                boots.extend(ExceptionKind::ALL.into_iter().map(|kind| Boot {
                    kernel,
                    target,
                    accel,
                    cpus: DEFAULT_CPUS,
                    disk: DiskDevice::VirtioBlk,
                    kind: BootKind::Exception(kind),
                    scripts: Vec::new(),
                    expected: Vec::new(),
                    only: Vec::new(),
                    without: Vec::new(),
                    shared: Vec::new(),
                    variant: Variant::default(),
                }));
            }
        }
    }
    boots
}

/// `(stem, path)` of the files in `dir` with `extension`, sorted.
fn files(dir: &Path, extension: &str) -> Result<Vec<(String, PathBuf)>, String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed to list {}: {err}", dir.display()))?;
    let mut files = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|err| format!("failed to list {}: {err}", dir.display()))?
            .path();
        if path.extension().is_some_and(|ext| ext == extension) {
            let stem = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .ok_or_else(|| format!("file name is not UTF-8: {}", path.display()))?;
            files.push((stem.to_string(), path.clone()));
        }
    }
    files.sort();
    Ok(files)
}

#[cfg(test)]
mod console_tests {
    use super::*;

    #[test]
    fn local_hardware_follows_the_selected_tests() {
        let mut console = Console::default();
        console.include("console::shell");
        assert!(!console.screen && !console.keyboard());
        console.include("store::kbd");
        assert!(console.screen && !console.keyboard());
        console.include("user::vt");
        assert!(console.keyboard() && console.key && !console.panic);
        console.include(SCREEN_PANIC);
        assert!(console.panic);
        let mut guest = Console::default();
        guest.include("nixos::vt_login");
        assert!(guest.screen && guest.keyboard() && guest.login);
    }
}

#[cfg(test)]
mod network_tests {
    use super::*;

    /// The boots with a network card share their scripts, and not all that
    /// those need.
    #[test]
    fn a_network_boot_runs_what_its_card_can_do() {
        let suites = Suites::load().expect("the suites");
        let targets = [(Target::X86_64, Accel::Tcg)];
        let boots = boots(&targets, &[Kernel::Epitaph], &[], &suites);
        let runs = |name: &str| {
            let has_it = |boot: &&Boot| boot.expected.iter().any(|test| test == name);
            boots.iter().any(|boot| has_it(&boot))
        };
        for image in ["net", "e1000e", "igb", "usbnet"] {
            assert!(runs(&format!("{image}::dhcp")), "{image}");
            assert_eq!(runs(&format!("{image}::vectors")), image == "net");
            assert_eq!(runs(&format!("{image}::default_qdisc")), image == "net");
            assert_eq!(runs(&format!("{image}::link")), image != "usbnet");
        }
    }
}

#[cfg(test)]
mod cairn_tests {
    use super::*;

    /// A test that nobody put in either list would only ever run on ext4.
    #[test]
    fn every_disk_test_runs_on_cairn_or_says_why_not() {
        let left_out = NOT_ON_CAIRN.iter().map(|(file, _)| file);
        let listed = CAIRN_TESTS.iter().chain(left_out);
        let mut listed: Vec<&str> = listed.map(|file| file.trim_end_matches(".sh")).collect();
        listed.sort();
        let suites = Suites::load().expect("the suites");
        let tests = suites.disk.iter().map(|test| test.name());
        let mut tests: Vec<&str> = tests.filter(|name| !name.starts_with("bench_")).collect();
        tests.sort();
        assert_eq!(listed, tests);
    }
}
