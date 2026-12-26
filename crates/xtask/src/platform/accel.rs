use std::env::consts::{ARCH, OS};
use std::fs::OpenOptions;
use std::process::Command;

use clap::ValueEnum;

use super::Target;

/// Which machines run on the host's own CPUs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum AccelChoice {
    /// Those the host can run, and emulated CPUs for the others.
    #[default]
    Auto,
    /// Every one; fails where the host cannot.
    Native,
    /// None.
    Emulated,
}

impl AccelChoice {
    pub(crate) fn of(self, target: Target) -> Result<Accel, String> {
        match (self, Accel::native(target)) {
            (Self::Emulated, _) | (Self::Auto, None) => Ok(Accel::Tcg),
            (_, Some(native)) => Ok(native),
            (Self::Native, None) => Err(format!(
                "this host cannot run {} machines on its own CPUs: that takes an {} host with \
                 KVM or Apple's hypervisor",
                target.as_str(),
                target.as_str()
            )),
        }
    }
}

/// What runs the instructions of a machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Accel {
    /// QEMU's emulator.
    Tcg,
    Kvm,
    /// Apple's hypervisor.
    Hvf,
}

impl Accel {
    /// The hypervisor of this host, if it runs `target`.
    pub(crate) fn native(target: Target) -> Option<Accel> {
        if ARCH != target.as_str() {
            return None;
        }
        match OS {
            "linux" => {
                let kvm = OpenOptions::new().read(true).write(true).open("/dev/kvm");
                kvm.is_ok().then_some(Accel::Kvm)
            }
            "macos" => {
                let support = Command::new("/usr/sbin/sysctl")
                    .args(["-n", "kern.hv_support"])
                    .output()
                    .ok()?;
                (support.stdout.trim_ascii() == b"1").then_some(Accel::Hvf)
            }
            _ => None,
        }
    }

    /// What QEMU's `-accel` takes. Every emulated CPU has a host thread of
    /// its own, so that guest threads on different CPUs run in parallel.
    pub(crate) fn qemu_option(self) -> &'static str {
        match self {
            Self::Tcg => "tcg,thread=multi",
            Self::Kvm => "kvm",
            Self::Hvf => "hvf",
        }
    }

    /// What runs a machine with several CPUs whose kernels start each other,
    /// where this runs the others. QEMU 11.1 resets a CPU that turned itself
    /// off and is turned on again, but does not pass its registers on to
    /// Apple's hypervisor, so every kernel but the first would have one CPU.
    pub(crate) fn of_many_kernels(self) -> Accel {
        match self {
            Self::Hvf => Self::Tcg,
            Self::Tcg | Self::Kvm => self,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Tcg => "emulated",
            Self::Kvm => "KVM",
            Self::Hvf => "Apple's hypervisor",
        }
    }
}
