//! The boards of QEMU's that a test can ask for instead of the usual one of
//! its architecture. A console script names one.

use std::fs;
use std::path::Path;
use std::process::Command;

use super::Target;
use crate::commands::flash_args;
use crate::utils::{make_writable, path_as_str, required_env, run_command};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Board {
    /// `virt` with a CPU that has EL2, where the firmware runs then.
    Hypervisor,
    /// `virt` as someone else's: nothing says that QEMU made it.
    Unknown,
    /// `virt` with a screen, whose kernel is not told where its console is.
    Screen,
    /// `sbsa-ref`, which has its devices where no other board has them, and
    /// whose firmware makes its tables.
    SbsaRef,
    /// `q35` with a CPU of AMD's that runs guests, which not every host has.
    Guests,
    /// `q35` with all memory but 512 MiB above 4 GiB, where the usual one has
    /// none if it has less than 2.75 GiB.
    HighMemory,
    /// `q35` with firmware that has Secure Boot. It is off until somebody
    /// enrolls keys.
    SecureBoot,
}

impl Board {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "virt-el2" => Self::Hypervisor,
            "virt-unknown" => Self::Unknown,
            "virt-screen" => Self::Screen,
            "sbsa-ref" => Self::SbsaRef,
            "q35-guests" => Self::Guests,
            _ => return None,
        })
    }

    /// What QEMU's `-machine` takes.
    pub(crate) fn machine(self) -> &'static str {
        match self {
            Self::Hypervisor => "virt,gic-version=3,virtualization=on",
            Self::Unknown => "virt,gic-version=3,x-oem-id=NOBODY",
            Self::Screen => "virt,gic-version=3",
            Self::SbsaRef => "sbsa-ref",
            Self::Guests | Self::SecureBoot => "q35",
            Self::HighMemory => "q35,max-ram-below-4g=512M",
        }
    }

    /// The machines that have the board.
    pub(crate) fn target(self) -> Target {
        match self {
            Self::Guests | Self::HighMemory | Self::SecureBoot => Target::X86_64,
            Self::Hypervisor | Self::Unknown | Self::Screen | Self::SbsaRef => Target::Aarch64,
        }
    }

    /// Whether only an emulated CPU has what it takes.
    pub(crate) fn is_emulated(self) -> bool {
        matches!(self, Self::Hypervisor | Self::SbsaRef | Self::Guests)
    }

    /// Its memory, as QEMU's `-m` takes it, if the usual is too little.
    pub(crate) fn memory(self) -> Option<&'static str> {
        (self == Self::SbsaRef).then_some("1G")
    }

    /// The arguments for its firmware, if it is not the usual one. Its files
    /// are in `work_dir`, and so are the variables of `prepare_firmware_vars`.
    pub(crate) fn firmware_args(self, work_dir: &Path) -> Result<Option<Vec<String>>, String> {
        match self {
            Self::SbsaRef => unpack_sbsa_firmware(work_dir).map(Some),
            Self::SecureBoot => {
                let vars = work_dir.join(self.target().firmware_vars_name());
                let code = required_env("EPITAPH_OVMF_SECURE_CODE")?;
                let mut args = flash_args(&code, &vars)?;
                // Only the firmware writes the variables, in system management
                // mode, and not a kernel that goes past it.
                args.extend([
                    "-global".into(),
                    "driver=cfi.pflash01,property=secure,value=on".into(),
                ]);
                Ok(Some(args))
            }
            _ => Ok(None),
        }
    }
}

fn unpack_sbsa_firmware(work_dir: &Path) -> Result<Vec<String>, String> {
    let images = required_env("EPITAPH_SBSA_FIRMWARE")?;
    fs::create_dir_all(work_dir)
        .map_err(|err| format!("failed to create {}: {err}", work_dir.display()))?;
    let mut args = Vec::new();
    for name in ["SBSA_FLASH0.fd", "SBSA_FLASH1.fd"] {
        let copy = work_dir.join(format!("{name}.xz"));
        fs::copy(images.join(format!("{name}.xz")), &copy)
            .map_err(|err| format!("failed to copy {name}: {err}"))?;
        // Leaves holes for all that is zero, which is most of it.
        run_command(
            Command::new("xz").args(["--decompress", "--force", path_as_str(&copy)?]),
            "unpack the firmware",
        )?;
        let flash = work_dir.join(name);
        make_writable(&flash)?;
        args.push("-drive".into());
        args.push(format!(
            "if=pflash,format=raw,file={}",
            path_as_str(&flash)?
        ));
    }
    Ok(args)
}
