//! Puts the PCI cards of a machine behind bridges, where the virtual
//! machines of clouds and hypervisors have them. On aarch64 each card has a
//! PCIe root port of its own, as on QEMU's `virt` machine of a cloud. On
//! x86_64 each has a conventional PCI bridge behind q35's DMI-to-PCI bridge,
//! where virtio cards are transitional: they keep the legacy device IDs.

use std::process::Command;

use crate::platform::Target;

/// The cards that move. The rest stay where QEMU puts them.
const CARDS: [&str; 7] = [
    "virtio-blk-pci",
    "virtio-scsi-pci",
    "virtio-net-pci",
    "nvme",
    "qemu-xhci",
    "e1000e",
    "igb",
];

/// `command` with every card of [`CARDS`] that names no bus of its own
/// behind a bridge of its own. One with an option `function=0`, which QEMU
/// does not have, is that function of its device, and the cards with other
/// numbers after it are the others.
pub(crate) fn behind_bridges(command: &Command, target: Target) -> Command {
    let mut args: Vec<String> = Vec::new();
    let mut count = 0;
    let mut device = false;
    // A root port has one slot, and the first of a bridge may be taken.
    let slot = match target {
        Target::Aarch64 => 0,
        Target::X86_64 => 1,
    };
    for arg in command.get_args() {
        let arg = arg.to_string_lossy().into_owned();
        let card = device
            && CARDS.contains(&arg.split(',').next().unwrap_or_default())
            && !arg.split(',').any(|option| option.starts_with("bus="));
        device = arg == "-device";
        if card {
            let (card, function) = match arg.split_once(",function=") {
                Some((card, function)) => (card, Some(function)),
                None => (arg.as_str(), None),
            };
            if matches!(function, None | Some("0")) {
                count += 1;
            }
            let place = match function {
                Some("0") => format!(",multifunction=on,addr={slot}.0"),
                Some(function) => format!(",addr={slot}.{function}"),
                None => String::new(),
            };
            args.push(format!("{card},bus=bridge{count}{place}"));
        } else {
            args.push(arg);
        }
    }
    let mut bridges = Vec::new();
    if target == Target::X86_64 && count > 0 {
        bridges.extend(["-device".into(), "i82801b11-bridge,id=dmi,addr=1e.0".into()]);
    }
    for n in 1..=count {
        bridges.push("-device".into());
        bridges.push(match target {
            Target::Aarch64 => format!("pcie-root-port,id=bridge{n},chassis={n}"),
            Target::X86_64 => format!("pci-bridge,id=bridge{n},chassis_nr={n},bus=dmi"),
        });
    }
    let mut moved = Command::new(command.get_program());
    moved.args(bridges).args(args);
    for (name, value) in command.get_envs() {
        match value {
            Some(value) => moved.env(name, value),
            None => moved.env_remove(name),
        };
    }
    if let Some(dir) = command.get_current_dir() {
        moved.current_dir(dir);
    }
    moved
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(command: &Command) -> Vec<String> {
        command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn cards_move_behind_bridges_of_their_own() {
        let mut command = Command::new("qemu-system-x86_64");
        command.args([
            "-machine",
            "q35",
            "-device",
            "virtio-scsi-pci,id=scsi",
            "-device",
            "scsi-hd,bus=scsi.0",
            "-device",
            "virtio-net-pci,netdev=net0,function=0",
            "-device",
            "virtio-net-pci,netdev=net1,function=1",
            "-device",
            "qemu-xhci,id=xhci,bus=pcie.0",
        ]);
        assert_eq!(
            args(&behind_bridges(&command, Target::X86_64)),
            [
                "-device",
                "i82801b11-bridge,id=dmi,addr=1e.0",
                "-device",
                "pci-bridge,id=bridge1,chassis_nr=1,bus=dmi",
                "-device",
                "pci-bridge,id=bridge2,chassis_nr=2,bus=dmi",
                "-machine",
                "q35",
                "-device",
                "virtio-scsi-pci,id=scsi,bus=bridge1",
                "-device",
                "scsi-hd,bus=scsi.0",
                "-device",
                "virtio-net-pci,netdev=net0,bus=bridge2,multifunction=on,addr=1.0",
                "-device",
                "virtio-net-pci,netdev=net1,bus=bridge2,addr=1.1",
                "-device",
                "qemu-xhci,id=xhci,bus=pcie.0",
            ]
        );
        let aarch64 = args(&behind_bridges(&command, Target::Aarch64));
        assert_eq!(aarch64[1], "pcie-root-port,id=bridge1,chassis=1");
        assert_eq!(aarch64[3], "pcie-root-port,id=bridge2,chassis=2");
    }
}
