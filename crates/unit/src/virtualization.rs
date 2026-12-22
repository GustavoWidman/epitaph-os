//! Which hypervisor or container manager a system runs under, by the names
//! that `systemd-detect-virt` has for them.

/// Signs of a hypervisor or a container manager. A string is empty and a
/// flag unset where a machine does not have it.
#[derive(Clone, Debug, Default)]
pub struct Signs {
    /// `product_name`, `sys_vendor`, `board_vendor`, `bios_vendor` and
    /// `product_version` of the firmware's tables.
    pub firmware: [String; 5],
    /// What the processor says of itself: that there is a hypervisor, and
    /// the twelve letters that name it.
    pub processor: Option<[u8; 12]>,
    /// The `compatible` of the hypervisor in the device tree.
    pub hypervisor: String,
    /// The `compatible` of the machine in the device tree.
    pub machine: String,
    /// Whether the device tree has QEMU's `fw-cfg`.
    pub fw_cfg: bool,
    /// The variable `container` in the environment of PID 1.
    pub container: String,
}

const OTHER: &str = "vm-other";
const OTHER_CONTAINER: &str = "container-other";
const CONTAINERS: [&str; 11] = [
    "systemd-nspawn",
    "lxc-libvirt",
    "lxc",
    "openvz",
    "docker",
    "podman",
    "rkt",
    "wsl",
    "proot",
    "pouch",
    OTHER_CONTAINER,
];

const FIRMWARE: [(&str, &str); 18] = [
    ("KVM", "kvm"),
    ("OpenStack", "kvm"),
    ("KubeVirt", "kvm"),
    ("Alibaba Cloud ECS", "kvm"),
    ("Amazon EC2", "amazon"),
    ("QEMU", "qemu"),
    ("VMware", "vmware"),
    ("VMW", "vmware"),
    ("innotek GmbH", "oracle"),
    ("VirtualBox", "oracle"),
    ("Oracle Corporation", "oracle"),
    ("Xen", "xen"),
    ("Bochs", "bochs"),
    ("Parallels", "parallels"),
    ("BHYVE", "bhyve"),
    ("Hyper-V", "microsoft"),
    ("Apple Virtualization", "apple"),
    ("Google Compute Engine", "google"),
];

const PROCESSOR: [(&[u8; 12], &str); 11] = [
    (b"XenVMMXenVMM", "xen"),
    (b"KVMKVMKVM\0\0\0", "kvm"),
    (b"Linux KVM Hv", "kvm"),
    (b"TCGTCGTCGTCG", "qemu"),
    (b"VMwareVMware", "vmware"),
    (b"Microsoft Hv", "microsoft"),
    (b"bhyve bhyve ", "bhyve"),
    (b"QNXQVMBSQG\0\0", "qnx"),
    (b"ACRNACRNACRN", "acrn"),
    (b"SRESRESRESRE", "sre"),
    (b"Apple VZ\0\0\0\0", "apple"),
];

pub fn is_container(name: &str) -> bool {
    CONTAINERS.contains(&name)
}

impl Signs {
    /// The name of what the system runs under, or nothing on a machine of
    /// its own.
    pub fn name(&self) -> &'static str {
        self.container_manager()
            .or_else(|| self.hypervisor())
            .unwrap_or_default()
    }

    fn container_manager(&self) -> Option<&'static str> {
        if self.container.is_empty() {
            return None;
        }
        let known = CONTAINERS.into_iter().find(|name| *name == self.container);
        Some(known.unwrap_or(OTHER_CONTAINER))
    }

    fn hypervisor(&self) -> Option<&'static str> {
        let firmware = self.firmware.iter().find_map(|text| {
            let known = FIRMWARE.iter().find(|(vendor, _)| text.starts_with(vendor));
            known.map(|(_, name)| *name)
        });
        // These are told from KVM by the firmware only.
        if let Some("oracle" | "xen" | "amazon" | "parallels") = firmware {
            return firmware;
        }
        let processor = self.processor.map(|letters| {
            let known = PROCESSOR.iter().find(|(known, _)| **known == letters);
            known.map_or(OTHER, |(_, name)| *name)
        });
        match (processor, firmware) {
            // The firmware of Google's machines without a hypervisor says
            // the same.
            (Some("kvm"), Some("google")) => return firmware,
            // QEMU can say that it is Microsoft's, and a stranger may have
            // a name in the firmware.
            (None | Some("microsoft" | OTHER), _) => {}
            _ => return processor,
        }
        firmware
            .filter(|name| *name != "google" || cfg!(not(target_arch = "x86_64")))
            .or_else(|| self.device_tree())
            .or(processor)
    }

    fn device_tree(&self) -> Option<&'static str> {
        let hypervisor = self.hypervisor.as_str();
        if !hypervisor.is_empty() {
            let name = match hypervisor {
                "linux,kvm" => "kvm",
                text if text.contains("xen") => "xen",
                text if text.contains("vmware") => "vmware",
                _ => OTHER,
            };
            return Some(name);
        }
        match self.machine.as_str() {
            _ if self.fw_cfg => Some("qemu"),
            "qemu,pseries" => Some("qemu"),
            "linux,dummy-virt" => Some(OTHER),
            _ => None,
        }
    }
}
