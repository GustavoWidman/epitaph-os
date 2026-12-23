//! The names of hypervisors and container managers. The signs of QEMU are
//! those of its `q35` and `virt` machines.

use unit::virtualization::{is_container, Signs};

fn firmware(product: &str, vendor: &str) -> Signs {
    Signs {
        firmware: [product, vendor, "", "", ""].map(str::to_string),
        ..Signs::default()
    }
}

#[test]
fn a_machine_of_its_own_has_no_name() {
    assert_eq!(Signs::default().name(), "");
    assert_eq!(firmware("ThinkPad", "LENOVO").name(), "");
}

/// QEMU has the same firmware tables with and without KVM.
#[test]
fn the_processor_tells_kvm_from_qemu() {
    let mut signs = firmware("Standard PC (Q35 + ICH9, 2009)", "QEMU");
    assert_eq!(signs.name(), "qemu");
    for (letters, name) in [
        (b"KVMKVMKVM\0\0\0", "kvm"),
        (b"Linux KVM Hv", "kvm"),
        (b"TCGTCGTCGTCG", "qemu"),
        (b"Microsoft Hv", "qemu"),
    ] {
        signs.processor = Some(*letters);
        assert_eq!(signs.name(), name);
    }
}

#[test]
fn the_firmware_goes_first_for_a_product_built_on_kvm() {
    let mut signs = firmware("VirtualBox", "innotek GmbH");
    signs.processor = Some(*b"KVMKVMKVM\0\0\0");
    assert_eq!(signs.name(), "oracle");
}

#[test]
fn a_stranger_is_a_machine_all_the_same() {
    let mut signs = Signs {
        processor: Some(*b"nobody knows"),
        ..Signs::default()
    };
    assert_eq!(signs.name(), "vm-other");
    signs.processor = Some(*b"Microsoft Hv");
    assert_eq!(signs.name(), "microsoft");
}

#[test]
fn the_device_tree_serves_a_machine_without_firmware() {
    let machine = Signs {
        machine: "linux,dummy-virt".into(),
        ..Signs::default()
    };
    assert_eq!(machine.name(), "vm-other");
    let fw_cfg = Signs {
        fw_cfg: true,
        ..machine.clone()
    };
    assert_eq!(fw_cfg.name(), "qemu");
    let hypervisor = Signs {
        hypervisor: "linux,kvm".into(),
        ..fw_cfg
    };
    assert_eq!(hypervisor.name(), "kvm");
}

#[test]
fn a_container_counts_before_its_machine() {
    let mut signs = firmware("", "QEMU");
    signs.container = "podman".into();
    assert_eq!(signs.name(), "podman");
    signs.container = "mine".into();
    assert_eq!(signs.name(), "container-other");
    assert!(is_container(signs.name()));
    assert!(!is_container("qemu") && !is_container(""));
}
