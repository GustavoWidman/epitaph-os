//! The Linux modules a boot's initramfs loads, with every module they
//! depend on. A module the kernel has built in needs nothing.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::nix_store;
use crate::platform::Target;
use crate::tree::CASE_HACK;
use crate::utils::{path_as_str, required_env};

/// The ciphers that the device mapper encrypts disks with, which load before
/// it: `encrypted_keys`, which `dm_crypt` needs, loads only once there is
/// `cbc(aes)`.
const fn ciphers(target: Target) -> &'static [&'static str] {
    match target {
        Target::X86_64 => &["aes", "cbc", "xts", "aesni_intel"],
        Target::Aarch64 => &["aes", "cbc", "xts", "aes_ce_blk"],
    }
}

/// Modules that Linux 6.18 has by another name, which it is asked for where a
/// kernel does not have the first.
const OLD_NAMES: [(&str, &str); 1] = [("aes", "aes_generic")];

/// What the disk boots load before they mount their disk, after the
/// [`ciphers`]: the device mapper, the PCI transport of virtio, the drivers of
/// every disk a test boots from, disks in memory and ext4; and for the network boot, which
/// boots the same initramfs, the virtio network driver and the packet sockets
/// DHCP uses; for the xfstests boot the targets of the device mapper that lose
/// and log writes, and the format of quota files; and for the store boot the
/// interfaces and overlays of containers and tunnels, and what lists sockets;
/// and for the NixOS boots the mounts of autofs; and both ends of NFS.
const DISK: [&str; 57] = [
    "autofs4",
    "dm_mod",
    "dm_crypt",
    "dm_zero",
    "dm_flakey",
    "dm_log_writes",
    "dm_snapshot",
    "dm_thin_pool",
    "quota_v2",
    "sch_codel",
    "sch_fq",
    "sch_fq_codel",
    "sch_prio",
    "sch_tbf",
    "virtio_pci",
    "virtio_blk",
    "virtio_scsi",
    "virtio_console",
    "sd_mod",
    "nvme",
    "ahci",
    "sr_mod",
    "xhci_pci",
    "usb_storage",
    "cdc_ether",
    "rndis_host",
    "usbhid",
    "hid_generic",
    "evdev",
    "ext4",
    "vfat",
    "nls_cp437",
    "nls_iso8859_1",
    "nls_utf8",
    "loop",
    "zram",
    "virtio_net",
    "e1000e",
    "igb",
    "af_packet",
    "veth",
    "overlay",
    "fuse",
    "configfs",
    "bridge",
    "8021q",
    "macvlan",
    "ipvlan",
    "ipip",
    "ip_gre",
    "fou",
    "tun",
    "wireguard",
    "tcp_diag",
    "udp_diag",
    "nfsd",
    "nfsv4",
];
/// What the user and disk boots load for nftables and the tracking of
/// connections.
pub(crate) const FILTER: [&str; 18] = [
    "nf_conntrack_netlink",
    "nf_log_syslog",
    "nfnetlink_queue",
    "nft_chain_nat",
    "nft_connlimit",
    "nft_ct",
    "nft_fib_inet",
    "nft_hash",
    "nft_limit",
    "nft_log",
    "nft_masq",
    "nft_nat",
    "nft_numgen",
    "nft_queue",
    "nft_quota",
    "nft_redir",
    "nft_reject_inet",
    "nft_socket",
];
/// What the disk boots load on top for the matches and targets of iptables.
const XTABLES: [&str; 74] = [
    "arpt_mangle",
    "ebt_802_3",
    "ebt_among",
    "ebt_arp",
    "ebt_arpreply",
    "ebt_dnat",
    "ebt_ip",
    "ebt_ip6",
    "ebt_limit",
    "ebt_mark",
    "ebt_mark_m",
    "ebt_nflog",
    "ebt_pkttype",
    "ebt_redirect",
    "ebt_snat",
    "ebt_stp",
    "ebt_vlan",
    "nfnetlink_log",
    "xt_NFLOG",
    "xt_NFQUEUE",
    "br_netfilter",
    "nf_conntrack_bridge",
    "nft_meta_bridge",
    "nft_reject_bridge",
    "nft_dup_netdev",
    "nft_fwd_netdev",
    "nft_compat",
    "ipt_REJECT",
    "ip6t_REJECT",
    "ipt_rpfilter",
    "ip6t_rpfilter",
    "ip_set_hash_ip",
    "ip_set_hash_net",
    "ip_set_hash_ipport",
    "ip_set_hash_netport",
    "ip_set_hash_ipportip",
    "ip_set_hash_ipportnet",
    "ip_set_hash_netnet",
    "ip_set_hash_netiface",
    "ip_set_hash_mac",
    "ip_set_hash_ipmark",
    "ip_set_bitmap_ip",
    "ip_set_bitmap_ipmac",
    "ip_set_bitmap_port",
    "ip_set_list_set",
    "xt_set",
    "xt_CHECKSUM",
    "xt_CT",
    "xt_DSCP",
    "xt_LOG",
    "xt_MASQUERADE",
    "xt_NETMAP",
    "xt_REDIRECT",
    "xt_TCPMSS",
    "xt_addrtype",
    "xt_comment",
    "xt_connlimit",
    "xt_connmark",
    "xt_conntrack",
    "xt_dscp",
    "xt_iprange",
    "xt_length",
    "xt_limit",
    "xt_mac",
    "xt_mark",
    "xt_multiport",
    "xt_nat",
    "xt_owner",
    "xt_physdev",
    "xt_pkttype",
    "xt_recent",
    "xt_state",
    "xt_statistic",
    "xt_tcpudp",
];
/// What the user boot loads: the packet sockets its tests open, the interfaces
/// they make, mounts of autofs, overlay, FUSE and configfs, some extensions of
/// iptables, what lists sockets, the virtio console, a network card, and both
/// ends of NFS.
pub(crate) const USER: [&str; 51] = [
    "autofs4",
    "virtio_pci",
    "virtio_console",
    "virtio_net",
    "xhci_pci",
    "usbhid",
    "hid_generic",
    "evdev",
    "sch_fq",
    "sch_fq_codel",
    "sch_tbf",
    "af_packet",
    "overlay",
    "fuse",
    "configfs",
    "veth",
    "dummy",
    "bridge",
    "nft_meta_bridge",
    "nft_compat",
    "ipt_rpfilter",
    "ip6t_rpfilter",
    "xt_NFQUEUE",
    "xt_TCPMSS",
    "xt_addrtype",
    "xt_comment",
    "xt_conntrack",
    "xt_length",
    "xt_mark",
    "xt_multiport",
    "xt_statistic",
    "xt_tcpudp",
    "8021q",
    "macvlan",
    "ipip",
    "sit",
    "ip6_tunnel",
    "ip_gre",
    "ip6_gre",
    "fou",
    "fou6",
    "tun",
    "wireguard",
    "tcp_diag",
    "udp_diag",
    "raw_diag",
    "unix_diag",
    "netlink_diag",
    "af_packet_diag",
    "nfsd",
    "nfsv4",
];

/// What tests of the services boot load themselves.
pub(crate) const SERVICES: [&str; 5] = ["fuse", "virtio_pci", "virtio_net", "nfsd", "nfsv4"];

/// All that a boot from a disk loads, in an order that works.
pub(crate) fn disk(target: Target) -> Vec<&'static str> {
    [ciphers(target), &DISK, &FILTER, &XTABLES].concat()
}

/// Fetches the modules of the Linux kernel of `target` and returns those
/// that load `wanted`, decompressed, as `(file name, contents)`, named so
/// that name order loads each one after the modules it needs.
pub(crate) fn modules(target: Target, wanted: &[&str]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let store = required_env(target.linux_modules_env())?;
    nix_store::realize(
        &[path_as_str(&store)?.to_string()],
        &format!("the Linux modules for {}", target.as_str()),
    )?;
    let dir = release_dir(&store.join("lib").join("modules"))?;
    let read = |name: &str| {
        fs::read_to_string(dir.join(name))
            .map_err(|err| format!("failed to read {}: {err}", dir.join(name).display()))
    };
    let order = load_order(&read("modules.dep")?, &read("modules.builtin")?, wanted)?;
    order
        .iter()
        .enumerate()
        .map(|(index, file)| {
            let name = format!("{index:03}-{}.ko", module_name(file));
            Ok((name, decompress(&stored(&dir.join(file))?)?))
        })
        .collect()
}

/// The one directory under `lib/modules`, named after the kernel release.
fn release_dir(modules: &Path) -> Result<PathBuf, String> {
    let entries: Vec<PathBuf> = fs::read_dir(modules)
        .map_err(|err| format!("failed to list {}: {err}", modules.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_dir())
        .collect();
    match entries.as_slice() {
        [dir] => Ok(dir.clone()),
        _ => Err(format!(
            "expected one kernel release under {}, found {}",
            modules.display(),
            entries.len()
        )),
    }
}

/// The module files of `modules.dep` that load `wanted`, each after the
/// modules it needs. `builtin` is `modules.builtin`: a wanted module listed
/// there loads nothing.
fn load_order(dep: &str, builtin: &str, wanted: &[&str]) -> Result<Vec<String>, String> {
    let needs: BTreeMap<&str, Vec<&str>> = dep
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(file, deps)| (file.trim(), deps.split_whitespace().collect()))
        .collect();
    let mut order = Vec::new();
    let file_of = |name: &str| needs.keys().find(|file| module_name(file) == name);
    let built_in = |name: &str| builtin.lines().any(|file| module_name(file) == name);
    for &name in wanted {
        let old = OLD_NAMES.iter().find(|(new, _)| *new == name);
        let names = [Some(name), old.map(|&(_, old)| old)];
        if let Some(file) = names.into_iter().flatten().find_map(file_of) {
            visit(file, &needs, &mut order);
        } else if !names.into_iter().flatten().any(built_in) {
            return Err(format!(
                "the Linux kernel has no module {name}, built in or not"
            ));
        }
    }
    Ok(order)
}

fn visit(file: &str, needs: &BTreeMap<&str, Vec<&str>>, order: &mut Vec<String>) {
    if order.iter().any(|done| done == file) {
        return;
    }
    for dep in needs.get(file).into_iter().flatten() {
        visit(dep, needs, order);
    }
    order.push(file.to_string());
}

/// The name of the module in `file`, as `insmod` and `modules.dep` know it:
/// `kernel/drivers/block/virtio_blk.ko.xz` is `virtio_blk`. A `-` in a file
/// name is a `_` in the module's.
fn module_name(file: &str) -> String {
    let base = file.trim().rsplit('/').next().unwrap_or_default();
    let stem = base.split_once(".ko").map_or(base, |(stem, _)| stem);
    stem.replace('-', "_")
}

/// Where the store has `file`: nix adds a suffix on a disk that takes its name
/// for that of another file, as macOS does for `xt_dscp` and `xt_DSCP`.
fn stored(file: &Path) -> Result<PathBuf, String> {
    let failed = |err| format!("failed to list the directory of {}: {err}", file.display());
    let suffixed = format!("{}{CASE_HACK}", path_as_str(file)?);
    let entries = fs::read_dir(file.parent().unwrap_or(file)).map_err(failed)?;
    for entry in entries {
        let path = entry.map_err(failed)?.path();
        if path
            .to_str()
            .is_some_and(|path| path.starts_with(&suffixed))
        {
            return Ok(path);
        }
    }
    Ok(file.to_path_buf())
}

fn decompress(file: &Path) -> Result<Vec<u8>, String> {
    if !path_as_str(file)?.contains(".ko.xz") {
        return fs::read(file).map_err(|err| format!("failed to read {}: {err}", file.display()));
    }
    let output = Command::new("xz")
        .arg("-dc")
        .arg(file)
        .output()
        .map_err(|err| format!("failed to start xz: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "xz -dc {} failed with {}: {}",
            file.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::load_order;

    const DEP: &str = "\
kernel/fs/mbcache.ko.xz:
kernel/fs/ext4/ext4.ko.xz: kernel/lib/crc/crc16.ko.xz kernel/fs/mbcache.ko.xz kernel/fs/jbd2/jbd2.ko.xz
kernel/fs/jbd2/jbd2.ko.xz:
kernel/lib/crc/crc16.ko.xz:
kernel/drivers/virtio/virtio.ko.xz:
kernel/drivers/virtio/virtio_ring.ko.xz:
kernel/drivers/virtio/virtio_pci.ko.xz: kernel/drivers/virtio/virtio_pci_legacy_dev.ko.xz kernel/drivers/virtio/virtio.ko.xz kernel/drivers/virtio/virtio_ring.ko.xz
kernel/drivers/virtio/virtio_pci_legacy_dev.ko.xz:
kernel/drivers/block/virtio_blk.ko.xz: kernel/drivers/virtio/virtio.ko.xz kernel/drivers/virtio/virtio_ring.ko.xz
";

    #[test]
    fn each_module_loads_after_the_modules_it_needs_and_once() {
        let order = load_order(DEP, "", &["virtio_pci", "virtio_blk", "ext4"]).unwrap();
        let at = |name: &str| {
            order
                .iter()
                .position(|file| file.ends_with(&format!("/{name}.ko.xz")))
                .unwrap_or_else(|| panic!("{name} is not loaded: {order:?}"))
        };
        assert_eq!(order.len(), 9, "{order:?}");
        assert!(at("virtio") < at("virtio_pci") && at("virtio_ring") < at("virtio_pci"));
        assert!(at("virtio_pci_legacy_dev") < at("virtio_pci"));
        assert!(at("virtio") < at("virtio_blk"));
        for dep in ["crc16", "mbcache", "jbd2"] {
            assert!(at(dep) < at("ext4"), "{dep} after ext4: {order:?}");
        }
    }

    #[test]
    fn a_module_with_an_older_name_loads_by_that() {
        let old = "kernel/crypto/aes_generic.ko.xz:\n";
        let file = "kernel/crypto/aes_generic.ko.xz".to_string();
        assert_eq!(load_order(old, "", &["aes"]).unwrap(), [file]);
        let both = format!("{old}kernel/crypto/aes.ko.xz:\n");
        let file = "kernel/crypto/aes.ko.xz".to_string();
        assert_eq!(load_order(&both, "", &["aes"]).unwrap(), [file]);
        assert!(load_order("", "", &["aes"]).is_err());
    }

    #[test]
    fn a_built_in_module_loads_nothing_and_a_missing_one_is_an_error() {
        let builtin = "kernel/fs/ext4/ext4.ko\nkernel/fs/jbd2/jbd2.ko\n";
        assert_eq!(
            load_order("", builtin, &["ext4"]).unwrap(),
            Vec::<String>::new()
        );
        assert!(load_order("", builtin, &["virtio_blk"]).is_err());
    }
}
