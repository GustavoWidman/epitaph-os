//! Divide a narrowed suite by name, before building its images.

use std::str::FromStr;

use super::catalog::{Boot, BootKind, Image, CONSOLE_TEST, SHUTDOWN_TEST};
use super::{net, PAIRS};
use crate::disk::fnv64;

#[derive(Clone, Copy, Debug)]
pub(super) struct Shard {
    index: u32,
    count: u32,
}

impl FromStr for Shard {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const ERROR: &str = "expected I/N with 1 <= I <= N";
        let (index, count) = text.split_once('/').ok_or(ERROR)?;
        let index = index.parse().map_err(|_| ERROR)?;
        let count = count.parse().map_err(|_| ERROR)?;
        if !(1..=count).contains(&index) {
            return Err(ERROR);
        }
        Ok(Self { index, count })
    }
}

impl Shard {
    fn owns(self, name: &str) -> bool {
        // FNV's low bit depends only on the low bit of each byte.
        let hash = fnv64(group(name).as_bytes()) >> 32;
        hash % u64::from(self.count) == u64::from(self.index - 1)
    }

    /// Keep the tests of this shard and the work they need. The shard
    /// with the first test counts the boot and its end-of-boot checks.
    pub(super) fn keep(self, boot: &mut Boot) -> bool {
        if self.count == 1 {
            return true;
        }
        let BootKind::Image(image) = boot.kind else {
            return self.owns(&boot.name());
        };
        if boot.reports_unknown() {
            return self.owns(&boot.name());
        }

        let checks = |name: &str| {
            image.host_checks().contains(&name)
                && (name.ends_with("::fsck") || matches!(name, SHUTDOWN_TEST | CONSOLE_TEST))
        };
        let first = boot
            .expected
            .iter()
            .find(|n| !checks(n))
            .or_else(|| boot.scripts.first().map(|s| &s.name));
        let Some(first) = first else {
            return self.owns(&boot.name());
        };
        let counts_boot = self.owns(first);
        let lease = image
            .card()
            .map(|_| format!("{}::{}", image.as_str(), net::FIRST_TEST));
        boot.scripts.retain(|s| self.owns(&s.name));
        let mut work = !boot.scripts.is_empty();
        boot.expected.retain(|name| {
            if checks(name) {
                if !counts_boot {
                    boot.shared.push(name.clone());
                }
            } else if self.owns(name) {
                work = true;
            } else if Some(name) == lease.as_ref() {
                boot.shared.push(name.clone());
            } else {
                return false;
            }
            true
        });
        if !work {
            return false;
        }
        if !counts_boot {
            boot.shared.push(boot.name());
        }
        // Hundreds of user names exceed the kernel command line. The
        // user initramfs contains exactly the selected tests of this shard.
        boot.only = match image {
            Image::User if boot.variant.alone.is_none() => vec![image.as_str().into()],
            _ => boot.expected.clone(),
        };
        true
    }
}

/// Both ends of a protocol and the writers of files checked together
/// on one disk need the same machine.
fn group(name: &str) -> &str {
    for pair in PAIRS {
        if pair.contains(&name) {
            return pair[0];
        }
    }
    match name.split_once("::") {
        Some(("disk", "metadata")) => "disk::write_meta",
        Some((
            "disk" | "scsi" | "sata" | "nvme" | "usb",
            "written" | "write_data" | "write_sync" | "write_tree" | "direct_io" | "full_disk"
            | "sync_scope",
        )) => "disk::written",
        _ => name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{Accel, Target};
    use crate::test::catalog::{self, Kernel, Suites};
    use crate::test::{narrow, select};

    #[test]
    fn shard_numbers_start_at_one() {
        for bad in ["0/2", "1/0", "3/2", "2", "1/2/3", "a/b"] {
            assert!(bad.parse::<Shard>().is_err());
        }
        assert!("1/1".parse::<Shard>().unwrap().owns("user::read"));
        assert!("2/2".parse::<Shard>().is_ok());
    }

    #[test]
    fn shards_cover_the_catalog_once_and_keep_prerequisites() {
        let scripts = catalog::scripts().unwrap();
        let all = catalog::boots(
            &[(Target::Aarch64, Accel::Tcg)],
            &[Kernel::Linux, Kernel::Epitaph],
            &scripts,
            &Suites::load().unwrap(),
        );
        for mut boot in select(all, &[]) {
            narrow(&mut boot, &[]);
            let mut expected: Vec<_> = boot.known_names().collect();
            expected.sort();
            for count in [2, 5] {
                let mut actual = Vec::new();
                let mut parts = 0;
                for index in 1..=count {
                    let mut part = boot.clone();
                    if !(Shard { index, count }).keep(&mut part) {
                        continue;
                    }
                    parts += 1;
                    let has = |name: &str| part.expected.iter().any(|n| n == name);
                    if let BootKind::Image(image) = part.kind {
                        if image.card().is_some() {
                            assert!(has(&format!("{}::dhcp", image.as_str())));
                        }
                        if image == Image::User && part.variant.alone.is_none() {
                            assert_eq!(part.only, ["user"]);
                            assert!(part.expected.len() < boot.expected.len());
                        } else if !part.reports_unknown() {
                            assert_eq!(part.only, part.expected);
                        }
                    }
                    for [host, guest] in PAIRS {
                        assert_eq!(has(host), has(guest));
                    }
                    assert_eq!(has("disk::metadata"), has("disk::write_meta"));
                    assert_eq!(has("disk::written"), has("disk::write_data"));
                    actual.extend(part.known_names().filter(|n| !part.shared.contains(n)));
                }
                if boot.reports_unknown() || !matches!(boot.kind, BootKind::Image(_)) {
                    assert_eq!(parts, 1);
                }
                actual.sort();
                assert_eq!(actual, expected, "{}", boot.id());
            }
        }
    }
}
