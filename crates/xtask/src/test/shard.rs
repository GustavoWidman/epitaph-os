//! Parts of a suite for several hosts, which are chosen before any image is
//! built.

use std::collections::HashSet;
use std::str::FromStr;

use super::catalog::{Boot, BootKind, Image, CONSOLE_TEST, SHUTDOWN_TEST};
use super::PAIRS;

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
    /// Keep the tests of this shard and the work they need. The tests are dealt
    /// out in turn, so that those beside each other, which often take about as
    /// long, go to different hosts. A test has the same shard in each boot, as
    /// the boots of a shard share an initramfs with all their tests.
    pub(super) fn keep(self, boots: &mut Vec<Boot>) {
        if self.count == 1 {
            return;
        }
        let mut seen = HashSet::new();
        let mut parts: Vec<String> = boots.iter().flat_map(parts).collect();
        parts.retain(|part| seen.insert(part.clone()));
        let own = (self.index as usize - 1..).step_by(self.count as usize);
        let own: HashSet<&String> = own.map_while(|place| parts.get(place)).collect();
        boots.retain_mut(|boot| keep_of(boot, |part| own.contains(&part.to_string())));
    }
}

/// What may go to different shards of `boot`.
fn parts(boot: &Boot) -> Vec<String> {
    let image = match boot.kind {
        BootKind::Image(image) if is_divided(boot) => image,
        _ => return vec![boot.id()],
    };
    let names = boot.known_names().skip(1);
    let names = names.filter(|name| !is_check(image, name));
    names.map(|name| group(&name).to_string()).collect()
}

/// Keep the tests of `boot` that `owns` names, or say that there are none. The
/// shard with the first test counts the boot and its end-of-boot checks.
fn keep_of(boot: &mut Boot, owns: impl Fn(&str) -> bool) -> bool {
    let image = match boot.kind {
        BootKind::Image(image) if is_divided(boot) => image,
        _ => return owns(&boot.id()),
    };
    let owns = |name: &str| owns(group(name));
    let checks = |name: &str| is_check(image, name);
    let first = boot.expected.iter().find(|n| !checks(n));
    let counts_boot = first.is_some_and(|name| owns(name));
    let scripts = boot.scripts.iter().map(|script| &script.name);
    let mut tests = boot.expected.iter().filter(|n| !checks(n)).chain(scripts);
    if tests.all(|name| owns(name)) {
        // Nothing to name. Linux cuts its command line at 2048 bytes, and all
        // names of a suite can take more.
        return true;
    }
    boot.scripts.retain(|s| owns(&s.name));
    let mut work = !boot.scripts.is_empty();
    boot.expected.retain(|name| {
        if checks(name) {
            if !counts_boot {
                boot.shared.push(name.clone());
            }
        } else if owns(name) {
            work = true;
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
    // Hundreds of user names exceed the kernel command line. The user
    // initramfs contains exactly the selected tests of this shard, so a boot
    // that has all of them needs no names. One with filters of its own does.
    boot.only = match image {
        Image::User if boot.only.is_empty() => vec![image.as_str().into()],
        _ => boot.expected.clone(),
    };
    super::shorten(boot, image);
    true
}

/// A boot with no more tests than these goes to one host, as each part of it
/// would start a machine of its own.
const FEW: usize = 30;

/// Whether the tests of `boot` go to several hosts.
fn is_divided(boot: &Boot) -> bool {
    let has_card = |image: Image| image.card().is_some();
    boot.expected.len() > FEW
        // The tests of a card need the address that the first of them gets.
        && matches!(boot.kind, BootKind::Image(image) if !has_card(image))
        && boot.variant.alone.is_none()
        && !boot.scripts.iter().any(|script| script.is_alone())
        // Only the guest knows its tests.
        && !boot.reports_unknown()
}

/// A check of what all tests of a boot leave.
fn is_check(image: Image, name: &str) -> bool {
    image.host_checks().contains(&name)
        && (name.ends_with("::fsck") || matches!(name, SHUTDOWN_TEST | CONSOLE_TEST))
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
            "disk" | "cairn" | "scsi" | "sata" | "nvme" | "usb",
            "written" | "write_data" | "write_sync" | "write_tree" | "direct_io" | "full_disk"
            | "sync_scope",
        )) => "disk::written",
        _ => name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::Flavor;
    use crate::platform::{Accel, Target};
    use crate::test::catalog::{self, Kernel, Suites};
    use crate::test::expect::Script;
    use crate::test::{narrow, select};

    #[test]
    fn shard_numbers_start_at_one() {
        for bad in ["0/2", "1/0", "3/2", "2", "1/2/3", "a/b"] {
            assert!(bad.parse::<Shard>().is_err());
        }
        assert!("1/1".parse::<Shard>().is_ok());
        assert!("2/2".parse::<Shard>().is_ok());
    }

    fn all_boots(scripts: &[Script]) -> Vec<Boot<'_>> {
        let machines = [(Target::X86_64, Accel::Kvm), (Target::Aarch64, Accel::Tcg)];
        let kernels = [Kernel::Linux, Kernel::Epitaph];
        let all = catalog::boots(&machines, &kernels, scripts, &Suites::load().unwrap());
        let mut boots = select(all, &[]);
        boots.iter_mut().for_each(|boot| narrow(boot, &[]));
        boots
    }

    /// What each boot does, by its name and the test.
    fn work(boots: &[Boot]) -> Vec<(String, String)> {
        let mut work = Vec::new();
        for boot in boots {
            let own = boot
                .known_names()
                .filter(|name| !boot.shared.contains(name));
            work.extend(own.map(|name| (boot.id(), name)));
        }
        work.sort();
        work
    }

    #[test]
    fn shards_cover_the_catalog_once_and_keep_prerequisites() {
        let scripts = catalog::scripts(Flavor::Debug).unwrap();
        let boots = all_boots(&scripts);
        for count in [4, 5, 14] {
            let mut actual = Vec::new();
            for index in 1..=count {
                let mut kept = boots.clone();
                Shard { index, count }.keep(&mut kept);
                for boot in &kept {
                    let has = |name: &str| boot.expected.iter().any(|n| n == name);
                    for [host, guest] in PAIRS {
                        assert_eq!(has(host), has(guest));
                    }
                    assert_eq!(has("disk::metadata"), has("disk::write_meta"));
                    let BootKind::Image(image) = boot.kind else {
                        continue;
                    };
                    let [written, writer] =
                        ["written", "write_data"].map(|test| format!("{}::{test}", image.as_str()));
                    if image.host_checks().contains(&&*written) {
                        assert_eq!(has(&written), has(&writer), "{}", boot.id());
                    }
                    if boot.variant.alone.is_some() {
                        continue;
                    }
                    if image.card().is_some() {
                        assert!(has(&format!("{}::dhcp", image.as_str())));
                    }
                    let all = boots.iter().find(|all| all.id() == boot.id()).unwrap();
                    if boot.only.is_empty() {
                        assert_eq!(boot.expected, all.expected);
                    } else if image == Image::User {
                        assert_eq!(boot.only, ["user"]);
                    } else if is_divided(boot) {
                        assert_eq!(boot.only, boot.expected);
                    }
                    if boot.kernel == Kernel::Linux {
                        assert!(boot.only.join(",").len() < 1600, "{}", boot.id());
                    }
                }
                actual.extend(work(&kept));
            }
            actual.sort();
            assert_eq!(actual, work(&boots), "{count} shards");
        }
    }

    #[test]
    fn the_user_boots_of_a_shard_have_the_same_tests() {
        let scripts = catalog::scripts(Flavor::Debug).unwrap();
        for index in 1..=5 {
            let mut boots = all_boots(&scripts);
            Shard { index, count: 5 }.keep(&mut boots);
            for target in [Target::X86_64, Target::Aarch64] {
                let is_user = |boot: &&Boot| {
                    boot.kind == BootKind::Image(Image::User)
                        && boot.variant.alone.is_none()
                        && !boot.scripts.iter().any(|script| script.is_alone())
                        && boot.target == target
                };
                let mut user = boots.iter().filter(is_user);
                let Some(first) = user.next() else { continue };
                assert!(user.all(|boot| boot.expected == first.expected));
            }
        }
    }

    #[test]
    fn a_boot_with_more_names_than_linux_takes_runs_its_image() {
        let scripts = catalog::scripts(Flavor::Debug).unwrap();
        let mut boots = all_boots(&scripts);
        boots.retain(|boot| boot.id() == "linux-x86_64-smp4-boot-user");
        let named: Vec<String> = boots[0].expected.iter().take(250).cloned().collect();
        narrow(&mut boots[0], &named);
        assert_eq!(boots[0].only, ["user"]);
        assert_eq!(boots[0].expected, named);
        Shard { index: 1, count: 2 }.keep(&mut boots);
        assert_eq!(boots[0].only, ["user"]);
        assert!(boots[0].expected.len() < 250);
    }
}
