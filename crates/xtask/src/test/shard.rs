//! Divide a narrowed suite by how long its tests take, before building its
//! images.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;
use std::time::Duration;

use super::catalog::{Boot, BootKind, Image, CONSOLE_TEST, SHUTDOWN_TEST};
use super::seconds::Seconds;
use super::{net, PAIRS};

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

/// Machines at once if nobody says how many: one for each CPU of a runner of
/// GitHub, so that all hosts come to the same shards.
const MACHINES: usize = 4;

/// Tests that stay together, and how long they take in each boot of a family.
type Part = (String, Vec<Duration>);

/// Which shard has a part of a boot, by its place in the list of all.
type Owners = HashMap<(usize, String), u32>;

impl Shard {
    /// Keep the tests of this shard and the work they need. A shard runs
    /// `jobs` machines at once, if it was told how many.
    ///
    /// No boot is divided more than the time of a shard asks for, as each part
    /// starts a machine of its own.
    pub(super) fn keep(self, boots: &mut Vec<Boot>, jobs: Option<usize>) {
        if self.count == 1 {
            return;
        }
        let jobs = jobs.unwrap_or(MACHINES).max(1);
        let owners = divide(boots, &Seconds::load(), self.count, jobs);
        let mut places = 0..;
        boots.retain_mut(|boot| {
            let place = places.next().unwrap_or_default();
            keep_of(boot, |name| {
                let part = (place, group(name).to_string());
                owners.get(&part) == Some(&self.index)
            })
        });
    }
}

/// Keep the tests of `boot` that `owns` names, or say that there are none. The
/// shard with the first test counts the boot and its end-of-boot checks.
fn keep_of(boot: &mut Boot, owns: impl Fn(&str) -> bool) -> bool {
    let image = match boot.kind {
        BootKind::Image(image) if is_divided(boot) => image,
        _ => return owns(&whole_name(boot)),
    };
    let checks = |name: &str| is_check(image, name);
    let first = boot
        .expected
        .iter()
        .find(|n| !checks(n))
        .or_else(|| boot.scripts.first().map(|s| &s.name));
    let Some(first) = first else {
        return owns(&boot.name());
    };
    let scripts = boot.scripts.iter().map(|script| &script.name);
    let mut tests = boot.expected.iter().filter(|n| !checks(n)).chain(scripts);
    if tests.all(|name| owns(name)) {
        // Nothing to name. Linux cuts its command line at 2048 bytes, and all
        // names of a suite can take more.
        return true;
    }
    let counts_boot = owns(first);
    let lease = image
        .card()
        .map(|_| format!("{}::{}", image.as_str(), net::FIRST_TEST));
    boot.scripts.retain(|s| owns(&s.name));
    let mut work = !boot.scripts.is_empty();
    boot.expected.retain(|name| {
        if checks(name) {
            if !counts_boot {
                boot.shared.push(name.clone());
            }
        } else if owns(name) {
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

/// Whether the tests of `boot` may run in several machines.
fn is_divided(boot: &Boot) -> bool {
    matches!(boot.kind, BootKind::Image(_))
        && boot.variant.alone.is_none()
        && !boot.scripts.iter().any(|script| script.is_alone())
        // Only the guest knows its tests.
        && !boot.reports_unknown()
}

/// What the one part of a boot that is not divided is called.
fn whole_name(boot: &Boot) -> String {
    let script = boot.scripts.iter().find(|script| script.is_alone());
    script.map_or_else(|| boot.name(), |script| script.name.clone())
}

/// A check of what all tests of a boot leave.
fn is_check(image: Image, name: &str) -> bool {
    image.host_checks().contains(&name)
        && (name.ends_with("::fsck") || matches!(name, SHUTDOWN_TEST | CONSOLE_TEST))
}

/// The parts of the boots at `places`, which have the same tests.
fn parts(boots: &[Boot], places: &[usize], seconds: &Seconds) -> Vec<Part> {
    let mut parts: BTreeMap<String, Vec<Duration>> = BTreeMap::new();
    for (member, &place) in places.iter().enumerate() {
        let boot = &boots[place];
        let mut add = |name: &str, takes: Duration| {
            let part = parts
                .entry(name.to_string())
                .or_insert_with(|| vec![Duration::ZERO; places.len()]);
            part[member] += takes;
        };
        let image = match boot.kind {
            BootKind::Image(image) if is_divided(boot) => image,
            _ => {
                add(&whole_name(boot), seconds.of(boot));
                continue;
            }
        };
        let mut names: Vec<String> = boot.known_names().skip(1).collect();
        names.retain(|name| !is_check(image, name));
        if names.is_empty() {
            names.push(boot.name());
        }
        for (name, takes) in names.iter().zip(seconds.each(boot, &names)) {
            add(group(name), takes);
        }
    }
    parts.into_iter().collect()
}

/// Gives every part of `boots` to one of `count` shards of `jobs` machines at
/// once, so that the longest one ends as early as it can: the largest first, to
/// where it ends the earliest, so that a shard with a long boot fills its other
/// machines as well. All shards come to the same answer.
fn divide(boots: &[Boot], seconds: &Seconds, count: u32, jobs: usize) -> Owners {
    // The user boots of a shard share an initramfs, which has all their tests.
    let mut families: Vec<Vec<usize>> = Vec::new();
    for (place, boot) in boots.iter().enumerate() {
        let is_user =
            |boot: &Boot| boot.kind == BootKind::Image(Image::User) && boot.variant.alone.is_none();
        let shares = |family: &&mut Vec<usize>| {
            let first = &boots[family[0]];
            is_user(first) && is_user(boot) && first.target == boot.target
        };
        match families.iter_mut().find(shares) {
            Some(family) => family.push(place),
            None => families.push(vec![place]),
        }
    }
    let families: Vec<(Vec<usize>, Vec<Part>)> = families
        .into_iter()
        .map(|places| {
            let parts = parts(boots, &places, seconds);
            (places, parts)
        })
        .collect();

    // What a boot takes of one machine and of a second one.
    let of_both = |place: usize, takes: Duration| match boots[place].halves() {
        2 => [takes, Duration::ZERO],
        _ if jobs == 1 => [takes, Duration::ZERO],
        _ => [takes, takes / 2],
    };
    let takes = || {
        let parts = families
            .iter()
            .flat_map(|(places, parts)| parts.iter().map(move |part| (places, &part.1)));
        parts.flat_map(|(places, takes)| places.iter().zip(takes))
    };
    let largest = takes().map(|(_, one)| *one).max().unwrap_or_default();
    let all = takes().flat_map(|(&place, one)| of_both(place, *one));
    let goal = (all.sum::<Duration>() / (jobs as u32 * count)).max(largest);

    // Tests that run one after another in a machine, by the family.
    let mut chains: Vec<(usize, Vec<Duration>, Vec<String>)> = Vec::new();
    for (family, (places, parts)) in families.iter().enumerate() {
        let member = |member: usize| parts.iter().map(|it| it.1[member]).sum::<Duration>();
        let longest = (0..places.len()).map(member).max().unwrap_or_default();
        let machines = match goal.as_millis() {
            0 => 1,
            goal => longest.as_millis().div_ceil(goal).clamp(1, count.into()),
        };
        let mut sorted: Vec<&Part> = parts.iter().collect();
        sorted.sort_by_key(|part| Reverse(part.1.iter().sum::<Duration>()));
        let mut parted = vec![(vec![Duration::ZERO; places.len()], Vec::new()); machines as usize];
        for (name, takes) in sorted {
            let least = parted
                .iter_mut()
                .min_by_key(|it| it.0.iter().sum::<Duration>());
            let (chain, names) = least.expect("a boot has a machine");
            for (all, one) in chain.iter_mut().zip(takes) {
                *all += *one;
            }
            names.push(name.clone());
        }
        chains.extend(
            parted
                .into_iter()
                .filter(|(_, names)| !names.is_empty())
                .map(|(chain, names)| (family, chain, names)),
        );
    }
    chains.sort_by_key(|(_, chain, _)| Reverse(chain.iter().max().copied()));

    let mut owners = Owners::new();
    let mut shards = vec![vec![Duration::ZERO; jobs]; count as usize];
    let mut has = vec![vec![false; families.len()]; count as usize];
    for (family, chain, names) in chains {
        // When the boots of the chain end, and what the machines have then.
        let after = |shard: usize| {
            let mut ends = shards[shard].clone();
            let mut end = Duration::ZERO;
            for (&place, &takes) in families[family].0.iter().zip(&chain) {
                ends.sort_unstable();
                // Others fill the time until there is room for both.
                for (own, takes) in ends.iter_mut().zip(of_both(place, takes)) {
                    *own += takes;
                    end = end.max(*own);
                }
            }
            (end, ends)
        };
        let free = (0..shards.len()).filter(|&shard| !has[shard][family]);
        let best = free.min_by_key(|&shard| {
            let (end, ends) = after(shard);
            (end, ends.iter().sum::<Duration>())
        });
        // A family is in no more machines than there are shards.
        let best = best.expect("every shard has the boot already");
        shards[best] = after(best).1;
        has[best][family] = true;
        for &place in &families[family].0 {
            for name in &names {
                owners.insert((place, name.clone()), best as u32 + 1);
            }
        }
    }
    owners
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
        for count in [2, 5, 14] {
            let mut actual = Vec::new();
            for index in 1..=count {
                let mut kept = boots.clone();
                Shard { index, count }.keep(&mut kept, None);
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
            Shard { index, count: 5 }.keep(&mut boots, None);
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
    fn a_boot_with_filters_of_its_own_runs_no_more_than_those() {
        let scripts = catalog::scripts(Flavor::Debug).unwrap();
        let mut found = 0;
        for index in 1..=3 {
            let mut boots = all_boots(&scripts);
            boots.retain(|boot| {
                boot.kind == BootKind::Image(Image::User) && boot.variant.alone.is_none()
            });
            let on_linux = |boot: &Boot| boot.kernel == Kernel::Linux;
            for boot in boots.iter_mut().filter(|boot| on_linux(boot)) {
                narrow(boot, &["user::rseq".into()]);
            }
            Shard { index, count: 3 }.keep(&mut boots, None);
            for boot in boots.iter().filter(|boot| on_linux(boot)) {
                assert_eq!(boot.only, ["user::rseq"]);
                found += 1;
            }
        }
        assert!(found > 0);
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
        Shard { index: 1, count: 2 }.keep(&mut boots, None);
        assert_eq!(boots[0].only, ["user"]);
        assert!(boots[0].expected.len() < 250);
    }

    #[test]
    fn shards_take_about_the_same_time() {
        let seconds = Seconds::load();
        let scripts = catalog::scripts(Flavor::Debug).unwrap();
        for (target, jobs) in [(Target::X86_64, 4), (Target::Aarch64, 3)] {
            let mut boots = all_boots(&scripts);
            boots.retain(|boot| boot.kernel == Kernel::Epitaph && boot.target == target);
            let owners = divide(&boots, &seconds, 6, jobs);
            let mut shards = [Duration::ZERO; 6];
            for (place, boot) in boots.iter().enumerate() {
                for (name, takes) in parts(&boots, &[place], &seconds) {
                    let of_all = takes[0] * boot.halves() as u32 / 2;
                    shards[owners[&(place, name)] as usize - 1] += of_all;
                }
            }
            let mean = shards.iter().sum::<Duration>() / 6;
            for takes in shards {
                assert!(takes < mean * 5 / 4, "{takes:?} of {shards:?}");
            }
        }
    }
}
