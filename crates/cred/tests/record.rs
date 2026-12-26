//! User namespaces that go through a record are the same to whoever is in them.

use abi::Errno;
use cred::{
    record::{Arrived, Leaving},
    Capability, Cred, IdKind, NsKind, UserNs,
};
use handover::parts::UserNamespace;

/// `xorshift64`.
struct Rng(u64);

impl Rng {
    fn below(&mut self, end: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % end
    }
}

/// The credentials of the first members of `count` user namespaces, each in one
/// of the others or in the initial one, with maps or without.
fn nested(rng: &mut Rng, count: u64) -> Vec<Cred> {
    let root = Cred::root();
    let mut all: Vec<Cred> = Vec::new();
    for inode in 1..=count {
        let count = all.len() as u64;
        // Half of them go into the last one, so that some are deep.
        let place = [count.saturating_sub(1), rng.below(count + 1)][rng.below(2) as usize];
        let mut maker = all.get(place as usize).unwrap_or(&root).clone();
        // Whoever has every capability in there writes the maps.
        let around = Cred {
            user_ns: maker.user_ns.clone(),
            ..root.clone()
        };
        // Somebody that the namespace knows, or it makes none.
        for _ in 0..8 {
            let [uid, gid] = [IdKind::User, IdKind::Group]
                .map(|kind| maker.user_ns.global(kind, rng.below(40) as u32));
            if let (Some(uid), Some(gid)) = (uid, gid) {
                (maker.uid, maker.euid, maker.gid, maker.egid) = (uid, uid, gid, gid);
                break;
            }
        }
        if rng.below(3) == 0 {
            maker.effective = cred::CapSet::EMPTY;
        }
        let Ok(made) = maker.enter_new_user_ns(1000 + inode) else {
            continue;
        };
        let ns = &made.user_ns;
        if rng.below(4) == 0 {
            ns.set_allows_setgroups(false).unwrap();
        }
        for kind in [IdKind::User, IdKind::Group] {
            // One in eight stays without a map.
            let tries = [8, 0][usize::from(rng.below(8) == 0)];
            for _ in 0..tries {
                let mut text = format!("{} {} {}\n", rng.below(5), rng.below(9), 9 + rng.below(30));
                if rng.below(3) == 0 {
                    text += &format!("100 {} {}\n", 40 + rng.below(99), 1 + rng.below(50));
                }
                // Ids that the one around it does not have make it fail.
                if ns.set_map(kind, text.as_bytes(), &around, &around).is_ok() {
                    break;
                }
            }
        }
        for kind in NsKind::ALL {
            if rng.below(3) == 0 {
                ns.set_limit(kind, rng.below(1000) as u32 + 100);
            }
        }
        all.push(made);
    }
    all
}

fn leave(all: &[Cred]) -> (Leaving, Vec<UserNamespace>) {
    let mut leaving = Leaving::default();
    for cred in all {
        leaving.number_of(&cred.user_ns).unwrap();
    }
    let record = leaving.record().unwrap();
    (leaving, record)
}

/// All that programs find out about `ns` with the ids in question.
fn seen(ns: &UserNs, others: &[Cred]) -> String {
    let mut seen = format!(
        "{} in {:?}, of {} {}, {} {}",
        ns.inode(),
        ns.parent().map(UserNs::inode),
        ns.owner(),
        ns.group(),
        ns.allows_setgroups(),
        ns.is_mapped(),
    );
    for kind in [IdKind::User, IdKind::Group] {
        for id in [0, 1, 7, 29, 30, 34, 100, 149, 500, 549, u32::MAX] {
            seen += &format!(" {:?}/{:?}", ns.global(kind, id), ns.local(kind, id));
        }
        for reader in others.iter().map(|cred| &cred.user_ns).chain([ns]) {
            seen += &format!(" {:?}", ns.shown_map(kind, reader));
        }
    }
    seen += &format!(" {:?}", NsKind::ALL.map(|kind| ns.limit(kind)));
    for cred in others {
        seen += &format!(
            " {} {}",
            cred.capable_in(ns, Capability::SysAdmin),
            ns.is_within(&cred.user_ns),
        );
    }
    seen
}

#[test]
fn all_is_as_it_was() {
    let mut deepest = 0;
    for seed in 1..=30 {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15u64.wrapping_mul(seed));
        let old = nested(&mut rng, 60);
        let (mut leaving, record) = leave(&old);
        let arrived = Arrived::of(&record).unwrap();
        let new: Vec<Cred> = old
            .iter()
            .map(|cred| Cred {
                user_ns: arrived
                    .get(leaving.number_of(&cred.user_ns).unwrap())
                    .unwrap(),
                ..cred.clone()
            })
            .collect();
        for (one, other) in old.iter().zip(&new) {
            assert_ne!(one.user_ns, other.user_ns);
            assert_eq!(seen(&one.user_ns, &old), seen(&other.user_ns, &new));
            let around = std::iter::successors(Some(&one.user_ns), |ns| ns.parent());
            deepest = deepest.max(around.count());
        }
        assert_eq!(leave(&new).1, record);
    }
    assert!(deepest > 5, "{deepest} deep at most");
}

/// Those around the one that somebody is in are there as well, each once.
#[test]
fn all_around_one_go_with_it() {
    let mut inner = Cred::root();
    for inode in 11..=15 {
        let root = inner;
        inner = root.enter_new_user_ns(inode).unwrap();
        for kind in [IdKind::User, IdKind::Group] {
            inner
                .user_ns
                .set_map(kind, b"0 0 10\n", &root, &root)
                .unwrap();
        }
    }
    let (mut leaving, record) = leave(&[inner.clone(), Cred::root(), inner.clone()]);
    let numbers: Vec<_> = record
        .iter()
        .map(|own| (own.number, own.parent, own.inode))
        .collect();
    assert_eq!(
        numbers,
        [(1, 0, 11), (2, 1, 12), (3, 2, 13), (4, 3, 14), (5, 4, 15)]
    );
    assert_eq!(leaving.number_of(&UserNs::INITIAL), Ok(0));
    let later = inner.enter_new_user_ns(16).unwrap();
    assert_eq!(leaving.number_of(&later.user_ns), Ok(6));
    assert_eq!(leaving.number_of(&inner.user_ns), Ok(5));
    let arrived = Arrived::of(&record).unwrap();
    assert!(arrived.get(0).unwrap().is_initial());
    assert!(arrived.get(6).is_err());
}

/// A limit that came later takes away no namespace. It counts again, and gives
/// back what it had.
#[test]
fn a_lower_limit_takes_none_away() {
    const SOMEBODY: u32 = 7007;
    let mut maker = Cred::user(SOMEBODY, SOMEBODY)
        .enter_new_user_ns(21)
        .unwrap();
    let root = Cred::root();
    let line = format!("{SOMEBODY} {SOMEBODY} 1\n");
    for kind in [IdKind::User, IdKind::Group] {
        let map = maker.user_ns.set_map(kind, line.as_bytes(), &root, &root);
        map.unwrap();
    }
    maker.user_ns.set_limit(NsKind::User, 2);
    let inner = [22, 23].map(|inode| maker.enter_new_user_ns(inode).unwrap());
    maker.user_ns.set_limit(NsKind::User, 1);
    let (_, record) = leave(&inner);
    drop(inner);
    let arrived = Arrived::of(&record).unwrap();
    maker.user_ns = arrived.get(1).unwrap();
    let inner = [2, 3].map(|number| arrived.get(number).unwrap());
    drop(arrived);
    let more = |inode| maker.enter_new_user_ns(inode).map(drop);
    assert_eq!(more(24), Err(Errno::ENOSPC));
    let [one, other] = inner;
    drop(one);
    assert_eq!(more(24), Err(Errno::ENOSPC));
    drop(other);
    assert_eq!(more(24), Ok(()));
}
