//! The users that exist only while a service with `DynamicUser=` runs.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::Hasher;

use siphasher::sip::SipHasher24;

use crate::name::Name;

/// The range systemd takes their numbers from.
const RANGE: std::ops::RangeInclusive<u32> = 61184..=65519;

/// The longest name that a login record has room for.
const NAME_MAX: usize = 31;

/// The name of the user of `unit` if `User=` gives none: that of the unit
/// without its instance and type, or a hash of it if no user may have that.
pub fn user_name(unit: &Name) -> String {
    let prefix = unit.prefix();
    let starts = |first: char| first.is_ascii_alphabetic() || first == '_';
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
    if prefix.starts_with(starts) && prefix.bytes().all(allowed) && prefix.len() <= NAME_MAX {
        return prefix.to_string();
    }
    // The key of systemd's user_from_unit_name, for the same names.
    let mut hash = SipHasher24::new_with_key(&[
        0x58, 0x1a, 0xaf, 0xe6, 0x28, 0x58, 0x4e, 0x96, 0xb4, 0x4e, 0xf5, 0x3b, 0x8c, 0x92, 0x07,
        0xec,
    ]);
    hash.write(prefix.as_bytes());
    format!("_du{:016x}", hash.finish())
}

/// systemd's key for the hash that leads from a name to a number.
const KEY: [u8; 16] = [
    0x37, 0x53, 0x7e, 0x31, 0xcf, 0xce, 0x48, 0xf5, 0x8a, 0xbb, 0x39, 0x57, 0x8d, 0xd9, 0xec, 0x59,
];

/// Those there are, by name.
#[derive(Default)]
pub struct DynamicUsers(BTreeMap<String, User>);

struct User {
    id: u32,
    /// The units that run as this user.
    units: BTreeSet<Name>,
}

impl DynamicUsers {
    /// The number of the user `name`, and of its group, for as long as `unit`
    /// runs. The units that run at once under one name share it.
    ///
    /// A new one is chosen as systemd chooses it, so that either of them finds
    /// what the other left: the first of `owners`, those who own directories
    /// the unit has from before, else the one the name leads to. Neither may
    /// belong to another dynamic user or to whoever `is_taken` knows of.
    pub fn take(
        &mut self,
        name: &str,
        unit: &Name,
        owners: impl IntoIterator<Item = u32>,
        is_taken: impl Fn(u32) -> bool,
    ) -> Option<u32> {
        if let Some(user) = self.0.get_mut(name) {
            user.units.insert(unit.clone());
            return Some(user.id);
        }
        let own: BTreeSet<u32> = self.0.values().map(|user| user.id).collect();
        let is_free = |id: &u32| RANGE.contains(id) && !own.contains(id) && !is_taken(*id);
        let id = owners.into_iter().find(is_free).or_else(|| {
            let mut hash = SipHasher24::new_with_key(&KEY);
            hash.write(name.as_bytes());
            let count = RANGE.end() - RANGE.start() + 1;
            let first = hash.finish() as u32 % count;
            (0..count)
                .map(|step| RANGE.start() + (first + step) % count)
                .find(is_free)
        })?;
        let units = [unit.clone()].into();
        self.0.insert(name.to_string(), User { id, units });
        Some(id)
    }

    /// Every user there is, with its number.
    pub fn iter(&self) -> impl Iterator<Item = (&str, u32)> {
        self.0.iter().map(|(name, user)| (name.as_str(), user.id))
    }

    /// The number of the user `name`, if it is there.
    pub fn id(&self, name: &str) -> Option<u32> {
        self.0.get(name).map(|user| user.id)
    }

    /// The user with the number `id`, if it is there.
    pub fn name(&self, id: u32) -> Option<&str> {
        self.iter().find(|user| user.1 == id).map(|user| user.0)
    }

    /// `unit` runs no more.
    pub fn release(&mut self, unit: &Name) {
        self.0.retain(|_, user| {
            user.units.remove(unit);
            !user.units.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOBODY: fn(u32) -> bool = |_| false;

    #[test]
    fn a_user_is_named_after_its_unit() {
        let name = |unit: &str| user_name(&Name::new(unit));
        assert_eq!(name("web.service"), "web");
        assert_eq!(name("web-1@a.service"), "web-1");
        assert_eq!(name("_x.socket"), "_x");
        let longest = "a".repeat(NAME_MAX);
        assert_eq!(name(&format!("{longest}.service")), longest);
        for unit in ["a.b.service", "1a.service", "-a.service", "a\\x20b.service"] {
            let hashed = name(unit);
            let digits = hashed.strip_prefix("_du").unwrap();
            assert!(digits.len() == 16 && hashed != name("other.name.service"));
        }
        assert!(name(&format!("a{longest}.service")).starts_with("_du"));
    }

    #[test]
    fn a_name_leads_to_the_number_it_leads_to_in_systemd() {
        let unit = Name::new("a.service");
        for (name, id) in [("named", 61875), ("_du8bdd31cd22acd0ae", 62617)] {
            let mut users = DynamicUsers::default();
            assert_eq!(users.take(name, &unit, [], NOBODY), Some(id), "{name}");
        }
    }

    #[test]
    fn the_owner_of_what_a_unit_has_is_its_user_if_it_can_be() {
        let [a, b] = ["a.service", "b.service"].map(Name::new);
        let mut users = DynamicUsers::default();
        // Root and a static user's number are not for a dynamic one.
        let owners = [0, 1000, 62000, 62001];
        assert_eq!(users.take("a", &a, owners, |id| id == 62000), Some(62001));
        // Another dynamic user has it.
        assert_eq!(users.take("named", &b, [62001], NOBODY), Some(61875));
    }

    #[test]
    fn two_users_never_have_one_number() {
        // More than enough for names whose hashes are the same.
        let mut users = DynamicUsers::default();
        let mut seen = BTreeSet::new();
        for number in 0..2000 {
            let unit = Name::new(&format!("a{number}.service"));
            let id = users
                .take(&format!("a{number}"), &unit, [], NOBODY)
                .unwrap();
            assert!(RANGE.contains(&id) && seen.insert(id), "{id} again");
        }
    }

    #[test]
    fn a_user_keeps_its_number_until_its_last_unit_ends() {
        let [a, b, c] = ["a.service", "b.service", "c.service"].map(Name::new);
        let mut users = DynamicUsers::default();
        let id = users.take("shared", &a, [], NOBODY).unwrap();
        // Whoever it is that has the number now is this user.
        assert_eq!(users.take("shared", &a, [], |_| true), Some(id));
        assert_eq!(users.take("shared", &b, [], |_| true), Some(id));
        users.release(&a);
        assert_eq!(users.take("shared", &c, [], |_| true), Some(id));
        users.release(&b);
        users.release(&c);
        assert!(users.0.is_empty());
        assert_eq!(users.take("shared", &a, [], NOBODY), Some(id));
        users.release(&a);
        let other = users.take("shared", &a, [], |taken| taken == id).unwrap();
        assert_ne!(other, id);
    }

    #[test]
    fn there_is_no_user_without_a_free_number() {
        let unit = Name::new("a.service");
        assert_eq!(DynamicUsers::default().take("a", &unit, [], |_| true), None);
    }
}
