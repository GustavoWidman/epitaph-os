//! What the order finds, against a search through all things.

use std::collections::BTreeMap;

use places::{At, Placed, Places};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Thing {
    path: String,
    id: usize,
}

impl Placed for Thing {
    fn path(&self) -> &str {
        &self.path
    }
}

fn of(paths: &[&str]) -> Places<Thing> {
    let mut places = Places::default();
    for (id, path) in paths.iter().enumerate() {
        places.push(Thing {
            path: path.to_string(),
            id,
        });
    }
    places
}

/// Names that sort on both sides of a slash, and that begin with each other.
const NAMES: &[&str] = &["a", "a-", "a0", "a!b", "ab", "b", "é"];

struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }

    fn path(&mut self) -> String {
        let names = 1 + self.below(4);
        let names: Vec<_> = (0..names).map(|_| NAMES[self.below(NAMES.len())]).collect();
        names.join("/")
    }
}

fn searched<'a>(things: &'a [Thing], path: &str) -> At<'a, Thing> {
    let below = format!("{path}/");
    match things.iter().find(|thing| thing.path == path) {
        Some(thing) => At::Thing(thing),
        None if things.iter().any(|thing| thing.path.starts_with(&below)) => At::Way,
        None => At::Nothing,
    }
}

fn listed<'a>(things: &'a [Thing], at: &str) -> BTreeMap<&'a str, Option<&'a Thing>> {
    let directory = if at.is_empty() {
        String::new()
    } else {
        format!("{at}/")
    };
    let mut names = BTreeMap::new();
    for thing in things {
        let Some(rest) = thing.path.strip_prefix(&directory) else {
            continue;
        };
        let (name, is_there) = match rest.split_once('/') {
            Some((name, _)) => (name, false),
            None => (rest, true),
        };
        let entry = names.entry(name).or_insert(None);
        if is_there && entry.is_none() {
            *entry = Some(thing);
        }
    }
    names
}

#[test]
fn finds_what_a_plain_search_does() {
    for seed in 1..=300 {
        let mut random = Random(0x9e37_79b9_7f4a_7c15_u64.wrapping_mul(seed));
        let mut plain: Vec<Thing> = Vec::new();
        let mut places = Places::default();
        for id in 0..60 {
            if random.below(4) == 0 && !plain.is_empty() {
                let gone = plain[random.below(plain.len())].id;
                plain.retain(|thing| thing.id != gone);
                places.retain(|thing: &Thing| thing.id != gone);
            } else {
                let path = random.path();
                plain.push(Thing {
                    path: path.clone(),
                    id,
                });
                places.push(Thing { path, id });
            }
            assert_eq!(places[..], plain[..], "seed {seed}");
            for _ in 0..8 {
                let path = random.path();
                assert_eq!(
                    places.at(&path),
                    searched(&plain, &path),
                    "{path} {plain:?}"
                );
                let at = if random.below(4) == 0 { "" } else { &path };
                let list: Vec<_> = places.list(at).collect();
                let wanted = listed(&plain, at);
                assert_eq!(list.len(), wanted.len(), "{at} {plain:?}");
                assert_eq!(BTreeMap::from_iter(list), wanted, "{at} {plain:?}");
            }
        }
    }
}

#[test]
fn a_directory_ends_where_a_longer_name_begins() {
    let places = of(&["a-b", "a/b/c", "a0"]);
    assert_eq!(places.at("a"), At::Way);
    assert_eq!(places.at("a/b"), At::Way);
    assert_eq!(places.at("a/"), At::Nothing);
    assert_eq!(places.at("b"), At::Nothing);
    let names: Vec<_> = places.list("").map(|(name, _)| name).collect();
    assert_eq!(names, ["a", "a-b", "a0"]);
}

#[test]
fn the_first_of_two_at_one_path_is_found_until_it_goes() {
    let mut places = of(&["a/b", "a/b"]);
    assert!(matches!(places.at("a/b"), At::Thing(thing) if thing.id == 0));
    assert_eq!(places.list("a").count(), 1);
    places.retain(|thing| thing.id != 0);
    assert!(matches!(places.at("a/b"), At::Thing(thing) if thing.id == 1));
    places.retain(|thing| thing.id != 1);
    assert_eq!(places.at("a/b"), At::Nothing);
}
