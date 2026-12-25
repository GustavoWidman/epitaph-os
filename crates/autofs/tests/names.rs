use abi::Errno;
use autofs::names::{Named, Names, Node};

const ROOT: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq)]
struct File(u64, bool);

impl Node for File {
    fn number(&self) -> u64 {
        self.0
    }

    fn is_directory(&self) -> bool {
        self.1
    }
}

const LINK: File = File(9, false);

fn directory(number: u64) -> File {
    File(number, true)
}

/// `a` with `b` in it, and `link`.
fn some() -> Names<File> {
    let mut names = Names::new(ROOT);
    names.add(ROOT, b"a", directory(2)).unwrap();
    names.add(2, b"b", directory(3)).unwrap();
    names.add(ROOT, b"link", LINK).unwrap();
    names
}

fn listed(names: &Names<File>, from: u64, most: usize) -> Vec<(u64, String)> {
    let text = |name: Vec<u8>| String::from_utf8(name).unwrap();
    let entries = names.list(ROOT, from, most).into_iter();
    entries.map(|(next, name, _)| (next, text(name))).collect()
}

#[test]
fn names_are_found_where_they_were_made() {
    let mut names = some();
    assert_eq!(names.find(ROOT, b"a"), Some(&directory(2)));
    assert_eq!(names.find(2, b"b"), Some(&directory(3)));
    assert_eq!(names.find(ROOT, b"b"), None);
    assert_eq!(names.find(9, b"a"), None, "a symlink has nothing in it");
    assert_eq!(names.add(ROOT, b"a", LINK), Err(Errno::EEXIST));
    assert_eq!(names.add(9, b"a", LINK), Err(Errno::ENOENT));
    assert_eq!(
        (names.directories_in(ROOT), names.directories_in(2)),
        (1, 1)
    );
}

#[test]
fn only_what_is_empty_goes() {
    let mut names = some();
    assert!(!names.is_empty(2) && names.is_empty(3));
    assert_eq!(names.remove(ROOT, b"a", true), Err(Errno::ENOTEMPTY));
    assert_eq!(names.remove(ROOT, b"a", false), Err(Errno::EISDIR));
    assert_eq!(names.remove(ROOT, b"link", true), Err(Errno::ENOTDIR));
    assert_eq!(names.remove(ROOT, b"c", true), Err(Errno::ENOENT));
    assert_eq!(names.remove(2, b"b", true), Ok(directory(3)));
    assert_eq!(names.remove(ROOT, b"a", true), Ok(directory(2)));
    assert_eq!(names.remove(ROOT, b"link", false), Ok(LINK));
    assert!(names.is_empty(ROOT));
    // Whoever is still in there makes nothing.
    assert_eq!(names.add(2, b"b", directory(4)), Err(Errno::ENOENT));
}

#[test]
fn a_listing_goes_on_whatever_comes_and_goes() {
    let mut names = some();
    let first = listed(&names, 0, 1);
    assert_eq!(first, [(1, "a".into())]);
    names.remove(2, b"b", true).unwrap();
    names.remove(ROOT, b"a", true).unwrap();
    names.add(ROOT, b"a", directory(5)).unwrap();
    assert_eq!(listed(&names, 1, 9), [(2, "link".into()), (3, "a".into())]);
    assert_eq!(listed(&names, 3, 9), []);
}

#[test]
fn a_path_leads_through_directories() {
    let names = some();
    assert_eq!(names.find_at(ROOT, b"a"), Some(&directory(2)));
    assert_eq!(names.find_at(ROOT, b"a/b"), Some(&directory(3)));
    for path in ["", "b", "a/", "a/b/c", "link/b"] {
        assert_eq!(names.find_at(ROOT, path.as_bytes()), None, "{path}");
    }
}

/// Another kernel has them where they were, and no place is used twice there.
#[test]
fn names_go_on_where_they_were() {
    let mut names = some();
    names.add(2, b"c", directory(4)).unwrap();
    names.remove(2, b"c", true).unwrap();
    let mut again = Names::arrived(ROOT, names.next_place(ROOT));
    let mut last = None;
    while let Some(named) = names.after(last) {
        last = Some((named.directory, named.place));
        let next = names.next_place(named.node.number());
        again.put(named, next).unwrap();
    }
    let all = |names: &Names<File>| {
        let mut last = None;
        let mut all = Vec::new();
        while let Some(named) = names.after(last) {
            last = Some((named.directory, named.place));
            all.push((last, named.name.to_vec(), *named.node));
        }
        all
    };
    assert_eq!(all(&again), all(&names));
    assert_eq!(listed(&again, 0, 9), listed(&names, 0, 9));
    assert_eq!(again.directories_in(ROOT), 1);
    for directory in [ROOT, 2, 3] {
        assert_eq!(again.next_place(directory), names.next_place(directory));
    }
    assert_eq!(names.next_place(2), 2, "after the one that is gone");
    let new = |directory, place, name| Named {
        directory,
        place,
        name,
        node: &LINK,
    };
    assert_eq!(again.put(new(ROOT, 0, b"new"), 0), Err(Errno::EEXIST));
    assert_eq!(again.put(new(ROOT, 2, b"a"), 0), Err(Errno::EEXIST));
    assert_eq!(again.put(new(LINK.0, 0, b"new"), 0), Err(Errno::ENOENT));
    assert_eq!(again.next_place(ROOT), names.next_place(ROOT));
}
