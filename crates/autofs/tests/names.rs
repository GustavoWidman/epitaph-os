use abi::Errno;
use autofs::names::{Names, Node};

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
