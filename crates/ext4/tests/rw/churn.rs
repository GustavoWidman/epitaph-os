//! Random operation sequences, checked against the model as they go.

use ext4::{NodeKind, Rename};

use super::{Node, Rig};

/// A small deterministic generator.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    pub fn pick<T: Clone>(&mut self, items: &[T]) -> Option<T> {
        (!items.is_empty()).then(|| items[self.below(items.len() as u64) as usize].clone())
    }
}

/// Every directory of the model, and every non-directory entry as
/// `(dir, name, ino)`.
/// An entry: its directory, name and inode.
pub type Entry = (u32, Vec<u8>, u32);

pub fn survey(rig: &Rig) -> (Vec<u32>, Vec<Entry>, Vec<Entry>) {
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut subdirs = Vec::new();
    for (&ino, node) in &rig.model.nodes {
        if let Node::Dir(entries) = node {
            dirs.push(ino);
            for (name, &child) in entries {
                if name == b"lost+found" {
                    continue;
                }
                match rig.model.nodes[&child] {
                    Node::Dir(_) => subdirs.push((ino, name.clone(), child)),
                    _ => files.push((ino, name.clone(), child)),
                }
            }
        }
    }
    (dirs, files, subdirs)
}

/// Whether directory `inner` is `outer` or inside it.
fn inside(rig: &Rig, inner: u32, outer: u32) -> bool {
    let mut parent_of = std::collections::BTreeMap::new();
    for (&ino, node) in &rig.model.nodes {
        if let Node::Dir(entries) = node {
            for &child in entries.values() {
                if matches!(rig.model.nodes[&child], Node::Dir(_)) {
                    parent_of.insert(child, ino);
                }
            }
        }
    }
    let mut at = inner;
    loop {
        if at == outer {
            return true;
        }
        match parent_of.get(&at) {
            Some(&parent) if parent != at => at = parent,
            _ => return false,
        }
    }
}

/// Runs `steps` random operations on `rig`, committing now and then,
/// checking against the model as it goes.
pub fn churn(rig: &mut Rig, seed: u64, steps: usize, max_write: u64) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    for step in 0..steps {
        let (dirs, files, subdirs) = survey(rig);
        let name = format!("n{}", rng.below(if step % 3 == 0 { 40 } else { 400 })).into_bytes();
        match rng.below(14) {
            0..=2 => {
                let dir = rng.pick(&dirs).unwrap();
                let kind = match rng.below(10) {
                    0..=5 => NodeKind::Regular,
                    6 | 7 => NodeKind::Directory,
                    8 => NodeKind::Symlink(b"some/where"),
                    _ => NodeKind::Fifo,
                };
                let exists =
                    matches!(&rig.model.nodes[&dir], Node::Dir(e) if e.contains_key(&name));
                match rig.create(dir, &name, kind) {
                    Ok(_) => assert!(!exists),
                    Err(ext4::Error::Exists) => assert!(exists),
                    Err(e) => panic!("create: {e}"),
                }
            }
            3..=5 => {
                if let Some((_, _, ino)) = rng.pick(&files) {
                    if let Node::File(content) = &rig.model.nodes[&ino] {
                        let size = content.len() as u64;
                        let offset = if rng.below(2) == 0 {
                            size
                        } else {
                            rng.below(size + 4096)
                        };
                        let len = 1 + rng.below(max_write);
                        let data = super::pattern(rng.next() as u32, len as usize);
                        rig.write(ino, offset, &data).unwrap();
                    }
                }
            }
            6 => {
                if let Some((_, _, ino)) = rng.pick(&files) {
                    if let Node::File(content) = &rig.model.nodes[&ino] {
                        let size = rng.below(content.len() as u64 * 2 + 10_000);
                        rig.truncate(ino, size).unwrap();
                    }
                }
            }
            7 => {
                if let Some((dir, name, _)) = rng.pick(&files) {
                    rig.unlink(dir, &name).unwrap();
                }
            }
            8 => {
                if let Some((dir, name, _)) = rng.pick(&subdirs) {
                    let child = rig.model.nodes[&rig.model_lookup(dir, &name)].clone();
                    let empty = matches!(child, Node::Dir(e) if e.is_empty());
                    match rig.rmdir(dir, &name) {
                        Ok(()) => assert!(empty),
                        Err(ext4::Error::NotEmpty) => assert!(!empty),
                        Err(e) => panic!("rmdir: {e}"),
                    }
                }
            }
            9 => {
                if let Some((_, _, ino)) = rng.pick(&files) {
                    if matches!(rig.model.nodes[&ino], Node::File(_)) {
                        let dir = rng.pick(&dirs).unwrap();
                        let exists =
                            matches!(&rig.model.nodes[&dir], Node::Dir(e) if e.contains_key(&name));
                        match rig.link(dir, &name, ino) {
                            Ok(()) => assert!(!exists),
                            Err(ext4::Error::Exists) => assert!(exists),
                            Err(e) => panic!("link: {e}"),
                        }
                    }
                }
            }
            10..=12 => {
                let all: Vec<_> = files.iter().chain(subdirs.iter()).cloned().collect();
                if let Some((from, old, ino)) = rng.pick(&all) {
                    let to = rng.pick(&dirs).unwrap();
                    let is_dir = matches!(rig.model.nodes[&ino], Node::Dir(_));
                    if is_dir && inside(rig, to, ino) {
                        continue;
                    }
                    let target = rig.model_get(to, &name);
                    let mode = match rng.below(4) {
                        0 => Rename::Replace,
                        1 => Rename::NoReplace,
                        2 => Rename::Whiteout {
                            replace: true,
                            uid: 1,
                            gid: 2,
                        },
                        _ => Rename::Exchange,
                    };
                    if mode == Rename::Exchange {
                        if let Some(target) = target {
                            let target_dir = matches!(rig.model.nodes[&target], Node::Dir(_));
                            if target_dir && inside(rig, from, target) {
                                continue;
                            }
                        }
                    }
                    let expect = expected_rename(rig, ino, target, mode);
                    let got = rig.rename(from, &old, to, &name, mode);
                    match (got, expect) {
                        (Ok(()), None) => {}
                        (Err(e), Some(want)) => assert_eq!(e, want),
                        (got, want) => panic!("rename {from}/{old:?} -> {to}/{name:?} {mode:?}: {got:?}, want {want:?}"),
                    }
                }
            }
            _ => rig.commit(),
        }
        rig.maybe_commit();
        if step % 97 == 0 {
            rig.check_live();
        }
    }
}

/// Runs `steps` random moves of a few directories on `rig`, checks each
/// outcome against the model, and returns how many were refused for a
/// directory that would lie below itself.
pub fn churn_dirs(rig: &mut Rig, seed: u64, steps: usize) -> usize {
    const DIRS: usize = 12;
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut refused = 0;
    for step in 0..steps {
        let (dirs, _, subdirs) = survey(rig);
        let to = rng.pick(&dirs).unwrap();
        // No other entry has it.
        let name = format!("d{step}").into_bytes();
        if subdirs.len() < DIRS {
            rig.create(to, &name, NodeKind::Directory).unwrap();
            continue;
        }
        let (from, old, moved) = rng.pick(&subdirs).unwrap();
        let below = match rng.below(8) {
            0 => {
                let empty = matches!(&rig.model.nodes[&moved], Node::Dir(e) if e.is_empty());
                if empty {
                    rig.rmdir(from, &old).unwrap();
                    // Its inode can go to another now.
                    rig.commit();
                }
                continue;
            }
            1..=3 => {
                let (to, name, other) = rng.pick(&subdirs).unwrap();
                let below = moved != other && (inside(rig, to, moved) || inside(rig, from, other));
                let got = rig.rename(from, &old, to, &name, Rename::Exchange);
                (below, got)
            }
            _ => {
                let below = inside(rig, to, moved);
                (below, rig.rename(from, &old, to, &name, Rename::Replace))
            }
        };
        match below {
            (true, Err(ext4::Error::Invalid)) => refused += 1,
            (false, Ok(())) => {}
            (below, got) => panic!("step {step}: {got:?}, below itself: {below}"),
        }
    }
    refused
}

/// What rename should fail with, or `None` for success.
fn expected_rename(
    rig: &Rig,
    moved: u32,
    target: Option<u32>,
    mode: Rename,
) -> Option<ext4::Error> {
    let is_dir = |ino: u32| matches!(rig.model.nodes[&ino], Node::Dir(_));
    match (mode, target) {
        (_, Some(t)) if t == moved => (mode == Rename::NoReplace).then_some(ext4::Error::Exists),
        (Rename::NoReplace, Some(_)) => Some(ext4::Error::Exists),
        (Rename::Exchange, None) => Some(ext4::Error::NotFound),
        (Rename::Exchange, Some(_)) | (_, None) => None,
        (Rename::Replace | Rename::Whiteout { .. }, Some(t)) => match (is_dir(moved), is_dir(t)) {
            (true, false) => Some(ext4::Error::NotDir),
            (false, true) => Some(ext4::Error::IsDir),
            (true, true) if !matches!(&rig.model.nodes[&t], Node::Dir(e) if e.is_empty()) => {
                Some(ext4::Error::NotEmpty)
            }
            _ => None,
        },
    }
}
