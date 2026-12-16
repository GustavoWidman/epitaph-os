use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{symlink, FileExt, MetadataExt};
use std::sync::Barrier;
use std::thread;

use cases::landlock::errno;
use cases::namespaces::{self, inside, mounts_of};
use cases::overlays::{
    attribute, expect, is_whiteout, mount, must, names, read, set_attribute, Layers,
};
use cases::raw::{at, call, text, Sys, ENODATA, ENOENT, ENOTEMPTY};

const NOTE: &str = "user.note";
const HERE: &str = concat!("/tmp/", env!("CARGO_BIN_NAME"));

struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as usize % end
    }
}

fn seed() -> u64 {
    if let Some(value) = option_env!("OVERLAY_SEED") {
        return must(value.parse(), "OVERLAY_SEED");
    }
    let mut bytes = [0; 8];
    let random = call(Sys::getrandom, [bytes.as_mut_ptr() as u64, 8, 0]);
    expect(random, Ok(8), "seed");
    u64::from_ne_bytes(bytes)
}

#[derive(PartialEq)]
enum Entry {
    Regular(usize),
    Link(String),
    Directory,
    Whiteout,
}

use Entry::*;

/// Names and open descriptors refer to the same data even after a rename.
struct Data {
    bytes: Vec<u8>,
    note: Option<u8>,
    upper: bool,
}

#[derive(Default)]
struct Tree {
    entries: BTreeMap<String, Entry>,
    lower: BTreeSet<String>,
    files: Vec<Data>,
    open: Vec<(File, usize)>,
}

/// Half of each layer's names also occur in the next one. The highest wins.
fn originals(lowers: u8) -> impl Iterator<Item = (u8, String, String)> {
    (1..=lowers).rev().flat_map(|layer| {
        let start = (layer - 1) * 3;
        (start..start + 6).map(move |n| (layer, n.to_string(), format!("layer {layer}, file {n}")))
    })
}

impl Tree {
    fn file(&mut self, name: String, bytes: Vec<u8>, note: Option<u8>, upper: bool) {
        self.entries.insert(name, Regular(self.files.len()));
        self.files.push(Data { bytes, note, upper });
    }

    fn populate(layers: &Layers, dir: &str, lowers: u8) -> Self {
        let mut tree = Self::default();
        for (layer, name, value) in originals(lowers) {
            let path = format!("low{layer}/{dir}/{name}");
            layers.put(&path, &value);
            must(set_attribute(&layers.at(&path), NOTE, &[layer]), &path);
            tree.lower.insert(name.clone());
            tree.file(name, value.into_bytes(), Some(layer), false);
        }
        layers.put(&format!("low1/{dir}/old/hidden"), "hidden");
        layers.put(&format!("low1/{dir}/gone"), "gone");
        tree.lower.insert("gone".into());
        tree.file("gone".into(), b"gone".to_vec(), None, false);
        tree
    }

    fn start(&mut self, root: &str) {
        self.keep_open(root, "gone");
        let old = format!("{root}/old");
        must(fs::remove_file(format!("{old}/hidden")), "unlink below");
        must(fs::remove_dir(&old), "rmdir over a whiteout");
        must(fs::create_dir(&old), "mkdir over a whiteout");
        self.entries.insert("old".into(), Directory);
        self.walk(root, false);
    }

    fn listed(&self, dir: &str, upper: bool) -> Vec<String> {
        self.entries
            .iter()
            .filter_map(|(name, entry)| {
                let (parent, leaf) = name.rsplit_once('/').unwrap_or(("", name));
                let visible = match entry {
                    Whiteout => upper,
                    Regular(id) => !upper || self.files[*id].upper,
                    _ => true,
                };
                (parent == dir && visible).then(|| leaf.to_owned())
            })
            .collect()
    }

    fn check(&self, path: &str, entry: &Entry, upper: bool) -> u64 {
        let meta = must(fs::symlink_metadata(path), path);
        match entry {
            Whiteout => expect(is_whiteout(path), true, path),
            Link(target) => expect(must(fs::read_link(path), path), target.into(), path),
            Directory => {
                expect(meta.is_dir(), true, path);
                let mark = attribute(path, "trusted.overlay.opaque");
                let want = if upper { Ok(vec![b'y']) } else { Err(ENODATA) };
                expect(mark, want, path);
            }
            Regular(id) => {
                let data = &self.files[*id];
                expect(meta.is_file(), true, path);
                let links = self.entries.values().filter(|e| *e == entry).count();
                expect(meta.nlink(), links as u64, path);
                expect(must(fs::read(path), path).as_slice(), &data.bytes[..], path);
                expect(
                    attribute(path, NOTE),
                    data.note.map(|n| vec![n]).ok_or(ENODATA),
                    path,
                );
            }
        }
        meta.ino()
    }

    fn walk(&self, root: &str, upper: bool) {
        expect(
            attribute(root, "trusted.overlay.opaque"),
            Err(ENODATA),
            root,
        );
        let mut inodes = BTreeMap::new();
        let mut dirs = vec![String::new()];
        while let Some(dir) = dirs.pop() {
            let path = format!("{root}/{dir}");
            let children = self.listed(&dir, upper);
            expect(&names(&path), &children, &path);
            for child in children {
                let name = if dir.is_empty() {
                    child
                } else {
                    format!("{dir}/{child}")
                };
                let entry = &self.entries[&name];
                let path = format!("{root}/{name}");
                let ino = self.check(&path, entry, upper);
                match entry {
                    Directory => dirs.push(name),
                    Regular(id) => expect(ino, *inodes.entry(*id).or_insert(ino), &path),
                    _ => {}
                }
            }
        }
    }

    fn remove(&mut self, root: &str, name: &str) {
        let path = format!("{root}/{name}");
        expect(
            errno(fs::symlink_metadata(&path).map(drop)),
            Err(ENOENT),
            &path,
        );
        if self.lower.contains(name) {
            self.entries.insert(name.into(), Whiteout);
        } else {
            self.entries.remove(name);
        }
    }

    fn keep_open(&mut self, root: &str, name: &str) {
        let path = format!("{root}/{name}");
        let Regular(id) = self.entries[name] else {
            unreachable!()
        };
        self.open.push((must(File::open(&path), &path), id));
        must(fs::remove_file(&path), &path);
        self.remove(root, name);
    }

    fn directory(&mut self, root: &str, name: String) {
        let path = format!("{root}/{name}");
        match self.entries.get(&name) {
            None => {
                must(fs::create_dir(&path), &path);
                self.entries.insert(name, Directory);
            }
            Some(_) if self.listed(&name, false).is_empty() => {
                must(fs::remove_dir(&path), &path);
                self.entries.remove(&name);
            }
            Some(_) => expect(errno(fs::remove_dir(&path)), Err(ENOTEMPTY), &path),
        }
        expect(&names(root), &self.listed("", false), root);
    }

    fn change(&mut self, path: &str, id: usize, random: &mut Random) {
        let data = &mut self.files[id];
        let byte = random.below(256) as u8;
        let offset = random.below(64);
        match random.below(4) {
            0 => {
                let file = must(File::options().write(true).open(path), path);
                must(file.write_all_at(&[byte], offset as u64), path);
                data.bytes.resize(data.bytes.len().max(offset + 1), 0);
                data.bytes[offset] = byte;
            }
            1 => {
                let mut file = must(File::options().append(true).open(path), path);
                must(file.write_all(&[byte]), path);
                data.bytes.push(byte);
            }
            2 => {
                let file = must(File::options().write(true).open(path), path);
                must(file.set_len(offset as u64), path);
                data.bytes.resize(offset, 0);
            }
            _ if data.note.is_some() && byte.is_multiple_of(2) => {
                must(
                    call(Sys::removexattr, [at(&text(path)), at(&text(NOTE))]),
                    path,
                );
                data.note = None;
            }
            _ => {
                must(set_attribute(path, NOTE, &[byte]), path);
                data.note = Some(byte);
            }
        }
        data.upper = true;
    }

    fn choose(&self, random: &mut Random) -> (&str, Option<(String, usize)>) {
        let mut dirs = vec![""];
        let mut files = Vec::new();
        for (name, entry) in &self.entries {
            match entry {
                Directory => dirs.push(name.as_str()),
                Regular(id) => files.push((name, *id)),
                _ => {}
            }
        }
        let dir = dirs[random.below(dirs.len())];
        let file = (!files.is_empty()).then(|| {
            let (name, id) = files[random.below(files.len())];
            (name.clone(), id)
        });
        (dir, file)
    }

    fn step(&mut self, root: &str, random: &mut Random) {
        let op = random.below(14);
        if op == 0 {
            return self.directory(root, format!("d{}", random.below(3)));
        }
        let (dir, file) = self.choose(random);
        if op == 1 {
            let path = format!("{root}/{dir}");
            return expect(names(&path), self.listed(dir, false), &path);
        }
        let slot = random.below(12);
        let dest = if random.below(2) == 0 || dir.is_empty() {
            slot.to_string()
        } else {
            format!("{dir}/{slot}")
        };
        let to = format!("{root}/{dest}");
        let vacant = matches!(self.entries.get(&dest), None | Some(Whiteout));
        if let Some((name, id)) = file.filter(|_| op != 2) {
            let from = format!("{root}/{name}");
            match op {
                3 if vacant => {
                    must(symlink(&name, &to), &to);
                    self.entries.insert(dest.clone(), Link(name));
                }
                4 if vacant => {
                    must(fs::hard_link(&from, &to), &to);
                    self.files[id].upper = true;
                    self.entries.insert(dest.clone(), Regular(id));
                }
                5 | 6 if self.entries.get(&dest) != Some(&Regular(id)) => {
                    must(fs::rename(&from, &to), &from);
                    self.remove(root, &name);
                    self.files[id].upper = true;
                    self.entries.insert(dest.clone(), Regular(id));
                }
                7 => return self.keep_open(root, &name),
                _ => {
                    self.change(&from, id, random);
                    self.check(&from, &Regular(id), false);
                    return;
                }
            }
        } else if vacant {
            must(File::create_new(&to), &to);
            self.file(dest.clone(), Vec::new(), None, true);
        } else {
            must(fs::remove_file(&to), &to);
            return self.remove(root, &dest);
        }
        self.check(&to, &self.entries[&dest], false);
    }

    fn finish(&mut self, root: &str) {
        for (mut file, id) in self.open.drain(..) {
            let mut bytes = Vec::new();
            must(file.read_to_end(&mut bytes), "reading after unlink");
            expect(bytes.as_slice(), &self.files[id].bytes[..], root);
        }
    }
}

/// Only the presence of another thread's name can change during a listing.
fn share(dir: &str, own: &str, workers: &[&str]) {
    let path = format!("{dir}/{own}");
    must(File::create_new(&path), &path);
    let mut seen = names(dir);
    let count = seen.len();
    seen.dedup();
    expect(seen.len(), count, "distinct names");
    for name in ["base", own] {
        expect(seen.iter().any(|entry| entry == name), true, name);
    }
    for name in seen {
        expect(
            name == "base" || workers.contains(&name.as_str()),
            true,
            &name,
        );
    }
    must(fs::remove_file(&path), &path);
}

fn walk(layers: &Layers, workers: &[&str], trees: &[Tree], layer: &str) {
    let upper = layer == "upper";
    let mut roots: Vec<String> = workers.iter().map(|s| s.to_string()).collect();
    if workers.len() > 1 {
        roots.push("shared".into());
        let path = layers.at(&format!("{layer}/shared"));
        if upper {
            expect(names(&path), vec![], &path);
        } else {
            expect(names(&path), vec!["base".into()], &path);
            expect(read(&format!("{path}/base")), "base".into(), &path);
        }
    }
    expect(names(&layers.at(layer)), roots, layer);
    for (dir, tree) in workers.iter().zip(trees) {
        tree.walk(&layers.at(&format!("{layer}/{dir}")), upper);
    }
}

fn exercise(layers: &Layers, workers: &[&str], lowers: u8, seed: u64) {
    let shared = layers.at("merged/shared");
    if workers.len() > 1 {
        layers.put("low1/shared/base", "base");
    }
    let mut trees: Vec<_> = workers
        .iter()
        .map(|dir| Tree::populate(layers, dir, lowers))
        .collect();
    // With redirects enabled, even mkdir at a fresh name in a merged
    // parent sets the opaque mark.
    let options = if lowers == 1 {
        format!(
            "lowerdir={0}/low1,upperdir={0}/upper,workdir={0}/work,redirect_dir=on",
            layers.0
        )
    } else {
        layers.options(",redirect_dir=on")
    };
    let attach = || must(mount(&layers.at("merged"), &options), &options);
    attach();
    let start = &Barrier::new(workers.len());
    thread::scope(|scope| {
        for (index, (&dir, tree)) in workers.iter().zip(&mut trees).enumerate() {
            let root = layers.at(&format!("merged/{dir}"));
            let shared = &shared;
            scope.spawn(move || {
                let mut random = Random(seed.wrapping_add(index as u64).max(1));
                tree.start(&root);
                start.wait();
                for step in 0..192 {
                    tree.step(&root, &mut random);
                    if workers.len() > 1 && step % 4 == 0 {
                        share(shared, dir, workers);
                    }
                }
                tree.finish(&root);
            });
        }
    });
    walk(layers, workers, &trees, "merged");
    layers.unmount();
    walk(layers, workers, &trees, "upper");
    for dir in workers {
        for (layer, name, value) in originals(lowers) {
            let path = layers.at(&format!("low{layer}/{dir}/{name}"));
            expect(read(&path), value, &path);
            expect(attribute(&path, NOTE), Ok(vec![layer]), &path);
        }
    }
    attach();
    walk(layers, workers, &trees, "merged");
    layers.unmount();
}

fn free_inodes() -> u64 {
    let mut stats = [0u64; 15];
    must(
        call(Sys::statfs, [at(&text(HERE)), stats.as_mut_ptr() as u64]),
        "statfs",
    );
    stats[6]
}

pub fn run(workers: &[&str], lowers: u8) {
    inside(0, || {
        let seed = seed();
        let test = env!("CARGO_BIN_NAME");
        let line = format!("{test}: seed {seed}, lower layers {lowers}\n");
        must(fs::write("/dev/console", line), "printing the seed");
        let fds = names("/proc/self/fd");
        let mounts = mounts_of("self");
        must(fs::create_dir(HERE), HERE);
        must(namespaces::mount("tmpfs", HERE, "tmpfs", 0), "tmpfs");
        let free = free_inodes();
        let layers = Layers::new(&format!("{HERE}/layers"));
        expect(free_inodes() < free, true, "tmpfs counts the layers");
        exercise(&layers, workers, lowers, seed);
        must(fs::remove_dir_all(layers.0), "removing the layers");
        expect(free_inodes(), free, "free inodes");
        must(namespaces::umount(HERE, 0), "unmounting tmpfs");
        must(fs::remove_dir(HERE), HERE);
        expect(mounts_of("self"), mounts, "mounts");
        expect(names("/proc/self/fd"), fds, "descriptors");
    });
}
