//! Many threads change names at the same time while others commit: what they
//! have in the transaction fits the journal, and a power cut leaves the names
//! of some commit.

mod rw;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

use ext4::{Error, Filesystem, Inode, NewNode, NodeKind, Rename, Time};
use rw::churn::Rng;
use rw::cut::cut_run;
use rw::shared::Shared;
use rw::{assert_clean, mkfs, Model, EXT4};

const ROOT: u32 = 2;
const NOW: Time = Time {
    sec: 1_800_000_000,
    nsec: 0,
};

fn new_node(kind: NodeKind<'_>) -> NewNode<'_> {
    NewNode {
        kind,
        perm: 0o755,
        uid: 0,
        gid: 0,
        xattrs: &[],
    }
}

/// A filesystem that threads change, with what a caller of the crate has
/// around it.
struct Crowd {
    device: Shared,
    fs: RwLock<Filesystem<Shared>>,
    committing: Mutex<()>,
    /// Inodes without names that wait for a transaction with room.
    doomed: Mutex<Vec<u32>>,
    /// The tree of each commit, and when it was durable, if they are kept.
    commits: Option<Mutex<Vec<(usize, Model)>>>,
    /// How many times a change found no room.
    waits: AtomicUsize,
}

impl Crowd {
    fn new(image: Vec<u8>, keeps_commits: bool) -> Crowd {
        let device = Shared::new(image);
        let mut fs = Filesystem::mount(device.clone(), NOW).unwrap();
        fs.limit_transaction(true);
        let first = keeps_commits.then(|| Mutex::new(vec![(0, Model::read(&fs))]));
        Crowd {
            device,
            fs: RwLock::new(fs),
            committing: Mutex::new(()),
            doomed: Mutex::default(),
            commits: first,
            waits: AtomicUsize::new(0),
        }
    }

    fn make(&self, dir: u32, name: &[u8], kind: NodeKind<'_>) -> u32 {
        self.change(|fs| Ok(fs.create(dir, name, new_node(kind), NOW)?.inode.ino))
            .unwrap()
    }

    /// Does `attempt`, again after a commit if the transaction has no room.
    /// It never has more blocks than it may.
    fn change<T>(
        &self,
        attempt: impl Fn(&Filesystem<Shared>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        loop {
            {
                let fs = self.fs.read().unwrap();
                let done = attempt(&fs);
                let (pending, limit) = (fs.pending_blocks(), fs.transaction_limit());
                assert!(pending <= limit, "{pending} blocks, not {limit}");
                match done {
                    Err(Error::TransactionFull) => {}
                    done => return done,
                }
            }
            self.waits.fetch_add(1, Ordering::Relaxed);
            self.commit(false);
        }
    }

    /// Frees `inode` if that was its last name, or leaves it to a commit.
    fn lost_name(&self, fs: &Filesystem<Shared>, inode: &Inode) -> Result<(), Error> {
        if inode.links != 0 {
            return Ok(());
        }
        match fs.room_to_release(inode) {
            Ok(_room) => fs.release(inode.ino, NOW),
            Err(Error::TransactionFull) => {
                fs.orphan(inode.ino)?;
                self.doomed.lock().unwrap().push(inode.ino);
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// Commits, while changes go on as the log is written.
    fn commit(&self, checkpoints: bool) {
        let _turn = self.committing.lock().unwrap();
        self.reap();
        let (commit, tree) = {
            let mut fs = self.fs.write().unwrap();
            let tree = self.commits.is_some().then(|| Model::read(&fs));
            (fs.prepare_commit().unwrap(), tree)
        };
        if let Some(commit) = commit {
            let written = commit.write(&self.device);
            let mut fs = self.fs.write().unwrap();
            fs.finish_commit(commit, written).unwrap();
            if let (Some(commits), Some(tree)) = (&self.commits, tree) {
                commits.lock().unwrap().push((self.device.moment(), tree));
            }
        }
        if !checkpoints {
            return;
        }
        let checkpoint = self.fs.write().unwrap().prepare_checkpoint().unwrap();
        if let Some(checkpoint) = checkpoint {
            let written = checkpoint.write(&self.device);
            let mut fs = self.fs.write().unwrap();
            fs.finish_checkpoint(checkpoint, written).unwrap();
        }
    }

    /// Frees inodes that had to wait, as long as there is room.
    fn reap(&self) {
        let fs = self.fs.read().unwrap();
        let mut doomed = self.doomed.lock().unwrap();
        while let Some(&ino) = doomed.last() {
            let inode = fs.unlinked_inode(ino).unwrap();
            let Ok(_room) = fs.room_to_release(&inode) else {
                return;
            };
            fs.release(ino, NOW).unwrap();
            doomed.pop();
        }
    }

    fn finish(self) -> (Shared, Vec<(usize, Model)>) {
        while !self.doomed.lock().unwrap().is_empty() {
            self.commit(false);
        }
        let mut fs = self.fs.into_inner().unwrap();
        let tree = self.commits.is_some().then(|| Model::read(&fs));
        fs.unmount().unwrap();
        assert_clean(&self.device.bytes());
        let mut commits = self.commits.map(|commits| commits.into_inner().unwrap());
        if let (Some(commits), Some(tree)) = (&mut commits, tree) {
            commits.push((self.device.moment(), tree));
        }
        (self.device, commits.unwrap_or_default())
    }
}

/// Threads with a directory each change names in a journal so small that a few
/// of their changes fill a transaction.
#[test]
fn many_changes_fit_the_journal() {
    const THREADS: usize = 64;
    const ROUNDS: usize = 20;
    let features = format!("none,{EXT4},^resize_inode");
    #[rustfmt::skip]
    let args = ["-b", "1024", "-g", "256", "-N", "8192", "-J", "size=1", "-O", &features];
    let crowd = Crowd::new(mkfs(64 << 20, &args), false);
    let dirs: Vec<u32> = (0..THREADS)
        .map(|i| crowd.make(ROOT, format!("dir{i}").as_bytes(), NodeKind::Directory))
        .collect();
    let target = [b't'; 100];
    // For the one that renames from one directory to another.
    let renaming = &Mutex::new(());
    std::thread::scope(|scope| {
        for &dir in &dirs {
            let crowd = &crowd;
            scope.spawn(move || {
                for round in 0..ROUNDS {
                    let name = |tag: &str| format!("{tag}{round:0>100}").into_bytes();
                    crowd.make(dir, &name("link"), NodeKind::Symlink(&target));
                    let below = crowd.make(dir, &name("dir"), NodeKind::Directory);
                    let how = Rename::NoReplace;
                    {
                        let _held = renaming.lock().unwrap();
                        crowd
                            .change(|fs| fs.rename(dir, &name("link"), below, b"link", how, NOW))
                            .unwrap();
                    }
                    if round % 2 == 0 {
                        continue;
                    }
                    let remove = |fs: &Filesystem<Shared>, gone: Inode| crowd.lost_name(fs, &gone);
                    crowd
                        .change(|fs| remove(fs, fs.unlink(below, b"link", NOW)?.inode))
                        .unwrap();
                    crowd
                        .change(|fs| remove(fs, fs.rmdir(dir, &name("dir"), NOW)?.inode))
                        .unwrap();
                }
            });
        }
    });
    assert!(crowd.waits.load(Ordering::Relaxed) > 0, "all found room");
    let root = Model::read(&crowd.fs.read().unwrap());
    // The root, `lost+found`, and what each thread left.
    let left = 2 + THREADS * (1 + ROUNDS);
    assert_eq!(root.nodes.len(), left);
    crowd.finish();
}

/// After a cut at any moment, while threads change names in directories of
/// their own and in one they share, both replays find the tree of the last
/// commit that was durable, or of the one on its way.
#[test]
fn power_cuts_beside_changes_of_names() {
    const THREADS: u64 = 4;
    const CALLS: usize = 150;
    const NAMES: u64 = 12;
    const CUTS: usize = 25;
    let features = format!("none,{EXT4}");
    let args = ["-b", "1024", "-I", "256", "-O", &features];
    let base = mkfs(16 << 20, &args);
    for seed in 1..=2u64 {
        let crowd = Crowd::new(base.clone(), true);
        let shared = crowd.make(ROOT, b"shared", NodeKind::Directory);
        // Who holds this may change the names of the shared directory.
        let names = &Mutex::new(());
        let owns: Vec<u32> = (0..THREADS)
            .map(|i| crowd.make(ROOT, format!("own{i}").as_bytes(), NodeKind::Directory))
            .collect();
        std::thread::scope(|scope| {
            for (thread, &own) in (0..).zip(&owns) {
                let crowd = &crowd;
                scope.spawn(move || {
                    let mut rng = Rng((seed * 16 + thread + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                    for _ in 0..CALLS {
                        let dirs = [own, shared];
                        let [from, to] = [0; 2].map(|_| dirs[rng.below(2) as usize]);
                        let [old, new] = [0; 2].map(|_| format!("{:0>150}", rng.below(NAMES)));
                        let (old, new) = (old.as_bytes(), new.as_bytes());
                        let kind = match rng.below(3) {
                            0 => NodeKind::Fifo,
                            1 => NodeKind::Regular,
                            _ => NodeKind::Symlink(&[b't'; 200]),
                        };
                        let what = rng.below(8);
                        let _held = names.lock().unwrap();
                        let _held = (from == shared || to == shared).then_some(_held);
                        let done = crowd.change(|fs| {
                            let lost = match what {
                                0..=3 => {
                                    fs.create(from, new, new_node(kind), NOW)?;
                                    None
                                }
                                4 | 5 => Some(fs.unlink(from, old, NOW)?.inode),
                                _ => {
                                    let how = Rename::Replace;
                                    let renamed = fs.rename(from, old, to, new, how, NOW)?;
                                    renamed.and_then(|renamed| renamed.other)
                                }
                            };
                            lost.map_or(Ok(()), |lost| crowd.lost_name(fs, &lost))
                        });
                        drop(_held);
                        assert!(
                            matches!(done, Ok(()) | Err(Error::Exists | Error::NotFound)),
                            "{done:?}"
                        );
                        if rng.below(12) == 0 {
                            crowd.commit(rng.below(4) == 0);
                        }
                    }
                });
            }
        });
        let (device, commits) = crowd.finish();
        let events = device.events();
        let mut rng = Rng(seed * 7919 + 1);
        for _ in 0..CUTS {
            let upto = rng.below(events.len() as u64 + 1) as usize;
            cut_run(&base, (&events, &commits), upto, &mut rng);
        }
    }
}
