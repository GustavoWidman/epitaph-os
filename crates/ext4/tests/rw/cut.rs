//! Power cuts: rebuilding what the disk would hold had the power gone at
//! some point of a recorded run, and checking what replay makes of it.

use ext4::{Filesystem, Options};

use super::churn::Rng;
use super::{at, crashed, e2fsck_replay, fsck, Event, Mem, Model, Node, Rig};

/// Whether `seen` is `durable`, or `next` (a commit that may have made
/// it), but for the contents of files either may hold: those a commit
/// changed, whose blocks ordered mode writes before it.
pub fn matches(seen: &Model, durable: &Model, next: Option<&Model>) -> bool {
    let same = |want: &Model| {
        seen.nodes.len() == want.nodes.len()
            && seen
                .nodes
                .iter()
                .all(|(ino, node)| match (node, want.nodes.get(ino)) {
                    (Node::File(have), Some(Node::File(want_bytes))) => {
                        have.len() == want_bytes.len()
                            && (have == want_bytes || changed(*ino, durable, next))
                    }
                    (have, Some(want)) => have == want,
                    (_, None) => false,
                })
    };
    same(durable) || next.is_some_and(same)
}

fn changed(ino: u32, durable: &Model, next: Option<&Model>) -> bool {
    next.is_none_or(|next| durable.nodes.get(&ino) != next.nodes.get(&ino))
}

/// The durable model at event `upto`, and the one after it.
pub fn window(commits: &[(usize, Model)], upto: usize) -> (&Model, Option<&Model>) {
    let at = commits
        .iter()
        .rposition(|(end, _)| *end <= upto)
        .expect("the mount commits first");
    (&commits[at].1, commits.get(at + 1).map(|(_, m)| m))
}

/// Cuts the power at `cuts` points of the run `rig` recorded, from `base`.
pub fn cut_everywhere(base: &[u8], rig: &Rig, rng: &mut Rng, cuts: usize) {
    let events = rig.dev.events.borrow().len();
    for _ in 0..cuts {
        let upto = rng.below(events as u64 + 1) as usize;
        cut_at(base, rig, upto, rng);
    }
}

/// [`cut_run`] for the run that `rig` recorded.
pub fn cut_at(base: &[u8], rig: &Rig, upto: usize, rng: &mut Rng) {
    cut_run(base, (&rig.dev.events.borrow(), &rig.commits), upto, rng);
}

/// Cuts the power after event `upto` of a run with these events and commits,
/// from `base`, each write since the last flush kept or lost at random, and
/// checks that this writer's replay and e2fsck's both leave a clean
/// filesystem holding a commit's tree: the last one durable by then, or
/// the next.
pub fn cut_run(
    base: &[u8],
    (events, commits): (&[Event], &[(usize, Model)]),
    upto: usize,
    rng: &mut Rng,
) {
    let keep_odds = rng.below(4);
    let image = crashed(base, events, upto, &mut || rng.below(4) < keep_odds);
    let (durable, next) = window(commits, upto);

    // This writer's replay.
    let dev = Mem::new(image.clone());
    let mut fs = Filesystem::mount(dev.clone(), at(1_800_000_000))
        .unwrap_or_else(|e| panic!("mount after a cut at event {upto}: {e}"));
    let seen = Model::read(&fs);
    assert!(
        matches(&seen, durable, next),
        "after a cut at event {upto} of {} the tree is no commit's",
        events.len()
    );
    fs.unmount().unwrap();
    let (clean, text) = fsck(&dev.bytes());
    assert!(
        clean,
        "after a cut at event {upto} and replay here, e2fsck found:\n{text}"
    );

    // e2fsck's replay, as Linux's.
    let replayed = e2fsck_replay(&image);
    let (clean, text) = fsck(&replayed);
    assert!(
        clean,
        "after a cut at event {upto} and replay by e2fsck, e2fsck found:\n{text}"
    );
    let fs = Filesystem::open(Mem::new(replayed), Options { read_only: true }).unwrap();
    let seen = Model::read(&fs);
    assert!(
        matches(&seen, durable, next),
        "after a cut at event {upto} and e2fsck's replay the tree is no commit's"
    );
}
