//! Giving a file another directory, by a link or a rename.
//!
//! What a thread may do with a file depends on the directories it is in, so
//! a move could win it a right. One is allowed only if every right that the
//! thread lacks on the file where it is, it lacks where the file goes.

use abi::Errno;

use crate::{domain::Missing, ruleset::FS_RIGHTS, Domain, Fs, Object, Result, FILE_RIGHTS};

/// A file that gets another directory.
#[derive(Clone, Copy, Debug)]
pub struct Moved {
    pub object: Object,
    pub is_dir: bool,
}

/// A link or a rename from one directory into another of the same mount.
/// The directories come one by one, each followed by the one it is in.
pub struct Refer<From, To, Above> {
    pub moved: Moved,
    /// What goes the other way when two files change places.
    pub back: Option<Moved>,
    /// From the directory that has the file to the root of the mount.
    pub from: From,
    /// From the directory that gets it to the root of the mount.
    pub to: To,
    /// From the root of the mount to the root of the tree.
    pub above: Above,
    /// The rights the call takes in the directory that has the file, besides
    /// that to give it another.
    pub takes: Fs,
    /// And those it takes in the directory that gets it.
    pub gives: Fs,
}

impl Domain {
    /// Whether the call may go on. `EACCES` if a right is missing that it
    /// would also need within one directory, and otherwise `EXDEV`, upon
    /// which programs copy the file.
    pub fn may_refer(
        &self,
        refer: Refer<
            impl Iterator<Item = Object>,
            impl Iterator<Item = Object>,
            impl Iterator<Item = Object>,
        >,
    ) -> Result<()> {
        if !self.handles_fs() {
            return Ok(());
        }
        // Every right counts at first, to compare what the file may do here
        // and there, and those the call takes once that is settled.
        let mut from = self.missing(FS_RIGHTS);
        refer.from.for_each(|object| self.allow(&mut from, object));
        let mut to = self.missing(FS_RIGHTS);
        refer.to.for_each(|object| self.allow(&mut to, object));
        let sides = |file: Moved| (self.missing_on(file.object), file.is_dir);
        let (moved, back) = (sides(refer.moved), refer.back.map(sides));
        let refers = Fs::LANDLOCK_ACCESS_FS_REFER;
        let mut above = refer.above;
        let mut compared = false;
        loop {
            if !compared
                && wins_nothing(&from, moved, &to)
                && back.is_none_or(|back| wins_nothing(&to, back, &from))
            {
                compared = true;
                from.narrow(refer.takes | refers);
                to.narrow(refer.gives | refers);
            }
            if from.is_empty() && to.is_empty() {
                return Ok(());
            }
            let Some(object) = above.next() else {
                break;
            };
            self.allow(&mut from, object);
            self.allow(&mut to, object);
        }
        let lacks = |missing: Missing, rights: Fs| missing.any().intersects(rights & !refers);
        match lacks(from, refer.takes) || lacks(to, refer.gives) {
            true => Err(Errno::EACCES),
            false => Err(Errno::EXDEV),
        }
    }
}

/// Whether the thread has no right on a file in the directory of `to` that
/// it lacks in that of `from`. The file has rules of its own, which it
/// keeps, and `file` is what they leave missing. Of the rights on
/// directories, a file that is none can win nothing.
fn wins_nothing(from: &Missing, (file, is_dir): (Missing, bool), to: &Missing) -> bool {
    let counts = if is_dir { FS_RIGHTS } else { FILE_RIGHTS };
    let layers = from.0.iter().zip(&file.0).zip(&to.0);
    layers
        .into_iter()
        .all(|((&from, &file), &to)| from & file & !to & counts == Fs(0))
}
