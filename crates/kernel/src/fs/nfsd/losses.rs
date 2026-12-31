//! Whether anything was lost that clients wrote and that was not yet safe.
//!
//! A client keeps what it wrote until a COMMIT says that it is safe, with the
//! same verifier that the write got. So there is another verifier after each
//! failure to write something to a disk, and all clients send again what they
//! still have. Nobody has to find out whose data it was.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};

use nfs::ops::Verifier;
use nfsd::{Outcome, Status};
use vfs::{FileSystem, Told};

use crate::{random, sync::Mutex};

/// What a filesystem has lost as far as the server knows.
struct Known {
    filesystem: Weak<dyn FileSystem>,
    told: Told,
}

struct State {
    verifier: Verifier,
    known: Vec<Known>,
}

pub struct Losses(Mutex<State>);

fn new_verifier() -> Verifier {
    let mut verifier = Verifier::default();
    random::fill(&mut verifier);
    verifier
}

impl Losses {
    pub fn new() -> Losses {
        Losses(Mutex::new(State {
            verifier: new_verifier(),
            known: Vec::new(),
        }))
    }

    /// Goes on with a verifier that clients have. All that was written with it is
    /// safe.
    pub fn go_on_from(&self, verifier: Verifier) {
        self.0.lock().verifier = verifier;
    }

    /// The verifier for the next kernel, once everything is written that ever
    /// will be. It is another one if anything was lost.
    pub fn last(&self) -> Verifier {
        let State { verifier, known } = &mut *self.0.lock();
        let mut has_lost = false;
        for Known { filesystem, told } in known {
            has_lost |= match filesystem.upgrade() {
                Some(filesystem) => {
                    let lost = filesystem.lost();
                    lost.is_some_and(|lost| lost.tell(told).is_err())
                }
                // Nobody can say any more whether it wrote everything.
                None => true,
            };
        }
        if has_lost {
            *verifier = new_verifier();
        }
        *verifier
    }

    /// The verifier of all that is written to `filesystem` from here on, and of
    /// all that is safe there by now.
    pub fn verifier(&self, filesystem: &Arc<dyn FileSystem>) -> Outcome<Verifier> {
        let state = &mut *self.0.lock();
        let Some(lost) = filesystem.lost() else {
            return Ok(state.verifier);
        };
        let this = Arc::downgrade(filesystem);
        let is_this = |known: &&Known| known.filesystem.ptr_eq(&this);
        if let Some(known) = state.known.iter().find(is_this) {
            if lost.tell(&known.told).is_err() {
                state.verifier = new_verifier();
            }
            return Ok(state.verifier);
        }
        // Nobody can say any more whether one that is gone wrote everything.
        let before = state.known.len();
        state
            .known
            .retain(|known| known.filesystem.strong_count() > 0);
        if state.known.len() < before {
            state.verifier = new_verifier();
        }
        state.known.try_reserve(1).map_err(|_| Status::DELAY)?;
        state.known.push(Known {
            filesystem: this,
            told: lost.told(),
        });
        Ok(state.verifier)
    }
}
