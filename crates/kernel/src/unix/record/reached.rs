//! What programs have through their descriptors, and through UNIX sockets.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::mem;

use abi::Errno;
use vfs::OpenFile;

use super::{Role, Socket};
use crate::{
    kexec::memory::{gather, list_of, push},
    sched::reschedule_if_needed,
};

/// The files and sockets that somebody has gone to. None of them stays open for
/// that.
#[derive(Default)]
pub struct Seen {
    files: Things<OpenFile>,
    sockets: Things<Socket>,
}

/// Things by their addresses, none of which goes to another thing as long as
/// this is there.
struct Things<T> {
    /// Each is at the first free place from the one that its address gives. The
    /// number of places is a power of two, and a quarter of them is free.
    places: Vec<Option<Weak<T>>>,
    count: usize,
}

impl<T> Default for Things<T> {
    fn default() -> Self {
        Self {
            places: Vec::new(),
            count: 0,
        }
    }
}

impl<T> Things<T> {
    const FEWEST: usize = 64;

    /// Whether `one` is new to it.
    fn add(&mut self, one: &Arc<T>) -> Result<bool, Errno> {
        if self.count >= self.places.len() / 4 * 3 {
            self.grow()?;
        }
        let place = self.place_of(Arc::as_ptr(one));
        let place = &mut self.places[place];
        if place.is_some() {
            return Ok(false);
        }
        *place = Some(Arc::downgrade(one));
        self.count += 1;
        Ok(true)
    }

    /// Where the thing at `address` is, or would be.
    fn place_of(&self, address: *const T) -> usize {
        // The upper half of the product depends on every bit of the address.
        let mixed = (address.addr() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
        let last = self.places.len() - 1;
        let mut place = mixed as usize & last;
        while matches!(&self.places[place], Some(other) if other.as_ptr() != address) {
            place = (place + 1) & last;
        }
        place
    }

    fn grow(&mut self) -> Result<(), Errno> {
        let count = (2 * self.places.len()).max(Self::FEWEST);
        let mut places = list_of(count)?;
        places.resize_with(count, || None);
        for one in mem::replace(&mut self.places, places).into_iter().flatten() {
            let place = self.place_of(one.as_ptr());
            self.places[place] = Some(one);
        }
        Ok(())
    }
}

/// Files, and what they lead to. All of it stays open as long as this is there.
#[derive(Default)]
pub struct Reached {
    pub files: Vec<Arc<OpenFile>>,
    pub sockets: Vec<Arc<Socket>>,
    /// How many of the files and sockets have been looked into.
    looked_into: [usize; 2],
}

impl Reached {
    /// Adds `file`, and what it leads to, without what `seen` has already.
    pub fn add(&mut self, file: Arc<OpenFile>, seen: &mut Seen) -> Result<(), Errno> {
        self.add_file(file, seen)?;
        loop {
            let [files, sockets] = self.looked_into;
            if let Some(file) = self.files.get(files) {
                self.looked_into[0] += 1;
                if let Some(socket) = file.ops_as::<Socket>() {
                    self.add_socket(socket, seen)?;
                }
            } else if let Some(socket) = self.sockets.get(sockets).cloned() {
                self.looked_into[1] += 1;
                self.look_into(&socket, seen)?;
                reschedule_if_needed();
            } else {
                return Ok(());
            }
        }
    }

    fn add_file(&mut self, file: Arc<OpenFile>, seen: &mut Seen) -> Result<(), Errno> {
        match seen.files.add(&file)? {
            true => push(&mut self.files, file),
            false => Ok(()),
        }
    }

    fn add_socket(&mut self, socket: Arc<Socket>, seen: &mut Seen) -> Result<(), Errno> {
        match seen.sockets.add(&socket)? {
            true => push(&mut self.sockets, socket),
            false => Ok(()),
        }
    }

    fn look_into(&mut self, socket: &Socket, seen: &mut Seen) -> Result<(), Errno> {
        let mut others = Vec::new();
        gather(&mut others, |take| match &socket.state.lock().role {
            Role::Unconnected | Role::Disconnected(_) => {}
            Role::Connected(peer) => take(peer),
            Role::Listening { pending, .. } => pending.iter().for_each(take),
        })?;
        for other in others {
            self.add_socket(other, seen)?;
        }
        let mut rights = Vec::new();
        for next in 0.. {
            let mut is_there = false;
            gather(&mut rights, |take| {
                let state = socket.state.lock();
                let message = state.queue.get(next);
                is_there = message.is_some();
                if let Some(message) = message {
                    message.rights.iter().for_each(take);
                }
            })?;
            if !is_there {
                break;
            }
            for file in rights.drain(..) {
                self.add_file(file, seen)?;
            }
        }
        Ok(())
    }
}
