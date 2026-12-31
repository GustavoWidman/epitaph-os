//! What an administrator took away from clients. Each of them hears of it with
//! every request, until it has said of each state that it knows.

use nfs::{answer::lost, handle::StateId};

use super::{
    bytes_of, clients::ClientKey, locks::Locker, onward::KnownRevoked, opens::LOCKER, State,
    EXPIRED,
};
use crate::Outcome;

/// What there is to find one takes, about.
const FOUND: usize = 32;

/// A state that is gone.
#[derive(Debug)]
pub(super) struct Revoked {
    pub(super) client: ClientKey,
    /// Its name, without the number that counts its changes.
    other: [u8; 12],
}

impl Revoked {
    pub(super) fn known(&self) -> KnownRevoked {
        let Revoked { client, other } = self;
        let (words, _) = other.as_chunks::<4>();
        // The first word is the server's instance.
        let [place, serial] = match *words {
            [_, place, serial] => [place, serial].map(u32::from_be_bytes),
            _ => [0; 2],
        };
        KnownRevoked {
            client: client.place,
            place,
            serial,
        }
    }
}

fn key(other: &[u8; 12]) -> u64 {
    let (_, serial) = other.split_last_chunk::<4>().unwrap_or((&[], &[0; 4]));
    u32::from_be_bytes(*serial).into()
}

impl<F: Clone> State<F> {
    /// Takes away the opens of all files of which this is true, and the locks on
    /// them, from the open at `from` on. Only [`EXPIRED`] go at once: returns
    /// where to go on, if there may be more. The caller lets go of
    /// [what is gone](Self::take_gone).
    pub fn revoke(&mut self, from: u32, is_one: impl Fn(&F) -> bool) -> Option<u32> {
        let mut from = from;
        for _ in 0..EXPIRED {
            let found = self.opens.iter_from(from).find_map(|(place, open)| {
                let file = open.files.iter().flatten().next()?;
                let client = open.client.filter(|_| is_one(file))?;
                Some((place, client, open.serial, open.lockers))
            });
            let (place, client, serial, mut lockers) = found?;
            // Without memory for this, the client hears that there never was such
            // a state.
            let _ = self.add_revoked(client, place, serial);
            while let Some(locker) = lockers {
                let Some(&Locker { serial, next, .. }) = self.lockers.get(locker) else {
                    break;
                };
                let _ = self.add_revoked(client, locker | LOCKER, serial);
                lockers = next;
            }
            self.drop_open(place);
            from = place;
        }
        Some(from)
    }

    /// Notes that a client lost the state with this place and serial.
    pub(super) fn add_revoked(
        &mut self,
        client: ClientKey,
        place: u32,
        serial: u32,
    ) -> Outcome<()> {
        let other = self.state_id(place, serial, 0).other;
        self.revoked_by_serial.reserve()?;
        let at = self.revoked.insert(Revoked { client, other })?;
        self.revoked_by_serial.insert(key(&other), at)?;
        self.charge(client.place, bytes_of::<Revoked>(1).saturating_add(FOUND));
        if let Some(one) = self.client_mut(client) {
            one.revoked = one.revoked.saturating_add(1);
        }
        Ok(())
    }

    fn find_revoked(&self, client: ClientKey, state: &StateId) -> Option<u32> {
        let mut places = self.revoked_by_serial.find(key(&state.other));
        places.find(|&place| {
            let one = self.revoked.get(place);
            one.is_some_and(|one| (one.client, one.other) == (client, state.other))
        })
    }

    /// Whether a client lost this state so, and has not said that it knows.
    pub(super) fn is_revoked(&self, client: ClientKey, state: &StateId) -> bool {
        self.find_revoked(client, state).is_some()
    }

    /// A client knows that this state is gone. Returns whether it was.
    pub(super) fn free_revoked(&mut self, client: ClientKey, state: &StateId) -> bool {
        let place = self.find_revoked(client, state);
        place.map(|place| self.forget_revoked(place)).is_some()
    }

    fn forget_revoked(&mut self, place: u32) {
        let Some(one) = self.revoked.remove(place) else {
            return;
        };
        self.revoked_by_serial.remove(key(&one.other), place);
        self.give(
            one.client.place,
            bytes_of::<Revoked>(1).saturating_add(FOUND),
        );
        if let Some(client) = self.client_mut(one.client) {
            client.revoked = client.revoked.saturating_sub(1);
        }
    }

    pub(super) fn forget_revoked_of(&mut self, client: ClientKey) {
        let mut from = 0;
        while self.client(client).is_some_and(|one| one.revoked > 0) {
            let place = {
                let mut all = self.revoked.iter_from(from);
                all.find(|(_, one)| one.client == client)
                    .map(|(place, _)| place)
            };
            let Some(place) = place else {
                return;
            };
            self.forget_revoked(place);
            from = place;
        }
    }

    /// What a client hears of its state with each request: see [`lost`].
    pub(super) fn lost_by(&self, client: ClientKey) -> u32 {
        match self.client(client) {
            Some(one) if one.revoked > 0 => lost::BY_ADMINISTRATOR,
            _ => 0,
        }
    }
}
