//! What clients may have back after the server restarted. For a while only
//! those get something that had it before (RFC 8881, section 8.4.2). Who they are
//! is known from a list that outlives the server.
//!
//! The list has to be right before anybody gets what another one lost, as the
//! server may restart at any time. So a client is on it before it hears that it
//! may have something new, and off it before others get what it had. What there
//! is to write is in [`State::news`].

use alloc::vec::Vec;

use super::{clients::ClientKey, State};
use crate::{table::copied, Outcome, Status};

/// The part of a lease that a client has for its next one after it took
/// something back.
const NEXT: u64 = 8;

#[derive(Debug, Default)]
pub(super) enum Grace {
    /// Clients may take back what they had.
    Open(Reclaims),
    /// They may not any more, which is not written down yet.
    Ending,
    #[default]
    Over,
}

#[derive(Debug)]
pub(super) struct Reclaims {
    /// Names of those of before, in order, and whether they have all back that
    /// they want.
    pub(super) names: Vec<(Vec<u8>, bool)>,
    /// How many of them do not.
    pub(super) missing: usize,
    pub(super) ends: u64,
    /// It gets no longer than this.
    pub(super) most: u64,
}

impl Reclaims {
    fn find(&mut self, name: &[u8]) -> Option<&mut bool> {
        let place = self
            .names
            .binary_search_by(|(one, _)| one.as_slice().cmp(name));
        let (_, is_done) = self.names.get_mut(place.ok()?)?;
        Some(is_done)
    }
}

/// Something that is to be written down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum News {
    /// The client with this name is not to have anything back after the next
    /// restart.
    Gone(Vec<u8>),
    /// Those of before the last one are not any more.
    Over,
}

impl<F: Clone> State<F> {
    /// Begins with the clients that were there before the server restarted. The
    /// time for them ends when all have what they want, or when it is over.
    pub fn begin_grace(&mut self, now: u64, mut names: Vec<Vec<u8>>) -> Outcome<()> {
        names.sort_unstable();
        names.dedup();
        let mut all = Vec::new();
        all.try_reserve_exact(names.len())
            .map_err(|_| Status::DELAY)?;
        all.extend(names.into_iter().map(|name| (name, false)));
        let ends = now.saturating_add(self.limits.grace);
        self.grace = match all.len() {
            0 => Grace::Ending,
            missing => Grace::Open(Reclaims {
                names: all,
                missing,
                ends,
                most: ends.saturating_add(self.limits.lease.saturating_mul(2)),
            }),
        };
        Ok(())
    }

    /// Whether anybody may have what another one could want back.
    pub fn check_grace(&self) -> Outcome<()> {
        match self.grace {
            Grace::Over => Ok(()),
            _ => Err(Status::GRACE),
        }
    }

    /// Whether a client may have something new. First it takes back what it had,
    /// or says that it does not, and then all others do.
    pub fn check_new(&self, key: ClientKey) -> Outcome<()> {
        let client = self.client(key).ok_or(Status::STALE_CLIENTID)?;
        match client.has_reclaimed {
            true => self.check_grace(),
            false => Err(Status::GRACE),
        }
    }

    /// Whether a client may take something back. If so, it has a while for the
    /// next one.
    pub fn check_reclaim(&mut self, now: u64, key: ClientKey) -> Outcome<()> {
        let next = self.limits.lease.checked_div(NEXT).unwrap_or(0);
        let next = now.saturating_add(next);
        let client = self.clients.get(key.place).filter(|one| one.key == key);
        let client = client.ok_or(Status::STALE_CLIENTID)?;
        let Grace::Open(reclaims) = &mut self.grace else {
            return Err(Status::NO_GRACE);
        };
        match reclaims.find(&client.name) {
            Some(false) if !client.has_reclaimed => {}
            _ => return Err(Status::NO_GRACE),
        }
        reclaims.ends = reclaims.ends.max(next).min(reclaims.most);
        Ok(())
    }

    /// The name of a client that is to go on the list, before it says that it has
    /// all back.
    pub fn name_to_write(&mut self, key: ClientKey) -> Outcome<Vec<u8>> {
        self.check_gone_off_list()?;
        let client = self.client_mut(key).ok_or(Status::STALE_CLIENTID)?;
        if client.has_reclaimed {
            return Err(Status::COMPLETE_ALREADY);
        }
        client.may_be_listed = true;
        copied(&client.name)
    }

    /// A client says that it has all that it takes back (RECLAIM_COMPLETE). Its
    /// name is on the list.
    pub fn complete_reclaim(&mut self, key: ClientKey) -> Outcome<()> {
        let client = self.clients.get_mut(key.place).filter(|one| one.key == key);
        let client = client.ok_or(Status::STALE_CLIENTID)?;
        if core::mem::replace(&mut client.has_reclaimed, true) {
            return Err(Status::COMPLETE_ALREADY);
        }
        if let Grace::Open(reclaims) = &mut self.grace {
            if let Some(is_done @ false) = reclaims.find(&client.name) {
                *is_done = true;
                reclaims.missing = reclaims.missing.saturating_sub(1);
            }
            if reclaims.missing == 0 {
                self.end_grace();
            }
        }
        Ok(())
    }

    /// Ends the time for those of before if it is over.
    pub(super) fn look_at_grace(&mut self, now: u64) {
        if matches!(&self.grace, Grace::Open(reclaims) if now > reclaims.ends) {
            self.end_grace();
        }
    }

    /// Nobody may take anything back from here on.
    pub fn end_grace(&mut self) {
        if matches!(self.grace, Grace::Open(_)) {
            self.grace = Grace::Ending;
        }
    }

    /// What is to be written on the list next. Once it is, the caller
    /// [says so](Self::is_written).
    pub fn news(&self) -> Option<News> {
        if let Some(name) = self.leaving.last() {
            // Without memory for it, it is asked for again.
            return copied(name).ok().map(News::Gone);
        }
        matches!(self.grace, Grace::Ending).then_some(News::Over)
    }

    pub fn is_written(&mut self, news: &News) {
        match news {
            News::Gone(name) => {
                let place = self.leaving.iter().rposition(|one| one == name);
                place.map(|place| self.leaving.swap_remove(place));
            }
            News::Over if matches!(self.grace, Grace::Ending) => self.grace = Grace::Over,
            News::Over => {}
        }
    }

    /// Whether there is nothing new for the list.
    pub fn is_listed(&self) -> bool {
        self.are_gone_off_list() && !matches!(self.grace, Grace::Ending)
    }

    /// Whether all are off the list who went. If not, what they had is not for
    /// others yet.
    pub fn are_gone_off_list(&self) -> bool {
        self.leaving.is_empty()
    }

    pub(super) fn check_gone_off_list(&self) -> Outcome<()> {
        match self.are_gone_off_list() {
            true => Ok(()),
            false => Err(Status::DELAY),
        }
    }
}
