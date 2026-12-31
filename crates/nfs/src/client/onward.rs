//! How another client goes on in the place of one. The server cannot tell the
//! two apart: the next one has the same number, session and names for what is
//! open and locked, and connects as after a broken connection.
//!
//! This takes no memory either, but for the parts of the next client.

use super::{Client, Id, Link, Own, FIRST_RETRY};
use crate::{
    callback::KnownCalls,
    locks::{KnownLocks, LockId},
    opens::{KnownOpen, OpenId},
    ops::SessionId,
    slots::{Holder, KnownSlots, Slots},
    Result,
};

/// Whether another client could go on in the place of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Standing {
    /// The server has what the client believes, and nothing is on its way that
    /// it may keep.
    Settled,
    /// Something is lost that somebody has yet to let go of.
    Lost,
    /// Something is on its way, or left to do.
    Owes,
}

/// What a client knows of its server, but for what is open and locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Known {
    /// The number of the client, and that of its next session.
    pub client: u64,
    pub sequence: u32,
    /// Stands for the names within which state means something.
    pub scope: u64,
    pub lease: u64,
    /// When the lease began anew.
    pub renewed: u64,
    /// `None` if the next client has to make another one, in which it has all
    /// that is open and locked in this.
    pub session: Option<KnownSession>,
    /// One that the server may still have, for nobody.
    pub old_session: Option<SessionId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownSession {
    pub id: SessionId,
    pub slots: KnownSlots,
    pub calls: KnownCalls,
}

impl Client {
    /// Looks at everything that is open and locked.
    pub fn standing(&self) -> Standing {
        match self.owed() {
            None => self.opens.standing().max(self.locks.standing()),
            Some(_) => Standing::Owes,
        }
    }

    /// What the server has yet to answer before another client could go on, or
    /// what it has yet to be asked for. Callers who wait for something that
    /// [only reads](crate::slots::Entry::only_reads) can ask the next client.
    pub fn owed(&self) -> Option<&'static str> {
        let is_sure = self.id.is_some() && self.knows_lease && self.is_complete;
        let is_idle = self.over == 0
            && self.slots.entries().all(|(_, entry)| {
                // It leaves nothing behind, whether the server carries it out
                // or not, and nobody waits for it.
                let is_for_nobody =
                    matches!(entry.holder, Holder::Nobody | Holder::Own(Own::Renew));
                entry.only_reads || is_for_nobody && !entry.changes_state
            });
        if !is_sure {
            Some("a session")
        } else if self.opens.standing() == Standing::Owes {
            Some("an open")
        } else if self.locks.standing() == Standing::Owes {
            Some("a lock")
        } else {
            (!is_idle).then_some("a change")
        }
    }

    /// When something last came from the server, or a connection to it.
    pub fn heard(&self) -> u64 {
        self.heard
    }

    /// Has a connection made at once that was to be tried later.
    pub fn hurry(&mut self, now: u64) {
        if let Link::Down { not_before } = &mut self.link {
            *not_before = now.min(*not_before);
        }
    }

    /// For the next client, if this one is [settled](Standing::Settled).
    ///
    /// The server may have taken the number of a request that has no answer, or
    /// not. That makes the session useless to who does not wait for it.
    pub fn known(&self) -> Option<Known> {
        let id = self.id?;
        let session = self.session.filter(|_| self.slots.is_idle());
        Some(Known {
            client: id.client,
            sequence: id.sequence,
            scope: id.scope,
            lease: self.lease,
            renewed: self.renewed,
            session: session.map(|id| KnownSession {
                id,
                slots: self.slots.known(),
                calls: self.back.known(),
            }),
            // If both are there, the server keeps the older one as long as it
            // knows the client. That takes a few KiB there.
            old_session: match session {
                Some(_) => self.old_session,
                None => self.session.or(self.old_session),
            },
        })
    }

    /// The first open whose [place](OpenId::place) is `from` or behind that.
    pub fn next_open(&self, from: u32) -> Option<(OpenId, KnownOpen)> {
        self.opens.next_known(from)
    }

    /// The first locks whose [place](LockId::place) is `from` or behind that.
    pub fn next_locks(&self, from: u32) -> Option<(LockId, KnownLocks)> {
        self.locks.next_known(from)
    }

    /// A client that goes on with what another one knew. It has to have all
    /// that was open and locked before the first [`poll`](Client::poll).
    pub fn go_on(now: u64, known: &Known) -> Result<Client> {
        let mut client = Client::new(now)?;
        let id = Id {
            client: known.client,
            sequence: known.sequence,
            scope: known.scope,
        };
        // It had a session, so what is open stays if the next one is another.
        (client.id, client.last) = (Some(id), Some(id));
        if let Some(session) = &known.session {
            client.session = Some(session.id);
            client.slots = Slots::go_on(&session.slots)?;
            client.back.go_on(&session.calls);
        }
        client.old_session = known.old_session;
        (client.lease, client.renewed) = (known.lease, known.renewed);
        client.knows_lease = true;
        client.is_complete = true;
        client.was_ready = true;
        client.trusts_after = now;
        client.link = Link::Down { not_before: now };
        client.retry = FIRST_RETRY;
        Ok(client)
    }

    /// Goes on with an open, which somebody has to [join](Client::join) or to
    /// have [locks](Client::go_on_with_locks) on. `None` if there is no room
    /// for it, or if the user has the file open already.
    pub fn go_on_with(&mut self, known: &KnownOpen) -> Option<OpenId> {
        self.opens.go_on(known)
    }

    /// One more has the file open, for `access`, until [`Client::close`].
    pub fn join(&mut self, open: OpenId, access: u32) {
        self.opens.join(open, access);
    }

    /// Goes on with the locks of one owner. `None` if there is no room for
    /// them.
    pub fn go_on_with_locks(&mut self, known: &KnownLocks) -> Option<LockId> {
        let id = self.locks.go_on(known)?;
        self.opens.locked(known.open);
        Some(id)
    }
}
