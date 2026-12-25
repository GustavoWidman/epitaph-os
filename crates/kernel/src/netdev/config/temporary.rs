//! Temporary addresses share the configuration timer with their public
//! address. Only the newest one schedules a successor.
use super::*;
use address_flags::{DEPRECATED, MANAGETEMPADDR, TEMPORARY};
use net::pieces::Pieces;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Temporary {
    pub public: Ipv6Addr,
    pub created: net::Instant,
    pub regenerate: Option<net::Instant>,
}

impl Draft {
    pub(super) fn remove_temporary(&mut self, public: &Address) {
        let children: Pieces<_> = self
            .config
            .addresses_of(public.ifindex)
            .filter(|a| {
                a.temporary
                    .is_some_and(|t| IpAddr::V6(t.public) == public.addr)
            })
            .copied()
            .collect();
        self.withdraw(public.ifindex, &children);
    }

    pub(super) fn manage_temporary(&mut self, public: Address, now: net::Instant) {
        let IpAddr::V6(addr) = public.addr else {
            return;
        };
        if public.flags & MANAGETEMPADDR == 0 {
            return;
        }
        let Some(link) = self.config.link(public.ifindex).cloned() else {
            return;
        };
        let mut found = false;
        for child in self.config.addresses.iter_mut().rev() {
            let Some(temp) = &mut child.temporary else {
                continue;
            };
            if child.ifindex != public.ifindex || temp.public != addr {
                continue;
            }
            let life = slaac::Lifetime::new(
                &link.conf6,
                temp.created,
                link.desync.unwrap_or(0),
                public.valid_until,
                public.preferred_until,
            );
            temp.regenerate = (!found && life.regenerate > now).then_some(life.regenerate);
            child.valid_until = Some(life.valid);
            child.preferred_until = Some(life.preferred);
            if life.preferred > now {
                child.flags &= !DEPRECATED;
            }
            if child.flags & address_flags::TENTATIVE == 0 {
                let change = Change::NewAddress(*child);
                self.steps.push_back(Step::Tell(Box::new(change)));
            } else {
                self.dirty = true;
            }
            found = true;
        }
        if !found {
            self.create_temporary(public.ifindex, addr, now, 0);
        }
    }

    pub(super) fn create_temporary(
        &mut self,
        index: u32,
        addr: Ipv6Addr,
        now: net::Instant,
        attempt: i32,
    ) {
        let Some(&public) = self.config.address(index, addr.into()) else {
            return;
        };
        let Ok(link) = self.link_mut(index) else {
            return;
        };
        if link.conf6.get(V6::UseTempaddr) <= 0 || public.flags & MANAGETEMPADDR == 0 {
            return;
        }
        let max = slaac::desync_limit(&link.conf6);
        if link.desync.is_none_or(|held| held > max) {
            let mut bytes = [0; 4];
            crate::random::fill(&mut bytes);
            link.desync = Some(u32::from_ne_bytes(bytes).checked_rem(max).unwrap_or(0));
        }
        let life = slaac::Lifetime::new(
            &link.conf6,
            now,
            link.desync.unwrap_or(0),
            public.valid_until,
            public.preferred_until,
        );
        if life.regenerate <= now {
            return;
        }
        let link = link.clone();
        for attempt in attempt..link.conf6.get(V6::RegenMaxRetry) {
            let mut iid = [0; 8];
            crate::random::fill(&mut iid);
            let Some(candidate) = slaac::temporary(addr, iid) else {
                continue;
            };
            if self.config.address(index, candidate.into()).is_some() {
                continue;
            }
            let child = Address {
                flags: TEMPORARY | (public.flags & address_flags::OPTIMISTIC),
                attempt,
                valid_until: Some(life.valid),
                preferred_until: Some(life.preferred),
                temporary: Some(Temporary {
                    public: addr,
                    created: now,
                    regenerate: Some(life.regenerate),
                }),
                ..Address::permanent(index, link.interface.name, candidate.into(), 64)
            };
            let child = self.insert_address(child);
            self.add_address_routes(&link, &child);
            return;
        }
        if let Ok(link) = self.link_mut(index) {
            link.conf6.set(V6::UseTempaddr, -1);
            self.dirty = true;
        }
    }

    pub(super) fn regenerate(&mut self, now: net::Instant) {
        let due: Vec<_> = self
            .config
            .addresses
            .iter_mut()
            .filter_map(|a| {
                if a.dad.is_some() {
                    return None;
                }
                let temp = a.temporary.as_mut()?;
                temp.regenerate.filter(|at| *at <= now)?;
                temp.regenerate = None;
                Some((a.ifindex, temp.public))
            })
            .collect();
        for (index, public) in due {
            self.dirty = true;
            self.create_temporary(index, public, now, 0);
        }
    }
}
