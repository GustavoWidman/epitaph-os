//! Duplicate address detection (RFC 4862 section 5.4). Send probes after
//! publishing the tentative address so even a synchronous reply can find it.
use super::*;
use address_flags::*;
use net::wire::ndp::Nonce;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Dad {
    pub at: net::Instant,
    left: i32,
    nonce: Option<Nonce>,
}

impl Config {
    pub fn optimistic(&self, link: &Link) -> bool {
        self.conf6.all.get(V6::OptimisticDad) != 0 || link.conf6.get(V6::OptimisticDad) != 0
    }

    pub fn use_optimistic(&self, link: &Link) -> bool {
        self.optimistic(link)
            && (self.conf6.all.get(V6::UseOptimistic) != 0
                || link.conf6.get(V6::UseOptimistic) != 0)
    }

    fn accept_dad(&self, link: &Link) -> i32 {
        self.conf6
            .all
            .get(V6::AcceptDad)
            .max(link.conf6.get(V6::AcceptDad))
    }

    pub(super) fn begin_dad(&self, address: &mut Address) {
        let Some(link) = self.link(address.ifindex) else {
            return;
        };
        let left = link.conf6.get(V6::DadTransmits);
        address.flags &= !(TENTATIVE | DADFAILED);
        address.dad = None;
        if address.flags & NODAD != 0
            || link.interface.kind != Kind::Ethernet
            || matches!(link.interface.what(), What::Dummy)
            || self.accept_dad(link) < 1
            || left <= 0
        {
            address.flags &= !OPTIMISTIC;
            return;
        }
        address.flags |= TENTATIVE;
        if !link.is_up() {
            return;
        }
        let mut delay = [0; 4];
        if address.flags & OPTIMISTIC == 0 {
            crate::random::fill(&mut delay);
        }
        let at = inet::now() + Duration::from_millis(u64::from(u32::from_ne_bytes(delay) % 1000));
        let enhanced =
            self.conf6.all.get(V6::EnhancedDad) != 0 || link.conf6.get(V6::EnhancedDad) != 0;
        let nonce = enhanced.then(|| {
            let mut bytes = [0; 6];
            while bytes == [0; 6] {
                crate::random::fill(&mut bytes);
            }
            bytes
        });
        address.dad = Some(Dad { at, left, nonce });
    }
}

impl Draft {
    pub(super) fn run_dad(&mut self, now: net::Instant) {
        let mut ready = Vec::new();
        for address in &mut self.config.addresses {
            let Some(dad) = &mut address.dad else {
                continue;
            };
            if dad.at > now {
                continue;
            }
            self.dirty = true;
            let IpAddr::V6(target) = address.addr else {
                continue;
            };
            if dad.left > 0 {
                dad.left -= 1;
                dad.at = now + Duration::from_secs(1);
                self.effects
                    .push(Effect::Probe(address.ifindex, target, dad.nonce));
            } else {
                address.dad = None;
                address.flags &= !(TENTATIVE | OPTIMISTIC);
                ready.push(*address);
            }
        }
        for address in ready {
            let Some(link) = self.config.link(address.ifindex).cloned() else {
                continue;
            };
            self.changes.push(Change::NewAddress(address));
            self.add_address_routes(&link, &address);
            if address.scope == scope::LINK {
                self.effects.push(Effect::SolicitRouters(link.interface));
            }
        }
    }

    pub fn duplicate(
        &mut self,
        index: u32,
        target: Ipv6Addr,
        nonce: Option<Nonce>,
    ) -> Result<(), Errno> {
        let Some(link) = self.config.link(index).cloned() else {
            return Ok(());
        };
        let Some(address) = self
            .config
            .addresses
            .iter_mut()
            .find(|a| a.ifindex == index && a.addr == IpAddr::V6(target) && a.dad.is_some())
        else {
            return Ok(());
        };
        // RFC 7527: the link reflected our own solicitation.
        if nonce.is_some() && address.dad.and_then(|dad| dad.nonce) == nonce {
            return Ok(());
        }
        address.dad = None;
        let optimistic = address.flags & OPTIMISTIC != 0;
        address.flags = address.flags & !OPTIMISTIC | DADFAILED;
        let failed = *address;
        if optimistic {
            self.drop_routes(|r| {
                r.oif == index && r.kind == RouteKind::Local && r.dst.addr() == failed.addr
            });
        }
        if failed.flags & STABLE_PRIVACY == 0
            && self.config.accept_dad(&link) > 1
            && target == slaac::link_local(link.interface.mac)
        {
            return self.configure_v6(Whose::Interface(index), V6::DisableIpv6, 1);
        }
        if failed.flags & PERMANENT != 0 {
            self.changes.push(Change::NewAddress(failed));
        } else {
            self.remove_address(&failed)?;
        }
        if let Some(temp) = failed.temporary {
            self.create_temporary(index, temp.public, inet::now(), failed.attempt + 1);
        } else if failed.flags & STABLE_PRIVACY != 0
            && failed.attempt < 3
            && self.config.room_for_address(&link)
        {
            if let Some(addr) = self.stable_address(&link, target, (failed.attempt + 1) as u8) {
                let replacement = Address {
                    addr: addr.into(),
                    attempt: failed.attempt + 1,
                    ..failed
                };
                if self.config.address(index, replacement.addr).is_none() {
                    self.assign_address(&link, replacement, inet::now());
                }
            }
        }
        Ok(())
    }
}
