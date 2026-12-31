//! The packet filter: nftables, connection tracking and address translation.
//!
//! Programs configure it with the netlink messages of `nf_tables`
//! ([`ruleset`]), `nft_compat` ([`compat`]) `ipset` ([`ipset`]) and `ctnetlink`
//! ([`conntrack`]). A batch of messages works on a copy of the ruleset that
//! shares what it leaves alone, and the kernel publishes the copy when the
//! whole batch is good. Packets run through the ruleset they find
//! published, without a lock.
//!
//! [`run`](hooks::Hooks::run) takes a packet through one of the hook places
//! on its way. What only the kernel knows, such as its routes, sockets and
//! interfaces, it asks of a [`Host`](context::Host).
//!
//! Nothing here sleeps or reads a clock. A packet may come in an interrupt,
//! which [`lock`] sees to.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod compat;
pub mod conntrack;
pub mod context;
pub mod data;
pub mod expr;
pub mod hooks;
pub mod ipset;
pub mod legacy;
mod listener;
pub mod lock;
pub mod log;
mod meter;
pub mod nflog;
pub mod queue;
pub mod recent;
pub mod record;
pub mod ruleset;
pub mod set;
pub mod wire;
