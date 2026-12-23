//! The requests about nexthops, objects that several routes may share. This
//! kernel has none and makes none, so a dump is empty and none has the id
//! that a request names. The checks and errors are those of Linux's
//! `nexthop.c`, which reads each of these requests as strictly as others
//! under `NETLINK_GET_STRICT_CHK`.

use alloc::vec::Vec;

use abi::Errno;
use net::netlink::{kind, nha, Attributes, Header, Message, NexthopBody};

use super::request::{parse, refuse, Dump, Result};

/// The body and attributes of `request`, which has none but `known`.
fn read<'a>(request: &Message<'a>, known: &[u16]) -> Result<(NexthopBody, Attributes<'a>)> {
    let Ok((body, attributes)) = parse(request) else {
        return refuse(Errno::EINVAL, "Invalid header length");
    };
    if attributes.iter().any(|(kind, _)| !known.contains(&kind)) {
        return refuse(Errno::EINVAL, "Unknown attribute type");
    }
    let flags = attributes.u32(nha::OP_FLAGS)?.unwrap_or(0);
    if flags & !nha::KNOWN_OP_FLAGS != 0 {
        return refuse(Errno::EINVAL, "reserved bit set");
    }
    Ok((body, attributes))
}

/// Whether the body says no more than a family.
fn is_plain(body: &NexthopBody) -> bool {
    (body.scope, body.protocol, body.reserved, body.flags) == (0, 0, 0, 0)
}

/// Fails unless `request` names a nexthop by its id.
fn named<'a>(request: &Message<'a>, known: &[u16]) -> Result<Attributes<'a>> {
    let (body, attributes) = read(request, known)?;
    if !is_plain(&body) {
        return refuse(Errno::EINVAL, "Invalid values in header");
    }
    match attributes.u32(nha::ID)? {
        None => refuse(Errno::EINVAL, "Nexthop id is missing"),
        Some(0) => refuse(Errno::EINVAL, "Invalid nexthop id"),
        Some(_) => Ok(attributes),
    }
}

/// The nexthop a request to tell of one or to delete one names.
pub(super) fn find(request: &Message) -> Result<()> {
    let known = match request.header.kind {
        kind::DEL_NEXTHOP => &[nha::ID][..],
        _ => &[nha::ID, nha::OP_FLAGS],
    };
    named(request, known)?;
    Err(Errno::ENOENT.into())
}

/// The bucket of a resilient group of nexthops.
pub(super) fn find_bucket(request: &Message) -> Result<()> {
    let attributes = named(request, &[nha::ID, nha::RES_BUCKET])?;
    let Some(bucket) = attributes.nested(nha::RES_BUCKET) else {
        return refuse(Errno::EINVAL, "Bucket information is missing");
    };
    if bucket.u16(nha::BUCKET_INDEX)?.is_none() {
        return refuse(Errno::EINVAL, "Bucket index is missing");
    }
    Err(Errno::ENOENT.into())
}

/// Checks what a dump of nexthops, or of their buckets, is to list.
fn check(body: &NexthopBody, attributes: &Attributes) -> Result<()> {
    let past = |index: Option<u32>| index.is_some_and(|index| i32::try_from(index).is_err());
    if past(attributes.u32(nha::OIF)?) {
        return refuse(Errno::EINVAL, "Invalid device index");
    }
    if past(attributes.u32(nha::MASTER)?) {
        return refuse(Errno::EINVAL, "Invalid master device index");
    }
    if !is_plain(body) {
        let why = "Invalid values in header for nexthop dump request";
        return refuse(Errno::EINVAL, why);
    }
    Ok(())
}

pub(super) fn dump(request: &Message, header: Header) -> Result<Dump> {
    let known = [nha::OIF, nha::GROUPS, nha::MASTER, nha::FDB, nha::OP_FLAGS];
    let (body, attributes) = read(request, &known)?;
    check(&body, &attributes)?;
    Ok(empty(header))
}

pub(super) fn dump_buckets(request: &Message, header: Header) -> Result<Dump> {
    let known = [nha::ID, nha::OIF, nha::MASTER, nha::RES_BUCKET];
    let (body, attributes) = read(request, &known)?;
    let id = attributes.u32(nha::ID)?;
    let bucket = attributes.nested(nha::RES_BUCKET);
    let of = bucket.map_or(Ok(None), |bucket| bucket.u32(nha::BUCKET_NEXTHOP))?;
    if id == Some(0) || of == Some(0) {
        return refuse(Errno::EINVAL, "Invalid nexthop id");
    }
    check(&body, &attributes)?;
    match id {
        Some(_) => Err(Errno::ENOENT.into()),
        None => Ok(empty(header)),
    }
}

fn empty(header: Header) -> Dump {
    Dump::new(header, Vec::<()>::new(), |_, _, ()| true)
}
