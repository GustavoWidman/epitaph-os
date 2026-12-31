//! What connections get of the memory that is for their windows.

use alloc::{sync::Arc, vec::Vec};
use core::net::{Ipv4Addr, SocketAddr};

use ::nfsd::limits::{Limits, WINDOW};

use super::{
    connection::{prepare, Connection, Row},
    traffic::{Bell, Traffic},
};
use crate::{
    inet::{tcp::TcpSocket, Family, Owner},
    namespace::NetNs,
    test::{check, Test, TestResult},
};

pub(crate) const TESTS: &[Test] = &[("windows_are_shared", windows_are_shared)];

/// A connection has a wide window only as long as it has a session. All of them
/// together get no more than there is, the first ones leave something for others,
/// and one for which nothing is left goes on as it was.
fn windows_are_shared() -> TestResult {
    let limits = Limits::of(1 << 30);
    let traffic = Arc::new(Traffic::new(&limits, Arc::new(Bell::default())));
    let row = Arc::new(Row::new());
    let new = || {
        let (owner, group) = (Owner::default(), Arc::default());
        let socket = TcpSocket::opened(Family::V4, owner, NetNs::INITIAL, group, None);
        prepare(&socket, &limits);
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        Connection::new(socket, peer, &row, &traffic, 0).map_err(|_| "no connection")
    };
    let own = WINDOW as usize;
    let window = |of: &Connection| of.socket().options().common.receive_buffer.unwrap_or(0);

    let first = new()?;
    check(window(&first) == own, "a stranger has a wide window")?;
    first.set_has_session(true);
    let whole = window(&first);
    check(whole == own + limits.message(), "no room for a request")?;
    first.set_has_session(true);
    check(window(&first) == whole, "a second request widens it again")?;

    let mut others = Vec::new();
    let mut taken = whole - own;
    for _ in 0..128 {
        let next = new()?;
        next.set_has_session(true);
        check(window(&next) >= own, "a session makes the window smaller")?;
        taken += window(&next) - own;
        others.push(next);
    }
    check(taken <= limits.windows, "more than there is")?;
    let last = others.last().ok_or("no connections")?;
    check(window(last) < own + 16, "too much was left")?;

    others.clear();
    first.set_has_session(false);
    check(window(&first) == own, "it stays wide without a session")?;
    let next = new()?;
    next.set_has_session(true);
    check(window(&next) == whole, "not all came back")
}
