//! The host side of the net boot: its network card, the HTTP and DNS
//! servers its tests reach, what they learn of them through
//! `/etc/test-net`, and the requests the host makes to the guest's own
//! server through the forwarded port.

use std::time::Instant;

use super::boot::Hook;
use crate::net::{self, Card, Server};

/// The test that leases the address the others use, which runs first.
pub(crate) const FIRST_TEST: &str = "dhcp";
/// The host's requests to the guest's server, reported as a test.
pub(crate) const HOSTFWD_TEST: &str = "net::hostfwd_host";
/// The console line after which the guest's server answers.
const HOSTFWD_READY: &str = "net: hostfwd server ready";
/// What the guest's server serves: a copy of `/etc/test-net`.
const HOSTFWD_PAGE: &str = "/page";
/// The requests the host makes, a connection each, and the one after them
/// that tells the guest they are done.
const HOSTFWD_REQUESTS: u32 = 50;
const HOSTFWD_DONE: &str = "/done";

/// The servers of one boot, which stop when it is dropped.
pub(super) struct Host {
    big_md5: String,
    usb: bool,
    http: Server,
    dns: Server,
    /// The host port QEMU forwards to the guest's server.
    hostfwd: u16,
}

impl Host {
    pub(super) fn start(usb: bool) -> Result<Self, String> {
        Ok(Self {
            big_md5: net::md5(net::big())?,
            usb,
            http: Server::start(net::serve_http)?,
            dns: Server::start(net::serve_dns)?,
            hostfwd: net::free_port()?,
        })
    }

    pub(super) fn card(&self, model: net::Model) -> Card {
        Card {
            model,
            hostfwd: Some((self.hostfwd, net::GUEST_PORT)),
            dns: Some(self.dns.port()),
            has_others: matches!(model, net::Model::Virtio),
            ..Card::default()
        }
    }

    /// `/etc/test-net`: what the tests need to know, as `name=value` lines
    /// that a shell sources.
    pub(super) fn etc(&self) -> String {
        let mut page = format!(
            "mac={mac}\nhost={host}\nhttp_port={http}\nbig_path={big_path}\nbig_md5={md5}\n\
             small_path={small_path}\nsmall='{small}'\ndns_server={dns}\ndns_name={name}\n\
             guest_port={guest}\nhostfwd_ready='{ready}'\nhostfwd_page={page}\n\
             hostfwd_requests={requests}\nhostfwd_done={done}\n",
            mac = net::MAC,
            host = net::HOST,
            http = self.http.port(),
            big_path = net::BIG_PATH,
            md5 = self.big_md5,
            small_path = net::SMALL_PATH,
            small = String::from_utf8_lossy(net::SMALL).trim_end(),
            dns = net::DNS_SERVER,
            name = net::DNS_NAME,
            guest = net::GUEST_PORT,
            ready = HOSTFWD_READY,
            page = HOSTFWD_PAGE,
            requests = HOSTFWD_REQUESTS,
            done = HOSTFWD_DONE,
        );
        if self.usb {
            // The HTTP benchmark serves this shell file as a 1 KiB response.
            page.push('#');
            page.push_str(&" ".repeat(1023 - page.len()));
            page.push('\n');
        }
        page
    }

    /// Once the guest's server is up, GETs its page through the forwarded
    /// port, which must be `/etc/test-net` as [`Host::etc`] wrote it, and
    /// reports the rate as `bench hostfwd_get <requests/s> req/s`.
    pub(super) fn hooks(&self, name: &'static str) -> Vec<Hook> {
        let (port, page) = (self.hostfwd, self.etc());
        vec![Hook {
            name,
            line: HOSTFWD_READY,
            action: Box::new(move || {
                let start = Instant::now();
                for n in 0..HOSTFWD_REQUESTS {
                    let (status, body) = net::get(port, HOSTFWD_PAGE)
                        .map_err(|err| format!("request {n} failed: {err}"))?;
                    if status != 200 || body != page.as_bytes() {
                        return Err(format!(
                            "request {n} got status {status} and {} bytes, not the page",
                            body.len()
                        ));
                    }
                }
                let rate = f64::from(HOSTFWD_REQUESTS) / start.elapsed().as_secs_f64();
                net::get(port, HOSTFWD_DONE)?;
                Ok(format!("bench hostfwd_get {rate:.0} req/s"))
            }),
        }]
    }
}
