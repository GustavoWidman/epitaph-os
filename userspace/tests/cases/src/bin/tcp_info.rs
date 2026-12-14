//! `TCP_INFO` of a listener and of a connection that moved 1 MiB each way,
//! and the socket, TCP and IP options read back after they are set.

use std::fmt::Debug;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::net::*;

const EXCHANGE: usize = 1 << 20;

fn main() {
    let listener = must(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let addr = must(listener.local_addr(), "getsockname");
    let info = tcp_info(&listener);
    if info.state != TCP_LISTEN {
        fail(format!(
            "tcpi_state of a listener is {}, expected TCP_LISTEN {TCP_LISTEN}",
            info.state
        ));
    }
    expect_int(
        &listener,
        SOL_SOCKET,
        SO_ACCEPTCONN,
        1,
        "SO_ACCEPTCONN of a listener",
    );
    must(
        set_int(&listener, IPPROTO_TCP, TCP_DEFER_ACCEPT, 1),
        "setsockopt(TCP_DEFER_ACCEPT)",
    );

    let server = thread::spawn(move || {
        let (mut stream, _) = must(listener.accept(), "accept");
        let mut data = vec![0u8; EXCHANGE];
        must(stream.read_exact(&mut data), "server: read 1 MiB");
        must(stream.write_all(&data), "server: write 1 MiB");
        stream
    });
    let mut client = must(TcpStream::connect(addr), "connect");
    let data = pattern(1, EXCHANGE);
    must(client.write_all(&data), "client: write 1 MiB");
    let mut echo = vec![0u8; EXCHANGE];
    must(client.read_exact(&mut echo), "client: read 1 MiB");
    if echo != data {
        fail("the 1 MiB echo differs");
    }
    let server = server
        .join()
        .unwrap_or_else(|_| fail("the server thread panicked"));

    connection_info(&client);
    identity(&client);
    int_options(&client);
    struct_options(&client);
    receive_timeout(&server);
    buffer_sizes(&client);
}

fn tcp_info(socket: &impl AsRawFd) -> TcpInfo {
    must(
        get_opt(socket, IPPROTO_TCP, TCP_INFO),
        "getsockopt(TCP_INFO)",
    )
}

fn expect_int(socket: &impl AsRawFd, level: i32, name: i32, want: i32, what: &str) {
    let got = must(get_int(socket, level, name), &format!("getsockopt({what})"));
    if got != want {
        fail(format!("{what} reads {got}, expected {want}"));
    }
}

fn connection_info(client: &TcpStream) {
    let info = tcp_info(client);
    let checks = [
        (
            info.state == TCP_ESTABLISHED,
            "tcpi_state is TCP_ESTABLISHED",
        ),
        (info.rtt > 0, "tcpi_rtt is nonzero"),
        (info.snd_mss > 0, "tcpi_snd_mss is nonzero"),
        (info.rcv_mss > 0, "tcpi_rcv_mss is nonzero"),
        (info.snd_cwnd > 0, "tcpi_snd_cwnd is nonzero"),
    ];
    for (ok, what) in checks {
        if !ok {
            fail(format!("after a 1 MiB exchange, expected {what}: {info:?}"));
        }
    }
}

fn identity(client: &TcpStream) {
    expect_int(client, SOL_SOCKET, SO_TYPE, SOCK_STREAM, "SO_TYPE");
    expect_int(client, SOL_SOCKET, SO_DOMAIN, AF_INET, "SO_DOMAIN");
    expect_int(client, SOL_SOCKET, SO_PROTOCOL, IPPROTO_TCP, "SO_PROTOCOL");
    expect_int(
        client,
        SOL_SOCKET,
        SO_ACCEPTCONN,
        0,
        "SO_ACCEPTCONN of a connection",
    );
    expect_int(client, IPPROTO_IP, IP_TTL, 64, "IP_TTL by default");
}

/// Options that read back the `int` they were set to.
fn int_options(client: &TcpStream) {
    let options = [
        (IPPROTO_TCP, TCP_NODELAY, 1, "TCP_NODELAY"),
        (IPPROTO_TCP, TCP_CORK, 1, "TCP_CORK"),
        (IPPROTO_TCP, TCP_CORK, 0, "TCP_CORK cleared"),
        (IPPROTO_TCP, TCP_KEEPIDLE, 30, "TCP_KEEPIDLE"),
        (IPPROTO_TCP, TCP_KEEPINTVL, 5, "TCP_KEEPINTVL"),
        (IPPROTO_TCP, TCP_KEEPCNT, 4, "TCP_KEEPCNT"),
        (SOL_SOCKET, SO_KEEPALIVE, 1, "SO_KEEPALIVE"),
        (IPPROTO_IP, IP_TOS, 0x10, "IP_TOS"),
        (IPPROTO_IP, IP_TTL, 32, "IP_TTL"),
    ];
    for (level, name, value, what) in options {
        must(
            set_int(client, level, name, value),
            &format!("setsockopt({what}, {value})"),
        );
        expect_int(client, level, name, value, what);
    }
}

fn round_trip<T: Copy + Default + Debug + PartialEq>(
    socket: &impl AsRawFd,
    level: i32,
    name: i32,
    value: T,
    what: &str,
) {
    must(
        set_opt(socket, level, name, &value),
        &format!("setsockopt({what})"),
    );
    let got: T = must(get_opt(socket, level, name), &format!("getsockopt({what})"));
    if got != value {
        fail(format!("{what} set to {value:?} reads back as {got:?}"));
    }
}

fn struct_options(client: &TcpStream) {
    let linger = Linger {
        onoff: 1,
        seconds: 5,
    };
    round_trip(client, SOL_SOCKET, SO_LINGER, linger, "SO_LINGER");
    timeout_round_trip(client, SO_SNDTIMEO, 250, "SO_SNDTIMEO");
}

/// Sets a timeout of `ms` and reads it back. Linux keeps timeouts in clock
/// ticks, rounding up, so 250 ms reads back as 252 ms with 250 ticks a
/// second; a tick is at most 10 ms.
fn timeout_round_trip(socket: &impl AsRawFd, name: i32, ms: u64, what: &str) {
    let set = Duration::from_millis(ms);
    must(
        set_opt(socket, SOL_SOCKET, name, &Timeval::of(set)),
        &format!("setsockopt({what}, {ms} ms)"),
    );
    let got: Timeval = must(
        get_opt(socket, SOL_SOCKET, name),
        &format!("getsockopt({what})"),
    );
    let read = Duration::from_secs(got.sec as u64) + Duration::from_micros(got.usec as u64);
    if !(set..set + Duration::from_millis(10)).contains(&read) {
        fail(format!(
            "{what} set to {ms} ms reads back as {got:?}, expected {ms} ms up to a 10 ms tick more"
        ));
    }
}

/// A receive with a 100 ms `SO_RCVTIMEO` on a socket nothing arrives on.
fn receive_timeout(server: &TcpStream) {
    timeout_round_trip(server, SO_RCVTIMEO, 100, "SO_RCVTIMEO");
    let mut buf = [0u8; 16];
    let start = Instant::now();
    let result = recv(server, &mut buf, 0);
    let took = start.elapsed();
    must_fail(result, EAGAIN, "recv past a 100 ms SO_RCVTIMEO");
    // A wait of whole clock ticks starts part of the way into the first, so
    // it may end up to a tick, at most 10 ms, short of the time asked for.
    if !(Duration::from_millis(90)..=Duration::from_millis(1000)).contains(&took) {
        fail(format!(
            "recv with a 100 ms SO_RCVTIMEO gave up after {} ms, expected 90 to 1000",
            took.as_millis()
        ));
    }
}

/// Linux doubles the size asked for, to leave room for its bookkeeping.
fn buffer_sizes(client: &TcpStream) {
    for (name, what) in [(SO_RCVBUF, "SO_RCVBUF"), (SO_SNDBUF, "SO_SNDBUF")] {
        let size = 64 << 10;
        must(
            set_int(client, SOL_SOCKET, name, size),
            &format!("setsockopt({what}, {size})"),
        );
        let got = must(
            get_int(client, SOL_SOCKET, name),
            &format!("getsockopt({what})"),
        );
        if got < size {
            fail(format!(
                "{what} set to {size} reads back as {got}, expected at least {size}"
            ));
        }
    }
}
