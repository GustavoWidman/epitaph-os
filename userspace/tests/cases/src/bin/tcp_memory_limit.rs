//! The last mark of `net.ipv4.tcp_mem` holds for all TCP sockets together: past
//! it a connection gets no more than it takes to go on, and each one does go on.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread::scope;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::networks::*;
use cases::tcp_memory::*;
use cases::tcp_peer::{Scene, ACK, PATIENCE, SILENCE};
use cases::turns::is_epitaph;

/// How many connections nobody reads.
const COUNT: usize = 16;
/// What a connection may have past the mark at each end: a packet and a little.
const EACH: usize = 2 * (64 << 10) / PAGE + 2;
/// What a segment past a gap has, and how many of them there are.
const SEGMENT: usize = 1000;
const SEGMENTS: usize = 40;

fn main() {
    let scene = Scene::default();
    scene.machine.raise("lo");
    for segments in [false, true] {
        all_go_on(&scene.machine, segments);
    }
    let door = scene.listen();
    for from in [0, 1] {
        unread(&scene, &door, from);
    }
}

fn listen(machine: &Machine) -> TcpListener {
    machine.on(|| must(TcpListener::bind("127.0.0.1:0"), "listen"))
}

/// Many connections want more than there is. They stay below the mark, another
/// one still works, and all data arrives once somebody reads.
fn all_go_on(machine: &Machine, segments: bool) {
    let before = pages();
    let listener = listen(machine);
    let (writers, wanted) = full(machine, &listener, COUNT, segments);
    drop((writers, listener));
    let gone = || pages() <= before + late(COUNT);
    eventually("the first ones gone", gone);

    let limit = before + wanted / 4;
    let kept = Kept::limit(limit);
    let most = limit + limit / 8 + COUNT * EACH + late(COUNT);
    let what = format!("segments {segments}: {wanted} pages wanted, {limit} allowed");
    assert!(most < before + wanted, "{what}: {most} show nothing");

    let listener = listen(machine);
    let address = must(listener.local_addr(), "an address");
    let data: Vec<u8> = (0..251).cycle().take(251 << 8).collect();
    let mut ends: Vec<(TcpStream, usize, TcpStream)> = Vec::new();
    for _ in 0..COUNT {
        let mut writer = writer(machine, address, segments);
        let written = fill(&mut writer, &data);
        ends.push((writer, written, must(listener.accept(), "accept").0));
    }
    // What was dropped comes again in this time, and may not stay either.
    let until = Instant::now() + Duration::from_secs(1);
    while Instant::now() < until {
        let now = pages();
        assert!(now <= most, "{what}: {now} pages, at most {most}");
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut near = writer(machine, address, segments);
    let mut far = must(listener.accept(), "accept").0;
    for end in [&near, &far] {
        must(end.set_read_timeout(Some(4 * PATIENCE)), "a timeout");
    }
    for byte in 0..20 {
        let mut heard = [0];
        must(near.write_all(&[byte]), "a request");
        must(far.read_exact(&mut heard), "the request");
        must(far.write_all(&heard), "an answer");
        must(near.read_exact(&mut heard), "the answer");
        expect(heard, [byte], "an echo");
    }

    // Both ends stay open until all is read: Linux resets a connection that is
    // closed with data on its way while there is no memory.
    scope(|scope| {
        for (writer, written, reader) in &mut ends {
            let written = *written;
            let data = &data;
            let total = written + (256 << 10);
            must(writer.set_nonblocking(false), "blocking");
            scope.spawn(move || {
                let mut at = written;
                while at < total {
                    let from = at % data.len();
                    let to = data.len().min(from + total - at);
                    at += must(writer.write(&data[from..to]), "write");
                }
                must(writer.shutdown(Shutdown::Write), "shutdown");
            });
            scope.spawn(move || {
                let time = reader.set_read_timeout(Some(12 * PATIENCE));
                must(time, "a timeout");
                let mut all = Vec::new();
                must(reader.read_to_end(&mut all), "read");
                expect(all.len(), total, "the bytes read");
                let same = all.chunks(data.len()).all(|part| data.starts_with(part));
                assert!(same, "other bytes");
            });
        }
    });
    drop((kept, ends));
    eventually("all gone", gone);
}

/// The pages of all sockets once no acknowledgment changes them any more.
fn settled() -> usize {
    let mut last = pages();
    loop {
        std::thread::sleep(SILENCE);
        let now = pages();
        if now == last {
            return now;
        }
        last = now;
    }
}

/// A peer sends more than the program reads, from the segment `from` on: all of
/// it in order, or past a gap. Of the first the socket keeps one segment, of the
/// others none, and the connection goes on where it left off.
fn unread(scene: &Scene, door: &TcpListener, from: usize) {
    let listener = listen(&scene.machine);
    let (writers, _) = full(&scene.machine, &listener, 1, true);
    let (mut peer, mut stream) = scene.connect(door, 4000 + from as u16);
    must(stream.set_nonblocking(true), "nonblocking");
    let kept = Kept::limit(1);

    let data: Vec<u8> = (0..251).cycle().take(SEGMENT * SEGMENTS).collect();
    let first = peer.seq;
    let segment = |at: usize| &data[at..data.len().min(at + SEGMENT)];
    let before = settled();
    for at in (from * SEGMENT..data.len()).step_by(SEGMENT) {
        peer.say(ACK, first + at as u32, peer.stamp, segment(at));
    }
    // Linux takes a few in order, and drops those past a gap without an answer.
    let taken = match from {
        0 if is_epitaph() => SEGMENT,
        0 => data.len(),
        _ => 0,
    };
    let mut answers = 0;
    while let Some(heard) = peer.hear(SILENCE) {
        expect(heard.flags, ACK, "an answer");
        let to = heard.ack.wrapping_sub(first) as usize;
        assert!(to <= taken, "from {from}: {to} bytes taken");
        answers += 1;
    }
    let dropped = SEGMENTS - 1;
    assert!(
        !is_epitaph() || answers >= dropped,
        "from {from}: {answers} answers"
    );
    let now = pages();
    let more = if is_epitaph() { 1 } else { late(1) };
    assert!(
        now <= before + more,
        "from {from}: {before} pages, now {now}"
    );

    let mut all: Vec<u8> = Vec::new();
    let until = Instant::now() + 4 * PATIENCE;
    while all.len() < data.len() {
        assert!(Instant::now() < until, "{} bytes in time", all.len());
        let at = all.len();
        peer.seq = first + at as u32;
        peer.say(ACK, peer.seq, peer.stamp, segment(at));
        let mut part = vec![0; data.len()];
        eventually("the next bytes", || match stream.read(&mut part) {
            Ok(count) => {
                let alone = !is_epitaph() || count <= SEGMENT;
                assert!(alone, "from {from}: {count} bytes, more than came last");
                all.extend(&part[..count]);
                count > 0
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => false,
            Err(error) => cases::fail(format!("read: {error}")),
        });
    }
    assert!(all == data, "other bytes");
    drop((kept, writers));
}
