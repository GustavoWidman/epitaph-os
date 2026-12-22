use journal::handoff::{stop, Ack, Admission, Decoder, Gate, Notice, Queue, Response, FRAME};
use std::io;
use unit::journal::{Entry, Id, Identity, Origin, Sender};
use unit::manager::Clock;

fn push(q: &mut Queue, seq: u64, n: usize, priority: u8) {
    let id = Id::from_bytes([3; 16]).unwrap();
    let identity = Identity {
        boot: id,
        machine: id,
        hostname: "here".into(),
        stable: true,
    };
    let entry = Entry {
        clock: Clock {
            realtime: 100,
            monotonic: 22,
        },
        priority,
        origin: Origin::Process(Sender {
            pid: 3,
            uid: 1030,
            gid: 100,
        }),
        message: vec![0xff; n],
        ..Entry::default()
    };
    q.push(seq, &entry.into(), &identity);
}

fn packet(q: &mut Queue) -> Vec<u8> {
    let mut out = Vec::new();
    q.transmit(|data| {
        out.extend(data);
        Ok(())
    })
    .unwrap();
    assert!(out.len() <= FRAME);
    out
}

fn ack(sequence: u64) -> Ack {
    Ack {
        sequence,
        published: true,
        synced: false,
        errno: 0,
    }
}

#[test]
fn failed_sends_do_not_consume_fragments() {
    let mut q = Queue::default();
    push(&mut q, 9, 170000, 5);
    push(&mut q, 10, 6, 2);
    push(&mut q, 11, 7, 4);
    let mut first = Vec::new();
    q.transmit(|packet| {
        first.extend_from_slice(packet);
        Err(io::ErrorKind::WouldBlock.into())
    })
    .unwrap_err();
    assert_eq!(q.in_flight(), 0);
    let mut decoder = Decoder::default();
    let mut seen = Vec::new();
    let mut frames = 0;
    while q.pending() {
        let frame = packet(&mut q);
        if frames == 0 {
            assert_eq!(frame, first)
        }
        frames += 1;
        decoder
            .receive(&frame, |message| {
                seen.push(message.sequence);
                assert_eq!(
                    message.origin,
                    Origin::Process(Sender {
                        pid: 3,
                        uid: 1030,
                        gid: 100
                    })
                );
                if message.sequence == 9 {
                    assert_eq!(
                        message.fields[0],
                        [b"MESSAGE=".as_slice(), &vec![0xff; 170000]].concat()
                    )
                }
            })
            .unwrap();
    }
    assert_eq!(frames, 5);
    assert_eq!(seen, [9, 10, 11]);
    assert!(decoder.receive(&stop(), |_| panic!()).unwrap());
    assert!(q.acknowledge(ack(10)).is_err());
    q.acknowledge(ack(9)).unwrap();
    q.disconnect();
    assert_eq!(
        (q.count(), q.charged(), q.loss.uncertain, q.loss.urgent),
        (0, 0, 2, 1)
    );
}

#[test]
fn reconnect_restarts_a_partial_record_before_unsent_records() {
    let mut q = Queue::default();
    push(&mut q, 1, FRAME, 4);
    push(&mut q, 2, 0, 3);
    let first = packet(&mut q);
    let mut decoder = Decoder::default();
    decoder.receive(&first, |_| panic!()).unwrap();
    assert!(decoder.receive(&stop(), |_| panic!()).is_err());
    assert!(decoder.receive(&first, |_| panic!()).is_err());
    let charge = q.charged();
    q.disconnect();
    assert_eq!((q.count(), q.in_flight(), q.charged()), (2, 0, charge));
    assert_eq!((q.loss.records, q.loss.uncertain, q.loss.bytes), (0, 0, 0));
    let mut decoder = Decoder::default();
    let retry = packet(&mut q);
    assert_eq!(retry, first);
    decoder.receive(&retry, |_| panic!()).unwrap();
    decoder
        .receive(&packet(&mut q), |m| {
            assert_eq!(m.sequence, 1);
            assert_eq!(
                m.fields[0],
                [b"MESSAGE=".as_slice(), &vec![0xff; FRAME]].concat()
            );
        })
        .unwrap();
    q.acknowledge(ack(1)).unwrap();
    decoder
        .receive(&packet(&mut q), |m| assert_eq!(m.sequence, 2))
        .unwrap();
    q.acknowledge(Ack {
        published: false,
        errno: 28,
        ..ack(2)
    })
    .unwrap();
    assert_eq!((q.last_errno, q.loss.records, q.loss.uncertain), (28, 1, 0));
    assert_eq!((q.loss.first, q.loss.last, q.charged()), (2, 2, 0));
}

#[test]
fn records_that_no_file_took_go_to_the_next_writer() {
    let mut q = Queue::default();
    for seq in 1..=3 {
        push(&mut q, seq, 1, 5);
    }
    packet(&mut q);
    q.acknowledge(ack(1)).unwrap();
    q.rewind();
    assert_eq!((q.count(), q.in_flight(), q.loss.records), (2, 0, 0));
    let mut sequences = Vec::new();
    let mut decoder = Decoder::default();
    decoder
        .receive(&packet(&mut q), |m| sequences.push(m.sequence))
        .unwrap();
    assert_eq!(sequences, [2, 3]);
}

#[test]
fn both_queue_limits_keep_an_urgent_reserve() {
    for size in [1, 16384] {
        let mut q = Queue::default();
        for i in 1..=5000 {
            push(&mut q, i, size, 6)
        }
        let normal = q.count();
        assert!(normal <= 4032 && q.charged() <= (2 << 20) - (128 << 10));
        assert_eq!(q.loss.records, 5000 - normal as u64);
        for i in 5001..=5500 {
            push(&mut q, i, size, 2)
        }
        assert!(q.count() > normal && q.loss.urgent > 0);
        assert!(q.count() <= 4096 && q.charged() <= 2 << 20);
        let mut decoder = Decoder::default();
        let mut batch = 0;
        decoder.receive(&packet(&mut q), |_| batch += 1).unwrap();
        assert!(batch > 1 && batch <= 128);
    }
}

#[test]
fn only_complete_ordered_messages_cross_the_link() {
    let mut q = Queue::default();
    push(&mut q, 1, 1, 5);
    let frame = packet(&mut q);
    for n in 0..frame.len() {
        assert!(Decoder::default()
            .receive(&frame[..n], |_| panic!())
            .is_err())
    }
    for i in [0, 2, 4, 19, 20, 24] {
        let mut bad = frame.clone();
        bad[i] ^= 128;
        assert!(Decoder::default().receive(&bad, |_| panic!()).is_err());
    }
    for response in [
        Response::Batch {
            acks: vec![ack(1), ack(2)],
            sync: None,
            room: 3 << 30,
        },
        Response::Closed(0),
        Response::Unstored(24),
        Response::Warning("/etc/systemd/journald.conf:10: bad setting".into()),
        Response::Ready(Admission {
            store: true,
            read_kmsg: true,
            console: false,
            level: 7,
            console_level: 6,
            rate: Default::default(),
            warnings: 0,
        }),
    ] {
        let data = response.encode();
        assert_eq!(Response::parse(&data).unwrap(), response);
        for n in 0..data.len() {
            assert!(Response::parse(&data[..n]).is_err())
        }
    }
}

#[test]
fn first_policy_filters_pending_records_without_renumbering() {
    let mut q = Queue::default();
    push(&mut q, 1, 1, 6);
    push(&mut q, 2, 1, 3);
    let policy = Admission {
        store: true,
        read_kmsg: false,
        level: 3,
        console: false,
        console_level: 6,
        rate: Default::default(),
        warnings: 0,
    };
    q.configure(policy);
    assert_eq!(q.count(), 1);
    Decoder::default()
        .receive(&packet(&mut q), |m| assert_eq!(m.sequence, 2))
        .unwrap();
    q.acknowledge(ack(2)).unwrap();
    push(&mut q, 3, 1, 2);
    q.configure(Admission {
        store: false,
        ..policy
    });
    assert_eq!((q.count(), q.charged(), q.loss.records), (0, 0, 0));
}

#[test]
fn passed_records_have_bounded_tokens_and_ordered_decisions() {
    use journal::handoff::Passed;
    use unit::journal::{Description, Process, SourceTime};
    let sender = Sender {
        pid: 40,
        uid: 1002,
        gid: 100,
    };
    let clock = Clock {
        realtime: 100,
        monotonic: 11,
    };
    let mut process = Process::default();
    process.set_program(b"cat\n", b"/bin/cat", b"cat\0");
    for message in [
        Passed::Decode {
            token: 1,
            sender,
            source: SourceTime::Socket(86),
            known: Description {
                unit: Some("foo.service".into()),
                process: process.into(),
            },
        },
        Passed::Project {
            token: 1,
            priority: 4,
            identifier: "tag".into(),
            message: vec![0, 255, 10],
        },
        Passed::Release {
            token: 1,
            error: 22,
        },
    ] {
        let packet = message.encode();
        assert_eq!(Passed::parse(&packet).unwrap(), Some(message));
        for n in 0..packet.len() {
            assert!(Passed::parse(&packet[..n]).is_err())
        }
    }
    let mut q = Queue::default();
    assert!(q.reserve(1024));
    push(&mut q, 1, 10, 3);
    assert!(q.accept(
        2,
        2,
        &Entry {
            clock,
            ..Default::default()
        }
    ));
    push(&mut q, 3, 10, 3);
    let mut decoder = Decoder::default();
    decoder
        .receive(&packet(&mut q), |m| assert_eq!(m.sequence, 1))
        .unwrap();
    assert_eq!(
        Passed::parse(&packet(&mut q)).unwrap(),
        Some(Passed::Decide {
            token: 2,
            sequence: 2,
            clock
        })
    );
    q.release(1024);
    decoder
        .receive(&packet(&mut q), |m| assert_eq!(m.sequence, 3))
        .unwrap();
    for i in 1..=3 {
        q.acknowledge(ack(i)).unwrap()
    }
    assert_eq!(q.charged(), 0);
}

#[test]
fn a_sync_separates_batches_and_preserves_a_failed_fence() {
    use journal::handoff::{Control, Operation};
    let mut q = Queue::default();
    push(&mut q, 1, FRAME + 1, 5);
    push(&mut q, 2, 10, 5);
    q.through = Some(2);
    push(&mut q, 3, 10, 2);
    let mut decoder = Decoder::default();
    let mut seen = Vec::new();
    while q.pending() {
        decoder
            .receive(&packet(&mut q), |m| seen.push(m.sequence))
            .unwrap();
    }
    assert_eq!(seen, [1, 2]);
    for sequence in seen {
        q.acknowledge(ack(sequence)).unwrap();
    }
    let result = Control {
        stats: journal::handoff::RotationStats {
            rotations: 9,
            spare_hits: 2,
            spare_misses: 3,
            archive_joins: 5,
            join_ns: 9876543210,
        },
        id: 9,
        op: Operation::Sync,
        persistent: false,
        error: 5,
    };
    let batch = |control| Response::Batch {
        acks: vec![ack(1), ack(2)],
        sync: Some(control),
        room: 0,
    };
    let combined = batch(result).encode();
    assert_eq!(Response::parse(&combined).unwrap(), batch(result));
    for n in 0..combined.len() {
        assert!(Response::parse(&combined[..n]).is_err());
    }
    let rotate = Control {
        op: Operation::Rotate,
        ..result
    };
    assert!(Response::parse(&batch(rotate).encode()).is_err());
    let reply = result.encode();
    assert_eq!(Control::parse(&reply).unwrap(), Some(result));
    for n in 0..reply.len() {
        assert!(Control::parse(&reply[..n]).is_err());
    }
    assert_eq!((q.published, q.synced, q.count()), (2, 0, 1));
    q.through = None;
    decoder
        .receive(&packet(&mut q), |m| assert_eq!(m.sequence, 3))
        .unwrap();
    q.acknowledge(ack(3)).unwrap();
}

#[test]
fn urgent_lookahead_respects_packet_and_record_limits() {
    use journal::handoff::fits_batch;
    let mut queue = Queue::default();
    push(&mut queue, 1, 32, 6);
    push(&mut queue, 2, 32, 2);
    let frame = packet(&mut queue);
    assert!(fits_batch(&frame, FRAME - frame.len(), 126).unwrap());
    assert!(!fits_batch(&frame, FRAME - frame.len() + 1, 126).unwrap());
    assert!(!fits_batch(&frame, 0, 127).unwrap());
    assert!(!fits_batch(&stop(), 0, 0).unwrap());
    let mut ordinary = Queue::default();
    for seq in 1..=2 {
        push(&mut ordinary, seq, 32, 6);
    }
    let ordinary = packet(&mut ordinary);
    assert!(fits_batch(&ordinary, frame.len(), 2).unwrap());
    assert!(!fits_batch(&ordinary, 0, 127).unwrap());
    push(&mut queue, 3, FRAME, 2);
    assert!(!fits_batch(&packet(&mut queue), 0, 0).unwrap());
    assert!(!fits_batch(&packet(&mut queue), 0, 0).unwrap());
}

#[test]
fn dropped_records_account_for_all_payload_and_frame_bytes() {
    let mut q = Queue::default();
    push(&mut q, 1, 170000, 5);
    let charge = q.charged();
    assert!(q.reserve(1700000));
    push(&mut q, 2, 170000, 5);
    assert_eq!(q.loss.records, 1);
    assert_eq!(q.loss.bytes, charge as u64);
    assert_eq!(q.charged(), charge + 1700000);
}

/// Has the writer deal with `count` records.
fn work(q: &mut Queue, count: usize) {
    for _ in 0..count {
        let mut sequence = q.published + 1;
        if q.in_flight() == 0 {
            // A writer that died leaves a gap before this one.
            sequence = u64::from_le_bytes(packet(q)[8..16].try_into().unwrap());
        }
        q.acknowledge(ack(sequence)).unwrap();
    }
}

#[test]
fn programs_wait_for_a_writer_that_is_behind() {
    let mut q = Queue::default();
    let mut gate = Gate::default();
    let mut next = 0;
    // One with an old acknowledgement gets the whole time.
    let mut now = 100 * Gate::PATIENCE;
    let mut waits = 0;
    while next < 100_000 {
        gate.look(&q, now);
        while next < 100_000 && !gate.full(&q) {
            next += 1;
            push(&mut q, next, 20, 6);
        }
        if gate.full(&q) {
            waits += 1;
            // Whatever the manager has to say still fits.
            assert!(q.count() < 3200);
        }
        now += Gate::PATIENCE - 1;
        let some = q.count().min(1000);
        work(&mut q, some);
    }
    assert!(waits > 10);
    let rest = q.count();
    work(&mut q, rest);
    assert_eq!((q.published, q.loss.records), (100_000, 0));
}

#[test]
fn the_largest_packet_fits_beside_what_shuts_the_gate() {
    let mut q = Queue::default();
    let mut gate = Gate::default();
    let mut next = 0;
    while !gate.full(&q) {
        next += 1;
        push(&mut q, next, 256 << 10, 6);
    }
    assert_eq!(q.loss.records, 0);
}

#[test]
fn a_stalled_writer_frees_the_programs_until_it_goes_on() {
    let mut q = Queue::default();
    let mut gate = Gate::default();
    let mut next = 0;
    let mut fill = |q: &mut Queue, gate: &mut Gate| {
        for _ in 0..5000 {
            if gate.full(q) {
                return;
            }
            next += 1;
            push(q, next, 20, 6);
        }
    };
    fill(&mut q, &mut gate);
    let start = 7;
    gate.look(&q, start);
    assert_eq!(gate.deadline(), Some(start + Gate::PATIENCE));
    // Any progress counts.
    work(&mut q, 1);
    let start = start + Gate::PATIENCE - 1;
    gate.look(&q, start);
    gate.look(&q, start + Gate::PATIENCE - 1);
    assert!(gate.full(&q));
    gate.look(&q, start + Gate::PATIENCE);
    assert!(!gate.full(&q));
    assert_eq!(gate.deadline(), None);
    // A writer that died has not gone on either.
    q.disconnect();
    fill(&mut q, &mut gate);
    gate.look(&q, start + 9 * Gate::PATIENCE);
    assert!(!gate.full(&q) && q.loss.records > 0);
    work(&mut q, 1);
    gate.look(&q, start + 9 * Gate::PATIENCE);
    assert!(gate.full(&q));
    let rest = q.count();
    work(&mut q, rest);
    gate.look(&q, start + 9 * Gate::PATIENCE);
    assert!(!gate.full(&q));
}

#[test]
fn a_notice_of_lost_records_waits_for_a_store_that_works() {
    let mut q = Queue::default();
    let mut notice = Notice::default();
    let mut sequence = 0;
    let mut record = |q: &mut Queue, published| {
        sequence += 1;
        push(q, sequence, 20, 6);
        packet(q);
        let ack = Ack {
            published,
            ..ack(sequence)
        };
        q.acknowledge(ack).unwrap();
    };
    assert_eq!(notice.due(&q), None);
    record(&mut q, false);
    assert_eq!(notice.due(&q), Some(0));
    let text = notice.tell(&q, 50);
    assert!(text.contains(" 1 records, 1 since boot"), "{text}");
    assert_eq!(notice.due(&q), None);
    // The store takes none of them: each is another loss.
    let mut now = 50;
    let mut waits = Vec::new();
    for _ in 0..4 {
        record(&mut q, false);
        let due = notice.due(&q).unwrap();
        waits.push((due - now) / 1_000_000);
        now = due;
        notice.tell(&q, now);
    }
    assert_eq!(waits, [1, 2, 4, 8]);
    record(&mut q, false);
    record(&mut q, true);
    assert_eq!(notice.due(&q), Some(now + 1_000_000));
    let text = notice.tell(&q, now + 1_000_000);
    assert!(text.contains(" 1 records, 6 since boot"), "{text}");
    record(&mut q, true);
    assert_eq!(notice.due(&q), None);
}
