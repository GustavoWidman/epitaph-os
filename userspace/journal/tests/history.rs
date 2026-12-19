use journal::format::{Encoder, Layout};
use journal::history::{inspect, Head, State};
use unit::journal::Id;
use unit::manager::Clock;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16]).unwrap()
}
fn sample() -> Vec<u8> {
    let layout = Layout::new(id(1), id(2), id(3), 1 << 20, 4096).unwrap();
    let mut image = vec![0; layout.minimum()];
    layout.initialize(&mut image).unwrap();
    assert_eq!(
        inspect(&image[..272], image.len() as u64, id(2)),
        State::Empty
    );
    let mut overlap = image[..272].to_vec();
    overlap[104..112].copy_from_slice(&304u64.to_le_bytes());
    assert_eq!(inspect(&overlap, image.len() as u64, id(2)), State::Suspect);
    let mut enc = Encoder::new(layout);
    let plan = enc
        .plan(
            &image,
            7,
            Clock {
                realtime: 20,
                monotonic: 10,
            },
            [b"MESSAGE=ok".as_slice()],
        )
        .unwrap();
    enc.publish(&mut image, plan).unwrap();
    image
}

#[test]
fn takeover_rejects_malformed_offsets_and_unclean_states() {
    let mut image = sample();
    let len = image.len() as u64;
    let header = &mut image[..272];
    assert_eq!(
        inspect(header, len, id(2)),
        State::Closed(Head {
            domain: id(3),
            sequence: 7,
            realtime: 20
        })
    );
    for n in 0..272 {
        assert_eq!(inspect(&header[..n], len, id(2)), State::Suspect);
    }
    for (slot, value) in [
        (96, u64::MAX),
        (104, 0),
        (112, u64::MAX),
        (120, 3),
        (128, 1),
        (136, len),
        (144, u64::MAX),
        (152, len),
        (168, 0),
        (176, 3),
        (184, 0),
        (192, u64::MAX),
        (200, u64::MAX),
        (208, len),
        (256, u64::MAX),
        (264, 0),
    ] {
        let mut corrupt = header.to_vec();
        corrupt[slot..slot + 8].copy_from_slice(&value.to_le_bytes());
        assert_eq!(inspect(&corrupt, len, id(2)), State::Suspect, "{slot}");
    }
    for state in [1, 3, 255] {
        header[16] = state;
        assert_eq!(inspect(header, len, id(2)), State::Suspect);
    }
}

#[test]
fn unrecognized_headers_are_quarantined() {
    let image = sample();
    let len = image.len() as u64;
    for at in [0, 8, 12, 40] {
        let mut header = image[..272].to_vec();
        header[at] ^= 128;
        assert_eq!(inspect(&header, len, id(2)), State::Suspect, "offset {at}");
    }
    let mut larger = image[..272].to_vec();
    larger[88..96].copy_from_slice(&280u64.to_le_bytes());
    assert_eq!(inspect(&larger, len, id(2)), State::Suspect);
}
