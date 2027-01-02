//! The PS/2 protocol against a controller that answers from a script.
use keymap::i8042::{self, Controller, ACK, ENABLE, RESEND, ROUTE_MOUSE};
use std::collections::VecDeque;

#[derive(Default)]
struct Fake {
    replies: VecDeque<Option<u8>>,
    commands: Vec<u8>,
    data: Vec<u8>,
}

impl Controller for Fake {
    fn command(&mut self, byte: u8) -> Option<()> {
        self.commands.push(byte);
        Some(())
    }

    fn data(&mut self, byte: u8) -> Option<()> {
        self.data.push(byte);
        Some(())
    }

    fn response(&mut self) -> Option<u8> {
        self.replies.pop_front().expect("unexpected read")
    }
}

#[test]
fn faulty_diagnostics_still_enable_scanning() {
    for (index, failure, warning) in [
        (0, Some(0xfc), "self test"),
        (0, None, "self test"),
        (1, Some(1), "port test"),
        (1, None, "port test"),
        (3, Some(0xfc), "set 2"),
        (4, None, "set 2"),
    ] {
        let mut port = Fake {
            replies: [0x55, 0, ACK, ACK, ACK, ACK].map(Some).into(),
            ..Fake::default()
        };
        port.replies[index] = failure;
        if index == 3 {
            port.replies.remove(4);
        }
        let mut warnings = Vec::new();
        i8042::keyboard(&mut port, |message| warnings.push(message.to_string())).unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains(warning));
        assert_eq!(port.data.last(), Some(&ENABLE));
        assert!(port.replies.is_empty());
    }
}

#[test]
fn only_the_rejected_byte_is_repeated() {
    let mut port = Fake::default();
    port.replies.extend([ACK, RESEND, RESEND, ACK].map(Some));
    port.device(false, &[0xf0, 2]).unwrap();
    assert_eq!(port.data, [0xf0, 2, 2, 2]);
}

#[test]
fn retries_are_bounded_and_routed_to_the_same_port() {
    let mut port = Fake::default();
    port.replies.extend([Some(RESEND); 3]);
    assert_eq!(port.device(true, &[ENABLE]), None);
    assert_eq!(port.data, [ENABLE; 3]);
    assert_eq!(port.commands, [ROUTE_MOUSE; 3]);
}
