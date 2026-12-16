use abi::Errno;
use uevent::{Action, Event, Request};

const UUID: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

fn disk(action: Action) -> Event<'static> {
    Event {
        action,
        path: "devices/pci0000:00/0000:00:02.0/virtio1/block/vda",
        subsystem: "block",
        first: &[],
        keys: "MAJOR=254\nMINOR=0\nDEVNAME=vda\nMODALIAS=x\n",
    }
}

fn text(event: &Event, number: u64) -> String {
    String::from_utf8(event.message(number).unwrap()).unwrap()
}

#[test]
fn a_message_has_its_keys_in_order() {
    let first = ["SYNTH_UUID=0".to_string()];
    let event = Event {
        first: &first,
        ..disk(Action::Add)
    };
    assert_eq!(
        text(&event, 7),
        "add@/devices/pci0000:00/0000:00:02.0/virtio1/block/vda\0\
         ACTION=add\0\
         DEVPATH=/devices/pci0000:00/0000:00:02.0/virtio1/block/vda\0\
         SUBSYSTEM=block\0\
         SYNTH_UUID=0\0\
         MAJOR=254\0MINOR=0\0DEVNAME=vda\0MODALIAS=x\0\
         SEQNUM=7\0"
    );
}

#[test]
fn a_device_without_its_driver_names_no_module() {
    assert!(!text(&disk(Action::Unbind), 1).contains("MODALIAS"));
    assert!(text(&disk(Action::Bind), 1).contains("MODALIAS"));
}

#[test]
fn an_event_holds_so_much() {
    let keys = "A=1\n".repeat(600);
    let event = Event {
        keys: &keys,
        ..disk(Action::Change)
    };
    assert_eq!(event.message(1), Err(Errno::ENOMEM));
}

#[test]
fn a_request_names_an_action() {
    for action in Action::ALL {
        for end in ["", "\n", "\0"] {
            let text = format!("{}{end}", action.name());
            let request = Request::parse(text.as_bytes()).unwrap();
            assert_eq!(request.action, action);
            assert_eq!(request.keys, ["SYNTH_UUID=0"]);
        }
    }
}

#[test]
fn a_request_may_bring_keys() {
    let text = format!("change {UUID} A=1 reason2=Boot\n");
    let request = Request::parse(text.as_bytes()).unwrap();
    assert_eq!(request.action, Action::Change);
    let uuid = format!("SYNTH_UUID={UUID}");
    assert_eq!(
        request.keys,
        [&*uuid, "SYNTH_ARG_A=1", "SYNTH_ARG_reason2=Boot"]
    );
    let alone = Request::parse(format!("add {UUID}").as_bytes()).unwrap();
    assert_eq!(alone.keys, [uuid]);
}

#[test]
fn a_request_that_makes_no_sense_is_refused() {
    let bad_uuid = format!("add {}", UUID.replace('f', "g"));
    let cut = format!("add {}", &UUID[1..]);
    let dashes = format!("add {}", UUID.replace('-', "0"));
    for text in ["", "\n", "ad", "adds", "ADD", "add ", "add A=1", " add"] {
        let refused = Request::parse(text.as_bytes());
        assert_eq!(refused, Err(Errno::EINVAL), "{text:?}");
    }
    for text in [bad_uuid, cut, dashes] {
        let refused = Request::parse(text.as_bytes());
        assert_eq!(refused, Err(Errno::EINVAL), "{text:?}");
    }
    for keys in [
        " ", " A", " A=", " =1", " A=1 ", "  A=1", " A=1=2", " A_B=1",
    ] {
        let text = format!("add {UUID}{keys}");
        let refused = Request::parse(text.as_bytes());
        assert_eq!(refused, Err(Errno::EINVAL), "{text:?}");
    }
}
