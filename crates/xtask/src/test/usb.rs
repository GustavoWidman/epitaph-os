//! What the guest of the USB boots has done to its machine from outside.

use crate::monitor::Monitor;

const PREFIX: &str = "usb-test ";

/// The step that `line` of the console asks for.
pub(super) fn asked(line: &str) -> Option<&str> {
    line.trim().strip_prefix(PREFIX)
}

pub(super) fn run(monitor: &Monitor, step: &str) -> Result<(), String> {
    let command = match step {
        "keyboard" => {
            r#"{"execute":"device_add","arguments":{"driver":"usb-kbd","bus":"xhci.0","port":"3","id":"keyboard"}}"#
        }
        "type" => {
            r#"{"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":"a"}],"hold-time":450}}"#
        }
        "remove-keyboard" => r#"{"execute":"device_del","arguments":{"id":"keyboard"}}"#,
        "disk" => {
            r#"{"execute":"device_add","arguments":{"driver":"usb-storage","bus":"xhci.0","port":"4","id":"removable","drive":"stick"}}"#
        }
        "remove-network" => r#"{"execute":"device_del","arguments":{"id":"nic0"}}"#,
        "remove-disk" => r#"{"execute":"device_del","arguments":{"id":"removable"}}"#,
        _ => return Err(format!("unknown step of a USB test: {step}")),
    };
    monitor.connect()?.run(command)
}
