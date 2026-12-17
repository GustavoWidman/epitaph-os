//! Read the guest's glyphs back from QEMU. Only the harness sends keys.
use crate::{
    monitor::{Commands, Monitor},
    picture::read_console,
};
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

fn wait(qmp: &mut Commands, picture: &Path, wanted: &str, log: &mut String) -> Result<(), String> {
    // QMP can sample a scanline while the display worker is painting.
    // Keep the first partial match in the log and require the complete text.
    let mut partial = false;
    let incomplete = format!("�{}", wanted.chars().skip(1).collect::<String>());
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        qmp.take_picture(picture)?;
        let text = read_console(picture)?;
        if text.contains(wanted) {
            log.push_str(&text);
            return Ok(());
        }
        if !partial {
            if let Some(line) = text.lines().find(|line| line.contains(&incomplete)) {
                log.push_str(&format!(
                    "partial screen while waiting for {wanted:?}: {line}\n"
                ));
                partial = true;
            }
        }
        if Instant::now() >= deadline {
            log.push_str(&text);
            return Err(format!("screen did not show {wanted:?}"));
        }
        thread::sleep(Duration::from_millis(120));
    }
}

fn press(qmp: &mut Commands, keys: &[&str]) -> Result<(), String> {
    let keys = keys
        .iter()
        .map(|name| format!(r#"{{"type":"qcode","data":"{name}"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    qmp.run(&format!(
        r#"{{"execute":"send-key","arguments":{{"keys":[{keys}],"hold-time":30}}}}"#
    ))?;
    thread::sleep(Duration::from_millis(50));
    Ok(())
}

fn line(qmp: &mut Commands, line: &str) -> Result<(), String> {
    for ch in line.chars() {
        let key = match ch {
            ' ' => "spc".to_string(),
            '/' => "slash".to_string(),
            _ => ch.to_string(),
        };
        press(qmp, &[&key])?;
    }
    press(qmp, &["ret"])
}

/// Kernel output and panic with no serial console selected.
pub(super) fn panic(
    monitor: &Monitor,
    dir: &Path,
    log: &mut String,
    usb: bool,
) -> Result<(), String> {
    let picture = dir.join("panic.ppm");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut qmp = loop {
        match monitor.connect() {
            Ok(commands) => break commands,
            Err(why) if Instant::now() >= deadline => return Err(why),
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    };
    wait(&mut qmp, &picture, "Epitaph kernel entered", log)?;
    wait(&mut qmp, &picture, "/ #", log)?;
    if usb {
        wait(&mut qmp, &picture, "Epitaph USB", log)?;
        thread::sleep(Duration::from_millis(200));
    }
    press(&mut qmp, &["alt", "print", "c"])?;
    wait(&mut qmp, &picture, "Epitaph panic", log)
}

/// A real getty and login, followed by the other console and back.
pub(super) fn login(monitor: &Monitor, dir: &Path, log: &mut String) -> Result<(), String> {
    let mut qmp = monitor.connect()?;
    let first = dir.join("tty1.ppm");
    let second = dir.join("tty2.ppm");
    wait(&mut qmp, &first, "login:", log)?;
    line(&mut qmp, "visitor")?;
    wait(&mut qmp, &first, "Password:", log)?;
    line(&mut qmp, "keyboard")?;
    thread::sleep(Duration::from_millis(600));
    line(&mut qmp, "tty")?;
    wait(&mut qmp, &first, "/dev/tty1", log)?;
    press(&mut qmp, &["alt", "f2"])?;
    wait(&mut qmp, &second, "login:", log)?;
    wait(&mut qmp, &second, "tty2", log)?;
    press(&mut qmp, &["alt", "f1"])?;
    wait(&mut qmp, &first, "/dev/tty1", log)?;
    line(&mut qmp, "touch /tmp/vt")
}
