use std::io::Read;
use std::process::Child;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const OUTPUT_POLL_INTERVAL: Duration = Duration::from_millis(50);
const DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(10);

pub(crate) enum QemuOutput {
    Stdout(Vec<u8>),
    Stderr(String),
}

pub(crate) fn wait_for_serial_contains(
    child: &mut Child,
    rx: &mpsc::Receiver<QemuOutput>,
    deadline: Instant,
    stdout_bytes: &mut Vec<u8>,
    stderr_text: &mut String,
    needle: &[u8],
) -> Result<(), String> {
    let mut from = 0;
    while !stdout_bytes[from..]
        .windows(needle.len())
        .any(|window| window == needle)
    {
        // All but the last byte of it may be there already.
        from = (stdout_bytes.len() + 1).saturating_sub(needle.len());
        wait_for_output(child, rx, deadline, stdout_bytes, stderr_text)?;
    }
    Ok(())
}

pub(crate) fn wait_for_output(
    child: &mut Child,
    rx: &mpsc::Receiver<QemuOutput>,
    deadline: Instant,
    stdout_bytes: &mut Vec<u8>,
    stderr_text: &mut String,
) -> Result<(), String> {
    loop {
        if Instant::now() >= deadline {
            child
                .kill()
                .map_err(|err| format!("failed to stop qemu after timeout: {err}"))?;
            child
                .wait()
                .map_err(|err| format!("failed to wait for qemu after timeout: {err}"))?;
            drain_output_until_closed(rx, stdout_bytes, stderr_text);
            return Err(format!(
                "qemu test timed out before output arrived\n{}",
                qemu_output_text(stdout_bytes, stderr_text)
            ));
        }

        if let Some(status) = child
            .try_wait()
            .map_err(|err| format!("failed to poll qemu process: {err}"))?
        {
            drain_output_until_closed(rx, stdout_bytes, stderr_text);
            return Err(format!(
                "qemu test exited with {status} before output arrived\n{}",
                qemu_output_text(stdout_bytes, stderr_text)
            ));
        }

        let wait = deadline
            .saturating_duration_since(Instant::now())
            .min(OUTPUT_POLL_INTERVAL);
        match rx.recv_timeout(wait) {
            Ok(QemuOutput::Stdout(chunk)) => {
                stdout_bytes.extend_from_slice(&chunk);
                return Ok(());
            }
            Ok(QemuOutput::Stderr(chunk)) => {
                stderr_text.push_str(&chunk);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(format!(
                    "qemu test closed output before output arrived\n{}",
                    qemu_output_text(stdout_bytes, stderr_text)
                ));
            }
        }
    }
}

pub(crate) fn stop_spawned_qemu(child: &mut Child) {
    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

pub(crate) fn stop_qemu(
    child: &mut Child,
    rx: &mpsc::Receiver<QemuOutput>,
    stdout_bytes: &mut Vec<u8>,
    stderr_text: &mut String,
) {
    stop_spawned_qemu(child);
    drain_output_until_closed(rx, stdout_bytes, stderr_text);
}

pub(crate) fn drain_output_until_closed(
    rx: &mpsc::Receiver<QemuOutput>,
    stdout_bytes: &mut Vec<u8>,
    stderr_text: &mut String,
) {
    loop {
        match rx.recv_timeout(DRAIN_POLL_INTERVAL) {
            Ok(QemuOutput::Stdout(chunk)) => stdout_bytes.extend_from_slice(&chunk),
            Ok(QemuOutput::Stderr(chunk)) => stderr_text.push_str(&chunk),
            Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

pub(crate) fn qemu_output_text(stdout: &[u8], stderr: &str) -> String {
    let mut text = String::from_utf8_lossy(stdout).into_owned();
    text.push_str(stderr);
    text
}

pub(crate) fn spawn_stdout_reader<R>(mut reader: R, tx: mpsc::Sender<QemuOutput>)
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut buffer = [0u8; 1024];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(len) => {
                    let _ = tx.send(QemuOutput::Stdout(buffer[..len].to_vec()));
                }
                Err(_) => break,
            }
        }
    });
}

pub(crate) fn spawn_stderr_reader<R>(mut reader: R, tx: mpsc::Sender<QemuOutput>)
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut buffer = [0u8; 1024];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(len) => {
                    let _ = tx.send(QemuOutput::Stderr(
                        String::from_utf8_lossy(&buffer[..len]).into_owned(),
                    ));
                }
                Err(_) => break,
            }
        }
    });
}
