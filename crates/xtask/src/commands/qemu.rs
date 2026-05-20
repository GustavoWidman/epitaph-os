use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::image::image_with_features;
use crate::elf::resolve_kernel_symbol;
use crate::platform::Target;
use crate::utils::{build_dir, image_path_as_str, make_writable, path_as_str, required_env};

const CALL_REPLY_LEN: usize = 13;
const TRAP_REPLY_LEN: usize = 23;
const TRAP_FLAG_TRAPPED: u8 = 1 << 0;

pub(crate) fn run_qemu(target: Target) -> Result<(), String> {
    let image_path = target.image_path();
    ensure_image_exists(&image_path, target)?;

    let firmware_vars = prepare_firmware_vars(target)?;
    let runtime_image = prepare_runtime_image(target, &image_path)?;
    let status = qemu_command(target, &firmware_vars, &runtime_image)?
        .status()
        .map_err(|err| format!("failed to start qemu for {}: {err}", target.as_str()))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("qemu exited with {status}"))
    }
}

pub(crate) fn test_boot(target: Target) -> Result<(), String> {
    let image_path = target.image_path();
    image_with_features(target, image_path.clone(), &[])?;
    test_qemu_marker(target, &image_path, expected_boot_marker(target))
}

pub(crate) fn test_exception(target: Target) -> Result<(), String> {
    let image_path = target.exception_image_path();
    image_with_features(target, image_path.clone(), &["exception-test"])?;
    test_qemu_marker(target, &image_path, "Epitaph exception kind=breakpoint")
}

pub(crate) fn test_zombie_named_call(target: Target) -> Result<(), String> {
    let image_path = target.zombie_image_path();
    image_with_features(target, image_path.clone(), &["zombie-test"])?;
    test_qemu_zombie(target, &image_path, zombie_named_call_request(target)?)
}

pub(crate) fn test_zombie_exec_breakpoint(target: Target) -> Result<(), String> {
    if !matches!(target, Target::X86_64) {
        return Err(format!(
            "zombie exec test is unsupported for {}",
            target.as_str()
        ));
    }

    let image_path = target.zombie_image_path();
    image_with_features(target, image_path.clone(), &["zombie-test"])?;
    test_qemu_zombie(
        target,
        &image_path,
        ZombieRequest::Exec {
            bytes: vec![0xcc],
            expected: ExpectedTrap {
                status: 0,
                kind: TrapKind::Breakpoint,
                trapped: true,
            },
        },
    )
}

fn ensure_image_exists(image_path: &Path, target: Target) -> Result<(), String> {
    if image_path.exists() {
        Ok(())
    } else {
        Err(format!(
            "missing boot image: {}; run image {} first",
            image_path.display(),
            target.as_str()
        ))
    }
}

fn prepare_runtime_image(target: Target, source: &Path) -> Result<PathBuf, String> {
    let destination = build_dir(target).join("qemu-epitaph.img");
    if destination.exists() {
        fs::remove_file(&destination)
            .map_err(|err| format!("failed to remove {}: {err}", destination.display()))?;
    }
    fs::copy(source, &destination).map_err(|err| {
        format!(
            "failed to copy {} to {}: {err}",
            source.display(),
            destination.display()
        )
    })?;
    Ok(destination)
}

fn prepare_firmware_vars(target: Target) -> Result<PathBuf, String> {
    let destination = build_dir(target).join(target.firmware_vars_name());
    let source = required_env(target.firmware_vars_env())?;
    fs::create_dir_all(build_dir(target))
        .map_err(|err| format!("failed to create {}: {err}", build_dir(target).display()))?;

    if destination.exists() {
        make_writable(&destination)?;
        fs::remove_file(&destination)
            .map_err(|err| format!("failed to remove {}: {err}", destination.display()))?;
    }

    fs::copy(&source, &destination).map_err(|err| {
        format!(
            "failed to copy firmware vars from {} to {}: {err}",
            source.display(),
            destination.display()
        )
    })?;
    make_writable(&destination)?;

    Ok(destination)
}

fn qemu_command(
    target: Target,
    firmware_vars: &Path,
    image_path: &Path,
) -> Result<Command, String> {
    match target {
        Target::X86_64 => {
            let mut command = Command::new("qemu-system-x86_64");
            let firmware_code = required_env(target.firmware_code_env())?;
            command.args([
                "-machine",
                "q35",
                "-cpu",
                "qemu64",
                "-m",
                "512M",
                "-serial",
                "stdio",
                "-drive",
                &format!(
                    "if=pflash,format=raw,readonly=on,file={}",
                    path_as_str(&firmware_code)?
                ),
                "-drive",
                &format!("if=pflash,format=raw,file={}", path_as_str(firmware_vars)?),
                "-drive",
                &format!(
                    "if=none,format=raw,file={},id=esp",
                    image_path_as_str(image_path)?
                ),
                "-device",
                "virtio-blk-pci,drive=esp,bootindex=0",
            ]);
            Ok(command)
        }
        Target::Aarch64 => {
            let mut command = Command::new("qemu-system-aarch64");
            let firmware_code = required_env(target.firmware_code_env())?;
            command.args([
                "-machine",
                "virt",
                "-cpu",
                "cortex-a72",
                "-m",
                "512M",
                "-serial",
                "stdio",
                "-drive",
                &format!(
                    "if=pflash,format=raw,readonly=on,file={}",
                    path_as_str(&firmware_code)?
                ),
                "-drive",
                &format!("if=pflash,format=raw,file={}", path_as_str(firmware_vars)?),
                "-drive",
                &format!(
                    "if=none,format=raw,file={},id=esp",
                    image_path_as_str(image_path)?
                ),
                "-device",
                "virtio-blk-device,drive=esp,bootindex=0",
            ]);
            Ok(command)
        }
    }
}

fn boot_timeout() -> Duration {
    env::var("EPITAPH_BOOT_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(30))
}

fn test_qemu_marker(
    target: Target,
    image_path: &Path,
    expected: &'static str,
) -> Result<(), String> {
    let firmware_vars = prepare_firmware_vars(target)?;
    let runtime_image = prepare_runtime_image(target, image_path)?;
    let mut command = qemu_command(target, &firmware_vars, &runtime_image)?;
    command.args(["-display", "none", "-no-reboot", "-no-shutdown"]);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let child = command.spawn().map_err(|err| {
        format!(
            "failed to start qemu boot test for {}: {err}",
            target.as_str()
        )
    })?;

    wait_for_marker(child, boot_timeout(), expected)
}

fn wait_for_marker(
    mut child: Child,
    timeout: Duration,
    expected: &'static str,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;

    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|err| format!("failed to poll qemu process: {err}"))?
        {
            let output = child
                .wait_with_output()
                .map_err(|err| format!("failed to collect qemu output: {err}"))?;
            let text = qemu_output_text(&output.stdout, &output.stderr);
            return if text.contains(expected) {
                Ok(())
            } else {
                Err(format!(
                    "qemu exited with {status} before marker {expected:?}\n{text}"
                ))
            };
        }

        if Instant::now() >= deadline {
            child
                .kill()
                .map_err(|err| format!("failed to stop qemu after timeout: {err}"))?;
            let output = child
                .wait_with_output()
                .map_err(|err| format!("failed to collect qemu output: {err}"))?;
            let text = qemu_output_text(&output.stdout, &output.stderr);
            return if text.contains(expected) {
                println!("qemu boot test observed {expected}");
                Ok(())
            } else {
                Err(format!(
                    "qemu boot test timed out before marker {expected:?}\n{text}"
                ))
            };
        }

        thread::sleep(Duration::from_millis(100));
    }
}

fn test_qemu_zombie(
    target: Target,
    image_path: &Path,
    request: ZombieRequest,
) -> Result<(), String> {
    let firmware_vars = prepare_firmware_vars(target)?;
    let runtime_image = prepare_runtime_image(target, image_path)?;
    let mut command = qemu_command(target, &firmware_vars, &runtime_image)?;
    command.args(["-display", "none", "-no-reboot", "-no-shutdown"]);
    command.stdin(Stdio::piped());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = command.spawn().map_err(|err| {
        format!(
            "failed to start qemu zombie test for {}: {err}",
            target.as_str()
        )
    })?;

    let mut stdin = child.stdin.take().ok_or_else(|| {
        stop_spawned_qemu(&mut child);
        "failed to capture qemu stdin".to_string()
    })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        stop_spawned_qemu(&mut child);
        "failed to capture qemu stdout".to_string()
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        stop_spawned_qemu(&mut child);
        "failed to capture qemu stderr".to_string()
    })?;

    let (tx, rx) = mpsc::channel();
    spawn_stdout_reader(stdout, tx.clone());
    spawn_stderr_reader(stderr, tx);

    let deadline = Instant::now() + boot_timeout();
    let mut stdout_bytes = Vec::new();
    let mut stderr_text = String::new();

    let result = (|| {
        wait_for_ready(
            &mut child,
            &rx,
            deadline,
            &mut stdout_bytes,
            &mut stderr_text,
        )?;

        stdin
            .write_all(&request.encode())
            .and_then(|()| stdin.flush())
            .map_err(|err| format!("failed to write zombie request frame to qemu: {err}"))?;

        match request {
            ZombieRequest::Call(call) => {
                let reply = read_call_reply(
                    &mut child,
                    &rx,
                    deadline,
                    &mut stdout_bytes,
                    &mut stderr_text,
                )?;
                if reply.status != 0 {
                    return Err(format!(
                        "qemu zombie test returned status {}\n{}",
                        reply.status,
                        zombie_output_text(&stdout_bytes, &stderr_text)
                    ));
                }
                if reply.result != call.expected_result {
                    return Err(format!(
                        "qemu zombie test returned {}, expected {}\n{}",
                        reply.result,
                        call.expected_result,
                        zombie_output_text(&stdout_bytes, &stderr_text)
                    ));
                }

                println!("OK {} -> {}", call.symbol, reply.result);
            }
            ZombieRequest::Exec { expected, .. } => {
                let reply = read_trap_reply(
                    &mut child,
                    &rx,
                    deadline,
                    &mut stdout_bytes,
                    &mut stderr_text,
                )?;
                if reply.status != expected.status {
                    return Err(format!(
                        "qemu zombie exec status {} did not match {}\n{}",
                        reply.status,
                        expected.status,
                        zombie_output_text(&stdout_bytes, &stderr_text)
                    ));
                }
                if reply.kind != expected.kind {
                    return Err(format!(
                        "qemu zombie exec kind {:?} did not match {:?}\n{}",
                        reply.kind,
                        expected.kind,
                        zombie_output_text(&stdout_bytes, &stderr_text)
                    ));
                }
                if reply.trapped != expected.trapped {
                    return Err(format!(
                        "qemu zombie exec trapped={} did not match {}\n{}",
                        reply.trapped,
                        expected.trapped,
                        zombie_output_text(&stdout_bytes, &stderr_text)
                    ));
                }
                if matches!(reply.kind, TrapKind::Breakpoint) && reply.ip == 0 {
                    return Err(format!(
                        "qemu zombie exec reply reported breakpoint with zero ip\n{}",
                        zombie_output_text(&stdout_bytes, &stderr_text)
                    ));
                }
                if reply.fault_addr != 0 {
                    return Err(format!(
                        "qemu zombie exec reply reported unexpected fault address 0x{:016x}\n{}",
                        reply.fault_addr,
                        zombie_output_text(&stdout_bytes, &stderr_text)
                    ));
                }

                println!("OK exec {:?} ip=0x{:016x}", reply.kind, reply.ip);
            }
        }

        Ok(())
    })();

    stop_zombie_qemu(&mut child, &rx, &mut stdout_bytes, &mut stderr_text);
    result
}

fn zombie_named_call_request(target: Target) -> Result<ZombieRequest, String> {
    let symbol = "zombie_test_add";
    let args = [20, 22, 0, 0];
    let kernel_elf = target.kernel_output_path();
    let kernel_bytes = fs::read(&kernel_elf)
        .map_err(|err| format!("failed to read {}: {err}", kernel_elf.display()))?;
    let address = resolve_kernel_symbol(&kernel_bytes, symbol)?;

    Ok(ZombieRequest::Call(ZombieCall {
        symbol,
        address,
        argc: 2,
        args,
        expected_result: 42,
    }))
}

fn wait_for_ready(
    child: &mut Child,
    rx: &mpsc::Receiver<ZombieOutput>,
    deadline: Instant,
    stdout_bytes: &mut Vec<u8>,
    stderr_text: &mut String,
) -> Result<(), String> {
    const READY: &[u8] = b"EPITAPH TEST/1 ready\r\n";

    while !stdout_bytes
        .windows(READY.len())
        .any(|window| window == READY)
    {
        wait_for_output(child, rx, deadline, stdout_bytes, stderr_text)?;
    }
    Ok(())
}

fn read_call_reply(
    child: &mut Child,
    rx: &mpsc::Receiver<ZombieOutput>,
    deadline: Instant,
    stdout_bytes: &mut Vec<u8>,
    stderr_text: &mut String,
) -> Result<ZombieCallReply, String> {
    let start = stdout_bytes.len();
    while stdout_bytes.len() - start < CALL_REPLY_LEN {
        wait_for_output(child, rx, deadline, stdout_bytes, stderr_text)?;
    }

    let reply = &stdout_bytes[start..start + CALL_REPLY_LEN];
    if &reply[..4] != b"RET " {
        return Err(format!(
            "qemu zombie test returned invalid call reply header\n{}",
            zombie_output_text(stdout_bytes, stderr_text)
        ));
    }

    let result = u64::from_le_bytes(reply[5..13].try_into().expect("reply result length"));
    Ok(ZombieCallReply {
        status: reply[4],
        result,
    })
}

fn read_trap_reply(
    child: &mut Child,
    rx: &mpsc::Receiver<ZombieOutput>,
    deadline: Instant,
    stdout_bytes: &mut Vec<u8>,
    stderr_text: &mut String,
) -> Result<ZombieTrapReply, String> {
    let start = stdout_bytes.len();
    while stdout_bytes.len() - start < TRAP_REPLY_LEN {
        wait_for_output(child, rx, deadline, stdout_bytes, stderr_text)?;
    }

    let reply = &stdout_bytes[start..start + TRAP_REPLY_LEN];
    if &reply[..4] != b"TRP " {
        return Err(format!(
            "qemu zombie test returned invalid trap reply header\n{}",
            zombie_output_text(stdout_bytes, stderr_text)
        ));
    }

    Ok(ZombieTrapReply {
        status: reply[4],
        kind: TrapKind::from_code(reply[5])?,
        ip: u64::from_le_bytes(reply[6..14].try_into().expect("reply ip length")),
        fault_addr: u64::from_le_bytes(reply[14..22].try_into().expect("reply fault addr length")),
        trapped: reply[22] & TRAP_FLAG_TRAPPED != 0,
    })
}

fn wait_for_output(
    child: &mut Child,
    rx: &mpsc::Receiver<ZombieOutput>,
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
                "qemu zombie test timed out before request completed\n{}",
                zombie_output_text(stdout_bytes, stderr_text)
            ));
        }

        if let Some(status) = child
            .try_wait()
            .map_err(|err| format!("failed to poll qemu process: {err}"))?
        {
            drain_output_until_closed(rx, stdout_bytes, stderr_text);
            return Err(format!(
                "qemu zombie test exited with {status} before request completed\n{}",
                zombie_output_text(stdout_bytes, stderr_text)
            ));
        }

        let wait = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(50));
        match rx.recv_timeout(wait) {
            Ok(ZombieOutput::Stdout(chunk)) => {
                stdout_bytes.extend_from_slice(&chunk);
                return Ok(());
            }
            Ok(ZombieOutput::Stderr(chunk)) => {
                stderr_text.push_str(&chunk);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(format!(
                    "qemu zombie test closed output before request completed\n{}",
                    zombie_output_text(stdout_bytes, stderr_text)
                ));
            }
        }
    }
}

fn stop_spawned_qemu(child: &mut Child) {
    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn stop_zombie_qemu(
    child: &mut Child,
    rx: &mpsc::Receiver<ZombieOutput>,
    stdout_bytes: &mut Vec<u8>,
    stderr_text: &mut String,
) {
    stop_spawned_qemu(child);
    drain_output_until_closed(rx, stdout_bytes, stderr_text);
}

fn drain_output_until_closed(
    rx: &mpsc::Receiver<ZombieOutput>,
    stdout_bytes: &mut Vec<u8>,
    stderr_text: &mut String,
) {
    loop {
        match rx.recv_timeout(Duration::from_millis(10)) {
            Ok(ZombieOutput::Stdout(chunk)) => stdout_bytes.extend_from_slice(&chunk),
            Ok(ZombieOutput::Stderr(chunk)) => stderr_text.push_str(&chunk),
            Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn zombie_output_text(stdout: &[u8], stderr: &str) -> String {
    let mut text = String::from_utf8_lossy(stdout).into_owned();
    text.push_str(stderr);
    text
}

fn spawn_stdout_reader<R>(mut reader: R, tx: mpsc::Sender<ZombieOutput>)
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut buffer = [0u8; 1024];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(len) => {
                    let _ = tx.send(ZombieOutput::Stdout(buffer[..len].to_vec()));
                }
                Err(_) => break,
            }
        }
    });
}

fn spawn_stderr_reader<R>(mut reader: R, tx: mpsc::Sender<ZombieOutput>)
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut buffer = [0u8; 1024];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(len) => {
                    let _ = tx.send(ZombieOutput::Stderr(
                        String::from_utf8_lossy(&buffer[..len]).into_owned(),
                    ));
                }
                Err(_) => break,
            }
        }
    });
}

enum ZombieRequest {
    Call(ZombieCall),
    Exec {
        bytes: Vec<u8>,
        expected: ExpectedTrap,
    },
}

impl ZombieRequest {
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Call(call) => call.encode().to_vec(),
            Self::Exec { bytes, .. } => {
                let mut frame = Vec::with_capacity(6 + bytes.len());
                frame.extend_from_slice(b"EXEC");
                frame.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
                frame.extend_from_slice(bytes);
                frame
            }
        }
    }
}

struct ZombieCall {
    symbol: &'static str,
    address: u64,
    argc: u8,
    args: [u64; 4],
    expected_result: u64,
}

impl ZombieCall {
    fn encode(&self) -> [u8; 45] {
        let mut frame = [0u8; 45];
        frame[..4].copy_from_slice(b"CALL");
        frame[4..12].copy_from_slice(&self.address.to_le_bytes());
        frame[12] = self.argc;
        for (index, arg) in self.args.iter().enumerate() {
            let start = 13 + index * 8;
            frame[start..start + 8].copy_from_slice(&arg.to_le_bytes());
        }
        frame
    }
}

struct ZombieCallReply {
    status: u8,
    result: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TrapKind {
    Breakpoint,
    PageFault,
    UndefinedInstruction,
    GeneralProtection,
    DoubleFault,
    Unknown,
}

impl TrapKind {
    fn from_code(code: u8) -> Result<Self, String> {
        match code {
            1 => Ok(Self::Breakpoint),
            2 => Ok(Self::PageFault),
            3 => Ok(Self::UndefinedInstruction),
            4 => Ok(Self::GeneralProtection),
            5 => Ok(Self::DoubleFault),
            255 => Ok(Self::Unknown),
            _ => Err(format!(
                "qemu zombie test returned unknown trap kind code {code}"
            )),
        }
    }
}

struct ExpectedTrap {
    status: u8,
    kind: TrapKind,
    trapped: bool,
}

struct ZombieTrapReply {
    status: u8,
    kind: TrapKind,
    ip: u64,
    fault_addr: u64,
    trapped: bool,
}

enum ZombieOutput {
    Stdout(Vec<u8>),
    Stderr(String),
}

fn expected_boot_marker(_target: Target) -> &'static str {
    "Epitaph kernel entered"
}

fn qemu_output_text(stdout: &[u8], stderr: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(stderr));
    text
}
