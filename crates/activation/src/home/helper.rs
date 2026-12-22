//! Runs the helpers of all users side by side. What they read is their
//! users', so neither their time nor what they say may be without bound.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// How much one helper may write, to both of its pipes together.
const OUTPUT: usize = 1 << 20;

/// What a helper came to.
pub enum End {
    /// It ended in time, with what it wrote to standard output and error.
    Exit(ExitStatus, [Vec<u8>; 2]),
    /// It was killed.
    Killed(String),
}

pub struct Helper {
    child: Child,
    /// Those that are still open.
    pipes: [Option<File>; 2],
    output: [Vec<u8>; 2],
    killed: Option<String>,
}

impl Helper {
    pub fn start(command: &mut Command) -> io::Result<Self> {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // What it leaves behind is killed with it.
            .process_group(0)
            .spawn()?;
        let pipes = [
            child.stdout.take().map(OwnedFd::from),
            child.stderr.take().map(OwnedFd::from),
        ];
        Ok(Self {
            child,
            pipes: pipes.map(|pipe| pipe.map(File::from)),
            output: Default::default(),
            killed: None,
        })
    }

    /// Kills its group. PID 1 collects it later with the other orphans, as
    /// waiting for it here could take as long as a disk does. Until then
    /// nobody else has its number.
    fn kill(&mut self, reason: String) {
        // SAFETY: no pointers.
        unsafe { libc::kill(-(self.child.id() as libc::pid_t), libc::SIGKILL) };
        self.pipes = [None, None];
        self.killed = Some(reason);
    }

    /// Takes what there is in a pipe that can be read without waiting.
    fn read(&mut self, pipe: usize, buffer: &mut [u8]) {
        let Some(file) = &mut self.pipes[pipe] else {
            return;
        };
        match file.read(buffer) {
            Ok(0) => self.pipes[pipe] = None,
            Ok(count) => {
                let before: usize = self.output.iter().map(Vec::len).sum();
                if before + count > OUTPUT {
                    self.kill(format!("killed, as it wrote more than {OUTPUT} bytes"));
                } else {
                    self.output[pipe].extend_from_slice(&buffer[..count]);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => self.kill(format!("killed, as its output cannot be read: {error}")),
        }
    }

    /// Its pipes are closed, so it is about to end if it has not yet.
    fn finish(mut self, late: &str, deadline: Instant) -> io::Result<End> {
        let mut pause = Duration::from_micros(50);
        loop {
            if let Some(reason) = self.killed {
                return Ok(End::Killed(reason));
            }
            if let Some(status) = self.child.try_wait()? {
                return Ok(End::Exit(status, self.output));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                self.kill(late.to_owned());
            } else {
                thread::sleep(pause.min(left));
                pause = (pause * 2).min(Duration::from_millis(10));
            }
        }
    }
}

/// Waits until all have ended, and kills those that have not at `deadline`.
pub fn finish(
    helpers: Vec<io::Result<Helper>>,
    limit: Duration,
    deadline: Instant,
) -> Vec<io::Result<End>> {
    let late = format!("killed, as it was not done after {limit:?}");
    let mut helpers = helpers;
    let mut buffer = vec![0; 64 << 10];
    loop {
        let mut polled = Vec::new();
        let mut places = Vec::new();
        for (index, helper) in helpers.iter().enumerate() {
            let pipes = helper
                .iter()
                .flat_map(|helper| helper.pipes.iter().enumerate());
            for (pipe, file) in pipes.filter_map(|(pipe, file)| Some((pipe, file.as_ref()?))) {
                places.push((index, pipe));
                polled.push(libc::pollfd {
                    fd: file.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
        }
        if polled.is_empty() {
            break;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            for helper in helpers.iter_mut().flatten() {
                if helper.pipes.iter().any(Option::is_some) {
                    helper.kill(late.clone());
                }
            }
            break;
        }
        let wait = i32::try_from(left.as_millis() + 1).unwrap_or(i32::MAX);
        // SAFETY: the array outlives the call. After an error, which only a
        // signal causes, it has no events and the loop asks again.
        unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as libc::nfds_t, wait) };
        for (&(index, pipe), polled) in places.iter().zip(&polled) {
            if let (Ok(helper), true) = (&mut helpers[index], polled.revents != 0) {
                helper.read(pipe, &mut buffer);
            }
        }
    }
    helpers
        .into_iter()
        .map(|helper| helper?.finish(&late, deadline))
        .collect()
}
