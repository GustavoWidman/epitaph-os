//! Why a process did not get to run its program.

/// The status the process ends with and what went wrong.
#[derive(Debug)]
pub struct Failure {
    pub status: i32,
    pub problem: String,
}

// The statuses systemd gives each step.
pub const CHDIR: i32 = 200;
pub const NICE: i32 = 201;
pub const FDS: i32 = 202;
pub const EXEC: i32 = 203;
pub const LIMITS: i32 = 205;
pub const OOM_ADJUST: i32 = 206;
pub const STDIN: i32 = 208;
pub const STDOUT: i32 = 209;
pub const CHROOT: i32 = 210;
pub const IOPRIO: i32 = 211;
pub const TIMER_SLACK: i32 = 212;
pub const SECURE_BITS: i32 = 213;
pub const SCHEDULER: i32 = 214;
pub const AFFINITY: i32 = 215;
pub const GROUP: i32 = 216;
pub const USER: i32 = 217;
pub const CAPABILITIES: i32 = 218;
pub const CGROUP: i32 = 219;
pub const STDERR: i32 = 222;
pub const PAM: i32 = 224;
pub const NETWORK: i32 = 225;
pub const NAMESPACE: i32 = 226;
pub const NO_NEW_PRIVILEGES: i32 = 227;
pub const SECCOMP: i32 = 228;
pub const KEYRING: i32 = 237;
pub const CREDENTIALS: i32 = 243;

/// Adds what was being done and the status to an error.
pub trait Step<T> {
    fn step(self, status: i32, doing: impl FnOnce() -> String) -> Result<T, Failure>;
}

impl<T, E: std::fmt::Display> Step<T> for Result<T, E> {
    fn step(self, status: i32, doing: impl FnOnce() -> String) -> Result<T, Failure> {
        self.map_err(|error| Failure {
            status,
            problem: format!("{}: {error}", doing()),
        })
    }
}
