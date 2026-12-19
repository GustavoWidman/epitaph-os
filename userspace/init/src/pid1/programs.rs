//! Finding the program of a command, among them the ones this binary is.

use std::fs;
use std::io;

use unit::words::Environment;

use crate::sys::{self, c_string};
use crate::tools;

/// Where the system keeps its systemd package.
const PACKAGE: &str = "/run/current-system/systemd";

pub struct Programs {
    /// This binary.
    own: String,
    /// The systemd package's place in the store.
    package: Option<String>,
    environment: Environment,
}

impl Programs {
    /// Internal helpers use the manager's PATH.
    pub fn new(environment: Environment) -> Programs {
        let path = |path: &str| {
            let path = fs::canonicalize(path).ok()?;
            Some(path.to_string_lossy().into_owned())
        };
        Programs {
            own: path("/proc/self/exe").unwrap_or_else(|| "/proc/self/exe".to_string()),
            package: path(PACKAGE),
            environment,
        }
    }

    pub fn from_parts(own: String, package: Option<String>, path: Option<String>) -> Programs {
        let mut environment = Environment::new();
        if let Some(path) = path {
            environment.insert("PATH".to_string(), path);
        }
        Programs {
            own,
            package,
            environment,
        }
    }

    pub fn own(&self) -> &str {
        &self.own
    }

    pub fn package(&self) -> Option<&str> {
        self.package.as_deref()
    }

    pub fn path_env(&self) -> Option<&str> {
        self.environment.get("PATH").map(String::as_str)
    }

    pub fn environment(&self) -> &Environment {
        &self.environment
    }

    /// The file to run for an Exec line, a path or a bare name.
    ///
    /// A tool of systemd's that this binary is too talks to the manager in
    /// another way, so a unit that names systemd's gets this one.
    pub fn find(&self, program: &str, first: &[String]) -> io::Result<String> {
        let (directory, name) = program.rsplit_once('/').unwrap_or(("", program));
        let systemds = (directory.is_empty() && (self.package.is_none() || first.is_empty()))
            || directory.starts_with(PACKAGE)
            || self
                .package
                .as_ref()
                .is_some_and(|package| directory.starts_with(package.as_str()));
        if systemds && tools::find(name).is_some() {
            return Ok(self.own.clone());
        }
        if !directory.is_empty() || program.is_empty() {
            return Ok(program.to_string());
        }
        if let Some(package) = &self.package {
            return unit::config::exec::find_command(name, first, package, is_executable)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound));
        }
        self.find_helper(name, first)
    }

    /// Internal helpers and images without a systemd package use the
    /// manager's PATH and the standard directories of the image.
    pub fn find_helper(&self, name: &str, first: &[String]) -> io::Result<String> {
        let path = self.environment.get("PATH").map_or("", String::as_str);
        let usual = [
            "/run/current-system/systemd/bin",
            "/run/current-system/systemd/lib/systemd",
            "/run/current-system/sw/bin",
            "/usr/bin",
            "/usr/sbin",
            "/bin",
            "/sbin",
        ];
        first
            .iter()
            .map(String::as_str)
            .chain(path.split(':'))
            .chain(usual)
            .filter(|directory| !directory.is_empty())
            .map(|directory| format!("{directory}/{name}"))
            .find(|path| is_executable(path))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("there is no program {name}"),
                )
            })
    }
}

pub fn is_executable(path: &str) -> bool {
    let is_file = fs::metadata(path).is_ok_and(|found| found.is_file());
    let path = c_string(path);
    // SAFETY: `path` outlives the call.
    is_file && sys::check(unsafe { libc::access(path.as_ptr(), libc::X_OK) }).is_ok()
}
