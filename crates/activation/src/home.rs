//! Home Manager activation. Only the launcher is linked into PID 1. The
//! helper opens the plan and all user-controlled paths after setpriv.

mod files;
mod helper;
pub use files::activate;

use helper::{End, Helper};

use crate::identity::Lookup;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

/// How long the helpers of all users may take together. The boot waits.
const LIMIT: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Home {
    name: String,
    unit: String,
    generation: String,
    setpriv: String,
    // Older manifests supplied all three fields.
    #[serde(default = "unresolved")]
    uid: u32,
    #[serde(default = "unresolved")]
    gid: u32,
    #[serde(default)]
    groups: String,
    /// The file that tells the helper what to do.
    pub plan: String,
    pending: String,
}

fn unresolved() -> u32 {
    u32::MAX
}

impl Home {
    fn start(&self, ids: &Lookup<'_>) -> io::Result<Helper> {
        let (uid, gid, groups) =
            if self.uid == u32::MAX || self.gid == u32::MAX || self.groups.is_empty() {
                ids.credentials(&self.name)?
            } else {
                (self.uid, self.gid, self.groups.clone())
            };
        Helper::start(
            Command::new(&self.setpriv)
                .env_clear()
                .args(["--reuid", &uid.to_string(), "--regid", &gid.to_string()])
                .args(["--groups", &groups, "--", "/usr/lib/epitaph/home-activate"])
                .arg(&self.plan),
        )
    }

    fn finish(&self, status: ExitStatus, [stdout, stderr]: [Vec<u8>; 2]) -> io::Result<()> {
        if !status.success() {
            return Err(io::Error::other(format!(
                "{status}: {}",
                String::from_utf8_lossy(&stderr).trim()
            )));
        }
        // Only the store plan names this file in /run. Never interpret
        // user output as a file name or a command in the manager.
        if !stdout.is_empty() {
            fs::write(&self.pending, stdout)?;
        }
        Ok(())
    }
}

/// A boot job consumes its result once. A later restart or switch runs
/// Home Manager's normal ExecStart, including its NixOS driver option. So
/// does the boot job of a user whose helper was killed and has no result.
pub type Results = BTreeMap<String, (String, bool)>;

pub fn install(homes: Vec<Home>, problems: &mut Vec<String>) -> Results {
    install_within(LIMIT, homes, problems)
}

fn install_within(limit: Duration, homes: Vec<Home>, problems: &mut Vec<String>) -> Results {
    let deadline = Instant::now() + limit;
    let ids = Lookup::new(std::path::Path::new("/"));
    let helpers = homes.iter().map(|home| home.start(&ids)).collect();
    let ends = helper::finish(helpers, limit, deadline);
    let mut results = Results::new();
    for (home, end) in homes.into_iter().zip(ends) {
        let result = match end {
            Ok(End::Exit(status, output)) => home.finish(status, output),
            Ok(End::Killed(reason)) => {
                problems.push(format!(
                    "Home Manager for {}: {reason}. {} runs the regular activation",
                    home.name, home.unit
                ));
                continue;
            }
            Err(error) => Err(error),
        };
        if let Err(error) = &result {
            problems.push(format!("Home Manager for {}: {error}", home.name));
        }
        results.insert(home.unit, (home.generation, result.is_ok()));
    }
    results
}

#[cfg(test)]
mod tests;
