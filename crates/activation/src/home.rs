//! Home Manager activation. Only the launcher is linked into PID 1. The
//! helper opens the plan and all user-controlled paths after setpriv.

mod files;
pub use files::activate;

use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::process::{Child, Command, Stdio};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Home {
    name: String,
    unit: String,
    generation: String,
    setpriv: String,
    uid: u32,
    gid: u32,
    groups: String,
    plan: String,
    pending: String,
}

impl Home {
    fn start(&self) -> io::Result<Child> {
        Command::new(&self.setpriv)
            .env_clear()
            .args([
                "--reuid",
                &self.uid.to_string(),
                "--regid",
                &self.gid.to_string(),
            ])
            .args([
                "--groups",
                &self.groups,
                "--",
                "/usr/lib/epitaph/home-activate",
            ])
            .arg(&self.plan)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    }

    fn finish(&self, child: Child) -> io::Result<()> {
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "{}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        // Only the store plan names this file in /run. Never interpret
        // user output as a file name or a command in the manager.
        if !output.stdout.is_empty() {
            fs::write(&self.pending, output.stdout)?;
        }
        Ok(())
    }
}

/// A boot job consumes its result once. A later restart or switch runs
/// Home Manager's normal ExecStart, including its NixOS driver option.
pub type Results = BTreeMap<String, (String, bool)>;

pub fn install(homes: Vec<Home>, problems: &mut Vec<String>) -> Results {
    let children: Vec<_> = homes.iter().map(Home::start).collect();
    homes
        .into_iter()
        .zip(children)
        .map(|(home, child)| {
            let result = child.and_then(|child| home.finish(child));
            if let Err(error) = &result {
                problems.push(format!("Home Manager for {}: {error}", home.name));
            }
            (home.unit, (home.generation, result.is_ok()))
        })
        .collect()
}

#[cfg(test)]
mod tests;
