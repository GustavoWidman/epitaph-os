//! Numeric owners and names resolved from the newly installed account
//! files. Numeric-only manifests need no account database.

use crate::invalid;
use serde::Deserialize;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum Id {
    Number(u32),
    Name(String),
}

#[derive(Default)]
struct Database {
    users: BTreeMap<String, (u32, Option<u32>)>,
    groups: BTreeMap<String, u32>,
    memberships: BTreeMap<String, BTreeSet<u32>>,
}

pub(crate) struct Lookup<'a> {
    root: &'a Path,
    database: OnceCell<Database>,
}

impl<'a> Lookup<'a> {
    pub fn new(root: &'a Path) -> Self {
        Self {
            root,
            database: OnceCell::new(),
        }
    }

    fn database(&self) -> io::Result<&Database> {
        if let Some(db) = self.database.get() {
            return Ok(db);
        }
        let mut db = Database::default();
        for line in fs::read_to_string(self.root.join("etc/passwd"))?.lines() {
            if let [name, _, uid, gid, ..] = line.split(':').collect::<Vec<_>>().as_slice() {
                if let Ok(uid) = uid.parse() {
                    db.users.insert(name.to_string(), (uid, gid.parse().ok()));
                }
            }
        }
        for line in fs::read_to_string(self.root.join("etc/group"))?.lines() {
            if let [name, _, gid, members] = line.split(':').collect::<Vec<_>>().as_slice() {
                let Ok(gid) = gid.parse() else { continue };
                db.groups.insert(name.to_string(), gid);
                for name in members.split(',').filter(|m| !m.is_empty()) {
                    db.memberships
                        .entry(name.to_owned())
                        .or_default()
                        .insert(gid);
                }
            }
        }
        Ok(self.database.get_or_init(|| db))
    }

    pub fn uid(&self, id: &Id) -> io::Result<u32> {
        match id {
            Id::Number(n) => Ok(*n),
            Id::Name(name) => self
                .database()?
                .users
                .get(name)
                .map(|v| v.0)
                .ok_or_else(|| invalid(&format!("unknown user {name}"))),
        }
    }

    pub fn gid(&self, id: &Id) -> io::Result<u32> {
        match id {
            Id::Number(n) => Ok(*n),
            Id::Name(name) => self
                .database()?
                .groups
                .get(name)
                .copied()
                .ok_or_else(|| invalid(&format!("unknown group {name}"))),
        }
    }

    pub fn credentials(&self, user: &str) -> io::Result<(u32, u32, String)> {
        let db = self.database()?;
        let &(uid, gid) = db
            .users
            .get(user)
            .ok_or_else(|| invalid(&format!("unknown user {user}")))?;
        let gid = gid.ok_or_else(|| invalid(&format!("invalid primary group for {user}")))?;
        let mut groups = db.memberships.get(user).cloned().unwrap_or_default();
        groups.insert(gid);
        Ok((
            uid,
            gid,
            groups
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(","),
        ))
    }
}
