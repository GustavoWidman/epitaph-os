//! Users and groups, from `/etc/passwd` and `/etc/group`.

use std::collections::HashSet;
use std::fs;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

/// The fields of each line of a colon-separated file.
fn lines(path: &str) -> Vec<Vec<String>> {
    let text = fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .map(|line| line.split(':').map(str::to_string).collect())
        .collect()
}

/// A user by name or number.
pub fn user(who: &str) -> Option<User> {
    if who == "root" || who == "0" {
        return Some(User {
            name: "root".to_string(),
            uid: 0,
            gid: 0,
            home: "/root".to_string(),
            shell: "/bin/sh".to_string(),
        });
    }
    let number: Option<u32> = who.parse().ok();
    lines("/etc/passwd").into_iter().find_map(|fields| {
        let [name, _, uid, gid, _, home, shell] = <[String; 7]>::try_from(fields).ok()?;
        let uid = uid.parse().ok()?;
        (name == who || number == Some(uid)).then_some(User {
            name,
            uid,
            gid: gid.parse().ok()?,
            home,
            shell,
        })
    })
}

/// The number of a group by name or number.
pub fn group(who: &str) -> Option<u32> {
    if who == "root" {
        return Some(0);
    }
    let named = lines("/etc/group").into_iter().find_map(|fields| {
        let matches = fields.first().is_some_and(|name| name == who);
        matches.then(|| fields.get(2)?.parse().ok())?
    });
    named.or_else(|| who.parse().ok())
}

/// The name of a group by number.
pub fn group_name(gid: u32) -> Option<String> {
    if gid == 0 {
        return Some("root".to_string());
    }
    lines("/etc/group").into_iter().find_map(|fields| {
        let number: u32 = fields.get(2)?.parse().ok()?;
        (number == gid).then(|| fields.first().cloned())?
    })
}

/// The groups that list `user` as a member.
pub fn memberships(user: &str) -> Vec<u32> {
    lines("/etc/group")
        .into_iter()
        .filter_map(|fields| {
            let member = fields.get(3)?.split(',').any(|member| member == user);
            member.then(|| fields.get(2)?.parse().ok())?
        })
        .collect()
}

/// Whether a user or a group has the number.
pub fn is_taken() -> impl Fn(u32) -> bool {
    let numbers = |path| {
        let number = |fields: Vec<String>| fields.get(2)?.parse().ok();
        lines(path).into_iter().filter_map(number)
    };
    let taken: HashSet<u32> = numbers("/etc/passwd")
        .chain(numbers("/etc/group"))
        .collect();
    move |id| taken.contains(&id)
}

/// The user of a service with `DynamicUser=`, whose number is `id`.
pub fn dynamic(name: &str, id: u32) -> User {
    User {
        name: name.to_string(),
        uid: id,
        gid: id,
        home: "/".to_string(),
        shell: "/sbin/nologin".to_string(),
    }
}
