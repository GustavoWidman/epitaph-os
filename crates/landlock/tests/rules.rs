//! What a ruleset takes, and what the layers of a domain allow together.

mod common;

use std::sync::Arc;

use abi::Errno;
use common::*;
use landlock::{Domain, Fs, Handled, Net, Ruleset, Scope, MAX_LAYERS, MAX_RULES};

const BIND: Net = Net::LANDLOCK_ACCESS_NET_BIND_TCP;
const CONNECT: Net = Net::LANDLOCK_ACCESS_NET_CONNECT_TCP;
const SIGNAL: Scope = Scope::LANDLOCK_SCOPE_SIGNAL;
const ABSTRACT: Scope = Scope::LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET;

fn net(handled: Net, rules: &[(u64, Net)]) -> Ruleset {
    let mut ruleset = Ruleset::new(Handled {
        net: handled,
        ..Handled::default()
    })
    .unwrap();
    for &(port, rights) in rules {
        ruleset.allow_port(port, rights).unwrap();
    }
    ruleset
}

fn scoped(scoped: Scope) -> Ruleset {
    Ruleset::new(Handled {
        scoped,
        ..Handled::default()
    })
    .unwrap()
}

#[test]
fn a_ruleset_handles_what_exists() {
    let new = |fs, net, scoped| {
        let handled = Handled {
            fs: Fs(fs),
            net: Net(net),
            scoped: Scope(scoped),
        };
        Ruleset::new(handled).err()
    };
    assert_eq!(new(0, 0, 0), Some(Errno::ENOMSG));
    assert_eq!(new(0xffff, 3, 3), None);
    assert_eq!(new(1 << 16, 0, 0), Some(Errno::EINVAL));
    assert_eq!(new(1, 1 << 2, 0), Some(Errno::EINVAL));
    assert_eq!(new(1, 0, 1 << 2), Some(Errno::EINVAL));
}

#[test]
fn a_rule_allows_what_is_handled() {
    let mut files = ruleset(READ | READ_DIR, &[]);
    let mut allow = |path, is_dir, rights| {
        files
            .allow_beneath(object(path), is_dir, Arc::new(()), rights)
            .err()
    };
    assert_eq!(allow("/a", true, Fs(0)), Some(Errno::ENOMSG));
    assert_eq!(allow("/a", true, WRITE), Some(Errno::EINVAL));
    assert_eq!(allow("/a.f", false, READ | READ_DIR), Some(Errno::EINVAL));
    assert_eq!(allow("/a.f", false, READ), None);
    assert_eq!(allow("/a", true, READ | READ_DIR), None);

    let mut ports = net(BIND, &[]);
    assert_eq!(ports.allow_port(80, Net(0)), Err(Errno::ENOMSG));
    assert_eq!(ports.allow_port(80, CONNECT), Err(Errno::EINVAL));
    assert_eq!(ports.allow_port(1 << 16, BIND), Err(Errno::EINVAL));
    assert_eq!(ports.allow_port(65535, BIND), Ok(()));
}

#[test]
fn rules_and_layers_have_an_end() {
    let mut ports = net(BIND, &[]);
    for port in 0..MAX_RULES as u64 {
        ports.allow_port(port, BIND).unwrap();
    }
    assert_eq!(ports.allow_port(7, BIND), Ok(()), "that rule exists");
    let files = ruleset(READ, &[]);
    let mut inner = domain(std::slice::from_ref(&files));
    for _ in 1..MAX_LAYERS {
        inner = Domain::enter(Some(&inner), &files).unwrap();
    }
    assert_eq!(
        Domain::enter(Some(&inner), &files).err(),
        Some(Errno::E2BIG)
    );
}

#[test]
fn rights_hold_beneath_a_directory() {
    let limits = domain(&[ruleset(READ | WRITE, &[("/a", READ), ("/a/b/x.f", WRITE)])]);
    let all = READ | WRITE | EXECUTE;
    let allowed = |path| limits.allowed(all, up(path, "/"));
    assert_eq!(allowed("/x.f"), EXECUTE, "nobody handles that one");
    assert_eq!(allowed("/a"), READ | EXECUTE);
    assert_eq!(allowed("/a/b/y.f"), READ | EXECUTE);
    assert_eq!(allowed("/a/b/x.f"), all, "both rules add up");
}

#[test]
fn every_layer_has_to_allow() {
    let limits = domain(&[
        ruleset(READ | WRITE, &[("/a", READ | WRITE)]),
        ruleset(WRITE, &[("/a/b", WRITE)]),
        net(BIND, &[]),
    ]);
    let allowed = |path| limits.allowed(READ | WRITE, up(path, "/"));
    assert_eq!(allowed("/x.f"), Fs(0));
    assert_eq!(allowed("/a/x.f"), READ);
    assert_eq!(allowed("/a/b/x.f"), READ | WRITE);
}

#[test]
fn a_rule_written_later_changes_no_domain() {
    let mut files = ruleset(READ, &[]);
    let before = domain(std::slice::from_ref(&files));
    let pin = Arc::new(());
    files
        .allow_beneath(object("/"), true, pin.clone(), READ)
        .unwrap();
    assert_eq!(before.allowed(READ, up("/a", "/")), Fs(0));
    let after = domain(std::slice::from_ref(&files));
    drop(files);
    assert_eq!(after.allowed(READ, up("/a", "/")), READ);
    assert_eq!(Arc::strong_count(&pin), 2, "the domain holds the file");
    drop(after);
    assert_eq!(Arc::strong_count(&pin), 1);
}

#[test]
fn ports_are_allowed_by_number() {
    let limits = domain(&[
        net(BIND | CONNECT, &[(80, BIND | CONNECT), (443, CONNECT)]),
        net(BIND, &[(80, BIND), (443, BIND)]),
        ruleset(READ, &[]),
    ]);
    assert!(limits.allows_port(BIND, 80));
    assert!(limits.allows_port(CONNECT, 80));
    assert!(limits.allows_port(CONNECT, 443));
    assert!(!limits.allows_port(BIND, 443), "the outer layer says no");
    assert!(!limits.allows_port(CONNECT, 81));
    assert!(!domain(&[net(BIND, &[])]).handles_fs());
}

#[test]
fn a_scope_ends_at_its_layer() {
    let outer = domain(&[scoped(SIGNAL)]);
    let inner = Domain::enter(Some(&outer), &scoped(ABSTRACT)).unwrap();
    let sibling = Domain::enter(Some(&outer), &scoped(ABSTRACT)).unwrap();
    let other = domain(&[scoped(SIGNAL)]);

    assert!(outer.keeps_from(None, SIGNAL));
    assert!(outer.keeps_from(Some(&other), SIGNAL));
    assert!(!outer.keeps_from(Some(&outer), SIGNAL));
    assert!(!outer.keeps_from(Some(&inner), SIGNAL));
    assert!(!outer.keeps_from(None, ABSTRACT));

    assert!(!inner.keeps_from(Some(&outer), SIGNAL), "both are in outer");
    assert!(!inner.keeps_from(Some(&sibling), SIGNAL));
    assert!(inner.keeps_from(Some(&outer), ABSTRACT));
    assert!(inner.keeps_from(Some(&sibling), ABSTRACT));
    assert!(!inner.keeps_from(Some(&inner), ABSTRACT));
    assert!(inner.keeps_from(None, ABSTRACT));
}

#[test]
fn looking_into_another_takes_a_domain_around_it() {
    let files = ruleset(READ, &[]);
    let outer = domain(std::slice::from_ref(&files));
    let inner = Domain::enter(Some(&outer), &files).unwrap();
    let sibling = Domain::enter(Some(&outer), &files).unwrap();
    assert!(Domain::may_inspect(None, None));
    assert!(Domain::may_inspect(None, Some(&inner)));
    assert!(!Domain::may_inspect(Some(&outer), None));
    assert!(Domain::may_inspect(Some(&outer), Some(&outer)));
    assert!(Domain::may_inspect(Some(&outer), Some(&inner)));
    assert!(!Domain::may_inspect(Some(&inner), Some(&outer)));
    assert!(!Domain::may_inspect(Some(&inner), Some(&sibling)));
}
