//! Run the pinned Perl program in a second tree. Redirect absolute paths
//! and isolate system lookups so the host's accounts cannot affect IDs.

use super::*;
use serde_json::{json, Value};
use std::process::Command;

const FILES: [&str; 10] = [
    "etc/passwd",
    "etc/group",
    "etc/shadow",
    "etc/subuid",
    "etc/subgid",
    "var/lib/nixos/uid-map",
    "var/lib/nixos/gid-map",
    "var/lib/nixos/declarative-users",
    "var/lib/nixos/declarative-groups",
    "var/lib/nixos/auto-subuid-map",
];

fn user(name: &str) -> Value {
    json!({"name":name, "group":"staff", "isSystemUser":false, "description":"José",
        "home":format!("/home/{name}"), "createHome":true, "homeMode":"0710", "shell":"/bin/sh",
        "subUidRanges":[], "subGidRanges":[], "autoSubUidGidRange":false})
}

fn reference(root: &Path) {
    let source =
        fs::read_to_string(std::env::var("EPITAPH_USERS_SCRIPT").expect("run in nix develop"))
            .unwrap();
    let script = source
        .replace("\"/etc/", "\"./etc/")
        .replace("\"/var/lib/", "\"./var/lib/")
        .replace("getpwuid($uid)", "undef")
        .replace("getgrgid($gid)", "undef")
        .replace("getpwnam \"root\"", "0")
        .replace("getgrnam \"shadow\"", "42")
        .replace("chown $u->{uid}, $u->{gid}, $u->{home};", "")
        .replace("chown($uid, $gid, $path)", "1")
        .replace("make_path($u->{home}", "make_path(\".$u->{home}\"")
        .replace("! -e $u->{home}", "! -e \".$u->{home}\"")
        .replace(
            "oct($u->{homeMode}), $u->{home}",
            "oct($u->{homeMode}), \".$u->{home}\"",
        )
        .replace("system(\"nscd\", \"--invalidate\", $_[0])", "1");
    fs::write(root.join("stock.pl"), script).unwrap();
}

fn verify(line: &str, password: &str) {
    let hash = line.split(':').nth(1).unwrap();
    let salt = hash.strip_prefix("$6$").unwrap().split('$').next().unwrap();
    assert_eq!(salt.len(), 8);
    let output = Command::new("openssl")
        .args(["passwd", "-6", "-salt", salt, password])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(hash, String::from_utf8(output.stdout).unwrap().trim_end());
}

#[test]
fn differential() {
    let base = std::env::temp_dir().join(format!("activation-accounts-{}", std::process::id()));
    let native = base.join("native");
    let stock = base.join("stock");
    for root in [&stock, &native] {
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("hash"), "from-file\n").unwrap();
    }
    reference(&stock);
    let run = |spec: &Value, clear: &[(&str, &str)]| {
        fs::write(stock.join("spec"), spec.to_string()).unwrap();
        let reference = Command::new("perl")
            .args(["-w", "stock.pl", "spec"])
            .current_dir(&stock)
            .env_remove("NIXOS_ACTION")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&reference.stderr);
        assert!(reference.status.success(), "{stderr}");
        let mut problems = vec![];
        serde_json::from_value::<Spec>(spec.clone())
            .unwrap()
            .update(
                &Output {
                    root: &native,
                    chown: |_, _, _| Ok(()),
                },
                &mut problems,
            )
            .unwrap();
        for warning in problems {
            assert!(stderr.contains(&warning), "{warning} missing from {stderr}");
        }
        for name in FILES {
            let actual = native.join(name);
            let expected = stock.join(name);
            let mode = |p: &Path| p.metadata().unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode(&actual), mode(&expected), "{name}");
            let a = fs::read_to_string(&actual).unwrap();
            let b = fs::read_to_string(&expected).unwrap();
            if name == "etc/shadow" && !clear.is_empty() {
                let normalize = |s: &str| {
                    let mut result = s.to_string();
                    for (user, password) in clear {
                        let row = s
                            .lines()
                            .find(|r| r.starts_with(&format!("{user}:")))
                            .unwrap();
                        verify(row, password);
                        result = result.replace(row.split(':').nth(1).unwrap(), "<fresh>");
                    }
                    result
                };
                assert_eq!(normalize(&a), normalize(&b));
                // Continue from exactly the same salts on both sides.
                fs::write(expected, a).unwrap();
            } else {
                assert_eq!(a, b, "{name}");
            }
        }
        for u in spec["users"].as_array().unwrap() {
            let home = u["home"].as_str().unwrap().trim_start_matches('/');
            if u["createHome"] == true {
                let mode =
                    |p: &Path| p.join(home).metadata().unwrap().permissions().mode() & 0o7777;
                assert_eq!(mode(&native), mode(&stock));
            }
        }
    };
    // Add one new shadow entry at a time, so even the order of new
    // entries (Perl hash iteration) can be checked byte for byte.
    let mut root = user("root");
    root["uid"] = json!(0);
    root["createHome"] = json!(false);
    let mut spec = json!({"mutableUsers":true,"users":[root],"groups":[
        {"name":"staff","members":["root","root"]},{"name":"shadow","gid":42,"members":[]},
        {"name":"fixed","gid":999,"members":[]}]});
    run(&spec, &[]);
    for dir in [&stock, &native] {
        fs::write(
            dir.join("etc/passwd"),
            "root:*:0:998:old:/root:/old\nlocal:x:1000:800::/local:/sh\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/group"),
            "shadow:x:42:\nstaff:*:998:root,local\nfixed:x:999:\nmanual:x:800:local\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/shadow"),
            "local:edited:5:2:3:4:5:6:7\nroot:kept:9::::::\n",
        )
        .unwrap();
    }
    let mut alice = user("alice");
    alice["initialPassword"] = json!("initial");
    alice["expires"] = json!("2028-02-29");
    alice["autoSubUidGidRange"] = json!(true);
    spec["users"][0]["shell"] = Value::Null;
    spec["groups"][0]["members"] = json!(["alice"]);
    spec["users"].as_array_mut().unwrap().push(alice);
    run(&spec, &[("alice", "initial")]);
    spec["users"][1]["initialPassword"] = json!("ignored");
    spec["users"][1]["uid"] = json!(2000);
    spec["groups"][0]["gid"] = json!(700);
    let mut daemon = user("daemon");
    daemon["isSystemUser"] = json!(true);
    daemon["initialHashedPassword"] = json!("first");
    daemon["shell"] = Value::Null;
    daemon["hashedPasswordFile"] = json!("missing");
    spec["users"].as_array_mut().unwrap().push(daemon);
    run(&spec, &[]);
    spec["users"][1]["uid"] = Value::Null;
    spec["users"][1]["hashedPasswordFile"] = json!("hash");
    spec["users"][2]["hashedPassword"] = json!("replaced");
    spec["users"][0]["password"] = json!("fresh");
    run(&spec, &[]);
    spec["mutableUsers"] = json!(false);
    run(&spec, &[("root", "fresh")]);
    spec["users"][0]["password"] = Value::Null;
    spec["users"][1]["name"] = json!("renamed");
    spec["users"][1]["autoSubUidGidRange"] = json!(false);
    spec["users"][1]["subUidRanges"] = json!([{"startUid":70000,"count":5}]);
    spec["users"][1]["subGidRanges"] = json!([{"startGid":80000,"count":6}]);
    spec["users"].as_array_mut().unwrap().pop();
    spec["groups"].as_array_mut().unwrap().pop();
    run(&spec, &[]);
    spec["mutableUsers"] = json!(true);
    spec["users"][1]["name"] = json!("alice");
    spec["users"][1]["autoSubUidGidRange"] = json!(true);
    run(&spec, &[]);
    // A retired ID claimed by a fixed account cannot be revived.
    spec["users"].as_array_mut().unwrap().pop();
    run(&spec, &[]);
    let mut fixed = user("fixed");
    fixed["uid"] = json!(1001);
    spec["users"].as_array_mut().unwrap().push(fixed);
    run(&spec, &[]);
    spec["users"].as_array_mut().unwrap().push(user("alice"));
    run(&spec, &[]);
    fs::remove_dir_all(base).unwrap();
}

// On a machine with several normal users, both the subordinate lines
// and the auto map follow Perl hash iteration. Replay the native tree
// with the original allocations and check the unordered parts separately.
#[test]
fn multiple_ranges_survive_a_switch() {
    let base = std::env::temp_dir().join(format!("activation-ranges-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    reference(&base);
    let mut root = user("root");
    root["uid"] = json!(0);
    let mut alice = user("alice");
    alice["autoSubUidGidRange"] = json!(true);
    let mut bob = user("bob");
    bob["autoSubUidGidRange"] = json!(true);
    let spec = json!({"mutableUsers":true, "users":[root,alice,bob], "groups":[
        {"name":"staff","members":["alice","bob"]},{"name":"shadow","gid":42,"members":[]},
        {"name":"audio","members":["alice"]}]});
    fs::write(base.join("spec"), spec.to_string()).unwrap();
    let out = Output {
        root: &base,
        chown: |_, _, _| Ok(()),
    };
    let mut problems = Vec::new();
    serde_json::from_value::<Spec>(spec)
        .unwrap()
        .update(&out, &mut problems)
        .unwrap();
    assert!(problems.is_empty());
    let ids = crate::identity::Lookup::new(&base);
    assert_eq!(
        ids.credentials("alice").unwrap(),
        (1000, 999, "998,999".to_owned())
    );
    assert_eq!(
        ids.credentials("bob").unwrap(),
        (1001, 999, "999".to_owned())
    );
    let snapshot = || FILES.map(|path| fs::read_to_string(base.join(path)).unwrap());
    let before = snapshot();
    assert_eq!(before[3], "alice:100000:65536\nbob:165536:65536\n");
    let result = Command::new("perl")
        .args(["-w", "stock.pl", "spec"])
        .current_dir(&base)
        .env_remove("NIXOS_ACTION")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    for ((path, a), b) in FILES.into_iter().zip(before).zip(snapshot()) {
        match path {
            "etc/subuid" | "etc/subgid" => {
                let sorted = |s: String| {
                    let mut lines = s
                        .split_inclusive('\n')
                        .map(String::from)
                        .collect::<Vec<_>>();
                    lines.sort();
                    lines
                };
                assert_eq!(sorted(a), sorted(b), "{path}");
            }
            "var/lib/nixos/auto-subuid-map" => {
                assert_eq!(
                    serde_json::from_str::<Value>(&a).unwrap(),
                    serde_json::from_str::<Value>(&b).unwrap()
                );
            }
            _ => assert_eq!(a, b, "{path}"),
        }
    }
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn missing_and_additional_fields() {
    let spec: Spec = serde_json::from_value(json!({
        "groups":[{"name":"shadow", "future": 1}],
        "users":[{"name":"root", "future": {}, "subUidRanges":[{"startGid":false}]}],
        "future":false,
    }))
    .unwrap();
    assert!(!spec.mutable_users);
    assert!(spec.groups[0].members.is_empty());
    let root = &spec.users[0];
    assert!(!root.create_home);
    assert!(root.uid.is_none());
    assert!(root.description.is_empty());
    assert!(root.sub_uid_ranges[0].start_uid.is_none());
}

#[test]
fn local_rows_and_linked_homes() {
    use std::os::unix::fs::symlink;

    let base = std::env::temp_dir().join(format!("activation-local-{}", std::process::id()));
    fs::create_dir_all(base.join("etc")).unwrap();
    fs::create_dir_all(base.join("data/home")).unwrap();
    fs::create_dir(base.join("data/linked")).unwrap();
    symlink("data/home", base.join("home")).unwrap();
    symlink("../linked", base.join("home/alice")).unwrap();
    fs::write(base.join("home/bob"), "keep").unwrap();
    fs::write(
        base.join("etc/passwd"),
        "\ninvalid:x:bad:0\nshort:x:0701\nlocal:x:702:45::/here:/sh:extra\n",
    )
    .unwrap();
    fs::write(
        base.join("etc/group"),
        "bad:x:bad\nlocal:x:045:alice:extra\npartial:x:46\n",
    )
    .unwrap();
    fs::write(base.join("etc/shadow"), "\nlocal:kept:7:::::::ignored\n\n").unwrap();
    let mut root = user("root");
    root["uid"] = json!(0);
    let spec: Spec = serde_json::from_value(
        json!({"mutableUsers":true, "users":[root,user("alice"),user("bob"),user("carol")],
        "groups":[{"name":"staff"}, {"name":"shadow","gid":42}]}),
    )
    .unwrap();
    let mut problems = Vec::new();
    let out = Output {
        root: &base,
        chown: |_, _, _| Ok(()),
    };
    out.home("/home", 0, 0, "755", &mut problems);
    spec.update(&out, &mut problems).unwrap();
    assert_eq!(problems.len(), 4, "{problems:?}");
    assert!(problems.iter().any(|p| p.contains("home/bob")));
    assert!(read(&base, "/etc/group")
        .unwrap()
        .contains("local:x:45:alice\npartial:x:46:\n"));
    assert!(read(&base, "/etc/passwd")
        .unwrap()
        .contains("short:x:701::::\nlocal:x:702:45::/here:/sh\n"));
    assert!(read(&base, "/etc/shadow")
        .unwrap()
        .starts_with("local:kept:7::::::\n"));
    assert_eq!(fs::read_to_string(base.join("home/bob")).unwrap(), "keep");
    for dir in ["data/linked", "data/home/carol"] {
        assert_eq!(
            base.join(dir).metadata().unwrap().permissions().mode() & 0o7777,
            0o710
        );
    }
    assert_eq!(
        crate::identity::Lookup::new(&base)
            .credentials("carol")
            .unwrap()
            .0,
        1002
    );
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn unchanged_files_keep_their_inodes() {
    let base = std::env::temp_dir().join(format!("activation-repeat-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    let meta = base.metadata().unwrap();
    let data = json!({"users":[{"name":"root","uid":meta.uid(),"group":"shadow"}],
        "groups":[{"name":"shadow","gid":meta.gid()}]});
    let out = Output {
        root: &base,
        chown: |_, _, _| Ok(()),
    };
    let run = || {
        serde_json::from_value::<Spec>(data.clone())
            .unwrap()
            .update(&out, &mut vec![])
            .unwrap();
        FILES.map(|path| base.join(path).metadata().unwrap().ino())
    };
    let before = run();
    assert_eq!(run(), before);
    let shadow = base.join("etc/shadow");
    fs::set_permissions(&shadow, Permissions::from_mode(0o644)).unwrap();
    let after = run();
    assert_ne!(before[2], after[2]);
    assert_eq!(shadow.metadata().unwrap().mode() & 0o7777, 0o640);
    let mut changed = before;
    changed[2] = after[2];
    assert_eq!(after, changed);
    fs::remove_dir_all(base).unwrap();
}
