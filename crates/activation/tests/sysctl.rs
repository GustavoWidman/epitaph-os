use activation::sysctl::Sysctl;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

fn scratch(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("sysctl-{}-{name}", std::process::id()));
    fs::create_dir(&root).unwrap();
    root
}

fn plan(rules: serde_json::Value) -> Sysctl {
    serde_json::from_value(json!({
        "program": "systemd-sysctl", "etc": "/store/etc",
        "directories": ["/etc/sysctl.d", "/run/sysctl.d"],
        "links": {"/etc/sysctl.d/main.conf": "/etc/static/sysctl.d/main.conf"},
        "copies": {}, "rules": rules
    }))
    .unwrap()
}

#[test]
fn local_configuration_retires_the_plan() {
    let root = scratch("inventory");
    let plan = plan(json!([]));
    fs::create_dir_all(root.join("etc/sysctl.d")).unwrap();
    fs::create_dir_all(root.join("run/sysctl.d")).unwrap();
    symlink("/store/etc", root.join("etc/static")).unwrap();
    let main = root.join("etc/sysctl.d/main.conf");
    symlink("/etc/static/sysctl.d/main.conf", &main).unwrap();
    fs::write(root.join("etc/sysctl.conf"), "").unwrap();
    assert!(plan.unchanged(&root).unwrap());
    for name in ["etc/sysctl.d/admin.conf", "run/sysctl.d/main.conf"] {
        fs::write(root.join(name), "").unwrap();
        assert!(!plan.unchanged(&root).unwrap());
        fs::remove_file(root.join(name)).unwrap();
    }
    fs::remove_file(&main).unwrap();
    symlink("/other", main).unwrap();
    assert!(!plan.unchanged(&root).unwrap());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn errors_and_glob_exceptions() {
    let root = scratch("glob");
    for key in ["lo", "eth0", "eth1", "eth2", "eth3", "vlan.4"] {
        fs::write(root.join(key), "").unwrap();
    }
    fs::create_dir(root.join("bad")).unwrap();
    for ignore in [true, false] {
        let plan = plan(json!([
            {"key":"bad", "value":"1", "ignore":ignore},
            {"key":"missing", "value":"1", "ignore":false},
            {"key":"eth0", "value":"9", "ignore":false},
            {"key":"eth[!3]", "value":"2", "ignore":false},
            {"key":"eth1", "value":null, "ignore":false},
            {"key":"vlan.?", "value":"3", "ignore":false}
        ]));
        let mut priorities = Vec::new();
        assert_eq!(plan.apply(&root, |p, _| priorities.push(p)), ignore);
        assert_eq!(priorities, [if ignore { 7 } else { 3 }, 4]);
        for (key, expected) in [
            ("lo", ""),
            ("eth0", "9\n"),
            ("eth1", ""),
            ("eth2", "2\n"),
            ("eth3", ""),
            ("vlan.4", "3\n"),
        ] {
            assert_eq!(
                fs::read_to_string(root.join(key)).unwrap(),
                expected,
                "{key}"
            );
        }
    }
    fs::remove_dir_all(root).unwrap();
}

// The packaged program has no alternate /proc/sys root. Derive the expected
// tree independently from the test profiles' dotted keys and interface globs,
// following parse_line and apply_all in systemd 262.2.
fn expected(profile: &Path) -> BTreeMap<String, String> {
    let mut files: Vec<_> = fs::read_dir(profile.join("etc/sysctl.d"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|f| f.extension().is_some_and(|ext| ext == "conf"))
        .collect();
    files.sort();
    let mut values = BTreeMap::new();
    let mut globs = Vec::new();
    for file in files {
        for line in fs::read_to_string(file).unwrap().lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let item = line.strip_prefix('-').unwrap_or(line);
            let (key, value) = item.split_once('=').unwrap_or((item, ""));
            let key = key.trim().replace('.', "/");
            if key.contains('*') {
                globs.push((key, value.trim().to_string()));
            } else {
                values.insert(key, value.trim().to_string());
            }
        }
    }
    for (pattern, value) in globs {
        for interface in ["all", "default", "lo", "eth0", "vlan.42"] {
            values
                .entry(pattern.replace('*', interface))
                .or_insert_with(|| value.clone());
        }
    }
    values
}

#[test]
fn compiled_sysctl() {
    let Some(profiles) = std::env::var_os("NIXOS_SYSCTL") else {
        return;
    };
    for profile in std::env::split_paths(&profiles) {
        let root = scratch("profile");
        let manifest = fs::read_to_string(profile.join("epitaph-activation")).unwrap();
        let plan = activation::parse(&manifest).unwrap().1.sysctl.unwrap();
        let expected = expected(&profile);
        for key in expected.keys() {
            let path = root.join(key);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "").unwrap();
        }
        assert!(plan.apply(&root, |_, message| panic!("{message}")));
        eprintln!("{}: {} sysctls", profile.display(), expected.len());
        for (key, value) in expected {
            assert_eq!(
                fs::read_to_string(root.join(&key)).unwrap().trim_end(),
                value,
                "{key}"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }
}
