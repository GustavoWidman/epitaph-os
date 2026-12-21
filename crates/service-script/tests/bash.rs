//! Cargo builds examples alongside the integration tests. Use that exact
//! binary so the Python suite never invokes a second build under Cargo.
use std::process::Command;

#[test]
fn compare_with_bash() {
    for (tool, args) in [
        ("python3", &["--version"][..]),
        ("shfmt", &["--version"]),
        (
            "bash",
            &[
                "-c",
                "test \"${BASH_VERSINFO[0]}.${BASH_VERSINFO[1]}\" = 5.3",
            ],
        ),
    ] {
        let status = Command::new(tool)
            .args(args)
            .status()
            .unwrap_or_else(|error| panic!("service script tests require {tool}: {error}"));
        assert!(
            status.success(),
            "service script tests require Python 3, shfmt and Bash 5.3 ({tool} failed)"
        );
    }
    let exe = std::env::current_exe().unwrap();
    let runner = exe
        .ancestors()
        .map(|dir| dir.join("examples/run-service"))
        .find(|p| p.is_file())
        .expect("Cargo did not build the run-service example");
    for tests in ["nixos/test_unit_scripts.py", "nixos/test_iptables.py"] {
        let status = Command::new("python3")
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .args(["-B", tests, "-v"])
            // CI puts TMPDIR on /dev/shm, which can be mounted noexec.
            // The fixtures include executables, just like the example.
            .env("TMPDIR", runner.parent().unwrap())
            .env("SERVICE_SCRIPT_RUNNER", &runner)
            .status()
            .unwrap();
        assert!(status.success(), "{tests} failed");
    }
}
