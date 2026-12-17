//! Both the loader and the libraries are ordinary files from the foreign closure.
use cases::translator::{installed, run, FOREIGN};

epitaph::native!();

fn main() {
    installed(|| {
        let command = |name: &str, args: &[&str]| run(&format!("/nix/profile/bin/{name}"), args);
        assert!(command("true", &[]).is_empty());
        assert_eq!(command("uname", &["-m"]), format!("{FOREIGN}\n").as_bytes());
        assert_eq!(command("printf", &["%08x", "42"]), b"0000002a");
        let script = "printf '%s ' \"$((6 * 7))\"; exec /nix/profile/bin/uname -m";
        assert_eq!(
            command("bash", &["--norc", "-c", script]),
            format!("42 {FOREIGN}\n").as_bytes()
        );
    });
}
