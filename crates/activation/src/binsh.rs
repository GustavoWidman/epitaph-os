//! Before the /usr merge the shell snippet wrote through /bin. On a
//! rollback that can still be a symlink to the newer generation's usr/bin.

use super::remove;
use serde::Deserialize;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LegacyBinSh {
    source: String,
    pub(super) fallback: String,
}

impl LegacyBinSh {
    pub(super) fn install(&self, root: &Path) -> io::Result<()> {
        let bin = root.join("bin");
        fs::create_dir_all(&bin)?;
        // GNU chmod 0755 preserves a directory's set-ID bits.
        let special = bin.metadata()?.permissions().mode() & 0o6000;
        fs::set_permissions(&bin, Permissions::from_mode(special | 0o755))?;

        let tmp = bin.join(".sh.tmp");
        remove(&tmp)?;
        symlink(&self.source, &tmp)?;
        fs::rename(tmp, bin.join("sh"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Plan;
    use serde_json::json;
    use std::process::Command;

    const SHELL: &str = "/nix/store/example/bin/sh";

    #[test]
    fn matches_shell_commands() {
        let root = std::env::temp_dir().join(format!("activation-binsh-{}", std::process::id()));
        let sh = LegacyBinSh {
            source: SHELL.into(),
            fallback: "stock-binsh".into(),
        };
        for state in ["missing", "directory", "merged", "dangling", "file", "loop"] {
            let run = |native: bool| {
                fs::create_dir(&root).unwrap();
                let bin = root.join("bin");
                match state {
                    "directory" => fs::create_dir(&bin).unwrap(),
                    "merged" => {
                        fs::create_dir_all(root.join("usr/bin")).unwrap();
                        symlink("usr/bin", &bin).unwrap();
                    }
                    "dangling" => symlink("usr/bin", &bin).unwrap(),
                    "file" => fs::write(&bin, "keep").unwrap(),
                    "loop" => symlink("bin", &bin).unwrap(),
                    _ => {}
                }
                if bin.is_dir() {
                    fs::set_permissions(&bin, Permissions::from_mode(0o700)).unwrap();
                    fs::create_dir(bin.join("local")).unwrap();
                    symlink("local", bin.join(".sh.tmp")).unwrap();
                    symlink("old", bin.join("sh")).unwrap();
                }
                let success = if native {
                    sh.install(&root).is_ok()
                } else {
                    Command::new("sh")
                        .current_dir(&root)
                        .args([
                            "-ec",
                            r#"mkdir -p bin
                            chmod 0755 bin
                            ln -sfn "$1" bin/.sh.tmp
                            mv bin/.sh.tmp bin/sh"#,
                            "binsh",
                            SHELL,
                        ])
                        .output()
                        .unwrap()
                        .status
                        .success()
                };
                let result = (
                    success,
                    fs::read_link(&bin).ok(),
                    fs::read(&bin).ok(),
                    bin.metadata().ok().map(|m| m.permissions().mode()),
                    fs::read_link(bin.join("sh")).ok(),
                    bin.join(".sh.tmp").symlink_metadata().is_ok(),
                    bin.join("local").is_dir(),
                    bin.join("local/sh").is_symlink(),
                );
                fs::remove_dir_all(&root).unwrap();
                result
            };
            assert_eq!(run(true), run(false), "{state}");
        }
    }

    #[test]
    fn retries_in_place_even_on_an_unchanged_boot() {
        let root = std::env::temp_dir().join(format!("activation-retry-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::write(root.join(".epitaph-activation"), "digest").unwrap();
        fs::write(root.join("bin"), "keep").unwrap();
        let plan: Plan = serde_json::from_value(json!({
            "version":1, "mounts":[], "store":[], "parameters":{}, "systemLinks":[],
            "persistent":[], "volatile":[],
            "legacyBinsh":{"source":SHELL,"fallback":"stock-binsh"},
            "steps":[{"name":"before"},{"name":"binsh"},{"name":"after"}]
        }))
        .unwrap();
        let mut problems = Vec::new();
        let mut order = Vec::new();
        plan.apply_steps(
            &root,
            Path::new("/system"),
            "digest",
            &|_, _| panic!(),
            &mut problems,
            |step, _| {
                order.push(step.script.as_ref().unwrap_or(&step.name).clone());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(order, ["before", "binsh", "stock-binsh", "after"]);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("running stock binsh snippet in Bash"));
        fs::remove_dir_all(root).unwrap();
    }
}
