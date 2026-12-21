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
        let shell = bin.join("sh");
        // Both commands can put their source inside a directory. Only
        // ln -n treats a symlink to a directory as a leaf. Leave both
        // names intact for the stock retry if either needs that behavior.
        for (path, metadata) in [(&tmp, tmp.symlink_metadata()), (&shell, shell.metadata())] {
            match metadata {
                Ok(m) if m.is_dir() => {
                    return Err(io::Error::new(
                        io::ErrorKind::IsADirectory,
                        format!("{} is a directory", path.display()),
                    ));
                }
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        remove(&tmp)?;
        symlink(&self.source, &tmp)?;
        fs::rename(tmp, shell)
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
        for state in [
            "missing",
            "directory",
            "merged",
            "dangling",
            "file",
            "loop",
            "tmp-dir",
            "shell-dir",
            "shell-dir-link",
        ] {
            let run = |native: bool| {
                fs::create_dir(&root).unwrap();
                let bin = root.join("bin");
                match state {
                    "directory" | "tmp-dir" | "shell-dir" | "shell-dir-link" => {
                        fs::create_dir(&bin).unwrap();
                    }
                    "merged" => {
                        fs::create_dir_all(root.join("usr/bin")).unwrap();
                        symlink("usr/bin", &bin).unwrap();
                    }
                    "dangling" => symlink("usr/bin", &bin).unwrap(),
                    "file" => fs::write(&bin, "keep").unwrap(),
                    "loop" => symlink("bin", &bin).unwrap(),
                    _ => {}
                }
                let tmp = bin.join(".sh.tmp");
                let shell = bin.join("sh");
                if bin.is_dir() {
                    fs::set_permissions(&bin, Permissions::from_mode(0o700)).unwrap();
                    fs::create_dir(bin.join("local")).unwrap();
                    if state == "tmp-dir" {
                        fs::create_dir(&tmp).unwrap();
                    } else {
                        symlink("local", &tmp).unwrap();
                        match state {
                            "shell-dir" => fs::create_dir(&shell).unwrap(),
                            "shell-dir-link" => symlink("local", &shell).unwrap(),
                            _ => symlink("old", &shell).unwrap(),
                        }
                    }
                }
                let stock = || {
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
                let success = if !native {
                    stock()
                } else if matches!(state, "tmp-dir" | "shell-dir" | "shell-dir-link") {
                    let error = sh.install(&root).unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::IsADirectory);
                    if state == "tmp-dir" {
                        assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0);
                        assert!(shell.symlink_metadata().is_err());
                    } else {
                        assert_eq!(fs::read_link(&tmp).unwrap(), Path::new("local"));
                        assert!(shell.is_dir());
                    }
                    stock()
                } else {
                    sh.install(&root).is_ok()
                };
                let result = (
                    success,
                    fs::read_link(&bin).ok(),
                    fs::read(&bin).ok(),
                    bin.metadata().ok().map(|m| m.permissions().mode()),
                    fs::read_link(&shell).ok(),
                    shell.is_dir(),
                    fs::read_link(shell.join("sh")).ok(),
                    fs::read_link(shell.join(".sh.tmp")).ok(),
                    tmp.symlink_metadata().is_ok(),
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
