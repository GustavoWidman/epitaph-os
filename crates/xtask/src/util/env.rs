use std::env;
use std::path::PathBuf;

pub(crate) fn required_env(name: &str) -> Result<PathBuf, String> {
    env::var_os(name)
        .map(PathBuf::from)
        .ok_or_else(|| format!("missing ${name}; enter the Nix dev shell"))
}
