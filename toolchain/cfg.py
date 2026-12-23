"""Select the Linux ABI for Cargo dependencies that do not name Epitaph."""

import os
import sys
from pathlib import Path


def use_linux():
    root = Path(os.environ["CARGO_MANIFEST_DIR"]).resolve()
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    # Cargo gives a checksum to every package of a vendored directory.
    is_foreign = (
        root.is_relative_to(home / "registry/src")
        or root.is_relative_to(home / "git/checkouts")
        or (root / ".cargo-checksum.json").is_file()
    )
    if not is_foreign:
        return False

    # A git checkout can contain several independent packages.
    for directory, children, files in root.walk():
        if directory != root and "Cargo.toml" in files:
            children.clear()
            continue
        for name in files:
            if name.endswith(".rs") and b'"epitaph"' in (directory / name).read_bytes():
                return False
    return True


mode, *args = sys.argv[1:]
if mode == "rustc":
    # Cargo resolves target dependencies once for the entire graph.
    probe = "-" in args and ("--print=cfg" in args or "--print" in args and "cfg" in args)
    if probe or ("CARGO_MANIFEST_DIR" in os.environ and use_linux()):
        args.extend(["-Aexplicit_builtin_cfgs_in_flags", "--cfg", 'target_os="linux"'])
elif os.environ.get("TARGET", "").endswith("-unknown-epitaph"):
    # Build scripts often compare the OS or pass the triple to configure.
    if use_linux():
        arch = os.environ["CARGO_CFG_TARGET_ARCH"]
        os.environ["CARGO_CFG_TARGET_OS"] = "linux"
        os.environ["TARGET"] = f"{arch}-unknown-linux-musl"
        for tool in ("CC", "AR"):
            os.environ[f"{tool}_{arch}_unknown_linux_musl"] = os.environ[f"{tool}_{arch}_unknown_epitaph"]
    else:
        os.environ["CARGO_CFG_TARGET_OS"] = "epitaph"

os.execvp(args[0], args)
