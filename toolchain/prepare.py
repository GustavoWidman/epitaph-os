"""Derive a static target from the pinned Rust distribution."""

import json
import subprocess
import sys
from pathlib import Path

out = Path(sys.argv[1])
for arch in ("aarch64", "x86_64"):
    linux = f"{arch}-unknown-linux-musl"
    target = f"{arch}-unknown-epitaph"
    spec = json.loads(subprocess.check_output([
        "rustc", "-Zunstable-options", "--print", "target-spec-json", "--target", linux
    ]))
    spec.update(os="epitaph", metadata={"std": True}, linker="rust-lld")
    spec["linker-flavor"] = "gnu-lld"
    spec["dynamic-linking"] = False
    spec["pre-link-args"] = {"gnu-lld": ["--fix-cortex-a53-843419"]} if arch == "aarch64" else {}
    for kind in ("static-nopic-exe", "static-pic-exe"):
        spec["pre-link-objects-fallback"][kind].append("epitaph.o")
    (out / f"{target}.json").write_text(json.dumps(spec))
