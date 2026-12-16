"""Give Cargo's test executables stable names for the Rust boot."""

import json
from pathlib import Path
import shutil
import subprocess
import sys

target = sys.argv[1]
tests = Path(__file__).resolve().parent.parent
output = tests / "target"
manifest = tests.parent / "mio" / "Cargo.toml"
command = [
    "cargo", "test", "--no-run", "--tests", "--locked", "--all-features",
    "--manifest-path", str(manifest), "--target", target, "--target-dir",
    str(output), "--message-format=json-render-diagnostics",
]
with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as build:
    for line in build.stdout:
        item = json.loads(line)
        if item.get("executable") and item["profile"]["test"]:
            name = item["target"]["name"]
            dest = output / target / "debug" / f"mio_{name}"
            shutil.copyfile(item["executable"], dest)
    sys.exit(build.wait())
