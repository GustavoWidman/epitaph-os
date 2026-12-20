"""Check the unit tree after NixOS has merged packages, links and overrides."""

import json
from pathlib import Path
import re
import shlex
import sys

root = Path(sys.argv[1]).resolve(strict=True)
policy = json.loads(sys.argv[2])
removed = set(policy["removed"])
entries = {entry.name: entry for entry in root.iterdir()}

# Before and After alone never pull a unit into the transaction.
dependencies = {
    "[Unit]": {
        "Requires", "Wants", "Requisite", "BindsTo", "BindTo", "Upholds",
        "OnFailure", "OnSuccess", "PartOf", "JoinsNamespaceOf",
    },
    "[Service]": {"Sockets"},
    "[Socket]": {"Service"},
    "[Path]": {"Unit"},
    "[Timer]": {"Unit"},
}


def check(owner, target):
    # A reference to foo@bar.service also needs foo@.service unless this
    # instance has a fragment of its own.
    template = re.sub(r"@.*\.", "@.", target)
    if owner in removed:
        if target in entries or template in entries:
            sys.exit(f"Suppressed {owner} needs installed {target}. "
                     f"Add {owner} to boot.epitaph.compiled.keepUnits.")
        return
    if target in removed or (template in removed and target not in entries):
        sys.exit(f"{owner} needs {target} suppressed by compiled activation. "
                 f"Add {template} to boot.epitaph.compiled.keepUnits.")


def settings(path):
    section = ""
    pending = ""
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if line.startswith(("#", ";")):
            continue
        line = pending + line
        if line.endswith("\\"):
            pending = line[:-1] + " "
            continue
        pending = ""
        if line.startswith("["):
            section = line
        elif "=" in line:
            key, value = line.split("=", 1)
            yield section, key.strip(), value.strip()


def check_fragment(owner, path):
    for section, key, value in settings(path):
        if section == "[Unit]" and key in ("ConditionNeedsUpdate", "AssertNeedsUpdate") and value:
            check(owner, "systemd-update-done.service")
        if key in dependencies.get(section, ()):
            for name in shlex.split(value):
                check(owner, name.replace("%p", owner.rsplit(".", 1)[0].split("@")[0]))


for name in policy["keepUnits"]:
    if name not in entries or not entries[name].is_file():
        sys.exit(f"boot.epitaph.compiled.keepUnits requested missing unit {name}")

for name, override in policy["overrides"].items():
    if Path(override).is_file():
        check_fragment(name, Path(override))

for entry in sorted(entries.values()):
    if entry.suffix in (".wants", ".requires", ".upholds"):
        for link in entry.iterdir():
            if link.resolve() != Path("/dev/null"):
                check(entry.stem, link.name)
    elif entry.suffix == ".d":
        for path in entry.glob("*.conf"):
            if path.is_file():
                check_fragment(entry.stem, path)
    else:
        if entry.is_symlink():
            check(entry.name, entry.readlink().name)
        if entry.is_file():
            check_fragment(entry.name, entry)
