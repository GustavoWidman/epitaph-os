"""Put the helper in place of what it knows in Home Manager's activation script.

What is not found in the script exactly once stays there. It is slower then,
and does the same.
"""

import json
from pathlib import Path
import sys


spec = json.loads(Path(sys.argv[1]).read_text())
script = Path(spec["activate"]).read_text()
helper = f"/usr/lib/epitaph/home-activate {spec['plan']} --step"
realise = 'run --silence nix-store --realise "$newGenPath" --add-root'
changes = [
    # The boot has the generation's closure, and its root in the system's.
    ("nix-build --quiet --expr '{}' --no-out-link\n", ""),
    # Nix makes the directory of the profiles on its way, root's elsewhere.
    ("nix-env -q > /dev/null 2>&1 || true\n", """if (( UID )); then
  mkdir -p "${XDG_STATE_HOME:-$HOME/.local/state}/nix/profiles"
else
  mkdir -p /nix/var/nix/profiles/per-user/root
fi
"""),
    (f'{realise} "$newGenGcPath"', f'{helper} root "$newGenGcPath"'),
    (f'{realise} "$currentGenGcPath"', f'{helper} root "$currentGenGcPath"'),
]
for name, entry in sorted(spec["entries"].items()):
    title = f'_iNote "Activating %s" "{name}"\n'
    changes.append((title + entry["data"], entry["call"]))
for old, new in changes:
    if script.count(old) == 1:
        script = script.replace(old, new)
    else:
        print(f"stays in Bash: {old.splitlines()[0]}", file=sys.stderr)

# A trial or a verbose run is Home Manager's.
first, rest = script.split("\n", 1)
original = f'if [[ -v DRY_RUN || -v VERBOSE ]]; then exec {spec["activate"]} "$@"; fi'
out = Path(sys.argv[2])
out.mkdir()
target = out / "activate"
target.write_text("\n".join([first, original, rest]))
target.chmod(0o755)
