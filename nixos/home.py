"""Expand Home Manager's generation into the exact leaves that find visits."""

import json
from pathlib import Path
import sys


plan = json.loads(Path(sys.argv[1]).read_text())
forced = tuple(plan.pop("forced"))
extension = plan.pop("extension")
overwrite = plan.pop("overwrite")
files = Path(plan["files"])
plan["links"] = []
for path in sorted(files.rglob("*")):
    if path.is_symlink() or path.is_file():
        name = str(path.relative_to(files))
        backup = str(Path(plan["home"]) / name) + "." + extension if extension else None
        plan["links"].append(dict(target=name, force=name.startswith(forced),
                                  backup=backup, overwrite=overwrite))

cache = plan["cache"]
if cache:
    cache["files"] = [(p.name, p.stat().st_size) for p in sorted(Path(cache["source"]).iterdir())]

Path(sys.argv[2]).write_text(json.dumps(plan))
