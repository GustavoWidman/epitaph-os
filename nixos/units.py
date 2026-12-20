"""Pack the immutable part of the generation's system unit directory."""

import json
import os
from pathlib import Path
import sys

root = Path(sys.argv[1]).resolve(strict=True)
store = Path("/nix/store")


def entry(path, parents):
    # Keep the first hop for readlink, even when the file is several links away.
    if path.is_symlink():
        target = os.readlink(path)
        try:
            resolved = path.resolve()
        except RuntimeError:  # symlink loop
            return [target, False]
        return [target, contents(resolved, parents)]
    return contents(path, parents)


def contents(path, parents):
    if path == Path("/dev/null"):
        return ""
    if not (path.is_relative_to(store) or path.is_relative_to(root)):
        # The target may only exist at runtime. Do not read it on the build host.
        return None
    if path.is_dir() and path not in parents:
        return {p.name: entry(p, parents | {path}) for p in sorted(path.iterdir())}
    if path.is_file():
        return path.read_bytes().decode("utf-8", "replace")
    # A dangling store link or a cycle has no readable contents.
    return False


json.dump([1, str(root), contents(root, set())], sys.stdout, separators=(",", ":"))
