#!/usr/bin/env python3
"""old_images.py REPOSITORY TAG [--delete]: names the disks for `nix run` that
the releases before TAG still have, and deletes them if asked to.

`nix run` takes the disk of the latest release alone, and each is larger than
all else of a release together. Nothing but a file with one of the names in
NAMES is ever deleted, and nothing at all unless TAG is out and has every one
of them."""

import json
import re
import subprocess
import sys

NAMES = {
    f"epitaph-run-{arch}.img.zst{end}" for arch in ("x86_64", "aarch64") for end in ("", ".sha256")
}
VERSION = re.compile(r"v(\d+)\.(\d+)\.(\d+)")


def api(*arguments):
    return subprocess.run(["gh", "api", *arguments], capture_output=True, text=True, check=True).stdout


def version(release):
    """The numbers of a release that is out, None for a draft or another tag."""
    match = VERSION.fullmatch(release["tag_name"])
    if release["draft"] or not match:
        return None
    return tuple(int(number) for number in match.groups())


def old(releases, tag):
    """The files to delete, each with the tag of its release."""
    newest = [release for release in releases if release["tag_name"] == tag and version(release)]
    if len(newest) != 1:
        raise SystemExit(f"{tag} is not out")
    missing = NAMES - {asset["name"] for asset in newest[0]["assets"]}
    if missing:
        raise SystemExit(f"{tag} has no {', '.join(sorted(missing))}")
    return [
        (release["tag_name"], asset)
        for release in releases
        if version(release) and version(release) < version(newest[0])
        for asset in release["assets"]
        if asset["name"] in NAMES
    ]


def main(repository, tag, *options):
    if options not in ((), ("--delete",)):
        raise SystemExit(__doc__)
    pages = json.loads(api("--paginate", "--slurp", f"repos/{repository}/releases?per_page=100"))
    for of, asset in old([release for page in pages for release in page], tag):
        print(f"{of} {asset['name']} {asset['id']}")
        if options:
            api("--method", "DELETE", f"repos/{repository}/releases/assets/{asset['id']}")


if __name__ == "__main__":
    main(*sys.argv[1:])
