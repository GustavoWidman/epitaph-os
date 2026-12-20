"""Check agenix's secrets for the boot and resolve their modes."""

from pathlib import PurePosixPath
import re
import subprocess

from tmpfiles import check_mount


def mode(text, probe):
    """The mode chmod gives a decrypted secret, which age leaves at 0400."""
    if re.fullmatch("[0-7]{1,4}", text):
        return int(text, 8)
    probe.touch()
    probe.chmod(0o400)
    subprocess.run(["chmod", "--", text, probe], check=True)
    return probe.stat().st_mode & 0o7777


def absolute(path):
    parts = PurePosixPath(path).parts
    if not path.startswith("/") or path == "/" or ".." in parts:
        raise ValueError(f"agenix: invalid path {path}")
    return path


def compile_agenix(agenix, late_mounts, probe):
    for path in (agenix["mount"]["mountPoint"], agenix["secretsDir"]):
        check_mount(absolute(path), late_mounts)
    for identity in agenix["identities"]:
        for mount in late_mounts:
            if PurePosixPath(absolute(identity)).is_relative_to(mount):
                raise ValueError(f"agenix: identity {identity} is on {mount}, "
                                 "which is mounted only after activation")
    created = agenix.pop("createIdentities", [])
    for identity in created:
        if identity["path"] not in agenix["identities"]:
            raise ValueError(f'agenix: identity {identity["path"]} to create is not in age.identityPaths')
        check_mount(absolute(identity["publicKey"]), late_mounts)
    if created:
        # Left out when empty, so that other manifests stay as they were.
        agenix["createIdentities"] = created
    secrets = []
    for secret in agenix["secrets"]:
        name = PurePosixPath(secret["name"])
        if name.is_absolute() or not name.parts or ".." in name.parts:
            raise ValueError(f'agenix: invalid secret name {secret["name"]}')
        check_mount(absolute(secret["path"]), late_mounts)
        secrets.append(dict(secret, mode=mode(secret["mode"], probe)))
    return dict(agenix, secrets=secrets)
