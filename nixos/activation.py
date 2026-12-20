"""Compile NixOS activation into file and mount operations on the build host."""

import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

from agenix import compile_agenix
from sysctl import compile_sysctl
from tmpfiles import check_mount, compile_rules

spec = json.loads(Path(sys.argv[1]).read_text())
uids = {u["name"]: u["uid"] for u in spec["users"]}
gids = {g["name"]: g["gid"] for g in spec["groups"]}
persistent = []
volatile = []
mounts = spec["mounts"]
parameters = {}
secrets = {}


def identity(name, ids):
    return int(name) if name.startswith("+") else ids[name]


def metadata(mode, uid=0, gid=0):
    return dict(mode=mode, uid=uid, gid=gid)


def directory(path, mode=0o755, uid=0, gid=0):
    if not path.startswith("/") or path == "/" or ".." in Path(path).parts:
        raise ValueError(f"invalid activation directory {path}")
    operations = volatile if Path(path).parts[1] in ("run", "tmp", "dev") else persistent
    operations.append(dict(op="dir", path=path, **metadata(mode, uid, gid)))


def text(path, data):
    persistent.append(dict(op="text", path=path, data=data, **metadata(0o644)))


def link(path, source):
    persistent.append(dict(op="link", path=path, source=source))


def accounts():
    passwd, group, shadow, subuid, subgid = [], [], [], [], []
    automatic = {}
    for g in sorted(spec["groups"], key=lambda g: g["gid"]):
        members = ",".join(sorted(set(g["members"])))
        group.append(f'{g["name"]}:x:{g["gid"]}:{members}\n')
    for u in sorted(spec["users"], key=lambda u: u["uid"]):
        name, uid, gid = u["name"], u["uid"], gids[u["group"]]
        passwd.append(f'{name}:x:{uid}:{gid}:{u["description"]}:{u["home"]}:{u["shell"]}\n')
        if u["createHome"]:
            directory(u["home"], int(u["homeMode"], 8), uid, gid)
        password = u["hashedPassword"]
        if u["hashedPasswordFile"] is not None:
            secrets[name] = u["hashedPasswordFile"]
            password = "!"
        elif u["password"] is not None:
            # Like NixOS, only for configurations already putting a password in the store.
            password = subprocess.check_output(
                ["openssl", "passwd", "-6", "-stdin"], input=u["password"] + "\n", text=True
            ).strip()
        expires = ""
        if u["expires"]:
            expires = (datetime.date.fromisoformat(u["expires"]) - datetime.date(1970, 1, 1)).days
        shadow.append(f'{name}:{password if password is not None else "!"}:1:::::{expires}:\n')
        for r in u["subUidRanges"]:
            subuid.append(f'{name}:{r["startUid"]}:{r["count"]}\n')
        for r in u["subGidRanges"]:
            subgid.append(f'{name}:{r["startGid"]}:{r["count"]}\n')
        if u["autoSubUidGidRange"]:
            # Stable across additions/removals of other users.
            if not 1000 <= uid < 30000:
                raise ValueError(f"{name}: set explicit subordinate ranges outside UIDs 1000..29999")
            automatic[name] = 100000 + (uid - 1000) * 65536
            for lines in (subuid, subgid):
                lines.append(f"{name}:{automatic[name]}:65536\n")
    for lines in (subuid, subgid):
        ranges = []
        for line in lines:
            name, start, count = line.split(":")
            ranges.append((int(start), int(start) + int(count), name))
        ranges.sort()
        for left, right in zip(ranges, ranges[1:]):
            if left[1] > right[0]:
                raise ValueError(f"overlapping subordinate ranges for {left[2]} and {right[2]}")
    for name, lines in (("passwd", passwd), ("group", group), ("subuid", subuid), ("subgid", subgid)):
        text("/etc/" + name, "".join(lines))
    for kind, ids in (("users", uids), ("groups", gids)):
        text("/var/lib/nixos/declarative-" + kind, " ".join(sorted(ids)))
    for kind, ids in (("uid", uids), ("gid", gids), ("auto-subuid", automatic)):
        text("/var/lib/nixos/" + kind + "-map", json.dumps(ids, sort_keys=True))
    return dict(path="/etc/shadow", data="".join(shadow), **metadata(0o640, gid=gids["shadow"]))


def etc():
    root = Path(spec["etc"])
    link("/etc/static", str(root))
    copied = []
    for entry in sorted(root.rglob("*")):
        if not entry.is_symlink():
            continue
        name = str(entry.relative_to(root))
        target = "/etc/" + name
        mode = Path(str(entry) + ".mode")
        if not mode.is_file() or mode.is_symlink():
            link(target, "/etc/static/" + name)
            continue
        copied.append(name)
        if mode.read_text().strip() == "direct-symlink":
            link(target, os.readlink(entry))
        else:
            uid = identity(Path(str(entry) + ".uid").read_text().strip(), uids)
            gid = identity(Path(str(entry) + ".gid").read_text().strip(), gids)
            persistent.append(dict(op="copy", path=target, source=str(entry),
                                   **metadata(int(mode.read_text(), 8), uid, gid)))
    text("/etc/.clean", "".join(name + "\n" for name in copied))
    text("/etc/NIXOS", "")


def capabilities(value):
    if not value:
        return []
    # Linux vfs_cap_data revision 2. NixOS adds SETPCAP so the wrapper can
    # raise the named capabilities into the ambient set.
    numbers = dict(re.findall(r"^#define\s+(CAP_\w+)\s+(\d+)\s*$",
                              Path(spec["capabilities"]).read_text(), re.M))
    match = re.fullmatch(r"([a-zA-Z0-9_,]+)[+=](ep|pe|p)", value)
    if not match:
        raise ValueError(f"unsupported wrapper capabilities: {value}")
    bits = 1 << int(numbers["CAP_SETPCAP"])
    for name in match[1].upper().split(","):
        bits |= 1 << int(numbers[name])
    flags = 0x02000000 | int("e" in match[2])
    return list(struct.pack("<5I", flags, bits & 0xffffffff, 0, bits >> 32, 0))


def wrappers(w):
    root = w["wrapperDir"]
    mounts.append(dict(device="tmpfs", mountPoint=str(Path(root).parent), fsType="tmpfs",
                       options=["nodev", "mode=755", "size=" + w["wrapperDirSize"]]))
    directory(root)
    sources = {name: src for src, name in re.findall(
        r'^cp (/nix/store/\S+/bin/security-wrapper) "\$wrapperDir/([^/"]+)"$', w["script"], re.M)}
    for program in w["programs"]:
        name = program["program"]
        if not name or name in (".", "..") or "/" in name or name not in sources:
            raise ValueError(f"cannot identify NixOS wrapper for {name}")
        # Let the build host's GNU chmod interpret symbolic modes exactly
        # as the NixOS service would on a file with all permissions cleared.
        probe = Path("mode")
        probe.touch()
        probe.chmod(0)
        mode = program["permissions"]
        # A sandbox can silently strip set-ID bits on the build host.
        # Compute those separately from the ordinary permission bits.
        special = 0o4000 * program["setuid"] | 0o2000 * program["setgid"]
        if re.fullmatch("[0-7]{1,4}", mode):
            special |= int(mode, 8) & 0o7000
        elif not re.fullmatch(r"([ugoa]*[+-][rwxX]+,?)+", mode):
            raise ValueError(f"{name}: unsupported wrapper mode {mode}")
        subprocess.run(["chmod", "--", mode, probe], check=True)
        volatile.append(dict(op="copy", path=root + "/" + name, source=sources.pop(name),
                             caps=capabilities(program["capabilities"]),
                             **metadata(special | (probe.stat().st_mode & 0o777),
                                        uids[program["owner"]], gids[program["group"]])))


for path in ("/etc", "/etc/nixos", "/var", "/var/lib", "/var/lib/nixos", "/home", "/run"):
    directory(path)
directory("/tmp", 0o1777)
directory("/root", 0o700)
directory("/nix/store", 0o1775, 0, 30000)
if spec["sh"]:
    link("/usr/bin/sh", spec["sh"])
    link("/bin", "usr/bin")
if spec["env"]:
    link("/usr/bin/env", spec["env"])
if spec["modprobe"]:
    parameters["/proc/sys/kernel/modprobe"] = spec["modprobe"]
if spec["firmware"]:
    parameters["/proc/sys/kernel/hotplug"] = "\n"
    parameters["/sys/module/firmware_class/parameters/path"] = spec["firmware"]
shadow = accounts()
etc()
if spec["wrappers"]:
    wrappers(spec["wrappers"])
# Include the wrapper tmpfs in the early set before checking targets.
early_mounts = {m["mountPoint"] for m in mounts} | {"/", "/nix/store"}
late_mounts = sorted(set(spec["mountPoints"]) - early_mounts)
# Check homes before the generic directory pass so a late home mount
# identifies the affected account and the service that can wait for it.
for user in spec["homes"]:
    home = json.loads(Path(user["plan"]).read_text())
    cache = home["cache"]
    for path in (home["home"], home["current"], home["profile"], cache and cache["target"]):
        if path is not None:
            try:
                check_mount(path, late_mounts)
            except ValueError as error:
                raise ValueError(f'Home Manager for {user["name"]}: {error}. Add the user to '
                                 'boot.epitaph.compiled.homeManagerServices.') from error
check_mount(shadow["path"], late_mounts)
seen = {shadow["path"]}
for entry in persistent + volatile:
    check_mount(entry["path"], late_mounts)
    if entry["op"] != "dir":
        if entry["path"] in seen:
            raise ValueError(f'duplicate activation target {entry["path"]}')
        seen.add(entry["path"])
tmpfiles = compile_rules(Path(spec["etc"]).parent, Path(spec["vendorTmpfiles"]),
                         spec["runtimeTmpfiles"], spec["architecture"], uids, gids, late_mounts)
agenix = spec["agenix"] and compile_agenix(spec["agenix"], late_mounts, Path("agenix-mode"))
sysctl = compile_sysctl(Path(spec["etc"]).parent, Path(spec["vendorSysctl"]),
                        spec["runtimeSysctl"], spec["sysctl"], persistent)
plan = dict(version=1, homes=spec["homes"], sysctl=sysctl, tmpfiles=tmpfiles, persistent=persistent, volatile=volatile, mounts=mounts,
            store=spec["store"], parameters=parameters, shadow=shadow, secrets=secrets, agenix=agenix,
            systemLinks=["/run/current-system", "/run/booted-system"])
data = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
Path(sys.argv[2]).write_bytes(hashlib.sha256(data).hexdigest().encode() + b"\n" + data)
