"""Compile NixOS activation into file and mount operations on the build host."""

import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

from accounts import check_accounts
from activation_script import SYSTEM, compile_script
from agenix import compile_agenix
from job_script import Keep
from snippets import groups
from sysctl import compile_sysctl
from tmpfiles import check_mount, compile_rules
from unit_scripts import Closure, closure_paths

spec = json.loads(Path(sys.argv[1]).read_text())
uids = {u["name"]: u["name"] for u in spec.get("users", [])}
gids = {g["name"]: g["name"] for g in spec.get("groups", [])}
persistent = []
volatile = []
mounts = spec.get("mounts", [])
parameters = {}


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


# Build each family separately. If one cannot be compiled, discard its
# partial output before closing over shell dependencies.
strict = spec["strict"]
snippets = spec["snippets"]
reasons = {s["name"]: s["reason"] for s in snippets if s["reason"]}
report = []
scripts = Path(sys.argv[4]) if len(sys.argv) > 4 else None
if scripts:
    scripts.mkdir()
closure = Closure(closure_paths(Path(sys.argv[5]).read_text()), Path(sys.argv[6])) if len(sys.argv) > 6 else None


def record(name, tier, reason):
    report.append(f"{name}\t{tier}\t{reason}")


def source(names, last):
    """The text of a script which runs some of the snippets."""
    # Each one-snippet system script differs from the empty one only
    # between the prologue and the final current-system update.
    head, marker, tail = spec["emptyScript"].partition("# Make this configuration")
    assert marker
    head = head.removesuffix("\n")
    footer = marker + tail
    bodies = []
    for snippet in snippets:
        if snippet["name"] in names:
            wrapped = snippet["wrapped"]
            assert wrapped.startswith(head) and wrapped.endswith(footer)
            bodies.append(wrapped[len(head):-len(footer)].removesuffix("\n"))
    # The final shell owns the current-system update. Its cwd, options
    # and traps still apply, and an explicit exit must skip the update.
    end = footer if last else "exit $_status\n"
    template = Path(spec["template"]).read_text()
    return template.replace("@snippets@", head + "\n".join(bodies) + "\n" + end)


def script(index, names, last):
    if last and len(names) == len(snippets) and spec["stock"]:
        return "activate"
    path = f"epitaph-activate-{index}"
    if scripts:
        (scripts / path).write_text(source(names, last))
    return path


def program(index, text, path):
    """Compile a script to a program. Returns its file name, or None and
    why the script has to run in Bash."""
    if not closure:
        return None, "no closure"
    text = text()
    shell = text.partition("\n")[0].removeprefix("#!").strip()
    try:
        if not closure.executable(Path(shell)):
            raise Keep("missing shell")
        data = compile_script(text, shell, closure, path)
    except Keep as error:
        return None, str(error)
    name = f"epitaph-activate-{index}.json"
    if scripts:
        (scripts / name).write_text(data)
    return name, None


def scripted(name, index, path, text, whole):
    """A step which runs a script, as a program if its text compiles."""
    step = dict(name=name, script=path)
    file, problem = program(index, text, whole)
    if file:
        step["program"] = file
    else:
        plan["residual"].append(name)
    return step, problem


def finish(plan):
    for name in spec["afterBoot"]:
        record(name, "afterBoot", "explicitly deferred")
    for name in spec["anchors"]:
        if name not in spec["afterBoot"]:
            record(name, "anchor", "no commands")
    for name, reason in spec["servicesReport"].items():
        record("Home Manager " + name, "service", reason)
        plan["residual"].append("home-manager-" + name)
    data = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
    Path(sys.argv[2]).write_bytes(hashlib.sha256(data).hexdigest().encode() + b"\n" + data)
    if len(sys.argv) > 3:
        Path(sys.argv[3]).write_text("\n".join(report) + "\n")


plan = dict(version=1, persistent=persistent, volatile=volatile, mounts=mounts,
            store=spec.get("store", []), parameters=parameters,
            systemLinks=["/run/current-system", "/run/booted-system"], residual=[], steps=[])
if spec["stageReasons"]:
    names = [s["name"] for s in snippets]
    for name in names + ["mounts", "store", "wrappers", "tmpfiles", "sysctl", "firewall"]:
        record(name, "stage2", " ".join(spec["stageReasons"]))
    script(0, names, True)
    finish(dict(plan, stage2=True))
    sys.exit()

plan["firewall"] = spec["firewall"]
early = {m["mountPoint"] for m in mounts} | {"/", "/nix/store"}
if spec["wrappers"]:
    early.add(str(Path(spec["wrappers"]["wrapperDir"]).parent))
late = sorted(set(spec["mountPoints"]) - early)
for user in spec["homes"]:
    home = json.loads(Path(user["plan"]).read_text())
    cache = home["cache"]
    for path in (home["home"], home["current"], home["profile"], cache and cache["target"]):
        if path is not None:
            try:
                check_mount(path, late)
            except ValueError as error:
                if strict:
                    raise ValueError(f'Home Manager for {user["name"]}: {error}. Add the user to '
                                     'boot.epitaph.compiled.homeManagerServices.') from error
                spec["servicesReport"][user["name"]] = str(error)


def attempt(name, compile_step):
    if name in reasons:
        return None
    try:
        return compile_step()
    except (ValueError, KeyError, OSError, OverflowError, subprocess.CalledProcessError) as error:
        if strict:
            raise
        reasons[name] = str(error)
        return None


targets = {"/etc/" + name for name in ("passwd", "group", "shadow", "subuid", "subgid")}


def files(name, compile_step):
    start, other = len(persistent), len(volatile)

    def build():
        value = compile_step()
        for entry in persistent[start:] + volatile[other:]:
            entry["step"] = name
            check_mount(entry["path"], late)
            if entry["op"] != "dir":
                if entry["path"] in targets:
                    raise ValueError(f'duplicate activation target {entry["path"]}')
                targets.add(entry["path"])
        return value

    result = attempt(name, build)
    if name in reasons:
        del persistent[start:]
        del volatile[other:]
    return result


def user_files():
    check_accounts(spec["usersSpec"])
    check_mount("/root", late)
    check_mount("/home", late)
    # Opening the allocation maps creates missing parents. Leave
    # permissions on an existing state directory alone.
    check_mount("/var/lib/nixos", late)
    for user in spec["users"]:
        if user["createHome"]:
            check_mount(user["home"], late)
    return spec["usersSpec"]


def age_files():
    age = spec["agenix"]
    if age["keys"] is None or any(s[k] is None for s in age["secrets"] for k in ("uid", "gid")):
        raise ValueError("unknown secret owner or group")
    return compile_agenix(age, late, Path("agenix-mode"))


for path in ("/etc", "/etc/nixos", "/run"):
    directory(path)
directory("/tmp", 0o1777)
directory("/nix/store", 0o1775, 0, 30000)
if spec.get("legacyBinsh"):
    attempt("binsh", lambda: check_mount("/bin/sh", late))
elif spec["sh"]:
    def binsh():
        link("/usr/bin/sh", spec["sh"])
        link("/bin", "usr/bin")
    files("binsh", binsh)
if spec["env"]:
    files("usrbinenv", lambda: link("/usr/bin/env", spec["env"]))
if spec["modprobe"]:
    parameters["/proc/sys/kernel/modprobe"] = spec["modprobe"]
if spec["firmware"]:
    parameters["/proc/sys/kernel/hotplug"] = "\n"
    parameters["/sys/module/firmware_class/parameters/path"] = spec["firmware"]
# An empty replacement has no commands and hence no grouping node.
# No native step can rely on the account files in this case either.
missing_users = not any(s["name"] == "users" for s in snippets)
if missing_users:
    for name in ("etc", "agenixChown"):
        reasons.setdefault(name, "no users snippet")
accounts = None if missing_users else files("users", user_files)
if not missing_users and "users" not in reasons:
    files("etc", etc)
agenix = spec["agenix"] and attempt("agenixChown", age_files)

ordered, reasons = groups(snippets, reasons)
if strict and "users" in reasons:
    raise ValueError(f"unsupported activation: {reasons}")
for entries in (persistent, volatile):
    entries[:] = [e for e in entries if e.get("step") not in reasons]
if missing_users or "users" in reasons:
    reason = "no users snippet" if missing_users else "users runs in Bash"
    for name in ("wrappers", "tmpfiles"):
        reasons[name] = reason
    for user in spec["homes"]:
        spec["servicesReport"][user["name"]] = "; ".join(filter(None, [reason, user.get("bash")]))
else:
    plan["accounts"] = accounts
    plan["usersFallback"] = script("users", ["users"], False)
if "agenixInstall" not in reasons:
    plan["agenix"] = agenix

plan["homes"] = [u for u in spec["homes"] if u["name"] not in spec["servicesReport"]]
for user in plan["homes"]:
    bash = user.pop("bash", None)
    if bash:
        record("Home Manager " + user["name"], "mixed", "in Bash: " + bash)
        plan["residual"].append(f'home-manager-{user["name"]} ({bash})')
    else:
        record("Home Manager " + user["name"], "native", "supported entries with boot account lookup")


def record_script(name, label, reason, problem):
    if problem:
        record(name, "Bash " + label, f"{reason}. No program: {problem}")
    else:
        record(name, "program " + label, reason)


def boot_step(name, path, reason):
    step, problem = scripted(name, re.sub("[^a-zA-Z]+", "-", name), path, Path(path).read_text, path)
    if strict and problem:
        raise ValueError(f"{name} requires Bash: {problem}")
    record_script(name, name, reason, problem)
    return step


plan["steps"].append(dict(name="store"))
if spec["hostResolv"]:
    plan["steps"].append(boot_step("networking.useHostResolvConf", spec["hostResolv"],
                                   "import host DNS before activation"))
index = 0
for group in ordered:
    name = group[0]
    if name in reasons:
        label = "+".join(group)
        last = group is ordered[-1]
        filename = script(index, group, last)
        if last:
            plan["systemLinks"].remove("/run/current-system")
        step, problem = scripted(label, index, filename, lambda: source(group, last), f"{SYSTEM}/{filename}")
        index += 1
        if strict and problem:
            raise ValueError(f"unsupported activation snippets {label}: {problem}. To run a snippet after boot, "
                             "add it to boot.epitaph.compiled.afterBoot.")
        plan["steps"].append(step)
        for member in group:
            record_script(member, label, reasons[member], problem)
    else:
        if name == "binsh" and spec.get("legacyBinsh"):
            plan["legacyBinsh"] = dict(source=spec["legacyBinsh"],
                                       fallback=script("binsh", [name], False))
        plan["steps"].append(dict(name=name))
        record(name, "native", "NixOS account specification" if name == "users" else "supported snippet")

if spec["postBoot"]:
    plan["postBoot"] = boot_step("boot.postBootCommands", spec["postBoot"],
                                 "run boot commands after recording the booted system")

if spec["wrappers"]:
    before = len(mounts)
    files("wrappers", lambda: wrappers(spec["wrappers"]))
    if "wrappers" in reasons:
        del mounts[before:]
    else:
        volatile.append(dict(step="wrappers", op="text", path="/run/epitaph-wrappers",
                             data="", **metadata(0o644)))
        plan["steps"].append(dict(name="wrappers"))

root = Path(spec["etc"]).parent
plan["tmpfiles"] = attempt("tmpfiles", lambda: compile_rules(
    root, Path(spec["vendorTmpfiles"]), spec["runtimeTmpfiles"], spec["architecture"], uids, gids, late,
    strict=strict))
if plan["tmpfiles"] and spec["runtimeTmpfiles"] and not strict:
    names = " ".join(spec["runtimeTmpfiles"])
    volatile.append(dict(op="text", path="/run/epitaph-tmpfiles.env",
                         data=f'EPITAPH_TMPFILES="{names}"\n', **metadata(0o644)))
plan["sysctl"] = attempt("sysctl", lambda: compile_sysctl(
    root, Path(spec["vendorSysctl"]), spec["runtimeSysctl"], spec["sysctl"], persistent))
if spec["runtimeSysctl"]:
    reasons["sysctl"] = "runtime files requested"
for name in ("mounts", "store", "wrappers", "tmpfiles", "sysctl", "firewall"):
    if name == "firewall":
        if plan["firewall"] == "iptables":
            record(name, "service", "stock nft-backed iptables firewall.service after temporary protection")
        else:
            record(name, "native", "nftables ruleset loaded before dispatch")
    elif name == "wrappers" and not spec["wrappers"]:
        record(name, "disabled", "no privileged wrappers")
    elif name == "tmpfiles" and plan["tmpfiles"] and spec["runtimeTmpfiles"]:
        record(name, "native + service", "runtime files requested")
    elif name in reasons:
        record(name, "service", reasons[name])
    else:
        record(name, "native", "supported configuration")
finish(plan)
