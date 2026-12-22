"""Compile system tmpfiles.d into unit::tmpfiles::Item values for PID 1."""

from pathlib import Path
import re
import shlex

# In precedence order, as in unit::tmpfiles::DIRECTORIES. NixOS installs
# package rules in /etc. The other directories can be empty on a new disk.
DIRECTORIES = ("etc/tmpfiles.d", "run/tmpfiles.d", "usr/local/lib/tmpfiles.d", "usr/lib/tmpfiles.d")
KINDS = {
    "f": "File", "F": "File", "w": "Write", "D": "EmptiedDirectory",
    "e": "ExistingDirectory", "p": "Pipe", "L": "Link", "C": "Copy",
    "r": "Remove", "R": "RemoveTree", "z": "Adjust", "Z": "AdjustTree",
    "x": "Exclude", "X": "ExcludeAlone",
    **dict.fromkeys("dvqQ", "Directory"),
    **{c: {"Device": {"block": c == "b"}} for c in "bc"},
    **{c: {"Attributes": c} for c in "aAhH"},
}
# The last column is the rest of the line, with literal quotes. Only the
# first six columns are words.
PART = re.compile(r"""[^\s"'\\]+|\\.|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'""")
ESCAPE = re.compile(rb"""\\(x[0-9a-fA-F]{2}|[0-7]{3}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.|$)""")
SPECIAL = dict(zip(b"abfnrtvs", b"\a\b\f\n\r\t\v "))


def unescape(value):
    # Octal and hex escapes encode bytes. A sequence of them can encode
    # one UTF-8 character, whereas \u and \U name a whole character.
    def decode(match):
        escape = match[1]
        if len(escape) > 1:
            if escape.startswith((b"u", b"U")):
                code = int(escape[1:], 16)
                if code > 0x10ffff:
                    raise ValueError("invalid Unicode escape")
                return chr(code).encode()
            if escape.startswith(b"x"):
                return bytes([int(escape[1:], 16)])
            return bytes([int(escape, 8)])
        if escape and escape[0] in SPECIAL:
            return bytes([SPECIAL[escape[0]]])
        if escape and escape in b"""\\;"'""":
            return escape
        raise ValueError(f"invalid escape {match[0]!r}")

    text = ESCAPE.sub(decode, value.encode()).decode()
    if "\0" in text:
        raise ValueError("embedded NUL")
    return text


def fields(line):
    for _ in range(6):
        line = line.lstrip()
        parts = []
        while line and not line[0].isspace():
            match = PART.match(line)
            if not match:
                raise ValueError("bad quoting or escape")
            part = match[0]
            parts.append(part[1:-1] if part[0] in "'\"" else part)
            line = line[len(part):]
        yield unescape("".join(parts)) if parts else "-"
    yield line.strip() or "-"


def identity(name, ids):
    number = int(name) if re.fullmatch("0|[1-9][0-9]*", name) else ids.get(name)
    if isinstance(number, str):
        return number
    if number is None or number == 65535 or not 0 <= number < 2**32 - 1:
        raise ValueError(f"unknown or invalid identity {name!r}")
    return str(number)


def owner(name, ids):
    if name == "-":
        return None
    account = name.removeprefix(":")
    # A name that the build does not know may be that of an account made on
    # the machine. PID 1 leaves the line out if it finds none.
    known = account.isdigit() or account in ids
    return dict(name=identity(account, ids) if known else account, if_new=name.startswith(":"))


def undeclared(rule, uids, gids):
    owners = (("user", uids), ("group", gids))
    return [f"{kind} {rule[kind]['name']!r}" for kind, ids in owners
            if kind in rule and not rule[kind]["name"].isdigit() and rule[kind]["name"] not in ids]


def acl(rule, uids, gids):
    parts = rule.strip().split(":")
    prefix = parts.pop(0) + ":" if parts[0] in ("d", "default") else ""
    tag, name, perms = parts
    if tag not in ("u", "user", "g", "group", "m", "mask", "o", "other") or not re.fullmatch("[rwxX-]+", perms):
        raise ValueError(f"invalid ACL {rule}")
    if name:
        if tag[0] not in "ug":
            raise ValueError(f"invalid ACL {rule}")
        name = identity(name, uids if tag[0] == "u" else gids)
    return prefix + ":".join((tag, name, perms))


def item(line, fixed, uids, gids):
    action, path, mode, user, group, _, argument = fields(line)
    letter, modifiers = action[:1], action[1:]
    if (letter not in KINDS or set(modifiers) - set("+-!=?$^") or len(set(modifiers)) != len(modifiers)):
        raise ValueError(f"unsupported type or modifier {action!r}")
    if (("?" in modifiers and letter != "L") or ("^" in modifiers and letter != "f")
            or ("+" in modifiers and letter not in "fwLpbcCaA")):
        raise ValueError(f"unsupported modifier in {action}")
    # Ages are used only by --clean. '$' is for --purge.

    def specifier(match):
        key = match[1]
        if key in "bmHlqv":
            return match[0]  # expanded with the manager's Host at boot
        if key not in fixed:
            raise ValueError(f"unknown specifier %{key}")
        return fixed[key].replace("%", "%%")

    def expand(value):
        return re.sub("%([%a-zA-Z0-9])", specifier, value)

    path = Path(expand(path))
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(f"invalid path {path}")
    path = "/" + str(path).lstrip("/")
    if letter in "xX":
        return dict(kind=KINDS[letter], path=path)
    if mode != "-":
        if not re.fullmatch("[:~]*[0-7]+", mode) or int(mode.lstrip(":~"), 8) > 0o7777:
            raise ValueError(f"invalid mode {mode}")
        mode = dict(bits=int(mode.lstrip(":~"), 8), if_new=":" in mode, masked="~" in mode)
    else:
        mode = None
    if argument == "-":
        if letter in "wbcahAH" or "^" in modifiers:
            raise ValueError(f"{action} needs an argument")
        argument = None
    else:
        argument = expand(unescape(argument) if letter in "fFw" else argument)
        if letter in "aA":
            argument = ",".join(acl(rule, uids, gids) for rule in argument.split(","))
        if letter in "hH" and not re.fullmatch(r"[-+=]?[sucSiadAjtDTeCP]+", argument):
            raise ValueError(f"unsupported file flags {argument}")
        if letter in "bc" and (not re.fullmatch("[0-9]+:[0-9]+", argument)
                               or any(int(n) >= 2**32 for n in argument.split(":"))):
            raise ValueError(f"invalid device {argument}")
        if letter == "C" and not argument.startswith("/"):
            raise ValueError("copy source must be absolute")
    rule = dict(kind=KINDS[letter], path=path, argument=argument, mode=mode,
                user=owner(user, uids), group=owner(group, gids),
                force="+" in modifiers or letter == "F",
                replace="=" in modifiers or ("+" in modifiers and letter in "pbc"),
                may_fail="-" in modifiers, if_target="?" in modifiers, credential="^" in modifiers)
    return {key: value for key, value in rule.items() if value is not None and value is not False}


def check_mount(path, late_mounts, *, glob=False):
    # A glob can only be checked up to the first pattern character.
    prefix = re.split(r"[*?\[]", path, maxsplit=1)[0] if glob else path
    for mount in late_mounts:
        if Path(prefix).is_relative_to(mount):
            raise ValueError(f"target {path} would be hidden by later mount {mount}")


def compile_rules(root, vendor, runtime, architecture, uids, gids, late_mounts, *, strict=False):
    files = {}
    # Nixpkgs adds PREFIX/lib after /usr/lib. It normally moves the
    # defaults into example/ and selects them through /etc/tmpfiles.d.
    for directory in [root / name for name in DIRECTORIES] + [vendor]:
        for file in directory.glob("*.conf"):
            files.setdefault(file.name, file)
    for name in runtime:
        if name not in files:
            raise ValueError(f"runtimeTmpfiles: no such configuration file {name!r}")
    release = {}
    for line in (root / "etc/os-release").read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            release[key] = "".join(shlex.split(value))
    fixed = dict(zip("ABMowW", (release.get(key, "") for key in
                 ("IMAGE_VERSION", "BUILD_ID", "IMAGE_ID", "ID", "VERSION_ID", "VARIANT_ID"))))
    fixed.update({"%": "%", "a": architecture, "C": "/var/cache", "D": "/usr/share",
                  "E": "/etc", "g": "root", "u": "root", "G": "0", "U": "0", "h": "/root",
                  "L": "/var/log", "S": "/var/lib", "t": "/run", "T": "/tmp", "V": "/var/tmp"})
    makers, rest, excluded, doubtful = {}, [], [], set()
    for name, file in sorted(files.items()):
        if name in runtime or file.resolve() == Path("/dev/null"):
            continue
        for number, line in enumerate(file.read_text().splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                rule = item(line, fixed, uids, gids)
                kind = rule["kind"]
                if kind in ("Exclude", "ExcludeAlone"):
                    excluded.append(rule)
                    continue
                maker = kind in ("File", "Directory", "EmptiedDirectory", "Pipe", "Link", "Copy") or "Device" in kind
                check_mount(rule["path"], late_mounts, glob=not maker)
                unknown = undeclared(rule, uids, gids)
                if unknown and strict:
                    raise ValueError(f"unknown {' and '.join(unknown)}")
                # The early pass over /dev makes the node without the owner.
                if unknown and Path(rule["path"]).is_relative_to("/dev"):
                    raise ValueError(f"unknown {' and '.join(unknown)} for a device")
                # A line that is left out does not take the path from another.
                if maker and rule["path"] in makers and (unknown or rule["path"] in doubtful):
                    raise ValueError(f"{rule['path']} depends on which accounts exist")
            except ValueError as error:
                raise ValueError(f"{name}:{number}: {error}. To defer this file, add "
                                 f"{name} to boot.epitaph.compiled.runtimeTmpfiles") from error
            if maker:
                makers.setdefault(rule["path"], rule)
                if unknown:
                    doubtful.add(rule["path"])
            else:
                rest.append(rule)
    # Match the command's first maker wins and parent-before-child order.
    items = [makers[path] for path in sorted(makers)] + rest
    # At boot, exclusions matter only to what removes the files in a directory.
    if any(rule["kind"] in ("EmptiedDirectory", "RemoveTree") for rule in items):
        items += excluded
    return dict(items=items, residual=bool(runtime))
