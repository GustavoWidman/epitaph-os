"""Resolve the ordered option map used by systemd-sysctl at boot."""

from pathlib import Path

DIRECTORIES = ("etc/sysctl.d", "run/sysctl.d", "usr/local/lib/sysctl.d", "usr/lib/sysctl.d")


def parse_line(line, options):
    line = line.strip(" \t\r\n")
    if not line or line.startswith("#"):
        return
    if "\0" in line:
        raise ValueError("embedded NUL")
    dash = line.startswith("-")
    key, equals, value = line.removeprefix("-").partition("=")
    if not equals and not dash:
        raise ValueError("expected key=value or -key")
    key = key.strip(" \t")
    if "." in key.partition("/")[0]:
        key = key.translate(str.maketrans("./", "/."))
    key = "/".join(part for part in key.split("/") if part not in ("", "."))
    if not key or ".." in key.split("/") or "\\" in key:
        raise ValueError("invalid or unsupported key")
    value = value.strip(" \t") if equals else None
    ignore = dash and bool(equals)
    # An identical assignment keeps its position and either '-' applies.
    # A changed assignment moves to the end, even across files.
    if key in options and options[key]["value"] == value:
        options[key]["ignore"] |= ignore
    else:
        options.pop(key, None)
        options[key] = dict(key=key, value=value, ignore=ignore)


def compile_sysctl(root, vendor, runtime, program, persistent):
    files = {}
    paths = set()
    for directory in [root / name for name in DIRECTORIES] + [vendor]:
        for file in directory.glob("*.conf"):
            if directory != vendor:
                paths.add("/" + str(file.relative_to(root)))
            files.setdefault(file.name, file)

    options = {}
    deferred = set(runtime)
    for name, file in sorted(files.items()):
        if name in runtime:
            deferred.discard(name)
            continue
        if file.resolve() == Path("/dev/null"):
            continue
        number = 1
        try:
            with file.open("rb") as lines:
                for number, line in enumerate(lines, 1):
                    parse_line(line.decode(), options)
        except (ValueError, OSError) as error:
            raise ValueError(f"{file}:{number}: {error}. To defer this file, add "
                             f"{name} to boot.epitaph.compiled.runtimeSysctl") from error
    if deferred:
        raise ValueError(f"runtimeSysctl: no such configuration file {min(deferred)!r}")
    # A runtime file may change the meaning of any earlier glob or key.
    # Give the real tool the entire ordered set, once, in that case.
    if runtime:
        return None
    links = {e["path"]: e["source"] for e in persistent
             if e["op"] == "link" and e["path"] in paths}
    copies = {e["path"]: e["source"] for e in persistent
              if e["op"] == "copy" and e["path"] in paths}
    if paths - links.keys() - copies.keys():
        raise ValueError("sysctl files must be installed individually under /etc")
    return dict(program=program, directories=["/" + d for d in DIRECTORIES],
                etc=str(root / "etc"), links=links, copies=copies, rules=list(options.values()))
