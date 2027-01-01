"""Writes the initramfs of an installed machine: the program that mounts the
root filesystem, e2fsck and the libraries that e2fsck names, as `newc`."""

import struct
import sys
from pathlib import Path

LOAD, DYNAMIC, INTERPRETER = 1, 2, 3
NEEDED, STRINGS, RPATH, RUNPATH = 1, 5, 15, 29


def needs(path):
    """The interpreter, libraries and library directories of an ELF file."""
    data = path.read_bytes()
    assert data[:6] == b"\x7fELF\x02\x01", f"{path} is no 64-bit little-endian ELF file"
    start, size, count = *struct.unpack_from("<Q", data, 32), *struct.unpack_from("<HH", data, 54)
    interpreter, dynamic, segments = None, [], []
    for at in range(start, start + size * count, size):
        kind, _, offset, address, _, length = struct.unpack_from("<IIQQQQ", data, at)
        if kind == LOAD:
            segments.append((address, offset, length))
        elif kind == INTERPRETER:
            interpreter = data[offset : offset + length].rstrip(b"\0").decode()
        elif kind == DYNAMIC:
            dynamic = list(struct.iter_unpack("<QQ", data[offset : offset + length]))
    strings = next((value for tag, value in dynamic if tag == STRINGS), None)
    if strings is None:
        return interpreter, [], []
    base = next(o + strings - a for a, o, n in segments if a <= strings < a + n)

    def texts(*tags):
        for tag, value in dynamic:
            if tag in tags:
                yield data[base + value : data.index(b"\0", base + value)].decode()

    directories = [d for text in texts(RPATH, RUNPATH) for d in text.split(":")]
    here = str(path.parent)
    return (
        interpreter,
        list(texts(NEEDED)),
        [d.replace("$ORIGIN", here).replace("${ORIGIN}", here) for d in directories],
    )


def closure(program):
    """The files that `program` maps, by the path it looks for them at."""
    files, queue = {}, [program]
    interpreter = needs(program)[0]
    inherited = []
    if interpreter:
        files[interpreter] = Path(interpreter)
        # What the interpreter searches by itself is beside it.
        inherited = [str(Path(interpreter).parent)]
    while queue:
        file = queue.pop()
        _, libraries, directories = needs(file)
        for library in libraries:
            for directory in directories + inherited:
                path = Path(directory) / library
                if path.exists():
                    break
            else:
                raise SystemExit(f"{file} needs {library}, which is not in {directories}")
            if str(path) not in files:
                files[str(path)] = path
                queue.append(path)
    return files


class Archive:
    def __init__(self):
        self.data = bytearray()
        self.names = set()

    def entry(self, name, mode, data=b"", device=(0, 0)):
        self.names.add(name)
        fields = [len(self.names), mode, 0, 0, 1, 0, len(data), 0, 0, *device, len(name) + 1, 0]
        self.data += b"070701" + b"".join(b"%08x" % field for field in fields)
        self.data += name.encode() + b"\0"
        self.data += b"\0" * (-len(self.data) % 4) + data
        self.data += b"\0" * (-len(self.data) % 4)

    def directory(self, name):
        if name and name not in self.names:
            self.directory(name.rpartition("/")[0])
            self.entry(name, 0o040755)

    def file(self, name, data):
        self.directory(name.rpartition("/")[0])
        self.entry(name, 0o100755, data)

    def finish(self):
        self.entry("TRAILER!!!", 0)
        return bytes(self.data)


def main(init, checker, out):
    archive = Archive()
    for name in ["dev", "proc", "newroot"]:
        archive.directory(name)
    # What a program without descriptors opens before it runs.
    archive.entry("dev/console", 0o020600, device=(5, 1))
    archive.entry("dev/null", 0o020666, device=(1, 3))
    archive.file("epitaph-root", Path(init).read_bytes())
    # What the kernel starts without `rdinit=`. The program goes by its name.
    archive.file("init", b"#!/epitaph-root\n")
    checker = Path(checker).resolve()
    archive.file("e2fsck", checker.read_bytes())
    for name, path in sorted(closure(checker).items()):
        archive.file(name.lstrip("/"), path.read_bytes())
    Path(out).write_bytes(archive.finish())


if __name__ == "__main__":
    main(*sys.argv[1:])
