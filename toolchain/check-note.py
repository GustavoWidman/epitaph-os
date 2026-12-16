"""Check the ELF program headers of a stripped executable."""

import struct
import sys
from pathlib import Path

for name in sys.argv[1:]:
    elf = Path(name).read_bytes()
    assert elf[:6] == b"\x7fELF\x02\x01", name
    offset, = struct.unpack_from("<Q", elf, 32)
    size, count = struct.unpack_from("<HH", elf, 54)
    notes = []
    for i in range(count):
        kind, _, start, _, _, length = struct.unpack_from("<IIQQQQ", elf, offset + i * size)
        assert kind != 3, f"{name} requests a dynamic interpreter"
        if kind != 4:  # PT_NOTE
            continue
        end = start + length
        while start < end:
            assert start % 4 == 0
            namesz, descsz, tag = struct.unpack_from("<III", elf, start)
            start += 12
            owner = elf[start:start + namesz]
            start += (namesz + 3) & ~3
            if owner == b"Epitaph\0":
                notes.append((tag, elf[start:start + descsz]))
            start += (descsz + 3) & ~3
            assert start <= end
    assert notes == [(1, b"\x01\0\0\0")], (name, notes)
