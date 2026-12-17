"""Run with the unpacked terminus-font-4.49.1 directory as argument."""
from pathlib import Path
import struct
import sys

for height in (16, 32):
    bdf = Path(sys.argv[1], f"ter-u{height}n.bdf").read_text()
    glyphs = {}
    for record in bdf.split("STARTCHAR ")[1:]:
        code = int(record.split("ENCODING ")[1].splitlines()[0])
        if code >= 32 and not 0x2800 <= code <= 0x28ff:
            bitmap = record.split("BITMAP\n")[1].split("ENDCHAR")[0]
            glyphs[chr(code)] = bytes.fromhex(bitmap)
    order = sorted(glyphs)
    assert order[:95] == list(map(chr, range(32, 127)))  # panic console
    size = height * (height // 16)
    assert all(len(bits) == size for bits in glyphs.values())
    header = struct.pack("<8I", 0x864ab572, 0, 32, 1, len(order), size, height, height // 2)
    bitmaps = b"".join(glyphs[c] for c in order)
    table = b"".join(c.encode() + b"\xff" for c in order)
    Path(__file__).with_name(f"console{height}.psf").write_bytes(header + bitmaps + table)
