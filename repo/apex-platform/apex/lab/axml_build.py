"""Tiny Android binary-XML encoder, used only to build test fixtures for the AXML reader."""
from __future__ import annotations
import struct


def build(tree) -> bytes:
    """tree = (tag, {attr: value}, [children]); value bool -> boolean, int -> int, str -> string."""
    strings: list[str] = []

    def sid(s: str) -> int:
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    body = b""

    def emit(node):
        nonlocal body
        tag, attrs, kids = node
        a = b""
        for k, v in attrs.items():
            if isinstance(v, bool):
                a += struct.pack("<iiiHBBI", -1, sid(k), -1, 8, 0, 0x12, 0xFFFFFFFF if v else 0)
            elif isinstance(v, int):
                a += struct.pack("<iiiHBBI", -1, sid(k), -1, 8, 0, 0x10, v & 0xFFFFFFFF)
            else:
                a += struct.pack("<iiiHBBI", -1, sid(k), sid(v), 8, 0, 0x03, sid(v))
        ext = struct.pack("<iiHHHHHH", -1, sid(tag), 20, 20, len(attrs), 0, 0, 0) + a
        body += struct.pack("<HHIii", 0x0102, 16, 16 + len(ext), 1, -1) + ext
        for c in kids:
            emit(c)
        body += struct.pack("<HHIiiii", 0x0103, 16, 24, 1, -1, -1, sid(tag))

    emit(tree)
    enc = [s.encode("utf-16le") for s in strings]
    sdata, offs = b"", []
    for s, e in zip(strings, enc):
        offs.append(len(sdata))
        sdata += struct.pack("<H", len(s)) + e + b"\x00\x00"
    sdata += b"\x00" * (-len(sdata) % 4)
    hs = 28 + 4 * len(strings)
    pool = struct.pack("<HHIIIIII", 0x0001, 28, hs + len(sdata), len(strings), 0, 0, hs, 0) + struct.pack(f"<{len(strings)}I", *offs) + sdata
    total = 8 + len(pool) + len(body)
    return struct.pack("<HHI", 0x0003, 8, total) + pool + body
