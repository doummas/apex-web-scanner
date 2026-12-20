"""Minimal Android binary XML (AXML) reader. Handles the chunk types found in AndroidManifest.xml and
res/xml files; unknown chunks are skipped. Also tolerates plain-text XML (apktool output)."""
from __future__ import annotations
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field


@dataclass
class El:
    tag: str
    attrs: dict[str, object] = field(default_factory=dict)
    children: list["El"] = field(default_factory=list)

    def iter(self):
        yield self
        for c in self.children:
            yield from c.iter()

    def find_all(self, tag: str):
        return [e for e in self.iter() if e.tag == tag]


def _strings(buf: bytes, base: int) -> list[str]:
    _, hsize, size, n, _, flags, sstart, _ = struct.unpack_from("<HHIIIIII", buf, base)
    utf8 = bool(flags & 0x100)
    offs = struct.unpack_from(f"<{n}I", buf, base + hsize) if n else ()
    out = []
    for o in offs:
        p = base + sstart + o
        if utf8:
            l = buf[p]; p += 1 if not (l & 0x80) else 2
            if l & 0x80:
                pass
            b = buf[p]; p += 1
            if b & 0x80:
                b = ((b & 0x7F) << 8) | buf[p]; p += 1
            out.append(buf[p:p + b].decode("utf-8", errors="replace"))
        else:
            l = struct.unpack_from("<H", buf, p)[0]; p += 2
            if l & 0x8000:
                l = ((l & 0x7FFF) << 16) | struct.unpack_from("<H", buf, p)[0]; p += 2
            out.append(buf[p:p + 2 * l].decode("utf-16le", errors="replace"))
    return out


def parse(data: bytes) -> El:
    if data[:5].lstrip().startswith(b"<") or data[:3] == b"\xef\xbb\xbf":
        root = ET.fromstring(data.decode("utf-8-sig"))
        def conv(e):
            tag = e.tag.split("}")[-1]
            attrs = {k.split("}")[-1]: v for k, v in e.attrib.items()}
            n = El(tag, attrs)
            n.children = [conv(c) for c in e]
            return n
        return conv(root)
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise ValueError("not Android binary XML")
    off = struct.unpack_from("<H", data, 2)[0]
    strings: list[str] = []
    stack: list[El] = []
    root: El | None = None
    while off + 8 <= len(data):
        ctype, hsize, csize = struct.unpack_from("<HHI", data, off)
        if csize == 0:
            break
        if ctype == 0x0001:
            strings = _strings(data, off)
        elif ctype == 0x0102:
            ns, name, astart, asize, acount = struct.unpack_from("<iiHHH", data, off + 16)
            el = El(strings[name] if 0 <= name < len(strings) else "?")
            ab = off + 16 + astart
            for i in range(acount):
                ans, aname, raw, _sz, _r0, dtype, dval = struct.unpack_from("<iiiHBBI", data, ab + i * 20)
                key = strings[aname] if 0 <= aname < len(strings) else f"#{aname}"
                if dtype == 0x03:
                    val: object = strings[raw] if 0 <= raw < len(strings) else ""
                elif dtype == 0x12:
                    val = "true" if dval != 0 else "false"
                elif dtype in (0x10, 0x11):
                    val = str(dval if dtype == 0x11 else struct.unpack("<i", struct.pack("<I", dval))[0])
                else:
                    val = strings[raw] if 0 <= raw < len(strings) else str(dval)
                el.attrs[key] = val
            if stack:
                stack[-1].children.append(el)
            else:
                root = el
            stack.append(el)
        elif ctype == 0x0103:
            if stack:
                stack.pop()
        off += csize
    if root is None:
        raise ValueError("empty Android XML")
    return root
