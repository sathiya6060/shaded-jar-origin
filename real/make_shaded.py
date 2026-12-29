#!/usr/bin/env python3
"""Make a shaded copy of a real jar, the way Maven Shade relocation does:
- package org/apache/logging/log4j -> shadow/a/b (entry names)
- constant-pool Utf8 references rewritten (class refs, descriptors, strings)
- resource/service file names + text references rewritten
- metadata stripped: META-INF/maven/**, MANIFEST.MF, signature files,
  module-info.class
Local test fixture only. Original jar untouched.
"""
import struct
import sys
import zipfile

OLD_PATH = "org/apache/logging/log4j"
NEW_PATH = "shadow/a/b"
OLD_DOT = "org.apache.logging.log4j"
NEW_DOT = "shadow.a.b"


def rewrite_class(data):
    """Rewrite Utf8 constant-pool entries; rest of class bytes unchanged."""
    assert data[:4] == b"\xca\xfe\xba\xbe"
    pos = 8
    cp_count = struct.unpack_from(">H", data, pos)[0]
    pos += 2
    out = bytearray(data[:pos])
    i = 1
    while i < cp_count:
        tag = data[pos]
        if tag == 1:  # Utf8
            length = struct.unpack_from(">H", data, pos + 1)[0]
            raw = data[pos + 3:pos + 3 + length]
            text = raw.decode("utf-8", "replace")
            text = text.replace(OLD_PATH, NEW_PATH).replace(OLD_DOT, NEW_DOT)
            enc = text.encode("utf-8")
            out += b"\x01" + struct.pack(">H", len(enc)) + enc
            pos += 3 + length
        elif tag in (3, 4):
            out += data[pos:pos + 5]; pos += 5
        elif tag in (5, 6):
            out += data[pos:pos + 9]; pos += 9; i += 1
        elif tag in (7, 8, 16, 19, 20):
            out += data[pos:pos + 3]; pos += 3
        elif tag in (9, 10, 11, 12, 17, 18):
            out += data[pos:pos + 5]; pos += 5
        elif tag == 15:
            out += data[pos:pos + 4]; pos += 4
        else:
            raise ValueError(f"unknown CP tag {tag}")
        i += 1
    out += data[pos:]
    return bytes(out)


def strip(name):
    return (
        name.startswith("META-INF/maven/")
        or name == "META-INF/MANIFEST.MF"
        or name == "module-info.class"
        or name.endswith("module-info.class")
        or (name.startswith("META-INF/") and name.rsplit(".", 1)[-1] in ("SF", "DSA", "RSA", "EC"))
    )


def main(src, dst):
    kept = stripped = renamed = 0
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            name = item.filename
            if name.endswith("/"):
                continue
            if strip(name):
                stripped += 1
                continue
            data = zin.read(name)
            new_name = name.replace(OLD_PATH, NEW_PATH).replace(OLD_DOT, NEW_DOT)
            if new_name != name:
                renamed += 1
            if name.endswith(".class"):
                data = rewrite_class(data)
            else:
                data = data.replace(OLD_PATH.encode(), NEW_PATH.encode())
                data = data.replace(OLD_DOT.encode(), NEW_DOT.encode())
            zout.writestr(new_name, data)
            kept += 1
    print(f"{dst}: kept={kept} stripped={stripped} renamed_entries={renamed}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
