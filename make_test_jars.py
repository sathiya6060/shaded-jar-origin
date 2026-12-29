#!/usr/bin/env python3
"""Build synthetic test jars: original library, shaded copy, unrelated jar.

No JDK on this machine, so .class files are written directly in JVM class
file format (magic, constant pool, fields, methods with Code attributes).
The classes are synthetic stand-ins for a logging library; they are NOT real
Log4j. The point under test is the fingerprint principle, not a real CVE.
"""
import os
import struct
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures")


class ConstantPool:
    def __init__(self):
        self.entries = []  # serialized bytes, index = position + 1
        self.cache = {}

    def _add(self, key, blob):
        if key not in self.cache:
            self.entries.append(blob)
            self.cache[key] = len(self.entries)
        return self.cache[key]

    def utf8(self, s):
        raw = s.encode()
        return self._add(("u", s), b"\x01" + struct.pack(">H", len(raw)) + raw)

    def class_(self, name):
        return self._add(("c", name), b"\x07" + struct.pack(">H", self.utf8(name)))

    def string(self, s):
        return self._add(("s", s), b"\x08" + struct.pack(">H", self.utf8(s)))

    def name_and_type(self, name, desc):
        return self._add(("n", name, desc),
                         b"\x0c" + struct.pack(">HH", self.utf8(name), self.utf8(desc)))

    def methodref(self, owner, name, desc):
        return self._add(("m", owner, name, desc),
                         b"\x0a" + struct.pack(">HH", self.class_(owner),
                                               self.name_and_type(name, desc)))

    def fieldref(self, owner, name, desc):
        return self._add(("f", owner, name, desc),
                         b"\x09" + struct.pack(">HH", self.class_(owner),
                                               self.name_and_type(name, desc)))

    def serialize(self):
        return struct.pack(">H", len(self.entries) + 1) + b"".join(self.entries)


def build_class(name, fields, methods, strings, refs):
    """fields: [(access,name,desc)]; methods: [(access,name,desc,code_fn)].

    code_fn(cp) returns code bytes so ldc/invoke operands use real CP indices.
    refs: [(kind, owner, name, desc)] kind is 'm' or 'f'.
    """
    cp = ConstantPool()
    this_idx = cp.class_(name)
    super_idx = cp.class_("java/lang/Object")
    for _, fname, fdesc in fields:
        cp.utf8(fname); cp.utf8(fdesc)
    for _, mname, mdesc, _ in methods:
        cp.utf8(mname); cp.utf8(mdesc)
    cp.utf8("Code")
    for s in strings:
        cp.string(s)
    for kind, owner, rname, rdesc in refs:
        (cp.methodref if kind == "m" else cp.fieldref)(owner, rname, rdesc)
    method_code = [(access, mname, mdesc, code_fn(cp))
                   for access, mname, mdesc, code_fn in methods]

    out = [struct.pack(">IHH", 0xCAFEBABE, 0, 61)]  # Java 17 class version
    out.append(cp.serialize())
    out.append(struct.pack(">HHH", 0x0021, this_idx, super_idx))  # public, super
    out.append(struct.pack(">H", 0))  # interfaces
    out.append(struct.pack(">H", len(fields)))
    for access, fname, fdesc in fields:
        out.append(struct.pack(">HHHH", access, cp.utf8(fname), cp.utf8(fdesc), 0))
    out.append(struct.pack(">H", len(method_code)))
    for access, mname, mdesc, code in method_code:
        code_attr = (struct.pack(">HHI", 2, 2, len(code)) + code
                     + struct.pack(">HH", 0, 0))  # exceptions, attributes
        out.append(struct.pack(">HHH", access, cp.utf8(mname), cp.utf8(mdesc)))
        out.append(struct.pack(">H", 1))  # one attribute: Code
        out.append(struct.pack(">HI", cp.utf8("Code"), len(code_attr)))
        out.append(code_attr)
    out.append(struct.pack(">H", 0))  # class attributes
    return b"".join(out)


def library_classes(pkg, rename=None):
    """Three classes of a synthetic logging library under package `pkg`.

    rename: optional {simple_name: new_simple_name} for the strong test.
    """
    rename = rename or {}

    def n(simple):
        return f"{pkg}/{rename.get(simple, simple)}"

    logger = build_class(
        n("Logger"),
        fields=[(0x0002, "level", "I"),
                (0x0002, "layout", f"L{n('PatternLayout')};")],
        methods=[
            (0x0001, "<init>", "()V",
             lambda cp: b"\x2a\xb7" + struct.pack(">H", cp.methodref(
                 "java/lang/Object", "<init>", "()V")) + b"\xb1"),
            (0x0001, "log", "(Ljava/lang/String;)V",
             lambda cp: b"\x2a\x12" + bytes([cp.string("vulnlog: ")])
             + b"\xb6" + struct.pack(">H", cp.methodref(
                 n("PatternLayout"), "formatMessage",
                 "(Ljava/lang/String;)Ljava/lang/String;")) + b"\x57\xb1"),
            (0x0001, "setLevel", "(I)V",
             lambda cp: b"\x2a\x1b\xb5" + struct.pack(">H", cp.fieldref(
                 n("Logger"), "level", "I")) + b"\xb1"),
        ],
        strings=["vulnlog: ", "pattern-layout"],
        refs=[("m", n("PatternLayout"), "formatMessage",
               "(Ljava/lang/String;)Ljava/lang/String;"),
              ("f", n("Logger"), "level", "I")],
    )
    lookup = build_class(
        n("Lookup"),
        fields=[(0x001a, "PREFIX", "Ljava/lang/String;")],
        methods=[
            (0x0009, "lookup", "(Ljava/lang/String;)Ljava/lang/String;",
             lambda cp: b"\x12" + bytes([cp.string("jndi:")])
             + b"\x2a\xb6" + struct.pack(">H", cp.methodref(
                 n("Lookup"), "resolve", "(Ljava/lang/String;)Ljava/lang/String;"))
             + b"\xb0"),
            (0x000a, "resolve", "(Ljava/lang/String;)Ljava/lang/String;",
             lambda cp: b"\x12" + bytes([cp.string("ldap://")]) + b"\xb0"),
        ],
        strings=["jndi:", "ldap://", "lookup-failed"],
        refs=[("m", n("Lookup"), "resolve",
               "(Ljava/lang/String;)Ljava/lang/String;")],
    )
    layout = build_class(
        n("PatternLayout"),
        fields=[(0x0002, "pattern", "Ljava/lang/String;")],
        methods=[
            (0x0001, "formatMessage", "(Ljava/lang/String;)Ljava/lang/String;",
             lambda cp: b"\x12" + bytes([cp.string("%d %p %m%n")])
             + b"\x2a\xb6" + struct.pack(">H", cp.methodref(
                 n("Lookup"), "lookup", "(Ljava/lang/String;)Ljava/lang/String;"))
             + b"\xb0"),
            (0x0001, "getPattern", "()Ljava/lang/String;",
             lambda cp: b"\x2a\xb4" + struct.pack(">H", cp.fieldref(
                 n("PatternLayout"), "pattern", "Ljava/lang/String;")) + b"\xb0"),
        ],
        strings=["%d %p %m%n"],
        refs=[("m", n("Lookup"), "lookup",
               "(Ljava/lang/String;)Ljava/lang/String;"),
              ("f", n("PatternLayout"), "pattern", "Ljava/lang/String;")],
    )
    return {f"{n('Logger')}.class": logger,
            f"{n('Lookup')}.class": lookup,
            f"{n('PatternLayout')}.class": layout}


def unrelated_classes():
    parser = build_class(
        "com/other/JsonParser",
        fields=[(0x0002, "depth", "I")],
        methods=[
            (0x0001, "parse", "(Ljava/lang/String;)Ljava/lang/Object;",
             lambda cp: b"\x12" + bytes([cp.string("{")]) + b"\xb0"),
            (0x0001, "skipWhitespace", "()V", lambda cp: b"\x03\x57\xb1"),
        ],
        strings=["{", "unexpected-token"],
        refs=[],
    )
    return {"com/other/JsonParser.class": parser}


def write_jar(path, entries):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as jar:
        for name, blob in entries.items():
            jar.writestr(name, blob)


def main():
    os.makedirs(FIXTURES, exist_ok=True)
    original = library_classes("org/example/vulnlog")
    original["META-INF/maven/org.example/vulnlog/pom.properties"] = (
        b"groupId=org.example\nartifactId=vulnlog\nversion=1.2.3\n")
    original["META-INF/MANIFEST.MF"] = b"Manifest-Version: 1.0\n"
    write_jar(os.path.join(FIXTURES, "original.jar"), original)

    # Shaded: package relocated, metadata stripped. This is the gap case.
    shaded = library_classes("shadow/a/b")
    shaded["META-INF/MANIFEST.MF"] = b"Manifest-Version: 1.0\n"
    write_jar(os.path.join(FIXTURES, "shaded.jar"), shaded)

    # Stronger: package relocated AND class simple names renamed.
    renamed = library_classes("shadow/x", rename={
        "Logger": "A1", "Lookup": "B2", "PatternLayout": "C3"})
    write_jar(os.path.join(FIXTURES, "renamed.jar"), renamed)

    write_jar(os.path.join(FIXTURES, "unrelated.jar"), unrelated_classes())
    for name in ("original.jar", "shaded.jar", "renamed.jar", "unrelated.jar"):
        path = os.path.join(FIXTURES, name)
        print(f"{name}: {os.path.getsize(path)} bytes")


if __name__ == "__main__":
    main()
