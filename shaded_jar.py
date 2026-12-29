#!/usr/bin/env python3
"""Shaded-jar origin proof tool (stdlib only, local, no network).

Problem: when a Java library is shaded/relocated into a fat jar, its package
name changes and its Maven metadata (pom.properties) is usually stripped.
Name/metadata scanners then miss it, even if the library is vulnerable.

This tool fingerprints each .class by features that relocation does NOT
change: method/field names, normalized descriptors, string constants,
referenced member names, and method opcode sequences. The class's own name
and package are deliberately excluded from the fingerprint.

Usage:
  python3 shaded_jar.py index original.jar --out db.json
  python3 shaded_jar.py scan shaded.jar --db db.json
  python3 shaded_jar.py baseline shaded.jar --package org/example/vulnlog
"""
import argparse
import hashlib
import json
import re
import struct
import sys
import zipfile

# Operand lengths for the opcodes this proof understands. Unknown opcodes are
# treated as 1 byte; a production version needs the full JVM opcode table.
OPCODE_OPERAND_LEN = {
    0x10: 1,  # bipush
    0x11: 2,  # sipush
    0x12: 1,  # ldc
    0x13: 2,  # ldc_w
    0x14: 2,  # ldc2_w
    0x15: 1, 0x16: 1, 0x17: 1, 0x18: 1, 0x19: 1,  # xload
    0x36: 1, 0x37: 1, 0x38: 1, 0x39: 1, 0x3a: 1,  # xstore
    0x84: 2,  # iinc
    0x99: 2, 0x9a: 2, 0x9b: 2, 0x9c: 2, 0x9d: 2, 0x9e: 2,
    0x9f: 2, 0xa0: 2, 0xa1: 2, 0xa2: 2, 0xa3: 2, 0xa4: 2,
    0xa5: 2, 0xa6: 2, 0xa7: 2, 0xa8: 2,  # branches + goto/jsr
    0xb2: 2, 0xb3: 2, 0xb4: 2, 0xb5: 2,  # get/put static/field
    0xb6: 2, 0xb7: 2, 0xb8: 2,  # invoke virtual/special/static
    0xb9: 4,  # invokeinterface
    0xba: 4,  # invokedynamic
    0xbb: 2,  # new
    0xbc: 1,  # newarray
    0xbd: 2,  # anewarray
    0xc0: 2, 0xc1: 2,  # checkcast/instanceof
    0xc6: 2, 0xc7: 2,  # ifnull/ifnonnull
    0xc5: 3,  # multianewarray
    0xc8: 4, 0xc9: 4,  # goto_w/jsr_w
}
WIDE = 0xc4
TABLESWITCH = 0xaa
LOOKUPSWITCH = 0xab


def opcode_sequence(code):
    """Return only the opcode bytes, skipping operands."""
    ops = []
    i = 0
    while i < len(code):
        op = code[i]
        ops.append(op)
        if op == WIDE:
            # wide + opcode + 2-byte index (+2 more for iinc)
            step = 6 if i + 1 < len(code) and code[i + 1] == 0x84 else 4
            i += step
        elif op in (TABLESWITCH, LOOKUPSWITCH):
            # Padding to 4-byte boundary from code start, then default(4)
            # + low/high or npairs(4) + entries.
            pad = (4 - ((i + 1) % 4)) % 4
            j = i + 1 + pad
            if j + 12 > len(code):
                break
            if op == TABLESWITCH:
                low = int.from_bytes(code[j + 4:j + 8], "big", signed=True)
                high = int.from_bytes(code[j + 8:j + 12], "big", signed=True)
                i = j + 12 + max(0, high - low + 1) * 4
            else:
                npairs = int.from_bytes(code[j + 4:j + 8], "big", signed=True)
                i = j + 8 + max(0, npairs) * 8
        else:
            i += 1 + OPCODE_OPERAND_LEN.get(op, 0)
    return bytes(ops)


class ClassFile:
    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.cp = [None]  # 1-indexed
        self.name = None
        self.super_name = None
        self.fields = []   # (name, descriptor)
        self.methods = []  # (name, descriptor, code_bytes or None)
        self.strings = []
        self.member_refs = []  # referenced method/field names, owner ignored
        self._parse()

    def _u1(self):
        v = self.data[self.pos]
        self.pos += 1
        return v

    def _u2(self):
        v = struct.unpack_from(">H", self.data, self.pos)[0]
        self.pos += 2
        return v

    def _u4(self):
        v = struct.unpack_from(">I", self.data, self.pos)[0]
        self.pos += 4
        return v

    def _utf8(self, idx):
        entry = self.cp[idx]
        return entry[1] if entry and entry[0] == "Utf8" else ""

    def _class_name(self, idx):
        entry = self.cp[idx]
        if entry and entry[0] == "Class":
            return self._utf8(entry[1])
        return ""

    def _parse(self):
        if self._u4() != 0xCAFEBABE:
            raise ValueError("not a Java class file (bad magic)")
        self._u2()  # minor
        self._u2()  # major
        cp_count = self._u2()
        i = 1
        while i < cp_count:
            tag = self._u1()
            if tag == 1:  # Utf8
                length = self._u2()
                raw = self.data[self.pos:self.pos + length]
                self.pos += length
                self.cp.append(("Utf8", raw.decode("utf-8", "replace")))
            elif tag in (3, 4):  # Integer, Float
                self.cp.append((tag, self._u4()))
            elif tag in (5, 6):  # Long, Double (two slots)
                self._u4(); self._u4()
                self.cp.append((tag, None))
                self.cp.append(None)
                i += 1
            elif tag in (7, 8, 16, 19, 20):  # Class, String, MethodType, Module, Package
                self.cp.append(({7: "Class", 8: "String"}.get(tag, tag), self._u2()))
            elif tag in (9, 10, 11, 12, 17, 18):  # refs, NameAndType, Dynamic, InvokeDynamic
                self.cp.append((tag, self._u2(), self._u2()))
            elif tag == 15:  # MethodHandle
                self.cp.append((tag, self._u1(), self._u2()))
            else:
                raise ValueError(f"unknown constant pool tag {tag}")
            i += 1

        for entry in self.cp:
            if entry and entry[0] == "String":
                self.strings.append(self._utf8(entry[1]))
            elif entry and entry[0] in (9, 10, 11):  # field/method/interface refs
                nat = self.cp[entry[2]]
                if nat and nat[0] == 12:
                    self.member_refs.append(self._utf8(nat[1]))

        self._u2()  # access flags
        self.name = self._class_name(self._u2())
        self.super_name = self._class_name(self._u2())
        for _ in range(self._u2()):  # interfaces
            self._u2()
        self.fields = self._members(with_code=False)
        self.methods = self._members(with_code=True)

    def _members(self, with_code):
        members = []
        for _ in range(self._u2()):
            self._u2()  # access flags
            name = self._utf8(self._u2())
            descriptor = self._utf8(self._u2())
            code = None
            for _ in range(self._u2()):  # attributes
                attr_name = self._utf8(self._u2())
                attr_len = self._u4()
                attr_start = self.pos
                if with_code and attr_name == "Code":
                    self._u2()  # max_stack
                    self._u2()  # max_locals
                    code_len = self._u4()
                    code = self.data[self.pos:self.pos + code_len]
                self.pos = attr_start + attr_len
            members.append((name, descriptor, code) if with_code else (name, descriptor))
        return members


def normalize_descriptor(descriptor):
    """Object types change under relocation; erase them, keep primitives."""
    return re.sub(r"L[^;]+;", "L*;", descriptor)


def class_features(cf):
    """Fingerprint features that survive package/class relocation."""
    feats = set()
    for name, desc in cf.fields:
        feats.add(f"f:{name}{normalize_descriptor(desc)}")
    for name, desc, code in cf.methods:
        feats.add(f"m:{name}{normalize_descriptor(desc)}")
        if code:
            digest = hashlib.sha1(opcode_sequence(code)).hexdigest()[:12]
            feats.add(f"op:{digest}")
    for s in cf.strings:
        feats.add(f"s:{s}")
    for ref in cf.member_refs:
        feats.add(f"r:{ref}")
    return feats


def structural_features(feats):
    """Features that also survive member renaming (obfuscation).

    Drops method/field/ref names, keeps opcode digests, string constants
    and descriptor shapes. ProGuard renames members but leaves the code
    and the strings alone, so this set still lines up.
    """
    out = set()
    for feat in feats:
        if feat.startswith(("op:", "s:")):
            out.add(feat)
        elif feat.startswith("m:"):
            out.add("m:" + feat[feat.find("("):])
        elif feat.startswith("f:"):
            # field feature is f:<name><descriptor>; take the trailing
            # descriptor (object types already erased to L*;)
            m = re.search(r"(L\*;)|(\[+(?:L\*;|[BCDFIJSZ]))|([BCDFIJSZ])$",
                          feat)
            if m:
                out.add("f:" + m.group(0))
    return out


def fingerprint(cf):
    feats = sorted(class_features(cf))
    return hashlib.sha256("\n".join(feats).encode()).hexdigest()[:16]


def read_jar(path):
    """Return ({entry_name: ClassFile}, identity dict or None).

    Broken/unparseable class entries are skipped and counted in
    read_jar.skipped instead of crashing the whole scan.
    """
    classes = {}
    identity = None
    skipped = []
    with zipfile.ZipFile(path) as jar:
        for entry in jar.namelist():
            if entry.endswith(".class") and not entry.endswith("module-info.class"):
                try:
                    classes[entry] = ClassFile(jar.read(entry))
                except Exception as exc:  # production: one bad class != fail all
                    skipped.append({"entry": entry, "error": str(exc)})
            elif entry.endswith("pom.properties"):
                props = {}
                for line in jar.read(entry).decode("utf-8", "replace").splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        props[k.strip()] = v.strip()
                identity = {
                    "groupId": props.get("groupId", "?"),
                    "artifactId": props.get("artifactId", "?"),
                    "version": props.get("version", "?"),
                }
    read_jar.skipped = skipped
    return classes, identity


def index_jar(path):
    classes, identity = read_jar(path)
    if identity is None:
        raise ValueError("original jar has no pom.properties identity to index")
    return {
        "identity": identity,
        "classes": [
            {
                "original_name": cf.name,
                "fingerprint": fingerprint(cf),
                "features": sorted(class_features(cf)),
            }
            for cf in classes.values()
        ],
    }


def jaccard(a, b):
    a, b = set(a), set(b)
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


def scan_jar(path, db, threshold=0.6, parsed=None):
    import time
    started = time.time()
    if parsed is None:
        classes, identity = read_jar(path)
        skipped = list(getattr(read_jar, "skipped", []))
    else:
        classes, identity, skipped = parsed
    # Inverted index feature -> known class indexes. A class can only reach
    # Jaccard >= threshold if it shares features, so score candidates only.
    # Empty-feature classes share nothing; they match each other at 1.0 by
    # jaccard() definition, handled via empty_known list.
    known_feats = [set(k["features"]) for k in db["classes"]]
    known_struct = [structural_features(f) for f in known_feats]
    feature_index = {}
    empty_known = []
    for idx, feats in enumerate(known_feats):
        if not feats:
            empty_known.append(idx)
        for feat in feats | known_struct[idx]:
            feature_index.setdefault(feat, []).append(idx)
    matches = []
    for entry, cf in sorted(classes.items()):
        feats = class_features(cf)
        struct = structural_features(feats)
        if feats:
            shared = {}
            for feat in feats | struct:
                for idx in feature_index.get(feat, ()):
                    shared[idx] = shared.get(idx, 0) + 1
            candidates = shared.keys()
        else:
            candidates = empty_known
        best = None
        for idx in candidates:
            known = db["classes"][idx]
            if feats or known_feats[idx]:
                overlap = len(feats & known_feats[idx])
                score = overlap / (len(feats) + len(known_feats[idx]) - overlap)
            else:
                score = 1.0
            # Structural score carries obfuscated classes, where member
            # names are renamed. Tiny classes collide too easily on
            # structure alone, so both sides need a few features.
            if len(struct) >= 3 and len(known_struct[idx]) >= 3:
                s_overlap = len(struct & known_struct[idx])
                s_score = s_overlap / (len(struct) + len(known_struct[idx])
                                       - s_overlap)
                score = max(score, s_score)
            if best is None or score > best["score"]:
                best = {
                    "entry": entry,
                    "found_name": cf.name,
                    "original_name": known["original_name"],
                    "score": round(score, 3),
                    "exact_fingerprint": fingerprint(cf) == known["fingerprint"],
                }
        if best and best["score"] >= threshold:
            matches.append(best)
    known_total = len(db["classes"])
    # Verdict by distinct-library coverage, not any single class match:
    # tiny/empty classes (package-info, empty anonymous) collide across
    # unrelated jars. Real proof 29 Dec 2026: commons-lang3 matched 93
    # classes but only 44 distinct Log4j classes (~4% coverage), while the
    # shaded Log4j covered ~86% distinct. Threshold 0.5 separates them.
    distinct_known = len({k["original_name"] for k in db["classes"]})
    distinct_matched = len({m["original_name"] for m in matches})
    coverage = distinct_matched / distinct_known if distinct_known else 0
    exact_distinct = len({m["original_name"] for m in matches
                          if m["exact_fingerprint"]})
    exact_ratio = exact_distinct / distinct_known if distinct_known else 0
    # minimizeJar drops unused classes, so coverage alone undersells a
    # library that is plainly there: log4j-core measured 0.352 coverage
    # with 327 distinct exact fingerprints. Unrelated Guava stayed under
    # 0.05 coverage and 0.03 exact ratio against every library, so the
    # combined line below keeps a wide margin on both sides.
    detected = coverage >= 0.5 or (
        coverage >= 0.25 and exact_ratio >= 0.2 and distinct_matched >= 50)
    return {
        "jar": path,
        "metadata_identity": identity,
        "identity": db["identity"] if detected else None,
        "matched_classes": len(matches),
        "exact_fingerprint_matches": sum(1 for m in matches if m["exact_fingerprint"]),
        "known_classes": known_total,
        "distinct_matched": distinct_matched,
        "distinct_known": distinct_known,
        "coverage": round(coverage, 3),
        "exact_distinct": exact_distinct,
        "exact_distinct_ratio": round(exact_ratio, 3),
        "scanned_classes": len(classes),
        "skipped_classes": skipped,
        "scan_seconds": round(time.time() - started, 3),
        "matches": matches,
        "verdict": "ORIGIN DETECTED" if detected else "NO MATCH",
    }


def baseline_scan(path, package_prefix):
    """What a name/metadata scanner sees: package prefix or pom.properties."""
    classes, identity = read_jar(path)
    by_package = [e for e in classes if e.startswith(package_prefix)]
    return {
        "jar": path,
        "metadata_identity": identity,
        "classes_under_known_package": by_package,
        "verdict": "DETECTED" if (identity or by_package) else "MISSED",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_index = sub.add_parser("index", help="build fingerprint DB from original jar")
    p_index.add_argument("jar")
    p_index.add_argument("--out", required=True)
    p_scan = sub.add_parser("scan", help="scan a jar against fingerprint DB(s)")
    p_scan.add_argument("jar")
    p_scan.add_argument("--db", required=True, action="append",
                        help="fingerprint DB json; repeat for multiple libraries")
    p_scan.add_argument("--summary", action="store_true",
                        help="omit per-class matches from output")
    p_base = sub.add_parser("baseline", help="name/metadata-only scan (the gap)")
    p_base.add_argument("jar")
    p_base.add_argument("--package", required=True)
    args = parser.parse_args(argv)

    if args.cmd == "index":
        db = index_jar(args.jar)
        with open(args.out, "w") as fh:
            json.dump(db, fh, indent=2)
        ident = db["identity"]
        print(f"indexed {len(db['classes'])} classes: "
              f"{ident['groupId']}:{ident['artifactId']}:{ident['version']} -> {args.out}")
    elif args.cmd == "scan":
        results = []
        classes, identity = read_jar(args.jar)  # parse once for all DBs
        parsed = (classes, identity, list(getattr(read_jar, "skipped", [])))
        for db_path in args.db:
            with open(db_path) as fh:
                db = json.load(fh)
            result = scan_jar(args.jar, db, parsed=parsed)
            result["db_identity"] = db["identity"]
            if args.summary:
                result.pop("matches", None)
            results.append(result)
        print(json.dumps(results[0] if len(results) == 1 else results, indent=2))
        return 0 if any(r["verdict"] == "ORIGIN DETECTED" for r in results) else 1
    elif args.cmd == "baseline":
        result = baseline_scan(args.jar, args.package)
        print(json.dumps(result, indent=2))
        return 0 if result["verdict"] == "DETECTED" else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
