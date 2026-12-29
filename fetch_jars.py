#!/usr/bin/env python3
"""Fetch third-party test jars from Maven Central, SHA1 verify each.

Fresh clone-la jars ila (gitignore). Indha script run panna:
  production/libs/*.jar + real/*.jar download aagum, checksum check-oda.
Apram tests run aagum. Network venum, vera onnum ila.
"""
import hashlib
import os
import sys
import urllib.request

BASE = "https://repo1.maven.org/maven2"
ROOT = os.path.dirname(os.path.abspath(__file__))

# (group, artifact, version, dest dir relative to ROOT)
JARS = [
    ("org.apache.logging.log4j", "log4j-core", "2.14.1", "production/libs"),
    ("org.apache.logging.log4j", "log4j-api", "2.14.1", "production/libs"),
    ("org.apache.logging.log4j", "log4j-core", "2.17.2", "production/libs"),
    ("org.apache.commons", "commons-lang3", "3.14.0", "production/libs"),
    ("com.google.code.gson", "gson", "2.11.0", "production/libs"),
    ("com.fasterxml.jackson.core", "jackson-databind", "2.18.2", "production/libs"),
    ("com.fasterxml.jackson.core", "jackson-core", "2.18.2", "production/libs"),
    ("com.fasterxml.jackson.core", "jackson-annotations", "2.18.2", "production/libs"),
    ("com.google.guava", "guava", "33.4.0-jre", "production/libs"),
    ("org.apache.logging.log4j", "log4j-core", "2.14.1", "real"),
    ("org.apache.commons", "commons-lang3", "3.14.0", "real"),
]


def fetch(group, artifact, version, dest_dir):
    name = f"{artifact}-{version}.jar"
    path = os.path.join(ROOT, dest_dir, name)
    url = f"{BASE}/{group.replace('.', '/')}/{artifact}/{version}/{name}"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.exists(path):
        print(f"download {name} -> {dest_dir}/")
        urllib.request.urlretrieve(url, path)
    with urllib.request.urlopen(url + ".sha1") as resp:
        expected = resp.read().decode().split()[0].strip()
    digest = hashlib.sha1()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    ok = digest.hexdigest() == expected
    print(f"{'SHA1 OK ' if ok else 'SHA1 FAIL'} {dest_dir}/{name}")
    return ok


def main():
    results = [fetch(*jar) for jar in JARS]
    print(f"{sum(results)}/{len(results)} jars SHA1 verified")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
