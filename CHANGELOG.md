# Changelog

## 29 Dec 2026

- Step 4 fix: structural scoring detects 6 of 7 ProGuard-obfuscated
  libraries (jackson-annotations still misses), combined verdict
  detects 7 of 7 minimizeJar libraries, Guava false-positive check
  still clean. Gradle Shadow CI workflow added; proof pending a
  green run.

- Synthetic proof: fingerprint detects shaded and renamed classes,
  7/7 tests pass.
- Real proof: log4j-core 2.14.1 from Maven Central, package renamed,
  Syft finds 0 packages, fingerprint detects 1091/1093 classes.
  Tests 10/10.
- Production proof: real Maven Shade fat jar, 7 libraries relocated.
  Syft 0/7, fingerprint 7/7. Guava false-positive check clean.
  Version limit found: one DB cannot prove exact version.
  Tests 16/16.
- Other scanners on the same fat jar: Trivy 0/7, Grype 0 matches,
  OWASP Dependency-Check 0/7 identities. Screenshots kept in
  tools-proof/.
- Next-step limits: ProGuard obfuscation FAIL 0/7, minimizeJar 5/7,
  Gradle Shadow UNVERIFIED, version ranking PASS (correct version
  ranked first of 5). Tests 19 pass, 1 skipped.
- Published on GitHub as shaded-jar-origin under Apache-2.0.
  Third-party jars stay out; fetch_jars.py downloads them from
  Maven Central with SHA1 checks.
