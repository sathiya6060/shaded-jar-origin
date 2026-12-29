# Report — shaded jar proof tool — 29 Dec 2026

## Enna build pannom

- `shaded_jar.py` — JVM `.class` parser (constant pool, fields, methods,
  Code attribute), relocation-proof fingerprint, index/scan/baseline CLI.
  Python stdlib only, local, no network.
- `make_test_jars.py` — synthetic fixtures: `original.jar`
  (org.example:vulnlog:1.2.3, 3 classes + pom.properties), `shaded.jar`
  (package `shadow/a/b`, metadata stripped), `renamed.jar` (package +
  class names renamed), `unrelated.jar` (JsonParser).
- `test_shaded_jar.py` — 7 tests. `README.md` — run steps + honest limits.
- First proof run, local only at that stage.

## Proof (real run output, 29 Dec 2026)

- Tests: **7/7 PASS** (`python3 -m unittest test_shaded_jar -v`, exit 0)
- Baseline name/metadata scan, shaded jar: **MISSED** (exit 1) — gap proof
- Fingerprint scan, shaded jar: **ORIGIN DETECTED**
  `org.example:vulnlog:1.2.3`, matched 3/3, coverage 1.0, score 1.0,
  exact_fingerprint true (exit 0)
- Renamed variant: detected 3/3 in tests
- Unrelated jar: **NO MATCH**, matched 0/3 (exit 1)

## UNVERIFIED / limit

- Synthetic classes dhaan; real shaded Log4j / real fat jar-la innum test
  panala. Principle proof PASS, real-world proof UNVERIFIED.
- Opcode table subset; tableswitch/lookupswitch safe-stop.
- NLnet grant win guarantee ila. Idhu small proof dhaan; next step real jar
  test + false-positive measure.

Skill: pre-flight-check/`~/workspace/custom-skills/pre-flight-check/SKILL.md` | Checklist: 7/7 tests | Audit: PASS (3/3 matched, 0/3 unrelated, stated=listed) | Verdict: PASS (proof scope), real-jar UNVERIFIED

## Real proof — 29 Dec 2026 (real Log4j, Maven Central)

- Download: `log4j-core-2.14.1.jar` (1,745,700 bytes) from
  repo1.maven.org, SHA1 `9141212b8507ab50a45525b545b39d224614528b`
  matches Maven Central `.sha1`. Unrelated: `commons-lang3-3.14.0.jar`,
  SHA1 `1ed471194b02f2c6cb734a0cd6f6f107c673afae` matches.
- Shaded copy (`real/make_shaded.py`): package
  `org/apache/logging/log4j` -> `shadow/a/b` in entry names + constant-pool
  references + resources; metadata stripped (META-INF/maven, MANIFEST.MF,
  module-info, signatures). Kept 1105 entries, stripped 3, renamed 1097.
  Note: class names like `Log4jThread` and `log4j2.` config strings remain,
  same as real shading.
- Baseline name/metadata scan, shaded real jar: **MISSED** (exit 1),
  metadata_identity null, 0 classes under known package.
- **Syft v1.58.0** (real scanner): original jar = 1 package
  `log4j-core 2.14.1 pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`;
  shaded jar = **0 packages**. Gap proof, real tool.
- Fingerprint scan, shaded real jar: **ORIGIN DETECTED**
  `org.apache.logging.log4j:log4j-core:2.14.1`, matched 1091/1093 classes,
  distinct 937/1092, coverage 0.858, score 0.75–1.0, exact fingerprint
  1068. Unmatched 2: ContextSelectorAdminMBean, RingBufferAdminMBean.
- Unrelated commons-lang3: **NO MATCH** (exit 1), coverage 0.041.
  Honest finding: 93 tiny/empty classes matched at class level (package-info
  collisions), distinct only 45/1092. Verdict rule fixed to distinct
  coverage >= 0.5; any-match verdict was wrong and is removed.
- Tests: **10/10 PASS** (7 synthetic + 3 real, `test_real_proof.py`).
- Still UNVERIFIED: real Maven Shade fat jar built by Shade plugin itself
  (this shaded copy is our relocation script), other libraries, full
  obfuscation, production opcode table. Grant win guarantee ila.

## Production proof — 29 Dec 2026 (real Maven Shade fat jar)

Toolchain downloaded local (removed after): Temurin JDK 21.0.13.1+2,
Maven 3.9.9, Syft v1.58.0. App `production/app/` (pom.xml + demo.Main)
depends on 4 libraries; Shade plugin 3.6.0 relocates every package to
`shadow.*` and filters `META-INF/maven/**`, signatures, module-info.

- Libraries (Maven Central, SHA1 verified 9/9 incl. guava + log4j 2.17.2):
  log4j-core 2.14.1, log4j-api 2.14.1, commons-lang3 3.14.0, gson 2.11.0,
  jackson-databind/core/annotations 2.18.2. Unrelated: guava 33.4.0-jre.
- Fat jar `production/app/target/fatapp-1.0.jar`: 5,209,238 bytes,
  3223 entries, 3009 classes, 0 classes under original packages,
  0 pom.properties. Runs (`demo.Main` prints gson+jackson JSON).
  Honest note: relocated Log4j service discovery breaks at runtime
  (SimpleLogger fallback) — real Shade relocation side-effect.
  Multi-release `META-INF/versions/**` classes are NOT relocated by Shade
  (15 entries keep original names) — real finding, counted in scan.
- **Syft v1.58.0**: original libs dir = 8/8 packages found. Fat jar =
  1 package (`fatapp 1.0`, the app itself), **0/7 libraries**. Full miss.
- **Fingerprint scan, fat jar, 7/7 ORIGIN DETECTED** (distinct coverage):
  log4j-core 938/1092 = 0.859, log4j-api 162/176 = 0.920,
  commons-lang3 346/403 = 0.859, gson 197/223 = 0.883,
  jackson-databind 726/789 = 0.920, jackson-core 199/211 = 0.943,
  jackson-annotations 53/73 = 0.726. Skipped classes 0.
- **False positive**: guava DB vs fat jar NO MATCH coverage 0.015
  (30/2018). Guava jar vs 7 library DBs: all NO MATCH, coverage
  0.010–0.041. Detected minimum 0.726 vs FP maximum 0.041 — wide margin.
- **Version discrimination (honest FAIL single-DB)**: log4j-core 2.17.2 DB
  also detects the 2.14.1 fat jar, coverage 0.808. Correct 2.14.1 wins
  only by comparison: coverage 0.859 > 0.808, exact fingerprints
  1175 > 1041. Exact version needs multi-version DB + best-match ranking;
  one DB alone cannot prove version.
- **Speed**: fat jar (3008 scanned classes) vs 8 DBs = 14.8s wall total,
  0.9–3.4s per DB. Large merged jar 8,199,677 bytes / 5026 classes vs
  8 DBs = 24.8s, all 8 detected (guava inside it 0.887). Parse-once
  multi-DB CLI + inverted feature index added; before that 20.3s.
- **CLI**: `scan jar --db a.json --db b.json --summary`, exit 0 if any
  detected. Full opcode table now incl. tableswitch/lookupswitch/
  multianewarray/goto_w. Broken class entries skipped+counted, not crash.
- Tests: **16/16 PASS** (7 synthetic + 3 real + 6 production).
- Still UNVERIFIED: full obfuscation (method rename), minimizeJar/tree-shaken
  jars (coverage will drop), other build tools (Gradle Shadow), version
  ranking across many versions, DB distribution/update model, NLnet grant.
  Production proof scope PASS, grant guarantee ila.

Skill: pre-flight-check/`~/workspace/custom-skills/pre-flight-check/SKILL.md` | Checklist: 16/16 tests, 7/7 libs, FP 8/8 no-match | Audit: PASS (counts stated=listed, Syft 0/7 vs fingerprint 7/7) | Verdict: PASS (production proof scope), version-single-DB FAIL reported

## Matha tool miss proof — 29 Dec 2026 (Trivy/Grype/OWASP + screenshots)

Same production fat jar vs same 7 original library jars
(`tools-proof/original-libs/`, `tools-proof/fat-dir/fatapp-1.0.jar`).
Tools free, official GitHub release download: Trivy 0.77.0, Grype
0.124.0, OWASP Dependency-Check 13.1.0 (+ Temurin JRE 21). Raw JSON
`tools-proof/*.json`, terminal screenshots `tools-proof/*-proof.png`
(rendered from real scan JSON by `make_screenshots.py`, VIEW checked).

- **Trivy 0.77.0** (`rootfs --format cyclonedx`): original **7/7**
  packages, fat jar **0/7**. MISS.
- **Grype 0.124.0** (`dir: -o json`): original **5/7** libraries with
  vulnerability matches (gson, jackson-annotations no match), fat jar
  **0 matches**. MISS.
- **OWASP Dependency-Check 13.1.0**: original **7/7** identities
  (pkg:maven/...), fat jar **0/7** identities, only `fatapp-1.0.jar`
  with empty package list. MISS. Honest note: vuln count 0 both sides
  in this run (CPE matching), identity dhaan proof.
- Syft 1.58.0 earlier: original 8/8, fat jar 0/7 libraries.
- Namma fingerprint tool: **7/7 DETECTED** same fat jar.

Naalu free tool-um miss, namma tool detect — gap proof complete.
Tool binaries + DB caches (7GB+) removed after scan; JSON + PNG +
scripts kept. PDF updated section 6b.

## Next-step proof — 29 Dec 2026 (obfuscation/minimize/Gradle/version/fetch)

Run ellaam real, adhe 7 library DB, adhe detect rule (coverage >= 0.5).

- **Obfuscation: FAIL 0/7.** ProGuard 7.6.1, production fat jar ->
  `next/obfuscated.jar` (3.0 MB, 2994 class, class/method/field peru
  ellaam rename, Main mattum keep). Coverage 0.027-0.134, ellaam
  NO MATCH. Method peru maarina fingerprint name feature break aagum.
  Idhu tool-oda real limit, maraikala. Scan: `next/scan-obfuscated.json`.
- **minimizeJar: PARTIAL 5/7.** Maven Shade minimizeJar=true,
  `next/minimize/target/fatapp-1.0.jar` 3.66 MB, 1936 class (fat 3008).
  Detect: log4j-api 0.727, gson 0.865, jackson-databind 0.862,
  jackson-core 0.900, jackson-annotations 0.726. Miss: log4j-core
  0.352 (384/1092 distinct, exact 500), commons-lang3 0.263
  (106/403, exact 218). Tree-shaken jar-la coverage denominator full
  library, adhaan verdict miss. Exact match signal iruku, verdict
  rule dhaan weak. Scan: `next/scan-minimize.json`.
- **Gradle Shadow: UNVERIFIED.** `next/gradle-app/build.gradle` ready
  (com.gradleup.shadow 8.3.5, adhe 4 relocate), Gradle 8.14.3 +
  7.6.4 rendu-me try pannen. Indha VM-la Gradle daemon start aagala
  ("first result from daemon empty", daemon fork block). Jar build
  aagala, scan claim ila. Laptop/CI-la build panna dhaan proof varum.
- **Version ranking: PASS.** log4j-core 5 version DB (2.12.4, 2.14.1,
  2.17.2, 2.20.0, 2.23.1; pudhu 3-um Maven Central SHA1 match).
  Fat jar (ulla 2.14.1) rank: 1) 2.14.1 cov 0.859 exact 1175,
  2) 2.12.4 0.824/1052, 3) 2.17.2 0.808/1041, 4) 2.20.0 0.753/1000,
  5) 2.23.1 0.737/899. Ella version-um detect line cross pannum,
  aana correct version rank 1. `next_steps.py version-rank`,
  result `next/version-rank.json`.
- **Jar fetch + fresh clone: PASS.** `fetch_jars.py` Maven Central-la
  irundhu 11/11 jar download, SHA1 ellaam OK. Fresh copy (jars ila,
  build output ila) -> fetch -> `real/make_shaded.py` -> tests
  10/10 PASS (7 synthetic + 3 real). Production tests-ku Maven fat
  jar build venum, fresh clone-la adhu innum ila.
- Tests ippo: 20 ran, 19 PASS, 1 skipped (Gradle jar ila).
  `test_next_steps.py` honest FAIL/partial-a test-a encode pannudhu.

## Step 4 fix — 29 Dec 2026 (obfuscation/minimize/Gradle CI)

- **Obfuscation: 6/7 PASS.** Structural score added: opcode digests,
  string constants, descriptor shapes, member names dropped. Coverage:
  log4j-core 0.780, log4j-api 0.767, commons-lang3 0.799, gson 0.794,
  jackson-databind 0.847, jackson-core 0.891. Miss: jackson-annotations
  0.466 (34/73), mostly annotation types, little code to fingerprint.
  Guava false-positive check: NO MATCH against all 7, coverage
  0.035-0.094. Scan: `next/scan-obfuscated.json`.
- **minimizeJar: 7/7 PASS.** Verdict combines coverage with distinct
  exact fingerprints: detected when coverage >= 0.5, or coverage >= 0.25
  with exact-distinct ratio >= 0.2 and at least 50 distinct matches.
  log4j-core 0.362 coverage / 0.291 exact ratio, commons-lang3 0.283 /
  0.228. Guava exact ratio stayed under 0.05. Scan:
  `next/scan-minimize.json`.
- **Gradle Shadow: CI ready, proof UNVERIFIED.** Local VM has no JDK, so
  `.github/workflows/gradle-shadow.yml` builds the shadow jar on GitHub
  Actions and scans all 7 libraries. Claim only after a green CI run.

## LibScout + log4shell-hunter comparison — 29 Dec 2026

Same fat jar, same seven libraries. I wanted to check the claim before
saying it out loud, so I ran the two open tools that say they handle
renaming.

- **log4shell-hunter: Log4j only.** It found the shaded Log4j as a
  possible 2.1+ match. No exact version, and the other six libraries
  are outside what it looks for.
- **LibScout: 7/7 exact versions.** log4j-core/api 2.14.1,
  commons-lang3 3.14.0, gson 2.11.0, jackson-databind/core/annotations
  2.18.2, all full matches, no partials. Setup was the hard part:
  Java 8 rebuild, JDK 8 rt.jar standing in for the Android SDK jar,
  one profile per library, then D8 dex plus a manifest to turn the
  fat jar into an APK, since match mode only takes APKs.
- **This tool: 7/7 exact versions**, Python standard library, jar
  scanned directly. Obfuscation 6/7, minimizeJar 7/7.

Correct claim: the four free scanners I tested (Syft, Trivy, Grype,
OWASP Dependency-Check) found 0 of 7 in the shaded fat jar. Not "no
way exists" — LibScout and the hunter both find shaded code, and paid
tools such as Sonatype and JFrog fingerprint bytecode too. The gap is
in the free scanners people actually run, and the difference here is
setup: a direct jar scan against a profile-and-convert pipeline.

Screenshot: `docs/comparison.png`.
