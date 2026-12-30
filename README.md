![Shaded Jar Origin](docs/banner.png)

# Shaded Jar Origin

[![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.25752353-blue.svg)](https://doi.org/10.5281/zenodo.25752353)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3-green.svg)](shaded_jar.py)
[![Tests](https://img.shields.io/badge/tests-19_pass_1_skipped-brightgreen.svg)](REPORT.md)

Find Java libraries hiding inside fat jars, even after the build renames
their packages and strips their metadata. The tool fingerprints each class
by what relocation does not change, then matches it back to the original
library and version.

![Demo](docs/demo.gif)

## The problem

A library shaded into a fat jar gets its package relocated
(`org/apache/logging/log4j` becomes `shadow/a/b`) and its Maven metadata
removed. Scanners that read names and metadata then report the jar clean,
even when a vulnerable library version is inside. The team trusts the clean
report and does not patch.

## How it works

```text
Fat jar (renamed classes, no metadata)
   |
   +--> Name / metadata scan --> 0 of 7 found --> clean report (miss)
   |
   +--> Fingerprint scan
          read classes -> fingerprint, names ignored
          -> compare with library fingerprint database
          -> coverage score -> origin + version report (7 of 7)
```

Each class fingerprint uses method and field names with object types
erased, string constants, referenced member names, and method opcode
sequences. The class's own name and package are left out on purpose, so
relocation does not break the match.

## Results (29 Dec 2026)

One Maven Shade fat jar, seven relocated libraries, metadata stripped:

| Scanner | Original jars | Fat jar |
|---|---|---|
| Syft 1.58.0 | 8 packages | 0 of 7 libraries |
| Trivy 0.77.0 | 7 of 7 | 0 of 7 |
| Grype 0.124.0 | 5 of 7 vulnerability matches | 0 |
| OWASP Dependency-Check 13.1.0 | 7 of 7 | 0 of 7 |
| **This tool** | — | **7 of 7 detected** |

Detected with coverage 0.726-0.943: log4j-core 2.14.1, log4j-api 2.14.1,
commons-lang3 3.14.0, gson 2.11.0, jackson-databind 2.18.2,
jackson-core 2.18.2, jackson-annotations 2.18.2. An unrelated Guava jar
gave no match in either direction. Full record: `REPORT.md`, screenshot
proof: `Shaded-Jar-Proof.pdf`.

That table is the claim, nothing wider: four free scanners I tested found
none of the seven. Other tools do find shaded libraries. I ran two of
them on the same fat jar. [log4shell-hunter](https://github.com/pfichtner/log4shell-hunter) found the shaded Log4j, though
only as a possible 2.1+ match, not the exact 2.14.1, and it checks
nothing else. [LibScout](https://github.com/reddr/libscout) found all seven at their exact versions. Getting
there took a Java 8 rebuild, a profile for every library, and converting
the jar to an APK first, because LibScout works on Android apps. This
tool reads the jar as it is, with Python and nothing else installed.

![Comparison](docs/comparison.png)

## Quick start

Python 3 standard library only. No network, no JDK needed.

```bash
python3 fetch_jars.py        # download test jars from Maven Central, SHA1 checked
python3 -m unittest discover -v
python3 shaded_jar.py --help
```

## GitHub Action

Scan a built jar in your workflow. The step writes a table to the job
summary, saves a json report, and can fail the build when a known
library is found inside.

```yaml
- uses: sathiya6060/shaded-jar-origin@v1
  with:
    jar: target/app-1.0.jar
    fail-on-detect: 'true'
```

Inputs: `jar` (required), `db` (fingerprint database path or glob, one
per line; empty uses the seven databases bundled here), `fail-on-detect`
(`true` or `false`, default `false`), and `report` (json report path,
default `shaded-jar-report.json`). Outputs: `detected-count` and
`report`. Python 3 on the runner is the only need; nothing is
downloaded and the jar never leaves the runner.

Build a database for another library from its original jar, commit the
json, and pass it through `db`:

```bash
python3 shaded_jar.py index original.jar --out my-library.json
```

## Limits, plainly

- Obfuscated jars (ProGuard renaming methods and fields): **6 of 7**.
  A structural score (opcode sequences, strings, descriptor shapes)
  carries renamed classes. jackson-annotations still misses at 0.466
  coverage; it is mostly annotation types with little code.
- `minimizeJar` builds: **7 of 7**. The verdict now combines coverage
  with distinct exact-fingerprint matches, since tree-shaking drops
  classes and coverage alone undersells what is there.
- Gradle Shadow output: **7 of 7** in CI. The workflow
  (`.github/workflows/gradle-shadow.yml`) builds the shadow jar on
  GitHub Actions and scans all seven libraries; the run passed.
- One database alone is not version proof. Compare candidate versions and
  take the best coverage; the correct Log4j version ranked first among five.
- Small proof of concept, seven libraries. Not production ready.

## Paper

Preprint: https://doi.org/10.5281/zenodo.25752425

## Citation

See `CITATION.cff`. Author: Sathiyaseelan S,
[ORCID 0009-0008-5211-8437](https://orcid.org/0009-0008-5211-8437).

## License

Apache-2.0, see `LICENSE`.
