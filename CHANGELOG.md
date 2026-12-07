# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Changed

- Package metadata now marks the project as Beta rather than Alpha, matching
  the 2.0.0 command set, and links the repository and issue tracker.

## 2.0.0 - 2026-12-06

### Added

- `dns-detector-audit audit`: measures the entropy and tunneling heuristics
  against a corpus of query names, calibrates both thresholds to an alert
  budget, and reports detection counts on a labelled stress set.
- Deterministic corpus loader with gzip support, validation, de-duplication,
  and a SHA-256 digest of the committed bytes.
- Seeded stress-set generator with benign, DGA, and tunnel classes, including
  hard benign negatives modelled on CDN and tracking identifiers.
- `data/benchmark.json` and `audit --check PATH`: CI fails if the published
  numbers drift from a fresh run.
- Committed 49,999-name sample of the Cisco Umbrella top-1M list, with
  `data/corpus/PROVENANCE.md` recording source, sampling, and digest.
- `docs/method.md`: formulas, calibration rule, generator specification, and
  threats to validity.

### Changed

- Renamed the repository, Python package, and CLI from `dns-anomaly-detector` /
  `dns_anomaly_detector` to `dns-detector-audit` / `dns_detector_audit`. Import
  paths changed; the analyzer commands (`analyze`, `capture`, `interfaces`)
  keep their behavior.
- Extracted `TunnelingDetector.evaluate()` and `score()` from `observe()` so
  the audit sweeps the same scoring code the detector uses.
- Added `min_score` to the tunneling detector and configuration (default
  `50`). Raising it suppresses lower-scoring structural matches.
- Bumped the package to `2.0.0` and rewrote the README around the measurement
  rather than the detector feature list.

### Fixed

- Corpus validation rejects a malformed source row containing a comma-separated
  list of hostnames instead of treating it as a query name.
- Tunneling severity now derives from the structural score bands (>= 80 high,
  >= 60 medium, otherwise low) independently of `min_score`.

## 1.0.0 - 2026-12-06

Initial public release: passive DNS analysis from `pcap`/`pcapng` or a live
interface, with entropy, tunneling, NXDOMAIN, and beaconing detectors, TOML
configuration, and JSON Lines output.
