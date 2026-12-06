# Do DNS detectors survive real traffic?

A measurement study of the two name-based heuristics in this repository, run
over 49,999 real query names from the Cisco Umbrella top-1M list and a labelled
stress set.

The short answer: at the shipped defaults, one in fifteen real query names
triggers an alert. Calibrating the pair to a 1% alert budget removes 90% of
those alerts, but on the stress set DGA recall falls from 74.9% to 13.3% and
tunnel recall from 96.9% to 52.7%. That trade-off is the point of the project;
the analyzer is the instrument, the measurement is the result.

![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![CI](https://github.com/poppy53l/dns-detector-audit/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/badge/license-MIT-green)

## Result

Measured on the committed corpus at the default settings and at a combined
budget of 1,000 alerts per 100,000 names:

| Measurement | Shipped defaults | Calibrated to 1% |
|---|---:|---:|
| Real names with any alert | 3,358 / 49,999 (6.72%, 1 in 15) | 346 (0.69%, 1 in 144) |
| `entropy` alerts | 2,134 (4.27%, 1 in 23) | 241 (0.48%, 1 in 207) |
| `tunneling` alerts | 1,458 (2.92%, 1 in 34) | 108 (0.22%, 1 in 463) |
| DGA recall on stress set | 74.9% | 13.3% |
| Tunnel recall on stress set (either detector) | 96.9% | 52.7% |
| Benign hard negatives flagged on stress set | 17.1% | 0.1% |

Calibration moves `entropy_threshold` from `3.6` to `4.14` bits/char and
`min_score` from `50` to `91` score points.

The two heuristics are not equally responsible for the problem. At defaults,
`entropy` alone fires on one name in 23, and most of its alerts are
high-entropy names that look like the CDN and tracking identifiers in the
stress set's benign class. `tunneling` fires on one name in 34, driven by the
same structures that make real service-discovery names long: 12.77% of the
corpus has more than five labels.

## Calibration curve

The budget is a rate per 100,000 names, split equally across both detectors.
Each row is the lowest threshold on a fixed grid that keeps that detector inside
its share. Alert counts are against the 49,999-name corpus.

| Budget per 100k | `entropy_threshold` | entropy alerts | `min_score` | tunneling alerts | union |
|---:|---:|---:|---:|---:|---:|
| 100 | 4.50 | 25 | 111 | 0 | 25 |
| 250 | 4.40 | 60 | 111 | 0 | 60 |
| 500 | 4.28 | 119 | 91 | 108 | 224 |
| 1,000 | 4.14 | 241 | 91 | 108 | 346 |
| 2,000 | 3.98 | 484 | 81 | 482 | 954 |
| 5,000 | 3.76 | 1,248 | 61 | 574 | 1,746 |

Two details are visible here and are worth stating rather than smoothing over:

- The tunneling score moves in coarse steps. At the tightest budgets the next
  threshold above the budget is above every observed score, so the detector is
  switched off rather than tuned. The audit reports that instead of pretending
  a continuous trade-off exists.
- The union is always below the sum because some names fire both detectors.

## What the stress set shows

The stress set has 1,000 generated names per class. Counts are
`shipped -> calibrated` at the default budget.

| Class | `entropy` | `tunneling` | either |
|---|---:|---:|---:|
| benign | 171 -> 1 | 0 -> 0 | 171 -> 1 |
| dga | 749 -> 133 | 0 -> 0 | 749 -> 133 |
| tunnel | 942 -> 429 | 565 -> 230 | 969 -> 527 |

The `tunnel` row explains why the union matters: `entropy` catches many
tunnel-shaped names at defaults, so the tunneling detector's own recall (56.5%)
understates the pair's combined recall (96.9%). After calibration the pair
still catches 52.7%, but the contribution is now split differently.

The benign class is not a random sample of harmless names. Thirty percent of it
is deliberately hard: random-looking CDN distribution names and tracking
identifiers. That is what makes the 17.1% flag rate meaningful rather than
trivially zero.

The stress set is generated, not captured. It measures the cost of calibration
under stated assumptions, not real-world malware accuracy. Its generator is
fully specified in [docs/method.md](docs/method.md).

## Method in brief

1. **Corpus.** Every 20th rank of the Umbrella top-1M list, downloaded
   2026-12-06: 50,000 sampled rows, 49,999 valid unique names. Names are
   lower-cased, validated, and deduplicated. The file, its SHA-256, and the one
   rejected malformed row are documented in
   [data/corpus/PROVENANCE.md](data/corpus/PROVENANCE.md).
2. **Scoring.** Each name is scored once by the shipped detector code with
   cooldowns disabled. The audit imports `EntropyDetector`'s gate and
   `TunnelingDetector.score()` instead of reimplementing them; a parity test
   fails if they diverge.
3. **Budget.** The combined budget is a rate per 100,000 names, split equally
   between the two detectors. Calibration chooses the lowest threshold on a
   fixed grid that stays inside each share.
4. **Stress.** A seeded generator produces labelled benign, DGA, and tunnel
   names. No capture, no timestamps, no network access, no randomness outside
   the seed.

Full formulas, grid values, generator rules, and threats to validity are in
[docs/method.md](docs/method.md).

## Reproduce

```bash
git clone https://github.com/poppy53l/dns-detector-audit.git
cd dns-detector-audit

python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate

pip install -e ".[dev]"
dns-detector-audit audit
```

The default corpus is committed, so the first run needs no download. To verify
the published numbers instead of just printing them:

```bash
dns-detector-audit audit --check data/benchmark.json
```

`--check` re-runs the audit and compares every field against the committed
benchmark, excluding the machine-specific corpus path. It exits 1 on drift, and
CI runs it on Python 3.11 and 3.12.

Useful options:

```text
--corpus PATH          corpus file (CSV or one name per line, .gz supported)
--limit N              keep at most N names
--stride N             keep every N-th corpus row
--budget PER_100K      combined alert budget per 100,000 names (default 1000)
--stress-per-class N   samples per stress class (default 1000)
--seed N               stress-set seed (default 20261206)
--format text|json     report format written to stdout
--check PATH           compare with a benchmark; exit 1 on drift
```

A trimmed run looks like this:

```text
DNS detector audit
==============================================================================
names       49,999 (49,999 rows, 0 duplicates)
budget      1,000 alerts per 100,000 names = 500 here, 250 per detector

Real query names
  entropy     shipped    entropy_threshold 3.60   2,134 alerts (4.27%, 1 in 23)
              calibrated entropy_threshold 4.14   241 alerts (0.48%, 1 in 207)
  tunneling   shipped    min_score 50     1,458 alerts (2.92%, 1 in 34)
              calibrated min_score 91     108 alerts (0.22%, 1 in 463)
  union       3,358 alerts shipped (6.72%)
              346 alerts calibrated (0.69%)
```

## The analyzer is still here

The repository began as a passive DNS analyzer and still is one. The audit is a
separate offline subcommand that reuses the detector code.

| Command | Purpose |
|---|---|
| `dns-detector-audit audit` | Measure the name heuristics against a corpus |
| `dns-detector-audit analyze <file>` | Analyze a `.pcap` or `.pcapng` capture |
| `dns-detector-audit capture` | Capture and analyze live DNS traffic |
| `dns-detector-audit interfaces` | List capturable interfaces |

| Detector | Signal | Default trigger |
|---|---|---|
| `entropy` | Random-looking leading label (DGA) | length >= 12, entropy >= 3.6 bits/char, contains a digit |
| `tunneling` | Long or encoded query shape | structural score >= `min_score` (50) |
| `nxdomain` | Failed lookups per client | >= 20 responses and >= 60% NXDOMAIN in a 300 s window |
| `beaconing` | Fixed-interval polling | >= 8 queries, coefficient of variation <= 0.15 |

Every finding carries a 0-100 score, a severity level, and the evidence that
produced it. Per-key cooldowns keep a persistent offender from flooding the
output. Alerts are available as text or JSON Lines.

```bash
python tools/generate_sample_pcap.py
dns-detector-audit analyze samples/demo.pcap --json alerts.jsonl
dns-detector-audit capture --iface "Wi-Fi" --duration 120
```

Live capture needs Npcap on Windows (or libpcap elsewhere) and elevated
privileges. Analyze only traffic you own or are explicitly authorized to
capture.

Detection thresholds and scoring are documented in
[docs/detection-methods.md](docs/detection-methods.md). The audit adds
`min_score` as a configurable tunneling threshold:

```toml
[detectors.tunneling]
min_score = 50
```

## Project layout

```text
dns-detector-audit/
├── data/
│   ├── benchmark.json                  committed audit result
│   └── corpus/
│       ├── PROVENANCE.md               source, sampling, digest
│       └── umbrella-top-1m-50k.csv.gz  49,999 real query names
├── docs/
│   ├── detection-methods.md            detector scoring reference
│   └── method.md                       audit method and validity
├── samples/                            synthetic capture for the demo
├── src/dns_detector_audit/
│   ├── audit/
│   │   ├── corpus.py                   deterministic corpus loader
│   │   ├── signals.py                  shipped scoring paths + features
│   │   ├── stress.py                   seeded labelled stress set
│   │   ├── run.py                      calibration and report assembly
│   │   └── report.py                   text rendering
│   ├── detectors/                      entropy, tunneling, nxdomain, beaconing
│   ├── capture.py  parser.py  engine.py
│   └── cli.py  config.py  models.py  reporting.py
├── tests/
└── tools/
```

## Development

```bash
python -m pytest
python -m ruff check .
python -m ruff format --check .
```

The suite covers the corpus loader, detector parity, threshold gating,
determinism of the stress set, audit invariants, and benchmark drift. The demo
capture can be regenerated deterministically:

```bash
python tools/generate_sample_pcap.py --seed 7
```

## Limitations

- The corpus is a query-volume list, not a random sample of the Internet. An
  alert on a real name is not proof of a false positive; the name may be
  legitimate infrastructure, malicious, or compromised.
- Names are not traffic. No record types, clients, response codes, or timing
  are observed. The corpus is scored as `A` queries, so the measured tunneling
  rate is a lower bound for mixed-qtype traffic.
- The stress set is synthetic. Recall numbers are conditional on a generator
  that is documented but not derived from measured malware.
- `nxdomain` and `beaconing` need a time-ordered event stream; they are not
  covered by this audit.
- The registrable-domain heuristic keeps the last two labels. It is adequate
  for grouping, not for multi-label public suffixes.
- Detectors are stateless across runs; per-host baselines are not implemented.

## Authorized use

This tool is intended for monitoring networks you own or are explicitly
authorized to assess. Capturing traffic without permission may violate law and
organizational policy. You are responsible for how you deploy it.

## License

MIT. The licence covers the code and the analysis, not the Cisco Umbrella data.
See [LICENSE](LICENSE).
