# DNS Anomaly Detector

A passive DNS traffic analyzer that flags suspicious resolution behavior:
algorithmically generated domains, DNS tunneling, NXDOMAIN bursts, and
periodic beaconing.

It reads existing `pcap`/`pcapng` captures or listens on a live interface,
converts every DNS message into a normalized event, and runs a set of
independent detectors over the stream.

![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![CI](https://github.com/poppy53l/dns-anomaly-detector/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/badge/license-MIT-green)

## Features

- **Offline and live analysis** — replay a capture file or monitor an
  interface in real time.
- **Four independent detectors** — entropy/DGA, tunneling shape, NXDOMAIN
  ratio, and beaconing regularity.
- **Severity scoring** — every finding gets a 0–100 score and a severity
  level (`low`, `medium`, `high`, `critical`).
- **Alert de-duplication** — per-key cooldowns keep repeated activity from
  flooding the output.
- **TOML configuration** — thresholds, allowlists, and output settings are
  configurable without code changes.
- **JSON Lines output** — machine-readable alerts for pipelines and SIEM
  ingestion.
- **Typed, tested package** — `src/` layout, type hints, and a pytest suite.

## Detection methods

| Detector | Signal | Default trigger |
|---|---|---|
| `entropy` | Random-looking leading label (DGA) | length ≥ 12, entropy ≥ 3.6 bits/char, contains a digit |
| `tunneling` | Long or encoded query shape | combined score ≥ 50 from length, label count, record type, entropy |
| `nxdomain` | Failed lookups per client | ≥ 20 responses and ≥ 60% NXDOMAIN in a 300 s window |
| `beaconing` | Fixed-interval polling | ≥ 8 queries, coefficient of variation ≤ 0.15 |

See [docs/detection-methods.md](docs/detection-methods.md) for the scoring
details, tuning guidance, and known false positives.

## Requirements

- Python 3.11 or newer
- **Npcap** for live capture on Windows (Npcap is already required by Wireshark)
- Administrator/root privileges for live capture
- No extra driver on Linux/macOS beyond libpcap

## Installation

```bash
git clone https://github.com/poppy53l/dns-anomaly-detector.git
cd dns-anomaly-detector

python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate

pip install -e ".[dev]"
```

## Quick start

Generate the synthetic demo capture and analyze it:

```bash
python tools/generate_sample_pcap.py
dns-anomaly-detector analyze samples/demo.pcap
```

Example output (trimmed):

```text
[MEDIUM  ] entropy: High-entropy domain label (possible DGA)
  source  : 192.168.1.10
  domain  : j8ht9lgmxg9edn58.com
  score   : 70.4
  detail  : Label 'j8ht9lgmxg9edn58' has 3.62 bits/char entropy and is 16 characters long.
  evidence: label=j8ht9lgmxg9edn58, length=16, entropy=3.625, threshold=3.6

[HIGH    ] beaconing: Regular beaconing to a single domain
  source  : 192.168.1.12
  domain  : update.beacon.example.org
  score   : 100.0
  detail  : 8 queries with a mean interval of 60.00s and CV 0.000.
  evidence: samples=8, mean_interval=60.0, stddev=0.0, cv=0.0, max_cv=0.15

[HIGH    ] nxdomain: High NXDOMAIN ratio from a single host
  source  : 192.168.1.13
  domain  : ncxvjcnqcn.com
  score   : 100.0
  detail  : 20/20 responses were NXDOMAIN (100%) within 300s.
  evidence: responses=20, nxdomain=20, ratio=1.0, window_seconds=300.0

Summary: 140 events | 70 queries | 70 responses | 11 alerts shown | by severity: medium=8, high=3 | 0.05s
```

Write the alerts to JSON Lines at the same time:

```bash
dns-anomaly-detector analyze samples/demo.pcap --json alerts.jsonl
```

## Live capture

List the capturable interfaces first:

```bash
dns-anomaly-detector interfaces
```

```text
Wi-Fi  [Realtek 8852CE WiFi 6E PCI-E NIC]  (\Device\NPF_{...})
Ethernet 2  [VirtualBox Host-Only Ethernet Adapter]  (\Device\NPF_{...})
```

Then capture for two minutes:

```bash
dns-anomaly-detector capture --iface "Wi-Fi" --duration 120 --json alerts.jsonl
```

On Windows, run the terminal **as Administrator**; Npcap restricts capture
to elevated processes by default. On Linux and macOS, use `sudo` or grant the
`CAP_NET_RAW` capability to the Python interpreter.

Live capture supports an optional BPF filter and an event count limit:

```bash
dns-anomaly-detector capture --iface "Wi-Fi" --count 500 --bpf "udp port 53"
```

## Command reference

| Command | Purpose |
|---|---|
| `dns-anomaly-detector analyze <file>` | Analyze a `.pcap` or `.pcapng` file |
| `dns-anomaly-detector capture` | Capture and analyze live DNS traffic |
| `dns-anomaly-detector interfaces` | List capturable interfaces |
| `dns-anomaly-detector --version` | Print the version |

Common options:

| Option | Description |
|---|---|
| `--config PATH` | Load a TOML configuration file |
| `--json PATH` | Write alerts to a JSON Lines file |
| `--min-severity LEVEL` | Hide alerts below `low`/`medium`/`high`/`critical` |
| `--iface NAME` | Interface for live capture |
| `--duration SECONDS` | Live capture duration (default 60) |
| `--count N` | Stop after N DNS events |
| `--bpf EXPR` | Custom capture filter |

## Configuration

Copy `config.example.toml` to `config.toml` and pass it with `--config`:

```toml
[detectors.entropy]
enabled = true
min_label_length = 12
entropy_threshold = 3.6
require_digit = true
allowlist = ["google.com", "microsoft.com", "github.com"]

[detectors.beaconing]
min_samples = 8
max_cv = 0.15
min_interval = 5
max_interval = 3600
```

Every key is optional; missing values fall back to the defaults above.

## Output format

Each alert is one JSON object on its own line:

```json
{
  "timestamp": 1700000600.02,
  "detector": "beaconing",
  "severity": "high",
  "score": 100.0,
  "title": "Regular beaconing to a single domain",
  "description": "8 queries with a mean interval of 60.00s and CV 0.000.",
  "src_ip": "192.168.1.12",
  "qname": "update.beacon.example.org",
  "evidence": {
    "samples": 8,
    "mean_interval": 60.0,
    "stddev": 0.0,
    "cv": 0.0,
    "max_cv": 0.15
  }
}
```

## How it works

```text
pcap / live interface
        |
        v
   parser.py  ──►  DnsEvent  ──►  detectors  ──►  Alert
  (Scapy)          (models)       (entropy,        (console + JSONL)
                                  tunneling,
                                  nxdomain,
                                  beaconing)
```

- `capture.py` reads capture files or streams packets from an interface.
- `parser.py` normalizes DNS messages into `DnsEvent` objects.
- `engine.py` feeds each event to every enabled detector.
- `detectors/` contains the detection algorithms.
- `reporting.py` renders alerts and writes JSON Lines.

## Project layout

```text
dns-anomaly-detector/
├── config.example.toml
├── docs/
│   └── detection-methods.md
├── samples/
│   └── demo.pcap
├── src/dns_anomaly_detector/
│   ├── capture.py
│   ├── cli.py
│   ├── config.py
│   ├── detectors/
│   │   ├── base.py
│   │   ├── beaconing.py
│   │   ├── entropy.py
│   │   ├── nxdomain.py
│   │   └── tunneling.py
│   ├── engine.py
│   ├── models.py
│   ├── parser.py
│   └── reporting.py
├── tests/
└── tools/
    └── generate_sample_pcap.py
```

## Development

```bash
python -m pytest
```

The suite covers packet parsing, every detector, threshold boundaries, and
alert attribution. The demo capture can be regenerated deterministically:

```bash
python tools/generate_sample_pcap.py --seed 7
```

## Limitations and roadmap

- DNS over TCP is parsed when the message is present but stream reassembly is
  not implemented.
- The registrable-domain heuristic keeps the last two labels; it does not use
  a public suffix list yet.
- Detectors are stateless across runs; per-host baselines are planned.
- Additional signals under consideration: rare TLDs, fast-flux answer sets,
  and response-size anomalies.

## Authorized use

This tool is intended for monitoring networks you own or are explicitly
authorized to assess. Capturing traffic without permission may violate law
and organizational policy. You are responsible for how you deploy it.

## License

MIT — see [LICENSE](LICENSE).
