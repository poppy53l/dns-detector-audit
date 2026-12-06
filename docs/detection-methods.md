# Detection methods

This document describes the algorithms behind each detector, the meaning of
their scores, and how to tune them without drowning in false positives.

All detectors consume `DnsEvent` objects (see `models.py`). They do not touch
the network or the capture layer, which makes them straightforward to test
and reuse.

This document describes the algorithms. It does not claim that their defaults
generalize. The measured behavior of the two name-based detectors on real query
names and a labelled stress set is in [method.md](method.md).

## Severity and score

Each alert carries:

- **score** — a 0–100 confidence/intensity value computed from the signal.
- **severity** — `low`, `medium`, `high`, or `critical`, derived from the
  score or from detector-specific bands.
- **evidence** — the raw values that produced the finding, so a reviewer can
  reproduce the decision.

Alerts are de-duplicated per key (usually source plus domain) for a cooldown
period. The cooldown prevents a single busy host from emitting thousands of
near-identical alerts.

## 1. Entropy detector (`entropy`)

Domain generation algorithms produce many pseudo-random names such as
`j8ht9lgmxg9edn58.com`. Randomness is measured with Shannon entropy over the
characters of the leading label:

```text
H(X) = -Σ p(x) · log2 p(x)
```

A label of 12 distinct characters has an entropy of about 3.58 bits/char; a
label of 16 distinct characters reaches 4.0. Normal words are much lower
(`example` ≈ 2.8) and repeated characters are lower still (`aaaa` = 0).

Defaults:

| Setting | Value | Effect |
|---|---|---|
| `min_label_length` | 12 | Short labels are ignored |
| `entropy_threshold` | 3.6 | Minimum bits/char to score |
| `require_digit` | true | Names must mix letters and digits |
| `allowlist` | empty | Domains/suffixes that are always ignored |

The score scales with entropy and label length. Responses are ignored; only
queries are scored.

**False positives:** CDN hashes, tracking identifiers, and some legitimate
subdomains are high-entropy. Add their parent domains to `allowlist`, or raise
`entropy_threshold`.

## 2. Tunneling detector (`tunneling`)

DNS tunneling encodes data in query names or record payloads. The detector
accumulates points for structural indicators:

| Indicator | Points |
|---|---|
| Query name ≥ `max_qname_length` (100) | 40 |
| Longest label ≥ `max_label_length` (50) | 30 |
| More than `max_labels` (5) labels | 20 |
| Record type in `suspicious_qtypes` | 20 |
| Leading label is long (≥ 20) and high-entropy (≥ 3.5) | 20 |

The query is reported once the total reaches `min_score`, which defaults to
**50 points**. The audit in [method.md](method.md) sweeps this threshold and
measures what raising it costs.

| Score | Severity |
|---|---|
| ≥ 80 | high |
| ≥ 60 | medium |
| below 60 | low |

**False positives:** DNSSEC-related names, long service-discovery records,
and some antivirus/telemetry lookups are structurally unusual. Tune the
length thresholds for your environment, and combine with the entropy signal
rather than relying on a single indicator. The audit shows that at the shipped
default this heuristic fires on roughly one in 34 real query names.

## 3. NXDOMAIN ratio detector (`nxdomain`)

A host that generates many failed lookups in a short period is a strong
signal of DGA activity or domain-guessing.

For each client the detector keeps a sliding window of DNS responses and
computes:

```text
ratio = NXDOMAIN responses / total responses
```

It fires when the window holds at least `min_queries` responses **and** the
ratio is at least `ratio_threshold`.

Defaults: 300 s window, 20 responses, 60% ratio.

Important detail: responses come **from** the resolver, so the client is the
**destination** address. Grouping by source would merge every host behind the
same resolver into one bucket.

**False positives:** typos, expired domains, and applications that probe
optional hostnames. Requiring both a minimum sample count and a high ratio
filters most of these.

## 4. Beaconing detector (`beaconing`)

Command-and-control channels often poll on a fixed timer. For each
`(client, qname)` pair the detector stores query timestamps and measures the
regularity of inter-arrival times:

```text
CV = stddev(intervals) / mean(intervals)
```

A perfectly periodic beacon has `CV = 0`; human-driven traffic is much more
irregular. The detector fires when there are at least `min_samples` queries,
the mean interval falls inside `[min_interval, max_interval]`, and
`CV ≤ max_cv`.

Defaults: 8 samples, CV ≤ 0.15, interval 5–3600 s.

Scores start at 55 for a borderline CV and approach 100 as CV approaches zero.

**False positives:** update checks, telemetry, NTP-style polling, and
monitoring agents. Validate the destination against known infrastructure, and
consider an allowlist for approved software.

## Extending the detector set

Subclass `Detector` and implement `observe()`:

```python
from dns_detector_audit.detectors.base import Detector
from dns_detector_audit.models import Alert, DnsEvent, Severity


class RareTldDetector(Detector):
    name = "rare_tld"

    def __init__(self, tlds: set[str], cooldown: float = 600.0) -> None:
        super().__init__(cooldown)
        self._tlds = tlds

    def observe(self, event: DnsEvent) -> list[Alert]:
        if event.is_response or not event.qname:
            return []
        if event.qname.rsplit(".", 1)[-1] not in self._tlds:
            return []
        return self._emit(
            event,
            severity=Severity.LOW,
            score=40.0,
            title="Query to a rarely observed TLD",
            description=f"{event.qname} uses a TLD outside the common set.",
        )
```

Register it in `cli._build_engine`, add a configuration section, and write
unit tests with the `make_event` fixture.

## Operational notes

- Live capture needs elevated privileges (Npcap on Windows, root or
  `CAP_NET_RAW` elsewhere).
- Thresholds are environment-specific. Start with the defaults, collect a
  baseline, then tune.
- Treat alerts as leads, not verdicts. Correlate DNS findings with endpoint
  and proxy telemetry before acting.
