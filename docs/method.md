# Method

This document defines every number in the README. It is deliberately more
specific than the result: if a reader disagrees with a choice, the choice and
its consequences should be visible.

## 1. Question

The package ships four detectors. Two of them decide from a single query name:

- `entropy` -- a leading label that looks machine-generated.
- `tunneling` -- a query name whose shape resembles encoded payload.

Both have unit tests that prove they fire on names chosen to make them fire.
Neither had been measured against names observed on the public Internet. The
audit asks:

1. How often does each detector fire on a real query-name population?
2. Which threshold keeps each detector inside a fixed alert budget?
3. What detection performance does that threshold cost on labelled names?

## 2. Inputs

### 2.1 Real query names

`data/corpus/umbrella-top-1m-50k.csv.gz` is a deterministic sample of the Cisco
Umbrella top-1M query-volume list. `data/corpus/PROVENANCE.md` records the
download, sampling rule, validation, and SHA-256 digest.

The loader lower-cases names, removes one trailing dot, rejects malformed rows,
and removes duplicates. The audit sees 49,999 unique names. It assumes every
name was queried with type `A`; the corpus contains names only.

### 2.2 Labelled stress names

The stress set is generated, not captured. Section 6 defines the generator.
The default is 1,000 names per class with seed `20261206`.

## 3. The heuristics under audit

### 3.1 Entropy detector

For a name, let `L` be the left-most label and `H(L)` its empirical Shannon
entropy in bits per character:

```text
H(L) = - sum over characters c of  p(c) * log2 p(c)
```

The shipped decision is:

```text
len(L) >= min_label_length (12)
and (not require_digit or L contains a digit)
and H(L) >= entropy_threshold (3.6)
```

The audit reuses the same length and character gate and sweeps
`entropy_threshold`. A parity test compares the audit helper with
`EntropyDetector.observe` at several thresholds.

The detector's 0-100 score is:

```text
min(100, H(L) / 4 * 60 + min(len(L), 40) / 40 * 40)
```

The score does not affect whether an alert is emitted; it only sets severity.

### 3.2 Tunneling detector

The detector adds points for structural indicators:

| Indicator | Points |
|---|---:|
| Query name length >= 100 | 40 |
| Longest label length >= 50 | 30 |
| More than 5 labels | 20 |
| Query type in `TXT`, `NULL`, `ANY`, `AXFR`, `IXFR` | 20 |
| Leading label length >= 20 and entropy >= 3.5 | 20 |

The total is at most 130. An alert is emitted when the total is at least
`min_score`, which defaults to 50. The audit calls the same scoring function
through `TunnelingDetector.score()` and sweeps `min_score`.

Because the corpus has names but no record types, every corpus name is scored
as an `A` query. The `+20` record-type term is therefore never applied to real
traffic in this audit; the published tunneling rate is a lower bound for
traffic with a substantial `TXT`/`ANY` share. The stress set deliberately uses
both `A` and `TXT`.

## 4. Counting alerts

The audit scores each name once with detector cooldowns disabled. It does not
use source addresses, windows, or duplicate suppression, because the corpus has
no clients or timestamps. The result is a per-name alert probability, not the
alert volume a streaming deployment would emit after de-duplication.

Reported units:

```text
rate_per_100k = alerts / names * 100,000
one_in        = names / alerts            (omitted when alerts = 0)
```

The **union** count is the number of names on which at least one of the two
detectors fires. It is always less than or equal to the sum of the two counts.

## 5. Alert budget and calibration

The budget is a rate, not an absolute count, so it survives a change of corpus
size:

```text
budget_per_100k = 1000 by default   (1% of names)
combined        = round(budget_per_100k * names / 100,000)
per_detector    = floor(combined / 2)
```

Splitting the budget equally means the union cannot exceed the combined
budget: `union <= sum <= 2 * floor(combined / 2) <= combined`.

For each detector, calibration returns the **lowest** threshold on a fixed grid
that keeps that detector's alert count at or below `per_detector`:

```text
entropy grid   2.50 .. 6.00 bits/char, step 0.01
tunneling grid 20 .. 111 score points, step 1
```

A lower threshold is more sensitive, so this spends as much of the budget as
the grid allows. Thresholds are discrete; the reported alert count can therefore
be below the budget. The tunneling score jumps in steps of 10 (and occasionally
odd values when indicators combine), so tight budgets can force `min_score`
above the highest observed score and switch that detector off. The operating
point table exposes this instead of hiding it.

`budget_met` records whether any grid point satisfied the budget. The grids end
at values that produce zero alerts, so a non-negative budget is always met in
practice; the flag exists to catch a future grid change.

## 6. Stress set

The generator uses `random.Random(seed)` and only the standard library. The
same seed produces the same names on every platform supported by CPython.

### Benign (1,000 names)

30% are hard negatives: labels of 12-20 random lower-case letters and digits,
placed under `.cdn.<domain>.<tld>`, `.tracking.<domain>.com`, or directly under
a domain. These mimic CDN distribution names and tracking identifiers, which
are legitimate but statistically close to DGA output.

70% are ordinary hostnames built from a fixed vocabulary plus a numeric suffix,
a hyphenated pair, or a region label. Record type is `A`.

### DGA (1,000 names)

A label of 12-28 characters drawn uniformly from `a-z0-9`, with one digit
forced if the sample has none. Half the names are `<label>.<tld>`; the other
half add a parent from `ddns`, `hopto`, or `zapto`. TLDs are drawn from
`com`, `net`, `org`, `info`, `biz`, `top`. Record type is `A`.

The 12-character floor matches the entropy detector's own `min_label_length`,
so the class does not include names the detector explicitly ignores. It does
include lengths where empirical entropy cannot reach 3.6, which is part of what
the audit measures.

### Tunnel (1,000 names)

Two to four chunks. Each chunk is the lower-case base32 encoding of 16-40
random bytes, truncated to that byte count. The name is:

```text
<chunk>.<chunk>[.<chunk>[.<chunk>]].exfil.<example|acme|tunnel>.net
```

Record type alternates by index: `A` for even indices, `TXT` for odd indices.
This avoids measuring tunneling only through the record-type term.

### Why synthetic labels

Real traffic has no label saying which names are malicious; a corpus of real
names can measure alert volume but not recall. The stress set supplies labels
at the cost of being a model. The generator is stated in full so its assumptions
can be challenged. Recall numbers are conditional on this generator, not
estimates of malware detection in the wild.

## 7. Metrics in the report

For each detector:

- **Shipped**: alert count and rate at the defaults (`3.6`, `50`).
- **Calibrated**: alert count and rate at the budget-derived thresholds.
- **Sweep**: alert count on a coarse threshold grid, included in JSON.

For each stress class:

- **entropy**, **tunneling**, **either**: counts at shipped and calibrated
  thresholds.
- Own-class recall is `entropy` on `dga`, and `tunneling` on `tunnel`.
- The benign flag rate is `either` on `benign`; per-detector counts are also
  reported.

## 8. Reproducibility and drift

```
dns-detector-audit audit
dns-detector-audit audit --format json
dns-detector-audit audit --check data/benchmark.json
```

The report contains no timestamps, hostnames, or environment data. The corpus
digest is part of the report and of `data/benchmark.json`.

`--check` re-runs the audit, removes the corpus path (which is
machine-specific), and compares every other field against the committed
benchmark. Numeric comparison uses an absolute tolerance of `1e-9` to absorb
cross-version float representation. Any difference prints the path and exits 1.
CI runs this check on Python 3.11 and 3.12.

## 9. Threats to validity

1. **The population is not the Internet.** Umbrella's list is ranked by query
   volume and contains device telemetry, CDNs, and advertising infrastructure.
   A different population would produce different alert rates.
2. **One snapshot.** The provider changes the list daily. The committed sample
   is pinned; the numbers describe that snapshot only.
3. **Names are not traffic.** No record types, clients, response codes, or
   timing are available. The analysis cannot separate malicious from benign
   names, and cannot measure NXDOMAIN or beaconing detectors.
4. **`A`-only corpus scoring.** Real mixed-qtype traffic would raise the
   tunneling rate because of the record-type term.
5. **Synthetic labels.** The stress set is a stated model. Its benign hard
   negatives and tunnel lengths were chosen to be plausible, not sampled from
   measured malware. A different generator would produce different recall.
6. **Single-label entropy.** The entropy detector looks only at the left-most
   label. It does not distinguish a DGA from a legitimate CDN or tracking
   identifier; the benign hard negatives demonstrate that collision.
7. **No public suffix list.** `base_domain` keeps the last two labels, which
   is adequate for grouping but not for correctness on multi-label suffixes.
8. **Per-name counting.** Cooldowns are disabled. A streaming deployment with
   per-source de-duplication would report fewer alerts.
