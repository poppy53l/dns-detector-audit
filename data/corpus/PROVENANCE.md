# Corpus provenance

The audit is only as reproducible as its input. This file records exactly what
`data/corpus/umbrella-top-1m-50k.csv.gz` contains and where it came from.

## Source

| Field | Value |
|---|---|
| Provider | Cisco Umbrella |
| Dataset | Top 1 Million most-queried domain names |
| Download URL | `https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip` |
| Downloaded | 2026-12-06 |
| Archive size | 12,901,857 bytes |
| Extracted size | 36,819,627 bytes |
| Rows in source | 1,000,000 |

The provider publishes the list as a snapshot that changes daily. The committed
sample is therefore pinned; a fresh download will not reproduce these numbers
unless it happens to match the same snapshot. Every published value is measured
against the committed file.

## Sampling

The source rows are `rank,domain`. The committed sample keeps every 20th rank:

```text
keep row when (rank - 1) % 20 == 0
```

That gives ranks `1, 21, 41, ..., 999,981`: 50,000 rows. Striding rather than
taking the first 50,000 rows avoids concentrating the sample in the head of the
distribution.

Each name is lower-cased, has one trailing dot removed, and is validated before
use. One source row contains a comma-separated list of several hostnames
instead of a single name; it is rejected by the loader and is not part of the
49,999 valid names. No duplicate names remain after validation.

## Committed file

| Field | Value |
|---|---|
| Path | `data/corpus/umbrella-top-1m-50k.csv.gz` |
| Format | gzip-compressed UTF-8 text, one query name per line |
| Sampled rows | 50,000 |
| Valid unique names | 49,999 |
| Compressed size | 521,617 bytes |
| Decompressed size | 1,445,058 bytes |
| SHA-256 of the `.gz` file | `51bc77e62b2b823c9dcd70b02b1ce9280760a07b86f738562f6e6cbba79ac17b` |

The benchmark in `data/benchmark.json` stores the same digest. The `audit`
command hashes the file bytes as committed, so replacing the corpus with a
different download changes the digest and fails `--check`.

## What the list is, and is not

This is a **query-volume** list: rank reflects how often a name was observed,
not whether a human would call it popular or trustworthy. The head of the list
contains device-vendor and telemetry hostnames next to major sites. Several
entries are long, machine-generated names for CDNs, advertising, and cloud
services.

Consequences for the audit:

- A detector firing on a name in this list is **an alert on a real query name**,
  not proof of a false positive. The name may be legitimate, malicious, or a
  compromised service.
- The list contains names, not traffic. The audit assumes an `A` query for
  every name when scoring the tunneling detector; it cannot observe record-type
  mix, response codes, client identities, or timing.
- Results describe this population and this snapshot. They do not estimate a
  false-positive rate for any other network.

## Terms

Cisco Umbrella publishes this dataset for public use. Consult the provider's
terms before redistributing or using it commercially. The repository's MIT
licence covers the code and the analysis, not the underlying data.
