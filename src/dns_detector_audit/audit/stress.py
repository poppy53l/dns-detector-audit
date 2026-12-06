"""Deterministic labelled stress set for measuring calibration cost.

Real traffic tells us how often a heuristic fires, but not whether the names it
fires on are malicious. This module supplies the missing labels with names that
are generated, not captured:

* ``benign`` -- ordinary hostnames plus hard negatives that legitimately look
  random (CDN distribution names, tracking identifiers).
* ``dga`` -- pseudo-random labels in the length range the entropy detector
  claims to cover, mixing letters and digits.
* ``tunnel`` -- base32-encoded payload chunks under a fixed parent domain,
  queried as ``A`` and ``TXT``.

The generator is seeded and uses only the standard library, so the same seed
always produces the same set. It is a stress test, not a ground truth about the
Internet; the README and ``docs/method.md`` say so in the same words.
"""

from __future__ import annotations

import base64
import random
from dataclasses import dataclass

BENIGN = "benign"
DGA = "dga"
TUNNEL = "tunnel"

LABELS = (BENIGN, DGA, TUNNEL)

DEFAULT_SEED = 20261206
DEFAULT_PER_CLASS = 1000

_WORDS = (
    "www",
    "mail",
    "api",
    "cdn",
    "static",
    "login",
    "docs",
    "status",
    "app",
    "dev",
    "staging",
    "assets",
    "media",
    "shop",
    "support",
    "blog",
    "portal",
    "auth",
    "search",
    "images",
    "help",
    "admin",
    "dashboard",
    "reports",
    "gateway",
    "proxy",
    "cache",
    "edge",
    "origin",
    "metrics",
    "monitoring",
    "alerts",
    "backup",
    "files",
    "upload",
    "download",
    "video",
    "music",
    "news",
    "events",
    "careers",
    "about",
    "legal",
    "privacy",
    "security",
)

_TLDS = ("com", "net", "org", "io", "edu", "gov", "co")
_REGIONS = ("eu", "us", "us-east-1", "eu-west-1", "ap-south-1", "lon", "fra", "ams")
_DOMAINS = (
    "example",
    "acme",
    "globex",
    "initech",
    "umbrella",
    "northwind",
    "contoso",
    "fabrikam",
)
_DGA_TLDS = ("com", "net", "org", "info", "biz", "top")
_DGA_PARENTS = ("ddns", "hopto", "zapto")
_ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789"


@dataclass(frozen=True, slots=True)
class StressSample:
    """One labelled query name."""

    name: str
    qtype: str
    label: str


def build_stress_set(
    *,
    per_class: int = DEFAULT_PER_CLASS,
    seed: int = DEFAULT_SEED,
) -> tuple[StressSample, ...]:
    """Build the labelled stress set.

    Args:
        per_class: Number of samples generated for each of ``benign``,
            ``dga``, and ``tunnel``.
        seed: Seed for the standard-library Mersenne Twister generator.

    Returns:
        Samples in class order: benign, dga, tunnel.
    """
    if per_class < 1:
        raise ValueError("per_class must be at least 1")

    rng = random.Random(seed)
    samples: list[StressSample] = []

    for _ in range(per_class):
        name = _benign(rng)
        samples.append(StressSample(name=name, qtype="A", label=BENIGN))

    for _ in range(per_class):
        name = _dga(rng)
        samples.append(StressSample(name=name, qtype="A", label=DGA))

    for index in range(per_class):
        name = _tunnel(rng)
        qtype = "TXT" if index % 2 else "A"
        samples.append(StressSample(name=name, qtype=qtype, label=TUNNEL))

    for sample in samples:
        _validate(sample.name)
    return tuple(samples)


def _benign(rng: random.Random) -> str:
    # 30% hard negatives: legitimate identifiers that look random.
    if rng.random() < 0.30:
        return _benign_identifier(rng)
    word = rng.choice(_WORDS)
    domain = rng.choice(_DOMAINS)
    tld = rng.choice(_TLDS)
    marker = rng.random()
    if marker < 0.45:
        return f"{word}.{domain}.{tld}"
    if marker < 0.70:
        return f"{word}{rng.randint(1, 99)}.{domain}.{tld}"
    if marker < 0.90:
        return f"{word}-{rng.choice(_WORDS)}.{domain}.{tld}"
    return f"{word}.{rng.choice(_REGIONS)}.{domain}.{tld}"


def _benign_identifier(rng: random.Random) -> str:
    label = "".join(rng.choice(_ALNUM) for _ in range(rng.randint(12, 20)))
    domain = rng.choice(_DOMAINS)
    marker = rng.random()
    if marker < 0.50:
        return f"{label}.cdn.{domain}.{rng.choice(_TLDS)}"
    if marker < 0.80:
        return f"{label}.tracking.{domain}.com"
    return f"{label}.{domain}.{rng.choice(_TLDS)}"


def _dga(rng: random.Random) -> str:
    length = rng.randint(12, 28)
    label = "".join(rng.choice(_ALNUM) for _ in range(length))
    if not any(char.isdigit() for char in label):
        position = rng.randrange(length)
        label = f"{label[:position]}{rng.randrange(10)}{label[position + 1 :]}"
    tld = rng.choice(_DGA_TLDS)
    if rng.random() < 0.5:
        return f"{label}.{tld}"
    return f"{label}.{rng.choice(_DGA_PARENTS)}.{tld}"


def _tunnel(rng: random.Random) -> str:
    chunks = rng.randint(2, 4)
    parts: list[str] = []
    for _ in range(chunks):
        length = rng.randint(16, 40)
        raw = bytes(rng.randrange(256) for _ in range(length))
        encoded = base64.b32encode(raw).decode("ascii").lower().rstrip("=")
        parts.append(encoded[:length])
    parent = rng.choice(("example", "acme", "tunnel"))
    return ".".join(parts) + f".exfil.{parent}.net"


def _validate(name: str) -> None:
    if not name or len(name) > 253:
        raise ValueError(f"invalid generated name length: {name!r}")
    for label in name.split("."):
        if not label or len(label) > 63:
            raise ValueError(f"invalid generated label: {name!r}")
        if any(char.isspace() for char in label):
            raise ValueError(f"whitespace in generated name: {name!r}")


__all__ = [
    "BENIGN",
    "DEFAULT_PER_CLASS",
    "DEFAULT_SEED",
    "DGA",
    "LABELS",
    "StressSample",
    "TUNNEL",
    "build_stress_set",
]
