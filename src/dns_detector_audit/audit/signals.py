"""Structural signals for the two name-based detectors.

The audit must measure the heuristics that are actually shipped, not a
reimplementation that slowly drifts from them. Entropy decisions use the same
gate as :class:`~dns_detector_audit.detectors.entropy.EntropyDetector`, and the
tunneling score comes directly from ``TunnelingDetector.score``.

A parity test compares these helpers with the detectors themselves, so a change
to a detector without a change here fails CI.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..detectors.entropy import shannon_entropy
from ..detectors.tunneling import TunnelingDetector
from ..models import DnsEvent

SOURCE_IP = "192.0.2.10"
RESOLVER_IP = "192.0.2.53"

SUSPICIOUS_QTYPES = ("TXT", "NULL", "ANY", "AXFR", "IXFR")


@dataclass(frozen=True, slots=True)
class NameFeatures:
    """Measured structure of one query name."""

    qname: str
    qtype: str
    labels: tuple[str, ...]
    leading_label: str
    leading_length: int
    leading_entropy: float
    has_digit: bool
    qname_length: int
    longest_label: int
    label_count: int


@dataclass(frozen=True, slots=True)
class EntropyGate:
    """The non-threshold part of the entropy detector's decision."""

    min_label_length: int = 12
    require_digit: bool = True


@dataclass(frozen=True, slots=True)
class TunnelingGate:
    """The structural limits used by the tunneling detector."""

    max_qname_length: int = 100
    max_label_length: int = 50
    max_labels: int = 5
    suspicious_qtypes: tuple[str, ...] = SUSPICIOUS_QTYPES


SHIPPED_ENTROPY = EntropyGate()
SHIPPED_TUNNELING = TunnelingGate()
SHIPPED_ENTROPY_THRESHOLD = 3.6
SHIPPED_TUNNELING_SCORE = 50.0


def make_event(index: int, name: str, qtype: str = "A") -> DnsEvent:
    """Build a query event for ``name`` with a deterministic timestamp."""
    return DnsEvent(
        timestamp=float(index),
        src_ip=SOURCE_IP,
        dst_ip=RESOLVER_IP,
        is_response=False,
        qname=name,
        qtype=qtype,
        rcode="",
        payload_len=len(name) + 12,
    )


def features(name: str, qtype: str = "A") -> NameFeatures:
    """Return the structural features of one query name."""
    labels = tuple(label for label in name.split(".") if label)
    leading = labels[0] if labels else ""
    return NameFeatures(
        qname=name,
        qtype=qtype,
        labels=labels,
        leading_label=leading,
        leading_length=len(leading),
        leading_entropy=shannon_entropy(leading),
        has_digit=any(char.isdigit() for char in leading),
        qname_length=len(name),
        longest_label=max((len(label) for label in labels), default=0),
        label_count=len(labels),
    )


def entropy_gate(feature: NameFeatures, gate: EntropyGate = SHIPPED_ENTROPY) -> bool:
    """Return whether ``feature`` passes the length and character gate."""
    if feature.leading_length < gate.min_label_length:
        return False
    return not (gate.require_digit and not feature.has_digit)


def entropy_fires(
    feature: NameFeatures,
    threshold: float = SHIPPED_ENTROPY_THRESHOLD,
    gate: EntropyGate = SHIPPED_ENTROPY,
) -> bool:
    """Return whether the entropy detector would fire at ``threshold``."""
    return entropy_gate(feature, gate) and feature.leading_entropy >= threshold


def entropy_score(feature: NameFeatures) -> float:
    """Return the entropy detector's 0-100 score for ``feature``."""
    return min(
        100.0,
        (feature.leading_entropy / 4.0) * 60.0
        + min(feature.leading_length, 40) / 40.0 * 40.0,
    )


class TunnelingScorer:
    """Score names with the shipped tunneling detector's scoring function."""

    def __init__(self, gate: TunnelingGate = SHIPPED_TUNNELING) -> None:
        self._gate = gate
        self._detector = TunnelingDetector(
            max_qname_length=gate.max_qname_length,
            max_label_length=gate.max_label_length,
            max_labels=gate.max_labels,
            suspicious_qtypes=gate.suspicious_qtypes,
            min_score=0.0,
            cooldown=0.0,
        )

    @property
    def gate(self) -> TunnelingGate:
        return self._gate

    def score(self, name: str, qtype: str = "A", index: int = 0) -> float:
        """Return the structural tunneling score for one query name."""
        return self._detector.score(make_event(index, name, qtype))


__all__ = [
    "EntropyGate",
    "NameFeatures",
    "RESOLVER_IP",
    "SHIPPED_ENTROPY",
    "SHIPPED_ENTROPY_THRESHOLD",
    "SHIPPED_TUNNELING",
    "SHIPPED_TUNNELING_SCORE",
    "SOURCE_IP",
    "SUSPICIOUS_QTYPES",
    "TunnelingGate",
    "TunnelingScorer",
    "entropy_fires",
    "entropy_gate",
    "entropy_score",
    "features",
    "make_event",
]
