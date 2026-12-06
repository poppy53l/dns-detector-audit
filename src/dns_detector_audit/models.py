"""Core data structures shared across the package.

The pipeline is intentionally built around two small, transport-agnostic
objects:

* :class:`DnsEvent` -- one normalized DNS query or response.
* :class:`Alert` -- one detection finding produced by a detector.

Keeping these structures independent from Scapy makes the detection logic
easy to unit test and reuse with other capture backends.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """Ordered alert severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Return a numeric rank usable for threshold comparisons."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def severity_rank(value: str | Severity) -> int:
    """Convert a severity name or enum member into its numeric rank."""
    if isinstance(value, Severity):
        return value.rank
    return Severity(value.lower()).rank


@dataclass(frozen=True, slots=True)
class DnsEvent:
    """A single normalized DNS query or response.

    Attributes:
        timestamp: Capture time in seconds since the Unix epoch.
        src_ip: Source address of the DNS message.
        dst_ip: Destination address of the DNS message.
        is_response: ``True`` for responses, ``False`` for queries.
        qname: Queried domain name, lower-cased and without a trailing dot.
        qtype: Query type mnemonic (``A``, ``AAAA``, ``TXT``, ...).
        rcode: Response code mnemonic (``NOERROR``, ``NXDOMAIN``, ...).
        payload_len: Size of the DNS payload in bytes.
        answers: Answer records rendered as text, when present.
    """

    timestamp: float
    src_ip: str
    dst_ip: str
    is_response: bool
    qname: str
    qtype: str
    rcode: str
    payload_len: int = 0
    answers: tuple[str, ...] = ()

    @property
    def labels(self) -> tuple[str, ...]:
        """Return the non-empty labels of :attr:`qname`."""
        return tuple(label for label in self.qname.split(".") if label)

    @property
    def base_domain(self) -> str:
        """Return a best-effort registrable domain.

        This is a heuristic that keeps the last two labels. It is sufficient
        for grouping and alert de-duplication; it is not a public suffix list
        implementation.
        """
        labels = self.labels
        if len(labels) >= 2:
            return ".".join(labels[-2:])
        return self.qname


@dataclass(slots=True)
class Alert:
    """A detection finding emitted by a detector."""

    detector: str
    severity: Severity
    score: float
    title: str
    description: str
    timestamp: float
    src_ip: str
    qname: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the alert into a JSON-friendly dictionary."""
        return {
            "timestamp": round(self.timestamp, 6),
            "detector": self.detector,
            "severity": self.severity.value,
            "score": round(self.score, 1),
            "title": self.title,
            "description": self.description,
            "src_ip": self.src_ip,
            "qname": self.qname,
            "evidence": self.evidence,
        }
