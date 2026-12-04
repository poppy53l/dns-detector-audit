"""Heuristics for DNS tunneling over long or encoded names."""

from __future__ import annotations

from .base import Detector

from ..models import Alert, DnsEvent, Severity
from ..parser import QTYPE_NAMES
from .entropy import shannon_entropy


class TunnelingDetector(Detector):
    """Score queries that resemble data exfiltration over DNS.

    The score combines structural indicators:

    * unusually long query names,
    * unusually long individual labels,
    * a high number of labels,
    * record types commonly abused for tunneling (``TXT``, ``NULL``, ``ANY``),
    * a long, high-entropy leading label.

    A query is reported once its combined score reaches 50.
    """

    name = "tunneling"

    def __init__(
        self,
        *,
        max_qname_length: int = 100,
        max_label_length: int = 50,
        max_labels: int = 5,
        suspicious_qtypes: tuple[str, ...] = ("TXT", "NULL", "ANY", "AXFR", "IXFR"),
        cooldown: float = 600.0,
    ) -> None:
        super().__init__(cooldown)
        self._max_qname_length = int(max_qname_length)
        self._max_label_length = int(max_label_length)
        self._max_labels = int(max_labels)
        self._suspicious_qtypes = {qtype.upper() for qtype in suspicious_qtypes}

    def observe(self, event: DnsEvent) -> list[Alert]:
        if event.is_response or not event.qname:
            return []

        labels = event.labels
        if not labels:
            return []

        reasons: list[str] = []
        score = 0.0

        qname_length = len(event.qname)
        if qname_length >= self._max_qname_length:
            score += 40.0
            reasons.append(
                f"query name is {qname_length} characters "
                f"(limit {self._max_qname_length})"
            )

        longest_label = max(len(label) for label in labels)
        if longest_label >= self._max_label_length:
            score += 30.0
            reasons.append(
                f"label is {longest_label} characters "
                f"(limit {self._max_label_length})"
            )

        if len(labels) > self._max_labels:
            score += 20.0
            reasons.append(f"{len(labels)} labels in the name")

        if event.qtype in self._suspicious_qtypes:
            score += 20.0
            reasons.append(f"record type {event.qtype}")

        leading_label = labels[0]
        leading_entropy = shannon_entropy(leading_label)
        if len(leading_label) >= 20 and leading_entropy >= 3.5:
            score += 20.0
            reasons.append(
                f"leading label looks encoded "
                f"({leading_entropy:.2f} bits/char)"
            )

        if score < 50.0:
            return []

        if score >= 80.0:
            severity = Severity.HIGH
        elif score >= 60.0:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW

        return self._emit(
            event,
            severity=severity,
            score=score,
            title="Suspicious DNS query shape (possible tunneling)",
            description="; ".join(reasons),
            evidence={
                "qname_length": qname_length,
                "longest_label": longest_label,
                "label_count": len(labels),
                "qtype": event.qtype,
                "leading_label_entropy": round(leading_entropy, 3),
                "reasons": reasons,
            },
            key=("tunneling", event.src_ip, event.base_domain),
        )


# Re-exported for callers that resolve numeric query types themselves.
__all__ = ["QTYPE_NAMES", "TunnelingDetector"]
