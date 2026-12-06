"""Heuristics for DNS tunneling over long or encoded names."""

from __future__ import annotations

from ..models import Alert, DnsEvent, Severity
from ..parser import QTYPE_NAMES
from .base import Detector
from .entropy import shannon_entropy


class TunnelingDetector(Detector):
    """Score queries that resemble data exfiltration over DNS.

    The score combines structural indicators:

    * unusually long query names,
    * unusually long individual labels,
    * a high number of labels,
    * record types commonly abused for tunneling (``TXT``, ``NULL``, ``ANY``),
    * a long, high-entropy leading label.

    A query is reported once its combined score reaches ``min_score``
    (50 by default).
    """

    name = "tunneling"

    def __init__(
        self,
        *,
        max_qname_length: int = 100,
        max_label_length: int = 50,
        max_labels: int = 5,
        suspicious_qtypes: tuple[str, ...] = ("TXT", "NULL", "ANY", "AXFR", "IXFR"),
        min_score: float = 50.0,
        cooldown: float = 600.0,
    ) -> None:
        super().__init__(cooldown)
        if not 0.0 <= min_score <= 130.0:
            raise ValueError("min_score must be between 0 and 130")
        self._max_qname_length = int(max_qname_length)
        self._max_label_length = int(max_label_length)
        self._max_labels = int(max_labels)
        self._suspicious_qtypes = {qtype.upper() for qtype in suspicious_qtypes}
        self._min_score = float(min_score)

    def evaluate(self, event: DnsEvent) -> tuple[float, list[str]]:
        """Return the structural score and the reasons that produced it.

        Scoring is pure: it reads only the event and the configured limits.
        That makes it safe to call from the audit, which sweeps the decision
        threshold across the same code path the detector uses.
        """
        if event.is_response or not event.qname:
            return 0.0, []
        labels = event.labels
        if not labels:
            return 0.0, []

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
                f"label is {longest_label} characters (limit {self._max_label_length})"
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
                f"leading label looks encoded ({leading_entropy:.2f} bits/char)"
            )

        return score, reasons

    def score(self, event: DnsEvent) -> float:
        """Return only the structural score for ``event``."""
        return self.evaluate(event)[0]

    def observe(self, event: DnsEvent) -> list[Alert]:
        score, reasons = self.evaluate(event)
        if score <= 0.0 or score < self._min_score:
            return []

        labels = event.labels
        qname_length = len(event.qname)
        longest_label = max(len(label) for label in labels)
        leading_label = labels[0]
        leading_entropy = shannon_entropy(leading_label)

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
