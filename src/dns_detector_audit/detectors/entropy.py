"""Shannon-entropy heuristic for detecting algorithmically generated names."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable

from ..models import Alert, DnsEvent, Severity
from .base import Detector


def shannon_entropy(text: str) -> float:
    """Return the Shannon entropy of ``text`` in bits per character.

    Examples:
        >>> round(shannon_entropy("aaaa"), 3)
        0.0
        >>> round(shannon_entropy("ab"), 3)
        1.0
    """
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


class EntropyDetector(Detector):
    """Flag queries whose leading label looks machine-generated.

    Domain generation algorithms (DGAs) typically produce long, high-entropy
    labels that mix letters and digits. The detector scores the left-most
    label and only fires when it exceeds a configurable entropy threshold.
    """

    name = "entropy"

    def __init__(
        self,
        *,
        min_label_length: int = 12,
        entropy_threshold: float = 3.6,
        require_digit: bool = True,
        allowlist: Iterable[str] = (),
        cooldown: float = 600.0,
    ) -> None:
        super().__init__(cooldown)
        self._min_label_length = int(min_label_length)
        self._entropy_threshold = float(entropy_threshold)
        self._require_digit = bool(require_digit)
        self._allowlist = {entry.strip(".").lower() for entry in allowlist if entry}

    def _is_allowlisted(self, qname: str) -> bool:
        return any(
            qname == domain or qname.endswith("." + domain)
            for domain in self._allowlist
        )

    def observe(self, event: DnsEvent) -> list[Alert]:
        if event.is_response or not event.qname:
            return []
        if self._is_allowlisted(event.qname):
            return []

        labels = event.labels
        if not labels:
            return []

        label = labels[0]
        if len(label) < self._min_label_length:
            return []
        if self._require_digit and not any(char.isdigit() for char in label):
            return []

        entropy = shannon_entropy(label)
        if entropy < self._entropy_threshold:
            return []

        score = min(
            100.0,
            (entropy / 4.0) * 60.0 + min(len(label), 40) / 40.0 * 40.0,
        )
        if score >= 80:
            severity = Severity.HIGH
        elif score >= 60:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW

        return self._emit(
            event,
            severity=severity,
            score=score,
            title="High-entropy domain label (possible DGA)",
            description=(
                f"Label '{label}' has {entropy:.2f} bits/char entropy and is "
                f"{len(label)} characters long."
            ),
            evidence={
                "label": label,
                "length": len(label),
                "entropy": round(entropy, 3),
                "threshold": self._entropy_threshold,
            },
            key=("entropy", event.src_ip, event.base_domain),
        )
