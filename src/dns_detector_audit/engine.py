"""Streaming detection engine."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence

from .detectors.base import Detector
from .models import Alert, DnsEvent


class DetectionEngine:
    """Run a sequence of detectors over a stream of DNS events."""

    def __init__(self, detectors: Sequence[Detector]) -> None:
        self._detectors = list(detectors)
        self.stats: Counter[str] = Counter()

    @property
    def detectors(self) -> tuple[str, ...]:
        return tuple(detector.name for detector in self._detectors)

    def process(self, event: DnsEvent) -> list[Alert]:
        """Feed one event to every detector and collect the resulting alerts."""
        self.stats["events"] += 1
        self.stats["responses" if event.is_response else "queries"] += 1

        alerts: list[Alert] = []
        for detector in self._detectors:
            alerts.extend(detector.observe(event))
        self.stats["alerts"] += len(alerts)
        return alerts

    def close(self) -> list[Alert]:
        """Flush detector state at the end of a stream."""
        alerts: list[Alert] = []
        for detector in self._detectors:
            alerts.extend(detector.finalize())
        self.stats["alerts"] += len(alerts)
        return alerts
