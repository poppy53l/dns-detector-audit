"""Periodic-beaconing detector based on inter-arrival regularity."""

from __future__ import annotations

import statistics
from collections import deque

from ..models import Alert, DnsEvent, Severity
from .base import Detector


class BeaconingDetector(Detector):
    """Detect hosts that query the same name at a regular interval.

    Malware command-and-control channels often poll on a fixed timer. For each
    ``(source, qname)`` pair the detector keeps the most recent timestamps and
    computes the coefficient of variation (CV = stddev / mean) of the
    inter-arrival deltas. A low CV indicates a machine-driven schedule.

    Note that legitimate software (update checks, telemetry) also beacons; the
    output should be validated against known-good infrastructure.
    """

    name = "beaconing"

    def __init__(
        self,
        *,
        min_samples: int = 8,
        max_cv: float = 0.15,
        min_interval: float = 5.0,
        max_interval: float = 3600.0,
        max_samples: int = 64,
        cooldown: float = 900.0,
    ) -> None:
        super().__init__(cooldown)
        if min_samples < 3:
            raise ValueError("min_samples must be at least 3")
        if not 0.0 < max_cv <= 1.0:
            raise ValueError("max_cv must be in (0, 1]")
        if min_interval <= 0 or max_interval <= min_interval:
            raise ValueError("intervals must satisfy 0 < min < max")
        self._min_samples = int(min_samples)
        self._max_cv = float(max_cv)
        self._min_interval = float(min_interval)
        self._max_interval = float(max_interval)
        self._history: dict[tuple[str, str], deque[float]] = {}
        self._max_samples = max(int(max_samples), self._min_samples)

    def observe(self, event: DnsEvent) -> list[Alert]:
        if event.is_response or not event.qname:
            return []

        key = (event.src_ip, event.qname)
        timestamps = self._history.setdefault(
            key, deque(maxlen=self._max_samples)
        )
        timestamps.append(event.timestamp)
        if len(timestamps) < self._min_samples:
            return []

        values = list(timestamps)
        deltas = [
            later - earlier
            for earlier, later in zip(values, values[1:])
            if later > earlier
        ]
        if len(deltas) < self._min_samples - 1:
            return []

        mean_interval = statistics.fmean(deltas)
        if not self._min_interval <= mean_interval <= self._max_interval:
            return []

        stddev = statistics.pstdev(deltas)
        cv = stddev / mean_interval
        if cv > self._max_cv:
            return []

        regularity = max(0.0, 1.0 - (cv / self._max_cv))
        score = min(100.0, 55.0 + regularity * 45.0)
        if cv <= self._max_cv / 3.0:
            severity = Severity.HIGH
        elif cv <= self._max_cv * 2.0 / 3.0:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW

        return self._emit(
            event,
            severity=severity,
            score=score,
            title="Regular beaconing to a single domain",
            description=(
                f"{len(values)} queries with a mean interval of "
                f"{mean_interval:.2f}s and CV {cv:.3f}."
            ),
            evidence={
                "samples": len(values),
                "mean_interval": round(mean_interval, 3),
                "stddev": round(stddev, 3),
                "cv": round(cv, 4),
                "max_cv": self._max_cv,
            },
            key=("beaconing", event.src_ip, event.qname),
        )
