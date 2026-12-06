"""Shared detector interface and alert de-duplication."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ClassVar

from ..models import Alert, DnsEvent, Severity


class Detector(ABC):
    """Base class for streaming DNS detectors.

    A detector receives events one at a time via :meth:`observe` and may emit
    zero or more alerts. Alerts sharing the same ``key`` are suppressed for
    ``cooldown`` seconds to avoid flooding the output with duplicates.
    """

    #: Short identifier used in alerts and configuration.
    name: ClassVar[str]

    def __init__(self, cooldown: float = 300.0) -> None:
        if cooldown < 0:
            raise ValueError("cooldown must be non-negative")
        self._cooldown = float(cooldown)
        self._last_emitted: dict[tuple[str, ...], float] = {}

    @abstractmethod
    def observe(self, event: DnsEvent) -> list[Alert]:
        """Inspect one event and return any alerts it triggers."""

    def finalize(self) -> list[Alert]:
        """Flush any state accumulated during :meth:`observe`.

        Detectors that emit only while observing can keep the default
        implementation.
        """
        return []

    def _emit(
        self,
        event: DnsEvent,
        *,
        severity: Severity,
        score: float,
        title: str,
        description: str,
        evidence: dict[str, Any] | None = None,
        key: tuple[str, ...] | None = None,
        src_ip: str | None = None,
    ) -> list[Alert]:
        """Build an alert unless the same key fired during the cooldown."""
        dedup_key = key or (event.src_ip, event.qname)
        last = self._last_emitted.get(dedup_key)
        if last is not None and event.timestamp - last < self._cooldown:
            return []
        self._last_emitted[dedup_key] = event.timestamp
        return [
            Alert(
                detector=self.name,
                severity=severity,
                score=max(0.0, min(100.0, score)),
                title=title,
                description=description,
                timestamp=event.timestamp,
                src_ip=src_ip or event.src_ip,
                qname=event.qname,
                evidence=evidence or {},
            )
        ]
