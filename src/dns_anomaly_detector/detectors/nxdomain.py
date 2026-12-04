"""Sliding-window NXDOMAIN ratio detector."""

from __future__ import annotations

from collections import deque

from ..models import Alert, DnsEvent, Severity
from .base import Detector


class NxDomainDetector(Detector):
    """Detect hosts that produce a suspicious share of NXDOMAIN responses.

    DGA activity and some reconnaissance techniques generate many failed
    lookups in a short period. The detector keeps a per-host sliding window of
    responses and fires when both the minimum sample count and the NXDOMAIN
    ratio thresholds are met.
    """

    name = "nxdomain"

    def __init__(
        self,
        *,
        window: float = 300.0,
        min_queries: int = 20,
        ratio_threshold: float = 0.6,
        cooldown: float = 600.0,
    ) -> None:
        super().__init__(cooldown)
        if window <= 0:
            raise ValueError("window must be positive")
        if min_queries < 1:
            raise ValueError("min_queries must be at least 1")
        if not 0.0 <= ratio_threshold <= 1.0:
            raise ValueError("ratio_threshold must be between 0 and 1")
        self._window = float(window)
        self._min_queries = int(min_queries)
        self._ratio_threshold = float(ratio_threshold)
        self._history: dict[str, deque[tuple[float, bool]]] = {}

    def observe(self, event: DnsEvent) -> list[Alert]:
        if not event.is_response:
            return []
        if event.rcode not in {"NOERROR", "NXDOMAIN"}:
            return []

        # Responses arrive from the resolver, so the queried client is the
        # destination address. Grouping by source would merge every host on
        # the network into a single bucket.
        client_ip = event.dst_ip
        history = self._history.setdefault(client_ip, deque())
        history.append((event.timestamp, event.rcode == "NXDOMAIN"))

        cutoff = event.timestamp - self._window
        while history and history[0][0] < cutoff:
            history.popleft()

        total = len(history)
        if total < self._min_queries:
            return []

        nxdomain_count = sum(1 for _, is_nxdomain in history if is_nxdomain)
        ratio = nxdomain_count / total
        if ratio < self._ratio_threshold:
            return []

        score = min(100.0, ratio * 100.0)
        if ratio >= 0.85:
            severity = Severity.HIGH
        elif ratio >= 0.7:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW

        return self._emit(
            event,
            severity=severity,
            score=score,
            title="High NXDOMAIN ratio from a single host",
            description=(
                f"{nxdomain_count}/{total} responses were NXDOMAIN "
                f"({ratio:.0%}) within {self._window:.0f}s."
            ),
            evidence={
                "responses": total,
                "nxdomain": nxdomain_count,
                "ratio": round(ratio, 3),
                "window_seconds": self._window,
            },
            key=("nxdomain", client_ip),
            src_ip=client_ip,
        )
