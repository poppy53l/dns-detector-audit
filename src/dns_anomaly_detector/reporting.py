"""Console and JSON-lines alert output."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .models import Alert


def format_alert(alert: Alert) -> str:
    """Render an alert as a readable multi-line block."""
    lines = [
        f"[{alert.severity.value.upper():8}] {alert.detector}: {alert.title}",
        f"  source  : {alert.src_ip}",
        f"  domain  : {alert.qname or '-'}",
        f"  score   : {alert.score:.1f}",
        f"  detail  : {alert.description}",
    ]
    if alert.evidence:
        rendered = ", ".join(
            f"{key}={value}"
            for key, value in alert.evidence.items()
            if key != "reasons"
        )
        if rendered:
            lines.append(f"  evidence: {rendered}")
    return "\n".join(lines)


def format_summary(
    stats: Counter[str],
    *,
    shown: int,
    severity_counts: Counter[str],
    elapsed: float,
) -> str:
    """Render the end-of-run summary."""
    parts = [
        f"{stats['events']} events",
        f"{stats['queries']} queries",
        f"{stats['responses']} responses",
        f"{shown} alerts shown",
    ]
    if severity_counts:
        breakdown = ", ".join(
            f"{name}={count}" for name, count in severity_counts.most_common()
        )
        parts.append(f"by severity: {breakdown}")
    parts.append(f"{elapsed:.2f}s")
    return "Summary: " + " | ".join(parts)


class JsonlWriter:
    """Append alerts to a JSON Lines file.

    When ``path`` is ``None`` the writer is a no-op, which keeps the CLI code
    free of branching.
    """

    def __init__(self, path: Path | None) -> None:
        self._path = path
        self._handle = None

    def __enter__(self) -> JsonlWriter:
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._handle = self._path.open("w", encoding="utf-8")
        return self

    def write(self, alert: Alert) -> None:
        if self._handle is not None:
            self._handle.write(json.dumps(alert.to_dict(), sort_keys=True))
            self._handle.write("\n")

    def __exit__(self, *exc_info: object) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None
