"""Tests for the beaconing detector."""

from __future__ import annotations

from collections.abc import Callable

from dns_anomaly_detector.detectors import BeaconingDetector
from dns_anomaly_detector.models import DnsEvent


def _feed(
    detector: BeaconingDetector,
    make_event: Callable[..., DnsEvent],
    timestamps: list[float],
) -> list:
    alerts = []
    for timestamp in timestamps:
        event = make_event(
            timestamp=timestamp,
            src_ip="10.0.0.9",
            qname="beacon.example.org",
        )
        alerts.extend(detector.observe(event))
    return alerts


def test_flags_regular_interval(make_event: Callable[..., DnsEvent]) -> None:
    detector = BeaconingDetector(
        min_samples=6, max_cv=0.2, min_interval=5, max_interval=3600, cooldown=0
    )
    timestamps = [1000.0 + index * 60.0 for index in range(8)]

    alerts = _feed(detector, make_event, timestamps)

    assert alerts
    assert alerts[0].detector == "beaconing"
    assert alerts[0].evidence["cv"] <= 0.2


def test_ignores_irregular_interval(
    make_event: Callable[..., DnsEvent],
) -> None:
    detector = BeaconingDetector(
        min_samples=6, max_cv=0.2, min_interval=5, max_interval=3600, cooldown=0
    )
    offsets = [0.0, 10.0, 65.0, 77.0, 167.0, 197.0, 397.0]
    timestamps = [1000.0 + offset for offset in offsets]

    assert _feed(detector, make_event, timestamps) == []


def test_ignores_interval_outside_range(
    make_event: Callable[..., DnsEvent],
) -> None:
    detector = BeaconingDetector(
        min_samples=6,
        max_cv=0.2,
        min_interval=120,
        max_interval=3600,
        cooldown=0,
    )
    timestamps = [1000.0 + index * 60.0 for index in range(8)]

    assert _feed(detector, make_event, timestamps) == []


def test_ignores_responses(make_event: Callable[..., DnsEvent]) -> None:
    detector = BeaconingDetector(cooldown=0)
    assert detector.observe(make_event(is_response=True)) == []
