"""Tests for the NXDOMAIN ratio detector."""

from __future__ import annotations

from collections.abc import Callable

from dns_anomaly_detector.detectors import NxDomainDetector
from dns_anomaly_detector.models import DnsEvent


def _feed(
    detector: NxDomainDetector,
    make_event: Callable[..., DnsEvent],
    *,
    total: int,
    nxdomain: int,
) -> list:
    alerts = []
    for index in range(total):
        rcode = "NXDOMAIN" if index < nxdomain else "NOERROR"
        event = make_event(
            timestamp=float(index),
            src_ip="192.168.1.1",
            dst_ip="10.0.0.5",
            is_response=True,
            rcode=rcode,
        )
        alerts.extend(detector.observe(event))
    return alerts


def test_flags_high_nxdomain_ratio(
    make_event: Callable[..., DnsEvent],
) -> None:
    detector = NxDomainDetector(
        window=300, min_queries=10, ratio_threshold=0.6, cooldown=0
    )
    alerts = _feed(detector, make_event, total=10, nxdomain=8)

    assert alerts
    assert alerts[0].detector == "nxdomain"
    assert alerts[0].evidence["ratio"] >= 0.6


def test_ignores_low_nxdomain_ratio(
    make_event: Callable[..., DnsEvent],
) -> None:
    detector = NxDomainDetector(
        window=300, min_queries=10, ratio_threshold=0.6, cooldown=0
    )
    assert _feed(detector, make_event, total=10, nxdomain=3) == []


def test_waits_for_minimum_sample_count(
    make_event: Callable[..., DnsEvent],
) -> None:
    detector = NxDomainDetector(
        window=300, min_queries=20, ratio_threshold=0.6, cooldown=0
    )
    assert _feed(detector, make_event, total=19, nxdomain=19) == []


def test_ignores_queries(make_event: Callable[..., DnsEvent]) -> None:
    detector = NxDomainDetector(cooldown=0)
    assert detector.observe(make_event(is_response=False)) == []


def test_attributes_responses_to_destination_client(
    make_event: Callable[..., DnsEvent],
) -> None:
    detector = NxDomainDetector(
        window=300, min_queries=10, ratio_threshold=0.6, cooldown=0
    )
    alerts = []
    for index in range(10):
        alerts.extend(
            detector.observe(
                make_event(
                    timestamp=float(index),
                    src_ip="192.168.1.1",
                    dst_ip="10.0.0.1",
                    is_response=True,
                    rcode="NXDOMAIN",
                )
            )
        )
        alerts.extend(
            detector.observe(
                make_event(
                    timestamp=float(index) + 0.1,
                    src_ip="192.168.1.1",
                    dst_ip="10.0.0.2",
                    is_response=True,
                    rcode="NOERROR",
                )
            )
        )

    assert alerts
    assert all(alert.src_ip == "10.0.0.1" for alert in alerts)
