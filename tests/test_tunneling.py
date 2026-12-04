"""Tests for the DNS tunneling detector."""

from __future__ import annotations

from collections.abc import Callable

from dns_anomaly_detector.detectors import TunnelingDetector
from dns_anomaly_detector.models import DnsEvent

ENCODED = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6"
LONG_TUNNEL_NAME = f"{ENCODED}.chunk1.chunk2.chunk3.exfil.example.net"


def test_flags_long_encoded_txt_query(
    make_event: Callable[..., DnsEvent],
) -> None:
    detector = TunnelingDetector(cooldown=0)
    alerts = detector.observe(make_event(qname=LONG_TUNNEL_NAME, qtype="TXT"))

    assert len(alerts) == 1
    assert alerts[0].detector == "tunneling"
    assert alerts[0].score >= 50


def test_ignores_short_regular_query(
    make_event: Callable[..., DnsEvent],
) -> None:
    detector = TunnelingDetector(cooldown=0)
    assert detector.observe(make_event(qname="www.example.com")) == []


def test_ignores_queries_without_structural_indicators(
    make_event: Callable[..., DnsEvent],
) -> None:
    detector = TunnelingDetector(cooldown=0)
    qname = "api.service.example.com"
    assert detector.observe(make_event(qname=qname, qtype="A")) == []


def test_ignores_responses(make_event: Callable[..., DnsEvent]) -> None:
    detector = TunnelingDetector(cooldown=0)
    event = make_event(qname=LONG_TUNNEL_NAME, qtype="TXT", is_response=True)
    assert detector.observe(event) == []
