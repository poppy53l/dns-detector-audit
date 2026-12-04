"""Tests for the entropy detector."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from dns_anomaly_detector.detectors import EntropyDetector, shannon_entropy
from dns_anomaly_detector.models import DnsEvent


def test_entropy_of_uniform_string_is_zero() -> None:
    assert shannon_entropy("aaaa") == 0.0


def test_entropy_of_two_symbols_is_one_bit() -> None:
    assert shannon_entropy("ab") == pytest.approx(1.0)


def test_empty_string_has_zero_entropy() -> None:
    assert shannon_entropy("") == 0.0


def test_flags_random_looking_label(make_event: Callable[..., DnsEvent]) -> None:
    detector = EntropyDetector(cooldown=0)
    alerts = detector.observe(make_event(qname="a1b2c3d4e5f6g7h8.com"))

    assert len(alerts) == 1
    assert alerts[0].detector == "entropy"
    assert alerts[0].evidence["entropy"] >= 3.6


def test_ignores_normal_domain(make_event: Callable[..., DnsEvent]) -> None:
    detector = EntropyDetector(cooldown=0)
    assert detector.observe(make_event(qname="www.example.com")) == []


def test_ignores_label_without_digits(make_event: Callable[..., DnsEvent]) -> None:
    detector = EntropyDetector(cooldown=0)
    qname = "abcdefghijklmnopqrstuvwxyz.com"
    assert detector.observe(make_event(qname=qname)) == []


def test_respects_allowlist(make_event: Callable[..., DnsEvent]) -> None:
    detector = EntropyDetector(cooldown=0, allowlist=["cdn.example"])
    qname = "a1b2c3d4e5f6g7h8.cdn.example"
    assert detector.observe(make_event(qname=qname)) == []


def test_ignores_responses(make_event: Callable[..., DnsEvent]) -> None:
    detector = EntropyDetector(cooldown=0)
    event = make_event(qname="a1b2c3d4e5f6g7h8.com", is_response=True)
    assert detector.observe(event) == []
