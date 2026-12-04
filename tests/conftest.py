"""Shared pytest fixtures."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from dns_anomaly_detector.models import DnsEvent


@pytest.fixture
def make_event() -> Callable[..., DnsEvent]:
    """Return a factory that builds :class:`DnsEvent` objects with defaults."""

    def factory(**overrides: object) -> DnsEvent:
        values: dict[str, object] = {
            "timestamp": 0.0,
            "src_ip": "192.168.1.10",
            "dst_ip": "192.168.1.1",
            "is_response": False,
            "qname": "example.com",
            "qtype": "A",
            "rcode": "NOERROR",
            "payload_len": 40,
        }
        values.update(overrides)
        return DnsEvent(**values)  # type: ignore[arg-type]

    return factory
