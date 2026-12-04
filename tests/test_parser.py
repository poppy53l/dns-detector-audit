"""Tests for Scapy packet parsing."""

from __future__ import annotations

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP

from dns_anomaly_detector.parser import parse_packet


def _query_packet() -> object:
    packet = (
        IP(src="10.0.0.10", dst="10.0.0.1")
        / UDP(sport=53000, dport=53)
        / DNS(id=42, qr=0, qd=DNSQR(qname="Example.COM.", qtype="A"))
    )
    packet.time = 100.5  # type: ignore[attr-defined]
    return packet


def test_parses_query_fields() -> None:
    event = parse_packet(_query_packet())  # type: ignore[arg-type]

    assert event is not None
    assert event.timestamp == 100.5
    assert event.src_ip == "10.0.0.10"
    assert event.dst_ip == "10.0.0.1"
    assert event.is_response is False
    assert event.qname == "example.com"
    assert event.qtype == "A"
    assert event.rcode == "NOERROR"


def test_parses_nxdomain_response() -> None:
    packet = (
        IP(src="10.0.0.1", dst="10.0.0.10")
        / UDP(sport=53, dport=53000)
        / DNS(
            id=42,
            qr=1,
            qd=DNSQR(qname="missing.example"),
            rcode=3,
        )
    )
    packet.time = 101.0  # type: ignore[attr-defined]

    event = parse_packet(packet)  # type: ignore[arg-type]

    assert event is not None
    assert event.is_response is True
    assert event.rcode == "NXDOMAIN"


def test_extracts_answer_records() -> None:
    packet = (
        IP(src="10.0.0.1", dst="10.0.0.10")
        / UDP(sport=53, dport=53000)
        / DNS(
            id=7,
            qr=1,
            qd=DNSQR(qname="example.com", qtype="A"),
            an=DNSRR(rrname="example.com", type="A", rdata="93.184.216.34"),
        )
    )
    packet.time = 102.0  # type: ignore[attr-defined]

    event = parse_packet(packet)  # type: ignore[arg-type]

    assert event is not None
    assert event.answers == ("93.184.216.34",)


def test_ignores_non_dns_packets() -> None:
    packet = IP(src="10.0.0.10", dst="10.0.0.1") / UDP(sport=1000, dport=2000)
    assert parse_packet(packet) is None  # type: ignore[arg-type]
