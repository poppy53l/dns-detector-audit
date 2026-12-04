"""Conversion of Scapy packets into :class:`DnsEvent` objects."""

from __future__ import annotations

from typing import Any

from scapy.layers.dns import DNS
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet

from .models import DnsEvent

#: Human-readable names for the response codes used by the detectors.
RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

#: Human-readable names for the most common DNS query types.
QTYPE_NAMES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    41: "OPT",
    43: "DS",
    46: "RRSIG",
    47: "NSEC",
    48: "DNSKEY",
    52: "TLSA",
    65: "HTTPS",
    251: "IXFR",
    252: "AXFR",
    255: "ANY",
}


def _decode_name(value: bytes | str | None) -> str:
    """Decode a DNS name into a normalized, lower-case string."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value.rstrip(".").lower()
    try:
        text = value.decode("ascii")
    except UnicodeDecodeError:
        text = value.decode("latin-1")
    return text.rstrip(".").lower()


def _rdata_to_text(value: Any) -> str:
    """Render an answer record payload as text."""
    if isinstance(value, bytes):
        return value.decode("latin-1")
    return str(value)


def _extract_answers(dns: DNS) -> tuple[str, ...]:
    """Return the answer records of a DNS message as text.

    Some capture sources and packet builders populate the answer section
    without setting ``ancount``, so the presence of records is authoritative
    rather than the counter.
    """
    records = getattr(dns, "an", None)
    if records is None:
        return ()
    if not isinstance(records, list):
        records = [records]
    answers: list[str] = []
    for record in records:
        rdata = getattr(record, "rdata", None)
        if rdata is not None:
            answers.append(_rdata_to_text(rdata))
    return tuple(answers)


def parse_packet(packet: Packet) -> DnsEvent | None:
    """Parse a Scapy packet into a :class:`DnsEvent`.

    Returns ``None`` when the packet does not carry a parseable DNS message
    with a question section (for example, malformed or non-DNS traffic).
    """
    if not packet.haslayer(DNS):
        return None

    dns = packet[DNS]
    question = getattr(dns, "qd", None)
    if isinstance(question, list):
        question = question[0] if question else None
    if question is None or getattr(question, "qname", None) is None:
        return None

    ip_layer = packet.getlayer(IP)
    if ip_layer is None:
        ip_layer = packet.getlayer(IPv6)
    if ip_layer is None:
        return None

    qname = _decode_name(question.qname)
    if not qname:
        return None

    qtype_code = int(getattr(question, "qtype", 0) or 0)
    rcode_code = int(getattr(dns, "rcode", 0) or 0)

    return DnsEvent(
        timestamp=float(packet.time),
        src_ip=str(ip_layer.src),
        dst_ip=str(ip_layer.dst),
        is_response=bool(getattr(dns, "qr", 0)),
        qname=qname,
        qtype=QTYPE_NAMES.get(qtype_code, f"TYPE{qtype_code}"),
        rcode=RCODE_NAMES.get(rcode_code, f"RCODE{rcode_code}"),
        payload_len=len(bytes(dns)),
        answers=_extract_answers(dns),
    )
