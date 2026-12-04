"""DNS event sources: offline capture files and live interfaces."""

from __future__ import annotations

import queue
import time
from collections.abc import Iterator
from pathlib import Path

from scapy.packet import Packet
from scapy.sendrecv import AsyncSniffer
from scapy.utils import PcapNgReader, PcapReader

from .models import DnsEvent
from .parser import parse_packet

#: Default Berkeley Packet Filter expression for DNS traffic.
DEFAULT_BPF = "udp port 53 or tcp port 53"

_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def _reader_for(path: Path) -> type[PcapReader]:
    """Select the correct reader for a capture file."""
    with path.open("rb") as handle:
        magic = handle.read(4)
    if magic == _PCAPNG_MAGIC:
        return PcapNgReader  # type: ignore[return-value]
    return PcapReader


def events_from_pcap(path: Path) -> Iterator[DnsEvent]:
    """Yield DNS events from a ``.pcap`` or ``.pcapng`` file."""
    if not path.exists():
        raise FileNotFoundError(f"capture file not found: {path}")
    if not path.is_file():
        raise IsADirectoryError(f"capture path is not a file: {path}")

    reader = _reader_for(path)
    with reader(str(path)) as packets:
        for packet in packets:
            event = parse_packet(packet)
            if event is not None:
                yield event


def events_from_live(
    interface: str | None = None,
    bpf_filter: str = DEFAULT_BPF,
    duration: float | None = None,
    count: int | None = None,
) -> Iterator[DnsEvent]:
    """Yield DNS events captured live from a network interface.

    Args:
        interface: Interface name as reported by ``dns-anomaly-detector
            interfaces``. ``None`` lets the capture library pick a default.
        bpf_filter: Berkeley Packet Filter expression.
        duration: Stop after this many seconds.
        count: Stop after this many DNS events.

    Raises:
        PermissionError: When the capture driver rejects the operation. Live
            capture usually requires administrator privileges on Windows.
    """
    events: queue.Queue[DnsEvent] = queue.Queue()

    def _on_packet(packet: Packet) -> None:
        event = parse_packet(packet)
        if event is not None:
            events.put(event)

    sniffer = AsyncSniffer(
        iface=interface,
        filter=bpf_filter,
        store=False,
        prn=_on_packet,
    )
    sniffer.start()

    deadline = time.monotonic() + duration if duration is not None else None
    captured = 0
    try:
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                break
            if count is not None and captured >= count:
                break
            try:
                event = events.get(timeout=0.25)
            except queue.Empty:
                continue
            captured += 1
            yield event
    finally:
        if sniffer.running:
            sniffer.stop()
