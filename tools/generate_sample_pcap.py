"""Generate a synthetic DNS capture for demos and manual testing.

The output contains five scenarios: normal browsing, a DGA-like NXDOMAIN
burst, encoded TXT tunneling, periodic beaconing, and a second NXDOMAIN
burst. It lets the analyzer be exercised without capturing live traffic.
"""

from __future__ import annotations

import argparse
import random
import string
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.utils import wrpcap

BASE_TIME = 1_700_000_000.0
RESOLVER = "192.168.1.1"
ALPHABET = string.ascii_lowercase + string.digits


def _random_label(length: int, rng: random.Random) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(length))


def _packet_id(rng: random.Random) -> int:
    return rng.randint(0, 0xFFFF)


def _query(
    timestamp: float,
    src: str,
    qname: str,
    *,
    qtype: str = "A",
    rng: random.Random,
) -> object:
    packet = (
        IP(src=src, dst=RESOLVER)
        / UDP(sport=53000, dport=53)
        / DNS(id=_packet_id(rng), qr=0, qd=DNSQR(qname=qname, qtype=qtype))
    )
    packet.time = timestamp  # type: ignore[attr-defined]
    return packet


def _response(
    timestamp: float,
    dst: str,
    qname: str,
    *,
    qtype: str = "A",
    rcode: int = 0,
    rdata: str | bytes = "93.184.216.34",
    rng: random.Random,
) -> object:
    answer = None
    if rcode == 0:
        answer = DNSRR(rrname=qname, type=qtype, ttl=60, rdata=rdata)
    packet = (
        IP(src=RESOLVER, dst=dst)
        / UDP(sport=53, dport=53000)
        / DNS(
            id=_packet_id(rng),
            qr=1,
            qd=DNSQR(qname=qname, qtype=qtype),
            an=answer,
            ancount=1 if answer is not None else 0,
            rcode=rcode,
        )
    )
    packet.time = timestamp  # type: ignore[attr-defined]
    return packet


def _exchange(
    timestamp: float,
    client: str,
    qname: str,
    *,
    qtype: str = "A",
    rcode: int = 0,
    rdata: str | bytes = "93.184.216.34",
    rng: random.Random,
) -> list[object]:
    return [
        _query(timestamp, client, qname, qtype=qtype, rng=rng),
        _response(
            timestamp + 0.02,
            client,
            qname,
            qtype=qtype,
            rcode=rcode,
            rdata=rdata,
            rng=rng,
        ),
    ]


def build_packets(seed: int = 7) -> list[object]:
    """Build the synthetic packet list."""
    rng = random.Random(seed)
    packets: list[object] = []

    # 1. Normal browsing traffic.
    normal_names = [
        "example.com",
        "www.wikipedia.org",
        "github.com",
        "docs.python.org",
        "mail.google.com",
        "cdn.jsdelivr.net",
    ]
    for index, name in enumerate(normal_names):
        packets.extend(
            _exchange(
                BASE_TIME + index * 4.0,
                "192.168.1.10",
                name,
                rng=rng,
            )
        )

    # 2. DGA-like lookups that fail with NXDOMAIN.
    for index in range(12):
        qname = f"{_random_label(16, rng)}.com"
        packets.extend(
            _exchange(
                BASE_TIME + 30.0 + index * 8.0,
                "192.168.1.10",
                qname,
                rcode=3,
                rng=rng,
            )
        )

    # 3. Encoded TXT queries that resemble DNS tunneling.
    for index in range(10):
        chunk = _random_label(52, rng)
        qname = f"{chunk}.chunk{index}.exfil.example.net"
        packets.extend(
            _exchange(
                BASE_TIME + 200.0 + index * 2.0,
                "192.168.1.11",
                qname,
                qtype="TXT",
                rdata=b"ack",
                rng=rng,
            )
        )

    # 4. Periodic beaconing on a fixed schedule.
    for index in range(12):
        packets.extend(
            _exchange(
                BASE_TIME + 400.0 + index * 60.0,
                "192.168.1.12",
                "update.beacon.example.org",
                rdata="203.0.113.5",
                rng=rng,
            )
        )

    # 5. A second NXDOMAIN burst from a different host.
    for index in range(30):
        qname = f"{_random_label(10, rng)}.com"
        packets.extend(
            _exchange(
                BASE_TIME + 1200.0 + index * 3.0,
                "192.168.1.13",
                qname,
                rcode=3,
                rng=rng,
            )
        )

    packets.sort(key=lambda packet: packet.time)  # type: ignore[attr-defined]
    return packets


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("samples/demo.pcap"),
        help="output capture file (default: samples/demo.pcap)",
    )
    parser.add_argument("--seed", type=int, default=7, help="random seed")
    args = parser.parse_args()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    packets = build_packets(seed=args.seed)
    wrpcap(str(args.output), packets)
    print(f"wrote {len(packets)} packets to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
