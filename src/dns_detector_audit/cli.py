"""Command-line interface for the DNS detector audit."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

from scapy.interfaces import get_if_list

from . import __version__
from .audit import (
    DEFAULT_BUDGET_PER_100K,
    DEFAULT_STRESS_PER_CLASS,
    CorpusError,
    compare_report,
    format_text,
    load_corpus,
    run_audit,
)
from .audit.stress import DEFAULT_SEED
from .capture import DEFAULT_BPF, events_from_live, events_from_pcap
from .config import AppConfig, load_config
from .detectors import (
    BeaconingDetector,
    EntropyDetector,
    NxDomainDetector,
    TunnelingDetector,
)
from .engine import DetectionEngine
from .models import Severity, severity_rank
from .reporting import JsonlWriter, format_alert, format_summary


def _build_engine(config: AppConfig) -> DetectionEngine:
    detectors = []
    if config.entropy.enabled:
        detectors.append(
            EntropyDetector(
                min_label_length=config.entropy.min_label_length,
                entropy_threshold=config.entropy.entropy_threshold,
                require_digit=config.entropy.require_digit,
                allowlist=config.entropy.allowlist,
                cooldown=config.entropy.cooldown,
            )
        )
    if config.tunneling.enabled:
        detectors.append(
            TunnelingDetector(
                max_qname_length=config.tunneling.max_qname_length,
                max_label_length=config.tunneling.max_label_length,
                max_labels=config.tunneling.max_labels,
                suspicious_qtypes=tuple(config.tunneling.suspicious_qtypes),
                min_score=config.tunneling.min_score,
                cooldown=config.tunneling.cooldown,
            )
        )
    if config.nxdomain.enabled:
        detectors.append(
            NxDomainDetector(
                window=config.nxdomain.window,
                min_queries=config.nxdomain.min_queries,
                ratio_threshold=config.nxdomain.ratio_threshold,
                cooldown=config.nxdomain.cooldown,
            )
        )
    if config.beaconing.enabled:
        detectors.append(
            BeaconingDetector(
                min_samples=config.beaconing.min_samples,
                max_cv=config.beaconing.max_cv,
                min_interval=config.beaconing.min_interval,
                max_interval=config.beaconing.max_interval,
                cooldown=config.beaconing.cooldown,
            )
        )
    return DetectionEngine(detectors)


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="path to a TOML configuration file",
    )
    parser.add_argument(
        "--json",
        type=Path,
        default=None,
        metavar="PATH",
        help="write alerts to a JSON Lines file",
    )
    parser.add_argument(
        "--min-severity",
        choices=[severity.value for severity in Severity],
        default=None,
        help="only display alerts at or above this severity",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dns-detector-audit",
        description=(
            "Audit the DNS name detectors against real query names, and "
            "detect suspicious behavior in captures or live traffic."
        ),
        epilog=(
            "Examples:\n"
            "  dns-detector-audit audit --check data/benchmark.json\n"
            "  dns-detector-audit analyze samples/demo.pcap\n"
            '  dns-detector-audit capture --iface "Wi-Fi" --duration 60\n'
            "  dns-detector-audit interfaces"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser(
        "analyze", help="analyze a .pcap or .pcapng capture file"
    )
    analyze.add_argument("pcap", type=Path, help="capture file to analyze")
    _add_common_options(analyze)

    capture = subparsers.add_parser(
        "capture", help="capture and analyze live DNS traffic"
    )
    capture.add_argument(
        "--iface", default=None, help="interface name (see 'interfaces')"
    )
    capture.add_argument(
        "--duration", type=float, default=60.0, help="seconds to capture"
    )
    capture.add_argument(
        "--count", type=int, default=None, help="stop after N DNS events"
    )
    capture.add_argument(
        "--bpf", default=None, help=f"BPF filter (default: {DEFAULT_BPF})"
    )
    _add_common_options(capture)

    subparsers.add_parser("interfaces", help="list capture interfaces")

    audit = subparsers.add_parser(
        "audit",
        help="measure the name heuristics against a corpus of real query names",
    )
    audit.add_argument(
        "--corpus",
        type=Path,
        default=Path("data/corpus/umbrella-top-1m-50k.csv.gz"),
        help="query-name corpus (CSV or one name per line, .gz supported)",
    )
    audit.add_argument("--limit", type=int, default=None, help="keep at most N names")
    audit.add_argument(
        "--stride", type=int, default=1, help="keep every N-th corpus row"
    )
    audit.add_argument(
        "--budget",
        type=int,
        default=DEFAULT_BUDGET_PER_100K,
        metavar="PER_100K",
        help=(
            "combined alert budget per 100,000 names, split across both "
            f"detectors (default: {DEFAULT_BUDGET_PER_100K})"
        ),
    )
    audit.add_argument(
        "--stress-per-class",
        type=int,
        default=DEFAULT_STRESS_PER_CLASS,
        help="samples per class in the labelled stress set",
    )
    audit.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"stress-set seed (default: {DEFAULT_SEED})",
    )
    audit.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="report format written to stdout",
    )
    audit.add_argument(
        "--check",
        type=Path,
        default=None,
        metavar="PATH",
        help="compare against a committed benchmark; exit 1 on drift",
    )
    return parser


def _run(
    args: argparse.Namespace,
    config: AppConfig,
) -> int:
    engine = _build_engine(config)
    minimum = args.min_severity or config.reporting.min_severity
    minimum_rank = severity_rank(minimum)

    started = time.monotonic()
    shown = 0
    severity_counts: Counter[str] = Counter()

    with JsonlWriter(args.json) as writer:
        for alert in _iter_alerts(args, config, engine):
            if alert.severity.rank < minimum_rank:
                continue
            print(format_alert(alert))
            print()
            writer.write(alert)
            shown += 1
            severity_counts[alert.severity.value] += 1

    elapsed = time.monotonic() - started
    print(
        format_summary(
            engine.stats,
            shown=shown,
            severity_counts=severity_counts,
            elapsed=elapsed,
        )
    )
    return 0


def _iter_alerts(
    args: argparse.Namespace,
    config: AppConfig,
    engine: DetectionEngine,
):
    if args.command == "analyze":
        source = events_from_pcap(args.pcap)
    else:
        source = events_from_live(
            interface=args.iface or config.capture.interface,
            bpf_filter=args.bpf or config.capture.bpf_filter,
            duration=args.duration,
            count=args.count,
        )

    for event in source:
        yield from engine.process(event)
    yield from engine.close()


def _run_audit(args: argparse.Namespace) -> int:
    try:
        corpus = load_corpus(args.corpus, limit=args.limit, stride=args.stride)
        report = run_audit(
            corpus,
            budget_per_100k=args.budget,
            stress_per_class=args.stress_per_class,
            seed=args.seed,
        )
    except (CorpusError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.check is not None:
        try:
            differences = compare_report(report, args.check)
        except (OSError, ValueError) as exc:
            print(f"error: cannot read benchmark: {exc}", file=sys.stderr)
            return 2
        if differences:
            print(f"benchmark drift against {args.check}:", file=sys.stderr)
            for item in differences:
                print(f"  {item}", file=sys.stderr)
            return 1
        print(f"benchmark ok: {args.check}")
        return 0

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(format_text(report))
    return 0


def _list_interfaces() -> list[str]:
    """Return capturable interfaces, using friendly Windows labels when possible."""
    devices = list(get_if_list())
    if sys.platform != "win32":
        return devices

    try:
        from scapy.arch.windows import get_windows_if_list
    except ImportError:  # pragma: no cover - non-Windows fallback
        return devices

    by_device: dict[str, dict[str, object]] = {}
    for entry in get_windows_if_list():
        guid = str(entry.get("guid", "")).strip("{}").lower()
        if not guid:
            continue
        for device in devices:
            if guid in device.lower():
                by_device[device] = entry

    lines: list[str] = []
    for device in devices:
        entry = by_device.get(device)
        if entry is None:
            lines.append(device)
            continue
        label = entry.get("name") or device
        description = entry.get("description") or ""
        lines.append(f"{label}  [{description}]  ({device})")
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "interfaces":
        for line in _list_interfaces():
            print(line)
        return 0

    if args.command == "audit":
        return _run_audit(args)

    try:
        config = load_config(args.config)
    except FileNotFoundError:
        print(f"error: configuration file not found: {args.config}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"error: invalid configuration: {exc}", file=sys.stderr)
        return 2

    try:
        return _run(args, config)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except PermissionError:
        print(
            "error: capture permission denied. On Windows, run the terminal as "
            "Administrator and make sure Npcap is installed.",
            file=sys.stderr,
        )
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
