"""Typed configuration loading (TOML)."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .capture import DEFAULT_BPF


@dataclass(slots=True)
class CaptureConfig:
    interface: str | None = None
    bpf_filter: str = DEFAULT_BPF


@dataclass(slots=True)
class EntropyConfig:
    enabled: bool = True
    min_label_length: int = 12
    entropy_threshold: float = 3.6
    require_digit: bool = True
    cooldown: float = 600.0
    allowlist: list[str] = field(default_factory=list)


@dataclass(slots=True)
class TunnelingConfig:
    enabled: bool = True
    max_qname_length: int = 100
    max_label_length: int = 50
    max_labels: int = 5
    suspicious_qtypes: list[str] = field(
        default_factory=lambda: ["TXT", "NULL", "ANY", "AXFR", "IXFR"]
    )
    min_score: float = 50.0
    cooldown: float = 600.0


@dataclass(slots=True)
class NxDomainConfig:
    enabled: bool = True
    window: float = 300.0
    min_queries: int = 20
    ratio_threshold: float = 0.6
    cooldown: float = 600.0


@dataclass(slots=True)
class BeaconingConfig:
    enabled: bool = True
    min_samples: int = 8
    max_cv: float = 0.15
    min_interval: float = 5.0
    max_interval: float = 3600.0
    cooldown: float = 900.0


@dataclass(slots=True)
class ReportingConfig:
    min_severity: str = "low"


@dataclass(slots=True)
class AppConfig:
    capture: CaptureConfig = field(default_factory=CaptureConfig)
    entropy: EntropyConfig = field(default_factory=EntropyConfig)
    tunneling: TunnelingConfig = field(default_factory=TunnelingConfig)
    nxdomain: NxDomainConfig = field(default_factory=NxDomainConfig)
    beaconing: BeaconingConfig = field(default_factory=BeaconingConfig)
    reporting: ReportingConfig = field(default_factory=ReportingConfig)


def _section(data: dict[str, Any], name: str) -> dict[str, Any]:
    value = data.get(name, {})
    if not isinstance(value, dict):
        raise ValueError(f"configuration section '{name}' must be a table")
    return value


def _entropy(data: dict[str, Any]) -> EntropyConfig:
    return EntropyConfig(
        enabled=bool(data.get("enabled", True)),
        min_label_length=int(data.get("min_label_length", 12)),
        entropy_threshold=float(data.get("entropy_threshold", 3.6)),
        require_digit=bool(data.get("require_digit", True)),
        cooldown=float(data.get("cooldown", 600.0)),
        allowlist=[str(item) for item in data.get("allowlist", [])],
    )


def _tunneling(data: dict[str, Any]) -> TunnelingConfig:
    return TunnelingConfig(
        enabled=bool(data.get("enabled", True)),
        max_qname_length=int(data.get("max_qname_length", 100)),
        max_label_length=int(data.get("max_label_length", 50)),
        max_labels=int(data.get("max_labels", 5)),
        suspicious_qtypes=[
            str(item).upper()
            for item in data.get(
                "suspicious_qtypes", ["TXT", "NULL", "ANY", "AXFR", "IXFR"]
            )
        ],
        min_score=float(data.get("min_score", 50.0)),
        cooldown=float(data.get("cooldown", 600.0)),
    )


def _nxdomain(data: dict[str, Any]) -> NxDomainConfig:
    return NxDomainConfig(
        enabled=bool(data.get("enabled", True)),
        window=float(data.get("window", 300.0)),
        min_queries=int(data.get("min_queries", 20)),
        ratio_threshold=float(data.get("ratio_threshold", 0.6)),
        cooldown=float(data.get("cooldown", 600.0)),
    )


def _beaconing(data: dict[str, Any]) -> BeaconingConfig:
    return BeaconingConfig(
        enabled=bool(data.get("enabled", True)),
        min_samples=int(data.get("min_samples", 8)),
        max_cv=float(data.get("max_cv", 0.15)),
        min_interval=float(data.get("min_interval", 5.0)),
        max_interval=float(data.get("max_interval", 3600.0)),
        cooldown=float(data.get("cooldown", 900.0)),
    )


def load_config(path: str | Path | None = None) -> AppConfig:
    """Load configuration from a TOML file, falling back to defaults.

    Missing sections and keys keep their documented defaults, so an empty
    file is valid.
    """
    if path is None:
        return AppConfig()

    config_path = Path(path)
    data = tomllib.loads(config_path.read_text(encoding="utf-8"))

    capture = _section(data, "capture")
    detectors = _section(data, "detectors")
    reporting = _section(data, "reporting")

    return AppConfig(
        capture=CaptureConfig(
            interface=capture.get("interface"),
            bpf_filter=str(capture.get("bpf_filter", DEFAULT_BPF)),
        ),
        entropy=_entropy(_section(detectors, "entropy")),
        tunneling=_tunneling(_section(detectors, "tunneling")),
        nxdomain=_nxdomain(_section(detectors, "nxdomain")),
        beaconing=_beaconing(_section(detectors, "beaconing")),
        reporting=ReportingConfig(
            min_severity=str(reporting.get("min_severity", "low")).lower()
        ),
    )
