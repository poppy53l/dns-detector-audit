"""Run the detector audit and assemble a reproducible report.

The audit answers three questions with numbers rather than adjectives:

1. How often do the two name heuristics fire on real query names?
2. What threshold keeps each detector inside a fixed alert budget?
3. What does that recalibration cost on a labelled stress set?
"""

from __future__ import annotations

import json
import math
from bisect import bisect_left
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .corpus import Corpus
from .signals import (
    SHIPPED_ENTROPY,
    SHIPPED_ENTROPY_THRESHOLD,
    SHIPPED_TUNNELING_SCORE,
    TunnelingScorer,
    entropy_gate,
    features,
)
from .stress import LABELS, StressSample, build_stress_set

DEFAULT_BUDGET_PER_100K = 1000
DEFAULT_STRESS_PER_CLASS = 1000

#: Budgets used in the published calibration curve, in alerts per 100,000 names.
OPERATING_BUDGETS = (100, 250, 500, 1000, 2000, 5000)

_ENTROPY_SWEEP = tuple(round(2.5 + 0.05 * step, 2) for step in range(71))
_ENTROPY_CALIBRATION = tuple(round(2.5 + 0.01 * step, 2) for step in range(351))
_TUNNELING_SWEEP = tuple(float(value) for value in range(20, 112))


@dataclass(frozen=True, slots=True)
class SweepPoint:
    """Alert count for one candidate threshold."""

    threshold: float
    alerts: int


@dataclass(frozen=True, slots=True)
class DetectorAudit:
    """Measured behavior of one detector, before and after calibration."""

    detector: str
    parameter: str
    shipped_threshold: float
    shipped_alerts: int
    shipped_rate_per_100k: float
    shipped_one_in: float | None
    calibrated_threshold: float
    calibrated_alerts: int
    calibrated_rate_per_100k: float
    calibrated_one_in: float | None
    detector_budget: int
    budget_met: bool
    sweep: tuple[SweepPoint, ...]

    def to_dict(self, *, include_sweep: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = {
            "detector": self.detector,
            "parameter": self.parameter,
            "shipped": {
                "threshold": _round(self.shipped_threshold),
                "alerts": self.shipped_alerts,
                "rate_per_100k": _round(self.shipped_rate_per_100k),
                "one_in": _round(self.shipped_one_in),
            },
            "calibrated": {
                "threshold": _round(self.calibrated_threshold),
                "alerts": self.calibrated_alerts,
                "rate_per_100k": _round(self.calibrated_rate_per_100k),
                "one_in": _round(self.calibrated_one_in),
            },
            "budget": {
                "alerts": self.detector_budget,
                "met": self.budget_met,
            },
        }
        if include_sweep:
            data["sweep"] = [
                {"threshold": _round(point.threshold), "alerts": point.alerts}
                for point in self.sweep
            ]
        return data


@dataclass(frozen=True, slots=True)
class FeatureSummary:
    """Structural statistics for the audited corpus."""

    names: int
    long_qname: int
    long_label: int
    many_labels: int
    entropy_candidates: int
    max_qname_length: int
    max_label_length: int
    mean_qname_length: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "names": self.names,
            "long_qname_ge_100": self.long_qname,
            "long_label_ge_50": self.long_label,
            "many_labels_gt_5": self.many_labels,
            "entropy_candidates": self.entropy_candidates,
            "max_qname_length": self.max_qname_length,
            "max_label_length": self.max_label_length,
            "mean_qname_length": _round(self.mean_qname_length),
        }


@dataclass(frozen=True, slots=True)
class ClassDetection:
    """Detection counts on one stress-set class."""

    label: str
    total: int
    entropy_shipped: int
    entropy_calibrated: int
    tunneling_shipped: int
    tunneling_calibrated: int
    either_shipped: int
    either_calibrated: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "total": self.total,
            "entropy": {
                "shipped": self.entropy_shipped,
                "calibrated": self.entropy_calibrated,
            },
            "tunneling": {
                "shipped": self.tunneling_shipped,
                "calibrated": self.tunneling_calibrated,
            },
            "either": {
                "shipped": self.either_shipped,
                "calibrated": self.either_calibrated,
            },
        }


@dataclass(frozen=True, slots=True)
class OperatingPoint:
    """Thresholds and alert volume for one combined budget."""

    budget_per_100k: int
    entropy_threshold: float
    entropy_alerts: int
    tunneling_min_score: float
    tunneling_alerts: int
    union_alerts: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "budget_per_100k": self.budget_per_100k,
            "entropy": {
                "threshold": _round(self.entropy_threshold),
                "alerts": self.entropy_alerts,
            },
            "tunneling": {
                "min_score": _round(self.tunneling_min_score),
                "alerts": self.tunneling_alerts,
            },
            "union_alerts": self.union_alerts,
        }


@dataclass(frozen=True, slots=True)
class AuditReport:
    """Complete, JSON-serializable result of one audit run."""

    corpus_path: str
    corpus_sha256: str
    corpus_rows: int
    corpus_duplicates: int
    names: int
    budget_per_100k: int
    combined_budget: int
    detector_budget: int
    entropy: DetectorAudit
    tunneling: DetectorAudit
    union_shipped_alerts: int
    union_calibrated_alerts: int
    union_shipped_rate_per_100k: float
    union_calibrated_rate_per_100k: float
    features: FeatureSummary
    stress_per_class: int
    stress_seed: int
    stress: tuple[ClassDetection, ...]
    operating_points: tuple[OperatingPoint, ...]

    def to_dict(self, *, include_sweep: bool = True) -> dict[str, Any]:
        return {
            "corpus": {
                "path": self.corpus_path,
                "sha256": self.corpus_sha256,
                "rows": self.corpus_rows,
                "duplicates": self.corpus_duplicates,
                "names": self.names,
            },
            "budget": {
                "per_100k": self.budget_per_100k,
                "combined": self.combined_budget,
                "per_detector": self.detector_budget,
            },
            "entropy": self.entropy.to_dict(include_sweep=include_sweep),
            "tunneling": self.tunneling.to_dict(include_sweep=include_sweep),
            "union": {
                "shipped": {
                    "alerts": self.union_shipped_alerts,
                    "rate_per_100k": _round(self.union_shipped_rate_per_100k),
                },
                "calibrated": {
                    "alerts": self.union_calibrated_alerts,
                    "rate_per_100k": _round(self.union_calibrated_rate_per_100k),
                },
            },
            "features": self.features.to_dict(),
            "stress": {
                "per_class": self.stress_per_class,
                "seed": self.stress_seed,
                "classes": [item.to_dict() for item in self.stress],
            },
            "operating_points": [point.to_dict() for point in self.operating_points],
        }


@dataclass(frozen=True, slots=True)
class _Row:
    leading_length: int
    leading_entropy: float
    has_digit: bool
    tunnel_score: float

    def entropy_fires(self, threshold: float) -> bool:
        if self.leading_length < SHIPPED_ENTROPY.min_label_length:
            return False
        if SHIPPED_ENTROPY.require_digit and not self.has_digit:
            return False
        return self.leading_entropy >= threshold


def run_audit(
    corpus: Corpus,
    *,
    budget_per_100k: int = DEFAULT_BUDGET_PER_100K,
    stress_per_class: int = DEFAULT_STRESS_PER_CLASS,
    seed: int = 20261206,
) -> AuditReport:
    """Audit the two name detectors against ``corpus``.

    Args:
        corpus: Loaded query-name corpus.
        budget_per_100k: Combined alert budget per 100,000 names. It is split
            equally between the two detectors, so their union cannot exceed it.
        stress_per_class: Samples per class in the labelled stress set.
        seed: Stress-set seed.

    Raises:
        ValueError: ``budget_per_100k`` is negative.
    """
    if budget_per_100k < 0:
        raise ValueError("budget_per_100k must be non-negative")

    scorer = TunnelingScorer()
    rows, entropy_candidates, summary = _scan(corpus, scorer)

    entropy_candidates.sort()
    tunnel_scores = sorted(row.tunnel_score for row in rows)

    combined_budget = int(round(budget_per_100k * corpus.size / 100_000))
    detector_budget = combined_budget // 2

    entropy_threshold, entropy_alerts, entropy_met = _calibrate(
        entropy_candidates, _ENTROPY_CALIBRATION, detector_budget
    )
    tunneling_score, tunneling_alerts, tunneling_met = _calibrate(
        tunnel_scores, _TUNNELING_SWEEP, detector_budget
    )

    shipped_entropy = _alerts_at(entropy_candidates, SHIPPED_ENTROPY_THRESHOLD)
    shipped_tunneling = _alerts_at(tunnel_scores, SHIPPED_TUNNELING_SCORE)

    union_shipped = sum(
        1
        for row in rows
        if row.entropy_fires(SHIPPED_ENTROPY_THRESHOLD)
        or row.tunnel_score >= SHIPPED_TUNNELING_SCORE
    )
    union_calibrated = sum(
        1
        for row in rows
        if row.entropy_fires(entropy_threshold) or row.tunnel_score >= tunneling_score
    )

    stress = _stress_detections(
        build_stress_set(per_class=stress_per_class, seed=seed),
        entropy_threshold,
        tunneling_score,
        scorer,
    )

    operating_points = tuple(
        _operating_point(
            rows,
            entropy_candidates,
            tunnel_scores,
            budget,
            corpus.size,
        )
        for budget in OPERATING_BUDGETS
    )

    return AuditReport(
        corpus_path=corpus.path.as_posix(),
        corpus_sha256=corpus.sha256,
        corpus_rows=corpus.rows,
        corpus_duplicates=corpus.duplicates,
        names=corpus.size,
        budget_per_100k=budget_per_100k,
        combined_budget=combined_budget,
        detector_budget=detector_budget,
        entropy=_detector_audit(
            "entropy",
            "entropy_threshold",
            SHIPPED_ENTROPY_THRESHOLD,
            shipped_entropy,
            entropy_threshold,
            entropy_alerts,
            entropy_met,
            detector_budget,
            entropy_candidates,
            corpus.size,
            _ENTROPY_SWEEP,
        ),
        tunneling=_detector_audit(
            "tunneling",
            "min_score",
            SHIPPED_TUNNELING_SCORE,
            shipped_tunneling,
            tunneling_score,
            tunneling_alerts,
            tunneling_met,
            detector_budget,
            tunnel_scores,
            corpus.size,
            _TUNNELING_SWEEP,
        ),
        union_shipped_alerts=union_shipped,
        union_calibrated_alerts=union_calibrated,
        union_shipped_rate_per_100k=_rate(union_shipped, corpus.size),
        union_calibrated_rate_per_100k=_rate(union_calibrated, corpus.size),
        features=summary,
        stress_per_class=stress_per_class,
        stress_seed=seed,
        stress=stress,
        operating_points=operating_points,
    )


def _scan(
    corpus: Corpus,
    scorer: TunnelingScorer,
) -> tuple[tuple[_Row, ...], list[float], FeatureSummary]:
    rows: list[_Row] = []
    entropy_candidates: list[float] = []
    long_qname = long_label = many_labels = 0
    max_qname = max_label = 0
    total_length = 0

    for index, name in enumerate(corpus.names):
        feature = features(name)
        score = scorer.score(name, "A", index)
        rows.append(
            _Row(
                leading_length=feature.leading_length,
                leading_entropy=feature.leading_entropy,
                has_digit=feature.has_digit,
                tunnel_score=score,
            )
        )
        if entropy_gate(feature):
            entropy_candidates.append(feature.leading_entropy)

        if feature.qname_length >= 100:
            long_qname += 1
        if feature.longest_label >= 50:
            long_label += 1
        if feature.label_count > 5:
            many_labels += 1
        max_qname = max(max_qname, feature.qname_length)
        max_label = max(max_label, feature.longest_label)
        total_length += feature.qname_length

    return (
        tuple(rows),
        entropy_candidates,
        FeatureSummary(
            names=corpus.size,
            long_qname=long_qname,
            long_label=long_label,
            many_labels=many_labels,
            entropy_candidates=len(entropy_candidates),
            max_qname_length=max_qname,
            max_label_length=max_label,
            mean_qname_length=(total_length / corpus.size if corpus.size else 0.0),
        ),
    )


def _stress_detections(
    samples: tuple[StressSample, ...],
    entropy_threshold: float,
    tunneling_score: float,
    scorer: TunnelingScorer,
) -> tuple[ClassDetection, ...]:
    counters = {
        label: {
            "total": 0,
            "entropy_shipped": 0,
            "entropy_calibrated": 0,
            "tunneling_shipped": 0,
            "tunneling_calibrated": 0,
            "either_shipped": 0,
            "either_calibrated": 0,
        }
        for label in LABELS
    }

    for index, sample in enumerate(samples):
        feature = features(sample.name, sample.qtype)
        score = scorer.score(sample.name, sample.qtype, index)
        gate = entropy_gate(feature)
        entropy_shipped = gate and feature.leading_entropy >= SHIPPED_ENTROPY_THRESHOLD
        entropy_calibrated = gate and feature.leading_entropy >= entropy_threshold
        tunneling_shipped = score >= SHIPPED_TUNNELING_SCORE
        tunneling_calibrated = score >= tunneling_score

        bucket = counters[sample.label]
        bucket["total"] += 1
        bucket["entropy_shipped"] += int(entropy_shipped)
        bucket["entropy_calibrated"] += int(entropy_calibrated)
        bucket["tunneling_shipped"] += int(tunneling_shipped)
        bucket["tunneling_calibrated"] += int(tunneling_calibrated)
        bucket["either_shipped"] += int(entropy_shipped or tunneling_shipped)
        bucket["either_calibrated"] += int(entropy_calibrated or tunneling_calibrated)

    return tuple(
        ClassDetection(
            label=label,
            total=counters[label]["total"],
            entropy_shipped=counters[label]["entropy_shipped"],
            entropy_calibrated=counters[label]["entropy_calibrated"],
            tunneling_shipped=counters[label]["tunneling_shipped"],
            tunneling_calibrated=counters[label]["tunneling_calibrated"],
            either_shipped=counters[label]["either_shipped"],
            either_calibrated=counters[label]["either_calibrated"],
        )
        for label in LABELS
    )


def _operating_point(
    rows: tuple[_Row, ...],
    entropy_candidates: list[float],
    tunnel_scores: list[float],
    budget_per_100k: int,
    names: int,
) -> OperatingPoint:
    combined_budget = int(round(budget_per_100k * names / 100_000))
    detector_budget = combined_budget // 2
    entropy_threshold, entropy_alerts, _ = _calibrate(
        entropy_candidates, _ENTROPY_CALIBRATION, detector_budget
    )
    tunneling_score, tunneling_alerts, _ = _calibrate(
        tunnel_scores, _TUNNELING_SWEEP, detector_budget
    )
    union_alerts = sum(
        1
        for row in rows
        if row.entropy_fires(entropy_threshold) or row.tunnel_score >= tunneling_score
    )
    return OperatingPoint(
        budget_per_100k=budget_per_100k,
        entropy_threshold=entropy_threshold,
        entropy_alerts=entropy_alerts,
        tunneling_min_score=tunneling_score,
        tunneling_alerts=tunneling_alerts,
        union_alerts=union_alerts,
    )


def _detector_audit(
    detector: str,
    parameter: str,
    shipped_threshold: float,
    shipped_alerts: int,
    calibrated_threshold: float,
    calibrated_alerts: int,
    budget_met: bool,
    detector_budget: int,
    scores: list[float],
    names: int,
    sweep_thresholds: tuple[float, ...],
) -> DetectorAudit:
    return DetectorAudit(
        detector=detector,
        parameter=parameter,
        shipped_threshold=shipped_threshold,
        shipped_alerts=shipped_alerts,
        shipped_rate_per_100k=_rate(shipped_alerts, names),
        shipped_one_in=_one_in(shipped_alerts, names),
        calibrated_threshold=calibrated_threshold,
        calibrated_alerts=calibrated_alerts,
        calibrated_rate_per_100k=_rate(calibrated_alerts, names),
        calibrated_one_in=_one_in(calibrated_alerts, names),
        detector_budget=detector_budget,
        budget_met=budget_met,
        sweep=tuple(
            SweepPoint(threshold=threshold, alerts=_alerts_at(scores, threshold))
            for threshold in sweep_thresholds
        ),
    )


def _calibrate(
    scores: list[float],
    thresholds: tuple[float, ...],
    budget: int,
) -> tuple[float, int, bool]:
    """Return the lowest threshold that keeps alerts within ``budget``."""
    for threshold in thresholds:
        alerts = _alerts_at(scores, threshold)
        if alerts <= budget:
            return threshold, alerts, True
    if not thresholds:
        return 0.0, 0, True
    last = thresholds[-1]
    return last, _alerts_at(scores, last), False


def _alerts_at(scores: list[float], threshold: float) -> int:
    return len(scores) - bisect_left(scores, threshold)


def _rate(count: int, names: int) -> float:
    if names <= 0:
        return 0.0
    return count / names * 100_000


def _one_in(count: int, names: int) -> float | None:
    if count <= 0:
        return None
    return names / count


def _round(value: float | None) -> float | None:
    if value is None:
        return None
    return round(value, 4)


def compare_report(report: AuditReport, benchmark_path: str | Path) -> list[str]:
    """Compare ``report`` with a committed benchmark.

    The corpus path is excluded because it is machine-specific. Numeric
    comparisons allow a small absolute tolerance for cross-version float
    representation.
    """
    expected = json.loads(Path(benchmark_path).read_text(encoding="utf-8"))
    actual = report.to_dict()
    for document in (expected, actual):
        corpus = document.get("corpus")
        if isinstance(corpus, dict):
            corpus.pop("path", None)
    differences: list[str] = []
    _diff(expected, actual, "", differences)
    return differences


def _diff(expected: Any, actual: Any, path: str, out: list[str]) -> None:
    if len(out) >= 20:
        return
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in sorted(set(expected) | set(actual)):
            child = f"{path}.{key}" if path else key
            if key not in expected:
                out.append(f"{child}: unexpected key")
            elif key not in actual:
                out.append(f"{child}: missing key")
            else:
                _diff(expected[key], actual[key], child, out)
        return
    if isinstance(expected, list) and isinstance(actual, list):
        if len(expected) != len(actual):
            out.append(f"{path}: length {len(expected)} != {len(actual)}")
            return
        for index, (left, right) in enumerate(zip(expected, actual, strict=True)):
            _diff(left, right, f"{path}[{index}]", out)
        return
    if isinstance(expected, bool) or isinstance(actual, bool):
        if expected != actual:
            out.append(f"{path}: {expected!r} != {actual!r}")
        return
    if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
        if not math.isclose(expected, actual, rel_tol=0.0, abs_tol=1e-9):
            out.append(f"{path}: {expected!r} != {actual!r}")
        return
    if expected != actual:
        out.append(f"{path}: {expected!r} != {actual!r}")


__all__ = [
    "AuditReport",
    "ClassDetection",
    "DEFAULT_BUDGET_PER_100K",
    "DEFAULT_STRESS_PER_CLASS",
    "DetectorAudit",
    "FeatureSummary",
    "OPERATING_BUDGETS",
    "OperatingPoint",
    "SweepPoint",
    "compare_report",
    "run_audit",
]
