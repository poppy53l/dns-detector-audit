"""Measurement layer for the DNS name detectors.

The package exposes the corpus loader, the deterministic stress set, and one
function that runs the whole audit. It contains no capture code, so the audit
is reproducible offline and safe to run in CI.
"""

from __future__ import annotations

from .corpus import Corpus, CorpusError, load_corpus
from .report import format_text
from .run import (
    DEFAULT_BUDGET_PER_100K,
    DEFAULT_STRESS_PER_CLASS,
    AuditReport,
    ClassDetection,
    DetectorAudit,
    FeatureSummary,
    OperatingPoint,
    SweepPoint,
    compare_report,
    run_audit,
)
from .signals import (
    SHIPPED_ENTROPY_THRESHOLD,
    SHIPPED_TUNNELING_SCORE,
    EntropyGate,
    NameFeatures,
    TunnelingGate,
    TunnelingScorer,
    entropy_fires,
    entropy_gate,
    entropy_score,
    features,
)
from .stress import (
    BENIGN,
    DGA,
    LABELS,
    TUNNEL,
    StressSample,
    build_stress_set,
)

__all__ = [
    "AuditReport",
    "BENIGN",
    "ClassDetection",
    "Corpus",
    "CorpusError",
    "DEFAULT_BUDGET_PER_100K",
    "DEFAULT_STRESS_PER_CLASS",
    "DGA",
    "DetectorAudit",
    "EntropyGate",
    "FeatureSummary",
    "LABELS",
    "NameFeatures",
    "OperatingPoint",
    "SHIPPED_ENTROPY_THRESHOLD",
    "SHIPPED_TUNNELING_SCORE",
    "StressSample",
    "SweepPoint",
    "TUNNEL",
    "TunnelingGate",
    "TunnelingScorer",
    "build_stress_set",
    "compare_report",
    "entropy_fires",
    "entropy_gate",
    "entropy_score",
    "features",
    "format_text",
    "load_corpus",
    "run_audit",
]
