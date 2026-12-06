"""Tests for the measurement layer: corpus, signals, stress set, audit."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

import pytest

from dns_detector_audit.audit import (
    BENIGN,
    DGA,
    TUNNEL,
    CorpusError,
    TunnelingScorer,
    build_stress_set,
    compare_report,
    entropy_fires,
    features,
    load_corpus,
    run_audit,
)
from dns_detector_audit.audit.signals import make_event
from dns_detector_audit.detectors import (
    EntropyDetector,
    TunnelingDetector,
)

TUNNEL_NAME = (
    "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6"
    ".chunk1.chunk2.chunk3.exfil.example.net"
)


def test_corpus_reads_gzip_csv(tmp_path: Path) -> None:
    path = tmp_path / "names.csv.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write("1,Alpha.Example.\n2,beta.example\n")

    corpus = load_corpus(path)

    assert corpus.names == ("alpha.example", "beta.example")
    assert corpus.rows == 2
    assert corpus.duplicates == 0
    assert corpus.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()


def test_corpus_applies_stride_and_deduplicates(tmp_path: Path) -> None:
    path = tmp_path / "names.txt"
    path.write_text(
        "a.example\nb.example\na.example\n# comment\nc.example\n\n",
        encoding="utf-8",
    )

    corpus = load_corpus(path, stride=2)

    assert corpus.names == ("a.example", "c.example")
    assert corpus.rows == 3
    assert corpus.duplicates == 1


def test_corpus_rejects_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "empty.txt"
    path.write_text("# only a comment\n", encoding="utf-8")

    with pytest.raises(CorpusError):
        load_corpus(path)


def test_corpus_rejects_bad_stride(tmp_path: Path) -> None:
    path = tmp_path / "names.txt"
    path.write_text("a.example\n", encoding="utf-8")

    with pytest.raises(CorpusError):
        load_corpus(path, stride=0)


def test_entropy_helpers_match_detector() -> None:
    names = (
        "a1b2c3d4e5f6g7h8.com",
        "abcdefghijklmnopqrstuvwxyz.com",
        "www.example.com",
        "j8ht9lgmxg9edn58.org",
    )
    for threshold in (3.4, 3.6, 4.0, 4.2):
        detector = EntropyDetector(cooldown=0, entropy_threshold=threshold)
        for index, name in enumerate(names):
            event = make_event(index, name)
            expected = bool(detector.observe(event))
            actual = entropy_fires(features(name), threshold)
            assert actual is expected, (name, threshold)


def test_tunneling_scorer_matches_detector() -> None:
    scorer = TunnelingScorer()
    detector = TunnelingDetector(cooldown=0, min_score=0.0)
    for index, (name, qtype) in enumerate(
        (
            (TUNNEL_NAME, "TXT"),
            ("www.example.com", "A"),
            ("api.service.example.com", "A"),
            ("x" * 60 + ".example.com", "A"),
        )
    ):
        event = make_event(index, name, qtype)
        assert scorer.score(name, qtype) == detector.score(event)


def test_tunneling_min_score_controls_emission() -> None:
    scorer = TunnelingScorer()
    score = scorer.score(TUNNEL_NAME, "TXT")
    assert score >= 50

    firing = TunnelingDetector(cooldown=0, min_score=score)
    silent = TunnelingDetector(cooldown=0, min_score=score + 1)

    assert firing.observe(make_event(0, TUNNEL_NAME, "TXT"))
    assert silent.observe(make_event(0, TUNNEL_NAME, "TXT")) == []


def test_tunneling_min_score_is_validated() -> None:
    with pytest.raises(ValueError):
        TunnelingDetector(min_score=131)


def test_stress_set_is_deterministic() -> None:
    first = build_stress_set(per_class=40)
    second = build_stress_set(per_class=40)
    other = build_stress_set(per_class=40, seed=7)

    assert first == second
    assert first != other


def test_stress_set_shape_and_labels() -> None:
    samples = build_stress_set(per_class=25)

    assert len(samples) == 75
    assert [sample.label for sample in samples] == [BENIGN] * 25 + [DGA] * 25 + [
        TUNNEL
    ] * 25
    assert {sample.label for sample in samples} == {BENIGN, DGA, TUNNEL}
    assert {sample.qtype for sample in samples if sample.label == TUNNEL} == {
        "A",
        "TXT",
    }
    for sample in samples:
        assert len(sample.name) <= 253
        assert all(len(label) <= 63 for label in sample.name.split("."))


def test_run_audit_matches_direct_detector_counts(tmp_path: Path) -> None:
    names = (
        "www.example.com",
        "a1b2c3d4e5f6g7h8.com",
        "j8ht9lgmxg9edn58.org",
        "mail.example.net",
        "x" * 60 + ".example.com",
        TUNNEL_NAME,
        "cdn.example.com",
        "short.io",
    )
    path = tmp_path / "corpus.txt"
    path.write_text("\n".join(names) + "\n", encoding="utf-8")
    corpus = load_corpus(path)

    report = run_audit(corpus, budget_per_100k=1000, stress_per_class=20)

    entropy = EntropyDetector(cooldown=0)
    tunneling = TunnelingDetector(cooldown=0)
    direct_entropy = direct_tunneling = 0
    for index, name in enumerate(corpus.names):
        event = make_event(index, name)
        direct_entropy += int(bool(entropy.observe(event)))
        direct_tunneling += int(bool(tunneling.observe(event)))

    assert report.names == len(names)
    assert report.entropy.shipped_alerts == direct_entropy
    assert report.tunneling.shipped_alerts == direct_tunneling
    assert report.union_shipped_alerts <= direct_entropy + direct_tunneling
    assert report.combined_budget >= report.detector_budget * 2
    if report.entropy.budget_met:
        assert report.entropy.calibrated_alerts <= report.detector_budget
    if report.tunneling.budget_met:
        assert report.tunneling.calibrated_alerts <= report.detector_budget
    assert report.union_calibrated_alerts <= report.combined_budget
    assert len(report.stress) == 3
    assert all(item.total == 20 for item in report.stress)
    json.dumps(report.to_dict())


def test_compare_report_round_trip(tmp_path: Path) -> None:
    corpus_path = tmp_path / "corpus.txt"
    corpus_path.write_text(
        "www.example.com\na1b2c3d4e5f6g7h8.com\n" + TUNNEL_NAME + "\n",
        encoding="utf-8",
    )
    report = run_audit(load_corpus(corpus_path), stress_per_class=20)
    benchmark = tmp_path / "benchmark.json"
    benchmark.write_text(json.dumps(report.to_dict()), encoding="utf-8")

    assert compare_report(report, benchmark) == []

    document = report.to_dict()
    document["entropy"]["shipped"]["alerts"] += 1
    benchmark.write_text(json.dumps(document), encoding="utf-8")

    assert compare_report(report, benchmark)
