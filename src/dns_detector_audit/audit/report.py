"""Human-readable rendering of an :class:`~.run.AuditReport`."""

from __future__ import annotations

from .run import AuditReport, ClassDetection, DetectorAudit

_BAR = "=" * 78


def format_text(report: AuditReport) -> str:
    """Render the report as a fixed-width text summary."""
    lines: list[str] = [
        "DNS detector audit",
        _BAR,
        f"corpus      {report.corpus_path}",
        f"sha256      {report.corpus_sha256}",
        (
            f"names       {report.names:,} "
            f"({report.corpus_rows:,} rows, {report.corpus_duplicates:,} duplicates)"
        ),
        (
            f"budget      {report.budget_per_100k:,} alerts per 100,000 names "
            f"= {report.combined_budget:,} here, "
            f"{report.detector_budget:,} per detector"
        ),
        "",
        "Real query names",
        _detector_lines("entropy", report.entropy, report.names),
        _detector_lines("tunneling", report.tunneling, report.names),
        (
            f"  {'union':<10}  {report.union_shipped_alerts:,} alerts shipped "
            f"({_percent(report.union_shipped_alerts, report.names)})"
        ),
        (
            f"  {'':<10}  {report.union_calibrated_alerts:,} alerts calibrated "
            f"({_percent(report.union_calibrated_alerts, report.names)})"
        ),
        "",
        "Name structure",
        _structure_line("query name >= 100 chars", report.features.long_qname, report),
        _structure_line("longest label >= 50", report.features.long_label, report),
        _structure_line("more than 5 labels", report.features.many_labels, report),
        _structure_line(
            "entropy candidates (>=12, digit)",
            report.features.entropy_candidates,
            report,
        ),
        (
            f"  longest name / label  {report.features.max_qname_length} / "
            f"{report.features.max_label_length} characters"
        ),
        (f"  mean name length      {report.features.mean_qname_length:.1f} characters"),
        "",
        "Calibration curve (alerts per 100,000 names)",
        (
            f"  {'budget':>7}  {'entropy t':>9}  {'entropy':>8}  "
            f"{'tunnel s':>8}  {'tunnel':>8}  {'union':>8}"
        ),
    ]

    for point in report.operating_points:
        lines.append(
            f"  {point.budget_per_100k:>7,}  {point.entropy_threshold:>9.2f}  "
            f"{point.entropy_alerts:>8,}  {point.tunneling_min_score:>8.0f}  "
            f"{point.tunneling_alerts:>8,}  {point.union_alerts:>8,}"
        )

    lines.extend(
        [
            "",
            (
                f"Labelled stress set ({report.stress_per_class:,} names per class, "
                f"seed {report.stress_seed})"
            ),
            "  counts are shipped -> calibrated",
            (f"  {'class':<8}  {'entropy':>16}  {'tunneling':>16}  {'either':>16}"),
        ]
    )
    for item in report.stress:
        lines.append(_stress_line(item))

    lines.extend(
        [
            "",
            (
                "The stress set is generated, not captured: it measures the cost "
                "of calibration under stated assumptions, not real-world accuracy."
            ),
        ]
    )
    return "\n".join(lines)


def _detector_lines(name: str, audit: DetectorAudit, names: int) -> str:
    shipped = _count_text(audit.shipped_alerts, names, audit.shipped_one_in)
    calibrated = _count_text(audit.calibrated_alerts, names, audit.calibrated_one_in)
    return (
        f"  {name:<10}  shipped    {audit.parameter} "
        f"{_threshold(audit.parameter, audit.shipped_threshold):<5}  {shipped}\n"
        f"  {'':<10}  calibrated {audit.parameter} "
        f"{_threshold(audit.parameter, audit.calibrated_threshold):<5}  {calibrated}"
    )


def _count_text(count: int, names: int, one_in: float | None) -> str:
    text = f"{count:,} alerts ({_percent(count, names)}"
    if one_in is not None:
        text += f", 1 in {one_in:,.0f}"
    return text + ")"


def _threshold(parameter: str, value: float) -> str:
    if parameter == "entropy_threshold":
        return f"{value:.2f}"
    return f"{value:.0f}"


def _structure_line(label: str, count: int, report: AuditReport) -> str:
    return f"  {label:<34} {count:,} ({_percent(count, report.names)})"


def _stress_line(item: ClassDetection) -> str:
    return (
        f"  {item.label:<8}  "
        f"{_pair(item.entropy_shipped, item.entropy_calibrated, item.total):>16}  "
        f"{_pair(item.tunneling_shipped, item.tunneling_calibrated, item.total):>16}  "
        f"{_pair(item.either_shipped, item.either_calibrated, item.total):>16}"
    )


def _pair(shipped: int, calibrated: int, total: int) -> str:
    del total
    return f"{shipped:,} -> {calibrated:,}"


def _percent(count: int, total: int) -> str:
    if total <= 0:
        return "0.00%"
    return f"{count / total * 100:.2f}%"


__all__ = ["format_text"]
