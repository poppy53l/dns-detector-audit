"""Corpus loading and reproducibility metadata.

The audit works on a plain list of query names: one name per line, or CSV
rows whose second field is the name (the shape of the Cisco Umbrella
top-1M export). Loading is deterministic so two runs over the same file
always produce the same report.
"""

from __future__ import annotations

import gzip
import hashlib
from dataclasses import dataclass
from pathlib import Path


class CorpusError(ValueError):
    """A corpus file is missing, unreadable, or empty."""


@dataclass(frozen=True, slots=True)
class Corpus:
    """A loaded corpus of query names with provenance."""

    path: Path
    #: SHA-256 of the file bytes as committed (the gzip container, if any).
    sha256: str
    names: tuple[str, ...]
    rows: int
    duplicates: int

    @property
    def size(self) -> int:
        return len(self.names)


def load_corpus(
    path: str | Path,
    *,
    limit: int | None = None,
    stride: int = 1,
) -> Corpus:
    """Load query names from a text or CSV file, optionally sampled.

    Args:
        path: Plain text (one name per line) or CSV with a numeric first
            column. ``.gz`` files are read transparently.
        limit: Keep at most this many names after sampling.
        stride: Keep every ``stride``-th row, starting with the first.

    Raises:
        CorpusError: The file is missing, unreadable, or yields no names.
    """
    if stride < 1:
        raise CorpusError("stride must be at least 1")
    if limit is not None and limit < 1:
        raise CorpusError("limit must be at least 1")

    corpus_path = Path(path)
    try:
        file_bytes, text_bytes = _read_file(corpus_path)
    except FileNotFoundError as exc:
        raise CorpusError(f"{corpus_path}: file not found") from exc
    except OSError as exc:
        raise CorpusError(f"{corpus_path}: cannot read file: {exc}") from exc

    # Hash the committed bytes, not the decompressed text: that is the artifact
    # a reader can verify against the repository.
    digest = hashlib.sha256(file_bytes).hexdigest()
    text = text_bytes.decode("utf-8", errors="replace")

    names: list[str] = []
    seen: set[str] = set()
    duplicates = 0
    rows = 0

    for index, line in enumerate(text.splitlines()):
        if index % stride:
            continue
        name = _parse_line(line)
        if name is None:
            continue
        rows += 1
        if name in seen:
            duplicates += 1
            continue
        seen.add(name)
        names.append(name)
        if limit is not None and len(names) >= limit:
            break

    if not names:
        raise CorpusError(f"{corpus_path}: no query names found")

    return Corpus(
        path=corpus_path,
        sha256=digest,
        names=tuple(names),
        rows=rows,
        duplicates=duplicates,
    )


def _read_file(path: Path) -> tuple[bytes, bytes]:
    """Return (file bytes, text bytes), decompressing gzip transparently."""
    file_bytes = path.read_bytes()
    if path.suffix == ".gz":
        return file_bytes, gzip.decompress(file_bytes)
    return file_bytes, file_bytes


def _parse_line(line: str) -> str | None:
    """Return a normalized name, or ``None`` for blank/comment/malformed rows."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if "," in line:
        rank, _, name = line.partition(",")
        if not rank.strip().isdigit():
            return None
    else:
        name = line
    name = name.strip().lower().rstrip(".")
    if not name or len(name) > 253:
        return None
    if any(char.isspace() for char in name):
        return None
    return name
