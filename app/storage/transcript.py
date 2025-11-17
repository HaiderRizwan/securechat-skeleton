"""Append‑only transcript + TranscriptHash helpers."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from app.common.utils import sha256_hex


DEFAULT_DIR = Path(os.getenv("TRANSCRIPTS_DIR", "transcripts"))


@dataclass
class Transcript:
    """Represents a single append‑only transcript file."""

    path: Path

    def append_line(self, line: str) -> None:
        """Append a single, already‑formatted line to the transcript."""

        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(line.rstrip("\n") + "\n")

    def iter_lines(self) -> Iterable[str]:
        if not self.path.exists():
            return []
        with self.path.open("r", encoding="utf-8") as f:
            return f.readlines()


def open_transcript(name: str) -> Transcript:
    """Open a transcript file under ``transcripts/``."""

    return Transcript(path=DEFAULT_DIR / f"{name}.log")


def transcript_hash(lines: Iterable[str]) -> str:
    """Compute ``TranscriptHash = SHA256(concatenation of transcript lines)``."""

    joined = "".join(line.rstrip("\n") for line in lines).encode("utf-8")
    return sha256_hex(joined)

