"""Shared small data types."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Evidence:
    """One piece of reputation evidence about an IP (or network).

    severity    0..1  how bad is the activity this source reports (C2 > scanner)
    reliability 0..1  how much we trust this source / this specific record
    """

    source: str
    category: str
    severity: float
    reliability: float
    detail: str = ""
    observed_at: str | None = None
    url: str | None = None
