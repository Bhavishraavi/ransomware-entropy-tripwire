"""Base-2 Shannon entropy computation and pre/post encryption write-delta classifiers."""

from __future__ import annotations

import base64
from collections import Counter
import math

from .models import TelemetryEvent


def shannon_entropy(data: bytes) -> float:
    """Compute base-2 Shannon entropy in bits per byte (`0.0` to `8.0`)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def resolve_event_entropy(event: TelemetryEvent) -> tuple[float, float, float]:
    """Return `(entropy_before, entropy_after, delta)` using raw byte buffers or fallback telemetry."""
    h_before = event.entropy_before if event.entropy_before is not None else 0.0
    h_after = event.entropy_after if event.entropy_after is not None else h_before

    if event.sample_before_b64:
        h_before = shannon_entropy(base64.b64decode(event.sample_before_b64))
    if event.sample_after_b64:
        h_after = shannon_entropy(base64.b64decode(event.sample_after_b64))

    delta = round(h_after - h_before, 4)
    return round(h_before, 4), round(h_after, 4), delta


def is_high_entropy_jump(h_before: float, h_after: float) -> bool:
    """Return True when file write exhibits encrypted ciphertext entropy and steep positive delta."""
    return h_after >= 7.15 and (h_after - h_before) >= 1.80
