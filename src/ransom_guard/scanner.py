"""High-level dataset loader and scan coordinator for CLI, API, and tests."""

from __future__ import annotations

import json
from pathlib import Path

from .canary import load_canary_registry
from .detector import (
    DEFAULT_ISOLATE_THRESHOLD,
    DEFAULT_THROTTLE_THRESHOLD,
    analyze_event_stream,
)
from .models import AuditReport, TelemetryEvent, ThresholdCalibrationResult
from .tuner import calibrate_detector_thresholds


def load_events_jsonl(events_path: Path) -> list[TelemetryEvent]:
    """Read newline-delimited JSON telemetry events."""
    events: list[TelemetryEvent] = []
    for line in events_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        events.append(TelemetryEvent(**json.loads(stripped)))
    return events


def run_dataset_scan(
    dataset_dir: Path,
    *,
    isolate_threshold: float = DEFAULT_ISOLATE_THRESHOLD,
    throttle_threshold: float = DEFAULT_THROTTLE_THRESHOLD,
    max_false_positives: int = 0,
    max_false_negatives: int = 0,
) -> AuditReport:
    """Run sliding-window ransomware detection on a directory containing `events.jsonl`."""
    events = load_events_jsonl(dataset_dir / "events.jsonl")
    canary_path = dataset_dir / "canary_registry.json"
    registry = load_canary_registry(canary_path)

    assessments, metrics = analyze_event_stream(
        events,
        canary_registry=registry,
        isolate_threshold=isolate_threshold,
        throttle_threshold=throttle_threshold,
    )
    gate_ok = (
        metrics.false_positives <= max_false_positives
        and metrics.false_negatives <= max_false_negatives
    )
    return AuditReport(
        dataset_name=dataset_dir.name,
        events_processed=len(events),
        isolate_threshold=isolate_threshold,
        throttle_threshold=throttle_threshold,
        metrics=metrics,
        assessments=assessments,
        ci_gate_passed=gate_ok,
    )


def run_dataset_calibration(dataset_dir: Path) -> ThresholdCalibrationResult:
    """Run ROC threshold calibration comparing naive entropy vs calibrated multi-signal policy."""
    events = load_events_jsonl(dataset_dir / "events.jsonl")
    registry = load_canary_registry(dataset_dir / "canary_registry.json")
    return calibrate_detector_thresholds(events, canary_registry=registry)


def run_sandbox_scan(
    events: list[TelemetryEvent],
    canaries: list[str] | None = None,
    *,
    isolate_threshold: float = DEFAULT_ISOLATE_THRESHOLD,
    throttle_threshold: float = DEFAULT_THROTTLE_THRESHOLD,
) -> AuditReport:
    """Analyze custom telemetry events in memory for interactive UI testing."""
    registry = {c.replace("\\", "/").strip().lower() for c in (canaries or []) if c.strip()}
    assessments, metrics = analyze_event_stream(
        events,
        canary_registry=registry,
        isolate_threshold=isolate_threshold,
        throttle_threshold=throttle_threshold,
    )
    return AuditReport(
        dataset_name="sandbox",
        events_processed=len(events),
        isolate_threshold=isolate_threshold,
        throttle_threshold=throttle_threshold,
        metrics=metrics,
        assessments=assessments,
        ci_gate_passed=(metrics.false_positives == 0 and metrics.false_negatives == 0),
    )
