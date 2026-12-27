"""Pydantic models for file-system telemetry events, entropy signals, assessments, and ROC calibration."""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class EventType(str, Enum):
    """Supported endpoint file-system and process telemetry event kinds."""

    FILE_WRITE = "FILE_WRITE"
    FILE_RENAME = "FILE_RENAME"
    FILE_DELETE = "FILE_DELETE"
    CANARY_TOUCH = "CANARY_TOUCH"
    PROCESS_EXEC = "PROCESS_EXEC"


class Verdict(str, Enum):
    """Automated EDR containment verdict for an evaluated process."""

    ISOLATE_CRITICAL = "ISOLATE_CRITICAL"
    SUSPICIOUS_THROTTLE = "SUSPICIOUS_THROTTLE"
    BENIGN = "BENIGN"


class TelemetryEvent(BaseModel):
    """Normalized endpoint I/O or process execution event in chronological stream order."""

    timestamp: float
    pid: int
    process_name: str
    process_path: str = ""
    signed: bool = False
    event_type: EventType
    file_path: str = ""
    target_path: str | None = None
    entropy_before: float | None = None
    entropy_after: float | None = None
    sample_before_b64: str | None = None
    sample_after_b64: str | None = None
    command_line: str | None = None
    label: Literal["malicious", "benign"] | None = None


class SignalBreakdown(BaseModel):
    """Quantitative signal telemetry accumulated inside the process detection window."""

    max_entropy_after: float = 0.0
    mean_entropy_delta: float = 0.0
    high_entropy_jump_count: int = 0
    unique_mutated_files: int = 0
    unique_directories: int = 0
    rename_burst_count: int = 0
    canary_hits: int = 0
    recovery_inhibit_hits: int = 0
    single_archive_target_dampened: bool = False


class ProcessRiskAssessment(BaseModel):
    """Per-process detection result with exact isolation timing and blast-radius savings."""

    pid: int
    process_name: str
    process_path: str
    label: str | None = None
    verdict: Verdict
    risk_score: float
    first_seen_ts: float
    detection_ts: float | None = None
    time_to_detect_sec: float | None = None
    files_touched_before_isolation: int
    total_files_in_stream: int
    blast_radius_prevented_pct: float
    triggered_signals: list[str] = Field(default_factory=list)
    breakdown: SignalBreakdown
    mitre_techniques: list[str] = Field(default_factory=list)
    recommended_action: str = ""


class BenchmarkMetrics(BaseModel):
    """Aggregate detection rate, false-positive rate, latency, and blast-radius metrics."""

    total_processes_evaluated: int
    malicious_processes: int
    benign_processes: int
    true_positives: int
    false_positives: int
    false_negatives: int
    detection_rate_pct: float
    false_positive_rate_pct: float
    avg_time_to_detect_sec: float | None = None
    avg_blast_radius_prevented_pct: float | None = None


class AuditReport(BaseModel):
    """Full dataset audit report including per-process verdicts and CI gate pass state."""

    dataset_name: str
    events_processed: int
    isolate_threshold: float
    throttle_threshold: float
    metrics: BenchmarkMetrics
    assessments: list[ProcessRiskAssessment]
    ci_gate_passed: bool


class ThresholdPoint(BaseModel):
    """One threshold cutoff evaluated during ROC / noise-reduction sweep."""

    threshold: float
    true_positives: int
    false_positives: int
    detection_rate_pct: float
    false_positive_rate_pct: float
    f1_score: float


class ThresholdCalibrationResult(BaseModel):
    """Comparison of naive entropy-only cutoff vs calibrated multi-signal tripwire policy."""

    before_naive: BenchmarkMetrics
    after_calibrated: BenchmarkMetrics
    optimal_threshold: float
    sweep_curve: list[ThresholdPoint]
    verified_zero_fp_full_detection: bool
