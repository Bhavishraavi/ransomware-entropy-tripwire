"""ROC threshold calibration and policy comparison engine (naive entropy vs multi-signal)."""

from __future__ import annotations

from .detector import DEFAULT_ISOLATE_THRESHOLD, analyze_event_stream
from .models import TelemetryEvent, ThresholdCalibrationResult, ThresholdPoint


def calibrate_detector_thresholds(
    events: list[TelemetryEvent],
    canary_registry: set[str] | None = None,
) -> ThresholdCalibrationResult:
    """Compare naive entropy-only detection against tuned multi-signal thresholds."""
    _, before_naive = analyze_event_stream(
        events,
        canary_registry=canary_registry,
        isolate_threshold=50.0,
        throttle_threshold=35.0,
        enable_archive_dampener=False,
        entropy_only_mode=True,
    )

    curve: list[ThresholdPoint] = []
    best_threshold = DEFAULT_ISOLATE_THRESHOLD
    best_f1 = -1.0
    best_metrics = None

    for cutoff in (35.0, 45.0, 55.0, 65.0, 75.0, 85.0):
        _, metrics = analyze_event_stream(
            events,
            canary_registry=canary_registry,
            isolate_threshold=cutoff,
            throttle_threshold=max(20.0, cutoff - 25.0),
            enable_archive_dampener=True,
            entropy_only_mode=False,
        )
        tp = metrics.true_positives
        fp = metrics.false_positives
        fn = metrics.false_negatives
        denom = (2 * tp) + fp + fn
        f1 = round((2 * tp) / denom, 3) if denom > 0 else 1.0

        curve.append(
            ThresholdPoint(
                threshold=cutoff,
                true_positives=tp,
                false_positives=fp,
                detection_rate_pct=metrics.detection_rate_pct,
                false_positive_rate_pct=metrics.false_positive_rate_pct,
                f1_score=f1,
            )
        )
        if f1 > best_f1 or (f1 == best_f1 and cutoff == DEFAULT_ISOLATE_THRESHOLD):
            best_f1 = f1
            best_threshold = cutoff
            best_metrics = metrics

    final_metrics = best_metrics or before_naive
    ok = final_metrics.false_positives == 0 and final_metrics.false_negatives == 0

    return ThresholdCalibrationResult(
        before_naive=before_naive,
        after_calibrated=final_metrics,
        optimal_threshold=best_threshold,
        sweep_curve=curve,
        verified_zero_fp_full_detection=ok,
    )
