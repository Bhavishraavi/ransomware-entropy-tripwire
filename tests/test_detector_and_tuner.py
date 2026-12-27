from pathlib import Path

from ransom_guard.models import Verdict
from ransom_guard.scanner import run_dataset_calibration, run_dataset_scan

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_enterprise_mix_100pct_detection_zero_fp():
    report = run_dataset_scan(PROJECT_ROOT / "datasets" / "enterprise_mix")

    assert report.ci_gate_passed is True
    assert report.metrics.total_processes_evaluated == 6
    assert report.metrics.true_positives == 3
    assert report.metrics.false_positives == 0
    assert report.metrics.false_negatives == 0
    assert report.metrics.detection_rate_pct == 100.0
    assert report.metrics.false_positive_rate_pct == 0.0
    assert report.metrics.avg_blast_radius_prevented_pct is not None
    assert report.metrics.avg_blast_radius_prevented_pct >= 50.0

    by_proc = {a.process_name: a for a in report.assessments}
    assert by_proc["7z.exe"].verdict == Verdict.BENIGN
    assert by_proc["clang.exe"].verdict == Verdict.BENIGN
    assert by_proc["logrotate.exe"].verdict == Verdict.BENIGN
    assert by_proc["svchost_update.exe"].verdict == Verdict.ISOLATE_CRITICAL
    assert by_proc["sync_helper.py"].verdict == Verdict.ISOLATE_CRITICAL
    assert by_proc["backup_daemon.exe"].verdict == Verdict.ISOLATE_CRITICAL


def test_clean_workstation_passes_zero_fp_gate():
    report = run_dataset_scan(PROJECT_ROOT / "datasets" / "clean_workstation")
    assert report.ci_gate_passed is True
    assert report.metrics.false_positives == 0


def test_roc_calibration_beats_naive_entropy_baseline():
    cal = run_dataset_calibration(PROJECT_ROOT / "datasets" / "enterprise_mix")
    assert cal.before_naive.false_positives >= 1
    assert cal.after_calibrated.false_positives == 0
    assert cal.after_calibrated.detection_rate_pct == 100.0
    assert cal.verified_zero_fp_full_detection is True
