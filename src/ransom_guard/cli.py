"""CLI entrypoint (`ransom-guard`) for telemetry scanning, threshold calibration, and UI serving."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .detector import DEFAULT_ISOLATE_THRESHOLD, DEFAULT_THROTTLE_THRESHOLD
from .models import Verdict
from .playbook_sarif import generate_sarif, generate_sigma_rule, generate_soar_playbooks
from .scanner import run_dataset_calibration, run_dataset_scan


def _write_text(path_str: str, content: str) -> None:
    """Create parent folders if needed and write text file."""
    out = Path(path_str)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")


def _cmd_scan(args: argparse.Namespace) -> int:
    """Evaluate telemetry dataset and report detection rate, FPR, TTD, and blast-radius savings."""
    ds_dir = Path(args.dataset).resolve()
    report = run_dataset_scan(
        ds_dir,
        isolate_threshold=args.threshold,
        throttle_threshold=max(20.0, args.threshold - DEFAULT_THROTTLE_THRESHOLD + 15.0),
        max_false_positives=args.max_fp,
        max_false_negatives=args.max_fn,
    )
    m = report.metrics
    gate = "PASS" if report.ci_gate_passed else "FAIL"
    print(
        f"Dataset={report.dataset_name} | Events={report.events_processed} | "
        f"Processes={m.total_processes_evaluated} | TP={m.true_positives}/{m.malicious_processes} | "
        f"FP={m.false_positives}/{m.benign_processes} | DetRate={m.detection_rate_pct}% | "
        f"FPR={m.false_positive_rate_pct}% | AvgTTD={m.avg_time_to_detect_sec}s | "
        f"BlastSaved={m.avg_blast_radius_prevented_pct}% | CI={gate}"
    )

    for proc in report.assessments:
        if proc.verdict != Verdict.BENIGN:
            print(
                f"  [{proc.verdict.value}] {proc.process_name} (PID {proc.pid}) score={proc.risk_score} "
                f"TTD={proc.time_to_detect_sec}s touched={proc.files_touched_before_isolation}/{proc.total_files_in_stream} "
                f"saved={proc.blast_radius_prevented_pct}% signals={proc.triggered_signals}"
            )

    if args.sarif_out:
        _write_text(args.sarif_out, json.dumps(generate_sarif(report), indent=2) + "\n")
    if args.playbook_out:
        _write_text(args.playbook_out, json.dumps(generate_soar_playbooks(report), indent=2) + "\n")
    if args.sigma_out:
        _write_text(args.sigma_out, generate_sigma_rule())

    return 0 if report.ci_gate_passed else 2


def _cmd_tune(args: argparse.Namespace) -> int:
    """Compare naive entropy threshold vs calibrated multi-signal thresholds across ROC sweep."""
    ds_dir = Path(args.dataset).resolve()
    res = run_dataset_calibration(ds_dir)
    print(
        f"NaiveEntropy(FP={res.before_naive.false_positives}, FPR={res.before_naive.false_positive_rate_pct}%) "
        f"-> Calibrated@{res.optimal_threshold}(DetRate={res.after_calibrated.detection_rate_pct}%, "
        f"FP={res.after_calibrated.false_positives}, FPR={res.after_calibrated.false_positive_rate_pct}%) | "
        f"Verified={res.verified_zero_fp_full_detection}"
    )
    if args.out:
        _write_text(args.out, json.dumps(res.model_dump(), indent=2) + "\n")
    return 0 if res.verified_zero_fp_full_detection else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    """Start the FastAPI Ransomware Tripwire & Entropy Workbench UI."""
    import uvicorn

    uvicorn.run("ransom_guard.api:app", host=args.host, port=args.port, reload=False)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Configure CLI arguments for `ransom-guard`."""
    parser = argparse.ArgumentParser(
        prog="ransom-guard",
        description="Behavioral file-system Shannon entropy-delta & canary tripwire detector",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan JSONL file/process telemetry dataset")
    scan_p.add_argument("--dataset", required=True, help="Dataset directory containing events.jsonl")
    scan_p.add_argument("--threshold", type=float, default=DEFAULT_ISOLATE_THRESHOLD)
    scan_p.add_argument("--max-fp", type=int, default=0)
    scan_p.add_argument("--max-fn", type=int, default=0)
    scan_p.add_argument("--sarif-out", default=None)
    scan_p.add_argument("--playbook-out", default=None)
    scan_p.add_argument("--sigma-out", default=None)
    scan_p.set_defaults(func=_cmd_scan)

    tune_p = sub.add_parser("tune", help="Calibrate multi-signal detection thresholds")
    tune_p.add_argument("--dataset", required=True)
    tune_p.add_argument("--out", default=None)
    tune_p.set_defaults(func=_cmd_tune)

    serve_p = sub.add_parser("serve", help="Start FastAPI Workbench UI server")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8007)
    serve_p.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI main entry."""
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
