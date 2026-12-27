"""FastAPI Workbench API exposing ransomware stream scanning, threshold tuning, SOAR/Sigma, and sandbox."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .detector import DEFAULT_ISOLATE_THRESHOLD
from .models import TelemetryEvent
from .playbook_sarif import generate_sarif, generate_sigma_rule, generate_soar_playbooks
from .scanner import run_dataset_calibration, run_dataset_scan, run_sandbox_scan

PROJECT_ROOT = Path(__file__).resolve().parents[2]
STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"

DEMO_DATASETS: dict[str, Path] = {
    "enterprise_mix": PROJECT_ROOT / "datasets" / "enterprise_mix",
    "clean_workstation": PROJECT_ROOT / "datasets" / "clean_workstation",
}


class SandboxTelemetryRequest(BaseModel):
    """Custom telemetry event batch and canary list submitted by the UI sandbox."""

    events: list[TelemetryEvent] = Field(..., min_length=1)
    canaries: list[str] = Field(default_factory=list)
    isolate_threshold: float = DEFAULT_ISOLATE_THRESHOLD


app = FastAPI(
    title="Ransomware Entropy & Canary Tripwire Workbench",
    version="0.1.0",
)


def _resolve_dataset(target: str) -> Path:
    """Validate and resolve a built-in dataset folder without allowing path traversal."""
    if target not in DEMO_DATASETS:
        raise HTTPException(status_code=404, detail=f"Unknown dataset target '{target}'.")
    path = DEMO_DATASETS[target]
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Dataset missing: {target}")
    return path


@app.get("/", response_class=HTMLResponse)
def home() -> HTMLResponse:
    """Serve interactive EDR Ransomware Tripwire Workbench UI."""
    return HTMLResponse(STATIC_INDEX.read_text(encoding="utf-8"))


@app.get("/api/targets")
def list_targets() -> dict:
    """List built-in telemetry benchmark datasets."""
    return {
        "targets": [
            {
                "id": "enterprise_mix",
                "label": "Enterprise Mix (3 Ransomware vs 3 Heavy Benign I/O)",
            },
            {
                "id": "clean_workstation",
                "label": "Clean Workstation (100% Benign Zip / Clang / Logrotate)",
            },
        ]
    }


@app.get("/api/scan")
def api_scan(
    target: str = Query("enterprise_mix"),
    threshold: float = Query(DEFAULT_ISOLATE_THRESHOLD, ge=10.0, le=100.0),
) -> dict:
    """Run sliding-window ransomware analysis on the selected dataset."""
    return run_dataset_scan(_resolve_dataset(target), isolate_threshold=threshold).model_dump()


@app.get("/api/tune")
def api_tune(target: str = Query("enterprise_mix")) -> dict:
    """Run ROC threshold sweep comparing naive entropy vs calibrated multi-signal weights."""
    return run_dataset_calibration(_resolve_dataset(target)).model_dump()


@app.get("/api/playbooks")
def api_playbooks(target: str = Query("enterprise_mix")) -> dict:
    """Return automated SOAR containment playbooks and Sigma detection rule."""
    report = run_dataset_scan(_resolve_dataset(target))
    return {
        "soar": generate_soar_playbooks(report),
        "sigma_yaml": generate_sigma_rule(),
    }


@app.get("/api/sarif")
def api_sarif(target: str = Query("enterprise_mix")) -> dict:
    """Export flagged ransomware processes as SARIF v2.1.0 alerts."""
    return generate_sarif(run_dataset_scan(_resolve_dataset(target)))


@app.post("/api/sandbox")
def api_sandbox(payload: SandboxTelemetryRequest) -> dict:
    """Score custom JSON event batches in memory for rapid rule experimentation."""
    report = run_sandbox_scan(
        payload.events,
        canaries=payload.canaries,
        isolate_threshold=payload.isolate_threshold,
    )
    return {
        "report": report.model_dump(),
        "playbooks": generate_soar_playbooks(report),
    }
