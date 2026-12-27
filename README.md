# Ransomware Entropy-Delta & Canary Tripwire Detector

A behavioral endpoint detection engine (**EDR**) that fuses **pre/post-write base-2 Shannon entropy deltas (`ΔH`)**, **cross-directory document burst tracking**, **ransom-extension rename detection**, **honeypot canary file tripwires**, and **shadow-copy (`vssadmin`) recovery-inhibition signals** inside a per-process sliding window. Unlike naive high-entropy rules that trigger false alarms on `7z`/`zip` compression or software builds, a single-archive context dampener achieves **0% false positives** while isolating active ransomware before widespread encryption completes.

## Architecture

![Ransomware Entropy-Delta and Canary Tripwire Architecture](docs/architecture.svg)

## Multi-Signal Behavioral Detection Engine (`detector.py`)

| Signal / Guard | Module | Weight & Threshold | Behavior & Noise Suppression |
| --- | --- | --- | --- |
| Pre/Post Entropy Delta (`ΔH`) | `entropy.py` | Up to `+35` (`H_after >= 7.15`, `ΔH >= 1.80`) | Computes exact bit/byte Shannon entropy from raw file byte samples or telemetry; excludes `/build/` & `/logs/` paths |
| Cross-Directory Fanout | `detector.py` | Up to `+25` | Tracks unique mutated files & distinct parent folders per process inside a `12.0s` sliding window |
| Ransom Extension Burst | `detector.py` | Up to `+25` | Flags `.locked`, `.enc`, `.crypt`, `.aes`, `.lockbit` mass renames while ignoring benign `.gz` / `.1` log rotation |
| Canary Honeypot Tripwire | `canary.py` | `+45` | Instant high-confidence escalation on writes/touches to registered decoys (`~$00_canary*`, `.ransom_trap`, `.canary_ledger*`) |
| Shadow-Copy Inhibition | `detector.py` | `+40` | Correlates `vssadmin delete shadows`, `wmic shadowcopy delete`, and `bcdedit /set recoveryenabled no` |
| Single-Archive Dampener | `detector.py` | `-25` | Suppresses false positives when backup archivers (`7z`, `zip`) write compressed high-entropy bytes into one archive output |

## Key Capabilities

- **True Byte-Level Shannon Entropy (`entropy.py`):** Evaluates base-2 entropy directly from Base64-encoded before/after file write chunks (`0.0`–`8.0` bits/byte).
- **Pre-Damage Isolation & Blast-Radius Metrics (`detector.py`):** Records exact Time-to-Detect (`TTD`), files touched before isolation threshold (`65.0`) crossing, and `%` blast radius prevented.
- **ROC Threshold Calibration (`tuner.py`):** Sweeps candidate thresholds against labeled benchmarks to demonstrate naive entropy-only FPs (`7z.exe`) vs calibrated multi-signal precision (`100% TPR`, `0% FPR`).
- **Sigma, SOAR Playbooks, SARIF v2.1.0 & Workbench UI (`playbook_sarif.py`, `api.py`):** Exports Sigma YAML detection rules, SOAR containment steps, SARIF v2.1.0 findings, and an interactive FastAPI console with a live JSON event stream sandbox.

## Quickstart

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -e ".[dev]"
```

### CLI Commands

```bash
# Evaluate mixed enterprise ransomware + benign heavy I/O stream (0 FP / 0 FN gate)
ransom-guard scan --dataset datasets/enterprise_mix --sarif-out reports/output/enterprise.sarif --playbook-out reports/output/playbooks.json --sigma-out reports/output/rule.yml

# Audit clean workstation workload (zero false positives)
ransom-guard scan --dataset datasets/clean_workstation

# Compare naive entropy-only vs calibrated multi-signal thresholds
ransom-guard tune --dataset datasets/enterprise_mix --out reports/output/calibration.json
```

### Launch the Web Workbench UI

```bash
ransom-guard serve --host 127.0.0.1 --port 8007
```

Open `http://127.0.0.1:8007` to inspect per-process risk timelines, run ROC threshold calibration, preview Sigma/SOAR outputs, and test live event streams in the sandbox.

### Run Automated Tests

```bash
pytest -v
```
