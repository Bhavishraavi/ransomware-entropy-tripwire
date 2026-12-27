"""Sigma YAML rule generator, SOAR containment playbooks, and SARIF v2.1.0 exporter."""

from __future__ import annotations

from datetime import datetime, timezone

from .models import AuditReport, Verdict


def generate_sigma_rule() -> str:
    """Emit a portable Sigma behavioral detection rule matching high-entropy burst + canary/VSS."""
    return (
        "title: Ransomware Pre-Encryption Entropy Burst and Canary Tripwire\n"
        "id: 94f02b8a-3e1d-4d4a-91d2-77a98f3201b4\n"
        "status: experimental\n"
        "description: Detects processes performing rapid high-entropy file overwrites across multiple "
        "directories, touching honeypot canary files, or inhibiting shadow copies.\n"
        "logsource:\n"
        "  category: file_event\n"
        "  product: windows_or_linux_edr\n"
        "detection:\n"
        "  selection_entropy:\n"
        "    entropy_after|gte: 7.15\n"
        "    entropy_delta|gte: 1.80\n"
        "  selection_canary:\n"
        "    TargetFilename|contains:\n"
        "      - '~$00_canary'\n"
        "      - '.ransom_trap'\n"
        "      - '_canary_seed_'\n"
        "  selection_vss:\n"
        "    CommandLine|contains:\n"
        "      - 'vssadmin delete shadows'\n"
        "      - 'wmic shadowcopy delete'\n"
        "  condition: (selection_entropy and count(TargetFilename) > 3) or selection_canary or selection_vss\n"
        "level: critical\n"
        "tags:\n"
        "  - attack.impact\n"
        "  - attack.t1486\n"
        "  - attack.t1490\n"
    )


def generate_soar_playbooks(report: AuditReport) -> dict:
    """Synthesize automated EDR/SOAR containment actions for flagged processes."""
    now = datetime.now(timezone.utc).isoformat()
    actions = []
    for proc in report.assessments:
        if proc.verdict == Verdict.BENIGN:
            continue
        actions.append(
            {
                "timestamp": now,
                "pid": proc.pid,
                "process_name": proc.process_name,
                "process_path": proc.process_path,
                "verdict": proc.verdict.value,
                "risk_score": proc.risk_score,
                "time_to_detect_sec": proc.time_to_detect_sec,
                "blast_radius_prevented_pct": proc.blast_radius_prevented_pct,
                "mitre_techniques": proc.mitre_techniques,
                "containment_steps": [
                    f"terminate_process(pid={proc.pid})",
                    "revoke_host_smb_shares()",
                    "network_isolate_endpoint()",
                    "preserve_canary_memory_dump()",
                ],
            }
        )
    return {"dataset": report.dataset_name, "generated_at": now, "playbooks": actions}


def generate_sarif(report: AuditReport) -> dict:
    """Serialize critical/suspicious process verdicts as SARIF v2.1.0 alerts."""
    rules: list[dict] = []
    results: list[dict] = []

    for idx, proc in enumerate(report.assessments, start=1):
        if proc.verdict == Verdict.BENIGN:
            continue
        rule_id = f"RANSOM-{idx:03d}"
        rules.append(
            {
                "id": rule_id,
                "name": f"RansomwareBehavior_{proc.process_name}",
                "shortDescription": {"text": f"{proc.verdict.value} for {proc.process_name} (PID {proc.pid})"},
                "fullDescription": {"text": proc.recommended_action},
            }
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": "error" if proc.verdict == Verdict.ISOLATE_CRITICAL else "warning",
                "message": {
                    "text": (
                        f"[{proc.verdict.value}] {proc.process_name} (PID {proc.pid}) scored {proc.risk_score}/100 "
                        f"in {proc.time_to_detect_sec}s; prevented {proc.blast_radius_prevented_pct}% file blast radius. "
                        f"Signals: {', '.join(proc.triggered_signals)}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": proc.process_path or proc.process_name},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ransomware-entropy-tripwire",
                        "version": "0.1.0",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
