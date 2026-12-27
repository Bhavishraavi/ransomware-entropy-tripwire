from pathlib import Path

from ransom_guard.cli import main as cli_main
from ransom_guard.playbook_sarif import generate_sarif, generate_sigma_rule, generate_soar_playbooks
from ransom_guard.scanner import run_dataset_scan

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_sigma_soar_and_sarif_outputs():
    report = run_dataset_scan(PROJECT_ROOT / "datasets" / "enterprise_mix")
    sigma = generate_sigma_rule()
    assert "attack.t1486" in sigma
    assert "vssadmin delete shadows" in sigma

    soar = generate_soar_playbooks(report)
    assert len(soar["playbooks"]) == 3

    sarif = generate_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3


def test_cli_scan_and_tune(tmp_path: Path):
    ent_dir = PROJECT_ROOT / "datasets" / "enterprise_mix"
    clean_dir = PROJECT_ROOT / "datasets" / "clean_workstation"

    sarif_out = tmp_path / "ent.sarif"
    pb_out = tmp_path / "pb.json"
    sigma_out = tmp_path / "rule.yml"
    tune_out = tmp_path / "tune.json"

    assert (
        cli_main(
            [
                "scan",
                "--dataset",
                str(ent_dir),
                "--sarif-out",
                str(sarif_out),
                "--playbook-out",
                str(pb_out),
                "--sigma-out",
                str(sigma_out),
            ]
        )
        == 0
    )
    assert sarif_out.exists() and pb_out.exists() and sigma_out.exists()
    assert cli_main(["scan", "--dataset", str(clean_dir)]) == 0
    assert cli_main(["tune", "--dataset", str(ent_dir), "--out", str(tune_out)]) == 0
    assert tune_out.exists()
