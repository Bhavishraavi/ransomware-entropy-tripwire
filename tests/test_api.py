from fastapi.testclient import TestClient

from ransom_guard.api import app

client = TestClient(app)


def test_workbench_endpoints_and_sandbox():
    home = client.get("/")
    assert home.status_code == 200
    assert "Canary Tripwire Workbench" in home.text

    targets = client.get("/api/targets")
    assert targets.status_code == 200
    assert [t["id"] for t in targets.json()["targets"]] == ["enterprise_mix", "clean_workstation"]

    scan = client.get("/api/scan", params={"target": "enterprise_mix"})
    assert scan.status_code == 200
    assert scan.json()["metrics"]["true_positives"] == 3
    assert scan.json()["metrics"]["false_positives"] == 0

    tune = client.get("/api/tune", params={"target": "enterprise_mix"})
    assert tune.status_code == 200
    assert tune.json()["verified_zero_fp_full_detection"] is True

    pbs = client.get("/api/playbooks", params={"target": "enterprise_mix"})
    assert pbs.status_code == 200
    assert len(pbs.json()["soar"]["playbooks"]) == 3

    sarif = client.get("/api/sarif", params={"target": "enterprise_mix"})
    assert sarif.status_code == 200
    assert len(sarif.json()["runs"][0]["results"]) == 3

    sandbox = client.post(
        "/api/sandbox",
        json={
            "events": [
                {
                    "timestamp": 1.0,
                    "pid": 9001,
                    "process_name": "evil.exe",
                    "event_type": "CANARY_TOUCH",
                    "file_path": "C:/docs/~$00_canary.xlsx",
                    "entropy_before": 4.0,
                    "entropy_after": 7.9,
                },
                {
                    "timestamp": 1.2,
                    "pid": 9001,
                    "process_name": "evil.exe",
                    "event_type": "FILE_WRITE",
                    "file_path": "C:/legal/a.docx",
                    "entropy_before": 4.0,
                    "entropy_after": 7.9,
                },
                {
                    "timestamp": 1.4,
                    "pid": 9001,
                    "process_name": "evil.exe",
                    "event_type": "FILE_WRITE",
                    "file_path": "C:/hr/b.xlsx",
                    "entropy_before": 4.0,
                    "entropy_after": 7.9,
                },
            ]
        },
    )
    assert sandbox.status_code == 200
    assert sandbox.json()["report"]["assessments"][0]["verdict"] == "ISOLATE_CRITICAL"

    assert client.get("/api/scan", params={"target": "../bad"}).status_code == 404
