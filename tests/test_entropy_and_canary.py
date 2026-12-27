import base64
import random

from ransom_guard.canary import is_canary_path
from ransom_guard.entropy import is_high_entropy_jump, resolve_event_entropy, shannon_entropy
from ransom_guard.models import EventType, TelemetryEvent


def test_shannon_entropy_math_and_base64_buffers():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"A" * 256) == 0.0

    plaintext = b"Financial Quarter Ledger Row 2026 Summary " * 20
    ciphertext = random.Random(99).randbytes(1024)

    h_plain = shannon_entropy(plaintext)
    h_cipher = shannon_entropy(ciphertext)
    assert 3.5 <= h_plain <= 4.8
    assert h_cipher >= 7.7
    assert is_high_entropy_jump(h_plain, h_cipher) is True

    ev = TelemetryEvent(
        timestamp=1.0,
        pid=10,
        process_name="test.exe",
        event_type=EventType.FILE_WRITE,
        file_path="C:/docs/a.txt",
        sample_before_b64=base64.b64encode(plaintext).decode(),
        sample_after_b64=base64.b64encode(ciphertext).decode(),
    )
    hb, ha, delta = resolve_event_entropy(ev)
    assert hb == h_plain
    assert ha == h_cipher
    assert delta == round(h_cipher - h_plain, 4)


def test_canary_registry_and_marker_detection():
    registry = {"c:/users/finance/~$00_canary.xlsx"}
    assert is_canary_path("C:\\Users\\finance\\~$00_canary.xlsx", registry) is True
    assert is_canary_path("D:/Shares/.ransom_trap_seed.docx", set()) is True
    assert is_canary_path("C:/Users/alice/q4_report.xlsx", registry) is False
