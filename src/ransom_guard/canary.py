"""Honeypot canary path registry and decoy-tripwire matching utilities."""

from __future__ import annotations

import json
from pathlib import Path

BUILTIN_CANARY_MARKERS = ("~$00_canary", ".ransom_trap", "_canary_seed_", ".canary_ledger")


def normalize_fs_path(raw_path: str) -> str:
    """Normalize Windows/POSIX file paths for consistent dictionary and suffix lookup."""
    return raw_path.replace("\\", "/").strip().lower()


def load_canary_registry(registry_path: Path | None) -> set[str]:
    """Load configured decoy canary paths from JSON registry file."""
    if registry_path is None or not registry_path.exists():
        return set()
    data = json.loads(registry_path.read_text(encoding="utf-8"))
    paths = data.get("canaries", data) if isinstance(data, dict) else data
    return {normalize_fs_path(str(p)) for p in paths if str(p).strip()}


def is_canary_path(path: str, registry: set[str] | None = None) -> bool:
    """Determine if a touched file path matches a deployed honeypot canary trap."""
    if not path:
        return False
    norm = normalize_fs_path(path)
    if registry and norm in registry:
        return True
    return any(marker in norm for marker in BUILTIN_CANARY_MARKERS)
