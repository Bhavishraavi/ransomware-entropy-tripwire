"""Sliding-window behavioral ransomware detector fusing entropy deltas, renames, and canaries."""

from __future__ import annotations

from collections import deque
from pathlib import PurePosixPath
import re

from .canary import is_canary_path, normalize_fs_path
from .entropy import is_high_entropy_jump, resolve_event_entropy
from .models import (
    BenchmarkMetrics,
    EventType,
    ProcessRiskAssessment,
    SignalBreakdown,
    TelemetryEvent,
    Verdict,
)

SUSPICIOUS_RANSOM_SUFFIXES = (
    ".locked",
    ".enc",
    ".crypt",
    ".crypted",
    ".ransom",
    ".aes",
    ".wncry",
    ".lockbit",
)

ARCHIVE_OUTPUT_SUFFIXES = (".zip", ".7z", ".tar", ".tgz", ".gz")
BUILD_OR_LOG_DIR_MARKERS = ("/build/", "/target/", "/dist/", "/node_modules/", "/logs/", "/var/log/")

RECOVERY_INHIBIT_PATTERNS = (
    re.compile(r"\bvssadmin\b.*\bdelete\b.*\bshadows\b", re.IGNORECASE),
    re.compile(r"\bwmic\b.*\bshadowcopy\b.*\bdelete\b", re.IGNORECASE),
    re.compile(r"\bbcdedit\b.*\brecoveryenabled\b.*\bno\b", re.IGNORECASE),
    re.compile(r"\bwbadmin\b.*\bdelete\b.*\bcatalog\b", re.IGNORECASE),
    re.compile(r"\bcipher\b.*/w:", re.IGNORECASE),
)

DEFAULT_WINDOW_SECONDS = 12.0
DEFAULT_ISOLATE_THRESHOLD = 65.0
DEFAULT_THROTTLE_THRESHOLD = 40.0


def _parent_dir(norm_path: str) -> str:
    """Return normalized POSIX parent directory of a file path."""
    if not norm_path:
        return ""
    return str(PurePosixPath(norm_path).parent)


def _is_suspicious_rename(event: TelemetryEvent) -> bool:
    """Identify ransomware extension swaps while ignoring normal log rotation suffixes."""
    if event.event_type != EventType.FILE_RENAME or not event.target_path:
        return False
    target_lower = event.target_path.lower()
    if any(target_lower.endswith(ext) for ext in SUSPICIOUS_RANSOM_SUFFIXES):
        return True
    src_ext = PurePosixPath(event.file_path.lower()).suffix
    dst_ext = PurePosixPath(target_lower).suffix
    # Ignore standard log/temp extensions like `.log.1`, `.gz`, `.tmp`, `.bak`
    if dst_ext in (".gz", ".1", ".2", ".tmp", ".bak"):
        return False
    return bool(src_ext and dst_ext and src_ext != dst_ext)


def _is_recovery_inhibit(command_line: str | None) -> bool:
    """Detect shadow-copy or backup recovery deletion commands."""
    if not command_line:
        return False
    return any(pat.search(command_line) for pat in RECOVERY_INHIBIT_PATTERNS)


def _is_build_or_log_path(norm_path: str) -> bool:
    """Identify isolated software build or system log directories."""
    return any(marker in norm_path for marker in BUILD_OR_LOG_DIR_MARKERS)


class ProcessMonitorState:
    """Per-process chronological sliding-window accumulator for risk scoring."""

    def __init__(self, first_event: TelemetryEvent) -> None:
        self.pid = first_event.pid
        self.process_name = first_event.process_name
        self.process_path = first_event.process_path
        self.label = first_event.label
        self.first_seen_ts = first_event.timestamp
        self.window: deque[tuple[TelemetryEvent, float, float, bool]] = deque()
        self.total_file_events = 0
        self.peak_score = 0.0
        self.detection_ts: float | None = None
        self.files_touched_before_isolation = 0
        self.best_breakdown = SignalBreakdown()
        self.triggered_signals: list[str] = []

    def ingest(
        self,
        event: TelemetryEvent,
        *,
        canary_registry: set[str],
        window_seconds: float,
        isolate_threshold: float,
        enable_archive_dampener: bool,
        entropy_only_mode: bool,
    ) -> None:
        """Process one telemetry event and update sliding-window risk & isolation timing."""
        if event.event_type != EventType.PROCESS_EXEC:
            self.total_file_events += 1

        h_before, h_after, delta = resolve_event_entropy(event)
        canary_hit = event.event_type == EventType.CANARY_TOUCH or is_canary_path(
            event.file_path, canary_registry
        )

        self.window.append((event, h_after, delta, canary_hit))
        cutoff = event.timestamp - window_seconds
        while self.window and self.window[0][0].timestamp < cutoff:
            self.window.popleft()

        score, breakdown, signals = self._score_window(
            enable_archive_dampener=enable_archive_dampener,
            entropy_only_mode=entropy_only_mode,
        )

        if score >= self.peak_score:
            self.peak_score = score
            self.best_breakdown = breakdown
            for sig in signals:
                if sig not in self.triggered_signals:
                    self.triggered_signals.append(sig)

        if self.detection_ts is None and score >= isolate_threshold:
            self.detection_ts = event.timestamp
            self.files_touched_before_isolation = max(1, self.total_file_events)

    def _score_window(
        self,
        *,
        enable_archive_dampener: bool,
        entropy_only_mode: bool,
    ) -> tuple[float, SignalBreakdown, list[str]]:
        """Evaluate current sliding window into a normalized 0..100 risk score."""
        max_h = 0.0
        deltas: list[float] = []
        high_jumps = 0
        mutated_files: set[str] = set()
        dirs: set[str] = set()
        rename_burst = 0
        canary_hits = 0
        recovery_hits = 0
        build_only_hits = 0
        non_build_hits = 0

        for ev, h_after, delta, is_canary in self.window:
            max_h = max(max_h, h_after)
            if delta > 0:
                deltas.append(delta)

            norm_p = normalize_fs_path(ev.file_path)
            if ev.event_type in (
                EventType.FILE_WRITE,
                EventType.FILE_RENAME,
                EventType.FILE_DELETE,
                EventType.CANARY_TOUCH,
            ):
                if norm_p:
                    mutated_files.add(norm_p)
                    dirs.add(_parent_dir(norm_p))
                    if _is_build_or_log_path(norm_p):
                        build_only_hits += 1
                    else:
                        non_build_hits += 1

            if ev.event_type == EventType.FILE_WRITE and is_high_entropy_jump(h_after - delta, h_after):
                if not _is_build_or_log_path(norm_p):
                    high_jumps += 1

            if _is_suspicious_rename(ev):
                rename_burst += 1
            if is_canary:
                canary_hits += 1
            if ev.event_type == EventType.PROCESS_EXEC and _is_recovery_inhibit(ev.command_line):
                recovery_hits += 1

        mean_delta = round(sum(deltas) / len(deltas), 3) if deltas else 0.0

        # Single-archive output dampener prevents 7z/zip compression FPs
        single_archive = (
            enable_archive_dampener
            and len(mutated_files) <= 2
            and rename_burst == 0
            and canary_hits == 0
            and recovery_hits == 0
            and any(p.endswith(ARCHIVE_OUTPUT_SUFFIXES) for p in mutated_files)
        )

        if entropy_only_mode:
            # Naive baseline comparator: triggers directly on high-entropy writes without context
            raw = 75.0 if max_h >= 7.15 and build_only_hits >= 0 else 0.0
            signals = ["HIGH_ENTROPY_WRITE"] if raw > 0 else []
            bd = SignalBreakdown(
                max_entropy_after=round(max_h, 3),
                mean_entropy_delta=mean_delta,
                high_entropy_jump_count=high_jumps,
                unique_mutated_files=len(mutated_files),
                unique_directories=len(dirs),
                rename_burst_count=rename_burst,
                canary_hits=canary_hits,
                recovery_inhibit_hits=recovery_hits,
                single_archive_target_dampened=False,
            )
            return raw, bd, signals

        signals: list[str] = []
        score = 0.0

        if high_jumps > 0:
            score += min(35.0, high_jumps * 10.0)
            signals.append(f"ENTROPY_DELTA_BURST(x{high_jumps})")

        if non_build_hits > 0 and len(mutated_files) > 1:
            fanout = (len(mutated_files) - 1) * 4.0 + max(0, len(dirs) - 1) * 5.0
            score += min(25.0, fanout)
            if len(dirs) > 1:
                signals.append(f"CROSS_DIR_FANOUT({len(dirs)}_dirs)")

        if rename_burst > 0:
            score += min(25.0, rename_burst * 8.0)
            signals.append(f"RANSOM_EXTENSION_RENAME(x{rename_burst})")

        if canary_hits > 0:
            score += 45.0
            signals.append(f"CANARY_TRIPWIRE(x{canary_hits})")

        if recovery_hits > 0:
            score += 40.0
            signals.append("SHADOW_COPY_INHIBITION")

        if single_archive:
            score = max(0.0, score - 25.0)
            signals.append("ARCHIVE_SINGLE_TARGET_DAMPENED")

        score = round(min(100.0, max(0.0, score)), 1)
        breakdown = SignalBreakdown(
            max_entropy_after=round(max_h, 3),
            mean_entropy_delta=mean_delta,
            high_entropy_jump_count=high_jumps,
            unique_mutated_files=len(mutated_files),
            unique_directories=len(dirs),
            rename_burst_count=rename_burst,
            canary_hits=canary_hits,
            recovery_inhibit_hits=recovery_hits,
            single_archive_target_dampened=single_archive,
        )
        return score, breakdown, signals

    def finalize(self, isolate_threshold: float, throttle_threshold: float) -> ProcessRiskAssessment:
        """Convert accumulated state into a ProcessRiskAssessment."""
        if self.peak_score >= isolate_threshold:
            verdict = Verdict.ISOLATE_CRITICAL
        elif self.peak_score >= throttle_threshold:
            verdict = Verdict.SUSPICIOUS_THROTTLE
        else:
            verdict = Verdict.BENIGN

        total_files = max(1, self.total_file_events)
        if verdict != Verdict.BENIGN and self.detection_ts is not None:
            ttd = round(max(0.0, self.detection_ts - self.first_seen_ts), 2)
            touched = self.files_touched_before_isolation
            prevented = round(((total_files - touched) / total_files) * 100.0, 1) if total_files > touched else 0.0
        elif verdict == Verdict.SUSPICIOUS_THROTTLE:
            ttd = 0.0
            touched = self.total_file_events
            prevented = 0.0
        else:
            ttd = None
            touched = self.total_file_events
            prevented = 0.0

        mitre: list[str] = []
        if self.best_breakdown.high_entropy_jump_count > 0 or self.best_breakdown.rename_burst_count > 0:
            mitre.append("T1486 (Data Encrypted for Impact)")
        if self.best_breakdown.recovery_inhibit_hits > 0:
            mitre.append("T1490 (Inhibit System Recovery)")
        if self.best_breakdown.canary_hits > 0:
            mitre.append("T1083 (File and Directory Discovery / Canary Trigger)")

        if verdict == Verdict.ISOLATE_CRITICAL:
            action = f"Terminate PID {self.pid} ({self.process_name}), revoke SMB tokens, and quarantine host."
        elif verdict == Verdict.SUSPICIOUS_THROTTLE:
            action = f"Suspend/throttle I/O for PID {self.pid} pending SOC analyst verification."
        else:
            action = "No containment required; normal system/archive/build I/O profile."

        return ProcessRiskAssessment(
            pid=self.pid,
            process_name=self.process_name,
            process_path=self.process_path,
            label=self.label,
            verdict=verdict,
            risk_score=self.peak_score,
            first_seen_ts=self.first_seen_ts,
            detection_ts=self.detection_ts,
            time_to_detect_sec=ttd,
            files_touched_before_isolation=touched,
            total_files_in_stream=self.total_file_events,
            blast_radius_prevented_pct=prevented,
            triggered_signals=self.triggered_signals,
            breakdown=self.best_breakdown,
            mitre_techniques=mitre,
            recommended_action=action,
        )


def analyze_event_stream(
    events: list[TelemetryEvent],
    *,
    canary_registry: set[str] | None = None,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    isolate_threshold: float = DEFAULT_ISOLATE_THRESHOLD,
    throttle_threshold: float = DEFAULT_THROTTLE_THRESHOLD,
    enable_archive_dampener: bool = True,
    entropy_only_mode: bool = False,
) -> tuple[list[ProcessRiskAssessment], BenchmarkMetrics]:
    """Evaluate chronological telemetry stream and score each process for ransomware behavior."""
    registry = canary_registry or set()
    states: dict[tuple[int, str], ProcessMonitorState] = {}

    for ev in sorted(events, key=lambda e: e.timestamp):
        key = (ev.pid, ev.process_name)
        if key not in states:
            states[key] = ProcessMonitorState(ev)
        states[key].ingest(
            ev,
            canary_registry=registry,
            window_seconds=window_seconds,
            isolate_threshold=isolate_threshold,
            enable_archive_dampener=enable_archive_dampener,
            entropy_only_mode=entropy_only_mode,
        )

    assessments = [
        st.finalize(isolate_threshold=isolate_threshold, throttle_threshold=throttle_threshold)
        for st in states.values()
    ]
    assessments.sort(key=lambda a: (-a.risk_score, a.pid))

    mal = [a for a in assessments if a.label == "malicious"]
    ben = [a for a in assessments if a.label == "benign"]
    # When labels are absent, count isolated processes cleanly without breaking metrics
    tp = sum(1 for a in mal if a.verdict == Verdict.ISOLATE_CRITICAL)
    fn = len(mal) - tp
    fp = sum(1 for a in ben if a.verdict != Verdict.BENIGN)

    det_rate = round((tp / len(mal)) * 100.0, 1) if mal else 100.0
    fpr = round((fp / len(ben)) * 100.0, 1) if ben else 0.0

    ttds = [a.time_to_detect_sec for a in mal if a.time_to_detect_sec is not None]
    avg_ttd = round(sum(ttds) / len(ttds), 2) if ttds else None

    savings = [a.blast_radius_prevented_pct for a in mal if a.verdict == Verdict.ISOLATE_CRITICAL]
    avg_saved = round(sum(savings) / len(savings), 1) if savings else None

    metrics = BenchmarkMetrics(
        total_processes_evaluated=len(assessments),
        malicious_processes=len(mal),
        benign_processes=len(ben),
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        detection_rate_pct=det_rate,
        false_positive_rate_pct=fpr,
        avg_time_to_detect_sec=avg_ttd,
        avg_blast_radius_prevented_pct=avg_saved,
    )
    return assessments, metrics
