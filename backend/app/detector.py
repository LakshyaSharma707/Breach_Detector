"""
Rule + heuristic based anomaly detection engine.

Each incoming SecurityEvent is scored 0-100 by summing weighted "signals"
that fire when a feature crosses a threshold learned from a rolling
baseline (mean/std of recent benign-looking traffic per source_ip). This
keeps the engine explainable — every score can be traced back to the
specific signals that fired, which is what the dashboard shows the
analyst.
"""
from __future__ import annotations

import statistics
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone

from .models import EventType, SecurityEvent, Severity, Threat


class RollingBaseline:
    """Keeps a small rolling window of numeric feature values per key
    (e.g. per source_ip) so we can flag values that deviate from what's
    "normal" for that key, instead of using one global fixed threshold."""

    def __init__(self, window: int = 40):
        self.window = window
        self._data: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=window))

    def update_and_score(self, key: str, value: float) -> float:
        """Returns a z-score-like deviation for `value` against history for
        `key`, then records the value."""
        history = self._data[key]
        if len(history) < 5:
            z = 0.0
        else:
            mean = statistics.mean(history)
            stdev = statistics.pstdev(history) or 1.0
            z = (value - mean) / stdev
        history.append(value)
        return z


class DetectionEngine:
    def __init__(self):
        self._baselines = {
            "bytes_out": RollingBaseline(),
            "connections_per_min": RollingBaseline(),
            "failed_attempts": RollingBaseline(),
        }
        self._recent_fail_counts: dict[str, int] = defaultdict(int)
        self._detection_times_ms: deque[float] = deque(maxlen=200)

    # -- public API -----------------------------------------------------

    def evaluate(self, event: SecurityEvent) -> Threat | None:
        start = time.perf_counter()
        score = 0.0
        signals: list[str] = []
        category = "informational"

        f = event.features

        if event.event_type == EventType.LOGIN:
            failed = f.get("failed_attempts", 0)
            if failed >= 5:
                pts = min(40, failed * 2)
                score += pts
                signals.append(f"{failed} failed login attempts from {event.source_ip}")
                category = "credential attack"
            if f.get("unusual_hour"):
                score += 10
                signals.append("login occurred at an unusual hour")
            if f.get("new_device") and failed >= 5:
                score += 10
                signals.append("attempted from a previously unseen device")

        elif event.event_type == EventType.NETWORK:
            conns = f.get("connections_per_min", 0)
            z = self._baselines["connections_per_min"].update_and_score(
                event.source_ip, conns
            )
            if conns > 40 or z > 3:
                score += min(45, conns / 10)
                signals.append(
                    f"connection rate {conns}/min is far above baseline for {event.source_ip}"
                )
                category = "reconnaissance"
            distinct_ports = f.get("distinct_ports", 0)
            if distinct_ports > 20:
                score += min(30, distinct_ports / 15)
                signals.append(f"probed {distinct_ports} distinct ports")
                category = "port scan"

        elif event.event_type == EventType.FILE:
            bytes_out = f.get("bytes_out", 0)
            z = self._baselines["bytes_out"].update_and_score(event.host, bytes_out)
            if bytes_out > 1_000_000:
                score += min(50, bytes_out / 1_000_000 * 5)
                signals.append(f"unusually large transfer ({bytes_out / 1e6:.1f} MB)")
                category = "data exfiltration"
            elif z > 3:
                score += 15
                signals.append("transfer size deviates sharply from host baseline")
            if f.get("sensitive_path"):
                score += 20
                signals.append("access to a sensitive/restricted path")
                category = "data exfiltration"

        elif event.event_type == EventType.PROCESS:
            if not f.get("known_binary", True):
                score += 20
                signals.append("process binary not on the known-good list")
                category = "suspicious process"
            if f.get("spawned_shell"):
                score += 35
                signals.append("process spawned an interactive shell")
                category = "privilege escalation"

        elif event.event_type == EventType.DNS:
            entropy = f.get("domain_entropy", 0)
            if entropy > 3.4:
                score += min(35, (entropy - 3.0) * 25)
                signals.append(f"queried domain with high entropy ({entropy}) — looks generated")
                category = "malware C2"
            if f.get("newly_registered"):
                score += 15
                signals.append("destination domain was newly registered")
                category = "malware C2"

        score = max(0.0, min(100.0, score))
        elapsed_ms = (time.perf_counter() - start) * 1000
        self._detection_times_ms.append(elapsed_ms)

        if score < 15 or not signals:
            return None  # not worth flagging

        return Threat(
            id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            event=event,
            severity=self._severity_for(score),
            score=round(score, 1),
            category=category,
            reason=signals[0],
            contributing_signals=signals,
            requires_immediate_attention=score >= 70,
        )

    @property
    def avg_detection_ms(self) -> float:
        if not self._detection_times_ms:
            return 0.0
        return round(statistics.mean(self._detection_times_ms), 3)

    # -- helpers ----------------------------------------------------------

    @staticmethod
    def _severity_for(score: float) -> Severity:
        if score >= 85:
            return Severity.CRITICAL
        if score >= 65:
            return Severity.HIGH
        if score >= 40:
            return Severity.MEDIUM
        if score >= 15:
            return Severity.LOW
        return Severity.INFO
