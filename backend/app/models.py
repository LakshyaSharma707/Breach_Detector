"""
Data models shared across the simulator, detector, and API layer.
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class EventType(str, Enum):
    LOGIN = "login"
    NETWORK = "network"
    FILE = "file"
    PROCESS = "process"
    MALWARE = "malware"
    DNS = "dns"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityEvent(BaseModel):
    """A single raw event coming off the simulated network."""

    id: str
    timestamp: datetime
    event_type: EventType
    source_ip: str
    dest_ip: Optional[str] = None
    user: Optional[str] = None
    host: str
    detail: str
    # raw numeric features used by the detector (bytes transferred, failed
    # attempts, unusual hour flag, etc.) — kept generic so the detector can
    # be extended without changing the wire format.
    features: dict = Field(default_factory=dict)


class RemediationAction(str, Enum):
    BLOCK_IP = "block_ip"
    ISOLATE_HOST = "isolate_host"


class Threat(BaseModel):
    """An event (or cluster of events) the detector has flagged."""

    id: str
    timestamp: datetime
    event: SecurityEvent
    severity: Severity
    score: float  # 0-100 risk score
    category: str
    reason: str  # short human-readable explanation
    contributing_signals: list[str] = Field(default_factory=list)
    requires_immediate_attention: bool = False
    injected: bool = False  # True if manually triggered by an analyst/judge

    # simulated SOC response — filled in once an analyst acts on the threat
    remediated: bool = False
    remediation_action: Optional[RemediationAction] = None
    remediated_at: Optional[datetime] = None


class Stats(BaseModel):
    total_events: int
    total_threats: int
    critical: int
    high: int
    medium: int
    low: int
    avg_detection_ms: float
