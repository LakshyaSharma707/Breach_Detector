"""
Simulates a company network under continuous, mostly-benign traffic with
periodically injected attack patterns (brute force, port scan, data
exfiltration, malware beacon, privilege escalation).

This is intentionally self-contained (no external data sources) so the
whole project runs offline and deterministically enough to demo.
"""
from __future__ import annotations

import random
import uuid
from datetime import datetime, timezone

from .models import EventType, SecurityEvent

USERS = ["arjun.mehta", "priya.singh", "svc_backup", "dev_ci", "guest",
          "admin", "rohan.k", "neha.iyer"]
HOSTS = ["WEB-01", "WEB-02", "DB-PRIMARY", "DB-REPLICA", "APP-03",
          "VPN-GATEWAY", "FILE-SRV", "CI-RUNNER"]
INTERNAL_SUBNET = "10.20.{}.{}"
EXTERNAL_IPS = [
    "185.220.101.7", "45.155.205.233", "91.243.85.12", "103.75.201.4",
    "198.51.100.23", "203.0.113.88",
]

ATTACK_PATTERNS = [
    "brute_force", "port_scan", "exfiltration", "malware_beacon",
    "privilege_escalation",
]


def _internal_ip() -> str:
    return INTERNAL_SUBNET.format(random.randint(1, 20), random.randint(2, 254))


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _base_event(event_type: EventType, **kwargs) -> SecurityEvent:
    return SecurityEvent(
        id=str(uuid.uuid4()),
        timestamp=_now(),
        event_type=event_type,
        source_ip=kwargs.pop("source_ip", _internal_ip()),
        dest_ip=kwargs.pop("dest_ip", _internal_ip()),
        user=kwargs.pop("user", random.choice(USERS)),
        host=kwargs.pop("host", random.choice(HOSTS)),
        detail=kwargs.pop("detail", ""),
        features=kwargs.pop("features", {}),
    )


def benign_event() -> SecurityEvent:
    """A normal, everyday event — the vast majority of traffic."""
    choice = random.random()
    if choice < 0.35:
        return _base_event(
            EventType.LOGIN,
            detail="successful login",
            features={"failed_attempts": 0, "unusual_hour": False,
                      "new_device": random.random() < 0.05},
        )
    elif choice < 0.6:
        return _base_event(
            EventType.NETWORK,
            detail="routine internal traffic",
            features={"bytes_out": random.randint(500, 50_000),
                      "connections_per_min": random.randint(1, 8)},
        )
    elif choice < 0.8:
        return _base_event(
            EventType.FILE,
            detail="file read/write",
            features={"bytes_out": random.randint(100, 20_000),
                      "sensitive_path": False},
        )
    elif choice < 0.93:
        return _base_event(
            EventType.PROCESS,
            detail="process started",
            features={"known_binary": True, "spawned_shell": False},
        )
    else:
        return _base_event(
            EventType.DNS,
            dest_ip=random.choice(EXTERNAL_IPS),
            detail="dns lookup",
            features={"domain_entropy": round(random.uniform(1.5, 3.0), 2),
                      "newly_registered": False},
        )


def attack_event(pattern: str | None = None) -> SecurityEvent:
    """An event that is part of an injected attack pattern."""
    pattern = pattern or random.choice(ATTACK_PATTERNS)
    attacker_ip = random.choice(EXTERNAL_IPS)

    if pattern == "brute_force":
        return _base_event(
            EventType.LOGIN,
            source_ip=attacker_ip,
            user=random.choice(["admin", "root", "administrator"]),
            detail="failed login attempt",
            features={"failed_attempts": random.randint(8, 40),
                      "unusual_hour": True, "new_device": True},
        )
    if pattern == "port_scan":
        return _base_event(
            EventType.NETWORK,
            source_ip=attacker_ip,
            detail="sequential port probe",
            features={"bytes_out": random.randint(20, 200),
                      "connections_per_min": random.randint(50, 400),
                      "distinct_ports": random.randint(30, 500)},
        )
    if pattern == "exfiltration":
        return _base_event(
            EventType.FILE,
            dest_ip=attacker_ip,
            detail="large outbound transfer of sensitive file",
            features={"bytes_out": random.randint(5_000_000, 90_000_000),
                      "sensitive_path": True},
        )
    if pattern == "malware_beacon":
        return _base_event(
            EventType.DNS,
            dest_ip=attacker_ip,
            detail="beacon-like periodic dns callback",
            features={"domain_entropy": round(random.uniform(3.6, 4.8), 2),
                      "newly_registered": True},
        )
    if pattern == "privilege_escalation":
        return _base_event(
            EventType.PROCESS,
            user=random.choice(["svc_backup", "guest", "dev_ci"]),
            detail="unexpected privilege escalation to root/admin",
            features={"known_binary": False, "spawned_shell": True},
        )
    return benign_event()


def next_event(attack_probability: float = 0.08) -> SecurityEvent:
    """Draw the next event: mostly benign, occasionally an attack."""
    if random.random() < attack_probability:
        return attack_event()
    return benign_event()
