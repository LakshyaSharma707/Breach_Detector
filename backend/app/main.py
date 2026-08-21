"""
FastAPI backend for "The 60-Second Breach".

- Runs a background task that generates simulated network/system events.
- Every event is scored by the DetectionEngine.
- Events + any resulting threats are pushed to connected clients over a
  WebSocket, and also kept in an in-memory ring buffer for REST access
  (handy for a first paint / page refresh, or for judges hitting the API
  directly with curl).
"""
from __future__ import annotations

import asyncio
import json
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from .detector import DetectionEngine
from .models import RemediationAction, SecurityEvent, Severity, Stats, Threat
from .simulator import ATTACK_PATTERNS, attack_event, next_event

EVENT_HISTORY_SIZE = 500
THREAT_HISTORY_SIZE = 300
TICK_SECONDS = 0.6  # simulated event arrival rate

engine = DetectionEngine()
event_history: deque[SecurityEvent] = deque(maxlen=EVENT_HISTORY_SIZE)
threat_history: deque[Threat] = deque(maxlen=THREAT_HISTORY_SIZE)
connected_clients: set[WebSocket] = set()

severity_counts: dict[str, int] = {s.value: 0 for s in Severity}
total_events = 0


def _json_default(o):
    if isinstance(o, datetime):
        return o.isoformat()
    return str(o)


async def broadcast(payload: dict) -> None:
    if not connected_clients:
        return
    message = json.dumps(payload, default=_json_default)
    dead = []
    for ws in connected_clients:
        try:
            await ws.send_text(message)
        except Exception:
            dead.append(ws)
    for ws in dead:
        connected_clients.discard(ws)


async def _process_event(event: SecurityEvent, injected: bool = False) -> Threat | None:
    """Score one event, record it, broadcast it, and — if it's flagged —
    record + broadcast the resulting threat. Shared by the background
    simulator loop and the manual injection endpoint so both paths behave
    identically."""
    global total_events
    total_events += 1
    event_history.append(event)
    await broadcast({"type": "event", "event": event.model_dump()})

    threat = engine.evaluate(event)
    if threat:
        if injected:
            threat.injected = True
        threat_history.append(threat)
        severity_counts[threat.severity.value] += 1
        await broadcast({"type": "threat", "threat": threat.model_dump()})
    return threat


async def event_loop() -> None:
    """Background task: continuously generate + evaluate + broadcast events."""
    while True:
        await _process_event(next_event())
        await asyncio.sleep(TICK_SECONDS)


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(event_loop())
    yield
    task.cancel()


app = FastAPI(title="60-Second Breach — Threat Monitor", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/stats", response_model=Stats)
def stats():
    return Stats(
        total_events=total_events,
        total_threats=len(threat_history),
        critical=severity_counts.get("critical", 0),
        high=severity_counts.get("high", 0),
        medium=severity_counts.get("medium", 0),
        low=severity_counts.get("low", 0),
        avg_detection_ms=engine.avg_detection_ms,
    )


@app.get("/api/threats")
def threats(limit: int = 50):
    items = list(threat_history)[-limit:]
    return list(reversed(items))


@app.get("/api/events")
def events(limit: int = 50):
    items = list(event_history)[-limit:]
    return list(reversed(items))


@app.get("/api/attack-patterns")
def attack_patterns():
    """Lets the frontend build its injection buttons from a single source
    of truth instead of hard-coding the pattern list twice."""
    return {"patterns": ATTACK_PATTERNS}


class InjectRequest(BaseModel):
    pattern: str


@app.post("/api/inject")
async def inject_attack(body: InjectRequest):
    """Manually fire a specific attack pattern on demand — lets a judge or
    analyst trigger the detection engine live instead of waiting for the
    background simulator to randomly roll one."""
    if body.pattern not in ATTACK_PATTERNS:
        raise HTTPException(
            status_code=400,
            detail=f"unknown pattern '{body.pattern}'. valid: {ATTACK_PATTERNS}",
        )
    event = attack_event(body.pattern)
    threat = await _process_event(event, injected=True)
    return {
        "event": event.model_dump(),
        "threat": threat.model_dump() if threat else None,
    }


class RemediateRequest(BaseModel):
    action: RemediationAction


@app.post("/api/threats/{threat_id}/remediate")
async def remediate_threat(threat_id: str, body: RemediateRequest):
    """Simulated SOC response — marks a threat as handled (block the
    source IP / isolate the affected host). No real network action is
    taken; this closes the find -> understand -> fix loop for the demo."""
    for threat in threat_history:
        if threat.id == threat_id:
            threat.remediated = True
            threat.remediation_action = body.action
            threat.remediated_at = datetime.now(threat.timestamp.tzinfo)
            await broadcast(
                {
                    "type": "remediation",
                    "threat_id": threat.id,
                    "action": body.action.value,
                    "remediated_at": threat.remediated_at,
                }
            )
            return threat
    raise HTTPException(status_code=404, detail="threat not found")


@app.websocket("/ws")
async def ws_endpoint(websocket: WebSocket):
    await websocket.accept()
    connected_clients.add(websocket)
    try:
        # send a small backlog so the dashboard isn't empty on connect
        for event in list(event_history)[-30:]:
            await websocket.send_text(
                json.dumps({"type": "event", "event": event.model_dump()}, default=_json_default)
            )
        for threat in list(threat_history)[-30:]:
            await websocket.send_text(
                json.dumps({"type": "threat", "threat": threat.model_dump()}, default=_json_default)
            )
        while True:
            # We don't need client -> server messages, but keep the socket
            # alive and detect disconnects.
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        connected_clients.discard(websocket)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
