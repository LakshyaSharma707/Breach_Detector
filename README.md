# The 60-Second Breach — Real-Time Threat Monitor

Built for the **Recurz** hackathon, Cybersecurity track: *"The 60-Second Breach."*

A simulated company network streams login, network, file, process, and DNS
events. A lightweight, **explainable** detection engine scores each event
against a rolling per-source baseline, assigns a severity, and streams
flagged threats to a live dashboard — with the reasoning shown, not a black
box.

## Project structure

```
breach-detector/
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py          # FastAPI app: WebSocket stream + REST endpoints
│   │   ├── simulator.py     # generates benign + attack-pattern events
│   │   ├── detector.py      # scoring engine: severity + explanation
│   │   └── models.py        # pydantic schemas (Event, Threat, Stats)
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── SweepDial.jsx     # 60s radar-sweep visual (signature element)
│   │   │   ├── StatsBar.jsx
│   │   │   ├── EventFeed.jsx
│   │   │   └── ThreatPanel.jsx
│   │   ├── hooks/
│   │   │   └── useThreatFeed.js  # WebSocket connection + reconnect logic
│   │   ├── App.jsx
│   │   ├── main.jsx
│   │   └── index.css
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
└── README.md
```

## How it satisfies the brief

| Requirement | Where |
|---|---|
| Monitors simulated network/system activity in real time | `simulator.py` generates an event every ~0.6s; `main.py` streams it over WebSocket |
| Detects unusual behavior | `detector.py` — per-source rolling baselines + rule thresholds (failed logins, port scan rate, exfil volume, DNS entropy, shell spawns) |
| Identifies critical threats within 60 seconds | Detection runs synchronously per event (sub-millisecond); the dashboard's **radar sweep** dial is a literal 60-second window showing what's landed recently |
| Clear view of what's happening / what's suspicious | Live event feed (all traffic) + separate prioritized Threat panel (flagged only, sorted critical → low) |
| Explanation of why an event was flagged | Every `Threat` carries a `reason` + full list of `contributing_signals`, rendered on each threat card |
| Trigger the engine on demand for a live demo | `POST /api/inject` (`simulator.attack_event(pattern)`) + the **"Inject attack scenario"** buttons in the UI |
| Close the find → understand → fix loop | `POST /api/threats/{id}/remediate` + **Block IP / Isolate Host** buttons on each threat card |

## Step-by-step: run it locally

### 1. Backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Verify it's alive: open `http://localhost:8000/api/health` → `{"status": "ok"}`.
You can also check `http://localhost:8000/api/stats` and `/api/threats`.

### 2. Frontend

In a second terminal:

```bash
cd frontend
npm install
cp .env.example .env      # points VITE_WS_URL at ws://localhost:8000/ws
npm run dev
```

Open `http://localhost:5173`. Events should start streaming immediately;
threats appear in the right-hand panel as they're detected, and on the
radar dial for 60 seconds after detection.

### 3. Demo script (for judges)

1. Show the live event feed scrolling — "this is the simulated network."
2. Point at the radar dial — "anything that lit up in the last 60 seconds
   is still on here; it's how we make the 60-second detection window
   visible, not just a claim in a README."
3. Click **"Inject SSH Brute Force"** (or any pattern) in the injector
   panel — the corresponding threat appears in the panel and on the dial
   within a second, tagged `injected` so it's clear it was triggered live
   rather than cherry-picked from the random stream.
4. Click through that threat card — read out the `reason` and the
   `contributing_signals` list to show the score isn't a black box.
5. Click **Block IP** or **Isolate Host** on the card — it flips to a
   "✓ remediated" state, closing the find → understand → fix → verify
   loop the brief asks for. (This is a simulated action — no real network
   call is made — but the workflow and API shape are real.)
6. Mention the stats bar (top) for aggregate posture: total events vs.
   flagged threats, severity breakdown, and (via `/api/stats`) average
   detection latency in milliseconds.

## Extending it (good next steps if you have time left)

- **Persistence**: swap the in-memory `deque` buffers in `main.py` for
  SQLite/Postgres so history survives a restart.
- **Real data**: replace `simulator.py`'s `next_event()` with a reader over
  real log files (e.g. auth.log, nginx access logs) — the `SecurityEvent`
  schema and `detector.py` don't need to change.
- **Smarter detection**: `detector.py` is intentionally rule/heuristic
  based for explainability and a fast demo. A stretch goal is layering in
  an isolation-forest or clustering model on top of the same `features`
  dict and keeping the rule engine as a fallback/explainer.
- **Auth & multi-tenant**: add a login screen and scope events per
  simulated "company" if you want to demo isolation between orgs.
- **Alerting**: add a webhook/email hook in `main.py`'s `event_loop()`
  for anything scoring above, say, 85.

## Tech stack

- **Backend**: FastAPI, WebSockets, Pydantic — pure Python, no external
  services required, runs fully offline.
- **Frontend**: React 18 + Vite, no UI framework dependency (hand-rolled
  CSS design system in `index.css`) so it stays fast to iterate on during
  judging.
