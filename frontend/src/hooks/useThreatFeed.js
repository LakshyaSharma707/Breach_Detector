import { useCallback, useEffect, useRef, useState } from "react";

const WS_URL = import.meta.env.VITE_WS_URL || "ws://localhost:8000/ws";
const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";
const MAX_EVENTS = 60;
const MAX_THREATS = 80;

export function useThreatFeed() {
  const [connected, setConnected] = useState(false);
  const [events, setEvents] = useState([]);
  const [threats, setThreats] = useState([]);
  const socketRef = useRef(null);
  const retryRef = useRef(0);

  useEffect(() => {
    let cancelled = false;

    function connect() {
      const ws = new WebSocket(WS_URL);
      socketRef.current = ws;

      ws.onopen = () => {
        if (cancelled) return;
        setConnected(true);
        retryRef.current = 0;
      };

      ws.onmessage = (msg) => {
        if (cancelled) return;
        try {
          const payload = JSON.parse(msg.data);
          if (payload.type === "event") {
            setEvents((prev) => [payload.event, ...prev].slice(0, MAX_EVENTS));
          } else if (payload.type === "threat") {
            setThreats((prev) => [payload.threat, ...prev].slice(0, MAX_THREATS));
          } else if (payload.type === "remediation") {
            setThreats((prev) =>
              prev.map((t) =>
                t.id === payload.threat_id
                  ? {
                      ...t,
                      remediated: true,
                      remediation_action: payload.action,
                      remediated_at: payload.remediated_at,
                    }
                  : t
              )
            );
          }
        } catch (err) {
          console.error("bad ws payload", err);
        }
      };

      ws.onclose = () => {
        if (cancelled) return;
        setConnected(false);
        // simple backoff reconnect, useful when the backend restarts
        const delay = Math.min(5000, 500 * 2 ** retryRef.current);
        retryRef.current += 1;
        setTimeout(() => {
          if (!cancelled) connect();
        }, delay);
      };

      ws.onerror = () => {
        ws.close();
      };
    }

    connect();
    return () => {
      cancelled = true;
      socketRef.current?.close();
    };
  }, []);

  // Manually trigger a specific attack pattern via the backend so judges
  // can watch the detection engine fire on demand instead of waiting for
  // the background simulator to roll one randomly.
  const injectAttack = useCallback(async (pattern) => {
    const res = await fetch(`${API_URL}/api/inject`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pattern }),
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || `injection failed (${res.status})`);
    }
    return res.json();
    // note: we don't need to touch state here — the same event/threat
    // also arrives over the WebSocket broadcast and lands in the feed
    // the normal way, so every client (not just the one that clicked)
    // sees it.
  }, []);

  // Simulated SOC response: mark a threat as handled. Optimistically
  // updates local state immediately so the button feels instant; the
  // WebSocket "remediation" broadcast keeps every other connected
  // dashboard in sync too.
  const remediateThreat = useCallback(async (threatId, action) => {
    setThreats((prev) =>
      prev.map((t) =>
        t.id === threatId ? { ...t, remediated: true, remediation_action: action } : t
      )
    );
    const res = await fetch(`${API_URL}/api/threats/${threatId}/remediate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action }),
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || `remediation failed (${res.status})`);
    }
    return res.json();
  }, []);

  return { connected, events, threats, injectAttack, remediateThreat };
}
