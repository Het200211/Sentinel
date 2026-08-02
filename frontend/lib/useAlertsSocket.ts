"use client";

import { useEffect, useRef } from "react";
import { WS_BASE } from "./api";
import type { Alert } from "./types";

type AlertCreatedEvent = { type: "alert.created"; alert: Alert };

/** Subscribes to `/ws/alerts` (app/api/ws.py) and invokes `onAlert` for
 * every `alert.created` event pushed by the backend as new alerts land
 * (§9: "live updates via WebSocket as new alerts land"). Reconnects with
 * a fixed backoff on disconnect since a demo browser tab left open for a
 * while, or a backend restart during development, shouldn't permanently
 * kill live updates.
 */
export function useAlertsSocket(onAlert: (alert: Alert) => void) {
  const onAlertRef = useRef(onAlert);
  useEffect(() => {
    onAlertRef.current = onAlert;
  }, [onAlert]);

  useEffect(() => {
    let socket: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let cancelled = false;

    function connect() {
      if (cancelled) return;
      socket = new WebSocket(`${WS_BASE}/ws/alerts`);
      socket.onmessage = (event) => {
        try {
          const parsed = JSON.parse(event.data) as AlertCreatedEvent;
          if (parsed.type === "alert.created") {
            onAlertRef.current(parsed.alert);
          }
        } catch {
          // ignore malformed frames rather than crashing the UI
        }
      };
      socket.onclose = () => {
        if (!cancelled) {
          reconnectTimer = setTimeout(connect, 3000);
        }
      };
      socket.onerror = () => {
        socket?.close();
      };
    }

    connect();

    return () => {
      cancelled = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      socket?.close();
    };
  }, []);
}
