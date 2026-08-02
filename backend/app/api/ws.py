"""In-process WebSocket broadcaster for live alert-queue updates (§9:
"Alert Queue view ... live updates via WebSocket as new alerts land").

Deliberately simple for a single-process demo deployment: an in-memory
list of connected sockets, no external pub/sub broker. Documented
deviation from a production design (which would use Redis pub/sub or
similar to fan out across multiple backend workers) — noted in
PROGRESS.md/README known-limitations, not hidden.
"""
import asyncio
import json
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

router = APIRouter(tags=["websocket"])


class ConnectionManager:
    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections.add(websocket)

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(websocket)

    async def broadcast(self, event: dict[str, Any]) -> None:
        """Send `event` (JSON-serializable) to every connected client.
        Dead sockets are dropped silently rather than raising — a
        disconnected demo browser tab must never break alert ingestion.
        """
        message = json.dumps(event, default=str)
        async with self._lock:
            targets = list(self._connections)
        for ws in targets:
            try:
                await ws.send_text(message)
            except Exception:  # noqa: BLE001 - best-effort fan-out
                await self.disconnect(ws)


manager = ConnectionManager()


@router.websocket("/ws/alerts")
async def alerts_ws(websocket: WebSocket):
    """Clients connect here to receive `{"type": "alert.created", "alert": {...}}`
    events in real time as new alerts are ingested (via /generator/run or
    /alerts/ingest). No inbound messages are expected from the client;
    this is a push-only channel for the demo Alert Queue view.
    """
    await manager.connect(websocket)
    try:
        while True:
            # We don't expect client messages, but we must keep reading
            # to detect disconnects promptly.
            await websocket.receive_text()
    except WebSocketDisconnect:
        await manager.disconnect(websocket)
