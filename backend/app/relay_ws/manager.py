"""Zero-knowledge WebSocket connection manager and ciphertext wire-tap log."""

from __future__ import annotations

from typing import Any, Dict, List
from fastapi import WebSocket


class RelayManager:
    """Forwards sealed ciphertext packets between nodes without ever holding private keys."""

    def __init__(self, max_history: int = 100) -> None:
        self._connections: Dict[str, List[WebSocket]] = {}
        self._wire_log: List[Dict[str, Any]] = []
        self._max_history = max_history

    async def connect(self, node_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections.setdefault(node_id, []).append(websocket)

    def disconnect(self, node_id: str, websocket: WebSocket) -> None:
        conns = self._connections.get(node_id, [])
        if websocket in conns:
            conns.remove(websocket)
        if not conns and node_id in self._connections:
            del self._connections[node_id]

    def online_nodes(self) -> List[str]:
        return sorted(self._connections.keys())

    def record_packet(self, packet: Dict[str, Any]) -> Dict[str, Any]:
        self._wire_log.append(packet)
        if len(self._wire_log) > self._max_history:
            self._wire_log = self._wire_log[-self._max_history :]
        return packet

    def list_packets(self) -> List[Dict[str, Any]]:
        return list(self._wire_log)

    def clear_packets(self) -> None:
        self._wire_log.clear()

    async def relay_packet(self, packet: Dict[str, Any]) -> None:
        """Record ciphertext packet and push to all connected sockets (receiver + observers)."""
        self.record_packet(packet)
        payload = {"type": "ciphertext_packet", "packet": packet}
        dead: List[tuple[str, WebSocket]] = []
        for node_id, sockets in list(self._connections.items()):
            for ws in list(sockets):
                try:
                    await ws.send_json(payload)
                except Exception:
                    dead.append((node_id, ws))
        for node_id, ws in dead:
            self.disconnect(node_id, ws)
