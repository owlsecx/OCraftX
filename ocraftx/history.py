from __future__ import annotations
from .deps import List, Optional, datetime, deque, hashlib, threading
from .constants import HISTORY_MAX

# ════════════════════════════════════════════════════════════════════════════
#   SESSION HISTORY
# ════════════════════════════════════════════════════════════════════════════

class SessionHistory:
    def __init__(self):
        self._entries: deque = deque(maxlen=HISTORY_MAX)
        self._lock = threading.Lock()

    def add(self, proto: str, params: dict, packet: bytes) -> str:
        ts  = datetime.now().strftime("%H:%M:%S")
        sha = hashlib.md5(packet).hexdigest()[:8].upper()
        entry = {
            "id":     sha,
            "ts":     ts,
            "proto":  proto,
            "size":   len(packet),
            "params": params,
            "packet": packet,
        }
        with self._lock:
            self._entries.appendleft(entry)
        return sha

    def all(self) -> List[dict]:
        with self._lock:
            return list(self._entries)

    def get(self, sha: str) -> Optional[dict]:
        with self._lock:
            for e in self._entries:
                if e["id"] == sha:
                    return e
        return None

    def remove(self, sha: str) -> bool:
        with self._lock:
            for i, e in enumerate(self._entries):
                if e["id"] == sha:
                    del self._entries[i]
                    return True
        return False

    def clear(self):
        with self._lock:
            self._entries.clear()
