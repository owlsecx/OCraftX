from __future__ import annotations
from .deps import socket, threading

# ════════════════════════════════════════════════════════════════════════════
#   PACKET CAPTURE (AF_PACKET, Linux only)
# ════════════════════════════════════════════════════════════════════════════

class LiveCapture:
    def __init__(self, iface: str, callback, max_pkts: int = 200):
        self._iface    = iface
        self._cb       = callback
        self._max      = max_pkts
        self._running  = False
        self._thread   = None
        self._count    = 0

    def start(self):
        if self._running:
            return
        self._running = True
        self._count   = 0
        self._thread  = threading.Thread(target=self._capture_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False

    def _capture_loop(self):
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                              socket.htons(0x0003))
            try:
                s.bind((self._iface, 0))
                s.settimeout(1.0)
                while self._running and self._count < self._max:
                    try:
                        data, _ = s.recvfrom(65535)
                    except socket.timeout:
                        continue
                    self._count += 1
                    self._cb(data, self._count)
            finally:
                s.close()
            if self._running:
                self._cb(None, 0)       # packet limit reached
        except PermissionError:
            self._cb(None, -1)
        except OSError as e:
            self._cb(None, -2)
        finally:
            self._running = False
