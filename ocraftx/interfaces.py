from __future__ import annotations
from .deps import Dict, HAS_PSUTIL, List, Optional, psutil, socket, uuid

# ════════════════════════════════════════════════════════════════════════════
#   INTERFACE UTILITY
# ════════════════════════════════════════════════════════════════════════════

def get_interfaces() -> List[Dict[str, str]]:
    """Return list of dicts {name, ip, mac, status} for all non-loopback ifaces."""
    ifaces = []
    if HAS_PSUTIL:
        try:
            addrs = psutil.net_if_addrs()
            stats = psutil.net_if_stats()
            for name, addr_list in addrs.items():
                if name == "lo":
                    continue
                ip  = ""
                mac = ""
                for a in addr_list:
                    if a.family == socket.AF_INET:
                        ip = a.address
                    elif a.family == psutil.AF_LINK:
                        mac = a.address
                up = stats.get(name)
                status = "UP" if up and up.isup else "DOWN"
                ifaces.append({"name": name, "ip": ip, "mac": mac, "status": status})
            return ifaces
        except Exception:
            pass

    # Fallback: parse /proc/net/dev on Linux
    try:
        with open("/proc/net/dev") as f:
            lines = f.readlines()[2:]
        for line in lines:
            name = line.split(":")[0].strip()
            if name and name != "lo":
                ifaces.append({"name": name, "ip": "", "mac": "", "status": "?"})
    except Exception:
        pass

    return ifaces


def get_local_ip() -> Optional[str]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        try:
            ip = socket.gethostbyname(socket.gethostname())
            return ip if ip != "127.0.0.1" else None
        except OSError:
            return None


def get_local_mac() -> Optional[str]:
    try:
        mac_int = uuid.getnode()
        if mac_int >> 40 & 1:
            return None
        mac_hex = f"{mac_int:012x}"
        return ":".join(mac_hex[i:i+2] for i in range(0, 12, 2))
    except Exception:
        return None
