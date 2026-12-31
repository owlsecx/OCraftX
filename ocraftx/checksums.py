from __future__ import annotations
from .deps import List, socket, struct, time

# ════════════════════════════════════════════════════════════════════════════
#   CHECKSUM UTILITIES
# ════════════════════════════════════════════════════════════════════════════

def _checksum(data: bytes) -> int:
    """Standard internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _ip_checksum(ip_header_bytes: bytes) -> int:
    return _checksum(ip_header_bytes)


def _icmp_checksum(icmp_bytes: bytes) -> int:
    return _checksum(icmp_bytes)


def _tcp_checksum(src_ip: str, dst_ip: str, tcp_segment: bytes) -> int:
    pseudo = (
        socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
        + b"\x00\x06"
        + struct.pack("!H", len(tcp_segment))
    )
    return _checksum(pseudo + tcp_segment)


def _udp_checksum(src_ip: str, dst_ip: str, udp_segment: bytes) -> int:
    pseudo = (
        socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
        + b"\x00\x11"
        + struct.pack("!H", len(udp_segment))
    )
    return _checksum(pseudo + udp_segment) or 0xFFFF   # 0 would mean "none"


def write_pcap(path: str, frames: List[bytes], link_type: int = 1) -> int:
    """Write Ethernet frames to a libpcap file (LINKTYPE_ETHERNET=1). Returns count."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link_type))
        now = time.time()
        for fr in frames:
            sec  = int(now)
            usec = int((now - sec) * 1_000_000)
            f.write(struct.pack("<IIII", sec, usec, len(fr), len(fr)))
            f.write(fr)
    return len(frames)
