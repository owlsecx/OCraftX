from __future__ import annotations
from .deps import Dict, List, Optional, Tuple, random, socket, struct
from .checksums import _icmp_checksum, _ip_checksum, _tcp_checksum, _udp_checksum
from .constants import ICMP_TYPES, TCP_FLAGS

# ════════════════════════════════════════════════════════════════════════════
#   PACKET BUILDER ENGINE
# ════════════════════════════════════════════════════════════════════════════

class PacketEngine:
    """Core packet construction logic for all supported protocols."""

    def __init__(self, log_func):
        self.log = log_func

    # ── Shared helpers ──────────────────────────────────────────────────────

    def _mac_bytes(self, mac: str) -> Optional[bytes]:
        try:
            clean = mac.replace(":", "").replace("-", "")
            if len(clean) != 12:
                raise ValueError
            return bytes.fromhex(clean)
        except (ValueError, AttributeError):
            self.log(f"[!!!] Invalid MAC: {mac}", "error")
            return None

    def _eth_frame(self, dst_mac: bytes, src_mac: bytes, ether_type: int) -> bytes:
        return struct.pack("!6s6sH", dst_mac, src_mac, ether_type)

    def _pad_to_min(self, pkt: bytes) -> Tuple[bytes, int]:
        pad = max(0, 60 - len(pkt))
        return pkt + b"\x00" * pad, pad

    # ── ARP ─────────────────────────────────────────────────────────────────

    def craft_arp(
        self,
        sender_mac: str, sender_ip: str,
        target_ip: str,
        target_mac: str = "00:00:00:00:00:00",
        operation: int = 1,
    ) -> Optional[bytes]:
        self.log("\n┌─── ARP Packet Construction ─────────────────────────", "header")
        smac = self._mac_bytes(sender_mac)
        if smac is None:
            return None
        tmac = self._mac_bytes(target_mac)
        if tmac is None:
            return None

        try:
            s_ip = socket.inet_aton(sender_ip)
            t_ip = socket.inet_aton(target_ip)
        except OSError as e:
            self.log(f"[!!!] IP address error: {e}", "error")
            return None

        arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, operation)
        arp += smac + s_ip + tmac + t_ip
        self.log(f"  [+] ARP header  : {len(arp)} bytes  op={operation} ({'Request' if operation==1 else 'Reply'})", "info")

        bcast = b"\xff\xff\xff\xff\xff\xff" if operation == 1 else tmac
        eth   = self._eth_frame(bcast, smac, 0x0806)
        raw   = eth + arp
        raw, pad = self._pad_to_min(raw)
        if pad:
            self.log(f"  [+] Padding     : {pad} bytes added", "info")

        self.log(f"  [✔] Frame size  : {len(raw)} bytes", "success")
        return raw

    # ── ICMP ────────────────────────────────────────────────────────────────

    def craft_icmp(
        self,
        src_mac: str, src_ip: str, dst_ip: str,
        icmp_type: int = 8, icmp_code: int = 0,
        identifier: int = 0, seq: int = 0,
        payload: bytes = b"OCraftX-ping-payload",
        ttl: int = 64,
    ) -> Optional[bytes]:
        self.log("\n┌─── ICMP Packet Construction ─────────────────────────", "header")
        smac = self._mac_bytes(src_mac)
        if smac is None:
            return None

        try:
            s_ip = socket.inet_aton(src_ip)
            d_ip = socket.inet_aton(dst_ip)
        except OSError as e:
            self.log(f"[!!!] IP address error: {e}", "error")
            return None

        # ICMP (checksum=0 for calculation)
        icmp_hdr = struct.pack("!BBHHH", icmp_type, icmp_code, 0, identifier, seq)
        icmp_data = icmp_hdr + payload
        csum = _icmp_checksum(icmp_data)
        icmp_data = struct.pack("!BBHHH", icmp_type, icmp_code, csum, identifier, seq) + payload
        self.log(f"  [+] ICMP        : type={icmp_type} ({ICMP_TYPES.get(icmp_type,'?')}) code={icmp_code} csum=0x{csum:04x}", "info")

        # IP header
        ip_len = 20 + len(icmp_data)
        ip_id  = random.randint(0, 0xFFFF)
        ip_hdr = struct.pack("!BBHHHBBH4s4s",
            0x45, 0, ip_len, ip_id, 0,
            ttl, 1, 0, s_ip, d_ip,
        )
        ip_csum = _ip_checksum(ip_hdr)
        ip_hdr  = struct.pack("!BBHHHBBH4s4s",
            0x45, 0, ip_len, ip_id, 0,
            ttl, 1, ip_csum, s_ip, d_ip,
        )
        self.log(f"  [+] IP header   : {len(ip_hdr)} bytes  id=0x{ip_id:04x}  TTL={ttl}  csum=0x{ip_csum:04x}", "info")

        eth = self._eth_frame(b"\xff\xff\xff\xff\xff\xff", smac, 0x0800)
        raw = eth + ip_hdr + icmp_data
        raw, pad = self._pad_to_min(raw)
        if pad:
            self.log(f"  [+] Padding     : {pad} bytes added", "info")
        self.log(f"  [✔] Frame size  : {len(raw)} bytes", "success")
        return raw

    # ── TCP ─────────────────────────────────────────────────────────────────

    def craft_tcp(
        self,
        src_mac: str, src_ip: str, dst_ip: str,
        sport: int = 54321, dport: int = 80,
        flags: int = 0x02,
        seq_num: int = 0, ack_num: int = 0,
        payload: bytes = b"",
        ttl: int = 64,
        window: int = 65535,
        dst_mac: Optional[str] = None,
    ) -> Optional[bytes]:
        self.log("\n┌─── TCP Packet Construction ──────────────────────────", "header")
        smac = self._mac_bytes(src_mac)
        if smac is None:
            return None
        dmac = self._mac_bytes(dst_mac) if dst_mac else b"\xff\xff\xff\xff\xff\xff"
        if dmac is None:
            return None

        try:
            s_ip = socket.inet_aton(src_ip)
            d_ip = socket.inet_aton(dst_ip)
        except OSError as e:
            self.log(f"[!!!] IP address error: {e}", "error")
            return None

        flag_names = [n for n, v in TCP_FLAGS.items() if flags & v]
        self.log(f"  [+] TCP         : sport={sport}  dport={dport}  flags=[{','.join(flag_names)}]  seq={seq_num}  ack={ack_num}", "info")

        # TCP (checksum placeholder=0)
        tcp_hdr = struct.pack("!HHLLBBHHH",
            sport, dport, seq_num, ack_num,
            0x50, flags, window, 0, 0,
        )
        tcp_seg = tcp_hdr + payload
        csum    = _tcp_checksum(src_ip, dst_ip, tcp_seg)
        tcp_hdr = struct.pack("!HHLLBBHHH",
            sport, dport, seq_num, ack_num,
            0x50, flags, window, csum, 0,
        )
        self.log(f"  [+] TCP csum    : 0x{csum:04x}", "info")

        ip_len = 20 + len(tcp_hdr) + len(payload)
        ip_id  = random.randint(0, 0xFFFF)
        ip_hdr = struct.pack("!BBHHHBBH4s4s",
            0x45, 0, ip_len, ip_id, 0x4000,
            ttl, 6, 0, s_ip, d_ip,
        )
        ip_csum = _ip_checksum(ip_hdr)
        ip_hdr  = struct.pack("!BBHHHBBH4s4s",
            0x45, 0, ip_len, ip_id, 0x4000,
            ttl, 6, ip_csum, s_ip, d_ip,
        )
        self.log(f"  [+] IP header   : {len(ip_hdr)} bytes  csum=0x{ip_csum:04x}  TTL={ttl}", "info")

        eth = self._eth_frame(dmac, smac, 0x0800)
        raw = eth + ip_hdr + tcp_hdr + payload
        raw, pad = self._pad_to_min(raw)
        if pad:
            self.log(f"  [+] Padding     : {pad} bytes added", "info")
        self.log(f"  [✔] Frame size  : {len(raw)} bytes", "success")
        return raw

    # ── UDP ─────────────────────────────────────────────────────────────────

    def craft_udp(
        self,
        src_mac: str, src_ip: str, dst_ip: str,
        sport: int = 54321, dport: int = 53,
        payload: bytes = b"",
        ttl: int = 64,
        dst_mac: Optional[str] = None,
    ) -> Optional[bytes]:
        self.log("\n┌─── UDP Packet Construction ──────────────────────────", "header")
        smac = self._mac_bytes(src_mac)
        if smac is None:
            return None
        dmac = self._mac_bytes(dst_mac) if dst_mac else b"\xff\xff\xff\xff\xff\xff"
        if dmac is None:
            return None

        try:
            s_ip = socket.inet_aton(src_ip)
            d_ip = socket.inet_aton(dst_ip)
        except OSError as e:
            self.log(f"[!!!] IP address error: {e}", "error")
            return None

        udp_len  = 8 + len(payload)
        udp_hdr  = struct.pack("!HHHH", sport, dport, udp_len, 0)
        udp_seg  = udp_hdr + payload
        csum     = _udp_checksum(src_ip, dst_ip, udp_seg)
        udp_hdr  = struct.pack("!HHHH", sport, dport, udp_len, csum)
        self.log(f"  [+] UDP         : sport={sport}  dport={dport}  len={udp_len}  csum=0x{csum:04x}", "info")

        ip_len = 20 + udp_len
        ip_id  = random.randint(0, 0xFFFF)
        ip_hdr = struct.pack("!BBHHHBBH4s4s",
            0x45, 0, ip_len, ip_id, 0,
            ttl, 17, 0, s_ip, d_ip,
        )
        ip_csum = _ip_checksum(ip_hdr)
        ip_hdr  = struct.pack("!BBHHHBBH4s4s",
            0x45, 0, ip_len, ip_id, 0,
            ttl, 17, ip_csum, s_ip, d_ip,
        )
        self.log(f"  [+] IP header   : {len(ip_hdr)} bytes  csum=0x{ip_csum:04x}  TTL={ttl}", "info")

        eth = self._eth_frame(dmac, smac, 0x0800)
        raw = eth + ip_hdr + udp_hdr + payload
        raw, pad = self._pad_to_min(raw)
        if pad:
            self.log(f"  [+] Padding     : {pad} bytes added", "info")
        self.log(f"  [✔] Frame size  : {len(raw)} bytes", "success")
        return raw

    # ── RAW custom ──────────────────────────────────────────────────────────

    def craft_raw(
        self,
        src_mac: str,
        dst_mac: str,
        ether_type: int,
        payload_hex: str,
    ) -> Optional[bytes]:
        self.log("\n┌─── RAW Frame Construction ───────────────────────────", "header")
        smac = self._mac_bytes(src_mac)
        if smac is None:
            return None
        dmac = self._mac_bytes(dst_mac)
        if dmac is None:
            return None

        try:
            clean = payload_hex.replace(" ", "").replace("\n", "")
            if clean.startswith("0x") or clean.startswith("0X"):
                clean = clean[2:]
            payload = bytes.fromhex(clean)
        except ValueError as e:
            self.log(f"[!!!] Invalid hex payload: {e}", "error")
            return None

        eth = self._eth_frame(dmac, smac, ether_type)
        raw = eth + payload
        raw, pad = self._pad_to_min(raw)
        if pad:
            self.log(f"  [+] Padding     : {pad} bytes added", "info")
        self.log(f"  [✔] Frame size  : {len(raw)} bytes  EtherType=0x{ether_type:04x}", "success")
        return raw

    # ── Decoder ─────────────────────────────────────────────────────────────

    def decode_frame(self, pkt: bytes) -> List[Dict[str, str]]:
        """Return list of {layer, field, value} dicts for the inspector."""
        fields: List[Dict[str, str]] = []
        if len(pkt) < 14:
            return fields

        def add(layer, field, value):
            fields.append({"layer": layer, "field": field, "value": str(value)})

        # Ethernet
        dst_mac = ":".join(f"{b:02x}" for b in pkt[0:6])
        src_mac = ":".join(f"{b:02x}" for b in pkt[6:12])
        etype   = struct.unpack("!H", pkt[12:14])[0]
        add("Ethernet", "Dst MAC",     dst_mac)
        add("Ethernet", "Src MAC",     src_mac)
        add("Ethernet", "EtherType",   f"0x{etype:04x}")

        body = pkt[14:]

        if etype == 0x0806 and len(body) >= 28:  # ARP
            hw, proto, hwlen, prlen, op = struct.unpack("!HHBBH", body[:8])
            s_mac = ":".join(f"{b:02x}" for b in body[8:14])
            s_ip  = socket.inet_ntoa(body[14:18])
            t_mac = ":".join(f"{b:02x}" for b in body[18:24])
            t_ip  = socket.inet_ntoa(body[24:28])
            add("ARP", "HW Type",    f"{hw} (Ethernet)" if hw==1 else str(hw))
            add("ARP", "Proto",      f"0x{proto:04x} (IPv4)" if proto==0x0800 else f"0x{proto:04x}")
            add("ARP", "Operation",  f"{op} (Request)" if op==1 else f"{op} (Reply)")
            add("ARP", "Sender MAC", s_mac)
            add("ARP", "Sender IP",  s_ip)
            add("ARP", "Target MAC", t_mac)
            add("ARP", "Target IP",  t_ip)

        elif etype == 0x0800 and len(body) >= 20:  # IPv4
            ver_ihl, dscp, total, ip_id, frag, ttl, proto, csum = struct.unpack("!BBHHHBBH", body[:12])
            s_ip = socket.inet_ntoa(body[12:16])
            d_ip = socket.inet_ntoa(body[16:20])
            ihl  = (ver_ihl & 0x0F) * 4
            add("IPv4", "Version",   ver_ihl >> 4)
            add("IPv4", "IHL",       f"{ihl} bytes")
            add("IPv4", "DSCP/ECN",  f"0x{dscp:02x}")
            add("IPv4", "Total Len", total)
            add("IPv4", "ID",        f"0x{ip_id:04x}")
            add("IPv4", "Flags/Frag",f"0x{frag:04x}")
            add("IPv4", "TTL",       ttl)
            add("IPv4", "Protocol",  f"{proto} (ICMP)" if proto==1 else f"{proto} (TCP)" if proto==6 else f"{proto} (UDP)" if proto==17 else str(proto))
            add("IPv4", "Checksum",  f"0x{csum:04x}")
            add("IPv4", "Src IP",    s_ip)
            add("IPv4", "Dst IP",    d_ip)

            seg = body[ihl:]
            if proto == 1 and len(seg) >= 8:  # ICMP
                t, code, csum2, id_, seq = struct.unpack("!BBHHH", seg[:8])
                add("ICMP", "Type",   f"{t} ({ICMP_TYPES.get(t,'?')})")
                add("ICMP", "Code",   code)
                add("ICMP", "Chksum", f"0x{csum2:04x}")
                add("ICMP", "ID",     f"0x{id_:04x}")
                add("ICMP", "Seq",    seq)

            elif proto == 6 and len(seg) >= 20:  # TCP
                sp, dp, sn, an, off_flags, flags_, win, csum2, urg = struct.unpack("!HHLLBBHHH", seg[:20])
                fnames = ",".join(n for n, v in TCP_FLAGS.items() if flags_ & v)
                add("TCP", "Src Port",  sp)
                add("TCP", "Dst Port",  dp)
                add("TCP", "Seq",       sn)
                add("TCP", "Ack",       an)
                add("TCP", "Flags",     f"0x{flags_:02x} [{fnames}]")
                add("TCP", "Window",    win)
                add("TCP", "Checksum",  f"0x{csum2:04x}")
                add("TCP", "Urgent",    urg)

            elif proto == 17 and len(seg) >= 8:  # UDP
                sp, dp, ln, csum2 = struct.unpack("!HHHH", seg[:8])
                add("UDP", "Src Port",  sp)
                add("UDP", "Dst Port",  dp)
                add("UDP", "Length",    ln)
                add("UDP", "Checksum",  f"0x{csum2:04x}")

        return fields

    # ── Hex dump sections ───────────────────────────────────────────────────

    def hex_dump_sections(self, pkt: bytes, etype: int) -> List[Tuple[str, str, bytes]]:
        """Return list of (section_name, tag, data) for coloured hex dump."""
        sections = []
        if len(pkt) < 14:
            return [("Frame", "eth_header", pkt)]
        sections.append(("Ethernet Frame (14 B)", "eth_header", pkt[:14]))
        body = pkt[14:]
        pad_start = None

        if etype == 0x0806 and len(body) >= 28:
            sections.append(("ARP Header (28 B)", "arp_header", body[:28]))
            pad_start = 14 + 28
        elif etype == 0x0800 and len(body) >= 20:
            ihl = (body[0] & 0x0F) * 4
            sections.append(("IPv4 Header", "ip_header", body[:ihl]))
            seg = body[ihl:]
            proto = body[9]
            if proto == 1 and len(seg) >= 8:
                sections.append(("ICMP Header (8 B)", "arp_header", seg[:8]))
                if len(seg) > 8:
                    sections.append(("ICMP Payload", "payload", seg[8:]))
                    pad_start = len(pkt)
            elif proto == 6 and len(seg) >= 20:
                off = ((seg[12] >> 4) * 4)
                sections.append(("TCP Header", "arp_header", seg[:off]))
                if len(seg) > off:
                    sections.append(("TCP Payload", "payload", seg[off:]))
                    pad_start = len(pkt)
            elif proto == 17 and len(seg) >= 8:
                sections.append(("UDP Header (8 B)", "arp_header", seg[:8]))
                if len(seg) > 8:
                    sections.append(("UDP Payload", "payload", seg[8:]))
                    pad_start = len(pkt)
            if pad_start is None:
                pad_start = 14 + ihl + (8 if proto in (1, 17) else 20)
        else:
            sections.append(("Payload", "payload", body))
            pad_start = len(pkt)

        if pad_start and pad_start < len(pkt):
            sections.append((f"Padding ({len(pkt)-pad_start} B)", "pad_section", pkt[pad_start:]))

        return sections
