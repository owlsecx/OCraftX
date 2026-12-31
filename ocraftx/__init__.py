#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
#  Tool       : OCraftX — Advanced Network Packet Crafter
#  Category   : ONetwork / Packet Crafting & Analysis
#  Purpose    : Build, inspect, decode, and send raw network frames
#               ARP / ICMP / TCP / UDP / Custom — with live capture,
#               hex editor, protocol decoder, session history & export
#  Developer  : khaled.s.haddad
#  Website    : owlsec.org
#  Version    : v2.0.0
#  Year       : 2026
# ╠══════════════════════════════════════════════════════════════════════════╣
#  Features   :
#    ▸ Multi-protocol packet crafting: ARP / ICMP / TCP / UDP / RAW
#    ▸ Real-time hex dump with colour-coded sections
#    ▸ Inline hex editor — edit bytes before sending
#    ▸ Protocol field decoder/inspector panel
#    ▸ Live packet capture via AF_PACKET (Linux, root)
#    ▸ Session history with replay, delete & HTML report
#    ▸ Auto-fill local MAC / IP / interfaces
#    ▸ Interface enumeration with live status
#    ▸ Export: Hex Dump / Raw \\x bytes / Scapy / C array / Wireshark hex
#    ▸ Packet checksum calculator (IP / TCP / UDP / ICMP)
#    ▸ Fully threaded — UI never freezes
#    ▸ Dark hacker terminal theme
#  Requires   : tkinter (stdlib), optional: psutil (interface list)
# ╚══════════════════════════════════════════════════════════════════════════╝

from .entry_point import main
