from __future__ import annotations

# ════════════════════════════════════════════════════════════════════════════
#   THEME — cyberpunk terminal palette
# ════════════════════════════════════════════════════════════════════════════
BG          = "#080c10"
PANEL_BG    = "#0d1117"
SIDEBAR_BG  = "#0f1318"
HEADER_BG   = "#0a0e13"
STATUS_BG   = "#080c10"
INPUT_BG    = "#0d1117"
BORDER      = "#21262d"
BORDER2     = "#30363d"
SEL_BG      = "#1c2128"

CYAN        = "#00d4ff"
CYAN_DIM    = "#1a7a8a"
MAGENTA     = "#c678dd"
GREEN       = "#3fb950"
GREEN_DIM   = "#1a4a20"
RED         = "#f85149"
RED_DIM     = "#4a1a1a"
ORANGE      = "#d29922"
YELLOW      = "#e3b341"
BLUE        = "#58a6ff"
PURPLE      = "#8b5cf6"
TEAL        = "#2dd4bf"
DIM         = "#484f58"
DIM2        = "#6e7681"
WHITE       = "#e6edf3"
WHITE_DIM   = "#b1bac4"

FONT        = "Consolas"
FONT_MONO   = "Consolas"
FONT_UI     = "Consolas"

# ─── Metadata ───────────────────────────────────────────────────────────────
APP_NAME    = "OCraftX"
APP_TITLE   = "OCraftX — Advanced Network Packet Crafter"
VERSION     = "v2.0.0"
DEVELOPER   = "khaled.s.haddad"
WEBSITE     = "owlsec.org"
YEAR        = "2026"

# ─── Protocol constants ─────────────────────────────────────────────────────
PROTO_ARP   = "ARP"
PROTO_ICMP  = "ICMP"
PROTO_TCP   = "TCP"
PROTO_UDP   = "UDP"
PROTO_RAW   = "RAW"

PROTOCOLS = [PROTO_ARP, PROTO_ICMP, PROTO_TCP, PROTO_UDP, PROTO_RAW]

ICMP_TYPES = {
    0:  "Echo Reply",
    3:  "Dest Unreachable",
    5:  "Redirect",
    8:  "Echo Request",
    11: "Time Exceeded",
    13: "Timestamp",
    14: "Timestamp Reply",
}

TCP_FLAGS = {
    "FIN": 0x01, "SYN": 0x02, "RST": 0x04,
    "PSH": 0x08, "ACK": 0x10, "URG": 0x20,
    "ECE": 0x40, "CWR": 0x80,
}

HISTORY_MAX = 100
