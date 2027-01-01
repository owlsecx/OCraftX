from __future__ import annotations
from .report import session_page
from .deps import Dict, List, Optional, datetime, filedialog, hashlib, ipaddress, messagebox, platform, re, scrolledtext, socket, struct, threading, tk, ttk
from .capture import LiveCapture
from .checksums import write_pcap
from .constants import APP_NAME, APP_TITLE, BG, BORDER, CYAN, DEVELOPER, DIM, DIM2, FONT, FONT_MONO, GREEN, HEADER_BG, ICMP_TYPES, INPUT_BG, MAGENTA, ORANGE, PANEL_BG, PROTOCOLS, PROTO_ARP, PROTO_ICMP, PROTO_RAW, PROTO_TCP, PROTO_UDP, RED, SEL_BG, SIDEBAR_BG, STATUS_BG, TCP_FLAGS, TEAL, VERSION, WEBSITE, WHITE, WHITE_DIM, YEAR, YELLOW
from .history import SessionHistory
from .interfaces import get_interfaces, get_local_ip, get_local_mac
from .packet_engine import PacketEngine
from .tooltip import ToolTip

# ════════════════════════════════════════════════════════════════════════════
#   MAIN APPLICATION
# ════════════════════════════════════════════════════════════════════════════

class OCraftXApp(tk.Tk):
    MAC_REGEX  = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
    PORT_RANGE = range(0, 65536)

    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.configure(bg=BG)

        if platform.system() != "Windows":
            try:
                self.attributes("-zoomed", True)
            except Exception:
                self.state("zoomed")
        else:
            self.state("zoomed")

        self.minsize(1200, 680)
        self.protocol("WM_DELETE_WINDOW", self._safe_exit)

        # App state
        self.engine              = PacketEngine(self._log_message)
        self.history             = SessionHistory()
        self.last_raw_packet: Optional[bytes]  = None
        self.last_proto: str     = PROTO_ARP
        self.last_etype: int     = 0x0806
        self._packet_lock        = threading.Lock()
        self._capture: Optional[LiveCapture] = None
        self._capture_packets: List[bytes] = []
        self._status_anim_id     = None
        self.send_auth_var       = tk.BooleanVar(value=False)

        # Input widget registries
        self.inputs_arp:  Dict[str, tk.Widget] = {}
        self.inputs_icmp: Dict[str, tk.Widget] = {}
        self.inputs_tcp:  Dict[str, tk.Widget] = {}
        self.inputs_udp:  Dict[str, tk.Widget] = {}
        self.inputs_raw:  Dict[str, tk.Widget] = {}

        self._build_style()
        self._build_ui()
        self._refresh_iface_list()
        self._update_status("Ready", GREEN)

    # ─── Style ──────────────────────────────────────────────────────────────
    def _build_style(self) -> None:
        s = ttk.Style()
        try:
            s.theme_use("clam")
        except Exception:
            pass
        s.configure("Treeview",
            background=PANEL_BG, foreground=WHITE,
            fieldbackground=PANEL_BG, rowheight=20, borderwidth=0,
            font=(FONT_MONO, 9),
        )
        s.configure("Treeview.Heading",
            background=HEADER_BG, foreground=CYAN,
            font=(FONT, 9, "bold"), borderwidth=0,
        )
        s.map("Treeview", background=[("selected", SEL_BG)], foreground=[("selected", CYAN)])
        s.configure("TSeparator", background=BORDER)
        s.configure("TNotebook",
            background=BG, borderwidth=0,
            tabmargins=[0, 0, 0, 0],
        )
        s.configure("TNotebook.Tab",
            background=SIDEBAR_BG, foreground=DIM2,
            font=(FONT, 9, "bold"),
            padding=[14, 6],
            borderwidth=0,
        )
        s.map("TNotebook.Tab",
            background=[("selected", PANEL_BG), ("active", SEL_BG)],
            foreground=[("selected", CYAN), ("active", WHITE)],
        )
        s.configure("TPanedwindow", background=BORDER)

    # ─── UI scaffold ────────────────────────────────────────────────────────
    def _build_ui(self) -> None:
        self._build_header()
        self._build_main_paned()
        self._build_statusbar()

    # ── Header ──────────────────────────────────────────────────────────────
    def _build_header(self) -> None:
        hdr = tk.Frame(self, bg=HEADER_BG, height=52)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)

        # Logo
        logo_frame = tk.Frame(hdr, bg=HEADER_BG)
        logo_frame.pack(side="left", padx=12)
        tk.Label(logo_frame, text="🦉", fg=CYAN, bg=HEADER_BG,
                 font=(FONT, 18)).pack(side="left")
        tk.Label(logo_frame, text=" OCraftX", fg=CYAN, bg=HEADER_BG,
                 font=(FONT, 15, "bold")).pack(side="left")
        tk.Label(logo_frame, text=f"  {VERSION}", fg=DIM, bg=HEADER_BG,
                 font=(FONT, 9)).pack(side="left")

        # Right buttons
        btn_frame = tk.Frame(hdr, bg=HEADER_BG)
        btn_frame.pack(side="right", padx=10)

        for (text, cmd, fg) in [
            ("  INTERFACES  ", self._show_iface_window, TEAL),
            ("  HISTORY  ",    self._show_history_window, YELLOW),
            ("  HOW TO USE  ", self._show_help, CYAN),
        ]:
            b = tk.Button(btn_frame, text=text, fg=fg, bg=HEADER_BG,
                relief=tk.FLAT, cursor="hand2",
                highlightthickness=1, highlightbackground=BORDER,
                activebackground=SEL_BG, activeforeground=fg,
                font=(FONT, 9, "bold"), command=cmd)
            b.pack(side="left", padx=4, ipady=3)

        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

    # ── Main paned ──────────────────────────────────────────────────────────
    def _build_main_paned(self) -> None:
        paned = ttk.PanedWindow(self, orient=tk.HORIZONTAL)
        paned.pack(expand=True, fill="both", pady=1)

        left  = self._build_left_panel()
        right = self._build_right_panel()
        paned.add(left,  weight=1)
        paned.add(right, weight=3)

    # ── Left panel (protocol notebook) ──────────────────────────────────────
    def _build_left_panel(self) -> tk.Frame:
        outer = tk.Frame(self, bg=SIDEBAR_BG, width=330)
        outer.pack_propagate(False)

        self.proto_nb = ttk.Notebook(outer)
        self.proto_nb.pack(expand=True, fill="both")
        self.proto_nb.bind("<<NotebookTabChanged>>", self._on_proto_tab_change)

        self._build_arp_tab()
        self._build_icmp_tab()
        self._build_tcp_tab()
        self._build_udp_tab()
        self._build_raw_tab()

        return outer

    # ─ Tab scaffold helpers ─────────────────────────────────────────────────

    def _make_scrollable_tab(self, label: str) -> tk.Frame:
        outer = tk.Frame(self.proto_nb, bg=SIDEBAR_BG)
        canvas = tk.Canvas(outer, bg=SIDEBAR_BG, highlightthickness=0, bd=0)
        vsb    = tk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(canvas, bg=SIDEBAR_BG)
        wid   = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(
            scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(wid, width=e.width))

        def _mwheel(e):
            canvas.yview_scroll(int(-1 * (e.delta / 120)), "units")
        canvas.bind_all("<MouseWheel>", _mwheel)
        canvas.bind_all("<Button-4>",   lambda e: canvas.yview_scroll(-1, "units"))
        canvas.bind_all("<Button-5>",   lambda e: canvas.yview_scroll(1, "units"))

        self.proto_nb.add(outer, text=f"  {label}  ")
        return inner

    def _sec(self, parent, text: str, pady_top: int = 12) -> None:
        tk.Frame(parent, bg=BORDER, height=1).pack(fill="x", padx=8, pady=(pady_top, 0))
        tk.Label(parent, text=f"  ┌─ {text}", fg=YELLOW, bg=SIDEBAR_BG,
                 font=(FONT, 9, "bold"), anchor="w").pack(fill="x")

    def _field(self, parent, label: str, key: str, default: str,
               store: dict, tooltip: str = "") -> tk.Entry:
        tk.Label(parent, text=f"  {label}", fg=DIM2, bg=SIDEBAR_BG,
                 font=(FONT, 9), anchor="w").pack(fill="x", pady=(6, 1))
        ent = tk.Entry(parent,
            bg=INPUT_BG, fg=WHITE,
            insertbackground=CYAN, selectbackground=CYAN, selectforeground=BG,
            highlightthickness=1, highlightcolor=CYAN,
            highlightbackground=BORDER, relief=tk.FLAT,
            font=(FONT_MONO, 10),
        )
        ent.insert(0, default)
        ent.pack(fill="x", padx=10, ipady=4)
        store[key] = ent
        if tooltip:
            ToolTip(ent, tooltip)
        return ent

    def _combo(self, parent, label: str, key: str, values: list, default: str,
               store: dict, tooltip: str = "") -> ttk.Combobox:
        tk.Label(parent, text=f"  {label}", fg=DIM2, bg=SIDEBAR_BG,
                 font=(FONT, 9), anchor="w").pack(fill="x", pady=(6, 1))
        style = ttk.Style()
        style.configure("Custom.TCombobox",
            fieldbackground=INPUT_BG, background=INPUT_BG,
            foreground=WHITE, selectbackground=SEL_BG,
        )
        cb = ttk.Combobox(parent, values=values, state="readonly",
                          font=(FONT_MONO, 10), style="Custom.TCombobox")
        if default in values:
            cb.set(default)
        else:
            cb.set(values[0] if values else "")
        cb.pack(fill="x", padx=10, ipady=3)
        store[key] = cb
        if tooltip:
            ToolTip(cb, tooltip)
        return cb

    def _btn(self, parent, text: str, cmd, fg_c=WHITE, bg_c="#1c2128",
             bold=False, pady=3) -> tk.Button:
        b = tk.Button(parent, text=text,
            fg=fg_c, bg=bg_c,
            activeforeground=fg_c, activebackground=BORDER,
            relief=tk.FLAT, cursor="hand2",
            highlightthickness=1, highlightbackground=BORDER,
            font=(FONT, 9, "bold" if bold else "normal"),
            command=cmd,
        )
        b.pack(fill="x", padx=10, pady=pady, ipady=5)
        return b

    def _action_buttons(self, parent, craft_cmd) -> None:
        self._sec(parent, "ACTIONS")
        self._btn(parent, "▶  CRAFT PACKET", craft_cmd,
                  fg_c=BG, bg_c=CYAN, bold=True)
        self._btn(parent, "⟳  AUTO-FILL  (Local MAC / IP)", self._autofill,
                  fg_c=CYAN)
        self._btn(parent, "✕  CLEAR OUTPUT", self._clear_logs, fg_c=DIM)
        self._sec(parent, "EXPORT")
        self._btn(parent, "  Copy Hex Dump",          self._copy_hex_dump)
        self._btn(parent, "  Copy Raw Bytes (\\x..)", self._copy_raw_bytes)
        self._btn(parent, "  Copy Scapy Snippet",     self._copy_scapy)
        self._btn(parent, "  Copy C Array",           self._copy_c_array)
        self._btn(parent, "  Copy Wireshark Hex",     self._copy_wireshark_hex)
        self._btn(parent, "  Save Packet (.bin)",     self._save_bin)
        self._btn(parent, "  Export PCAP (.pcap)",    self._save_pcap)
        self._btn(parent, "  Session Report (.html)", self._save_html)
        self._sec(parent, "SEND  ⚠  AUTHORIZED ONLY")
        tk.Checkbutton(
            parent, text="  I HAVE EXPLICIT AUTHORIZATION",
            variable=self.send_auth_var,
            onvalue=True, offvalue=False,
            fg=ORANGE, bg=SIDEBAR_BG,
            activebackground=SIDEBAR_BG, activeforeground=ORANGE,
            selectcolor=SIDEBAR_BG,
            font=(FONT, 9, "bold"),
        ).pack(anchor="w", padx=10, pady=(6, 2))
        self._btn(parent, "  SEND RAW FRAME  (Linux / root)",
                  self._send_raw_frame, fg_c=WHITE, bg_c=RED, bold=True, pady=4)

    # ── ARP tab ─────────────────────────────────────────────────────────────
    def _build_arp_tab(self) -> None:
        p = self._make_scrollable_tab("ARP")
        s = self.inputs_arp
        self._sec(p, "ARP INPUTS", pady_top=8)
        self._field(p, "Sender MAC",   "sender_mac", "AA:BB:CC:DD:EE:FF", s,
                    "Your MAC address  (xx:xx:xx:xx:xx:xx)")
        self._field(p, "Sender IP",    "sender_ip",  "192.168.1.10",       s,
                    "Your IPv4 address")
        self._field(p, "Target IP",    "target_ip",  "192.168.1.1",        s,
                    "IP to ARP-resolve")
        self._field(p, "Target MAC (Reply only)",
                    "target_mac", "00:00:00:00:00:00", s,
                    "Target MAC — only used for ARP Reply")
        self._combo(p, "Operation", "operation",
                    ["1 — Request", "2 — Reply"], "1 — Request", s,
                    "ARP operation code")
        self._sec(p, "INTERFACE")
        self._field(p, "Interface (send)", "iface", "eth0", s, "e.g. eth0, wlan0, ens3")
        self._action_buttons(p, self._craft_arp)

    # ── ICMP tab ─────────────────────────────────────────────────────────────
    def _build_icmp_tab(self) -> None:
        p = self._make_scrollable_tab("ICMP")
        s = self.inputs_icmp
        self._sec(p, "ICMP INPUTS", pady_top=8)
        self._field(p, "Src MAC",   "src_mac", "AA:BB:CC:DD:EE:FF", s)
        self._field(p, "Src IP",    "src_ip",  "192.168.1.10",       s)
        self._field(p, "Dst IP",    "dst_ip",  "192.168.1.1",        s)
        self._combo(p, "ICMP Type", "icmp_type",
                    [f"{k} — {v}" for k, v in ICMP_TYPES.items()],
                    "8 — Echo Request", s, "ICMP type code")
        self._field(p, "ICMP Code", "icmp_code", "0",   s)
        self._field(p, "Identifier (hex)", "icmp_id",  "0x1234", s)
        self._field(p, "Sequence",          "icmp_seq", "1",       s)
        self._field(p, "TTL",               "ttl",      "64",      s)
        self._field(p, "Payload (ASCII)",   "payload",
                    "OCraftX-ping", s, "Arbitrary payload appended to ICMP")
        self._sec(p, "INTERFACE")
        self._field(p, "Interface (send)", "iface", "eth0", s)
        self._action_buttons(p, self._craft_icmp)

    # ── TCP tab ──────────────────────────────────────────────────────────────
    def _build_tcp_tab(self) -> None:
        p = self._make_scrollable_tab("TCP")
        s = self.inputs_tcp
        self._sec(p, "TCP INPUTS", pady_top=8)
        self._field(p, "Src MAC",    "src_mac",  "AA:BB:CC:DD:EE:FF", s)
        self._field(p, "Dst MAC",    "dst_mac",  "FF:FF:FF:FF:FF:FF", s)
        self._field(p, "Src IP",     "src_ip",   "192.168.1.10",      s)
        self._field(p, "Dst IP",     "dst_ip",   "192.168.1.1",       s)
        self._field(p, "Src Port",   "sport",    "54321",             s)
        self._field(p, "Dst Port",   "dport",    "80",                s)
        self._field(p, "Seq Number", "seq",      "0",                 s)
        self._field(p, "Ack Number", "ack",      "0",                 s)
        self._field(p, "Window",     "window",   "65535",             s)
        self._field(p, "TTL",        "ttl",      "64",                s)

        # TCP flags checkboxes
        self._sec(p, "TCP FLAGS")
        self._tcp_flag_vars: Dict[str, tk.BooleanVar] = {}
        flag_frame = tk.Frame(p, bg=SIDEBAR_BG)
        flag_frame.pack(fill="x", padx=10, pady=4)
        defaults_on = {"SYN"}
        col = 0
        for i, (fname, _) in enumerate(TCP_FLAGS.items()):
            var = tk.BooleanVar(value=(fname in defaults_on))
            self._tcp_flag_vars[fname] = var
            tk.Checkbutton(
                flag_frame, text=fname, variable=var,
                fg=TEAL, bg=SIDEBAR_BG,
                activebackground=SIDEBAR_BG, activeforeground=TEAL,
                selectcolor=SIDEBAR_BG,
                font=(FONT_MONO, 9),
            ).grid(row=i//4, column=i%4, sticky="w", padx=4, pady=1)

        self._field(p, "Payload (ASCII)", "payload", "", s)
        self._sec(p, "INTERFACE")
        self._field(p, "Interface (send)", "iface", "eth0", s)
        self._action_buttons(p, self._craft_tcp)

    # ── UDP tab ──────────────────────────────────────────────────────────────
    def _build_udp_tab(self) -> None:
        p = self._make_scrollable_tab("UDP")
        s = self.inputs_udp
        self._sec(p, "UDP INPUTS", pady_top=8)
        self._field(p, "Src MAC",  "src_mac", "AA:BB:CC:DD:EE:FF", s)
        self._field(p, "Dst MAC",  "dst_mac", "FF:FF:FF:FF:FF:FF", s)
        self._field(p, "Src IP",   "src_ip",  "192.168.1.10",      s)
        self._field(p, "Dst IP",   "dst_ip",  "192.168.1.1",       s)
        self._field(p, "Src Port", "sport",   "54321",             s)
        self._field(p, "Dst Port", "dport",   "53",                s)
        self._field(p, "TTL",      "ttl",     "64",                s)
        self._field(p, "Payload (ASCII/hex with 0x prefix)",
                    "payload", "OCraftX", s)
        self._sec(p, "INTERFACE")
        self._field(p, "Interface (send)", "iface", "eth0", s)
        self._action_buttons(p, self._craft_udp)

    # ── RAW tab ──────────────────────────────────────────────────────────────
    def _build_raw_tab(self) -> None:
        p = self._make_scrollable_tab("RAW")
        s = self.inputs_raw
        self._sec(p, "RAW FRAME INPUTS", pady_top=8)
        self._field(p, "Src MAC",       "src_mac",    "AA:BB:CC:DD:EE:FF", s)
        self._field(p, "Dst MAC",       "dst_mac",    "FF:FF:FF:FF:FF:FF", s)
        self._field(p, "EtherType (hex)", "etype",    "0x0800",            s,
                    "e.g. 0x0800=IPv4  0x0806=ARP  0x86DD=IPv6")
        tk.Label(p, text="  Payload (hex bytes)", fg=DIM2, bg=SIDEBAR_BG,
                 font=(FONT, 9), anchor="w").pack(fill="x", pady=(8, 1))
        txt = tk.Text(p, height=6, bg=INPUT_BG, fg=WHITE,
                      insertbackground=CYAN,
                      selectbackground=CYAN, selectforeground=BG,
                      highlightthickness=1, highlightcolor=CYAN,
                      highlightbackground=BORDER, relief=tk.FLAT,
                      font=(FONT_MONO, 10), padx=6, pady=4)
        txt.insert("1.0", "de ad be ef ca fe")
        txt.pack(fill="x", padx=10)
        s["payload_text"] = txt
        self._sec(p, "INTERFACE")
        self._field(p, "Interface (send)", "iface", "eth0", s)
        self._action_buttons(p, self._craft_raw)

    # ── Right panel ─────────────────────────────────────────────────────────
    def _build_right_panel(self) -> tk.Frame:
        right = tk.Frame(self, bg=BG)

        nb = ttk.Notebook(right)
        nb.pack(expand=True, fill="both", padx=2, pady=2)
        self.output_nb = nb

        self._build_output_tab(nb)
        self._build_inspector_tab(nb)
        self._build_hex_editor_tab(nb)
        self._build_capture_tab(nb)

        return right

    # ── Output / hex dump tab ────────────────────────────────────────────────
    def _build_output_tab(self, nb) -> None:
        frame = tk.Frame(nb, bg=BG)
        nb.add(frame, text="  OUTPUT LOG  ")

        toolbar = tk.Frame(frame, bg=PANEL_BG, height=28)
        toolbar.pack(fill="x")
        toolbar.pack_propagate(False)
        for (txt, cmd, fg) in [
            ("CLEAR", self._clear_logs, DIM),
            ("COPY",  self._copy_hex_dump, CYAN),
        ]:
            tk.Button(toolbar, text=txt, fg=fg, bg=PANEL_BG,
                relief=tk.FLAT, cursor="hand2",
                activebackground=SEL_BG, activeforeground=fg,
                font=(FONT, 8, "bold"), command=cmd,
                highlightthickness=0,
            ).pack(side="right", padx=6, pady=3, ipady=1)

        self.log_text = scrolledtext.ScrolledText(
            frame, bg=BG, fg=WHITE,
            insertbackground=CYAN,
            selectbackground=CYAN, selectforeground=BG,
            font=(FONT_MONO, 10),
            borderwidth=0, relief=tk.FLAT,
            padx=14, pady=10,
        )
        self.log_text.pack(expand=True, fill="both")
        self.log_text.config(state=tk.DISABLED)

        tags = {
            "info":       {"foreground": "#79c0ff"},
            "success":    {"foreground": GREEN},
            "error":      {"foreground": RED},
            "warn":       {"foreground": ORANGE},
            "header":     {"foreground": YELLOW,  "font": (FONT_MONO, 10, "bold")},
            "eth_header": {"foreground": "#d2a8ff"},
            "ip_header":  {"foreground": TEAL},
            "arp_header": {"foreground": CYAN},
            "payload":    {"foreground": DIM2},
            "pad_section":{"foreground": DIM},
            "capture":    {"foreground": MAGENTA},
            "dim":        {"foreground": DIM},
        }
        for tag, cfg in tags.items():
            self.log_text.tag_configure(tag, **cfg)

        self._print_welcome()

    # ── Protocol inspector tab ───────────────────────────────────────────────
    def _build_inspector_tab(self, nb) -> None:
        frame = tk.Frame(nb, bg=BG)
        nb.add(frame, text="  INSPECTOR  ")

        tk.Label(frame, text="  Protocol Field Decoder",
                 fg=YELLOW, bg=BG, font=(FONT, 9, "bold"),
                 anchor="w").pack(fill="x", padx=6, pady=(6, 0))

        cols = ("Layer", "Field", "Value")
        self.inspector_tree = ttk.Treeview(
            frame, columns=cols, show="headings", selectmode="browse")
        for c in cols:
            self.inspector_tree.heading(c, text=c)
        self.inspector_tree.column("Layer", width=100, anchor="w")
        self.inspector_tree.column("Field", width=130, anchor="w")
        self.inspector_tree.column("Value", width=250, anchor="w")

        vsb = ttk.Scrollbar(frame, orient="vertical",
                            command=self.inspector_tree.yview)
        self.inspector_tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y", pady=(2, 2), padx=(0, 4))
        self.inspector_tree.pack(expand=True, fill="both", padx=6, pady=4)

    # ── Hex editor tab ───────────────────────────────────────────────────────
    def _build_hex_editor_tab(self, nb) -> None:
        frame = tk.Frame(nb, bg=BG)
        nb.add(frame, text="  HEX EDITOR  ")

        info_bar = tk.Frame(frame, bg=PANEL_BG, height=28)
        info_bar.pack(fill="x")
        info_bar.pack_propagate(False)
        self._hex_info_label = tk.Label(info_bar, text="  No packet loaded",
            fg=DIM2, bg=PANEL_BG, font=(FONT_MONO, 9), anchor="w")
        self._hex_info_label.pack(side="left", padx=8)
        tk.Button(info_bar, text="APPLY EDITS & RECALC CHECKSUMS",
            fg=BG, bg=TEAL, relief=tk.FLAT, cursor="hand2",
            font=(FONT, 8, "bold"), command=self._apply_hex_edits,
            highlightthickness=0,
        ).pack(side="right", padx=6, pady=3, ipady=1)

        self.hex_editor = tk.Text(frame,
            bg=BG, fg=WHITE,
            insertbackground=CYAN,
            selectbackground=CYAN, selectforeground=BG,
            font=(FONT_MONO, 11),
            borderwidth=0, relief=tk.FLAT,
            padx=14, pady=10,
            undo=True,
        )
        self.hex_editor.pack(expand=True, fill="both")
        self.hex_editor.tag_configure("addr",     foreground=DIM)
        self.hex_editor.tag_configure("eth_b",    foreground="#d2a8ff")
        self.hex_editor.tag_configure("ip_b",     foreground=TEAL)
        self.hex_editor.tag_configure("proto_b",  foreground=CYAN)
        self.hex_editor.tag_configure("pad_b",    foreground=DIM)
        self.hex_editor.tag_configure("ascii_col",foreground=DIM2)
        self.hex_editor.insert("1.0", "  Craft a packet to enable the hex editor.\n")
        self.hex_editor.config(state=tk.DISABLED)

    # ── Live capture tab ─────────────────────────────────────────────────────
    def _build_capture_tab(self, nb) -> None:
        frame = tk.Frame(nb, bg=BG)
        nb.add(frame, text="  LIVE CAPTURE  ")

        ctrl = tk.Frame(frame, bg=PANEL_BG, height=36)
        ctrl.pack(fill="x")
        ctrl.pack_propagate(False)

        tk.Label(ctrl, text="  Interface:", fg=DIM2, bg=PANEL_BG,
                 font=(FONT, 9)).pack(side="left", padx=6)
        self.cap_iface_var = tk.StringVar(value="eth0")
        cap_iface_entry = tk.Entry(ctrl, textvariable=self.cap_iface_var,
            width=10, bg=INPUT_BG, fg=WHITE,
            insertbackground=CYAN,
            highlightthickness=1, highlightcolor=CYAN,
            highlightbackground=BORDER, relief=tk.FLAT,
            font=(FONT_MONO, 10))
        cap_iface_entry.pack(side="left", ipady=3)

        tk.Label(ctrl, text="  Max pkts:", fg=DIM2, bg=PANEL_BG,
                 font=(FONT, 9)).pack(side="left", padx=(10, 2))
        self.cap_max_var = tk.StringVar(value="100")
        tk.Entry(ctrl, textvariable=self.cap_max_var,
            width=6, bg=INPUT_BG, fg=WHITE,
            insertbackground=CYAN,
            highlightthickness=1, highlightcolor=CYAN,
            highlightbackground=BORDER, relief=tk.FLAT,
            font=(FONT_MONO, 10)).pack(side="left", ipady=3)

        self.cap_start_btn = tk.Button(ctrl, text="▶ START CAPTURE",
            fg=BG, bg=GREEN, relief=tk.FLAT, cursor="hand2",
            font=(FONT, 9, "bold"), command=self._start_capture,
            highlightthickness=0)
        self.cap_start_btn.pack(side="left", padx=10, ipady=3)

        self.cap_stop_btn = tk.Button(ctrl, text="■ STOP",
            fg=WHITE, bg=RED, relief=tk.FLAT, cursor="hand2",
            font=(FONT, 9, "bold"), command=self._stop_capture,
            state=tk.DISABLED, highlightthickness=0)
        self.cap_stop_btn.pack(side="left", ipady=3)

        self.cap_clear_btn = tk.Button(ctrl, text="CLEAR",
            fg=DIM, bg=PANEL_BG, relief=tk.FLAT, cursor="hand2",
            font=(FONT, 9), command=self._clear_capture,
            highlightthickness=0)
        self.cap_clear_btn.pack(side="right", padx=10, ipady=3)

        self._cap_count_label = tk.Label(ctrl, text="  0 packets",
            fg=DIM2, bg=PANEL_BG, font=(FONT_MONO, 9))
        self._cap_count_label.pack(side="right", padx=6)

        # Capture packet list
        paned = ttk.PanedWindow(frame, orient=tk.VERTICAL)
        paned.pack(expand=True, fill="both", pady=2)

        list_frame = tk.Frame(paned, bg=BG)
        cols = ("#", "Time", "Length", "EtherType", "Summary")
        self.cap_tree = ttk.Treeview(list_frame, columns=cols,
                                     show="headings", selectmode="browse")
        for c, w in zip(cols, [40, 80, 70, 90, 350]):
            self.cap_tree.heading(c, text=c)
            self.cap_tree.column(c, width=w, anchor="w")
        cap_vsb = ttk.Scrollbar(list_frame, orient="vertical",
                                 command=self.cap_tree.yview)
        self.cap_tree.configure(yscrollcommand=cap_vsb.set)
        cap_vsb.pack(side="right", fill="y")
        self.cap_tree.pack(expand=True, fill="both")
        self.cap_tree.bind("<<TreeviewSelect>>", self._on_cap_select)
        paned.add(list_frame, weight=2)

        detail_frame = tk.Frame(paned, bg=BG)
        self.cap_detail = scrolledtext.ScrolledText(
            detail_frame, bg=BG, fg=WHITE,
            font=(FONT_MONO, 9),
            borderwidth=0, relief=tk.FLAT,
            padx=10, pady=6, height=8)
        self.cap_detail.pack(expand=True, fill="both")
        self.cap_detail.config(state=tk.DISABLED)
        paned.add(detail_frame, weight=1)

        self._capture_packets = []

    # ── Status bar ───────────────────────────────────────────────────────────
    def _build_statusbar(self) -> None:
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")
        bar = tk.Frame(self, bg=STATUS_BG, height=22)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        self._status_dot = tk.Label(bar, text="●", fg=GREEN, bg=STATUS_BG,
                                    font=(FONT, 9))
        self._status_dot.pack(side="left", padx=(8, 0))
        self._status_label = tk.Label(bar, text="Ready", fg=DIM2, bg=STATUS_BG,
                                       font=(FONT_MONO, 9), anchor="w")
        self._status_label.pack(side="left", padx=4)

        tk.Label(bar,
            text=f"  {WEBSITE}  │  {DEVELOPER}  │  {APP_NAME} {VERSION}  │  © {YEAR}",
            bg=STATUS_BG, fg=DIM, font=(FONT, 8), anchor="e",
        ).pack(side="right", padx=8)

    def _update_status(self, text: str, color: str = DIM2) -> None:
        self._status_label.config(text=text)
        self._status_dot.config(fg=color)

    # ────────────────────────────────────────────────────────────────────────
    #   PROTOCOL TAB CHANGE
    # ────────────────────────────────────────────────────────────────────────
    def _on_proto_tab_change(self, _=None) -> None:
        idx = self.proto_nb.index("current")
        self.last_proto = PROTOCOLS[idx]

    # ────────────────────────────────────────────────────────────────────────
    #   AUTO-FILL
    # ────────────────────────────────────────────────────────────────────────
    def _autofill(self) -> None:
        mac = get_local_mac()
        ip  = get_local_ip()
        filled = []

        all_stores = [
            self.inputs_arp, self.inputs_icmp,
            self.inputs_tcp, self.inputs_udp, self.inputs_raw,
        ]
        mac_keys = ["sender_mac", "src_mac"]
        ip_keys  = ["sender_ip",  "src_ip"]

        for store in all_stores:
            for k in mac_keys:
                if k in store and mac:
                    store[k].delete(0, tk.END)
                    store[k].insert(0, mac)
            for k in ip_keys:
                if k in store and ip:
                    store[k].delete(0, tk.END)
                    store[k].insert(0, ip)

        if mac:
            self._log_message(f"[✔] Auto-fill MAC: {mac}", "success")
        else:
            self._log_message("[!!!] Cannot detect hardware MAC — fill manually.", "error")

        if ip:
            self._log_message(f"[✔] Auto-fill IP:  {ip}", "success")
        else:
            self._log_message("[!!!] Cannot detect non-loopback IP — fill manually.", "error")

        self._update_status("Auto-filled local MAC/IP", CYAN)

    # ────────────────────────────────────────────────────────────────────────
    #   INPUT VALIDATION HELPERS
    # ────────────────────────────────────────────────────────────────────────
    def _get(self, store: dict, key: str) -> str:
        w = store.get(key)
        if w is None:
            return ""
        if isinstance(w, (tk.Entry, ttk.Combobox)):
            return w.get().strip()
        if isinstance(w, tk.Text):
            return w.get("1.0", tk.END).strip()
        return ""

    def _validate_mac(self, mac: str, label: str) -> bool:
        if not self.MAC_REGEX.match(mac):
            self._log_message(f"[!!!] INVALID {label}: must be xx:xx:xx:xx:xx:xx", "error")
            messagebox.showerror("Invalid MAC", f"{label} must be xx:xx:xx:xx:xx:xx")
            return False
        return True

    def _validate_ip(self, ip: str, label: str) -> bool:
        try:
            ipaddress.IPv4Address(ip)
            return True
        except ipaddress.AddressValueError:
            self._log_message(f"[!!!] INVALID {label}: must be a valid IPv4.", "error")
            messagebox.showerror("Invalid IP", f"{label} must be a valid IPv4 address.")
            return False

    def _validate_port(self, val: str, label: str) -> Optional[int]:
        try:
            p = int(val)
            if p not in self.PORT_RANGE:
                raise ValueError
            return p
        except ValueError:
            self._log_message(f"[!!!] INVALID {label}: must be 0–65535.", "error")
            messagebox.showerror("Invalid Port", f"{label} must be 0–65535.")
            return None

    def _validate_int(self, val: str, label: str,
                      min_val: int = 0, max_val: int = 0xFFFFFFFF) -> Optional[int]:
        try:
            n = int(val, 0)
            if not (min_val <= n <= max_val):
                raise ValueError
            return n
        except ValueError:
            self._log_message(
                f"[!!!] INVALID {label}: must be integer {min_val}–{max_val}.", "error")
            messagebox.showerror("Invalid Value",
                f"{label} must be an integer {min_val}–{max_val}.")
            return None

    # ────────────────────────────────────────────────────────────────────────
    #   CRAFTING DISPATCHERS
    # ────────────────────────────────────────────────────────────────────────
    def _run_in_thread(self, fn) -> None:
        self._update_status("Crafting…", ORANGE)

        def guarded():
            try:
                fn()
            except struct.error:
                self._log_message("[!!!] The packet does not fit: 65535 bytes is the limit of IPv4.", "error")
                self.after(0, lambda: self._update_status("Craft failed", RED))
        threading.Thread(target=guarded, daemon=True).start()

    def _store_result(self, pkt: Optional[bytes], proto: str,
                      etype: int, params: dict) -> None:
        if pkt is None:
            self._update_status("Craft failed", RED)
            return
        with self._packet_lock:
            self.last_raw_packet = pkt
            self.last_proto      = proto
            self.last_etype      = etype
        sha = self.history.add(proto, params, pkt)
        self._update_status(f"Packet ready  [{sha}]  {len(pkt)} bytes", GREEN)
        self.after(0, lambda: self._refresh_hex_editor(pkt, etype))
        self.after(0, lambda: self._refresh_inspector(pkt, etype))

    # ── ARP ─────────────────────────────────────────────────────────────────
    def _craft_arp(self) -> None:
        s  = self.inputs_arp
        sm = self._get(s, "sender_mac")
        si = self._get(s, "sender_ip")
        ti = self._get(s, "target_ip")
        tm = self._get(s, "target_mac")
        op_raw = self._get(s, "operation").split("—")[0].strip()

        if not self._validate_mac(sm, "Sender MAC"): return
        if not self._validate_ip(si, "Sender IP"):   return
        if not self._validate_ip(ti, "Target IP"):   return
        if not self._validate_mac(tm, "Target MAC"): return
        op = self._validate_int(op_raw, "Operation", 1, 2)
        if op is None: return

        params = dict(sender_mac=sm, sender_ip=si, target_ip=ti,
                      target_mac=tm, operation=op)
        def worker():
            pkt = self.engine.craft_arp(sm, si, ti, tm, op)
            self.after(0, lambda: self._store_result(pkt, PROTO_ARP, 0x0806, params))
        self._run_in_thread(worker)

    # ── ICMP ─────────────────────────────────────────────────────────────────
    def _craft_icmp(self) -> None:
        s  = self.inputs_icmp
        sm = self._get(s, "src_mac")
        si = self._get(s, "src_ip")
        di = self._get(s, "dst_ip")
        tp_raw = self._get(s, "icmp_type").split("—")[0].strip()
        co_raw = self._get(s, "icmp_code")
        id_raw = self._get(s, "icmp_id")
        sq_raw = self._get(s, "icmp_seq")
        ttl_r  = self._get(s, "ttl")
        pay    = self._get(s, "payload").encode("utf-8", errors="replace")

        if not self._validate_mac(sm, "Src MAC"): return
        if not self._validate_ip(si, "Src IP"):   return
        if not self._validate_ip(di, "Dst IP"):   return
        tp = self._validate_int(tp_raw, "ICMP Type", 0, 255)
        if tp is None: return
        co = self._validate_int(co_raw, "ICMP Code", 0, 255)
        if co is None: return
        id_ = self._validate_int(id_raw if id_raw else "0", "Identifier", 0, 0xFFFF)
        if id_ is None: return
        sq  = self._validate_int(sq_raw if sq_raw else "0", "Sequence", 0, 0xFFFF)
        if sq is None: return
        ttl = self._validate_int(ttl_r, "TTL", 1, 255)
        if ttl is None: return

        params = dict(src_mac=sm, src_ip=si, dst_ip=di,
                      icmp_type=tp, icmp_code=co)
        def worker():
            pkt = self.engine.craft_icmp(sm, si, di, tp, co, id_, sq, pay, ttl)
            self.after(0, lambda: self._store_result(pkt, PROTO_ICMP, 0x0800, params))
        self._run_in_thread(worker)

    # ── TCP ─────────────────────────────────────────────────────────────────
    def _craft_tcp(self) -> None:
        s   = self.inputs_tcp
        sm  = self._get(s, "src_mac")
        dm  = self._get(s, "dst_mac")
        si  = self._get(s, "src_ip")
        di  = self._get(s, "dst_ip")
        sp  = self._validate_port(self._get(s, "sport"),  "Src Port")
        dp  = self._validate_port(self._get(s, "dport"),  "Dst Port")
        seq = self._validate_int(self._get(s, "seq"),  "Seq", 0, 0xFFFFFFFF)
        ack = self._validate_int(self._get(s, "ack"),  "Ack", 0, 0xFFFFFFFF)
        win = self._validate_int(self._get(s, "window"), "Window", 0, 0xFFFF)
        ttl = self._validate_int(self._get(s, "ttl"), "TTL", 1, 255)
        pay = self._get(s, "payload").encode("utf-8", errors="replace")

        if not self._validate_mac(sm, "Src MAC"): return
        if not self._validate_mac(dm, "Dst MAC"): return
        if not self._validate_ip(si, "Src IP"):   return
        if not self._validate_ip(di, "Dst IP"):   return
        if None in (sp, dp, seq, ack, win, ttl):  return

        flags = 0
        for fname, var in self._tcp_flag_vars.items():
            if var.get():
                flags |= TCP_FLAGS[fname]

        params = dict(src_mac=sm, dst_mac=dm, src_ip=si, dst_ip=di,
                      sport=sp, dport=dp, flags=flags)
        def worker():
            pkt = self.engine.craft_tcp(sm, si, di, sp, dp, flags,
                                        seq, ack, pay, ttl, win, dm)
            self.after(0, lambda: self._store_result(pkt, PROTO_TCP, 0x0800, params))
        self._run_in_thread(worker)

    # ── UDP ─────────────────────────────────────────────────────────────────
    def _craft_udp(self) -> None:
        s  = self.inputs_udp
        sm = self._get(s, "src_mac")
        dm = self._get(s, "dst_mac")
        si = self._get(s, "src_ip")
        di = self._get(s, "dst_ip")
        sp = self._validate_port(self._get(s, "sport"), "Src Port")
        dp = self._validate_port(self._get(s, "dport"), "Dst Port")
        ttl= self._validate_int(self._get(s, "ttl"),    "TTL", 1, 255)
        pay_raw = self._get(s, "payload")
        if pay_raw.startswith("0x") or pay_raw.startswith("0X"):
            try:
                pay = bytes.fromhex(pay_raw[2:].replace(" ", ""))
            except ValueError:
                self._log_message("[!!!] Invalid hex payload.", "error")
                return
        else:
            pay = pay_raw.encode("utf-8", errors="replace")

        if not self._validate_mac(sm, "Src MAC"): return
        if not self._validate_mac(dm, "Dst MAC"): return
        if not self._validate_ip(si, "Src IP"):   return
        if not self._validate_ip(di, "Dst IP"):   return
        if None in (sp, dp, ttl):                 return

        params = dict(src_mac=sm, dst_mac=dm, src_ip=si, dst_ip=di,
                      sport=sp, dport=dp)
        def worker():
            pkt = self.engine.craft_udp(sm, si, di, sp, dp, pay, ttl, dm)
            self.after(0, lambda: self._store_result(pkt, PROTO_UDP, 0x0800, params))
        self._run_in_thread(worker)

    # ── RAW ─────────────────────────────────────────────────────────────────
    def _craft_raw(self) -> None:
        s  = self.inputs_raw
        sm = self._get(s, "src_mac")
        dm = self._get(s, "dst_mac")
        et_raw = self._get(s, "etype")
        pay_hex = s["payload_text"].get("1.0", tk.END).strip()

        if not self._validate_mac(sm, "Src MAC"): return
        if not self._validate_mac(dm, "Dst MAC"): return
        et = self._validate_int(et_raw, "EtherType", 0, 0xFFFF)
        if et is None: return

        params = dict(src_mac=sm, dst_mac=dm, etype=hex(et))
        def worker():
            pkt = self.engine.craft_raw(sm, dm, et, pay_hex)
            self.after(0, lambda: self._store_result(pkt, PROTO_RAW, et, params))
        self._run_in_thread(worker)

    # ────────────────────────────────────────────────────────────────────────
    #   HEX EDITOR
    # ────────────────────────────────────────────────────────────────────────
    def _refresh_hex_editor(self, pkt: bytes, etype: int) -> None:
        self.hex_editor.config(state=tk.NORMAL)
        self.hex_editor.delete("1.0", tk.END)

        sections = self.engine.hex_dump_sections(pkt, etype)
        offset = 0
        for sec_name, tag, data in sections:
            self.hex_editor.insert(tk.END, f"  ┌─ {sec_name}\n", "addr")
            for i in range(0, len(data), 16):
                chunk    = data[i:i+16]
                hex_part = " ".join(f"{b:02x}" for b in chunk)
                asc_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "·" for b in chunk)
                self.hex_editor.insert(
                    tk.END, f"  0x{offset+i:04x}: ", "addr")
                self.hex_editor.insert(
                    tk.END, f"{hex_part:<47} ", tag)
                self.hex_editor.insert(
                    tk.END, f" │ {asc_part}\n", "ascii_col")
            offset += len(data)

        self._hex_info_label.config(
            text=f"  {len(pkt)} bytes  |  {self.last_proto}  |  "
                 f"MD5: {hashlib.md5(pkt).hexdigest()[:16]}…")
        self.hex_editor.config(state=tk.NORMAL)   # keep editable

    def _apply_hex_edits(self) -> None:
        """Parse hex editor content and rebuild packet bytes."""
        raw_lines = self.hex_editor.get("1.0", tk.END).splitlines()
        byte_vals = []
        for line in raw_lines:
            if not re.match(r"\s*0x[0-9A-Fa-f]+:", line):
                continue
            # Extract hex section between address and ASCII column
            hex_section = line.partition(":")[2].split("│")[0]
            for tok in hex_section.split():
                if not re.fullmatch(r"[0-9A-Fa-f]{2}", tok):
                    self._log_message(
                        f"[!!!] Hex editor: '{tok}' is not a byte, nothing applied.", "error")
                    return
                byte_vals.append(int(tok, 16))

        if not byte_vals:
            self._log_message("[!!!] Hex editor: no valid bytes found.", "error")
            return

        new_pkt = bytes(byte_vals)
        with self._packet_lock:
            self.last_raw_packet = new_pkt
            self.last_etype      = int.from_bytes(new_pkt[12:14], "big")
        self._log_message(
            f"[✔] Hex editor applied: {len(new_pkt)} bytes", "success")
        self.after(0, lambda: self._refresh_inspector(new_pkt, self.last_etype))
        self._update_status(f"Hex edits applied  {len(new_pkt)} bytes", TEAL)

    # ────────────────────────────────────────────────────────────────────────
    #   INSPECTOR
    # ────────────────────────────────────────────────────────────────────────
    def _refresh_inspector(self, pkt: bytes, etype: int) -> None:
        for row in self.inspector_tree.get_children():
            self.inspector_tree.delete(row)

        fields = self.engine.decode_frame(pkt)
        last_layer = None
        for f in fields:
            tags = ()
            if f["layer"] != last_layer:
                last_layer = f["layer"]
                tags = ("header",)
            self.inspector_tree.insert("", tk.END,
                values=(f["layer"], f["field"], f["value"]),
                tags=tags,
            )
        self.inspector_tree.tag_configure("header", foreground=YELLOW)

        # Switch to inspector tab
        self.output_nb.select(1)

    # ────────────────────────────────────────────────────────────────────────
    #   LIVE CAPTURE
    # ────────────────────────────────────────────────────────────────────────
    def _start_capture(self) -> None:
        if platform.system() != "Linux":
            messagebox.showerror("Not Supported",
                "Live capture requires Linux (AF_PACKET).")
            return

        iface = self.cap_iface_var.get().strip()
        if not iface:
            messagebox.showerror("Missing Interface",
                "Enter the network interface to capture on.")
            return

        try:
            max_p = int(self.cap_max_var.get())
        except ValueError:
            max_p = 100

        self._clear_capture()
        self._capture = LiveCapture(iface, self._on_capture_packet, max_p)
        self._capture.start()
        self.cap_start_btn.config(state=tk.DISABLED)
        self.cap_stop_btn.config(state=tk.NORMAL)
        self._update_status(f"Capturing on {iface}…", MAGENTA)
        self._log_message(f"[*] Live capture started on {iface}", "capture")

    def _stop_capture(self) -> None:
        if self._capture:
            self._capture.stop()
            self._capture = None
        self.cap_start_btn.config(state=tk.NORMAL)
        self.cap_stop_btn.config(state=tk.DISABLED)
        count = len(self._capture_packets)
        self._update_status(f"Capture stopped  {count} packets", GREEN)
        self._log_message(f"[✔] Capture stopped. {count} packets collected.", "success")

    def _clear_capture(self) -> None:
        self._capture_packets.clear()
        for row in self.cap_tree.get_children():
            self.cap_tree.delete(row)
        self._cap_count_label.config(text="  0 packets")
        self.cap_detail.config(state=tk.NORMAL)
        self.cap_detail.delete("1.0", tk.END)
        self.cap_detail.config(state=tk.DISABLED)

    def _on_capture_packet(self, pkt: Optional[bytes], count: int) -> None:
        if pkt is None and count == 0:
            self.after(0, self._stop_capture)
            return
        if pkt is None:
            if count == -1:
                self.after(0, lambda: self._update_status(
                    "Capture failed: permission denied (root required)", RED))
            else:
                self.after(0, lambda: self._update_status(
                    "Capture failed: interface error", RED))
            self.after(0, lambda: self.cap_start_btn.config(state=tk.NORMAL))
            self.after(0, lambda: self.cap_stop_btn.config(state=tk.DISABLED))
            return

        self._capture_packets.append(pkt)
        etype = struct.unpack("!H", pkt[12:14])[0] if len(pkt) >= 14 else 0
        etype_str = {0x0806: "ARP", 0x0800: "IPv4",
                     0x86DD: "IPv6", 0x0888: "??"}.get(etype, f"0x{etype:04x}")

        summary = self._packet_summary(pkt)
        ts      = datetime.now().strftime("%H:%M:%S.%f")[:-3]

        self.after(0, lambda: self._add_cap_row(count, ts, len(pkt),
                                                 etype_str, summary, pkt))

    def _add_cap_row(self, count, ts, length, etype_str, summary, pkt) -> None:
        row_id = self.cap_tree.insert("", tk.END,
            iid=str(count),
            values=(count, ts, length, etype_str, summary))
        self.cap_tree.see(row_id)
        self._cap_count_label.config(text=f"  {count} packets")

    def _packet_summary(self, pkt: bytes) -> str:
        if len(pkt) < 14:
            return "(short frame)"
        etype = struct.unpack("!H", pkt[12:14])[0]
        body  = pkt[14:]
        if etype == 0x0806 and len(body) >= 28:
            op   = struct.unpack("!H", body[6:8])[0]
            s_ip = socket.inet_ntoa(body[14:18])
            t_ip = socket.inet_ntoa(body[24:28])
            return f"ARP {'Request' if op==1 else 'Reply'} — {s_ip} → {t_ip}"
        if etype == 0x0800 and len(body) >= 20:
            proto = body[9]
            s_ip  = socket.inet_ntoa(body[12:16])
            d_ip  = socket.inet_ntoa(body[16:20])
            ihl   = (body[0] & 0x0F) * 4
            seg   = body[ihl:]
            if proto == 1 and len(seg) >= 4:
                t = seg[0]
                return f"ICMP type={t} ({ICMP_TYPES.get(t,'?')}) {s_ip} → {d_ip}"
            if proto == 6 and len(seg) >= 4:
                sp, dp = struct.unpack("!HH", seg[:4])
                return f"TCP {s_ip}:{sp} → {d_ip}:{dp}"
            if proto == 17 and len(seg) >= 4:
                sp, dp = struct.unpack("!HH", seg[:4])
                return f"UDP {s_ip}:{sp} → {d_ip}:{dp}"
            return f"IPv4 proto={proto}  {s_ip} → {d_ip}"
        return f"EtherType=0x{etype:04x}"

    def _on_cap_select(self, _=None) -> None:
        sel = self.cap_tree.selection()
        if not sel:
            return
        count = int(sel[0])
        if count < 1 or count > len(self._capture_packets):
            return
        pkt = self._capture_packets[count - 1]

        # Hex dump in detail pane
        self.cap_detail.config(state=tk.NORMAL)
        self.cap_detail.delete("1.0", tk.END)
        for i in range(0, len(pkt), 16):
            chunk    = pkt[i:i+16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            asc_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "·" for b in chunk)
            self.cap_detail.insert(
                tk.END, f"  0x{i:04x}  {hex_part:<47}  │  {asc_part}\n")
        self.cap_detail.config(state=tk.DISABLED)

    # ────────────────────────────────────────────────────────────────────────
    #   SEND RAW FRAME
    # ────────────────────────────────────────────────────────────────────────
    def _get_active_iface(self) -> str:
        idx = self.proto_nb.index("current")
        stores = [self.inputs_arp, self.inputs_icmp,
                  self.inputs_tcp, self.inputs_udp, self.inputs_raw]
        if idx < len(stores):
            iface = stores[idx].get("iface")
            if iface:
                return iface.get().strip()
        return ""

    def _send_raw_frame(self) -> None:
        with self._packet_lock:
            pkt = self.last_raw_packet

        if not pkt:
            self._log_message(
                "[!!!] No packet available — craft one first.", "error")
            return

        if platform.system() != "Linux":
            messagebox.showerror("Not Supported",
                "AF_PACKET raw send requires Linux.")
            return

        if not self.send_auth_var.get():
            messagebox.showerror("Blocked",
                "Tick the authorization checkbox before sending.")
            return

        iface = self._get_active_iface()
        if not iface:
            messagebox.showerror("Missing Interface",
                "Specify the network interface.")
            return

        if not messagebox.askyesno(
            "⚠  SEND WARNING",
            f"You are about to SEND a raw {self.last_proto} frame on {iface}.\n\n"
            "Only proceed with EXPLICIT authorization from the network owner.\n\n"
            "Continue?",
        ):
            self._log_message("[*] Send cancelled.", "info")
            return

        def do_send():
            try:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
                try:
                    s.bind((iface, 0))
                    sent = s.send(pkt)
                finally:
                    s.close()
                self.after(0, lambda: self._log_message(
                    f"[✔] Frame sent on {iface}: {sent} bytes", "success"))
                self.after(0, lambda: self._update_status(
                    f"Sent {sent} bytes on {iface}", GREEN))
            except PermissionError:
                self.after(0, lambda: self._log_message(
                    "[!!!] Permission denied — run as root.", "error"))
                self.after(0, lambda: messagebox.showerror(
                    "Permission Denied", "Run as root/sudo."))
            except OSError as e:
                err = str(e)
                self.after(0, lambda: self._log_message(
                    f"[!!!] Send failed: {err}", "error"))
                self.after(0, lambda: messagebox.showerror("Send Failed", err))

        threading.Thread(target=do_send, daemon=True).start()

    # ────────────────────────────────────────────────────────────────────────
    #   EXPORT
    # ────────────────────────────────────────────────────────────────────────
    def _copy_to_clipboard(self, text: str, label: str) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(text)
            self.update()
            self._log_message(f"[✔] Copied: {label}", "success")
        except Exception as e:
            self._log_message(f"[!!!] Copy failed: {e}", "error")

    def _copy_hex_dump(self) -> None:
        txt = self.log_text.get("1.0", tk.END).rstrip("\n")
        if not txt.strip():
            self._log_message("[!!!] Nothing to copy.", "error")
            return
        self._copy_to_clipboard(txt, "Hex Dump Log")

    def _copy_raw_bytes(self) -> None:
        with self._packet_lock:
            pkt = self.last_raw_packet
        if not pkt:
            self._log_message("[!!!] No packet yet.", "error")
            return
        escaped = "".join(f"\\x{b:02x}" for b in pkt)
        self._copy_to_clipboard(escaped, "Raw \\x bytes")

    def _copy_scapy(self) -> None:
        with self._packet_lock:
            pkt = self.last_raw_packet
            proto = self.last_proto
        if not pkt:
            self._log_message("[!!!] No packet yet.", "error")
            return

        if len(pkt) >= 14:
            s_mac = ":".join(f"{b:02x}" for b in pkt[6:12])
            d_mac = ":".join(f"{b:02x}" for b in pkt[0:6])
            etype = struct.unpack("!H", pkt[12:14])[0]

        if proto == PROTO_ARP and len(pkt) >= 42:
            body = pkt[14:]
            op   = struct.unpack("!H", body[6:8])[0]
            si   = socket.inet_ntoa(body[14:18])
            ti   = socket.inet_ntoa(body[24:28])
            hs   = ":".join(f"{b:02x}" for b in body[8:14])
            ht   = ":".join(f"{b:02x}" for b in body[18:24])
            snippet = (
                "from scapy.all import Ether, ARP, sendp\n"
                f"pkt = Ether(dst='{d_mac}', src='{s_mac}') / \\\n"
                f"      ARP(op={op}, hwsrc='{hs}', psrc='{si}',\n"
                f"          hwdst='{ht}', pdst='{ti}')\n"
                "sendp(pkt, iface='eth0', verbose=False)\n"
            )
        else:
            hex_bytes = ", ".join(f"0x{b:02x}" for b in pkt)
            snippet = (
                "from scapy.all import Ether, sendp\n"
                f"raw = bytes([{hex_bytes}])\n"
                "pkt = Ether(raw)\n"
                "sendp(pkt, iface='eth0', verbose=False)\n"
            )
        self._copy_to_clipboard(snippet, "Scapy Snippet")

    def _copy_c_array(self) -> None:
        with self._packet_lock:
            pkt = self.last_raw_packet
        if not pkt:
            self._log_message("[!!!] No packet yet.", "error")
            return
        lines = []
        lines.append(f"/* OCraftX — {self.last_proto} frame  {len(pkt)} bytes */")
        lines.append(f"unsigned char packet[{len(pkt)}] = {{")
        for i in range(0, len(pkt), 16):
            chunk = pkt[i:i+16]
            hex_part = ", ".join(f"0x{b:02x}" for b in chunk)
            lines.append(f"    {hex_part},")
        lines.append("};")
        self._copy_to_clipboard("\n".join(lines), "C Array")

    def _copy_wireshark_hex(self) -> None:
        with self._packet_lock:
            pkt = self.last_raw_packet
        if not pkt:
            self._log_message("[!!!] No packet yet.", "error")
            return
        lines = []
        for i in range(0, len(pkt), 16):
            chunk = pkt[i:i+16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            lines.append(f"{i:04x}  {hex_part}")
        self._copy_to_clipboard("\n".join(lines), "Wireshark Hex")

    def _save_bin(self) -> None:
        with self._packet_lock:
            pkt = self.last_raw_packet
        if not pkt:
            self._log_message("[!!!] No packet yet.", "error")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".bin",
            filetypes=[("Binary files", "*.bin"), ("PCAP-style raw", "*.raw"),
                       ("All files", "*")],
            title="Save raw packet",
        )
        if not path:
            return
        try:
            with open(path, "wb") as f:
                f.write(pkt)
            self._log_message(f"[✔] Saved to: {path}", "success")
        except OSError as e:
            self._log_message(f"[!!!] Save failed: {e}", "error")

    def _save_pcap(self) -> None:
        with self._packet_lock:
            pkt = self.last_raw_packet
        if not pkt:
            self._log_message("[!!!] No packet yet.", "error")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".pcap",
            filetypes=[("PCAP capture", "*.pcap"), ("All files", "*")],
            title="Export frame as PCAP (Wireshark)",
        )
        if not path:
            return
        try:
            write_pcap(path, [pkt])
            self._log_message(f"[✔] PCAP exported: {path}", "success")
        except OSError as e:
            self._log_message(f"[!!!] PCAP export failed: {e}", "error")

    def _save_html(self) -> None:
        entries = self.history.all()
        if not entries:
            self._log_message("[!!!] No packet yet.", "error")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML report", "*.html"), ("All files", "*")],
            title="Save session report",
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(session_page(entries, self.engine))
            self._log_message(f"[✔] Report saved: {path}", "success")
        except OSError as e:
            self._log_message(f"[!!!] Report failed: {e}", "error")

    # ────────────────────────────────────────────────────────────────────────
    #   LOG / OUTPUT
    # ────────────────────────────────────────────────────────────────────────
    def _log_message(self, message: str, tag: Optional[str] = None) -> None:
        self.after(0, lambda: self._insert_log(message, tag))

    def _insert_log(self, message: str, tag: Optional[str]) -> None:
        self.log_text.config(state=tk.NORMAL)
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_text.insert(tk.END, f"[{ts}] ", "dim")
        self.log_text.insert(tk.END, f"{message}\n", tag or "")
        self.log_text.config(state=tk.DISABLED)
        self.log_text.see(tk.END)
        # Switch to log tab if not already there
        if tag in ("error", "success", "header", "info"):
            self.output_nb.select(0)

    def _clear_logs(self) -> None:
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.config(state=tk.DISABLED)
        self._print_welcome()

    def _print_welcome(self) -> None:
        lines = [
            (f"  ╔══ {APP_NAME} {VERSION} ══════════════════════════════", "header"),
            (f"  ║  {WEBSITE}  │  {DEVELOPER}",                           "info"),
            (f"  ╠══ PROTOCOLS: ARP · ICMP · TCP · UDP · RAW ════════",   "header"),
            ("  ║  Select a protocol tab, fill in fields, click CRAFT.", "info"),
            ("  ║  Use AUTO-FILL to populate local MAC / IP.",            "info"),
            ("  ║  Inspector tab decodes crafted/captured frames.",       "info"),
            ("  ║  Hex Editor tab allows byte-level editing.",            "info"),
            ("  ║  Live Capture tab sniffs on any interface (root).",     "info"),
            ("  ╚════════════════════════════════════════════════════\n", "header"),
        ]
        self.log_text.config(state=tk.NORMAL)
        for text, tag in lines:
            self.log_text.insert(tk.END, f"{text}\n", tag)
        self.log_text.config(state=tk.DISABLED)

    # ────────────────────────────────────────────────────────────────────────
    #   INTERFACES WINDOW
    # ────────────────────────────────────────────────────────────────────────
    def _refresh_iface_list(self) -> None:
        self._iface_list = get_interfaces()

    def _show_iface_window(self) -> None:
        self._refresh_iface_list()
        dlg = tk.Toplevel(self)
        dlg.title("Network Interfaces")
        dlg.geometry("620x360")
        dlg.configure(bg=BG)
        dlg.transient(self)
        dlg.grab_set()

        tk.Label(dlg, text="  Network Interfaces",
                 fg=TEAL, bg=BG, font=(FONT, 12, "bold")
                 ).pack(anchor="w", padx=16, pady=(12, 4))
        tk.Frame(dlg, bg=BORDER, height=1).pack(fill="x", padx=16)

        cols = ("Interface", "IP Address", "MAC Address", "Status")
        tree = ttk.Treeview(dlg, columns=cols, show="headings")
        for c, w in zip(cols, [120, 140, 165, 80]):
            tree.heading(c, text=c)
            tree.column(c, width=w, anchor="w")

        for iface in self._iface_list:
            tag = "up" if iface["status"] == "UP" else "down"
            tree.insert("", tk.END,
                values=(iface["name"], iface["ip"] or "—",
                        iface["mac"] or "—", iface["status"]),
                tags=(tag,))

        tree.tag_configure("up",   foreground=GREEN)
        tree.tag_configure("down", foreground=RED)

        vsb = ttk.Scrollbar(dlg, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y", padx=(0, 16), pady=8)
        tree.pack(expand=True, fill="both", padx=16, pady=8)

        def use_selected():
            sel = tree.selection()
            if sel:
                name = tree.set(sel[0], "Interface")
                for store in [self.inputs_arp, self.inputs_icmp,
                              self.inputs_tcp, self.inputs_udp, self.inputs_raw]:
                    if "iface" in store:
                        store["iface"].delete(0, tk.END)
                        store["iface"].insert(0, name)
                self._log_message(f"[✔] Interface set: {name}", "success")
                dlg.destroy()

        tk.Button(dlg, text="  USE SELECTED  ",
            fg=BG, bg=TEAL, relief=tk.FLAT, cursor="hand2",
            font=(FONT, 9, "bold"), command=use_selected,
        ).pack(pady=(0, 10))

    # ────────────────────────────────────────────────────────────────────────
    #   HISTORY WINDOW
    # ────────────────────────────────────────────────────────────────────────
    def _show_history_window(self) -> None:
        entries = self.history.all()
        dlg = tk.Toplevel(self)
        dlg.title("Session History")
        dlg.geometry("740x480")
        dlg.configure(bg=BG)
        dlg.transient(self)
        dlg.grab_set()

        tk.Label(dlg, text="  Session History",
                 fg=YELLOW, bg=BG, font=(FONT, 12, "bold")
                 ).pack(anchor="w", padx=16, pady=(12, 4))
        tk.Frame(dlg, bg=BORDER, height=1).pack(fill="x", padx=16)

        cols = ("ID", "Time", "Protocol", "Size (B)", "Summary")
        tree = ttk.Treeview(dlg, columns=cols, show="headings")
        for c, w in zip(cols, [80, 80, 70, 80, 380]):
            tree.heading(c, text=c)
            tree.column(c, width=w, anchor="w")

        for e in entries:
            params_str = "  ".join(f"{k}={v}" for k, v in
                                   list(e["params"].items())[:3])
            tree.insert("", tk.END,
                values=(e["id"], e["ts"], e["proto"], e["size"], params_str))

        vsb = ttk.Scrollbar(dlg, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y", padx=(0, 16), pady=8)
        tree.pack(expand=True, fill="both", padx=16, pady=8)

        btn_row = tk.Frame(dlg, bg=BG)
        btn_row.pack(fill="x", padx=16, pady=(0, 10))

        def replay():
            sel = tree.selection()
            if not sel:
                return
            iid = tree.set(sel[0], "ID")     # item() would turn digits into a number
            entry = self.history.get(iid)
            if entry:
                with self._packet_lock:
                    self.last_raw_packet = entry["packet"]
                    self.last_proto      = entry["proto"]
                    self.last_etype      = int.from_bytes(entry["packet"][12:14], "big")
                self._log_message(
                    f"[✔] Replayed packet [{iid}] {len(entry['packet'])} bytes", "success")
                self._refresh_hex_editor(entry["packet"], self.last_etype)
                self._refresh_inspector(entry["packet"], self.last_etype)
                dlg.destroy()

        def delete_entry():
            sel = tree.selection()
            if not sel:
                return
            iid = tree.set(sel[0], "ID")
            self.history.remove(iid)
            tree.delete(sel[0])

        def clear_all():
            self.history.clear()
            for row in tree.get_children():
                tree.delete(row)

        for (txt, cmd, fg, bg) in [
            ("▶  LOAD/REPLAY", replay,       BG,  CYAN),
            ("✕  DELETE",      delete_entry, WHITE, RED),
            ("CLEAR ALL",      clear_all,    DIM,  SEL_BG),
        ]:
            tk.Button(btn_row, text=txt, fg=fg, bg=bg,
                relief=tk.FLAT, cursor="hand2",
                font=(FONT, 9, "bold"), command=cmd,
                highlightthickness=1, highlightbackground=BORDER,
            ).pack(side="left", padx=4, ipady=4, ipadx=8)

    # ────────────────────────────────────────────────────────────────────────
    #   HELP DIALOG
    # ────────────────────────────────────────────────────────────────────────
    def _show_help(self) -> None:
        dlg = tk.Toplevel(self)
        dlg.title(f"How to Use — OCraftX {VERSION}")
        dlg.geometry("660x580")
        dlg.configure(bg=BG)
        dlg.transient(self)
        dlg.grab_set()

        tk.Label(dlg, text=f"🦉  OCraftX {VERSION} — How to Use",
                 fg=CYAN, bg=BG, font=(FONT, 12, "bold")
                 ).pack(anchor="w", padx=20, pady=(16, 4))
        tk.Frame(dlg, bg=BORDER, height=1).pack(fill="x", padx=20)

        txt = scrolledtext.ScrolledText(dlg, bg=BG, fg=WHITE,
            font=(FONT_MONO, 10), borderwidth=0, relief=tk.FLAT,
            padx=20, pady=12)
        txt.pack(expand=True, fill="both")

        content = [
            ("header", "⚠  LEGAL & ETHICAL WARNING"),
            ("warn",   "This tool is for AUTHORIZED SECURITY TESTING only."),
            ("warn",   "Do NOT use on any network without explicit written permission."),
            ("warn",   "Unauthorized use may be illegal under applicable law.\n"),
            ("header", "PROTOCOLS SUPPORTED"),
            ("info",   "  ARP  — Address Resolution Protocol (request / reply)"),
            ("info",   "  ICMP — Internet Control Message Protocol (echo, unreachable…)"),
            ("info",   "  TCP  — Transmission Control Protocol (SYN, ACK, RST, etc.)"),
            ("info",   "  UDP  — User Datagram Protocol"),
            ("info",   "  RAW  — Arbitrary Ethernet frame with custom payload\n"),
            ("header", "BASIC WORKFLOW"),
            ("info",   "  1. Select protocol tab (ARP / ICMP / TCP / UDP / RAW)."),
            ("info",   "  2. Fill in source/destination fields."),
            ("info",   "     → Use ⟳ AUTO-FILL to detect local MAC/IP automatically."),
            ("info",   "  3. Click ▶ CRAFT PACKET to build and display the frame."),
            ("info",   "  4. Review the colour-coded hex dump in Output Log."),
            ("info",   "  5. Switch to INSPECTOR tab to decode protocol fields."),
            ("info",   "  6. Switch to HEX EDITOR to make byte-level modifications.\n"),
            ("header", "EXPORT OPTIONS"),
            ("info",   "  Copy Hex Dump       — Annotated log output"),
            ("info",   "  Copy Raw Bytes      — \\x-escaped byte string"),
            ("info",   "  Copy Scapy Snippet  — Ready-to-run Scapy Python code"),
            ("info",   "  Copy C Array        — C unsigned char[] declaration"),
            ("info",   "  Copy Wireshark Hex  — Wireshark-compatible hex dump"),
            ("info",   "  Save Packet (.bin)  — Write raw bytes to file"),
            ("info",   "  Export PCAP         — Current frame for Wireshark"),
            ("info",   "  Session Report      — HTML page of all crafted packets\n"),
            ("header", "SEND RAW FRAME  (Linux only, root required)"),
            ("warn",   "  Tick 'I HAVE EXPLICIT AUTHORIZATION' checkbox first."),
            ("warn",   "  Set the correct interface (INTERFACES button helps)."),
            ("warn",   "  Click SEND RAW FRAME — confirmation dialog appears.\n"),
            ("header", "LIVE CAPTURE  (Linux only, root required)"),
            ("info",   "  Set interface + max packet count in LIVE CAPTURE tab."),
            ("info",   "  Click ▶ START CAPTURE to sniff."),
            ("info",   "  Click a captured packet to view its hex dump."),
            ("info",   "  Click ■ STOP when done.\n"),
            ("header", "SESSION HISTORY"),
            ("info",   "  All crafted packets are stored automatically."),
            ("info",   "  Open HISTORY to load/replay a previous packet."),
        ]
        for tag, line in content:
            txt.insert(tk.END, f"  {line}\n", tag)

        txt.tag_configure("header", foreground=YELLOW,
                          font=(FONT_MONO, 10, "bold"))
        txt.tag_configure("info",   foreground=WHITE_DIM)
        txt.tag_configure("warn",   foreground=ORANGE)
        txt.config(state=tk.DISABLED)

        tk.Button(dlg, text="  Close  ",
            fg=BG, bg=CYAN, relief=tk.FLAT, cursor="hand2",
            font=(FONT, 9, "bold"), command=dlg.destroy,
        ).pack(pady=10)

    # ────────────────────────────────────────────────────────────────────────
    #   EXIT
    # ────────────────────────────────────────────────────────────────────────
    def _safe_exit(self) -> None:
        if messagebox.askyesno("Exit", f"Exit {APP_NAME}?"):
            if self._capture:
                self._capture.stop()
            self.destroy()
