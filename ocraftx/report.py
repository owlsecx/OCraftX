from __future__ import annotations
from .deps import List, datetime
from .constants import APP_NAME, DEVELOPER, VERSION, WEBSITE
from .htmlkit import html, html_page, html_table, html_tiles

# ════════════════════════════════════════════════════════════════════════════
#   SESSION REPORT
# ════════════════════════════════════════════════════════════════════════════

def session_page(entries: List[dict], engine) -> str:
    """HTML report of the crafted packets: decoded fields and bytes of each."""
    body = html_tiles([("Packets", len(entries), "crafted in this session"),
                       ("Bytes", sum(e["size"] for e in entries), ""),
                       ("Protocols", len({e["proto"] for e in entries}), "")])
    body += "<h2>Packets</h2>\n" + html_table(
        ("ID", "Time", "Protocol", "Bytes", "Parameters"),
        [(e["id"], e["ts"], e["proto"], e["size"],
          ", ".join(f"{k}={v}" for k, v in e["params"].items())) for e in entries])
    body += "<h2>Details</h2>\n"
    for e in entries:
        raw   = e["packet"]
        lines = "\n".join(f"{i:04x}  {raw[i:i+16].hex(' ')}" for i in range(0, len(raw), 16))
        body += (f'<details><summary>{html.escape(e["proto"])} · {e["id"]} · {e["ts"]}</summary>'
                 + html_table(("Layer", "Field", "Value"),
                              [(f["layer"], f["field"], f["value"]) for f in engine.decode_frame(raw)])
                 + f"<pre>{lines}</pre></details>\n")
    return html_page(APP_NAME, VERSION, f"{DEVELOPER} · {WEBSITE}", "Session Report",
                     [("Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))], body)
