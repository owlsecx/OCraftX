from __future__ import annotations
from .deps import List, Optional, os, platform, sys, tk
from .constants import APP_NAME, APP_TITLE, DEVELOPER, VERSION, WEBSITE
from .gui import OCraftXApp

# ─── ENTRY POINT ─────────────────────────────────────────────────────────────
def main(argv: Optional[List[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(
        prog="ocraftx",
        description=f"{APP_TITLE} {VERSION} — {DEVELOPER} · {WEBSITE}",
    )
    ap.add_argument("-V", "--version", action="version",
                    version=f"{APP_NAME} {VERSION} — {DEVELOPER} · {WEBSITE}")
    ap.parse_args(argv)

    if (platform.system() != "Windows"
            and not os.environ.get("DISPLAY")
            and not os.environ.get("WAYLAND_DISPLAY")):
        sys.stderr.write(
            f"{APP_NAME}: no graphical display detected (DISPLAY/WAYLAND_DISPLAY unset).\n"
            "This is a GUI application — launch it from a desktop session.\n")
        sys.exit(1)

    try:
        app = OCraftXApp()
    except tk.TclError as exc:
        sys.stderr.write(f"{APP_NAME}: cannot initialise GUI: {exc}\n")
        sys.exit(1)
    app.mainloop()
    return 0
