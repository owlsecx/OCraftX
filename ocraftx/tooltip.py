from __future__ import annotations
from .deps import Optional, tk
from .constants import CYAN, FONT_MONO, SIDEBAR_BG

# ════════════════════════════════════════════════════════════════════════════
#   TOOLTIPS
# ════════════════════════════════════════════════════════════════════════════

class ToolTip:
    def __init__(self, widget, text: str):
        self._w = widget
        self._text = text
        self._tip: Optional[tk.Toplevel] = None
        widget.bind("<Enter>", self._show)
        widget.bind("<Leave>", self._hide)

    def _show(self, _=None):
        if self._tip:
            return
        x = self._w.winfo_rootx() + 10
        y = self._w.winfo_rooty() + self._w.winfo_height() + 4
        self._tip = tk.Toplevel(self._w)
        self._tip.wm_overrideredirect(True)
        self._tip.wm_geometry(f"+{x}+{y}")
        tk.Label(
            self._tip, text=self._text,
            bg=SIDEBAR_BG, fg=CYAN,
            font=(FONT_MONO, 8),
            padx=8, pady=4,
            relief=tk.SOLID, bd=1,
        ).pack()

    def _hide(self, _=None):
        if self._tip:
            self._tip.destroy()
            self._tip = None
