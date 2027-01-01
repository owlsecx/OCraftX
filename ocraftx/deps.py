from __future__ import annotations

import sys
import platform
import struct
import socket
import threading
import re
import ipaddress
import uuid
import time
import os
import json
import hashlib
import random
import subprocess
import ctypes
from typing import Optional, Tuple, List, Dict, Any
from datetime import datetime
from collections import deque
try:
    import tkinter as tk
    from tkinter import ttk, scrolledtext, messagebox, filedialog, font as tkfont
except ImportError:
    tk = None
    ttk = None
    scrolledtext = None
    messagebox = None
    filedialog = None
    tkfont = None

# ─── Optional dependency ────────────────────────────────────────────────────
try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    psutil = None
    HAS_PSUTIL = False
