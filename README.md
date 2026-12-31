<h1 align="center">🦉 OCraftX</h1>

<p align="center"><b>Advanced Network Packet Crafter</b><br/>
ARP · ICMP · TCP · UDP · RAW · Hex editor · Protocol decoder · Live capture · PCAP export</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCraftX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Craft and send packets only on networks and lab systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OCraftX is an advanced network packet crafting and inspection GUI for authorised lab use. Analysts can build ARP, ICMP, TCP, UDP, and raw frames, edit bytes in a hex view, and decode protocol fields before optional AF_PACKET send. Live capture, session history, and export support hands-on protocol education and defensive packet analysis.

## ✨ Features

- Multi-protocol frame crafting for ARP, ICMP, TCP, UDP, and RAW payloads
- Real-time colour-coded hex dump with an inline hex editor before send
- Protocol field decoder and inspector panel for structured review
- Live packet capture via AF_PACKET on Linux (privileged)
- Session history with replay, PCAP export of the current frame and an HTML report of the session
- Interface and local addressing helpers for lab topologies

## ⚙️ Requirements

- **Linux** with a desktop session (GUI)
- **Python 3.8+** with `tkinter` (standard library; on some distributions install the `python3-tk` package)
- `psutil` (optional) for the interface list
- Root privileges for live capture and sending raw frames

## 📥 Install

```bash
git clone https://github.com/owlsecx/OCraftX.git
cd OCraftX
pip install .          # installs the `OCraftX` command
# or run it without installing:
python3 -m ocraftx
```

## 🚀 Usage

```bash
OCraftX          # open the GUI
OCraftX -V       # print the version
OCraftX --help

# without installing:
python3 -m ocraftx --help
```

## 🗂️ Project layout

A Python package (`ocraftx/`): `deps`, `constants`, `checksums`, `packet_engine`, `capture`, `interfaces`, `history`, `tooltip`, `htmlkit`, `report`, `gui` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCraftX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
