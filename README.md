# F1 Telemetry Security Research

> Analysis and exploitation of spoofing vulnerabilities in EA F1's UDP telemetry protocol — with implemented HMAC mitigation and full validation.

![Tests](https://github.com/ImaneTech/f1-telemetry-security/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.14-blue)
![License](https://img.shields.io/badge/License-Educational-lightgrey)

---

## Overview

EA F1 games broadcast real-time car telemetry over UDP — speed, RPM, DRS status, tyre temperatures, lap times — to any application listening on port 20777. This protocol, widely used by the community for dashboards and streaming overlays, includes no authentication or integrity verification of any kind.

This project covers the full security research lifecycle:

- Protocol analysis and binary parsing from the official EA F1 25 specification
- Live telemetry dashboard with track position map and interactive attack control panel
- Three spoofing attacks demonstrated end-to-end against a live dashboard
- HMAC-SHA256 mitigation implemented, tested, and validated against all three attacks
- Automated test suite (10 tests), GitHub Actions CI, and structured vulnerability documentation

---

## Demo

<!-- TODO: replace YOUR_VIDEO_ID with the real YouTube video ID once the demo video is uploaded -->
<!-- [![F1 Telemetry Security Research — Live Demo](https://img.youtube.com/vi/YOUR_VIDEO_ID/maxresdefault.jpg)](https://www.youtube.com/watch?v=YOUR_VIDEO_ID) -->

> Live telemetry dashboard, three spoofing attacks triggered in real time, and HMAC mitigation blocking all three.

---

## Report

Full research report (10 chapters): protocol analysis, attack methodology, vulnerability findings, and mitigation recommendations.

<!-- TODO: add the PDF report to docs/ and uncomment this link -->
<!-- [Read the full report (PDF)](docs/F1_Telemetry_Security_Report.pdf) -->

---

## Vulnerability Findings

| Finding | Severity | Result |
|---|---|---|
| Field Modification | High | Single-byte DRS tamper accepted with no validation |
| Replay Attack | Medium | Stale packets accepted as live, no freshness check |
| Full Injection | High | Entirely synthetic packet accepted, no authentication |
| Flood / DoS | Low | Dashboard remained fully responsive under ~32,300 packets/sec |

Full methodology, evidence screenshots, and MITRE ATT&CK mapping: [VULNERABILITIES.md](VULNERABILITIES.md)

Threat model and trust boundary analysis: [THREAT_MODEL.md](THREAT_MODEL.md)

---

## HMAC Mitigation

`secure_parser.py` is a drop-in replacement for `parser.py` that verifies a 32-byte HMAC-SHA256 signature on every incoming packet. Packets without a valid signature are rejected before parsing.

Validation result: all three spoofing attacks fail against the secured receiver.

```
[secure_parser] REJECTED — invalid or missing HMAC signature (1352 bytes)
[secure_parser] REJECTED — invalid or missing HMAC signature (1352 bytes)
[secure_parser] REJECTED — invalid or missing HMAC signature (1352 bytes)
```

---

## Project Structure

```
telemetry_types.py        Shared TelemetryData schema (14 fields)
mock_data.py              Simulated lap data generator
parser.py                 Real UDP packet decoder (Header, Car Telemetry, Lap Data, Car Status)
spoofer.py                Attack implementations (field modification, replay, full injection)
secure_parser.py          HMAC-verified parser — drop-in replacement for parser.py
secure_sender.py          Signs packets with HMAC-SHA256 before sending
dashboard.py              Streamlit live dashboard with track map and attack panel
fake_sender.py            Sends spec-compliant 1352-byte Car Telemetry packets
config.py                 Shared configuration (host, port, track length)
demos/                    Standalone attack and mitigation demonstration scripts
tests/                    Pytest unit test suite (10 tests, 0 skips)
.github/workflows/        GitHub Actions CI pipeline (pytest on push/PR to main)
VULNERABILITIES.md        Vulnerability findings with evidence and MITRE ATT&CK mapping
THREAT_MODEL.md           STRIDE threat model and trust boundary analysis
docs/                     Research report (PDF)
```

---

## Getting Started

**Requirements:** Python 3.10+

```bash
git clone https://github.com/ImaneTech/f1-telemetry-security.git
cd f1-telemetry-security
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

**Run the dashboard with simulated data:**

```bash
python fake_sender.py
python -m streamlit run dashboard.py
```

**Run the HMAC mitigation demo:**

```bash
python secure_parser.py
python demos/test_hmac_mitigation.py
```

**Run the test suite:**

```bash
python -m pytest tests/ -v
```

---

## Tech Stack

| Tool | Role |
|---|---|
| Python 3 | Primary language |
| socket / struct | UDP networking and binary decoding |
| Streamlit | Live dashboard interface |
| hmac / hashlib | HMAC-SHA256 packet signing and verification |
| pytest | Automated unit test suite |
| GitHub Actions | CI pipeline |
| Wireshark | Raw packet inspection |

---

## Disclaimer

Educational security research project. Not affiliated with, endorsed by, or connected to EA, Codemasters, or the FIA. All experiments run on localhost with no interaction with EA's servers and no impact on other players. Not intended for use against systems without explicit authorization.

---

## Author

**Imane Zouine** — 3rd year Cybersecurity & Digital Trust, ENSAJ
GitHub: [ImaneTech](https://github.com/ImaneTech)
