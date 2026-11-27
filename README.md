![Tests](https://github.com/ImaneTech/f1-telemetry-security/actions/workflows/tests.yml/badge.svg)

# F1 Telemetry Security Research

> Analysis and exploitation of spoofing vulnerabilities in EA F1's UDP telemetry protocol — with implemented HMAC mitigation and full validation.

![Python](https://img.shields.io/badge/Python-3.14-blue)
![License](https://img.shields.io/badge/License-Educational-lightgrey)
![Protocol](https://img.shields.io/badge/Protocol-UDP%2020777-red)
![Security](https://img.shields.io/badge/Mitigation-HMAC--SHA256-brightgreen)

---

## System Architecture

<p align="center">
  <img src="screenshots/f1_telemetry_security_architecture_clean.svg" width="100%" alt="F1 Telemetry Security Architecture">
</p>

---

## Executive Summary

Formula 1 racing simulators and games broadcast real-time telemetry over UDP (port 20777) to external client applications, including driver displays, strategy tools, and broadcast overlays. The standard protocol operates without cryptographic integrity verification or origin authentication.

This project implements:
- Specification-accurate binary decoding of EA F1 UDP packets (Car Telemetry, Lap Data, and Header structures).
- An interactive broadcast-style security monitoring dashboard built on Streamlit with an authentic Silverstone Circuit GPS tracker.
- End-to-end demonstration of three network attacks: Field Modification (CWE-20), Packet Replay (CAPEC-24), and Full Packet Injection (CWE-306).
- A backwards-compatible HMAC-SHA256 signature verification mitigation that neutralizes all three attack vectors with negligible latency overhead.
- An automated unit test suite verifying parser robustness, binary tampering logic, and mitigation integrity.

---

## Demonstration Video

[![F1 Telemetry Security Lab Demo](https://img.youtube.com/vi/YOUR_VIDEO_ID/maxresdefault.jpg)](https://www.youtube.com/watch?v=YOUR_VIDEO_ID)

> Replace `YOUR_VIDEO_ID` with the published YouTube video identifier.

---

## Vulnerability Analysis

| Vulnerability | Classification | Impact | Result |
| :--- | :--- | :--- | :--- |
| **Field Modification** | CWE-20 | Unauthorized state change | Single-byte tamper on DRS status (`m_drs`) accepted without verification |
| **Packet Replay** | CAPEC-24 | Telemetry spoofing | Stale captured braking frames accepted as live; absence of sequence freshness |
| **Full Injection** | CWE-306 | System compromise | Synthetic packets accepted without origin validation |
| **Volumetric Flood** | CWE-400 | Denial of Service | Tested up to ~32,300 packets/sec; dashboard thread remained responsive |

The security assessment and attack scenarios correspond to STRIDE threat modeling and MITRE ATT&CK enterprise tactics.

---

## Mitigation: HMAC-SHA256 Verification

To resolve protocol vulnerabilities without requiring stateful TLS handshakes over UDP, an authentication trailer is appended to outgoing packets.

```
+-------------------------------------------------------+---------------------+
| Standard F1 UDP Packet Payload (e.g., 1,352 bytes)   | HMAC-SHA256 (32 B)  |
+-------------------------------------------------------+---------------------+
```

The secure parser (`secure_parser.py`) enforces cryptographic verification prior to decoding:
- Packets with missing, altered, or forged signatures are immediately dropped.
- Tampered packets (e.g. modified DRS bytes or replayed stale packets) fail verification deterministically.

---

## Repository Structure

```
f1-telemetry-security/
|-- .github/workflows/          Continuous integration test workflows
|-- demos/                      Standalone attack & mitigation execution scripts
|-- screenshots/                Visual verification evidence
|-- tests/                      Automated pytest unit test suite
|-- src/                        Modular application source packages
|   |-- app/                    User interface components
|   |   `-- dashboard.py        Interactive Streamlit telemetry security lab
|   |-- core/                   Protocol decoding and schemas
|   |   |-- config.py           Network constants and circuit parameters
|   |   |-- parser.py           Binary UDP specification packet decoder
|   |   `-- telemetry_types.py  Data structure schemas
|   |-- security/               Exploitation and mitigation logic
|   |   |-- secure_parser.py    HMAC-authenticated secure receiver
|   |   |-- secure_sender.py    Cryptographic packet signer
|   |   `-- spoofer.py          Field modification, replay, and injection engines
|   `-- simulation/             Vehicle dynamics and network broadcast
|       |-- fake_sender.py      High-frequency UDP telemetry stream broadcaster
|       `-- mock_data.py        Silverstone driving dynamics engine
|-- .gitignore                  Git ignore rules
|-- pyproject.toml              Standard Python packaging & pytest configuration
|-- requirements.txt            Curated dependencies
|-- run_tests.ps1               PowerShell automated test runner
`-- README.md                   Technical documentation
```

---

## Getting Started

### Prerequisites

- Python 3.10 or higher
- PowerShell (Windows) or Bash (macOS / Linux)

### Installation

```powershell
git clone https://github.com/ImaneTech/f1-telemetry-security.git
cd f1-telemetry-security
python -m venv venv
venv\Scripts\pip install -r requirements.txt
```

### Running the Live Security Lab

Open two terminal sessions:

**Session 1: Telemetry Generator**
```powershell
venv\Scripts\python.exe -m src.simulation.fake_sender
```

**Session 2: Dashboard**
```powershell
venv\Scripts\python.exe -m streamlit run src/app/dashboard.py
```

Access the interface in a web browser at `http://localhost:8501`.

---

## Validation and Testing

### Automated Test Suite

Run the full automated test suite:

```powershell
venv\Scripts\python.exe -m pytest tests/ -v
```

Or execute the PowerShell wrapper:

```powershell
.\run_tests.ps1
```

### Standalone HMAC Mitigation Verification

To verify that unauthenticated and tampered packets are rejected while signed packets are accepted:

```powershell
venv\Scripts\python.exe demos\hmac_demo.py
```

---

## Technical Specifications

| Component | Implementation |
| :--- | :--- |
| **Language** | Python 3.14 |
| **Protocol** | UDP (Standard port 20777) |
| **Binary Serialization** | Python `struct` (Little-endian) |
| **Cryptography** | HMAC-SHA256 (Constant-time comparison via `hmac.compare_digest`) |
| **User Interface** | Streamlit, SVG vector graphics, HTML5 |
| **Testing** | Pytest, unittest.mock |
| **CI/CD** | GitHub Actions |

---

## Disclaimer

This project is an educational security research initiative. It is not affiliated with, endorsed by, or connected to Formula 1, the FIA, Electronic Arts, or Codemasters. All evaluations are conducted in controlled local testing environments.
