# Threat Model

## System Overview

EA F1 games broadcast UDP telemetry packets to a configurable IP address and port (default: 20777). Any application on the network that listens on this port receives all telemetry data in real time. This project's dashboard acts as such a receiving application.

## Assets

- Telemetry data stream (speed, RPM, DRS status, tyre temps, lap times)
- Receiving application integrity (dashboard displaying correct data)
- User trust in displayed telemetry values

## Threat Actors

| Actor | Location | Capability | Motivation |
|---|---|---|---|
| Local network attacker | Same LAN as receiver | Knows IP + port, can send UDP | Manipulate displayed data, disrupt session |
| Malicious process (same host) | localhost | Full access to loopback | Inject false telemetry silently |
| Passive eavesdropper | Same network segment | Capture + replay packets | Feed stale data as live |

## Attack Surface

The UDP socket bound to 0.0.0.0:20777 accepts packets from any source. There is no:
- Authentication of the packet sender
- Integrity verification of packet contents
- Freshness check (timestamp or sequence number validation)
- Source IP allowlisting

## Threats Identified (STRIDE)

| Threat | Category | Finding |
|---|---|---|
| Attacker sends forged DRS status | Spoofing | Field modification attack (High) |
| Attacker replays old packets as current | Repudiation | Replay attack (Medium) |
| Attacker injects entirely fabricated data | Tampering | Full injection attack (High) |
| Attacker floods receiver with high packet volume | Denial of Service | Flood test — dashboard remained responsive (Low) |

## Mitigations

| Threat | Mitigation | Status |
|---|---|---|
| Spoofing / Tampering | HMAC-SHA256 packet signing | Implemented in secure_parser.py |
| Replay | Timestamp or nonce validation | Recommended, not yet implemented |
| Denial of Service | Lock-protected background listener thread | Inherent in architecture |
| Unauthorized source | Source IP allowlisting | Recommended, not yet implemented |

## Trust Boundaries

1. Game process → UDP socket: trusted (legitimate source)
2. Network → UDP socket: untrusted (any host can send)
3. UDP socket → parser: currently no verification (fixed in secure_parser.py)
4. Parser → dashboard: trusted (internal function call)
