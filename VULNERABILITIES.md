# Vulnerability Findings

Findings from testing `spoofer.py`'s attacks against the project's own
dashboard, acting as a stand-in for any real-world receiving application.

## Executive Summary

Testing confirmed that EA's F1 UDP telemetry protocol has no authentication,
encryption, or integrity checking. A single-byte modification to a
legitimate-looking packet was sufficient to make a receiving dashboard
display a fabricated vehicle state (DRS forced open) that never actually
occurred, with no detection or rejection by the receiver. This confirms the
protocol is vulnerable to spoofing by any process able to reach the
receiving application's listening port.

## Methodology

Testing was conducted entirely on localhost, using this project's own
components as both the legitimate data source and the target: `fake_sender.py`
generated correctly-structured, spec-compliant Car Telemetry packets
(1352 bytes, matching the official F1 25 UDP Specification) to simulate the
real game, and `dashboard.py` acted as the receiving application under test.
`spoofer.py`'s `field_modification_attack` was used to tamper with a single
field (`m_drs`) in an otherwise valid captured/generated packet, which was
then sent directly to the dashboard's listening port (UDP 20777) alongside
or instead of legitimate traffic.

## Findings


| Attack Type | Description | Result | Severity | Suggested Mitigation |
|---|---|---|---|---|
| Field Modification | A single byte (`m_drs`, offset 18 within the player's `CarTelemetryData` block) was flipped in an otherwise valid, spec-compliant packet, forcing DRS from closed to open | Dashboard immediately displayed "DRS OPEN" (with its full visual state change) despite no such event occurring in the simulated session; the forged packet was accepted with no validation. See screenshot below. | High | HMAC-based packet signing; source/host allowlisting; physical plausibility checks on rapid state changes |

**Evidence — Field Modification (DRS spoof):**

![DRS spoofing attack result](screenshots/drs-spoof-attack.png)

*The dashboard displays "DRS OPEN" (green glow, forced visual state) despite the underlying packet having `speed=150 km/h`, `throttle=100%`, `brake=0%` — values from a normal driving state where DRS should be closed. The packet's DRS field was the only modification made.*
## Risk Assessment

_TODO: contextualize severity -- who is realistically affected (broadcast
overlays, streaming setups, third-party dashboards, esports scoring), and
under what conditions (same-network attacker, internet-exposed listener,
etc.), once replay and full injection attacks are also tested._

## Recommendations

_TODO: concrete mitigations for each finding above -- e.g. packet
authentication, source/host allowlisting, anomaly detection on
physically implausible telemetry values. Expand once replay and full
injection attacks are tested, since each may warrant a distinct mitigation._