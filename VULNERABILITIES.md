# Vulnerability Findings

Findings from testing `spoofer.py`'s attacks against the project's own
dashboard, acting as a stand-in for any real-world receiving application.

## Executive Summary

Testing confirmed that EA's F1 UDP telemetry protocol has no authentication,
encryption, or integrity checking. Three distinct attack techniques —
single-field modification, packet replay, and full packet injection — were
all sufficient to make a receiving dashboard display fabricated vehicle
state with no detection or rejection by the receiver. Notably, full
injection succeeded without ever observing real traffic, meaning an
attacker requires only the publicly documented packet format to forge
convincing telemetry from scratch. This confirms the protocol is vulnerable
to spoofing by any process able to reach the receiving application's
listening port.

## Methodology

Testing was conducted entirely on localhost, using this project's own
components as both the legitimate data source and the target: `fake_sender.py`
generated correctly-structured, spec-compliant Car Telemetry packets
(1352 bytes, matching the official F1 25 UDP Specification) to simulate the
real game, and `dashboard.py` acted as the receiving application under test.
`spoofer.py`'s three attack functions were each exercised against this
target, sending crafted packets directly to the dashboard's listening port
(UDP 20777):

- `field_modification_attack` tampered a single field (`m_drs`) in an
  otherwise valid captured/generated packet.
- `replay_attack` resent a short sequence of previously generated packets
  several seconds after their original timestamp, unmodified.
- `full_injection_attack` constructed an entirely synthetic packet from a
  `TelemetryData` object, with no real captured packet used as a basis.

## Findings

| Attack Type | Description | Result | Severity | Suggested Mitigation |
|---|---|---|---|---|
| Field Modification | A single byte (`m_drs`, offset 18 within the player's `CarTelemetryData` block) was flipped in an otherwise valid, spec-compliant packet, forcing DRS from closed to open | Dashboard immediately displayed "DRS OPEN" (with its full visual state change) despite no such event occurring in the simulated session; the forged packet was accepted with no validation. See screenshot below. | High | HMAC-based packet signing; source/host allowlisting; physical plausibility checks on rapid state changes |
| Replay | A short sequence of previously generated packets was resent several seconds after their original timestamp, with no modification | Dashboard displayed the replayed sequence identically to live data, with no indication the data was stale or out of context. See screenshot below. | Medium | Timestamp or nonce validation; reject packets whose `session_time` doesn't advance monotonically or plausibly relative to wall-clock time |
| Full Injection | An entirely synthetic packet was constructed from a `TelemetryData` object (extreme/impossible values: 349 km/h, DRS open, 140°C tyres) with no real packet ever observed or captured beforehand | Dashboard displayed the fabricated extreme values without any rejection or anomaly warning, confirming no plausibility checking exists | High | Physical plausibility bounds on incoming values (e.g. reject speed/temperature outside realistic ranges); packet authentication would prevent this class of attack entirely |

**Evidence — Field Modification (DRS spoof):**

![DRS spoofing attack result](screenshots/drs-spoof-attack.png)

*The dashboard displays "DRS OPEN" (green glow, forced visual state) despite the underlying packet having `speed=150 km/h`, `throttle=100%`, `brake=0%` — values from a normal driving state where DRS should be closed. The packet's DRS field was the only modification made.*

**Evidence — Replay Attack:**

![Replay attack result](screenshots/replay-attack.png)

*The dashboard displays a previously generated sequence as current live data, several seconds after the packets were originally created, confirming the replay was accepted without detection of staleness.*

**Evidence — Full Injection:**

![Full injection attack result](screenshots/full-injection-attack.png)

*The dashboard displays entirely fabricated, physically implausible values (349 km/h, DRS open, 140°C tyre temperatures) constructed from scratch with no real packet ever observed, confirming no authentication or plausibility checking exists.*

## Additional Robustness Test

In addition to the three spoofing attacks above, a flood test was conducted to assess the dashboard's behavior under high packet volume with no pacing (`demos/test_flood_dos.py`). This is not a spoofing/authentication-bypass technique -- it tests availability/robustness under load rather than data integrity, so it doesn't fit the Findings table's Attack Type / Description / Result / Severity / Mitigation columns above and is written up separately below, using the same Methodology / Result / Severity / Mitigation structure as each table row for direct comparability.

**Methodology:** Correctly-structured Car Telemetry packets were sent to the dashboard's listening port continuously for 5 seconds, with no delay between sends (as fast as the sending process could manage), and the dashboard's responsiveness was observed during the flood.

**Result:** ~32,300 packets/sec were sent over 5 seconds (161,581 packets total) with no pacing between sends. The dashboard remained fully responsive throughout the flood: telemetry values continued updating smoothly and coherently (visible as multiple complete, uninterrupted sine-wave cycles on the speed and throttle/brake charts), with no observable lag, freezing, or crash. The background listener thread's lock-protected shared state (see `parser.py`'s `_listener_lock`) appears to isolate the UI rendering fragment from flood-induced load on the socket receive loop.

**Severity:** Low. The dashboard demonstrated good robustness against a simple unpaced flood at this volume; no denial-of-service was achieved under these test conditions.

**Suggested Mitigation:** Rate limiting on the receiving application's UDP listener; running packet reception and UI rendering in separate processes rather than a single-threaded/GIL-bound setup, so a flood on the network thread cannot block the interface.

## Risk Assessment

The three attacks demonstrated here share a common root cause — the
complete absence of authentication on EA's UDP telemetry protocol — but
differ in the capability they require and therefore in who is realistically
affected:

- **Field modification and replay** require the attacker to have observed
  or captured at least one real packet beforehand, placing them within
  reach of anyone on the same local network as a legitimate telemetry
  stream (e.g. a shared LAN party, a public stream's local setup, or a
  compromised machine on the same network as a broadcast production).
- **Full injection** requires no prior observation at all — only the
  publicly published packet specification is needed, which is freely
  available on EA's own forums. This significantly lowers the barrier to
  exploitation and extends the realistic threat to any actor who knows or
  can guess a target's IP address and listening port, including over the
  internet if that port is exposed rather than restricted to localhost.

In all three cases, the affected parties are third-party applications
built on this protocol: custom dashboards (as built in this project),
streaming overlays, race-engineer tools, and any downstream system (e.g.
esports scoring or broadcast graphics) that trusts this data without
independent verification. The game's own internal state is not affected —
these attacks only deceive external listeners, not the game itself.

## Recommendations

- **Packet authentication (addresses all three findings):** Add an
  HMAC-based signature to each packet, computed from a key shared between
  the game and authorized receiving applications. This would cause all
  three attack types to fail outright, since forged or replayed packets
  could no longer produce a valid signature.
- **Timestamp/nonce validation (addresses Replay specifically):** Reject
  packets whose `session_time` does not advance monotonically and
  plausibly relative to wall-clock time, preventing stale packets from
  being accepted as current.
- **Source/host allowlisting (addresses Field Modification and Replay):**
  Restrict the receiving application to accept packets only from an
  explicitly trusted IP (e.g. `127.0.0.1` or a configured LAN address),
  reducing the attack surface for network-local attackers.
- **Physical plausibility checks (addresses Full Injection specifically,
  and complements the others):** Reject or flag values outside realistic
  physical bounds (e.g. speed above ~380 km/h, tyre temperatures above
  ~130°C, or physically impossible frame-to-frame deltas), providing a
  lightweight defense even without full authentication in place.

## MITRE ATT&CK Mapping

| Finding | Technique ID | Technique Name | Tactic |
|---|---|---|---|
| Field Modification | T1565.002 | Transmitted Data Manipulation | Impact |
| Replay Attack | T1539 | Steal Web Session Cookie (closest analog: session replay) | Credential Access |
| Full Injection | T1036 | Masquerading | Defense Evasion |
| Flood / DoS | T1499 | Endpoint Denial of Service | Impact |

Note: ATT&CK is primarily designed for enterprise IT environments. The mappings above represent the closest structural equivalents for each spoofing technique in the context of a UDP telemetry protocol.