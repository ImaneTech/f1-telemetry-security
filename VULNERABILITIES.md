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