"""Telemetry spoofing / injection attack demonstrations.

STATUS: skeleton only. No attack logic is implemented yet.

This module will demonstrate that EA's F1 UDP telemetry protocol has no
authentication, encryption, or integrity checking: any process on the
network path (or one that simply knows the target host/port) can send
telemetry that a receiving application -- such as this project's own
dashboard.py, or any third-party overlay/broadcast tool -- will accept and
display as if it came from the game.

Three attack types are stubbed here, roughly increasing in sophistication:

1. replay_attack     -- resend previously captured, unmodified real packets.
2. field_modification_attack -- take one real captured packet and tamper
   with a single field (e.g. force speed to 400 km/h) before resending.
3. full_injection_attack -- build an entirely synthetic packet from a
   TelemetryData object, with no real captured packet as a starting point.

Findings from exercising these should be written up in VULNERABILITIES.md,
not embedded as comments here.
"""

from __future__ import annotations

from telemetry_types import TelemetryData


def replay_attack(
    captured_packets: list[bytes], target_host: str, target_port: int
) -> None:
    """Resend previously captured raw UDP packets, unmodified, to a target.

    Demonstrates that packets are not tied to a session/timestamp in any
    way that a receiver enforces -- a captured packet replayed later is
    indistinguishable from a live one.

    TODO:
    - Open a UDP socket and sock.sendto() each entry in captured_packets to
      (target_host, target_port), optionally pacing sends to mimic the
      original ~60Hz-ish capture rate rather than bursting them all at once.
    - Decide how captured_packets are produced/stored -- likely a small
      capture utility (built on parser.listen_for_packets, or a raw
      recvfrom loop) that dumps raw bytes to disk, loaded back in here.
    - Consider whether session UID / frame identifier staleness in replayed
      packets causes the receiving app to reject or visibly glitch on them
      -- that's itself a finding worth recording in VULNERABILITIES.md.
    """
    raise NotImplementedError("replay_attack is not implemented yet")


def field_modification_attack(
    base_packet: bytes, field_name: str, new_value: object
) -> bytes:
    """Take one real captured packet and tamper with a single field.

    Returns the crafted bytes; sending them is the caller's responsibility
    (kept separate so the crafted packet can be inspected/tested before
    it's ever put on the wire).

    TODO:
    - Parse base_packet with parser.parse_packet_header (and the relevant
      parse_*_packet function) to locate field_name's byte offset and type.
    - Overwrite just that field's bytes in a mutable copy of base_packet
      (e.g. via struct.pack_into on a bytearray) -- everything else in the
      packet, including any checksum/CRC if the format has one, stays as
      captured.
    - Validate new_value's type/range against the field's real encoding
      (e.g. writing a float where the spec expects a uint16 will corrupt
      the packet) and decide whether that validation belongs in this
      function or is left to the caller as an intentional attack surface.
    - A natural first target: field_name="m_drs" on a Car Telemetry packet,
      forcing DRS OPEN on the dashboard regardless of the real car state --
      this is the demo moment referenced in dashboard.py's DRS glow effect.
    """
    raise NotImplementedError("field_modification_attack is not implemented yet")


def full_injection_attack(
    target_host: str, target_port: int, fake_data: TelemetryData
) -> None:
    """Build and send an entirely synthetic packet from scratch.

    Unlike field_modification_attack, this never touches a real captured
    packet -- it constructs a well-formed UDP telemetry packet purely from
    a TelemetryData object, proving an attacker doesn't need to observe
    real traffic first to spoof convincing data.

    TODO:
    - Construct a valid PacketHeader (packet format/version, a plausible
      session UID, session time, frame identifiers, player car index) --
      see parser.py's header field notes for the layout to target.
    - Pack fake_data's fields into a Car Telemetry packet body (inverse of
      parse_car_telemetry_packet: percentages back to 0.0-1.0 floats,
      "OPEN"/"CLOSED" back to 1/0, etc.) using struct.pack or a ctypes
      Structure mirroring the real layout.
    - Open a UDP socket and sock.sendto() the assembled bytes to
      (target_host, target_port).
    - Decide whether to also emit companion Lap Data / Car Status packets
      so a receiving dashboard's full UI (not just car telemetry fields)
      reflects fake_data convincingly.
    """
    raise NotImplementedError("full_injection_attack is not implemented yet")
