"""Telemetry spoofing / injection attack demonstrations.

STATUS: field_modification_attack is implemented (DRS field only so far).
replay_attack and full_injection_attack remain stubs.

Demonstrates that EA's F1 UDP telemetry protocol has no authentication,
encryption, or integrity checking: any process that knows the target
host/port can send telemetry a receiving application -- such as this
project's own dashboard.py -- will accept and display as if it came from
the game.
"""

from __future__ import annotations

from parser import _CAR_TELEMETRY_SIZE, _HEADER_SIZE, parse_packet_header
from telemetry_types import TelemetryData

# Byte offset of m_drs within one car's 60-byte CarTelemetryData block.
# See _CAR_TELEMETRY_FORMAT in parser.py: speed(2) + throttle/steer/brake(12)
# + clutch(1) + gear(1) + engineRPM(2) = 18 bytes in, then m_drs (1 byte).
_DRS_OFFSET_IN_BLOCK = 18

# Field name -> (offset within car block, size in bytes)
_SUPPORTED_FIELDS = {
    "drs": (_DRS_OFFSET_IN_BLOCK, 1),
}


def replay_attack(
    captured_packets: list[bytes], target_host: str, target_port: int
) -> None:
    """Resend previously captured raw UDP packets, unmodified, to a target.

    TODO:
    - Open a UDP socket and sock.sendto() each entry in captured_packets to
      (target_host, target_port), optionally pacing sends to mimic the
      original ~60Hz-ish capture rate rather than bursting them all at once.
    - Decide how captured_packets are produced/stored -- likely a small
      capture utility that dumps raw bytes to disk, loaded back in here.
    """
    raise NotImplementedError("replay_attack is not implemented yet")


def field_modification_attack(
    base_packet: bytes, field_name: str, new_value: object
) -> bytes:
    """Take one real captured packet and tamper with a single field.

    Returns the crafted bytes; sending them is the caller's responsibility.
    Currently supports only field_name="drs" (new_value: bool/0/1).
    """
    if field_name not in _SUPPORTED_FIELDS:
        raise NotImplementedError(f"Field '{field_name}' not yet supported")

    header = parse_packet_header(base_packet)
    player_index = header["player_car_index"]

    offset_in_block, size = _SUPPORTED_FIELDS[field_name]
    absolute_offset = _HEADER_SIZE + (player_index * _CAR_TELEMETRY_SIZE) + offset_in_block

    if len(base_packet) < absolute_offset + size:
        raise ValueError("base_packet too short to contain the target field")

    tampered = bytearray(base_packet)

    if field_name == "drs":
        tampered[absolute_offset] = 1 if new_value else 0

    return bytes(tampered)


def full_injection_attack(
    target_host: str, target_port: int, fake_data: TelemetryData
) -> None:
    """Build and send an entirely synthetic packet from a TelemetryData
    object -- no real captured packet involved.

    TODO:
    - Construct a valid PacketHeader (plausible session UID, session time,
      frame identifiers, player car index) using parser.py's header format.
    - Pack fake_data's fields into a Car Telemetry packet body (inverse of
      parse_car_telemetry_packet: percentages back to 0.0-1.0 floats,
      "OPEN"/"CLOSED" back to 1/0) using parser._CAR_TELEMETRY_FORMAT.
    - Open a UDP socket and sock.sendto() the assembled bytes to
      (target_host, target_port).
    """
    raise NotImplementedError("full_injection_attack is not implemented yet")