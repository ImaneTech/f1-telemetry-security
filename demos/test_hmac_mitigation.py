"""Demonstrates that all three spoofing attacks fail against
secure_parser.py's HMAC verification.

Sends one legitimate signed packet (should be ACCEPTED), then sends
each of the three attacks without a valid signature (all should be
REJECTED). Watch secure_parser.py's terminal output to confirm.

Run secure_parser.py in one terminal FIRST, then:
    python demos/test_hmac_mitigation.py
"""

import hashlib
import hmac
import socket
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.core.config import DEFAULT_UDP_HOST, DEFAULT_UDP_PORT
from src.core.telemetry_types import TelemetryData
from src.security.spoofer import (
    _CAR_TELEMETRY_FORMAT,
    _HEADER_FORMAT,
    _MAX_CARS,
    field_modification_attack,
)
from src.simulation.fake_sender import build_full_packet

UDP_IP = DEFAULT_UDP_HOST
UDP_PORT = DEFAULT_UDP_PORT
SHARED_KEY = b"f1-telemetry-secret-key-2025"

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def send(packet: bytes, label: str) -> None:
    sock.sendto(packet, (UDP_IP, UDP_PORT))
    print(f"  Sent [{label}] — {len(packet)} bytes")
    time.sleep(1)


def sign(packet: bytes) -> bytes:
    sig = hmac.new(SHARED_KEY, packet, hashlib.sha256).digest()
    return packet + sig


base_packet = build_full_packet(t=0.0, frame_id=1000)

print("\n=== HMAC Mitigation Test ===\n")

print("1. Legitimate signed packet (should be ACCEPTED):")
send(sign(base_packet), "signed — legitimate")

print("\n2. Field modification attack — no valid signature (should be REJECTED):")
spoofed = field_modification_attack(base_packet, "drs", True)
send(spoofed, "field_modification — no signature")

print("\n3. Replay attack — old packet without signature (should be REJECTED):")
captured = build_full_packet(t=3.0, frame_id=9000)
send(captured, "replay — no signature")

print("\n4. Full injection attack — synthetic packet, no signature (should be REJECTED):")
fake_data = TelemetryData(
    speed=349.0, rpm=15000, gear=8, drs_status="OPEN",
    throttle=100.0, brake=0.0,
    tyre_temp_fl=140.0, tyre_temp_fr=140.0,
    tyre_temp_rl=140.0, tyre_temp_rr=140.0,
)
header = struct.pack(_HEADER_FORMAT, 2024, 25, 1, 0, 1, 6, 999999999, 0.0, 1, 1, 0, 255)
drs_value = 1 if fake_data.drs_status == "OPEN" else 0
car = struct.pack(
    _CAR_TELEMETRY_FORMAT,
    int(fake_data.speed), fake_data.throttle / 100.0, 0.0,
    fake_data.brake / 100.0, 0, fake_data.gear, fake_data.rpm,
    drs_value, 0, 0, 0, 0, 0, 0,
    int(fake_data.tyre_temp_rl), int(fake_data.tyre_temp_rr),
    int(fake_data.tyre_temp_fl), int(fake_data.tyre_temp_fr),
    0, 0, 0, 0, 90, 23.0, 23.0, 23.0, 23.0, 0, 0, 0, 0,
)
empty = struct.pack(
    _CAR_TELEMETRY_FORMAT,
    0, 0.0, 0.0, 0.0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0.0, 0.0, 0.0, 0.0, 0, 0, 0, 0,
)
injected = header + car + empty * (_MAX_CARS - 1) + struct.pack("<BBb", 255, 255, 0)
send(injected, "full_injection — no signature")

print("\nDone. Check secure_parser.py terminal:")
print("  Expected: 1 packet accepted, 3 packets REJECTED with HMAC error.")
