"""Secure UDP parser with HMAC-SHA256 signature verification.

Mirrors parser.py's interface (get_latest_telemetry, start_listener)
but adds packet authentication: every incoming packet must carry a
valid 32-byte HMAC-SHA256 signature appended after the packet body.
Packets that fail verification are silently dropped with a printed
warning so the effect is visible during demos.

Demonstrates that field_modification_attack, replay_attack, and
full_injection_attack all fail against a receiver that enforces
signature verification — the attacker cannot produce a valid
signature without the shared key.

Shared key must match the one used in secure_sender.py.
"""

from __future__ import annotations

import hashlib
import hmac
import socket
import struct
import threading

from src.core.config import DEFAULT_UDP_PORT
from src.core.parser import (
    PACKET_ID_CAR_TELEMETRY,
    PACKET_ID_LAP_DATA,
    _format_lap_time,
    parse_car_telemetry_packet,
    parse_lap_data_packet,
    parse_packet_header,
)
from src.core.telemetry_types import TelemetryData

SHARED_KEY = b"f1-telemetry-secret-key-2025"
_SIGNATURE_SIZE = 32
_RECV_BUFFER_SIZE = 2048 + _SIGNATURE_SIZE


def _verify_and_strip(raw_bytes: bytes) -> bytes | None:
    """Verify HMAC signature and return the packet without the signature,
    or None if the signature is missing or invalid."""
    if len(raw_bytes) <= _SIGNATURE_SIZE:
        return None
    packet = raw_bytes[:-_SIGNATURE_SIZE]
    received_sig = raw_bytes[-_SIGNATURE_SIZE:]
    expected_sig = hmac.new(SHARED_KEY, packet, hashlib.sha256).digest()
    if not hmac.compare_digest(received_sig, expected_sig):
        return None
    return packet


_latest_telemetry = TelemetryData()
_listener_thread: threading.Thread | None = None
_listener_lock = threading.Lock()


def listen_for_packets(host: str = "0.0.0.0", port: int = DEFAULT_UDP_PORT) -> None:
    """UDP receive loop with HMAC verification."""
    global _latest_telemetry

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print(f"[secure_parser] Listening with HMAC verification on {host}:{port} ...")

    while True:
        raw_bytes, addr = sock.recvfrom(_RECV_BUFFER_SIZE)

        verified = _verify_and_strip(raw_bytes)
        if verified is None:
            print(f"[secure_parser] REJECTED packet from {addr} — "
                  f"invalid or missing HMAC signature ({len(raw_bytes)} bytes)")
            continue

        try:
            header = parse_packet_header(verified)
        except ValueError:
            continue

        if header["packet_id"] == PACKET_ID_CAR_TELEMETRY:
            try:
                with _listener_lock:
                    new_data = parse_car_telemetry_packet(verified)
                    new_data.lap_time_current = _latest_telemetry.lap_time_current
                    new_data.lap_number = _latest_telemetry.lap_number
                    _latest_telemetry = new_data
            except (ValueError, struct.error):
                continue

        elif header["packet_id"] == PACKET_ID_LAP_DATA:
            try:
                lap_info = parse_lap_data_packet(verified)
                with _listener_lock:
                    _latest_telemetry.lap_time_current = _format_lap_time(
                        lap_info["current_lap_time_ms"]
                    )
                    _latest_telemetry.lap_number = lap_info["current_lap_num"]
            except (ValueError, struct.error):
                continue


def start_listener(host: str = "0.0.0.0", port: int = DEFAULT_UDP_PORT) -> None:
    """Start the secure listener thread once."""
    global _listener_thread
    with _listener_lock:
        if _listener_thread is None or not _listener_thread.is_alive():
            _listener_thread = threading.Thread(
                target=listen_for_packets, args=(host, port), daemon=True
            )
            _listener_thread.start()


def get_latest_telemetry() -> TelemetryData:
    """Same interface as parser.py and mock_data.py."""
    start_listener()
    with _listener_lock:
        return _latest_telemetry


if __name__ == "__main__":
    listen_for_packets()
