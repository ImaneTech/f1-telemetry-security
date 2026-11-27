"""Tests for spoofer.py.

spoofer.py is fully implemented (replay, field modification, full
injection); these tests build synthetic packets with fake_sender.py's
packet-building helpers and mock out sockets so no real network I/O
happens -- fast, self-contained unit tests.
"""

from __future__ import annotations

import struct
from unittest.mock import patch

import pytest

from src.core.parser import parse_car_telemetry_packet
from src.core.telemetry_types import TelemetryData
from src.security.spoofer import field_modification_attack, full_injection_attack, replay_attack
from src.simulation.fake_sender import build_car_telemetry, build_empty_car_telemetry, build_header

_MAX_CARS = 22


def _build_telemetry_packet(
    speed: float = 210.0,
    throttle: float = 1.0,
    brake: float = 0.0,
    drs: int = 0,
) -> bytes:
    packet = build_header(session_time=1.0, frame_id=1)
    for car_index in range(_MAX_CARS):
        if car_index == 0:
            packet += build_car_telemetry(
                speed, throttle, brake, gear=4, rpm=9000, drs=drs,
                tyre_surface_temps=(88, 89, 90, 91),
            )
        else:
            packet += build_empty_car_telemetry()
    packet += struct.pack("<BBb", 255, 255, 0)
    return packet


def test_field_modification_attack_opens_drs_without_altering_other_fields() -> None:
    """field_modification_attack should alter only the requested field's
    bytes in the returned packet -- other fields (speed, throttle) should
    be identical to base_packet."""
    base_packet = _build_telemetry_packet(speed=210.0, throttle=1.0, drs=0)
    spoofed = field_modification_attack(base_packet, "drs", True)

    original = parse_car_telemetry_packet(base_packet)
    tampered = parse_car_telemetry_packet(spoofed)

    assert original.drs_status == "CLOSED"
    assert tampered.drs_status == "OPEN"
    assert tampered.speed == pytest.approx(original.speed)
    assert tampered.throttle == pytest.approx(original.throttle)


def test_field_modification_attack_rejects_unsupported_field() -> None:
    base_packet = _build_telemetry_packet()
    with pytest.raises(NotImplementedError):
        field_modification_attack(base_packet, "engine_temperature", 999)


def test_full_injection_attack_produces_parseable_packet() -> None:
    """full_injection_attack's assembled packet should be structurally
    valid -- parser.parse_car_telemetry_packet should parse it back out
    without error, and the round-tripped values should match fake_data."""
    fake_data = TelemetryData(
        speed=349.0, rpm=15000, gear=8, drs_status="OPEN",
        throttle=100.0, brake=0.0,
        tyre_temp_fl=140.0, tyre_temp_fr=140.0,
        tyre_temp_rl=140.0, tyre_temp_rr=140.0,
    )

    with patch("src.security.spoofer.socket.socket") as mock_socket_cls:
        mock_sock = mock_socket_cls.return_value
        full_injection_attack("127.0.0.1", 20777, fake_data)

    assert mock_sock.sendto.call_count == 1
    sent_packet, _addr = mock_sock.sendto.call_args[0]

    decoded = parse_car_telemetry_packet(sent_packet)
    assert decoded.speed == pytest.approx(fake_data.speed)
    assert decoded.gear == fake_data.gear
    assert decoded.rpm == fake_data.rpm
    assert decoded.drs_status == "OPEN"
    assert decoded.throttle == pytest.approx(fake_data.throttle)
    assert decoded.brake == pytest.approx(fake_data.brake)
    assert decoded.tyre_temp_fl == pytest.approx(fake_data.tyre_temp_fl)
    assert decoded.tyre_temp_fr == pytest.approx(fake_data.tyre_temp_fr)
    assert decoded.tyre_temp_rl == pytest.approx(fake_data.tyre_temp_rl)
    assert decoded.tyre_temp_rr == pytest.approx(fake_data.tyre_temp_rr)


def test_replay_attack_sends_correct_packet() -> None:
    """replay_attack should send each captured packet's bytes unmodified
    to the target host/port, once per packet, with no real network
    listener required (socket and sleep are mocked)."""
    packets = [b"packet-one", b"packet-two", b"packet-three"]

    with patch("src.security.spoofer.socket.socket") as mock_socket_cls, patch("src.security.spoofer.time.sleep"):
        mock_sock = mock_socket_cls.return_value
        replay_attack(packets, "127.0.0.1", 20777)

    assert mock_sock.sendto.call_count == len(packets)
    sent_bytes = [call.args[0] for call in mock_sock.sendto.call_args_list]
    assert sent_bytes == packets
