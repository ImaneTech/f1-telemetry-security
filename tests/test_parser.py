"""Tests for parser.py.

parser.py is fully implemented (header, Car Telemetry decoding); these
tests build synthetic packets with fake_sender.py's own packet-building
helpers (kept byte-format-compatible with parser.py by convention -- see
fake_sender.py's module docstring) and assert the parser decodes them back
correctly.
"""

from __future__ import annotations

import struct

import pytest

from src.core.parser import parse_car_telemetry_packet, parse_packet_header
from src.simulation.fake_sender import build_car_telemetry, build_empty_car_telemetry, build_header

_MAX_CARS = 22
_PLAYER_CAR_INDEX = 0  # fixed by fake_sender.build_header


def _build_telemetry_packet(
    speed: float = 150.0,
    throttle: float = 1.0,
    brake: float = 0.0,
    gear: int = 4,
    rpm: int = 9000,
    drs: int = 0,
    tyre_surface_temps: tuple[int, int, int, int] = (88, 89, 92, 93),  # RL, RR, FL, FR
) -> bytes:
    """Assemble a full Car Telemetry packet with the player's car carrying
    known values and every other car zero-filled."""
    packet = build_header(session_time=12.5, frame_id=42)
    for car_index in range(_MAX_CARS):
        if car_index == _PLAYER_CAR_INDEX:
            packet += build_car_telemetry(
                speed, throttle, brake, gear, rpm, drs, tyre_surface_temps
            )
        else:
            packet += build_empty_car_telemetry()
    packet += struct.pack("<BBb", 255, 255, 0)
    return packet


def test_parses_valid_header() -> None:
    """parse_packet_header should extract packet type, format version, and
    session UID from a well-formed header, matching known values from a
    hand-crafted sample packet."""
    packet = _build_telemetry_packet()
    header = parse_packet_header(packet)

    assert header["packet_format"] == 2024
    assert header["game_year"] == 25
    assert header["packet_id"] == 6  # Car Telemetry
    assert header["session_uid"] == 123456789
    assert header["session_time"] == pytest.approx(12.5)
    assert header["frame_identifier"] == 42
    assert header["player_car_index"] == _PLAYER_CAR_INDEX
    assert header["secondary_player_car_index"] == 255


def test_parses_car_telemetry_speed_correctly() -> None:
    """parse_car_telemetry_packet should decode m_speed into
    TelemetryData.speed with the correct units (km/h, no unit conversion
    bugs) for a known sample Car Telemetry packet."""
    packet = _build_telemetry_packet(speed=287.0)
    telemetry = parse_car_telemetry_packet(packet)
    assert telemetry.speed == pytest.approx(287.0)


def test_parses_car_telemetry_full_fields() -> None:
    """All the fields parse_car_telemetry_packet decodes -- not just
    speed -- should round-trip correctly from known packed values."""
    packet = _build_telemetry_packet(
        speed=200.0, throttle=0.75, brake=0.25, gear=6, rpm=11000, drs=0,
    )
    telemetry = parse_car_telemetry_packet(packet)

    assert telemetry.speed == pytest.approx(200.0)
    assert telemetry.throttle == pytest.approx(75.0)
    assert telemetry.brake == pytest.approx(25.0)
    assert telemetry.gear == 6
    assert telemetry.rpm == 11000
    assert telemetry.drs_status == "CLOSED"


def test_parses_car_telemetry_drs_status() -> None:
    """parse_car_telemetry_packet should map the raw m_drs 0/1 field to
    TelemetryData.drs_status "CLOSED"/"OPEN" correctly in both directions."""
    open_packet = _build_telemetry_packet(drs=1)
    closed_packet = _build_telemetry_packet(drs=0)

    assert parse_car_telemetry_packet(open_packet).drs_status == "OPEN"
    assert parse_car_telemetry_packet(closed_packet).drs_status == "CLOSED"


def test_rejects_malformed_packet() -> None:
    """Parsers should fail predictably (raise, not silently return garbage)
    on truncated or corrupt packet bytes, e.g. a buffer shorter than the
    expected struct size."""
    with pytest.raises(ValueError):
        parse_packet_header(b"\x00" * 5)  # far shorter than the header size


def test_parses_tyre_temperatures() -> None:
    """The tyre-temperature fields (sourced from Car Telemetry's
    m_tyresSurfaceTemperature, ordered RL/RR/FL/FR) should map to
    TelemetryData.tyre_temp_fl/fr/rl/rr without swapping corners."""
    packet = _build_telemetry_packet(tyre_surface_temps=(101, 102, 103, 104))
    telemetry = parse_car_telemetry_packet(packet)

    assert telemetry.tyre_temp_rl == pytest.approx(101.0)
    assert telemetry.tyre_temp_rr == pytest.approx(102.0)
    assert telemetry.tyre_temp_fl == pytest.approx(103.0)
    assert telemetry.tyre_temp_fr == pytest.approx(104.0)
