"""Tests for parser.py.

STATUS: skeletons only -- parser.py isn't implemented yet, so every test
here just documents intent via pytest.skip. Fill these in as the
corresponding parser.py functions get real implementations.
"""

from __future__ import annotations

import pytest


def test_parses_valid_header() -> None:
    """parse_packet_header should extract packet type, format version, and
    session UID from a well-formed header, matching known values from a
    hand-crafted or captured sample packet."""
    pytest.skip("Not implemented yet")


def test_parses_car_telemetry_speed_correctly() -> None:
    """parse_car_telemetry_packet should decode m_speed into
    TelemetryData.speed with the correct units (km/h, no unit conversion
    bugs) for a known sample Car Telemetry packet."""
    pytest.skip("Not implemented yet")


def test_parses_car_telemetry_drs_status() -> None:
    """parse_car_telemetry_packet should map the raw m_drs 0/1 field to
    TelemetryData.drs_status "CLOSED"/"OPEN" correctly in both directions."""
    pytest.skip("Not implemented yet")


def test_rejects_malformed_packet() -> None:
    """Parsers should fail predictably (raise, not silently return garbage)
    on truncated or corrupt packet bytes, e.g. a buffer shorter than the
    expected struct size."""
    pytest.skip("Not implemented yet")


def test_parses_tyre_temperatures() -> None:
    """The tyre-temperature fields (wherever they end up being sourced from
    -- see the ordering/packet-source TODOs in parser.py) should map to
    TelemetryData.tyre_temp_fl/fr/rl/rr without swapping corners."""
    pytest.skip("Not implemented yet")
