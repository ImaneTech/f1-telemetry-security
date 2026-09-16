"""Tests for spoofer.py.

STATUS: skeletons only -- spoofer.py isn't implemented yet, so every test
here just documents intent via pytest.skip. Fill these in as the
corresponding spoofer.py functions get real implementations.
"""

from __future__ import annotations

import pytest


def test_replay_attack_sends_correct_packet() -> None:
    """replay_attack should send each captured packet's bytes unmodified
    to the target host/port (e.g. verify via a bound test socket or a
    mocked sendto call that the sent bytes match the input exactly)."""
    pytest.skip("Not implemented yet")


def test_field_modification_changes_only_target_field() -> None:
    """field_modification_attack should alter only the requested field's
    bytes in the returned packet -- every other byte should be identical
    to base_packet, including any trailing checksum/CRC if present."""
    pytest.skip("Not implemented yet")


def test_full_injection_produces_valid_packet_structure() -> None:
    """full_injection_attack's assembled packet should be structurally
    valid -- i.e. parser.parse_packet_header (and the relevant
    parse_*_packet function) should be able to parse it back out without
    error, and the round-tripped values should match fake_data."""
    pytest.skip("Not implemented yet")
