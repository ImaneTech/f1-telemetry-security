"""Tests for capture_packets.py.

STATUS: skeletons only -- capture_packets.py isn't implemented yet, so
every test here just documents intent via pytest.skip. Fill these in as
the corresponding capture_packets.py functions get real implementations.
"""

from __future__ import annotations

import pytest


def test_capture_session_writes_pickled_packet_list() -> None:
    """capture_session should write a pickle file to output_path containing
    a list[bytes] of every packet received during the session, in the
    order they arrived."""
    pytest.skip("Not implemented yet")


def test_load_captured_packets_round_trips_capture_session() -> None:
    """load_captured_packets should return the exact same list[bytes]
    (same order, same contents) that a prior capture_session call wrote to
    the same path."""
    pytest.skip("Not implemented yet")


def test_load_captured_packets_output_is_replay_attack_compatible() -> None:
    """The list[bytes] returned by load_captured_packets should be directly
    usable as spoofer.replay_attack's captured_packets argument, with no
    conversion needed."""
    pytest.skip("Not implemented yet")
