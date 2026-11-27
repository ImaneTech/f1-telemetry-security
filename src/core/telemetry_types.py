"""Shared telemetry data schema.

`TelemetryData` is the single interface both the mock data generator
(`mock_data.py`) and the future real UDP parser (`parser.py`) produce, and
the only shape `dashboard.py` needs to know about. Swapping the mock
generator for a real parser later means pointing the dashboard at a
function that returns this same dataclass -- nothing in the dashboard's
rendering code needs to change.

Field set is intentionally the subset of the EA F1 UDP telemetry spec that
the dashboard actually displays today (drawn across the Car Telemetry, Car
Status, Lap Data, and Session packets -- see parser.py for which packet each
field will eventually come from). It is not a 1:1 mirror of any single
packet struct.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class TelemetryData:
    """One point-in-time snapshot of a car's telemetry."""

    speed: float = 0.0  # km/h
    rpm: int = 0
    gear: int = 0  # -1 = reverse, 0 = neutral, 1-8 = forward gears
    drs_status: str = "CLOSED"  # "OPEN" or "CLOSED"
    throttle: float = 0.0  # 0-100 (%)
    brake: float = 0.0  # 0-100 (%)
    tyre_temp_fl: float = 0.0  # degrees C
    tyre_temp_fr: float = 0.0  # degrees C
    tyre_temp_rl: float = 0.0  # degrees C
    tyre_temp_rr: float = 0.0  # degrees C
    lap_time_current: str = "0:00.000"  # pre-formatted, e.g. "1:24.301"
    lap_number: int = 1
    lap_distance: float = 0.0  # metres travelled since the start of the current lap
    session_time: str = "00:00"  # pre-formatted, e.g. "05:42"
    track_name: str = ""
    driver_name: str = ""  # e.g. "Max Verstappen"
