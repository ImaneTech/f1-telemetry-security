"""Simulated F1 telemetry data source.

This module stands in for a real UDP-based telemetry parser (e.g. EA F1 24's
UDP telemetry stream). It exposes a single entry point, `get_latest_telemetry()`,
that returns the most recent `TelemetryData` (defined in `telemetry_types.py`).
A future `parser.py` will implement the exact same function signature/return
shape by reading and decoding real UDP packets instead of simulating them --
dashboard.py only depends on this function, not on how the data is produced.
"""

from __future__ import annotations

import random
import time
from typing import TypedDict

from telemetry_types import TelemetryData


class TyreTemps(TypedDict):
    """Internal simulator state -- not part of the public TelemetryData shape."""

    FL: float
    FR: float
    RL: float
    RR: float


def _format_clock(seconds: float) -> str:
    minutes, secs = divmod(int(seconds), 60)
    return f"{minutes:02d}:{secs:02d}"


def _format_lap_time(seconds: float) -> str:
    minutes, secs = divmod(seconds, 60)
    return f"{int(minutes)}:{secs:06.3f}"


# A simplified single-lap profile: (duration_s, target_speed_kmh,
# target_throttle_pct, target_brake_pct, is_straight). Zones are walked in
# order and looped to simulate consecutive laps. Straights are where DRS can
# open; corners carry braking and partial throttle. Total duration is tuned
# to a plausible ~80s lap.
_ZONES: list[tuple[float, float, float, float, bool]] = [
    (16.0, 330.0, 100.0, 0.0, True),  # Start/finish straight (DRS)
    (3.5, 110.0, 0.0, 100.0, False),  # Heavy braking, Turn 1
    (5.0, 95.0, 30.0, 0.0, False),  # Turn 1-2 chicane
    (4.0, 150.0, 70.0, 0.0, False),  # Exit acceleration
    (9.0, 290.0, 100.0, 0.0, True),  # Back straight (DRS)
    (3.0, 120.0, 0.0, 95.0, False),  # Braking zone
    (6.0, 105.0, 40.0, 0.0, False),  # Hairpin
    (7.0, 240.0, 100.0, 0.0, True),  # Short straight
    (2.5, 130.0, 0.0, 90.0, False),  # Braking
    (5.5, 115.0, 45.0, 0.0, False),  # Medium corner
    (10.0, 310.0, 100.0, 0.0, True),  # Long DRS straight to finish
    (3.2, 100.0, 0.0, 100.0, False),  # Final chicane braking
    (4.0, 90.0, 35.0, 0.0, False),  # Final chicane
]

_SPEED_SMOOTH_RATE = 0.9  # how quickly speed approaches its zone target
_PEDAL_SMOOTH_RATE = 3.5  # throttle/brake react faster than road speed
_TYRE_SMOOTH_RATE = 0.15  # tyres heat/cool slowly

_GEAR_SPEED_BOUNDS = [
    (0.0, 60.0),
    (60.0, 100.0),
    (100.0, 140.0),
    (140.0, 180.0),
    (180.0, 210.0),
    (210.0, 240.0),
    (240.0, 270.0),
    (270.0, 999.0),
]

_DRS_SPEED_THRESHOLD = 250.0
_MAX_STEP_DT = 0.5  # clamp long gaps (e.g. debugger pauses) to avoid jumps


def _lerp_toward(current: float, target: float, rate: float, dt: float) -> float:
    """Exponential smoothing step: moves `current` toward `target`."""
    alpha = min(1.0, rate * dt)
    return current + (target - current) * alpha


def _tyre_color_targets(throttle_pct: float, brake_pct: float) -> TyreTemps:
    front_bias = brake_pct * 0.12
    rear_bias = throttle_pct * 0.06
    return TyreTemps(
        FL=92.0 + front_bias,
        FR=93.5 + front_bias,
        RL=88.0 + rear_bias,
        RR=89.0 + rear_bias,
    )


class _LapSimulator:
    """Holds the running simulation state and advances it by wall-clock time."""

    def __init__(self) -> None:
        self._zone_idx = 0
        self._zone_elapsed = 0.0

        self._speed = 80.0
        self._throttle = 20.0
        self._brake = 0.0

        self._tyre_temp = TyreTemps(FL=90.0, FR=91.0, RL=87.0, RR=88.0)

        self._lap_number = 1
        self._lap_start_time = 0.0
        self._last_lap_time: float | None = None
        self._lap_distance = 0.0
        self._session_time = 0.0

        self._last_wall_time = time.monotonic()

    def _advance(self, dt: float) -> None:
        self._session_time += dt
        self._zone_elapsed += dt

        duration, target_speed, target_throttle, target_brake, _ = _ZONES[
            self._zone_idx
        ]
        if self._zone_elapsed >= duration:
            self._zone_elapsed -= duration
            self._zone_idx += 1
            if self._zone_idx >= len(_ZONES):
                self._zone_idx = 0
                self._last_lap_time = self._session_time - self._lap_start_time
                self._lap_start_time = self._session_time
                self._lap_number += 1
                self._lap_distance = 0.0
            duration, target_speed, target_throttle, target_brake, _ = _ZONES[
                self._zone_idx
            ]

        self._speed = _lerp_toward(self._speed, target_speed, _SPEED_SMOOTH_RATE, dt)
        self._speed += random.uniform(-0.4, 0.4)
        self._speed = max(0.0, self._speed)

        # km/h -> m/s is a divide by 3.6; integrating over dt gives metres
        # travelled this tick. Naturally sums to roughly the zone profile's
        # total distance per lap (~4.5-5km given these zones' speeds/
        # durations), in the same ballpark as ASSUMED_TRACK_LENGTH_M without
        # needing to hit it exactly.
        self._lap_distance += self._speed * dt / 3.6

        self._throttle = _lerp_toward(
            self._throttle, target_throttle, _PEDAL_SMOOTH_RATE, dt
        )
        self._throttle = min(100.0, max(0.0, self._throttle + random.uniform(-1.0, 1.0)))

        self._brake = _lerp_toward(self._brake, target_brake, _PEDAL_SMOOTH_RATE, dt)
        self._brake = min(100.0, max(0.0, self._brake + random.uniform(-1.0, 1.0)))

        tyre_targets = _tyre_color_targets(self._throttle, self._brake)
        self._tyre_temp = TyreTemps(
            FL=_lerp_toward(self._tyre_temp["FL"], tyre_targets["FL"], _TYRE_SMOOTH_RATE, dt)
            + random.uniform(-0.15, 0.15),
            FR=_lerp_toward(self._tyre_temp["FR"], tyre_targets["FR"], _TYRE_SMOOTH_RATE, dt)
            + random.uniform(-0.15, 0.15),
            RL=_lerp_toward(self._tyre_temp["RL"], tyre_targets["RL"], _TYRE_SMOOTH_RATE, dt)
            + random.uniform(-0.15, 0.15),
            RR=_lerp_toward(self._tyre_temp["RR"], tyre_targets["RR"], _TYRE_SMOOTH_RATE, dt)
            + random.uniform(-0.15, 0.15),
        )

    def _tick(self) -> None:
        now = time.monotonic()
        dt = min(now - self._last_wall_time, _MAX_STEP_DT)
        self._last_wall_time = now
        if dt > 0:
            self._advance(dt)

    def _gear_and_rpm(self) -> tuple[int, int]:
        if self._speed < 5.0:
            return 0, int(3500 + random.uniform(-50, 50))

        for i, (lo, hi) in enumerate(_GEAR_SPEED_BOUNDS):
            if self._speed < hi or i == len(_GEAR_SPEED_BOUNDS) - 1:
                gear = i + 1
                frac = min(1.0, max(0.0, (self._speed - lo) / (hi - lo)))
                break

        rpm = 4000 + frac * 7500 + (self._throttle / 100.0) * 500
        rpm += random.uniform(-80, 80)
        return gear, int(max(3500, min(12000, rpm)))

    def snapshot(self) -> TelemetryData:
        self._tick()
        _, _, _, _, is_straight = _ZONES[self._zone_idx]
        drs_open = is_straight and self._speed > _DRS_SPEED_THRESHOLD
        gear, rpm = self._gear_and_rpm()
        lap_time_s = self._session_time - self._lap_start_time

        return TelemetryData(
            speed=round(self._speed, 1),
            rpm=rpm,
            gear=gear,
            drs_status="OPEN" if drs_open else "CLOSED",
            throttle=round(self._throttle, 1),
            brake=round(self._brake, 1),
            tyre_temp_fl=round(self._tyre_temp["FL"], 1),
            tyre_temp_fr=round(self._tyre_temp["FR"], 1),
            tyre_temp_rl=round(self._tyre_temp["RL"], 1),
            tyre_temp_rr=round(self._tyre_temp["RR"], 1),
            lap_time_current=_format_lap_time(lap_time_s),
            lap_number=self._lap_number,
            lap_distance=round(self._lap_distance, 1),
            session_time=_format_clock(self._session_time),
            track_name="Monza Circuit",
        )


_simulator = _LapSimulator()


def get_latest_telemetry() -> TelemetryData:
    """Return the most recent telemetry snapshot.

    This is the seam a real UDP parser will implement later: same name, same
    return shape (`TelemetryData`), so dashboard.py never needs to change
    when the data source is swapped from this simulator to live game
    telemetry.
    """
    return _simulator.snapshot()
