"""Real UDP telemetry parser for EA's F1 game series (F1 25).

Header, Car Telemetry (packet_id 6), Lap Data (packet_id 2), and Car
Status (packet_id 7) are all implemented and confirmed against the
official F1 25 UDP spec.
"""

from __future__ import annotations

import socket
import struct
import threading

from config import DEFAULT_UDP_PORT
from telemetry_types import TelemetryData

# Packet IDs (m_packet_id in the header)
PACKET_ID_MOTION = 0
PACKET_ID_SESSION = 1
PACKET_ID_LAP_DATA = 2
PACKET_ID_EVENT = 3
PACKET_ID_PARTICIPANTS = 4
PACKET_ID_CAR_SETUPS = 5
PACKET_ID_CAR_TELEMETRY = 6
PACKET_ID_CAR_STATUS = 7
PACKET_ID_FINAL_CLASSIFICATION = 8
PACKET_ID_LOBBY_INFO = 9
PACKET_ID_CAR_DAMAGE = 10
PACKET_ID_SESSION_HISTORY = 11

_MAX_CARS = 22
_RECV_BUFFER_SIZE = 2048

# PacketHeader: format, year, major, minor, pkt_version, pkt_id, session_uid,
# session_time, frame_id, overall_frame_id, player_idx, secondary_player_idx
_HEADER_FORMAT = "<HBBBBBQfIIBB"
_HEADER_SIZE = struct.calcsize(_HEADER_FORMAT)  # 29 bytes

# CarTelemetryData (one car, 60 bytes): speed, throttle, steer, brake,
# clutch, gear, rpm, drs, rev_lights_pct, rev_lights_bits,
# brakes_temp[4], tyres_surface_temp[4] (uint8), tyres_inner_temp[4] (uint8),
# engine_temp, tyres_pressure[4], surface_type[4]
_CAR_TELEMETRY_FORMAT = "<HfffBbHBBH4H4B4BH4f4B"
_CAR_TELEMETRY_SIZE = struct.calcsize(_CAR_TELEMETRY_FORMAT)  # 60 bytes

# LapData (one car, 57 bytes). Confirmed against F1 25: 2026 Season Pack
# UDP Specification. Lap times are already in milliseconds directly
# (m_lastLapTimeInMS, m_currentLapTimeInMS) -- only sector/delta fields
# use the split MS-part + minutes-part encoding.
_LAP_DATA_FORMAT = "<IIHBHBHBHBfffBBBBBBBBBBBBBBBHHBfB"
_LAP_DATA_SIZE = struct.calcsize(_LAP_DATA_FORMAT)  # confirmed: 57 bytes

# CarStatusData (one car). Confirmed against F1 25: 2026 Season Pack UDP
# Specification. Does NOT contain tyre temperatures (those live in Car
# Telemetry) -- carries fuel, ERS, tyre compound/age, and DRS-allowed
# state instead.
_CAR_STATUS_FORMAT = "<BBBBBfffHHBBHBBBbfffBfffB"
_CAR_STATUS_SIZE = struct.calcsize(_CAR_STATUS_FORMAT)


def parse_packet_header(raw_bytes: bytes) -> dict:
    """Decode the common header present at the start of every packet."""
    if len(raw_bytes) < _HEADER_SIZE:
        raise ValueError(f"Packet too short for header: {len(raw_bytes)} bytes")

    v = struct.unpack(_HEADER_FORMAT, raw_bytes[:_HEADER_SIZE])
    return {
        "packet_format": v[0],
        "game_year": v[1],
        "game_major_version": v[2],
        "game_minor_version": v[3],
        "packet_version": v[4],
        "packet_id": v[5],
        "session_uid": v[6],
        "session_time": v[7],
        "frame_identifier": v[8],
        "overall_frame_identifier": v[9],
        "player_car_index": v[10],
        "secondary_player_car_index": v[11],
    }


def parse_car_telemetry_packet(raw_bytes: bytes) -> TelemetryData:
    """Decode packet_id 6 (Car Telemetry) into a TelemetryData snapshot.

    Selects the player's own car from the 22-car array using
    player_car_index. lap_time/lap_number/session_time/track_name aren't
    in this packet -- they stay at TelemetryData's defaults until
    parse_lap_data_packet is implemented.
    """
    header = parse_packet_header(raw_bytes)
    player_index = header["player_car_index"]

    if not (0 <= player_index < _MAX_CARS):
        raise ValueError(f"player_car_index out of range: {player_index}")

    offset = _HEADER_SIZE + (player_index * _CAR_TELEMETRY_SIZE)
    car_bytes = raw_bytes[offset:offset + _CAR_TELEMETRY_SIZE]
    if len(car_bytes) < _CAR_TELEMETRY_SIZE:
        raise ValueError(f"Packet too short for car data at index {player_index}")

    v = struct.unpack(_CAR_TELEMETRY_FORMAT, car_bytes)
    speed, throttle, brake, gear, engine_rpm, drs = v[0], v[1], v[3], v[5], v[6], v[7]
    tyres_surface_temp = v[14:18]  # RL, RR, FL, FR

    return TelemetryData(
        speed=float(speed),
        rpm=engine_rpm,
        gear=gear,
        drs_status="OPEN" if drs == 1 else "CLOSED",
        throttle=round(throttle * 100, 1),
        brake=round(brake * 100, 1),
        tyre_temp_rl=float(tyres_surface_temp[0]),
        tyre_temp_rr=float(tyres_surface_temp[1]),
        tyre_temp_fl=float(tyres_surface_temp[2]),
        tyre_temp_fr=float(tyres_surface_temp[3]),
    )


def _format_lap_time(ms: int) -> str:
    """Format milliseconds as m:ss.mmm, matching mock_data.py's style."""
    total_seconds = ms / 1000.0
    minutes = int(total_seconds // 60)
    seconds = total_seconds % 60
    return f"{minutes}:{seconds:06.3f}"


def parse_lap_data_packet(raw_bytes: bytes) -> dict:
    """Decode packet_id 2 (Lap Data) for the player's own car.

    Returns: current_lap_time_ms, last_lap_time_ms, current_lap_num,
    car_position, lap_distance (metres travelled since the start of the
    current lap -- m_lapDistance, a plain float in the unpacked tuple,
    unlike the split MS-part/minutes-part timing fields).
    """
    header = parse_packet_header(raw_bytes)
    player_index = header["player_car_index"]

    if not (0 <= player_index < _MAX_CARS):
        raise ValueError(f"player_car_index out of range: {player_index}")

    offset = _HEADER_SIZE + (player_index * _LAP_DATA_SIZE)
    car_bytes = raw_bytes[offset:offset + _LAP_DATA_SIZE]
    if len(car_bytes) < _LAP_DATA_SIZE:
        raise ValueError(f"Packet too short for lap data at index {player_index}")

    v = struct.unpack(_LAP_DATA_FORMAT, car_bytes)

    return {
        "last_lap_time_ms": v[0],
        "current_lap_time_ms": v[1],
        "lap_distance": v[10],
        "car_position": v[13],
        "current_lap_num": v[14],
    }


def parse_car_status_packet(raw_bytes: bytes) -> dict:
    """Decode packet_id 7 (Car Status) for the player's own car.

    Returns: fuel_in_tank, fuel_capacity, drs_allowed, actual_tyre_compound,
    tyres_age_laps, ers_store_energy.
    """
    header = parse_packet_header(raw_bytes)
    player_index = header["player_car_index"]

    if not (0 <= player_index < _MAX_CARS):
        raise ValueError(f"player_car_index out of range: {player_index}")

    offset = _HEADER_SIZE + (player_index * _CAR_STATUS_SIZE)
    car_bytes = raw_bytes[offset:offset + _CAR_STATUS_SIZE]
    if len(car_bytes) < _CAR_STATUS_SIZE:
        raise ValueError(f"Packet too short for car status at index {player_index}")

    v = struct.unpack(_CAR_STATUS_FORMAT, car_bytes)

    return {
        "fuel_in_tank": v[5],
        "fuel_capacity": v[6],
        "drs_allowed": v[11],
        "actual_tyre_compound": v[13],
        "tyres_age_laps": v[15],
        "ers_store_energy": v[19],
    }


# --- Live listener: background thread + shared state -----------------------

_latest_telemetry = TelemetryData()
_listener_thread: threading.Thread | None = None
_listener_lock = threading.Lock()


def listen_for_packets(host: str = "0.0.0.0", port: int = DEFAULT_UDP_PORT) -> None:
    """UDP receive loop. Decodes Car Telemetry packets and updates shared
    state; other packet types and malformed packets are skipped."""
    global _latest_telemetry

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print(f"[parser] Listening for F1 telemetry on {host}:{port} ...")

    while True:
        raw_bytes, _addr = sock.recvfrom(_RECV_BUFFER_SIZE)
        try:
            header = parse_packet_header(raw_bytes)
        except ValueError:
            continue

        if header["packet_id"] == PACKET_ID_CAR_TELEMETRY:
            try:
                with _listener_lock:
                    new_data = parse_car_telemetry_packet(raw_bytes)
                    new_data.lap_time_current = _latest_telemetry.lap_time_current
                    new_data.lap_number = _latest_telemetry.lap_number
                    _latest_telemetry = new_data
            except (ValueError, struct.error):
                continue

        elif header["packet_id"] == PACKET_ID_LAP_DATA:
            try:
                lap_info = parse_lap_data_packet(raw_bytes)
                with _listener_lock:
                    _latest_telemetry.lap_time_current = _format_lap_time(lap_info["current_lap_time_ms"])
                    _latest_telemetry.lap_number = lap_info["current_lap_num"]
                    _latest_telemetry.lap_distance = lap_info["lap_distance"]
            except (ValueError, struct.error):
                continue


def start_listener(host: str = "0.0.0.0", port: int = DEFAULT_UDP_PORT) -> None:
    """Starts the listener thread once; safe to call repeatedly."""
    global _listener_thread
    with _listener_lock:
        if _listener_thread is None or not _listener_thread.is_alive():
            _listener_thread = threading.Thread(
                target=listen_for_packets, args=(host, port), daemon=True
            )
            _listener_thread.start()


def get_latest_telemetry() -> TelemetryData:
    """Mirrors mock_data.py's function -- dashboard.py can import from
    either module with no other changes."""
    start_listener()
    with _listener_lock:
        return _latest_telemetry