"""Sends a synthetic but correctly-structured F1 25 Car Telemetry UDP packet
(1352 bytes total) to test parser.parse_car_telemetry_packet() end to end.

Sends the player's own car (index 0) with plausible, slowly varying values;
the other 21 cars are zero-filled (their bytes still need to be present so
the packet has the right total size and offsets, they just aren't realistic).
"""

import math
import socket
import struct
import time

from src.core.config import DEFAULT_UDP_HOST, DEFAULT_UDP_PORT

UDP_IP = DEFAULT_UDP_HOST
UDP_PORT = DEFAULT_UDP_PORT

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

# Must match parser.py exactly.
_HEADER_FORMAT = "<HBBBBBQfIIBB"
_CAR_TELEMETRY_FORMAT = "<HfffBbHBBH4H4B4BH4f4B"
_MAX_CARS = 22
PLAYER_CAR_INDEX = 0


def build_header(session_time: float, frame_id: int) -> bytes:
    return struct.pack(
        _HEADER_FORMAT,
        2024,               # m_packetFormat
        25,                 # m_gameYear
        1,                  # m_gameMajorVersion
        0,                  # m_gameMinorVersion
        1,                  # m_packetVersion
        6,                  # m_packetId -- 6 = Car Telemetry
        123456789,          # m_sessionUID
        session_time,       # m_sessionTime
        frame_id,           # m_frameIdentifier
        frame_id,           # m_overallFrameIdentifier
        PLAYER_CAR_INDEX,   # m_playerCarIndex
        255,                # m_secondaryPlayerCarIndex (255 = none)
    )


def build_car_telemetry(speed: float, throttle: float, brake: float,
                         gear: int, rpm: int, drs: int,
                         tyre_surface_temps: tuple[int, int, int, int]) -> bytes:
    """Builds one car's 60-byte CarTelemetryData block."""
    return struct.pack(
        _CAR_TELEMETRY_FORMAT,
        int(speed),         # m_speed (uint16)
        throttle,           # m_throttle (0.0-1.0)
        0.0,                # m_steer
        brake,              # m_brake (0.0-1.0)
        0,                  # m_clutch
        gear,               # m_gear (signed)
        rpm,                # m_engineRPM
        drs,                # m_drs
        0,                  # m_revLightsPercent
        0,                  # m_revLightsBitValue
        0, 0, 0, 0,         # m_brakesTemperature[4]
        *tyre_surface_temps,  # m_tyresSurfaceTemperature[4] -- RL, RR, FL, FR
        0, 0, 0, 0,         # m_tyresInnerTemperature[4]
        90,                 # m_engineTemperature
        23.0, 23.0, 23.0, 23.0,  # m_tyresPressure[4]
        0, 0, 0, 0,         # m_surfaceType[4]
    )


def build_empty_car_telemetry() -> bytes:
    """Zero-filled 60-byte block for the 21 cars we're not simulating."""
    return struct.pack(
        _CAR_TELEMETRY_FORMAT,
        0, 0.0, 0.0, 0.0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 0,
        0,
        0.0, 0.0, 0.0, 0.0,
        0, 0, 0, 0,
    )


def build_full_packet(t: float, frame_id: int) -> bytes:
    """Assembles a full 1352-byte PacketCarTelemetryData."""
    # Smooth, plausible values that vary over time using sine waves --
    # avoids random jumps so the dashboard reads naturally when connected.
    speed = 150 + 150 * math.sin(t * 0.3)
    throttle = max(0.0, math.sin(t * 0.3))
    brake = max(0.0, -math.sin(t * 0.3))
    gear = 5
    rpm = int(6000 + 4000 * abs(math.sin(t * 0.3)))
    drs = 1 if int(t) % 10 < 2 else 0  # opens briefly every ~10s
    tyre_temps = (92, 93, 90, 91)  # RL, RR, FL, FR

    packet = build_header(session_time=t, frame_id=frame_id)

    for car_index in range(_MAX_CARS):
        if car_index == PLAYER_CAR_INDEX:
            packet += build_car_telemetry(speed, throttle, brake, gear, rpm, drs, tyre_temps)
        else:
            packet += build_empty_car_telemetry()

    # Trailing fields: m_mfdPanelIndex, m_mfdPanelIndexSecondaryPlayer, m_suggestedGear
    packet += struct.pack("<BBb", 255, 255, 0)

    return packet


def main():
    start = time.monotonic()
    frame_id = 0
    print(f"Sending Car Telemetry packets to {UDP_IP}:{UDP_PORT} ...")
    while True:
        # 3.0x speed multiplier: quick smooth animation for recordings
        t = (time.monotonic() - start) * 3.0
        packet = build_full_packet(t, frame_id)
        sock.sendto(packet, (UDP_IP, UDP_PORT))
        print(f"Sent packet: {len(packet)} bytes, frame {frame_id}")
        frame_id += 1
        time.sleep(0.15)


if __name__ == "__main__":
    main()