import socket
import struct
import time

from config import DEFAULT_UDP_HOST, DEFAULT_UDP_PORT

UDP_IP = DEFAULT_UDP_HOST
UDP_PORT = DEFAULT_UDP_PORT

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

def build_fake_header():
    # PacketHeader struct (simplified, matches F1 24 spec field order/types)
    packet_format = 2024          # uint16
    game_year = 24                # uint8
    game_major_version = 1        # uint8
    game_minor_version = 0        # uint8
    packet_version = 1            # uint8
    packet_id = 6                 # uint8 (6 = Car Telemetry packet)
    session_uid = 123456789       # uint64
    session_time = 12.5           # float
    frame_identifier = 1000       # uint32
    overall_frame_identifier = 1000  # uint32
    player_car_index = 0          # uint8
    secondary_player_car_index = 255  # uint8

    header = struct.pack(
        '<HBBBBBQfIIBB',
        packet_format, game_year, game_major_version, game_minor_version,
        packet_version, packet_id, session_uid, session_time,
        frame_identifier, overall_frame_identifier,
        player_car_index, secondary_player_car_index
    )
    return header

while True:
    fake_packet = build_fake_header() + b'\x00' * 100  # padding to simulate payload
    sock.sendto(fake_packet, (UDP_IP, UDP_PORT))
    print("Sent fake packet")
    time.sleep(0.5)