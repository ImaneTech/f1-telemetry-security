"""Manual test: build a normal packet (DRS closed), spoof it to force
DRS open, and send it to the dashboard's listening port.

Not a pytest test -- run directly to visually confirm the spoofing attack
on the live dashboard: `python demos/test_spoof_drs.py`.
"""

import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.core.config import DEFAULT_UDP_HOST, DEFAULT_UDP_PORT
from src.security.spoofer import field_modification_attack
from src.simulation.fake_sender import build_full_packet

UDP_IP = DEFAULT_UDP_HOST
UDP_PORT = DEFAULT_UDP_PORT

send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

# Build a normal packet at t=0 (DRS closed at this point in the sine wave)
normal_packet = build_full_packet(t=0.0, frame_id=99999)

print("Sending normal packet (DRS should be closed)...")
send_sock.sendto(normal_packet, (UDP_IP, UDP_PORT))
time.sleep(2)

print("Sending SPOOFED packet (forcing DRS open)...")
spoofed_packet = field_modification_attack(normal_packet, "drs", True)
send_sock.sendto(spoofed_packet, (UDP_IP, UDP_PORT))

print("Done. Check the dashboard -- DRS card should now show OPEN.")