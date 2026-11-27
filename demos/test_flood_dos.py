"""Manual test: flood the dashboard's UDP listener with packets sent as
fast as possible (no pacing), to observe robustness/DoS behavior under
load. This is NOT a spoofing attack -- it's a performance/robustness
test, kept separate from spoofer.py's three spoofing attacks.

Not a pytest test -- run directly: `python demos/test_flood_dos.py`
"""

import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.core.config import DEFAULT_UDP_HOST, DEFAULT_UDP_PORT
from src.simulation.fake_sender import build_full_packet

UDP_IP = DEFAULT_UDP_HOST
UDP_PORT = DEFAULT_UDP_PORT
FLOOD_DURATION_SECONDS = 5

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

print(f"Flooding {UDP_IP}:{UDP_PORT} with packets for {FLOOD_DURATION_SECONDS}s, no pacing...")
print("Watch the dashboard now -- observe responsiveness, lag, or crashes.")

sent_count = 0
start = time.monotonic()
frame_id = 90000

while time.monotonic() - start < FLOOD_DURATION_SECONDS:
    packet = build_full_packet(t=0.0, frame_id=frame_id)
    sock.sendto(packet, (UDP_IP, UDP_PORT))
    sent_count += 1
    frame_id += 1

elapsed = time.monotonic() - start
rate = sent_count / elapsed

print(f"Done. Sent {sent_count} packets in {elapsed:.2f}s (~{rate:.0f} packets/sec).")
print("Record your observations of the dashboard's behavior during the flood.")
