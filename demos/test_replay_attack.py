"""Manual test: capture a short sequence of packets (simulating a braking
zone), then replay them later against the dashboard, to demonstrate that
stale/out-of-context packets are accepted identically to live ones.

Not a pytest test -- run directly: `python demos/test_replay_attack.py`
"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.core.config import DEFAULT_UDP_HOST, DEFAULT_UDP_PORT
from src.security.spoofer import replay_attack
from src.simulation.fake_sender import build_full_packet

UDP_IP = DEFAULT_UDP_HOST
UDP_PORT = DEFAULT_UDP_PORT

# "Capture" a few packets across a braking zone (t=3 to t=4, where speed
# drops and brake rises per fake_sender.py's sine-wave profile).
print("Capturing a short sequence (simulated braking zone)...")
captured_packets = [
    build_full_packet(t=3.0, frame_id=5000),
    build_full_packet(t=3.3, frame_id=5001),
    build_full_packet(t=3.6, frame_id=5002),
    build_full_packet(t=3.9, frame_id=5003),
]
print(f"Captured {len(captured_packets)} packets.")

print("Waiting 5 seconds to simulate time passing (stale context)...")
time.sleep(5)

print("Replaying captured packets now, out of their original context...")
replay_attack(captured_packets, UDP_IP, UDP_PORT)

print("Done. Check the dashboard -- it should show the braking sequence "
      "as if it were happening live, right now.")