"""Manual test: build a completely synthetic packet from scratch (no real
captured packet involved) and send it to the dashboard, to demonstrate
that convincing telemetry can be forged with no prior traffic observation.

Not a pytest test -- run directly: `python demos/test_full_injection.py`
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.core.config import DEFAULT_UDP_HOST, DEFAULT_UDP_PORT
from src.core.telemetry_types import TelemetryData
from src.security.spoofer import full_injection_attack

UDP_IP = DEFAULT_UDP_HOST
UDP_PORT = DEFAULT_UDP_PORT

fake_data = TelemetryData(
    speed=349.0,
    rpm=15000,
    gear=8,
    drs_status="OPEN",
    throttle=100.0,
    brake=0.0,
    tyre_temp_fl=140.0,
    tyre_temp_fr=140.0,
    tyre_temp_rl=140.0,
    tyre_temp_rr=140.0,
)

print("Injecting a fully synthetic packet (no real packet was ever observed)...")
full_injection_attack(UDP_IP, UDP_PORT, fake_data)
print("Done. Check the dashboard -- it should display the fabricated extreme values.")