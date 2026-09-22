"""Shared configuration constants for the UDP telemetry pipeline.

Centralizes the host/port/buffer-size values that fake_sender.py,
test_listener.py, parser.py, and (later) capture_packets.py all need to
agree on, so changing where the pipeline listens/sends only requires
editing this one file.
"""

DEFAULT_UDP_HOST = "127.0.0.1"
DEFAULT_UDP_PORT = 20777
DEFAULT_BUFFER_SIZE = 2048

# Assumed circuit length (metres) used only to turn a car's lap_distance
# into a 0.0-1.0 fraction for the dashboard's track map -- shared so
# mock_data.py's simulated lap distance and dashboard.py's map rendering
# stay roughly consistent with each other. Real UDP telemetry's lap_distance
# won't exactly match this (real tracks vary from ~4-7km), which is fine for
# an illustrative/abstract map rather than a to-scale one.
ASSUMED_TRACK_LENGTH_M = 5000.0
