"""Shared configuration constants for the UDP telemetry pipeline.

Centralizes the host/port/buffer-size values that fake_sender.py,
test_listener.py, parser.py, and (later) capture_packets.py all need to
agree on, so changing where the pipeline listens/sends only requires
editing this one file.
"""

DEFAULT_UDP_HOST = "127.0.0.1"
DEFAULT_UDP_PORT = 20777
DEFAULT_BUFFER_SIZE = 2048

# Official Silverstone Grand Prix Circuit length in metres (5,891 m)
ASSUMED_TRACK_LENGTH_M = 5891.0
CIRCUIT_NAME = "Silverstone Circuit"
COUNTRY = "Great Britain"
