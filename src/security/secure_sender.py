"""Signed packet sender — demonstrates the HMAC mitigation.

Sends the same Car Telemetry packets as fake_sender.py, but appends
an HMAC-SHA256 signature to each packet so a receiver can verify
authenticity. Run alongside secure_parser.py to demonstrate that the
three spoofing attacks (field_modification, replay, full_injection)
all fail against a receiver that enforces signature verification.

Shared key must match the one used in secure_parser.py.
Run: python secure_sender.py
"""

import hashlib
import hmac
import socket
import time

from src.core.config import DEFAULT_UDP_HOST, DEFAULT_UDP_PORT
from fake_sender import build_full_packet

SHARED_KEY = b"f1-telemetry-secret-key-2025"
UDP_IP = DEFAULT_UDP_HOST
UDP_PORT = DEFAULT_UDP_PORT

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def sign_packet(raw_packet: bytes) -> bytes:
    """Append a 32-byte HMAC-SHA256 signature to the packet."""
    signature = hmac.new(SHARED_KEY, raw_packet, hashlib.sha256).digest()
    return raw_packet + signature


def main():
    start = time.monotonic()
    frame_id = 0
    print(f"[secure_sender] Sending SIGNED packets to {UDP_IP}:{UDP_PORT} ...")
    while True:
        t = time.monotonic() - start
        raw_packet = build_full_packet(t, frame_id)
        signed_packet = sign_packet(raw_packet)
        sock.sendto(signed_packet, (UDP_IP, UDP_PORT))
        print(f"Sent signed packet: {len(signed_packet)} bytes, frame {frame_id}")
        frame_id += 1
        time.sleep(0.5)


if __name__ == "__main__":
    main()
