"""Quick self-contained HMAC mitigation demo (no network I/O)."""
import hashlib
import hmac
import sys

sys.path.insert(0, ".")

from src.security.spoofer import field_modification_attack
from src.simulation.fake_sender import build_full_packet

SHARED_KEY = b"f1-telemetry-secret-key-2025"
SIGNATURE_SIZE = 32


def sign(packet: bytes) -> bytes:
    sig = hmac.new(SHARED_KEY, packet, hashlib.sha256).digest()
    return packet + sig


def verify(raw: bytes) -> bool:
    if len(raw) <= SIGNATURE_SIZE:
        return False
    packet, received_sig = raw[:-SIGNATURE_SIZE], raw[-SIGNATURE_SIZE:]
    expected_sig = hmac.new(SHARED_KEY, packet, hashlib.sha256).digest()
    return hmac.compare_digest(received_sig, expected_sig)


base_packet = build_full_packet(t=0.0, frame_id=1000)
spoofed_drs = field_modification_attack(base_packet, "drs", True)
replay_packet = build_full_packet(t=3.0, frame_id=9000)

print("\n=== HMAC Mitigation Self-Test ===\n")

r1 = verify(sign(base_packet))
print(f"1. Legitimate signed packet     : {'ACCEPTED ✓' if r1 else 'REJECTED ✗'}")

r2 = verify(spoofed_drs)
print(f"2. DRS field-modification attack: {'ACCEPTED ✗' if r2 else 'REJECTED ✓'}")

r3 = verify(replay_packet)
print(f"3. Replay attack (no signature) : {'ACCEPTED ✗' if r3 else 'REJECTED ✓'}")

r4 = verify(base_packet)  # real packet but no signature appended
print(f"4. Full packet, no signature    : {'ACCEPTED ✗' if r4 else 'REJECTED ✓'}")

all_pass = r1 and not r2 and not r3 and not r4
print(f"\n{'ALL CHECKS PASSED ✓' if all_pass else 'SOME CHECKS FAILED ✗'}")
sys.exit(0 if all_pass else 1)
