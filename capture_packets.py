"""Raw UDP packet capture utility.

STATUS: skeleton only. No capture logic is implemented yet.

This module will listen on the configured UDP host/port and save every raw
packet received to a file, for later replay by
`spoofer.replay_attack(captured_packets: list[bytes], ...)`. It's meant to
work against two different sources without any code changes, just a
different terminal running on the other end:

- `fake_sender.py` (this repo's synthetic test stream) -- for developing
  and testing the capture -> replay pipeline without needing the real game.
- A real F1 23/24/25 session with in-game UDP telemetry broadcast enabled,
  pointed at this machine's IP and the configured port.

Storage format: pickle, matching the pattern used by
`f1-24-telemetry-application/utils/sender.py` /
`f1-24-telemetry-application/utils/receiver.py` in this repo -- capture
accumulates packets into a `list[bytes]` in memory, then
`pickle.dump(that_list, file)` at the end of the session. That reference
sender.py then just does `pickle.load(file)` to get the same `list[bytes]`
back and replays it with `sendto`.

Tradeoff worth noting: pickle is the simplest thing that works here (one
call to dump/load a list[bytes], no schema to maintain) and it's what the
reference implementation already does, so capture files stay interchangeable
with it. The downside is pickle is Python-specific and unsafe to unpickle
from an untrusted source (arbitrary code execution on load) -- fine for
capture files this project generates itself, but worth keeping in mind if
capture files are ever shared/downloaded from elsewhere. A safer alternative
for later: a simple length-prefixed raw binary format (e.g. a 4-byte
big-endian length + payload per packet, no pickle involved), which trades a
little extra code for being safe to load from anywhere. Deferred until
there's an actual reason to need that.
"""

from __future__ import annotations

from config import DEFAULT_BUFFER_SIZE, DEFAULT_UDP_HOST, DEFAULT_UDP_PORT


def capture_session(
    host: str = DEFAULT_UDP_HOST,
    port: int = DEFAULT_UDP_PORT,
    output_path: str = "capture.pkl",
    buffer_size: int = DEFAULT_BUFFER_SIZE,
) -> None:
    """Listen for UDP packets and save every raw packet received to a file.

    TODO:
    - Open a UDP socket (socket.AF_INET, socket.SOCK_DGRAM), bind to
      (host, port), and loop on sock.recvfrom(buffer_size) -- same mechanics
      already prototyped in test_listener.py.
    - Accumulate received packets into a list[bytes] in memory (order
      matters for a faithful replay later).
    - Decide on a stop condition: fixed duration, fixed packet count, or
      listening for a keyboard interrupt / stdin command (see
      f1-24-telemetry-application/utils/receiver.py for a prototype of the
      latter, using a second input-reading thread).
    - On stop, pickle.dump the accumulated list to output_path (binary
      mode, "wb") -- see the module docstring for the storage format
      rationale.
    - Print a summary (packet count, output path, file size) when done.
    """
    raise NotImplementedError("capture_session is not implemented yet")


def load_captured_packets(path: str) -> list[bytes]:
    """Load a previously captured session back into a list[bytes].

    This is the read side of capture_session's pickle format, and is meant
    to hand its return value straight to
    `spoofer.replay_attack(captured_packets=..., ...)`.

    TODO:
    - Open path in binary mode ("rb") and pickle.load it.
    - Validate the loaded object really is a list[bytes] before returning
      (a corrupt or unexpected file should fail loudly here, not produce
      confusing errors deep inside replay_attack).
    """
    raise NotImplementedError("load_captured_packets is not implemented yet")


if __name__ == "__main__":
    # TODO: basic CLI entry point once capture_session is implemented, e.g.
    # `python capture_packets.py [output_path]`, defaulting host/port/buffer
    # to the config.py constants imported above.
    raise NotImplementedError("capture_packets.py has no CLI yet")
