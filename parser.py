"""Real UDP telemetry parser for EA's F1 game series (F1 23/24/25).

STATUS: skeleton only. Every function here is a stub -- no packet decoding
is implemented yet. This module exists so the eventual implementation has a
clear shape to fill in, matching the interface `dashboard.py` already
consumes via `mock_data.get_latest_telemetry()`.

Once implemented, `listen_for_packets` (or a thin wrapper exposing the same
`get_latest_telemetry() -> TelemetryData` signature as `mock_data.py`) should
be swappable in for `mock_data` with no changes to `dashboard.py`.

Reference spec: EA publishes the packet format for each game year (search
"F1 24 UDP Specification" / "F1 25 UDP Specification"). Packet IDs below are
carried over from a working parser for F1 24 seen in this repo
(f1-24-telemetry-application/src/parsers/parser2024.py) -- re-verify against
the official spec for whichever game year is targeted, since field layouts
occasionally change between seasons.

All packets share a common `PacketHeader` (packet format year, game version,
packet version, packet ID, session UID, session time, frame identifiers,
player car index) at the start of every UDP datagram. `m_packet_id` in that
header tells you which struct follows and therefore which parser to call.
"""

from __future__ import annotations

from config import DEFAULT_UDP_PORT
from telemetry_types import TelemetryData

# EA F1 UDP packet IDs (from the header's m_packet_id field). Confirm against
# the spec for the target game year before relying on these.
PACKET_ID_MOTION = 0
PACKET_ID_SESSION = 1
PACKET_ID_LAP_DATA = 2
PACKET_ID_EVENT = 3
PACKET_ID_PARTICIPANTS = 4
PACKET_ID_CAR_SETUPS = 5
PACKET_ID_CAR_TELEMETRY = 6
PACKET_ID_CAR_STATUS = 7
PACKET_ID_FINAL_CLASSIFICATION = 8
PACKET_ID_LOBBY_INFO = 9
PACKET_ID_CAR_DAMAGE = 10
PACKET_ID_SESSION_HISTORY = 11


def parse_packet_header(raw_bytes: bytes) -> dict:
    """Extract the common packet header shared by every UDP packet type.

    Expected to return at least: packet_format, game_year,
    packet_version, packet_id, session_uid, session_time,
    frame_identifier, player_car_index.

    Corresponds to: PacketHeader (present at the start of every packet,
    all packet IDs).

    TODO:
    - Confirm the exact header struct layout + field sizes for the target
      game year (F1 23 vs 24 vs 25 headers have drifted slightly over time).
    - Decide on struct.unpack format string vs ctypes.Structure approach
      (see f1-24-telemetry-application/src/parsers/parser2024.py for a
      ctypes-based reference implementation).
    - Use `m_packet_id` from the result to dispatch to the right parser in
      `listen_for_packets`.
    """
    raise NotImplementedError("parse_packet_header is not implemented yet")


def parse_car_telemetry_packet(raw_bytes: bytes) -> TelemetryData:
    """Decode a Car Telemetry packet into a `TelemetryData` snapshot.

    Corresponds to: PacketCarTelemetryData, packet_id = 6 (PACKET_ID_CAR_TELEMETRY).

    Fields of interest for TelemetryData: m_speed, m_throttle, m_brake,
    m_gear, m_engine_rpm, m_drs, and (per the real spec, not Car Status)
    m_tyres_surface_temperature / m_tyres_inner_temperature.

    TODO:
    - This packet carries an array of car data for all 22 cars
      (`m_car_telemetry_data[22]`) -- use the header's `m_player_car_index`
      (or `parse_packet_header`'s result) to select the player's own car.
    - m_throttle/m_brake are floats 0.0-1.0 in the real spec; TelemetryData
      expects 0-100 (%), so scale by 100.
    - m_gear is signed (-1 = reverse, 0 = neutral, 1-8 = forward) -- matches
      TelemetryData.gear directly.
    - m_drs is 0/1 -- map to "CLOSED"/"OPEN" for TelemetryData.drs_status.
    - Tyre temps are per-corner arrays ordered [RL, RR, FL, FR] in the real
      spec -- double check ordering against the spec before mapping into
      tyre_temp_fl/fr/rl/rr (easy to swap front/rear or left/right by mistake).
    - lap_time_current, lap_number, session_time, track_name are NOT in this
      packet -- they come from parse_lap_data_packet and the Session packet;
      listen_for_packets will need to merge fields from multiple packet
      types into one TelemetryData.
    """
    raise NotImplementedError("parse_car_telemetry_packet is not implemented yet")


def parse_lap_data_packet(raw_bytes: bytes) -> dict:
    """Decode a Lap Data packet: lap time, lap number, sector times.

    Corresponds to: PacketLapData, packet_id = 2 (PACKET_ID_LAP_DATA).

    Expected to return at least: current_lap_time_ms, last_lap_time_ms,
    sector1_time_ms, sector2_time_ms, current_lap_num.

    TODO:
    - Like Car Telemetry, this is an array for all cars
      (`m_lap_data[22]`) -- select the player's car by index.
    - Lap/sector times are transmitted in milliseconds as separate
      whole-minutes + ms-within-minute fields in some packet versions
      (e.g. m_sector1_time_in_ms + m_sector1_time_in_minutes) -- confirm
      which layout applies to the target game year and combine correctly.
    - Feed current_lap_time_ms into the same mm:ss.mmm string format
      mock_data._format_lap_time already uses, so TelemetryData.lap_time_current
      stays consistent regardless of data source.
    """
    raise NotImplementedError("parse_lap_data_packet is not implemented yet")


def parse_car_status_packet(raw_bytes: bytes) -> dict:
    """Decode a Car Status packet.

    Corresponds to: PacketCarStatusData, packet_id = 7 (PACKET_ID_CAR_STATUS).

    TODO:
    - NOTE: in the real UDP spec, tyre surface/inner temperatures actually
      live in the Car Telemetry packet (ID 6), not Car Status -- despite
      the field name here. Car Status instead carries fuel load, ERS state,
      tyre compound/age, DRS-allowed flag, ideal/max RPM, ERS deploy mode,
      ISO drs_activation_distance, etc.
    - Decide during implementation whether this stub should be repurposed
      to decode fuel/ERS/tyre-compound data (its real content) instead of
      tyre temps, and pull tyre temps into parse_car_telemetry_packet where
      they actually live. Keeping this note here so that decision isn't
      lost.
    - This is also a 22-car array (`m_car_status_data[22]`); select the
      player's car by index.
    """
    raise NotImplementedError("parse_car_status_packet is not implemented yet")


def listen_for_packets(host: str = "0.0.0.0", port: int = DEFAULT_UDP_PORT) -> None:
    """Main UDP listening loop.

    Binds a UDP socket, receives datagrams, reads each packet's header to
    determine its type, and dispatches to the matching parser above. In the
    finished version this should update some shared state (e.g. a
    module-level `TelemetryData` instance or a queue) that a
    `get_latest_telemetry()` function -- mirroring mock_data.py's -- reads
    from, so dashboard.py can consume real data with no code changes.

    TODO:
    - Open a UDP socket (socket.AF_INET, socket.SOCK_DGRAM), bind to
      (host, port), and loop on sock.recvfrom(...). fake_sender.py and
      test_listener.py in this repo already prototype the raw
      send/bind/recv mechanics -- reuse that as a starting point.
    - Use a large-enough buffer size per recv call (packets can be a few
      KB depending on type -- Car Telemetry/Status/Lap Data packets with
      22-car arrays are the largest).
    - Call parse_packet_header(raw_bytes) first, branch on m_packet_id,
      and call the matching parse_*_packet function.
    - Decide how partial data (e.g. Car Telemetry arrived but Lap Data
      hasn't yet this tick) gets merged into a single TelemetryData without
      flickering stale/zeroed fields in the dashboard.
    - Consider running this in a background thread, since dashboard.py's
      fragment-based polling expects get_latest_telemetry() to return
      immediately rather than block on socket I/O.
    - Add graceful shutdown (this will run indefinitely otherwise).
    """
    raise NotImplementedError("listen_for_packets is not implemented yet")
