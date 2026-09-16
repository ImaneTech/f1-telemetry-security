# F1 Telemetry Security Research

## Overview

A cybersecurity portfolio project exploring EA's F1 game (F1 23/24/25) UDP
telemetry protocol: parsing live car telemetry, displaying it on a
broadcast-style dashboard, and demonstrating that the protocol has no
authentication or integrity checking by spoofing/injecting fake telemetry
into a receiving application.

## Project Status

Early scaffolding stage. Current state:

- ✅ Live dashboard (`dashboard.py`) rendering telemetry in an F1-themed HUD,
  currently fed by a simulated data source (`mock_data.py`).
- ✅ Shared telemetry schema (`telemetry_types.py`) that both the mock data
  generator and the future real parser produce, so the dashboard doesn't
  need to change when the data source does.
- ✅ Basic raw UDP send/receive pipeline prototyped (`fake_sender.py`,
  `test_listener.py`) to confirm sockets work end to end on this machine.
- 🚧 Real UDP packet parsing (`parser.py`) -- skeleton only, not implemented.
- 🚧 Spoofing / injection attacks (`spoofer.py`) -- skeleton only, not
  implemented.
- 🚧 Vulnerability write-up (`VULNERABILITIES.md`) -- template only, to be
  filled in once attacks are implemented and tested.

## Architecture

```
telemetry_types.py   Shared TelemetryData dataclass -- the one interface
                      both mock_data.py and (later) parser.py produce, and
                      the only shape dashboard.py needs to know about.

mock_data.py          Simulated telemetry source. Smoothly varies speed,
                      throttle, brake, RPM, gear, DRS, and tyre temps over
                      a lap-shaped profile. Exposes get_latest_telemetry().

parser.py             (Skeleton) Real UDP telemetry parser. Will decode
                      EA's Car Telemetry / Car Status / Lap Data packets
                      into TelemetryData, replacing mock_data.py as the
                      dashboard's data source with no dashboard changes.

spoofer.py            (Skeleton) Replay, field-modification, and full
                      injection attacks against a receiving telemetry
                      listener (e.g. this project's own dashboard, run
                      against parser.py once implemented).

capture_packets.py   (Skeleton) Captures raw UDP packets to a pickle file
                      and loads them back as list[bytes], ready for
                      spoofer.py's replay_attack.

dashboard.py           Streamlit dashboard. Only depends on
                      get_latest_telemetry() -> TelemetryData -- doesn't
                      care whether that data is mocked or real.

fake_sender.py /      Early, standalone UDP send/receive smoke test --
test_listener.py      not wired into the dashboard or parser.py yet.

tests/                pytest suite (currently skeletons pending parser.py /
                      spoofer.py implementations).
```

`f1-24-telemetry-application/` in this repo is a third-party reference F1
telemetry app (its own project, own git history) kept around for research
into real packet layouts -- it is not part of this project's own code.

## Setup & Installation

```bash
python -m venv venv
# Windows
venv\Scripts\activate
# macOS/Linux
source venv/bin/activate

pip install -r requirements.txt
```

## Running the Dashboard

```bash
streamlit run dashboard.py
```

If the `streamlit` command isn't available on your PATH, run it as a module
instead:

```bash
python -m streamlit run dashboard.py
```

The dashboard currently displays simulated telemetry (`mock_data.py`) --
no live game connection or UDP listener is required to run it yet.

## Vulnerability Research

See [`VULNERABILITIES.md`](VULNERABILITIES.md) for findings once
`parser.py` and `spoofer.py` are implemented and exercised against a real
or simulated receiver. Empty template for now.

## Demo

Planned: a recorded/live demo showing the dashboard displaying real
telemetry, then a spoofing attack (`spoofer.py`) overriding fields such as
DRS status live on screen, with no changes needed on the dashboard side to
"trust" the injected data.

## Mitigations & Recommendations

To be written alongside `VULNERABILITIES.md` once findings are in --
expect discussion of authentication (e.g. HMAC-signed packets), source
validation (only accept packets from the expected game process/host), and
anomaly detection (e.g. flagging physically implausible telemetry jumps).

## Disclaimer

This is an educational security research project. It is not affiliated
with, endorsed by, or connected to Electronic Arts (EA), Codemasters, or
Formula 1 / FIA in any way. All trademarks belong to their respective
owners. This project is not intended for production use, and none of the
techniques demonstrated here are intended to be used against systems or
services without explicit authorization.
