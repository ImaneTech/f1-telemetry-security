# F1 Telemetry Security Research

## Overview

A cybersecurity portfolio project exploring EA's F1 game (F1 23/24/25) UDP
telemetry protocol: parsing live car telemetry, displaying it on a
broadcast-style dashboard, and demonstrating that the protocol has no
authentication or integrity checking by spoofing/injecting fake telemetry
into a receiving application.

## Project Status

Current state:

- ✅ Live dashboard (`dashboard.py`) rendering telemetry in an F1-themed HUD,
  fed by a real UDP listener (`parser.py`).
- ✅ Shared telemetry schema (`telemetry_types.py`) that both the mock data
  generator and the real parser produce, so the dashboard doesn't need to
  change when the data source does.
- ✅ Basic raw UDP send/receive pipeline prototyped (`fake_sender.py`,
  `test_listener.py`) to confirm sockets work end to end on this machine.
- ✅ Real UDP packet parsing (`parser.py`) -- header, Car Telemetry, Lap
  Data, and Car Status packets fully implemented.
- ✅ Spoofing / injection attacks (`spoofer.py`) -- replay, field
  modification, and full injection attacks fully implemented.
- ✅ Dashboard includes an interactive attack control panel with a live
  event log, alongside the live telemetry display, letting all three
  attacks be triggered directly from the UI.
- ✅ Vulnerability write-up (`VULNERABILITIES.md`) -- three documented
  findings (field modification, replay, full injection) with screenshot
  evidence.

## Architecture

```
telemetry_types.py   Shared TelemetryData dataclass -- the one interface
                      both mock_data.py and parser.py produce, and the
                      only shape dashboard.py needs to know about.

mock_data.py          Simulated telemetry source. Smoothly varies speed,
                      throttle, brake, RPM, gear, DRS, and tyre temps over
                      a lap-shaped profile. Exposes get_latest_telemetry().

parser.py             Real UDP telemetry parser. Decodes EA's Car
                      Telemetry, Car Status, and Lap Data packets into
                      TelemetryData and runs a background UDP listener
                      thread -- the dashboard's live data source.

spoofer.py            Replay, field-modification, and full injection
                      attacks against a receiving telemetry listener (e.g.
                      this project's own dashboard, via parser.py).

capture_packets.py   (Skeleton) Captures raw UDP packets to a pickle file
                      and loads them back as list[bytes], ready for
                      spoofer.py's replay_attack.

dashboard.py           Streamlit dashboard. Depends on
                      get_latest_telemetry() -> TelemetryData for its live
                      telemetry display, and on spoofer.py's three attack
                      functions for its interactive attack control panel.

fake_sender.py /      Early, standalone UDP send/receive smoke test, plus
test_listener.py      packet-building helpers reused by the attack demos.

demos/                Minimal, scriptable reference examples for each
                      spoofer.py attack (test_spoof_drs.py,
                      test_replay_attack.py, test_full_injection.py),
                      run individually against a live dashboard instance.

tests/                pytest suite (currently skeletons pending fixture
                      data for parser.py / spoofer.py).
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

The dashboard listens for real UDP telemetry (`parser.py`) on the port
configured in `config.py`; `fake_sender.py` or the F1 game itself can feed
it packets.

### Attack Control Panel

The dashboard also includes three buttons to trigger the implemented
`spoofer.py` attacks live: **Replay attack**, **Spoof DRS open**, and
**Full injection**. Each sends a crafted UDP packet directly to the
dashboard's own listener and logs the action with a timestamp in an
on-screen event log, so the effect on the live telemetry display can be
observed immediately.

## Vulnerability Research

See [`VULNERABILITIES.md`](VULNERABILITIES.md) for findings from exercising
`spoofer.py`'s attacks against the dashboard.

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
