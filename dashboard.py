"""F1 Telemetry Security Research -- live dashboard.

Renders live-updating F1 car telemetry (speed, throttle, brake, DRS, gear,
RPM, tyre temperatures, lap timing) in a pit-wall / broadcast-graphics style.

Data comes from `parser.get_latest_telemetry()`, a real UDP listener
decoding EA F1 Car Telemetry packets. An attack control panel lets the
three spoofer.py attacks be triggered live against this same dashboard.

All iconography is hand-authored inline SVG (generic line-icon shapes) --
no official F1, team, or third-party logos/trademarks are used anywhere.
"""

from __future__ import annotations

import math
import socket
import time
from collections import deque

import altair as alt
import pandas as pd
import streamlit as st

from config import ASSUMED_TRACK_LENGTH_M
from fake_sender import build_full_packet
from parser import get_latest_telemetry
from spoofer import field_modification_attack, full_injection_attack, replay_attack
from telemetry_types import TelemetryData

HISTORY_LEN = 40
SPEED_DOMAIN = (0, 350)
PEDAL_DOMAIN = (0, 100)

# Standardized palette roles, shared by the charts and the tyre cards below
# (must stay in sync with the matching literals in inject_custom_css's CSS).
# BRAND_GREEN means "good telemetry state" (throttle applied, tyre in its
# optimal window). DRS_GREEN is deliberately a different shade so a DRS-open
# event reads as its own distinct signal rather than just more "green".
BRAND_RED = "#E10600"
BRAND_GREEN = "#00D46A"
DRS_GREEN = "#00E676"
COLD_CYAN = "#22D3EE"
HOT_ORANGE = "#FF9800"

TARGET_HOST = "127.0.0.1"
TARGET_PORT = 20777

st.set_page_config(
    page_title="F1 Telemetry Security Research",
    page_icon=":material/speed:",
    layout="wide",
)

# ---------------------------------------------------------------------------
# Inline SVG icons -- generic, hand-drawn line-icon shapes (Lucide/Feather-
# style minimalism) built from scratch for this project. No trademarked or
# copied brand assets.
# ---------------------------------------------------------------------------

_ICON_SPEED = """
<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor"
     stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
  <path d="M4 18a8 8 0 1 1 16 0"/>
  <path d="M12 18l4-6"/>
  <circle cx="12" cy="18" r="1.3" fill="currentColor" stroke="none"/>
</svg>
"""

_ICON_RPM = """
<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor"
     stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
  <path d="M3 12h4l2 7 4-14 2 7h6"/>
</svg>
"""

_ICON_GEAR = """
<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor"
     stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
  <circle cx="12" cy="12" r="3"/>
  <path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/>
</svg>
"""

_ICON_DRS = """
<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor"
     stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
  <path d="M3 9h11a3 3 0 1 0-3-3"/>
  <path d="M3 15h15a3 3 0 1 1-3 3"/>
</svg>
"""

_ICON_TYRE = """
<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5">
  <circle cx="12" cy="12" r="9"/>
  <circle cx="12" cy="12" r="3.3"/>
  <path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M18.4 5.6l-2.1 2.1M7.7 16.3l-2.1 2.1"
        stroke-linecap="round"/>
</svg>
"""

_ICON_FLAG = """
<svg viewBox="0 0 24 24" width="22" height="22">
  <line x1="4" y1="2" x2="4" y2="22" stroke="currentColor" stroke-width="1.5"/>
  <rect x="5" y="3" width="3.3" height="3.3" fill="currentColor"/>
  <rect x="11.7" y="3" width="3.3" height="3.3" fill="currentColor"/>
  <rect x="8.35" y="6.3" width="3.3" height="3.3" fill="currentColor"/>
  <rect x="15.05" y="6.3" width="3.3" height="3.3" fill="currentColor"/>
  <rect x="5" y="9.6" width="3.3" height="3.3" fill="currentColor"/>
  <rect x="11.7" y="9.6" width="3.3" height="3.3" fill="currentColor"/>
</svg>
"""

# ---------------------------------------------------------------------------
# Track position map -- an original, abstract closed-loop circuit shape (not
# tracing any real named F1 circuit), plus a precomputed lookup table used to
# place the position marker. The same parametric point function drives both
# the drawn path and the lookup table, so the marker always sits exactly on
# the line.
#
# Server-rendered markdown (st.markdown) can't run JS, and SVG's
# <animateMotion> isn't guaranteed to re-trigger cleanly on every
# st.fragment rerun -- so position lookup is precomputed once, in Python,
# rather than left to the browser.
# ---------------------------------------------------------------------------

_TRACK_VIEWBOX_W = 460
_TRACK_VIEWBOX_H = 200
_TRACK_CENTER = (230.0, 100.0)
_TRACK_BASE_RADIUS = 95.0
_TRACK_ASPECT = 0.46  # flattened further to stay compact in a ~22%-width column
# (harmonic multiple, amplitude, phase) -- layered sine perturbations of a
# base circle radius. The low-frequency term makes two long "straights"
# opposite each other; the higher-frequency terms add corner/chicane-like
# kinks, without tracing any real circuit's layout.
_TRACK_HARMONICS = [(2, 28.0, 0.4), (5, 14.0, 1.7), (3, 10.0, 3.2)]
_TRACK_SAMPLE_COUNT = 720  # angular resolution of the marker lookup table
_TRACK_DRAW_POINTS = 180  # points used to draw the outline (visual only)


def _track_point(theta: float) -> tuple[float, float]:
    """One (x, y) point on the track loop at parametric angle theta."""
    radius = _TRACK_BASE_RADIUS
    for harmonic, amplitude, phase in _TRACK_HARMONICS:
        radius += amplitude * math.sin(harmonic * theta + phase)
    cx, cy = _TRACK_CENTER
    x = cx + radius * math.cos(theta)
    y = cy + radius * math.sin(theta) * _TRACK_ASPECT
    return x, y


def _build_track_lookup() -> list[tuple[float, float, float]]:
    """Precompute (cumulative_fraction, x, y) samples around the loop,
    spaced evenly by arc length (not by raw angle) so a lap_distance
    fraction maps to a visually constant speed around the track."""
    raw_points = [
        _track_point(2 * math.pi * i / _TRACK_SAMPLE_COUNT)
        for i in range(_TRACK_SAMPLE_COUNT)
    ]
    raw_points.append(raw_points[0])  # close the loop

    seg_lengths = [
        math.hypot(x1 - x0, y1 - y0)
        for (x0, y0), (x1, y1) in zip(raw_points, raw_points[1:])
    ]
    total_length = sum(seg_lengths)

    lookup: list[tuple[float, float, float]] = []
    cumulative = 0.0
    for (x, y), seg_len in zip(raw_points, seg_lengths):
        lookup.append((cumulative / total_length, x, y))
        cumulative += seg_len
    return lookup


_TRACK_LOOKUP = _build_track_lookup()


def _track_marker_position(fraction: float) -> tuple[float, float]:
    """Map a lap-progress fraction (wrapped to 0.0-1.0) to the nearest
    precomputed (x, y) sample on the track loop."""
    fraction = fraction % 1.0
    lo, hi = 0, len(_TRACK_LOOKUP) - 1
    while lo < hi:
        mid = (lo + hi) // 2
        if _TRACK_LOOKUP[mid][0] < fraction:
            lo = mid + 1
        else:
            hi = mid
    _, x, y = _TRACK_LOOKUP[lo]
    return x, y


def _track_outline_path() -> str:
    """SVG path 'd' string for the closed-loop track outline, sampled from
    the same _track_point function that drives the marker lookup table."""
    points = [
        _track_point(2 * math.pi * i / _TRACK_DRAW_POINTS)
        for i in range(_TRACK_DRAW_POINTS)
    ]
    tail = " ".join(f"L {x:.1f} {y:.1f}" for x, y in points[1:])
    return f"M {points[0][0]:.1f} {points[0][1]:.1f} {tail} Z"


def inject_custom_css() -> None:
    """Broadcast-graphics / pit-wall HUD styling.

    Custom CSS is used here (rather than config.toml alone) because the brief
    calls for effects config.toml can't express: DRS glow/pulse, header
    shimmer, hover lift, count/flash animations, car-layout tyre tiles,
    hand-drawn iconography, and the attack panel / event log.
    """
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@700;800;900&family=Rajdhani:wght@500;600;700&family=Titillium+Web:wght@300;400;600;700;900&display=swap');

        html, body, [class*="css"] {
            font-family: 'Titillium Web', sans-serif;
        }

        #MainMenu, footer, header[data-testid="stHeader"] { background: transparent; }

        div[data-testid="stMainBlockContainer"] {
            max-width: 100%;
            padding: 0.8rem 2rem 1rem;
        }

        /* Streamlit inserts its own ~1rem gap between top-level elements
           (and between column children) on top of any margin set on our own
           inner divs below -- tighten that shared gap too, or the explicit
           section margin-bottom reductions below are only half the story. */
        div[data-testid="stVerticalBlock"] {
            gap: 0.5rem;
        }

        @keyframes fadeInDown {
            from { opacity: 0; transform: translateY(-14px); }
            to { opacity: 1; transform: translateY(0); }
        }
        @keyframes fadeIn {
            from { opacity: 0; }
            to { opacity: 1; }
        }
        @keyframes shimmer {
            0% { background-position: -120% 0; }
            100% { background-position: 120% 0; }
        }
        @keyframes livePulse {
            0%, 100% { transform: scale(1); opacity: 1; }
            50% { transform: scale(1.5); opacity: 0.55; }
        }
        @keyframes drsGlowPulse {
            0%, 100% { box-shadow: 0 0 26px 4px rgba(0, 230, 118, 0.55); }
            50% { box-shadow: 0 0 46px 10px rgba(0, 230, 118, 0.9); }
        }
        @keyframes valueSnap {
            0% { opacity: 0.45; transform: translateY(2px) scale(0.97); filter: brightness(1.6); }
            100% { opacity: 1; transform: translateY(0) scale(1); filter: brightness(1); }
        }

        /* Broadcast header bar */
        .f1-header {
            position: relative;
            overflow: hidden;
            background: linear-gradient(180deg, #1C1C1C 0%, #0A0A0A 100%);
            border-bottom: 3px solid #E10600;
            border-radius: 10px;
            padding: 12px 26px;
            margin-bottom: 14px;
            box-shadow: 0 5px 13px -6px rgba(225, 6, 0, 0.35), 0 2px 10px rgba(0, 0, 0, 0.35);
            animation: fadeInDown 0.7s ease-out;
        }
        .f1-header::before {
            content: "";
            position: absolute;
            inset: 0;
            background: linear-gradient(115deg, transparent 0%, rgba(225, 6, 0, 0.10) 48%, transparent 62%);
            background-size: 250% 100%;
            animation: shimmer 7s linear infinite;
            pointer-events: none;
        }
        .header-row {
            position: relative;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
            flex-wrap: wrap;
        }
        .header-title { display: flex; align-items: center; gap: 12px; }
        .header-title .flag-icon { color: #E10600; display: flex; flex-shrink: 0; }
        .f1-header h1 {
            font-family: 'Orbitron', sans-serif;
            font-weight: 900;
            font-size: 1.3rem;
            letter-spacing: 2px;
            color: #F5F5F5;
            margin: 0;
        }
        .f1-header h1 span { color: #E10600; }
        .f1-header p {
            position: relative;
            font-family: 'Titillium Web', sans-serif;
            color: #8A8A8A;
            margin: 3px 0 0 0;
            letter-spacing: 1px;
            font-size: 0.78rem;
        }
        .live-indicator {
            display: flex;
            align-items: center;
            gap: 7px;
            font-family: 'Titillium Web', sans-serif;
            font-weight: 700;
            font-size: 0.75rem;
            letter-spacing: 2px;
            color: #E10600;
        }
        .live-dot {
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background: #E10600;
            box-shadow: 0 0 8px 2px rgba(225, 6, 0, 0.7);
            animation: livePulse 1.4s ease-in-out infinite;
        }

        /* Control bar -- session info + attack triggers merged into one card */
        .st-key-control_bar_card {
            background: linear-gradient(160deg, #1C1C1C 0%, #141414 100%) !important;
            border: 1px solid #2A2A2A !important;
            border-radius: 10px !important;
            padding: 10px 20px !important;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.25);
            animation: fadeIn 0.8s ease-out;
        }
        .control-bar-info {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 22px;
            height: 100%;
        }
        .control-bar-info .item { display: flex; flex-direction: column; }
        .control-bar-info .label {
            font-family: 'Titillium Web', sans-serif;
            font-size: 0.62rem;
            color: #8A8A8A;
            text-transform: uppercase;
            letter-spacing: 1.6px;
        }
        .control-bar-info .value {
            font-family: 'Rajdhani', sans-serif;
            font-size: 1rem;
            font-weight: 700;
            color: #F5F5F5;
            animation: valueSnap 0.5s ease-out;
        }
        .control-bar-info .value.accent { color: #E10600; }

        /* KPI stat cards -- compact 2x2 "cockpit HUD" grid, not sparse tiles */
        .kpi-grid {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 10px;
            margin-top: 10px;
        }
        @media (max-width: 480px) {
            .kpi-grid { grid-template-columns: 1fr; }
        }
        .stat-card {
            background: linear-gradient(160deg, #1C1C1C 0%, #141414 100%);
            border: 1px solid #2A2A2A;
            border-radius: 10px;
            padding: 10px 14px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.2);
            transition: transform 0.2s ease, box-shadow 0.2s ease, border-color 0.2s ease;
            animation: fadeIn 0.6s ease-out;
        }
        .stat-card:hover {
            transform: translateY(-2px);
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.3);
            border-color: #444;
        }
        .stat-head {
            display: flex;
            align-items: center;
            gap: 6px;
            margin-bottom: 4px;
        }
        .stat-icon { color: #E10600; display: flex; }
        .stat-label {
            font-family: 'Titillium Web', sans-serif;
            font-size: 0.66rem;
            font-weight: 600;
            color: #8A8A8A;
            text-transform: uppercase;
            letter-spacing: 1.6px;
            flex-grow: 1;
        }
        .stat-value {
            font-family: 'Orbitron', sans-serif;
            font-weight: 900;
            font-size: 1.4rem;
            color: #F5F5F5;
            letter-spacing: 0.5px;
            animation: valueSnap 0.5s ease-out;
        }
        .stat-unit {
            font-family: 'Titillium Web', sans-serif;
            font-weight: 400;
            font-size: 0.82rem;
            color: #8A8A8A;
            margin-left: 3px;
        }

        /* DRS card states -- the card's own border/glow is the state indicator */
        .drs-card.closed { border-color: #2A2A2A; }
        .drs-card.closed .stat-value { color: #8A8A8A; }
        .drs-card.open {
            border: 2px solid #00E676;
            background: linear-gradient(160deg, #14311F 0%, #0F1E15 100%);
            animation: fadeIn 0.6s ease-out, drsGlowPulse 1.6s ease-in-out infinite;
        }
        .drs-card.open .stat-value {
            color: #00E676;
            text-shadow: 0 0 18px rgba(0, 230, 118, 0.9);
        }
        .drs-card.open .stat-icon { color: #00E676; }

        /* Chart cards */
        .st-key-speed_chart_card,
        .st-key-throttle_chart_card {
            background: linear-gradient(160deg, #1C1C1C 0%, #141414 100%) !important;
            border: 1px solid #2A2A2A !important;
            border-radius: 12px !important;
            padding: 10px 14px !important;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.2);
            transition: transform 0.2s ease, box-shadow 0.2s ease;
        }
        .st-key-speed_chart_card:hover,
        .st-key-throttle_chart_card:hover {
            transform: translateY(-2px);
            box-shadow: 0 5px 14px rgba(0, 0, 0, 0.3);
        }
        .st-key-speed_chart_card [data-testid="stElementToolbar"],
        .st-key-throttle_chart_card [data-testid="stElementToolbar"],
        .vega-embed .vega-actions,
        .vega-embed summary {
            display: none !important;
        }
        .section-label {
            font-family: 'Titillium Web', sans-serif;
            font-size: 0.72rem;
            font-weight: 700;
            letter-spacing: 2px;
            text-transform: uppercase;
            color: #8A8A8A;
            margin-bottom: 6px;
        }

        /* Track position map */
        .st-key-track_map_card {
            background: linear-gradient(160deg, #1C1C1C 0%, #141414 100%) !important;
            border: 1px solid #2A2A2A !important;
            border-radius: 12px !important;
            padding: 10px 12px !important;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.2);
            transition: transform 0.2s ease, box-shadow 0.2s ease;
        }
        .st-key-track_map_card:hover {
            transform: translateY(-2px);
            box-shadow: 0 5px 14px rgba(0, 0, 0, 0.3);
        }
        .track-map-svg { display: block; width: 100%; height: auto; margin: 2px auto 0; }
        .track-marker-glow { animation: livePulse 1.4s ease-in-out infinite; transform-box: fill-box; transform-origin: center; }

        /* Tyre section -- flat 2x2 grid of readout cards, no car diagram */
        .st-key-tyre_card {
            background: linear-gradient(160deg, #1C1C1C 0%, #141414 100%) !important;
            border: 1px solid #2A2A2A !important;
            border-radius: 12px !important;
            padding: 10px 14px !important;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.2);
        }
        .tyre-flat-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 8px;
        }
        .tyre-flat-label {
            grid-column: 1 / -1;
            display: block;
            font-family: 'Titillium Web', sans-serif;
            font-size: 0.6rem;
            font-weight: 700;
            letter-spacing: 2px;
            text-transform: uppercase;
            color: #666;
            margin: 2px 0 0;
        }
        .tyre-flat-label:first-child { margin-top: 0; }
        .tyre-box {
            background: #1C1C1C;
            border: 1px solid #2A2A2A;
            border-radius: 10px;
            padding: 10px 8px;
            text-align: center;
            transition: transform 0.2s ease, box-shadow 0.2s ease;
        }
        .tyre-box:hover {
            transform: translateY(-2px);
            box-shadow: 0 3px 10px rgba(0, 0, 0, 0.3);
        }
        .tyre-pos {
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 5px;
            font-family: 'Titillium Web', sans-serif;
            font-size: 0.64rem;
            color: #8A8A8A;
            text-transform: uppercase;
            letter-spacing: 1.8px;
            margin-bottom: 3px;
        }
        .tyre-val {
            font-family: 'Rajdhani', sans-serif;
            font-size: 1.15rem;
            font-weight: 700;
            animation: valueSnap 0.5s ease-out;
        }

        .event-log {
            font-family: 'Titillium Web', sans-serif;
            font-size: 0.8rem;
            color: #8A8A8A;
            max-height: 110px;
            overflow-y: auto;
            margin-top: 8px;
            padding-top: 8px;
            border-top: 1px solid #2A2A2A;
        }
        .event-log .entry {
            padding: 4px 0;
            color: #E10600;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_header() -> None:
    st.markdown(
        f"""
        <div class="f1-header">
            <div class="header-row">
                <div class="header-title">
                    <span class="flag-icon">{_ICON_FLAG}</span>
                    <h1>F1 TELEMETRY <span>SECURITY RESEARCH</span></h1>
                </div>
                <div class="live-indicator"><span class="live-dot"></span>LIVE</div>
            </div>
            <p>Simulated car telemetry stream &middot; UDP parser demo &middot; spoofing/injection research platform</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def tyre_color(temp_c: float) -> str:
    if temp_c < 80:
        return COLD_CYAN
    if temp_c < 100:
        return BRAND_GREEN  # optimal window
    if temp_c < 110:
        return HOT_ORANGE
    return BRAND_RED  # overheating


def render_control_bar(telemetry: TelemetryData) -> None:
    """Session info and the three spoofer.py attack triggers merged into one
    compact bar -- both were thin, low-content strips that didn't earn a
    full-width row each."""
    with st.container(border=True, key="control_bar_card"):
        info_col, attack_col = st.columns([2, 3], gap="medium")

        with info_col:
            st.markdown(
                f"""
                <div class="control-bar-info">
                    <div class="item"><span class="label">Track</span><span class="value">{telemetry.track_name}</span></div>
                    <div class="item"><span class="label">Lap</span><span class="value accent">{telemetry.lap_number}</span></div>
                    <div class="item"><span class="label">Session</span><span class="value">{telemetry.session_time}</span></div>
                    <div class="item"><span class="label">Lap Time</span><span class="value">{telemetry.lap_time_current}</span></div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        with attack_col:
            btn1, btn2, btn3 = st.columns(3)

            with btn1:
                if st.button("Replay attack", width="stretch"):
                    captured = [
                        build_full_packet(t=3.0, frame_id=9000),
                        build_full_packet(t=3.3, frame_id=9001),
                        build_full_packet(t=3.6, frame_id=9002),
                    ]
                    replay_attack(captured, TARGET_HOST, TARGET_PORT)
                    log_event("Replay attack: resent 3 stale packets")

            with btn2:
                if st.button("Spoof DRS open", width="stretch"):
                    base_packet = build_full_packet(t=0.0, frame_id=9100)
                    spoofed = field_modification_attack(base_packet, "drs", True)
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sock.sendto(spoofed, (TARGET_HOST, TARGET_PORT))
                    log_event("Field modification: forced DRS OPEN via single-byte tamper")

            with btn3:
                if st.button("Full injection", width="stretch"):
                    fake_data = TelemetryData(
                        speed=349.0, rpm=15000, gear=8, drs_status="OPEN",
                        throttle=100.0, brake=0.0,
                        tyre_temp_fl=140.0, tyre_temp_fr=140.0,
                        tyre_temp_rl=140.0, tyre_temp_rr=140.0,
                    )
                    full_injection_attack(TARGET_HOST, TARGET_PORT, fake_data)
                    log_event("Full injection: sent fully synthetic packet (349 km/h, DRS open, 140C tyres)")

            if st.session_state.attack_log:
                log_html = "".join(f'<div class="entry">{e}</div>' for e in st.session_state.attack_log)
                st.markdown(f'<div class="event-log">{log_html}</div>', unsafe_allow_html=True)


def render_kpi_row(telemetry: TelemetryData) -> None:
    gear_display = "N" if telemetry.gear == 0 else str(telemetry.gear)
    drs_state = telemetry.drs_status.lower()
    drs_label = telemetry.drs_status

    st.markdown(
        f"""
        <div class="kpi-grid">
            <div class="stat-card">
                <div class="stat-head"><span class="stat-icon">{_ICON_SPEED}</span><span class="stat-label">Speed</span></div>
                <div class="stat-value">{telemetry.speed:.0f}<span class="stat-unit">km/h</span></div>
            </div>
            <div class="stat-card">
                <div class="stat-head"><span class="stat-icon">{_ICON_RPM}</span><span class="stat-label">RPM</span></div>
                <div class="stat-value">{telemetry.rpm:,}</div>
            </div>
            <div class="stat-card">
                <div class="stat-head"><span class="stat-icon">{_ICON_GEAR}</span><span class="stat-label">Gear</span></div>
                <div class="stat-value">{gear_display}</div>
            </div>
            <div class="stat-card drs-card {drs_state}">
                <div class="stat-head">
                    <span class="stat-icon">{_ICON_DRS}</span>
                    <span class="stat-label">DRS</span>
                </div>
                <div class="stat-value">{drs_label}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_track_map(telemetry: TelemetryData) -> None:
    """Abstract, original circuit outline with a live position marker,
    driven by lap_distance / ASSUMED_TRACK_LENGTH_M (see parser.py /
    mock_data.py for how lap_distance is populated)."""
    with st.container(border=True, key="track_map_card"):
        st.markdown('<div class="section-label">Track Position</div>', unsafe_allow_html=True)

        fraction = telemetry.lap_distance / ASSUMED_TRACK_LENGTH_M
        marker_x, marker_y = _track_marker_position(fraction)
        marker_color = DRS_GREEN if telemetry.drs_status == "OPEN" else BRAND_RED
        track_path = _track_outline_path()

        st.markdown(
            f"""
            <svg class="track-map-svg" viewBox="0 0 {_TRACK_VIEWBOX_W} {_TRACK_VIEWBOX_H}"
                 width="100%" fill="none">
                <path d="{track_path}" stroke="#333" stroke-width="11"
                      stroke-linejoin="round" stroke-linecap="round"/>
                <path d="{track_path}" stroke="#161616" stroke-width="4"
                      stroke-dasharray="2 9" stroke-linejoin="round" stroke-linecap="round"/>
                <circle class="track-marker-glow" cx="{marker_x:.1f}" cy="{marker_y:.1f}"
                        r="15" fill="{marker_color}" opacity="0.28"/>
                <circle cx="{marker_x:.1f}" cy="{marker_y:.1f}" r="6.5" fill="{marker_color}"
                        stroke="#0A0A0A" stroke-width="1.5"/>
            </svg>
            """,
            unsafe_allow_html=True,
        )


def _dark_chart(chart: alt.Chart) -> alt.Chart:
    return (
        chart.configure_axis(
            gridColor="#2A2A2A",
            domainColor="#2A2A2A",
            tickColor="#2A2A2A",
            labelColor="#8A8A8A",
            labelFont="Titillium Web",
            labelFontSize=11,
        )
        .configure_view(strokeWidth=0)
        .properties(background="transparent")
    )


def render_charts(
    speed_hist: deque[float], throttle_hist: deque[float], brake_hist: deque[float]
) -> None:
    """Speed and throttle/brake charts, stacked vertically -- meant to be
    called inside the center column of live_dashboard's three-column
    layout. Both chart height and the column's own width (narrower than a
    two-column layout would give) keep these from visually dominating the
    page."""
    with st.container(border=True, key="speed_chart_card"):
        st.markdown('<div class="section-label">Speed (km/h)</div>', unsafe_allow_html=True)
        df = pd.DataFrame({"idx": range(len(speed_hist)), "Speed": list(speed_hist)})
        base = alt.Chart(df).encode(
            x=alt.X("idx:Q", axis=None),
            y=alt.Y("Speed:Q", axis=alt.Axis(title=None), scale=alt.Scale(domain=SPEED_DOMAIN)),
        )
        area = base.mark_area(
            line=False,
            color=alt.Gradient(
                gradient="linear",
                stops=[
                    alt.GradientStop(color=BRAND_RED, offset=0),
                    alt.GradientStop(color="rgba(225,6,0,0)", offset=1),
                ],
                x1=1, x2=1, y1=1, y2=0,
            ),
            opacity=0.35,
        )
        line = base.mark_line(color=BRAND_RED, strokeWidth=2.5)
        chart = _dark_chart((area + line).properties(height=150))
        st.altair_chart(chart, width="stretch", theme=None)

    with st.container(border=True, key="throttle_chart_card"):
        st.markdown('<div class="section-label">Throttle / brake (%)</div>', unsafe_allow_html=True)
        df = pd.DataFrame(
            {
                "idx": range(len(throttle_hist)),
                "Throttle": list(throttle_hist),
                "Brake": list(brake_hist),
            }
        ).melt("idx", var_name="Channel", value_name="Value")
        chart = alt.Chart(df).mark_line(strokeWidth=2.5).encode(
            x=alt.X("idx:Q", axis=None),
            y=alt.Y("Value:Q", axis=alt.Axis(title=None), scale=alt.Scale(domain=PEDAL_DOMAIN)),
            color=alt.Color(
                "Channel:N",
                scale=alt.Scale(domain=["Throttle", "Brake"], range=[BRAND_GREEN, BRAND_RED]),
                legend=alt.Legend(title=None, orient="top", labelColor="#8A8A8A", labelFont="Titillium Web"),
            ),
        ).properties(height=150)
        st.altair_chart(_dark_chart(chart), width="stretch", theme=None)


def render_tyres(telemetry: TelemetryData) -> None:
    with st.container(border=True, key="tyre_card"):
        st.markdown('<div class="section-label">Tyre temperatures</div>', unsafe_allow_html=True)
        temps = {
            "FL": telemetry.tyre_temp_fl,
            "FR": telemetry.tyre_temp_fr,
            "RL": telemetry.tyre_temp_rl,
            "RR": telemetry.tyre_temp_rr,
        }

        def box(pos: str) -> str:
            color = tyre_color(temps[pos])
            return (
                f'<div class="tyre-box" style="border-color:{color}55;">'
                f'<span class="tyre-pos">{_ICON_TYRE}{pos}</span>'
                f'<span class="tyre-val" style="color:{color};">{temps[pos]:.0f}&deg;C</span>'
                "</div>"
            )

        st.markdown(
            f"""
            <div class="tyre-flat-grid">
                <span class="tyre-flat-label">Front</span>
                {box('FL')}
                {box('FR')}
                <span class="tyre-flat-label">Rear</span>
                {box('RL')}
                {box('RR')}
            </div>
            """,
            unsafe_allow_html=True,
        )


def log_event(message: str) -> None:
    timestamp = time.strftime("%H:%M:%S")
    st.session_state.attack_log.insert(0, f"[{timestamp}] {message}")
    st.session_state.attack_log = st.session_state.attack_log[:10]  # keep last 10


if "speed_history" not in st.session_state:
    st.session_state.speed_history = deque(maxlen=HISTORY_LEN)
    st.session_state.throttle_history = deque(maxlen=HISTORY_LEN)
    st.session_state.brake_history = deque(maxlen=HISTORY_LEN)

if "attack_log" not in st.session_state:
    st.session_state.attack_log = []


@st.fragment(run_every="1s")
def live_dashboard() -> None:
    telemetry = get_latest_telemetry()

    st.session_state.speed_history.append(telemetry.speed)
    st.session_state.throttle_history.append(telemetry.throttle)
    st.session_state.brake_history.append(telemetry.brake)

    render_control_bar(telemetry)

    left_col, center_col, right_col = st.columns([22, 45, 33], gap="medium")
    with left_col:
        render_track_map(telemetry)
        render_kpi_row(telemetry)
    with center_col:
        render_charts(
            st.session_state.speed_history,
            st.session_state.throttle_history,
            st.session_state.brake_history,
        )
    with right_col:
        render_tyres(telemetry)


inject_custom_css()
render_header()
live_dashboard()