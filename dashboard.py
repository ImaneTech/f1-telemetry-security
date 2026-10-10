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
import re
import socket
import time
from collections import deque

import altair as alt
import pandas as pd
import streamlit as st

from config import ASSUMED_TRACK_LENGTH_M, DEFAULT_UDP_HOST, DEFAULT_UDP_PORT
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

TARGET_HOST = DEFAULT_UDP_HOST
TARGET_PORT = DEFAULT_UDP_PORT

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

_TRACK_VIEWBOX_W = 400
_TRACK_VIEWBOX_H = 300

# Angular, technical circuit outline -- an original layout (not a real named
# circuit): a long pit straight (left), a back straight (top), a top-right
# chicane, a right-hand sweeper, a tight infield section, and a bottom
# hairpin. Straights are L segments; corners are quadratic Q curves.
_CIRCUIT_PATH = (
    "M 60,240 L 60,80 Q 60,50 90,50 L 200,50 L 240,80 L 280,50 L 340,50 "
    "Q 370,50 370,80 L 370,150 Q 370,170 350,170 L 300,170 Q 280,170 280,190 "
    "L 280,220 Q 280,240 260,240 L 180,240 L 160,210 L 130,240 Z"
)
_TRACK_SAMPLE_COUNT = 200  # arc-length-uniform samples for the marker lookup


def _md(html: str) -> str:
    """Collapse an HTML/SVG block to a single line before it goes to st.markdown.

    Streamlit renders markdown with a CommonMark parser: a blank (or
    whitespace-only) line terminates a raw-HTML block, after which the rest is
    shown as literal text. Helper functions here return strings padded with
    leading/trailing newlines, so splicing several of them into one f-string
    produces whitespace-only lines *between* the sub-SVGs -- which is exactly
    what made raw <div>/</span> tags appear on screen. Dropping blank lines and
    joining the rest with single spaces (so attributes split across source
    lines don't run together) yields one continuous, valid raw-HTML line.
    """
    return " ".join(
        stripped for line in html.splitlines() if (stripped := line.strip())
    )


def _flatten_circuit(path: str, curve_samples: int = 24) -> list[tuple[float, float]]:
    """Flatten the circuit path (absolute M/L/Q/Z commands) into a dense
    polyline of (x, y) points, sampling each quadratic Q curve so corners
    are represented smoothly for arc-length measurement."""
    tokens = re.findall(r"[MLQZ]|-?\d+\.?\d*", path)
    points: list[tuple[float, float]] = []
    cur = start = (0.0, 0.0)
    i = 0
    while i < len(tokens):
        cmd = tokens[i]
        i += 1
        if cmd == "M":
            cur = (float(tokens[i]), float(tokens[i + 1])); i += 2
            start = cur
            points.append(cur)
        elif cmd == "L":
            cur = (float(tokens[i]), float(tokens[i + 1])); i += 2
            points.append(cur)
        elif cmd == "Q":
            cx, cy = float(tokens[i]), float(tokens[i + 1])
            x, y = float(tokens[i + 2]), float(tokens[i + 3]); i += 4
            for s in range(1, curve_samples + 1):
                t = s / curve_samples
                bx = (1 - t) ** 2 * cur[0] + 2 * (1 - t) * t * cx + t * t * x
                by = (1 - t) ** 2 * cur[1] + 2 * (1 - t) * t * cy + t * t * y
                points.append((bx, by))
            cur = (x, y)
        elif cmd == "Z":
            points.append(start)
            cur = start
    return points


def _build_track_lookup() -> list[tuple[float, float, float]]:
    """Resample the circuit outline into _TRACK_SAMPLE_COUNT points spaced
    evenly by arc length, as (cumulative_fraction, x, y) -- so a lap-distance
    fraction maps to a visually constant speed around the circuit."""
    poly = _flatten_circuit(_CIRCUIT_PATH)
    seg = [
        math.hypot(x1 - x0, y1 - y0)
        for (x0, y0), (x1, y1) in zip(poly, poly[1:])
    ]
    total = sum(seg) or 1.0
    cum = [0.0]
    for s in seg:
        cum.append(cum[-1] + s)

    lookup: list[tuple[float, float, float]] = []
    for k in range(_TRACK_SAMPLE_COUNT):
        target = total * k / _TRACK_SAMPLE_COUNT
        j = 0
        while j < len(seg) and cum[j + 1] < target:
            j += 1
        if j >= len(seg):
            x, y = poly[-1]
        else:
            seg_frac = (target - cum[j]) / seg[j] if seg[j] else 0.0
            x0, y0 = poly[j]
            x1, y1 = poly[j + 1]
            x = x0 + (x1 - x0) * seg_frac
            y = y0 + (y1 - y0) * seg_frac
        lookup.append((k / _TRACK_SAMPLE_COUNT, x, y))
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
    """SVG path 'd' string for the circuit outline -- drawn directly, so its
    Q-curve corners render smoothly while the straights stay sharp."""
    return _CIRCUIT_PATH


def _track_sector_path(frac_lo: float, frac_hi: float) -> str:
    """SVG path 'd' for the arc-length segment of the loop between two lap
    fractions, taken from the precomputed _TRACK_LOOKUP samples."""
    pts = [(x, y) for f, x, y in _TRACK_LOOKUP if frac_lo <= f <= frac_hi]
    if not pts:
        return ""
    tail = " ".join(f"L {x:.1f} {y:.1f}" for x, y in pts[1:])
    return f"M {pts[0][0]:.1f} {pts[0][1]:.1f} {tail}"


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

        /* Responsive full-height layout: adapts to viewport without clipping */
        .main .block-container {
            min-height: 100vh !important;
            overflow-y: auto !important;
            padding-bottom: 1.5rem !important;
            display: flex !important;
            flex-direction: column !important;
        }
        section[data-testid="stMain"] {
            min-height: 100vh;
            overflow-y: auto;
        }
        div[data-testid="stMainBlockContainer"] {
            max-width: 100%;
            min-height: 100vh;
            overflow-y: auto;
            padding: 0.5rem 1.5rem 1.5rem;
            display: flex;
            flex-direction: column;
        }

        /* Tighten the default gap and let the root vertical block stretch. */
        div[data-testid="stVerticalBlock"] {
            gap: 0.5rem;
            flex: 1;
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
        @keyframes scanline {
            0% { transform: translateY(-100%); opacity: 0; }
            10% { opacity: 1; }
            90% { opacity: 1; }
            100% { transform: translateY(800%); opacity: 0; }
        }
        @keyframes throughput {
            0% { width: 0%; }
            100% { width: 100%; }
        }
        @keyframes spinTyre {
            from { transform: rotate(0deg); }
            to { transform: rotate(360deg); }
        }
        @keyframes blink {
            0%, 100% { opacity: 1; }
            50% { opacity: 0; }
        }
        @keyframes radarSweep {
            from { transform: rotate(0deg); }
            to { transform: rotate(360deg); }
        }
        @keyframes borderRotate {
            0% { background-position: 0% 50%; }
            50% { background-position: 100% 50%; }
            100% { background-position: 0% 50%; }
        }
        @keyframes titleFlicker {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.85; }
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
            animation: titleFlicker 4s ease-in-out infinite;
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
        .header-chip {
            background: #14141F;
            border: 1px solid rgba(255, 255, 255, 0.12);
            border-radius: 4px;
            padding: 3px 8px;
            font-family: 'Rajdhani', sans-serif;
            font-size: 0.72rem;
            font-weight: 700;
            letter-spacing: 1.2px;
            color: #8A8A8A;
        }
        .header-chip.hmac-chip {
            border-color: rgba(0, 212, 106, 0.35);
            color: #00D46A;
            background: rgba(0, 212, 106, 0.08);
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
            position: relative;
            background: linear-gradient(160deg, #1C1C1C 0%, #141414 100%);
            border: 1px solid #2A2A2A;
            border-radius: 10px;
            padding: 18px 16px;
            min-height: 80px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.2);
            transition: transform 0.2s ease, box-shadow 0.2s ease, border-color 0.2s ease;
            animation: fadeIn 0.6s ease-out;
        }
        /* Animated gradient border ring (moving highlight, not a full rotation
           -- avoids the corner-poke a rotating conic square would cause). */
        .stat-card::before {
            content: "";
            position: absolute;
            inset: -1px;
            border-radius: 11px;
            z-index: -1;
            background: linear-gradient(90deg, #E10600, #1C1C1C, #E10600);
            background-size: 300% 300%;
            animation: borderRotate 3s ease infinite;
            pointer-events: none;
        }
        .stat-card.drs-active::before {
            background: linear-gradient(90deg, #00D46A, #0F1E15, #00D46A);
            background-size: 300% 300%;
        }
        .stat-card:hover {
            transform: translateY(-2px);
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.3);
            border-color: #444;
        }
        .speed-bar-track {
            margin-top: 6px;
            height: 3px;
            background: #1C1C1C;
            border-radius: 2px;
            overflow: hidden;
        }
        .speed-bar-fill {
            height: 100%;
            background: linear-gradient(to right, #E10600, #FF6B35);
            border-radius: 2px;
            transition: width 0.8s ease;
        }
        .rpm-gauge { display: block; margin-top: 4px; }

        /* Uniform KPI cards: identical fixed size regardless of content so the
           Speed / RPM / Gear / DRS cards line up in Row 1. */
        .stat-card {
            min-height: 110px !important;
            max-height: 110px !important;
            height: 110px !important;
            display: flex !important;
            flex-direction: column !important;
            justify-content: center !important;
            padding: 14px 16px !important;
            box-sizing: border-box !important;
        }
        .stat-value {
            font-size: 1.9rem !important;
            line-height: 1.1 !important;
        }
        .stat-label {
            font-size: 0.7rem !important;
            margin-bottom: 4px !important;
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
            font-size: 2rem;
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
            padding: 16px 18px !important;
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
        .track-map-svg { display: block; width: 100%; height: 130px; margin: 2px auto 0; }
        .track-marker-glow { animation: livePulse 1.4s ease-in-out infinite; transform-box: fill-box; transform-origin: center; }
        @keyframes lapResetPulse {
            0% { transform: scale(1); }
            50% { transform: scale(1.3); }
            100% { transform: scale(1); }
        }
        .lap-reset-pulse {
            animation: lapResetPulse 0.9s ease-in-out;
            transform-box: fill-box;
            transform-origin: center;
        }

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
            padding: 14px 10px;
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
            font-size: 1.3rem;
            font-weight: 700;
            animation: valueSnap 0.5s ease-out;
        }
        /* SVG circular tyre displays */
        .tyre-svg-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 6px;
            justify-items: center;
        }
        .tyre-svg-grid .tyre-flat-label { grid-column: 1 / -1; }
        .tyre-svg { display: block; width: 150px; height: 150px; max-width: 150px; }

        /* Terminal-style attack event log */
        .term-log {
            position: relative;
            background: #050508;
            border: 1px solid #1C1C2E;
            border-radius: 6px;
            padding: 12px;
            margin-top: 8px;
            font-family: 'Courier New', monospace;
            font-size: 12px;
            line-height: 1.5;
            color: #9AA0B5;
            max-height: 120px;
            overflow-y: auto;
        }
        .term-log .scan {
            position: absolute;
            top: 0; left: 0;
            width: 100%; height: 100%;
            background: repeating-linear-gradient(0deg, transparent, transparent 2px,
                rgba(0, 212, 106, 0.015) 2px, rgba(0, 212, 106, 0.015) 4px);
            pointer-events: none;
            z-index: 1;
        }
        .term-log .line { position: relative; z-index: 2; white-space: nowrap; }
        .term-log .pfx-field { color: #FF8C00; }
        .term-log .pfx-replay { color: #FFD700; }
        .term-log .pfx-inject { color: #E10600; }
        .term-log .pfx-hmac { color: #00D46A; }
        .term-log .ts { color: #566080; }
        .term-log .cursor {
            position: relative;
            z-index: 2;
            color: #00D46A;
            animation: blink 1s step-end infinite;
        }
        @keyframes typing { from { width: 0; } to { width: 100%; } }
        .term-log .line.newest {
            display: inline-block;
            overflow: hidden;
            white-space: nowrap;
            max-width: 100%;
            animation: typing 0.3s steps(40, end);
        }

        /* Sequential entrance stagger for the main content (first paint only) */
        .entrance div[data-testid="stHorizontalBlock"] > div:nth-child(1) {
            animation: fadeInDown 0.5s ease-out both;
            animation-delay: 0.05s;
        }
        .entrance div[data-testid="stHorizontalBlock"] > div:nth-child(2) {
            animation: fadeInDown 0.5s ease-out both;
            animation-delay: 0.2s;
        }
        .entrance div[data-testid="stHorizontalBlock"] > div:nth-child(3) {
            animation: fadeInDown 0.5s ease-out both;
            animation-delay: 0.35s;
        }

        /* Attack Action Buttons in Control Bar */
        .st-key-btn_replay button {
            border: 1px solid rgba(255, 179, 0, 0.45) !important;
            background: linear-gradient(180deg, #1C1914 0%, #12100C 100%) !important;
            color: #FFD54F !important;
            font-family: 'Rajdhani', sans-serif !important;
            font-weight: 700 !important;
            letter-spacing: 0.8px !important;
            transition: all 0.2s ease !important;
        }
        .st-key-btn_replay button:hover {
            border-color: #FFB300 !important;
            box-shadow: 0 0 14px rgba(255, 179, 0, 0.4) !important;
            color: #FFF !important;
            transform: translateY(-1px) !important;
        }

        .st-key-btn_drs button {
            border: 1px solid rgba(0, 230, 118, 0.45) !important;
            background: linear-gradient(180deg, #101C14 0%, #0A120D 100%) !important;
            color: #00E676 !important;
            font-family: 'Rajdhani', sans-serif !important;
            font-weight: 700 !important;
            letter-spacing: 0.8px !important;
            transition: all 0.2s ease !important;
        }
        .st-key-btn_drs button:hover {
            border-color: #00E676 !important;
            box-shadow: 0 0 14px rgba(0, 230, 118, 0.4) !important;
            color: #FFF !important;
            transform: translateY(-1px) !important;
        }

        .st-key-btn_inject button {
            border: 1px solid rgba(225, 6, 0, 0.55) !important;
            background: linear-gradient(180deg, #220F0F 0%, #140808 100%) !important;
            color: #FF5252 !important;
            font-family: 'Rajdhani', sans-serif !important;
            font-weight: 700 !important;
            letter-spacing: 0.8px !important;
            transition: all 0.2s ease !important;
        }
        .st-key-btn_inject button:hover {
            border-color: #E10600 !important;
            box-shadow: 0 0 14px rgba(225, 6, 0, 0.55) !important;
            color: #FFF !important;
            transform: translateY(-1px) !important;
        }

        /* Attack Terminal Modal Backdrop */
        .terminal-backdrop {
            position: fixed !important;
            top: 0 !important;
            left: 0 !important;
            width: 100vw !important;
            height: 100vh !important;
            background: rgba(0, 0, 0, 0.78) !important;
            backdrop-filter: blur(6px) !important;
            -webkit-backdrop-filter: blur(6px) !important;
            z-index: 9998 !important;
            animation: fadeIn 0.2s ease-out !important;
        }

        /* Attack Terminal Centered Modal Window */
        .st-key-terminal_modal_box {
            position: fixed !important;
            top: 50% !important;
            left: 50% !important;
            transform: translate(-50%, -50%) !important;
            width: 630px !important;
            max-width: 92vw !important;
            background: #07070B !important;
            border: 1px solid #E10600 !important;
            border-radius: 12px !important;
            box-shadow: 0 0 50px rgba(225, 6, 0, 0.4), 0 25px 60px rgba(0, 0, 0, 0.9) !important;
            z-index: 9999 !important;
            overflow: hidden !important;
            padding: 0 !important;
            animation: fadeInDown 0.25s cubic-bezier(0.16, 1, 0.3, 1) !important;
        }

        .st-key-terminal_modal_box [data-testid="stVerticalBlock"] {
            gap: 0 !important;
            padding: 0 !important;
        }

        .terminal-modal-header {
            background: linear-gradient(90deg, #18182A 0%, #0E0E18 100%);
            border-bottom: 1px solid rgba(225, 6, 0, 0.6);
            padding: 12px 18px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }

        .terminal-modal-body {
            padding: 16px 18px;
            max-height: 220px;
            min-height: 120px;
            overflow-y: auto;
            background: #040407;
            position: relative;
            font-family: 'Courier New', monospace;
            font-size: 12px;
            line-height: 1.6;
        }

        .term-scan {
            position: absolute;
            top: 0; left: 0;
            width: 100%; height: 100%;
            background: repeating-linear-gradient(0deg, transparent, transparent 2px,
                rgba(0, 212, 106, 0.015) 2px, rgba(0, 212, 106, 0.015) 4px);
            pointer-events: none;
            z-index: 1;
        }

        .st-key-terminal_modal_box [data-testid="stHorizontalBlock"] {
            background: #0A0A12 !important;
            border-top: 1px solid rgba(255, 255, 255, 0.08) !important;
            padding: 10px 16px !important;
            align-items: center !important;
        }

        /* Close Button inside Modal Footer */
        .st-key-close_terminal_btn button {
            background: linear-gradient(135deg, #E10600 0%, #B80500 100%) !important;
            color: #FFFFFF !important;
            font-family: 'Rajdhani', sans-serif !important;
            font-size: 13px !important;
            font-weight: 700 !important;
            letter-spacing: 1px !important;
            text-transform: uppercase !important;
            border: 1px solid rgba(255, 255, 255, 0.15) !important;
            border-radius: 5px !important;
            padding: 6px 16px !important;
            cursor: pointer !important;
            transition: all 0.2s ease !important;
            box-shadow: 0 2px 10px rgba(225, 6, 0, 0.4) !important;
        }
        .st-key-close_terminal_btn button:hover {
            background: #FF2211 !important;
            box-shadow: 0 4px 16px rgba(225, 6, 0, 0.7) !important;
            transform: translateY(-1px) !important;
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
                <div style="display:flex;align-items:center;gap:10px;">
                    <span class="header-chip">PORT 20777</span>
                    <span class="header-chip hmac-chip">HMAC-SHA256</span>
                    <div class="live-indicator"><span class="live-dot"></span>LIVE</div>
                </div>
            </div>
            <p>Real-time UDP telemetry pipeline &middot; 3 live spoofing exploits &middot; cryptographic integrity mitigation</p>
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


# SVG tyre display colour bands (blue -> green -> orange -> red), plus a
# darker companion shade used to tint the tyre's inner zone for depth.
_TYRE_SVG_DARK = {
    "#4488FF": "#12305E",
    "#00D46A": "#064A2A",
    "#FF8C00": "#5E3300",
    "#E10600": "#4A0200",
}


def tyre_svg_color(temp_c: float) -> str:
    if temp_c < 70:
        return "#4488FF"  # cold
    if temp_c < 95:
        return "#00D46A"  # optimal
    if temp_c < 110:
        return "#FF8C00"  # hot
    return "#E10600"  # overheating


def render_tyre_svg(tyre_id: str, label: str, temp_c: float) -> str:
    """One circular, temperature-coloured SVG tyre (viewed from above) with a
    3D radial highlight and a slowly rotating tread marker."""
    color = tyre_svg_color(temp_c)
    color_dark = _TYRE_SVG_DARK[color]
    return f"""
    <svg class="tyre-svg" viewBox="0 0 120 120">
      <defs>
        <radialGradient id="highlight_{tyre_id}" cx="35%" cy="35%">
          <stop offset="0%" stop-color="white" stop-opacity="0.12"/>
          <stop offset="100%" stop-color="black" stop-opacity="0"/>
        </radialGradient>
      </defs>
      <circle cx="60" cy="60" r="55" fill="#1A1A2A" stroke="#333" stroke-width="2"/>
      <circle cx="60" cy="60" r="45" fill="none" stroke="{color}" stroke-width="12" opacity="0.8"/>
      <circle cx="60" cy="60" r="28" fill="{color_dark}" opacity="0.3"/>
      <circle cx="60" cy="60" r="55" fill="url(#highlight_{tyre_id})"/>
      <text x="60" y="56" text-anchor="middle" fill="#E8E8F0"
            font-family="Orbitron" font-size="16" font-weight="bold">{temp_c:.0f}&deg;C</text>
      <text x="60" y="74" text-anchor="middle" fill="#8890AA"
            font-family="Rajdhani" font-size="11">{label}</text>
    </svg>
    """


def rpm_gauge_svg(rpm: int, max_rpm: int = 15000) -> str:
    """Small semicircular arc gauge filled proportionally to rpm/max_rpm,
    turning red above 12000 rpm."""
    frac = max(0.0, min(1.0, rpm / max_rpm))
    # Semicircle path from left to right, radius 50, centre (60, 52).
    circumference = math.pi * 50  # length of the semicircle arc
    dash = circumference * frac
    color = BRAND_RED if rpm > 12000 else BRAND_GREEN
    return f"""
    <svg class="rpm-gauge" viewBox="0 0 120 58" width="100%" height="30">
      <path d="M 10 52 A 50 50 0 0 1 110 52" fill="none" stroke="#1C1C1C" stroke-width="6"
            stroke-linecap="round"/>
      <path d="M 10 52 A 50 50 0 0 1 110 52" fill="none" stroke="{color}" stroke-width="6"
            stroke-linecap="round" stroke-dasharray="{dash:.1f} {circumference:.1f}"/>
    </svg>
    """


def rpm_rev_lights_svg(rpm: int, max_rpm: int = 15000) -> str:
    """Formula 1 steering wheel style 15-LED shift lights bar (5 Green, 5 Red, 5 Purple)."""
    frac = max(0.0, min(1.0, (rpm - 3500) / (max_rpm - 3500)))
    active = int(round(frac * 15))
    leds = []
    for i in range(15):
        if i < 5:
            col = "#00D46A"  # green zone
        elif i < 10:
            col = "#FF3322"  # red zone
        else:
            col = "#9945FF"  # purple shift line
        on = i < active
        op = "1.0" if on else "0.15"
        glow = f'filter="drop-shadow(0 0 3px {col})"' if on else ''
        x = 4.5 + i * 7.4
        leds.append(f'<rect x="{x:.1f}" y="2" width="5.5" height="11" rx="1.5" fill="{col}" opacity="{op}" {glow}/>')
    led_svg = "".join(leds)
    return f"""
    <svg class="rpm-gauge" viewBox="0 0 118 15" width="100%" height="15" style="margin-top:6px;display:block;">
      {led_svg}
    </svg>
    """


def _attack_log_prefix(message: str) -> tuple[str, str]:
    """Map an attack-log message to a (css_class, label) prefix badge."""
    low = message.lower()
    if "hmac" in low or "reject" in low:
        return "pfx-hmac", "[HMAC REJECT]"
    if "replay" in low:
        return "pfx-replay", "[REPLAY]"
    if "injection" in low:
        return "pfx-inject", "[INJECTION]"
    if "field" in low or "drs" in low:
        return "pfx-field", "[FIELD MOD]"
    return "pfx-field", "[EVENT]"


def _render_attack_log_html(entries: list[str], newest: bool = False) -> str:
    """Render the attack log as terminal-style HTML with colour-coded prefixes,
    a scanline overlay, and a blinking cursor on the most recent line."""
    lines = []
    for i, entry in enumerate(entries):
        # Entries look like "[HH:MM:SS] message".
        ts, _, rest = entry.partition("] ")
        ts = ts.lstrip("[")
        css_class, label = _attack_log_prefix(rest)
        newest_cls = " newest" if (i == 0 and newest) else ""
        lines.append(
            f'<div class="line{newest_cls}"><span class="ts">{ts}</span> '
            f'<span class="{css_class}">{label}</span> {rest}</div>'
        )
    body = "".join(lines)
    return (
        '<div class="term-log"><div class="scan"></div>'
        f'{body}<span class="cursor">_</span></div>'
    )


# Prefix badge colour per attack type, for the floating terminal popup.
_TERMINAL_PREFIX_COLOR = {
    "pfx-replay": "#FFD700",
    "pfx-field": "#FF8C00",
    "pfx-inject": "#E10600",
    "pfx-hmac": "#00D46A",
}


def render_attack_terminal() -> None:
    """Floating modal 'Attack Terminal' overlay with embedded close button inside."""
    entries = st.session_state.attack_log[:8]
    log_lines = ""
    for entry in entries:
        ts, _, message = entry.partition("] ")
        ts = ts.lstrip("[")
        css_class, label = _attack_log_prefix(message)
        color = _TERMINAL_PREFIX_COLOR.get(css_class, "#FF8C00")
        log_lines += (
            '<div style="margin-bottom:6px;font-size:12px;line-height:1.5;">'
            f'<span style="color:#555577;">{ts}</span>'
            f'<span style="color:{color};font-weight:bold;"> {label}</span>'
            f'<span style="color:#C8D0E5;"> {message}</span>'
            "</div>"
        )

    # 1. Full-screen dark blurred backdrop
    st.markdown('<div class="terminal-backdrop"></div>', unsafe_allow_html=True)

    # 2. Centered modal dialog card containing header, logs, and footer with close button
    with st.container(key="terminal_modal_box"):
        st.markdown(
            _md(
                f"""
                <div class="terminal-modal-header">
                    <div style="display:flex;align-items:center;gap:10px;">
                        <div class="live-dot" style="background:#E10600;box-shadow:0 0 10px #E10600;"></div>
                        <span style="font-family:'Orbitron',sans-serif;font-size:12px;font-weight:900;letter-spacing:2px;color:#F5F5F5;">
                            ATTACK EVENT MONITOR
                        </span>
                    </div>
                    <span style="font-family:'Titillium Web',sans-serif;font-size:11px;color:#8A8A8A;letter-spacing:1px;">
                        Target: <span style="color:#E10600;font-weight:700;">UDP 20777</span> (secure_parser.py)
                    </span>
                </div>
                <div class="terminal-modal-body">
                    <div class="term-scan"></div>
                    {log_lines}
                    <span class="cursor" style="color:#00D46A;font-weight:bold;animation:blink 1s step-end infinite;">_</span>
                </div>
                """
            ),
            unsafe_allow_html=True,
        )

        f_col1, f_col2 = st.columns([3, 1], gap="small", vertical_alignment="center")
        with f_col1:
            st.markdown(
                '<div style="font-family:\'Titillium Web\',sans-serif;font-size:11px;color:#7A8299;'
                'display:flex;align-items:center;gap:6px;padding-left:14px;">'
                '<span style="color:#00D46A;font-size:10px;">●</span> Active mitigation: HMAC-SHA256 signature enforcement'
                '</div>',
                unsafe_allow_html=True,
            )
        with f_col2:
            if st.button("✕  Close", key="close_terminal_btn", use_container_width=True):
                st.session_state.show_terminal = False
                st.rerun()


def render_control_bar(telemetry: TelemetryData) -> None:
    """Session info and the three spoofer.py attack triggers merged into one
    compact bar -- both were thin, low-content strips that didn't earn a
    full-width row each."""
    track_name = telemetry.track_name or "Autodromo Nazionale Monza"
    with st.container(border=True, key="control_bar_card"):
        info_col, attack_col = st.columns([2, 3], gap="medium")

        with info_col:
            st.markdown(
                f"""
                <div class="control-bar-info">
                    <div class="item"><span class="label">Circuit</span><span class="value">{track_name}</span></div>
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
                if st.button("↺  Replay attack", key="btn_replay", width="stretch"):
                    captured = [
                        build_full_packet(t=3.0, frame_id=9000),
                        build_full_packet(t=3.3, frame_id=9001),
                        build_full_packet(t=3.6, frame_id=9002),
                    ]
                    replay_attack(captured, TARGET_HOST, TARGET_PORT)
                    log_event("Replay attack: resent 3 stale packets")
                    st.session_state.show_terminal = True

            with btn2:
                if st.button("⚡  Spoof DRS open", key="btn_drs", width="stretch"):
                    base_packet = build_full_packet(t=0.0, frame_id=9100)
                    spoofed = field_modification_attack(base_packet, "drs", True)
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sock.sendto(spoofed, (TARGET_HOST, TARGET_PORT))
                    log_event("Field modification: forced DRS OPEN via single-byte tamper")
                    st.session_state.show_terminal = True

            with btn3:
                if st.button("⚠  Full injection", key="btn_inject", width="stretch"):
                    fake_data = TelemetryData(
                        speed=349.0, rpm=15000, gear=8, drs_status="OPEN",
                        throttle=100.0, brake=0.0,
                        tyre_temp_fl=140.0, tyre_temp_fr=140.0,
                        tyre_temp_rl=140.0, tyre_temp_rr=140.0,
                    )
                    full_injection_attack(TARGET_HOST, TARGET_PORT, fake_data)
                    log_event("Full injection: sent fully synthetic packet (349 km/h, DRS open, 140C tyres)")
                    st.session_state.show_terminal = True


def render_kpi_card(telemetry: TelemetryData, kind: str) -> None:
    """Render a single KPI stat card (speed / rpm / gear / drs). Same markup,
    classes, icons, speed bar and RPM arc as before -- just one card at a time
    so each can live in its own column of the Row 1 layout."""
    if kind == "speed":
        speed_pct = min(100, (telemetry.speed / 380) * 100)
        html = (
            '<div class="stat-card">'
            f'<div class="stat-head"><span class="stat-icon">{_ICON_SPEED}</span>'
            '<span class="stat-label">Speed</span></div>'
            f'<div class="stat-value">{telemetry.speed:.0f}<span class="stat-unit">km/h</span></div>'
            f'<div class="speed-bar-track"><div class="speed-bar-fill" style="width:{speed_pct:.1f}%;"></div></div>'
            "</div>"
        )
    elif kind == "rpm":
        html = (
            '<div class="stat-card">'
            f'<div class="stat-head"><span class="stat-icon">{_ICON_RPM}</span>'
            '<span class="stat-label">RPM</span></div>'
            f'<div class="stat-value">{telemetry.rpm:,}</div>'
            f"{rpm_rev_lights_svg(telemetry.rpm)}"
            "</div>"
        )
    elif kind == "gear":
        gear_display = "N" if telemetry.gear == 0 else str(telemetry.gear)
        html = (
            '<div class="stat-card">'
            f'<div class="stat-head"><span class="stat-icon">{_ICON_GEAR}</span>'
            '<span class="stat-label">Gear</span></div>'
            f'<div class="stat-value">{gear_display}</div>'
            "</div>"
        )
    else:  # drs
        drs_state = telemetry.drs_status.lower()
        drs_active = "drs-active" if telemetry.drs_status == "OPEN" else ""
        html = (
            f'<div class="stat-card drs-card {drs_state} {drs_active}">'
            f'<div class="stat-head"><span class="stat-icon">{_ICON_DRS}</span>'
            '<span class="stat-label">DRS</span></div>'
            f'<div class="stat-value">{telemetry.drs_status}</div>'
            "</div>"
        )

    st.markdown(_md(html), unsafe_allow_html=True)


def render_track_map(telemetry: TelemetryData) -> None:
    """Abstract, original circuit outline with a live position marker,
    driven by lap_distance / ASSUMED_TRACK_LENGTH_M (see parser.py /
    mock_data.py for how lap_distance is populated)."""
    with st.container(border=True, key="track_map_card"):
        st.markdown('<div class="section-label">Track Position</div>', unsafe_allow_html=True)

        fraction = (telemetry.lap_distance / ASSUMED_TRACK_LENGTH_M) % 1.0
        marker_x, marker_y = _track_marker_position(fraction)
        marker_color = DRS_GREEN if telemetry.drs_status == "OPEN" else BRAND_RED
        track_path = _track_outline_path()

        # Motion trail: last few positions, oldest -> newest (excludes current).
        history = st.session_state.position_history
        trail_svg = ""
        n = len(history)
        for i, past_frac in enumerate(history):
            gx, gy = _track_marker_position(past_frac)
            # Older = smaller and more transparent.
            depth = (i + 1) / (n + 1)  # 0 (oldest) .. ->1 (newest)
            r = 2 + depth * 4  # 2px -> ~6px
            op = 0.05 + depth * 0.45  # 0.05 -> ~0.5
            trail_svg += (
                f'<circle cx="{gx:.1f}" cy="{gy:.1f}" r="{r:.1f}" '
                f'fill="{BRAND_RED}" opacity="{op:.2f}"/>'
            )

        # Pulse the marker for one tick when a new lap is detected.
        pulse_class = "track-marker-glow"
        if telemetry.lap_number != st.session_state.get("last_lap_number"):
            pulse_class = "track-marker-glow lap-reset-pulse"
        st.session_state.last_lap_number = telemetry.lap_number

        # Sector colour zones (arc-length thirds): white / yellow / purple.
        sector1 = _track_sector_path(0.0, 1 / 3)
        sector2 = _track_sector_path(1 / 3, 2 / 3)
        sector3 = _track_sector_path(2 / 3, 1.0)

        st.markdown(
            f"""
            <svg class="track-map-svg" viewBox="0 0 {_TRACK_VIEWBOX_W} {_TRACK_VIEWBOX_H}"
                 width="100%" fill="none">
                <path d="{track_path}" stroke="#333" stroke-width="11"
                      stroke-linejoin="round" stroke-linecap="round"/>
                <path d="{sector1}" stroke="#F5F5F5" stroke-width="2.5" opacity="0.7"
                      stroke-linejoin="round" stroke-linecap="round"/>
                <path d="{sector2}" stroke="#FFD700" stroke-width="2.5" opacity="0.7"
                      stroke-linejoin="round" stroke-linecap="round"/>
                <path d="{sector3}" stroke="#9D4EDD" stroke-width="2.5" opacity="0.7"
                      stroke-linejoin="round" stroke-linecap="round"/>
                <path d="{track_path}" stroke="#161616" stroke-width="4"
                      stroke-dasharray="2 9" stroke-linejoin="round" stroke-linecap="round"/>
                {trail_svg}
                <circle class="{pulse_class}" cx="{marker_x:.1f}" cy="{marker_y:.1f}"
                        r="15" fill="{marker_color}" opacity="0.28"/>
                <circle cx="{marker_x:.1f}" cy="{marker_y:.1f}" r="8" fill="{marker_color}"
                        stroke="#0A0A0A" stroke-width="1.5"/>
            </svg>
            """,
            unsafe_allow_html=True,
        )

        sector_num = 1 if fraction < 0.333 else (2 if fraction < 0.666 else 3)
        lap_pct = int(fraction * 100)
        st.markdown(
            f"""
            <div style="display:flex;justify-content:space-between;margin-top:4px;padding:0 4px;font-family:'Rajdhani',sans-serif;font-size:0.75rem;color:#8A8A8A;letter-spacing:1px;">
                <span>LAP DIST: <b style="color:#F5F5F5;">{telemetry.lap_distance:,.0f} m</b></span>
                <span>SECTOR <b style="color:#FFD700;">{sector_num}</b> ({lap_pct}%)</span>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Record this position so the next tick can draw it as part of the trail.
        st.session_state.position_history.append(fraction)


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


def render_speed_chart(speed_hist: deque[float]) -> None:
    """Speed history area+line chart -- one Row 2 column."""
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
        chart = _dark_chart((area + line).properties(height=340))
        st.altair_chart(chart, width="stretch", theme=None)


def render_throttle_chart(
    throttle_hist: deque[float], brake_hist: deque[float]
) -> None:
    """Throttle/brake history line chart -- one Row 2 column."""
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
        ).properties(height=340)
        st.altair_chart(_dark_chart(chart), width="stretch", theme=None)


def render_tyres(telemetry: TelemetryData) -> None:
    with st.container(border=True, key="tyre_card"):
        st.markdown(
            '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">'
            '<span class="section-label" style="margin-bottom:0;">Tyre temperatures</span>'
            '<span style="font-family:\'Rajdhani\',sans-serif;font-size:0.72rem;color:#8A8A8A;letter-spacing:1px;">'
            'WINDOW: <b style="color:#00D46A;">80&ndash;100&deg;C</b>'
            '</span>'
            '</div>',
            unsafe_allow_html=True,
        )
        temps = {
            "FL": telemetry.tyre_temp_fl,
            "FR": telemetry.tyre_temp_fr,
            "RL": telemetry.tyre_temp_rl,
            "RR": telemetry.tyre_temp_rr,
        }

        st.markdown(
            _md(
                f"""
                <div class="tyre-svg-grid">
                <span class="tyre-flat-label">Front Axle</span>
                {render_tyre_svg('fl', 'FL', temps['FL'])}
                {render_tyre_svg('fr', 'FR', temps['FR'])}
                <span class="tyre-flat-label">Rear Axle</span>
                {render_tyre_svg('rl', 'RL', temps['RL'])}
                {render_tyre_svg('rr', 'RR', temps['RR'])}
                </div>
                """
            ),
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

if "position_history" not in st.session_state:
    st.session_state.position_history = deque(maxlen=5)

if "show_terminal" not in st.session_state:
    st.session_state.show_terminal = False


@st.fragment(run_every="1s")
def live_dashboard() -> None:
    telemetry = get_latest_telemetry()

    st.session_state.speed_history.append(telemetry.speed)
    st.session_state.throttle_history.append(telemetry.throttle)
    st.session_state.brake_history.append(telemetry.brake)

    render_control_bar(telemetry)

    # Row 1: track map + the four KPI cards on one horizontal line.
    r1 = st.columns([2, 1, 1, 1, 1], gap="medium")
    with r1[0]:
        render_track_map(telemetry)
    with r1[1]:
        render_kpi_card(telemetry, "speed")
    with r1[2]:
        render_kpi_card(telemetry, "rpm")
    with r1[3]:
        render_kpi_card(telemetry, "gear")
    with r1[4]:
        render_kpi_card(telemetry, "drs")

    # Row 2: speed chart | throttle-brake chart | tyres, three equal columns.
    r2 = st.columns([1, 1, 1], gap="medium")
    with r2[0]:
        render_speed_chart(st.session_state.speed_history)
    with r2[1]:
        render_throttle_chart(
            st.session_state.throttle_history,
            st.session_state.brake_history,
        )
    with r2[2]:
        render_tyres(telemetry)

    if st.session_state.show_terminal:
        render_attack_terminal()


inject_custom_css()
render_header()
live_dashboard()