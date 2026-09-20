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

import socket
import time
from collections import deque

import altair as alt
import pandas as pd
import streamlit as st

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
<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor"
     stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
  <path d="M4 18a8 8 0 1 1 16 0"/>
  <path d="M12 18l4-6"/>
  <circle cx="12" cy="18" r="1.3" fill="currentColor" stroke="none"/>
</svg>
"""

_ICON_RPM = """
<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor"
     stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
  <path d="M3 12h4l2 7 4-14 2 7h6"/>
</svg>
"""

_ICON_GEAR = """
<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor"
     stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
  <circle cx="12" cy="12" r="3"/>
  <path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/>
</svg>
"""

_ICON_DRS = """
<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor"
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

_ICON_CAR = """
<svg viewBox="0 0 48 200" width="34" fill="none" stroke="currentColor" stroke-width="2.5">
  <path d="M24 4 C14 4 8 16 8 32 L8 168 C8 184 14 196 24 196 C34 196 40 184 40 168 L40 32 C40 16 34 4 24 4 Z"/>
  <rect x="13" y="30" width="22" height="20" rx="4"/>
  <rect x="13" y="150" width="22" height="20" rx="4"/>
  <line x1="24" y1="54" x2="24" y2="146" stroke-dasharray="3 6"/>
</svg>
"""

_CIRCUIT_OUTLINE = """
<svg viewBox="0 0 400 130" preserveAspectRatio="none" width="100%" height="100%"
     fill="none" stroke="currentColor" stroke-width="3">
  <path d="M8 100 C 55 25, 110 20, 150 55 S 235 115, 280 70 S 360 15, 392 45"/>
</svg>
"""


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
            padding: 1.5rem 2.5rem 2rem;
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
            padding: 20px 26px;
            margin-bottom: 26px;
            box-shadow: 0 10px 26px -8px rgba(225, 6, 0, 0.45), 0 4px 20px rgba(0, 0, 0, 0.5);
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
            font-size: 1.55rem;
            letter-spacing: 2.5px;
            color: #F5F5F5;
            margin: 0;
        }
        .f1-header h1 span { color: #E10600; }
        .f1-header p {
            position: relative;
            font-family: 'Titillium Web', sans-serif;
            color: #8A8A8A;
            margin: 6px 0 0 0;
            letter-spacing: 1px;
            font-size: 0.85rem;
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

        /* Session info strip */
        .session-strip {
            position: relative;
            overflow: hidden;
            display: flex;
            flex-wrap: wrap;
            gap: 30px;
            background: linear-gradient(160deg, #1C1C1C 0%, #141414 100%);
            border: 1px solid #333;
            border-radius: 10px;
            padding: 16px 22px;
            margin-bottom: 26px;
            box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
            animation: fadeIn 0.8s ease-out;
        }
        .session-strip .circuit-bg {
            position: absolute;
            right: -10px;
            top: 50%;
            transform: translateY(-50%);
            width: 260px;
            height: 90px;
            color: #F5F5F5;
            opacity: 0.06;
            pointer-events: none;
        }
        .session-strip .item { position: relative; display: flex; flex-direction: column; }
        .session-strip .label {
            font-family: 'Titillium Web', sans-serif;
            font-size: 0.68rem;
            color: #8A8A8A;
            text-transform: uppercase;
            letter-spacing: 2px;
        }
        .session-strip .value {
            font-family: 'Rajdhani', sans-serif;
            font-size: 1.15rem;
            font-weight: 700;
            color: #F5F5F5;
            animation: valueSnap 0.5s ease-out;
        }
        .session-strip .value.accent { color: #E10600; }

        /* KPI stat cards */
        .kpi-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 20px;
            margin-bottom: 26px;
        }
        @media (max-width: 900px) {
            .kpi-grid { grid-template-columns: repeat(2, 1fr); }
        }
        .stat-card {
            background: linear-gradient(160deg, #1C1C1C 0%, #141414 100%);
            border: 1px solid #333;
            border-radius: 12px;
            padding: 24px 22px;
            box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
            transition: transform 0.2s ease, box-shadow 0.2s ease, border-color 0.2s ease;
            animation: fadeIn 0.6s ease-out;
        }
        .stat-card:hover {
            transform: translateY(-4px) scale(1.015);
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.55);
            border-color: #4A4A4A;
        }
        .stat-head {
            display: flex;
            align-items: center;
            gap: 8px;
            margin-bottom: 12px;
        }
        .stat-icon { color: #E10600; display: flex; }
        .stat-label {
            font-family: 'Titillium Web', sans-serif;
            font-size: 0.72rem;
            font-weight: 600;
            color: #8A8A8A;
            text-transform: uppercase;
            letter-spacing: 2px;
            flex-grow: 1;
        }
        .stat-value {
            font-family: 'Orbitron', sans-serif;
            font-weight: 900;
            font-size: 2.1rem;
            color: #F5F5F5;
            letter-spacing: 1px;
            animation: valueSnap 0.5s ease-out;
        }
        .stat-unit {
            font-family: 'Titillium Web', sans-serif;
            font-weight: 400;
            font-size: 1rem;
            color: #8A8A8A;
            margin-left: 4px;
        }

        /* DRS card states -- the card's own border/glow is the state indicator */
        .drs-card.closed { border-color: #333; }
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
            border: 1px solid #333 !important;
            border-radius: 12px !important;
            padding: 22px !important;
            box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
            transition: transform 0.2s ease, box-shadow 0.2s ease;
        }
        .st-key-speed_chart_card:hover,
        .st-key-throttle_chart_card:hover {
            transform: translateY(-3px);
            box-shadow: 0 10px 28px rgba(0, 0, 0, 0.5);
        }
        .st-key-speed_chart_card [data-testid="stElementToolbar"],
        .st-key-throttle_chart_card [data-testid="stElementToolbar"],
        .vega-embed .vega-actions,
        .vega-embed summary {
            display: none !important;
        }
        .section-label {
            font-family: 'Titillium Web', sans-serif;
            font-size: 0.78rem;
            font-weight: 700;
            letter-spacing: 2px;
            text-transform: uppercase;
            color: #8A8A8A;
            margin-bottom: 10px;
        }

        /* Tyre section */
        .st-key-tyre_card {
            background: linear-gradient(160deg, #1C1C1C 0%, #141414 100%) !important;
            border: 1px solid #333 !important;
            border-radius: 12px !important;
            padding: 22px !important;
            box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
        }
        .tyre-orient-label {
            grid-column: 1 / -1;
            position: relative;
            z-index: 2;
            text-align: center;
            font-family: 'Titillium Web', sans-serif;
            font-size: 0.65rem;
            font-weight: 700;
            letter-spacing: 2.5px;
            color: #666;
            margin: 2px 0;
        }
        .tyre-orient-label.front { grid-row: 1; }
        .tyre-orient-label.rear { grid-row: 3; }
        .tyre-layout {
            position: relative;
            display: grid;
            grid-template-columns: 1fr 70px 1fr;
            grid-template-rows: auto auto auto auto;
            gap: 10px 20px;
            max-width: 480px;
            margin: 6px auto 0;
            padding: 10px 8px 16px;
        }
        .tyre-car {
            grid-column: 2;
            grid-row: 2 / 5;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #F5F5F5;
            opacity: 0.13;
            pointer-events: none;
        }
        .tyre-box {
            position: relative;
            z-index: 1;
            background: #1C1C1C;
            border: 1px solid #333;
            border-radius: 10px;
            padding: 16px 10px;
            text-align: center;
            transition: transform 0.2s ease, box-shadow 0.2s ease;
        }
        .tyre-box.fl { grid-column: 1; grid-row: 2; }
        .tyre-box.fr { grid-column: 3; grid-row: 2; }
        .tyre-box.rl { grid-column: 1; grid-row: 4; }
        .tyre-box.rr { grid-column: 3; grid-row: 4; }
        .tyre-box:hover {
            transform: translateY(-3px);
            box-shadow: 0 6px 18px rgba(0, 0, 0, 0.45);
        }
        .tyre-pos {
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 5px;
            font-family: 'Titillium Web', sans-serif;
            font-size: 0.68rem;
            color: #8A8A8A;
            text-transform: uppercase;
            letter-spacing: 1.8px;
            margin-bottom: 6px;
        }
        .tyre-val {
            font-family: 'Rajdhani', sans-serif;
            font-size: 1.35rem;
            font-weight: 700;
            animation: valueSnap 0.5s ease-out;
        }

        /* Attack control panel */
        .attack-panel {
            background: linear-gradient(160deg, #1C1C1C 0%, #141414 100%);
            border: 1px solid #333;
            border-radius: 12px;
            padding: 22px;
            margin-bottom: 26px;
            box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
        }
        .event-log {
            font-family: 'Titillium Web', sans-serif;
            font-size: 0.8rem;
            color: #8A8A8A;
            max-height: 160px;
            overflow-y: auto;
            margin-top: 14px;
            padding-top: 14px;
            border-top: 1px solid #333;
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


def render_session_strip(telemetry: TelemetryData) -> None:
    st.markdown(
        f"""
        <div class="session-strip">
            <div class="circuit-bg">{_CIRCUIT_OUTLINE}</div>
            <div class="item"><span class="label">Track</span><span class="value">{telemetry.track_name}</span></div>
            <div class="item"><span class="label">Lap</span><span class="value accent">{telemetry.lap_number}</span></div>
            <div class="item"><span class="label">Session time</span><span class="value">{telemetry.session_time}</span></div>
            <div class="item"><span class="label">Current lap</span><span class="value">{telemetry.lap_time_current}</span></div>
        </div>
        """,
        unsafe_allow_html=True,
    )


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
    col1, col2 = st.columns(2)

    with col1:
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
            chart = _dark_chart((area + line).properties(height=260))
            st.altair_chart(chart, width="stretch", theme=None)

    with col2:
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
            ).properties(height=260)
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
                f'<div class="tyre-box {pos.lower()}" style="border-color:{color}55;">'
                f'<span class="tyre-pos">{_ICON_TYRE}{pos}</span>'
                f'<span class="tyre-val" style="color:{color};">{temps[pos]:.0f}&deg;C</span>'
                "</div>"
            )

        st.markdown(
            f"""
            <div class="tyre-layout">
                <div class="tyre-orient-label front">Front</div>
                <div class="tyre-car">{_ICON_CAR}</div>
                {box('FL')}
                {box('FR')}
                <div class="tyre-orient-label rear">Rear</div>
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


def render_attack_panel() -> None:
    """Trigger the three spoofer.py attacks live against this dashboard."""
    st.markdown('<div class="attack-panel">', unsafe_allow_html=True)
    st.markdown('<div class="section-label">Attack control panel</div>', unsafe_allow_html=True)

    col1, col2, col3 = st.columns(3)

    with col1:
        if st.button("Replay attack", width="stretch"):
            captured = [
                build_full_packet(t=3.0, frame_id=9000),
                build_full_packet(t=3.3, frame_id=9001),
                build_full_packet(t=3.6, frame_id=9002),
            ]
            replay_attack(captured, TARGET_HOST, TARGET_PORT)
            log_event("Replay attack: resent 3 stale packets")

    with col2:
        if st.button("Spoof DRS open", width="stretch"):
            base_packet = build_full_packet(t=0.0, frame_id=9100)
            spoofed = field_modification_attack(base_packet, "drs", True)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.sendto(spoofed, (TARGET_HOST, TARGET_PORT))
            log_event("Field modification: forced DRS OPEN via single-byte tamper")

    with col3:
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

    st.markdown('</div>', unsafe_allow_html=True)


if "speed_history" not in st.session_state:
    st.session_state.speed_history = deque(maxlen=HISTORY_LEN)
    st.session_state.throttle_history = deque(maxlen=HISTORY_LEN)
    st.session_state.brake_history = deque(maxlen=HISTORY_LEN)

if "attack_log" not in st.session_state:
    st.session_state.attack_log = []


@st.fragment(run_every="1s")
def live_dashboard() -> None:
    telemetry = get_latest_telemetry()

    render_attack_panel()

    st.session_state.speed_history.append(telemetry.speed)
    st.session_state.throttle_history.append(telemetry.throttle)
    st.session_state.brake_history.append(telemetry.brake)

    render_session_strip(telemetry)
    render_kpi_row(telemetry)
    render_charts(
        st.session_state.speed_history,
        st.session_state.throttle_history,
        st.session_state.brake_history,
    )
    render_tyres(telemetry)


inject_custom_css()
render_header()
live_dashboard()