"""F1 Telemetry Security Lab — single-screen live dashboard.

Design language: F1 TV broadcast graphics. Carbon-fibre backdrop, F1 red and
white, slanted italic type, cut-corner panels, a steering-wheel instrument
cluster with shift lights, timing-screen sector colours, and a "race control"
message feed. Everything fits in one viewport (no scrolling).

All iconography is hand-authored inline SVG; no official F1 or team logos.
"""

from __future__ import annotations

import math
import re
import socket
import time
from collections import deque

import streamlit as st

from config import ASSUMED_TRACK_LENGTH_M, DEFAULT_UDP_HOST, DEFAULT_UDP_PORT
from fake_sender import build_full_packet
from parser import get_latest_telemetry
from spoofer import field_modification_attack, full_injection_attack, replay_attack
from telemetry_types import TelemetryData

# ---------------------------------------------------------------------------
# Constants & palette
# ---------------------------------------------------------------------------

HISTORY_LEN = 40
TRAIL_LEN = 12
SPEED_DOMAIN = (0, 350)
PEDAL_DOMAIN = (0, 100)

F1_RED = "#E10600"
CARBON = "#0A0A0D"
PANEL = "#121217"
LINE = "#2A2A33"
TEXT = "#F4F4F6"
MUTED = "#8C8C99"
GREEN = "#00D26A"
YELLOW = "#FFD500"
PURPLE = "#B66DFF"
BLUE = "#3B9EFF"
CYAN = "#38BDF8"
SECTOR_COLORS = (PURPLE, GREEN, YELLOW)

TARGET_HOST = DEFAULT_UDP_HOST
TARGET_PORT = DEFAULT_UDP_PORT

st.set_page_config(
    page_title="F1 Telemetry Security Lab",
    page_icon=":material/speed:",
    layout="wide",
)

_SVG = 'viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"'
_ICON_FLAG = f'<svg {_SVG} width="16" height="16"><path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><line x1="4" y1="22" x2="4" y2="15"/></svg>'
_ICON_SHIELD = f'<svg {_SVG} width="13" height="13"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>'

# ---------------------------------------------------------------------------
# Track geometry (original circuit, not a real named track)
# ---------------------------------------------------------------------------

_TRACK_VIEWBOX_W = 400
_TRACK_VIEWBOX_H = 260
_CIRCUIT_PATH = (
    "M 60,210 L 60,75 Q 60,45 90,45 L 200,45 L 240,75 L 280,45 L 340,45 "
    "Q 370,45 370,75 L 370,135 Q 370,155 350,155 L 300,155 Q 280,155 280,175 "
    "L 280,195 Q 280,215 260,215 L 180,215 L 160,185 L 130,215 Z"
)
_TRACK_SAMPLE_COUNT = 200


def _md(html: str) -> str:
    """Collapse HTML to one line so Streamlit's markdown parser doesn't break it."""
    return " ".join(s for line in html.splitlines() if (s := line.strip()))


def _flatten_circuit(path: str, curve_samples: int = 24) -> list[tuple[float, float]]:
    tokens = re.findall(r"[MLQZ]|-?\d+\.?\d*", path)
    points: list[tuple[float, float]] = []
    cur = start = (0.0, 0.0)
    i = 0
    while i < len(tokens):
        cmd = tokens[i]
        i += 1
        if cmd in ("M", "L"):
            cur = (float(tokens[i]), float(tokens[i + 1]))
            i += 2
            if cmd == "M":
                start = cur
            points.append(cur)
        elif cmd == "Q":
            cx, cy = float(tokens[i]), float(tokens[i + 1])
            x, y = float(tokens[i + 2]), float(tokens[i + 3])
            i += 4
            for s in range(1, curve_samples + 1):
                t = s / curve_samples
                points.append((
                    (1 - t) ** 2 * cur[0] + 2 * (1 - t) * t * cx + t * t * x,
                    (1 - t) ** 2 * cur[1] + 2 * (1 - t) * t * cy + t * t * y,
                ))
            cur = (x, y)
        elif cmd == "Z":
            points.append(start)
            cur = start
    return points


def _build_track_lookup() -> list[tuple[float, float, float]]:
    poly = _flatten_circuit(_CIRCUIT_PATH)
    seg = [math.hypot(x1 - x0, y1 - y0) for (x0, y0), (x1, y1) in zip(poly, poly[1:])]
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
            sf = (target - cum[j]) / seg[j] if seg[j] else 0.0
            x0, y0 = poly[j]
            x1, y1 = poly[j + 1]
            x, y = x0 + (x1 - x0) * sf, y0 + (y1 - y0) * sf
        lookup.append((k / _TRACK_SAMPLE_COUNT, x, y))
    return lookup


_TRACK_LOOKUP = _build_track_lookup()


def _track_marker_position(fraction: float) -> tuple[float, float]:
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


def _track_sector_path(frac_lo: float, frac_hi: float) -> str:
    pts = [(x, y) for f, x, y in _TRACK_LOOKUP if frac_lo <= f <= frac_hi]
    if not pts:
        return ""
    tail = " ".join(f"L {x:.1f} {y:.1f}" for x, y in pts[1:])
    return f"M {pts[0][0]:.1f} {pts[0][1]:.1f} {tail}"


# ---------------------------------------------------------------------------
# CSS
# ---------------------------------------------------------------------------

def inject_custom_css() -> None:
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Titillium+Web:ital,wght@0,400;0,600;0,700;0,900;1,600;1,700;1,900&family=JetBrains+Mono:wght@400&display=swap');

        :root {
            --red:#E10600; --carbon:#0A0A0D; --panel:#121217; --line:#2A2A33;
            --text:#F4F4F6; --muted:#8C8C99;
            --green:#00D26A; --yellow:#FFD500; --purple:#B66DFF; --blue:#3B9EFF;
        }

        html, body, [class*="css"], .stApp {
            font-family:'Titillium Web', system-ui, sans-serif;
            color:var(--text);
        }
        /* Carbon-fibre weave */
        .stApp {
            background-color:var(--carbon);
            background-image:
                linear-gradient(45deg, rgba(255,255,255,0.035) 25%, transparent 25%, transparent 75%, rgba(255,255,255,0.035) 75%),
                linear-gradient(45deg, rgba(255,255,255,0.035) 25%, transparent 25%, transparent 75%, rgba(255,255,255,0.035) 75%);
            background-size:8px 8px;
            background-position:0 0, 4px 4px;
        }
        #MainMenu, footer, header[data-testid="stHeader"],
        [data-testid="stDecoration"], [data-testid="stStatusWidget"],
        [data-testid="stElementToolbar"], .vega-embed .vega-actions, .vega-embed summary {
            display:none !important;
        }
        :root { --hmain:max(300px, calc(70vh - 72px)); --hbot:max(210px, calc(30vh - 32px)); }
        .main .block-container, [data-testid="stMainBlockContainer"], [data-testid="stAppViewBlockContainer"] {
            max-width:100% !important; padding:0.5rem 0.8rem 0.9rem !important; }
        div[data-testid="stVerticalBlock"] { gap:0.55rem; }
        div[data-testid="stMarkdownContainer"] p { margin:0; }
        [data-testid="stMainBlockContainer"] [data-testid="stVerticalBlock"] > *,
        [data-testid="stHorizontalBlock"] { flex-shrink:0 !important; min-height:fit-content; }
        [data-testid="stElementContainer"]:has(.bar) { margin-bottom:6px; }

        /* Cut-corner broadcast panels */
        [class*="st-key-panel"] {
            background:linear-gradient(180deg,#17171d 0%,#101015 100%);
            border-left:3px solid var(--red);
            padding:10px 14px 12px;
            gap:0.4rem;
            clip-path:polygon(0 0, calc(100% - 16px) 0, 100% 16px, 100% 100%, 0 100%);
        }
        .st-key-panel_map, .st-key-panel_wheel, .st-key-panel_traces { min-height:var(--hmain); }
        [class*="st-key-panel"] > div { flex-shrink:0 !important; }
        .st-key-panel_atk_drs, .st-key-panel_atk_replay, .st-key-panel_atk_inject, .st-key-panel_log
            { min-height:var(--hbot); justify-content:space-between; gap:0.7rem; padding-bottom:20px; }
        .st-key-panel_log { justify-content:flex-start; }
        .st-key-panel_atk_replay { border-left-color:var(--yellow); }
        .st-key-panel_atk_drs { border-left-color:var(--green); }
        .st-key-panel_log { border-left-color:var(--blue); }

        .ph { display:flex; justify-content:space-between; align-items:center; gap:10px; }
        .pt { font-style:italic; font-weight:700; font-size:0.92rem; letter-spacing:0.08em; text-transform:uppercase; }
        .pr { display:flex; gap:8px; align-items:center; color:var(--muted); font-size:0.74rem; }
        .muted { color:var(--muted); }

        /* Header */
        .bar { display:flex; justify-content:space-between; align-items:center; gap:12px; }
        .bar-id { display:flex; align-items:center; gap:14px; }
        .tag { background:var(--red); color:#fff; font-style:italic; font-weight:900; font-size:0.95rem; letter-spacing:0.1em;
               text-transform:uppercase; padding:7px 28px 7px 14px; display:flex; gap:8px; align-items:center;
               clip-path:polygon(0 0,100% 0,calc(100% - 16px) 100%,0 100%); }
        .bar-title { font-style:italic; font-weight:900; font-size:1.55rem; letter-spacing:0.04em; text-transform:uppercase; line-height:1; }
        .bar-sub { font-size:0.74rem; color:var(--muted); margin-top:3px; }
        .chips { display:flex; gap:6px; align-items:center; }
        .chip { background:#000; border-left:3px solid var(--line); padding:5px 12px; font-size:0.78rem; font-weight:600;
                color:var(--muted); white-space:nowrap; display:inline-flex; align-items:center; gap:6px; }
        .chip b { color:var(--text); }
        .chip.live { border-left-color:var(--red); color:var(--text); }
        .chip.ok { border-left-color:var(--green); color:var(--green); }
        .dot { width:8px; height:8px; border-radius:50%; background:var(--red); animation:blink 1.4s ease-in-out infinite; }
        @keyframes blink { 50% { opacity:0.25; } }
        .checker { height:8px; margin:6px 0 2px; opacity:0.9;
                   background:repeating-conic-gradient(#fff 0 25%, #000 0 50%) 0 0 / 8px 8px; }
        @media (prefers-reduced-motion: reduce) { .dot, .ping { animation:none !important; } }

        /* Circuit */
        .mcol, .wcol, .traces { display:flex; flex-direction:column; gap:8px; height:calc(var(--hmain) - 52px); margin-top:6px; }
        .wcol { justify-content:space-between; }
        .map { flex:1; min-height:0; width:100%; display:block; }
        .ping { transform-origin:center; transform-box:fill-box; animation:ping 1.6s ease-out infinite; }
        @keyframes ping { from { transform:scale(0.6); opacity:0.7; } to { transform:scale(2.2); opacity:0; } }
        .sec { padding:2px 12px; font-size:0.72rem; font-weight:700; font-style:italic; color:var(--muted);
               background:#000; border:1px solid var(--line); transform:skewX(-14deg); }
        .sec.on { color:#000; border-color:transparent; }
        .row { display:flex; justify-content:space-between; align-items:baseline; font-size:0.76rem; color:var(--muted); }
        .row b { color:var(--text); font-size:0.95rem; font-weight:700; }

        /* Steering-wheel cluster */
        .wheel { display:flex; gap:14px; align-items:stretch; }
        .gearbox { background:var(--red); min-width:30%; display:flex; flex-direction:column; align-items:center; justify-content:center;
                   clip-path:polygon(14px 0,100% 0,calc(100% - 14px) 100%,0 100%); padding:4px 14px; }
        .gnum { font-style:italic; font-weight:900; font-size:clamp(3.4rem, 12vh, 6.2rem); line-height:1; }
        .glab { font-size:0.68rem; font-weight:700; letter-spacing:0.18em; text-transform:uppercase; opacity:0.85; }
        .spd { display:flex; flex-direction:column; justify-content:center; }
        .snum { font-style:italic; font-weight:900; font-size:clamp(3rem, 10.5vh, 5.6rem); line-height:0.95; font-variant-numeric:tabular-nums; }
        .slab { font-size:0.74rem; font-weight:700; letter-spacing:0.16em; color:var(--muted); }
        .rpm { font-size:0.95rem; font-weight:700; font-variant-numeric:tabular-nums; margin-top:4px; }
        .pedal { display:grid; grid-template-columns:28px 1fr 34px; gap:8px; align-items:center; font-size:0.7rem; font-weight:700;
                 letter-spacing:0.1em; color:var(--muted); }
        .pedal em { font-style:normal; color:var(--text); text-align:right; font-size:0.82rem; font-variant-numeric:tabular-nums; }
        .meter { height:8px; background:#000; transform:skewX(-20deg); position:relative; }
        .meter b { position:absolute; inset:0 auto 0 0; }
        .cells { display:grid; grid-template-columns:repeat(4,1fr); gap:6px; }
        .cell { background:#000; border-bottom:3px solid var(--line); padding:5px 8px; display:flex; align-items:center; gap:8px; }
        .cell span { font-size:0.68rem; font-weight:700; color:var(--muted); letter-spacing:0.08em; }
        .cell b { font-size:1rem; font-weight:700; font-variant-numeric:tabular-nums; margin-left:auto; }
        .stats { display:grid; grid-template-columns:1fr 1fr; gap:6px; }
        .stat { background:#000; padding:6px 12px; }
        .stat .k { font-size:0.68rem; color:var(--muted); font-weight:600; letter-spacing:0.08em; text-transform:uppercase; }
        .stat .v { font-style:italic; font-weight:700; font-size:1.3rem; font-variant-numeric:tabular-nums; line-height:1.15; }
        .stat.drs-on { background:var(--green); color:#000; }
        .stat.drs-on .k { color:#000; }

        .key { display:inline-flex; align-items:center; gap:5px; font-size:0.72rem; color:var(--muted); }
        .key i { width:12px; height:3px; display:inline-block; }

        /* Attack cards */
        .sev { font-size:0.68rem; font-weight:700; padding:1px 7px; letter-spacing:0.06em; text-transform:uppercase; }
        .sev.high { background:var(--red); color:#fff; }
        .sev.med { background:var(--yellow); color:#000; }
        .cwe { font-family:'JetBrains Mono',monospace; font-size:0.7rem; color:var(--muted); }
        .atk-top { display:flex; gap:8px; align-items:center; }
        .atk-name { font-style:italic; font-weight:700; font-size:1.35rem; text-transform:uppercase; letter-spacing:0.04em; margin-top:6px; }
        .atk-desc { font-size:0.9rem; color:var(--muted); line-height:1.45; min-height:2.9rem; padding-bottom:6px; }

        [class*="st-key-btn_attack"] button {
            border-radius:0 !important; min-height:2.8rem !important; background:transparent !important;
            clip-path:polygon(10px 0,100% 0,calc(100% - 10px) 100%,0 100%);
        }
        [class*="st-key-btn_attack"] button p { font-style:italic; font-weight:700; text-transform:uppercase; letter-spacing:0.08em; font-size:0.95rem; }
        .st-key-btn_attack_drs button    { background:var(--green) !important; color:#000 !important; border:none !important; }
        .st-key-btn_attack_replay button { background:var(--yellow) !important; color:#000 !important; border:none !important; }
        .st-key-btn_attack_inject button { background:var(--red) !important; color:#fff !important; border:none !important; }
        [class*="st-key-btn_attack"] button:hover { filter:brightness(1.15); }
        button:focus-visible { outline:2px solid #fff !important; outline-offset:2px; }

        /* Race control feed */
        .log { background:#000; padding:8px 10px; font-family:'JetBrains Mono',monospace; font-size:0.72rem; line-height:1.7;
               color:#B8B8C4; height:calc(var(--hbot) - 62px); margin-top:10px; overflow-y:auto; overflow-x:hidden;
               scrollbar-width:thin; scrollbar-color:#3a3a46 #000; }
        .log > div { padding:1px 0; }
        .tr { flex:1; min-height:0; display:flex; flex-direction:column; gap:3px; }
        .trh { display:flex; justify-content:space-between; align-items:baseline; font-size:0.7rem; font-weight:700; letter-spacing:0.1em; color:var(--muted); }
        .trh b { color:var(--text); font-size:0.9rem; font-variant-numeric:tabular-nums; }
        .trb { position:relative; flex:1; min-height:40px; background:#000; }
        .trb svg { position:absolute; inset:0; width:100%; height:100%; }
        .trb .hi, .trb .lo { position:absolute; right:6px; font-size:0.62rem; color:#666677; }
        .trb .hi { top:2px; } .trb .lo { bottom:2px; }
        .ts { color:#55556a; margin-right:6px; }
        .lt { margin-right:6px; font-weight:400; }
        .lt.f { color:var(--yellow); } .lt.r { color:var(--blue); } .lt.i { color:var(--red); }
        .lt.h { color:var(--green); } .lt.e { color:var(--purple); }
        </style>
        """,
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _head(title: str, right: str = "") -> str:
    return f'<div class="ph"><span class="pt">{title}</span><span class="pr">{right}</span></div>'


def _rpm_leds(rpm: int, max_rpm: int = 15000) -> str:
    frac = max(0.0, min(1.0, (rpm - 3500) / (max_rpm - 3500)))
    active = int(round(frac * 15))
    leds = []
    for i in range(15):
        color = GREEN if i < 5 else (F1_RED if i < 10 else BLUE)
        opacity = "1" if i < active else "0.15"
        leds.append(f'<circle cx="{10 + i * 20}" cy="9" r="8" fill="{color}" opacity="{opacity}"/>')
    return f'<svg viewBox="0 0 300 18" width="100%" height="16" preserveAspectRatio="none">{"".join(leds)}</svg>'


def _tyre_color(temp: float) -> str:
    if temp < 80:
        return CYAN
    if temp <= 100:
        return GREEN
    if temp <= 110:
        return YELLOW
    return F1_RED


def _log(message: str) -> None:
    ts = time.strftime("%H:%M:%S")
    st.session_state.attack_log.insert(0, f"[{ts}] {message}")
    st.session_state.attack_log = st.session_state.attack_log[:15]


# ---------------------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------------------

def render_header(t: TelemetryData) -> None:
    track = t.track_name or "Autodromo Nazionale Monza"
    st.markdown(
        _md(f"""
        <div class="bar">
            <div class="bar-id">
                <div class="tag">{_ICON_FLAG} Telemetry</div>
                <div>
                    <div class="bar-title">Security Lab</div>
                    <div class="bar-sub">EA F1 UDP protocol: spoofing attacks and HMAC-SHA256 mitigation</div>
                </div>
            </div>
            <div class="chips">
                <span class="chip live"><i class="dot"></i>UDP {TARGET_PORT}</span>
                <span class="chip">{track}</span>
                <span class="chip">LAP <b>{t.lap_number}</b></span>
                <span class="chip">SESSION <b>{t.session_time}</b></span>
                <span class="chip ok">{_ICON_SHIELD} HMAC READY</span>
            </div>
        </div>
        """),
        unsafe_allow_html=True,
    )


def _render_map(t: TelemetryData) -> None:
    frac = (t.lap_distance / ASSUMED_TRACK_LENGTH_M) % 1.0
    mx, my = _track_marker_position(frac)
    st.session_state.position_history.append((mx, my))
    sector = 0 if frac < 1 / 3 else (1 if frac < 2 / 3 else 2)
    car = GREEN if t.drs_status == "OPEN" else TEXT

    sectors = ""
    for n, col in enumerate(SECTOR_COLORS):
        on = n == sector
        sectors += (
            f'<path d="{_track_sector_path(n / 3, (n + 1) / 3)}" stroke="{col}" stroke-width="{5 if on else 3}" '
            f'opacity="{1 if on else 0.4}" stroke-linecap="round" stroke-linejoin="round"/>'
        )

    trail = list(st.session_state.position_history)
    dots = "".join(
        f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" fill="{car}" opacity="{(i + 1) / len(trail) * 0.45:.2f}"/>'
        for i, (x, y) in enumerate(trail[:-1])
    )
    svg = (
        f'<svg class="map" viewBox="0 0 {_TRACK_VIEWBOX_W} {_TRACK_VIEWBOX_H}" fill="none">'
        f'<path d="{_CIRCUIT_PATH}" stroke="#1d1d25" stroke-width="17" stroke-linecap="round" stroke-linejoin="round"/>'
        f'<path d="{_CIRCUIT_PATH}" stroke="#000" stroke-width="12" stroke-linecap="round" stroke-linejoin="round"/>'
        + sectors
        + f'<line x1="49" y1="210" x2="71" y2="210" stroke="#fff" stroke-width="3" stroke-dasharray="3 3"/>'
        + dots
        + f'<circle class="ping" cx="{mx:.1f}" cy="{my:.1f}" r="7" fill="{car}"/>'
        f'<circle cx="{mx:.1f}" cy="{my:.1f}" r="5.5" fill="{car}" stroke="#000" stroke-width="2"/>'
        "</svg>"
    )
    chips = "".join(
        f'<span class="sec{" on" if n == sector else ""}" style="{"background:" + col if n == sector else ""}">S{n + 1}</span>'
        for n, col in enumerate(SECTOR_COLORS)
    )
    st.markdown(
        _md(f"""
        {_head("Circuit", chips)}
        <div class="mcol">
            {svg}
            <div class="pedal" style="grid-template-columns:44px 1fr 44px"><span>LAP</span><div class="meter"><b style="width:{frac * 100:.0f}%;background:{SECTOR_COLORS[sector]}"></b></div><em>{frac * 100:.0f}%</em></div>
            <div class="row"><span>DISTANCE INTO LAP</span><b>{t.lap_distance:,.0f} m</b></div>
        </div>
        """),
        unsafe_allow_html=True,
    )


def _render_wheel(t: TelemetryData) -> None:
    g = t.gear
    gear = "N" if g == 0 else ("R" if g == -1 else str(g))
    drs_open = t.drs_status == "OPEN"
    shift = t.rpm > 12500
    thr = max(0.0, min(100.0, t.throttle))
    brk = max(0.0, min(100.0, t.brake))

    cells = ""
    for lab, temp in (("FL", t.tyre_temp_fl), ("FR", t.tyre_temp_fr), ("RL", t.tyre_temp_rl), ("RR", t.tyre_temp_rr)):
        col = _tyre_color(temp)
        cells += f'<div class="cell" style="border-bottom-color:{col}"><span>{lab}</span><b style="color:{col}">{temp:.0f}°</b></div>'

    hint = "SHIFT" if shift else "OK"
    hint_col = F1_RED if shift else MUTED
    st.markdown(
        _md(f"""
        {_head("Car state", f'<span style="color:{hint_col};font-weight:700">{hint}</span>')}
        <div class="wcol">
        {_rpm_leds(t.rpm)}
        <div class="wheel">
            <div class="gearbox"><div class="gnum">{gear}</div><div class="glab">Gear</div></div>
            <div class="spd"><div class="snum">{t.speed:.0f}</div><div class="slab">KM/H</div><div class="rpm">{t.rpm:,} RPM</div></div>
        </div>
        <div class="pedal"><span>THR</span><div class="meter"><b style="width:{thr:.0f}%;background:{GREEN}"></b></div><em>{thr:.0f}</em></div>
        <div class="pedal"><span>BRK</span><div class="meter"><b style="width:{brk:.0f}%;background:{F1_RED}"></b></div><em>{brk:.0f}</em></div>
        <div class="stats">
            <div class="stat"><div class="k">Lap time</div><div class="v">{t.lap_time_current}</div></div>
            <div class="stat{" drs-on" if drs_open else ""}"><div class="k">DRS</div><div class="v">{"OPEN" if drs_open else "CLOSED"}</div></div>
        </div>
        {_head("Tyres", '<span class="key"><i style="background:' + GREEN + '"></i>OPTIMAL 80-100°C</span>')}
        <div class="cells">{cells}</div>
        </div>
        """),
        unsafe_allow_html=True,
    )


def _path(values: list[float], lo: float, hi: float, step: bool = False) -> str:
    n = len(values)
    if n < 2:
        return ""
    pts = [
        (i / (n - 1) * 100, 100 - max(0.0, min(1.0, (v - lo) / (hi - lo))) * 100)
        for i, v in enumerate(values)
    ]
    if step:
        d = f"M {pts[0][0]:.2f} {pts[0][1]:.2f}"
        for (_, y0), (x1, y1) in zip(pts, pts[1:]):
            d += f" L {x1:.2f} {y0:.2f} L {x1:.2f} {y1:.2f}"
        return d
    return "M " + " L ".join(f"{x:.2f} {y:.2f}" for x, y in pts)


def _trace(label: str, current: str, lo: float, hi: float, hi_label: str, series: list, uid: str) -> str:
    grid = "".join(
        f'<line x1="0" x2="100" y1="{y}" y2="{y}" stroke="{LINE}" stroke-width="1" vector-effect="non-scaling-stroke"/>'
        for y in (0, 50, 100)
    )
    body = ""
    for k, (vals, color, step, fill) in enumerate(series):
        d = _path(vals, lo, hi, step)
        if not d:
            continue
        if fill:
            body += (
                f'<defs><linearGradient id="g{uid}{k}" x1="0" x2="0" y1="0" y2="1">'
                f'<stop offset="0" stop-color="{color}" stop-opacity="0.35"/>'
                f'<stop offset="1" stop-color="{color}" stop-opacity="0"/></linearGradient></defs>'
                f'<path d="{d} L 100 100 L 0 100 Z" fill="url(#g{uid}{k})"/>'
            )
        body += (
            f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2" '
            f'vector-effect="non-scaling-stroke" stroke-linejoin="round"/>'
        )
    return (
        f'<div class="tr"><div class="trh"><span>{label}</span><b>{current}</b></div>'
        f'<div class="trb"><svg viewBox="0 0 100 100" preserveAspectRatio="none">{grid}{body}</svg>'
        f'<span class="hi">{hi_label}</span><span class="lo">{lo:g}</span></div></div>'
    )


def _render_traces(speed_hist: deque, throttle_hist: deque, brake_hist: deque, rpm_hist: deque, t: TelemetryData) -> None:
    legend = (
        f'<span class="key"><i style="background:{F1_RED}"></i>SPEED</span>'
        f'<span class="key"><i style="background:{PURPLE}"></i>RPM</span>'
        f'<span class="key"><i style="background:{GREEN}"></i>THR</span>'
        f'<span class="key"><i style="background:{BLUE}"></i>BRK</span>'
    )
    blocks = (
        _trace("SPEED", f"{t.speed:.0f} km/h", SPEED_DOMAIN[0], SPEED_DOMAIN[1], "350",
               [(list(speed_hist), F1_RED, False, True)], "s")
        + _trace("ENGINE", f"{t.rpm:,} rpm", 0, 15000, "15k",
                 [(list(rpm_hist), PURPLE, False, True)], "r")
        + _trace("DRIVER INPUTS", f"THR {t.throttle:.0f}  BRK {t.brake:.0f}", PEDAL_DOMAIN[0], PEDAL_DOMAIN[1], "100",
                 [(list(throttle_hist), GREEN, True, False), (list(brake_hist), BLUE, True, False)], "p")
    )
    st.markdown(
        _md(_head("Telemetry traces", legend) + f'<div class="traces">{blocks}</div>'),
        unsafe_allow_html=True,
    )


@st.fragment
def render_security() -> None:
    c_drs, c_replay, c_inject, c_log = st.columns([1, 1, 1, 1.45], gap="small")

    def card(col, key: str, sev: str, sev_cls: str, cwe: str, name: str, desc: str, label: str) -> bool:
        with col, st.container(key=f"panel_atk_{key}"):
            st.markdown(
                _md(f"""
                <div class="atk-top"><span class="sev {sev_cls}">{sev}</span><span class="cwe">{cwe}</span></div>
                <div class="atk-name">{name}</div>
                <div class="atk-desc">{desc}</div>
                """),
                unsafe_allow_html=True,
            )
            return st.button(label, key=f"btn_attack_{key}", width="stretch")

    if card(c_drs, "drs", "High", "high", "CWE-20", "Field modification",
            "Flips byte 18 (<code>m_drs</code>) in a real packet to force DRS open.", "Spoof DRS"):
        spoofed = field_modification_attack(build_full_packet(t=0.0, frame_id=9100), "drs", True)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(spoofed, (TARGET_HOST, TARGET_PORT))
        _log("DRS forced OPEN via byte 18 tamper")

    if card(c_replay, "replay", "Medium", "med", "CAPEC-24", "Packet replay",
            "Resends 3 stale braking packets. The receiver takes them as live.", "Replay frames"):
        captured = [build_full_packet(t=3.0 + 0.3 * k, frame_id=9000 + k) for k in range(3)]
        replay_attack(captured, TARGET_HOST, TARGET_PORT)
        _log("Replay of 3 stale frames (9000-9002)")

    if card(c_inject, "inject", "High", "high", "CWE-306", "Full injection",
            "Sends a fabricated packet (349 km/h, 140°C tyres) from scratch.", "Inject packet"):
        fake = TelemetryData(
            speed=349.0, rpm=15000, gear=8, drs_status="OPEN",
            throttle=100.0, brake=0.0,
            tyre_temp_fl=140.0, tyre_temp_fr=140.0,
            tyre_temp_rl=140.0, tyre_temp_rr=140.0,
        )
        full_injection_attack(TARGET_HOST, TARGET_PORT, fake)
        _log("Injection of fake packet (349 km/h, 15k rpm)")

    with c_log, st.container(key="panel_log"):
        head = _head("Race control", f'<span style="color:{GREEN}">{_ICON_SHIELD}&nbsp;HMAC-SHA256</span>')
        lines: list[str] = []
        for entry in st.session_state.attack_log:
            ts, _, msg = entry.partition("] ")
            ts = ts.lstrip("[")
            low = msg.lower()
            if "hmac" in low or "reject" in low:
                tag = '<span class="lt h">HMAC</span>'
            elif "replay" in low:
                tag = '<span class="lt r">REPLAY</span>'
            elif "injection" in low:
                tag = '<span class="lt i">INJECT</span>'
            elif "field" in low or "drs" in low:
                tag = '<span class="lt f">FIELD</span>'
            else:
                tag = '<span class="lt e">EVENT</span>'
            lines.append(f'<div><span class="ts">{ts}</span>{tag}{msg}</div>')
        if not lines:
            lines.append('<div class="muted">No messages. Run an attack to start the log.</div>')
        st.markdown(_md(head + f'<div class="log">{"".join(lines)}</div>'), unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# State & main loop
# ---------------------------------------------------------------------------

if "speed_history" not in st.session_state:
    st.session_state.speed_history = deque(maxlen=HISTORY_LEN)
    st.session_state.throttle_history = deque(maxlen=HISTORY_LEN)
    st.session_state.brake_history = deque(maxlen=HISTORY_LEN)

if "rpm_history" not in st.session_state:
    st.session_state.rpm_history = deque(maxlen=HISTORY_LEN)

if "attack_log" not in st.session_state:
    st.session_state.attack_log = []

if "position_history" not in st.session_state or st.session_state.position_history.maxlen != TRAIL_LEN:
    st.session_state.position_history = deque(maxlen=TRAIL_LEN)


@st.fragment(run_every="1s")
def live_dashboard() -> None:
    telemetry = get_latest_telemetry()

    st.session_state.speed_history.append(telemetry.speed)
    st.session_state.throttle_history.append(telemetry.throttle)
    st.session_state.brake_history.append(telemetry.brake)
    st.session_state.rpm_history.append(telemetry.rpm)

    render_header(telemetry)

    c_map, c_wheel, c_traces = st.columns([1.15, 1.05, 1.3], gap="small")
    with c_map, st.container(key="panel_map"):
        _render_map(telemetry)
    with c_wheel, st.container(key="panel_wheel"):
        _render_wheel(telemetry)
    with c_traces, st.container(key="panel_traces"):
        _render_traces(
            st.session_state.speed_history,
            st.session_state.throttle_history,
            st.session_state.brake_history,
            st.session_state.rpm_history,
            telemetry,
        )



inject_custom_css()
live_dashboard()
render_security()