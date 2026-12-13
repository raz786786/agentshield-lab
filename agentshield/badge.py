"""Shields-style SVG badge generator for AgentShield Lab."""

from __future__ import annotations

from html import escape

GRADE_COLORS: dict[str, str] = {
    "A": "#22c55e",
    "B": "#84cc16",
    "C": "#eab308",
    "D": "#f97316",
    "F": "#ef4444",
}


def render_badge_svg(grade: str, score: int | str, label: str = "AgentShield Lab") -> str:
    """Return a shields.io-style SVG badge: 'AgentShield Lab | <GRADE> <SCORE>'."""
    g = str(grade).upper()
    color = GRADE_COLORS.get(g, "#64748b")
    right_text = f"{g} {score}"

    left_width = max(96, len(label) * 7 + 16)
    right_width = max(54, len(right_text) * 8 + 16)
    total_width = left_width + right_width
    left_center = left_width / 2
    right_center = left_width + (right_width / 2)

    safe_label = escape(label)
    safe_right = escape(right_text)

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="20" role="img" aria-label="{safe_label}: {safe_right}">
  <title>{safe_label}: {safe_right}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="{total_width}" height="20" rx="3" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="{left_width}" height="20" fill="#18181b"/>
    <rect x="{left_width}" width="{right_width}" height="20" fill="{color}"/>
    <rect width="{total_width}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">
    <text aria-hidden="true" x="{left_center}" y="15" fill="#010101" fill-opacity=".3">{safe_label}</text>
    <text x="{left_center}" y="14" fill="#facc15" font-weight="bold">{safe_label}</text>
    <text aria-hidden="true" x="{right_center}" y="15" fill="#010101" fill-opacity=".3">{safe_right}</text>
    <text x="{right_center}" y="14" fill="#fff" font-weight="bold">{safe_right}</text>
  </g>
</svg>
"""
