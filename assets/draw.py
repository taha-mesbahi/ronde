#!/usr/bin/env python3
"""Draws the banner, the buttons and the module icons of the README. Text becomes outlines, so nothing is loaded.

Needs: pip install fonttools brotli uharfbuzz
Usage: python3 assets/draw.py     (from the project's folder)
"""
import io
import re
from pathlib import Path

import uharfbuzz as hb
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

FONT, OUT = Path("web/src/fonts/readex-pro.woff2"), Path("assets")
ICONS = dict(re.findall(r'\(\s*"([a-z-]+)",\s*r#"(.*?)"#,?\s*\)', Path("src/page/icons.rs").read_text(), re.S))
_fonts = {}


def shape(text, weight):
    if weight not in _fonts:
        font = instantiateVariableFont(TTFont(FONT), {"wght": weight})
        font.flavor = None
        data = io.BytesIO()
        font.save(data)
        _fonts[weight] = hb.Font(hb.Face(data.getvalue()))
    buffer = hb.Buffer()
    buffer.add_str(text)
    buffer.guess_segment_properties()
    hb.shape(_fonts[weight], buffer, {"kern": True})
    return _fonts[weight], buffer


def width(text, size, weight, tight=0):
    font, buffer = shape(text, weight)
    return sum(p.x_advance for p in buffer.glyph_positions) * size / font.face.upem + tight * size * len(text)


def words(text, x, y, size, fill, weight=400, tight=0):
    font, buffer = shape(text, weight)
    k, pen, d = size / font.face.upem, x, []
    for glyph, place in zip(buffer.glyph_infos, buffer.glyph_positions):
        at = lambda a, b, pen=pen, place=place: f"{pen + (place.x_offset + a) * k:.1f} {y - (place.y_offset + b) * k:.1f}"
        draw = hb.DrawFuncs()
        draw.set_move_to_func(lambda a, b, *_: d.append("M" + at(a, b)))
        draw.set_line_to_func(lambda a, b, *_: d.append("L" + at(a, b)))
        draw.set_quadratic_to_func(lambda a, b, c, e, *_: d.append(f"Q{at(a, b)} {at(c, e)}"))
        draw.set_cubic_to_func(lambda a, b, c, e, g, h, *_: d.append(f"C{at(a, b)} {at(c, e)} {at(g, h)}"))
        draw.set_close_path_func(lambda *_: d.append("Z"))
        font.draw_glyph(glyph.codepoint, draw, None)
        pen += place.x_advance * k + tight * size
    return f'<path fill="{fill}" d="{"".join(d)}"/>'


def icon(name, x, y, size, ink, lit):
    body = ICONS[name].replace('class="lit"', f'fill="{lit}"')
    return f'<svg x="{x}" y="{y}" width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" stroke="{ink}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">{body}</svg>'


def picture(name, w, h, title, body, style=""):
    calm = "@media (prefers-reduced-motion:reduce){*{animation:none!important}}"
    sheet = f"<style>{style}{calm}</style>" if style else ""
    (OUT / f"{name}.svg").write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="{title}"><title>{title}</title>{sheet}{body}</svg>\n'
    )


def banner():
    """The night, the name, and the watchman who walks his round without end."""
    art = (OUT / "icon.svg").read_text()
    defs = re.search(r"<defs>(.*?)</defs>", art, re.S)[1]
    walk = re.search(r'(<g class="walk">.*)<rect ', art, re.S)[1]
    night = '<linearGradient id="night" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#3a49b8"/><stop offset=".5" stop-color="#1f2774"/><stop offset="1" stop-color="#0d1140"/></linearGradient><clipPath id="edge"><rect width="1280" height="440" rx="30"/></clipPath>'
    style = ".walk{transform-origin:512px 512px;animation:walk 24s linear infinite}@keyframes walk{to{transform:rotate(1turn)}}"
    body = f'<defs>{night}{defs}</defs><g clip-path="url(#edge)"><rect width="1280" height="440" fill="url(#night)"/><g transform="translate(610 -166) scale(.76)">{walk}</g>'
    body += words("Ronde", 72, 196, 132, "#fff", 600, -0.035)
    body += words("Your Mac's night watchman.", 78, 262, 38, "#fff", 500, -0.01)
    body += words("It looks for viruses, ransomware and spies,", 78, 324, 26, "#ccd2ff", 350)
    body += words("then says in plain words what to do.", 78, 360, 26, "#ccd2ff", 350)
    picture("hero", 1280, 440, "Ronde. Your Mac's night watchman.", body + "</g>", style)


def button(name, label, fill, ink):
    size, weight = 25, 500
    w = round(width(label, size, weight) + 60)
    picture(name, w, 60, label, f'<rect width="{w}" height="60" rx="17" fill="{fill}"/>{words(label, 30, 39, size, ink, weight)}')


def module(name):
    """The app's own icon on its night tile: readable on a light page and on a dark one."""
    picture(f"module-{name}", 56, 56, name, f'<rect width="56" height="56" rx="16" fill="#2a3594"/>{icon(name, 12, 12, 32, "#fff", "#ffd48a")}')


banner()
button("button-website", "Open the website", "#ffd48a", "#1b2160")
button("button-download", "Download the app", "#4453d6", "#ffffff")
for name in ("files", "programs", "system", "spyware", "watchman", "network"):
    module(name)
