#!/usr/bin/env python3
"""Render demo/testreach-demo.gif from demo/transcript.txt.

Terminal-style frames: lines appear in small batches, verdict lines are
colored, and the final frame holds. Requires Pillow (demo tooling only;
the product itself has zero runtime dependencies).
"""

import os
import textwrap

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRANSCRIPT = os.path.join(ROOT, "demo", "transcript.txt")
OUT = os.path.join(ROOT, "demo", "testreach-demo.gif")

WIDTH, HEIGHT = 960, 600
BG = (13, 17, 23)
FG = (201, 209, 217)
DIM = (139, 148, 158)
GREEN = (63, 185, 80)
RED = (248, 81, 73)
YELLOW = (210, 153, 34)
CYAN = (88, 166, 255)
FONT_SIZE = 17
LINE_H = 24
MARGIN = 28
MAX_CHARS = 88


def load_font():
    candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    ]
    for path in candidates:
        if os.path.exists(path):
            return ImageFont.truetype(path, FONT_SIZE)
    return ImageFont.load_default()


def color_for(line):
    if line.startswith("$"):
        return CYAN
    if "DENY" in line:
        return RED
    if "REVIEW" in line:
        return YELLOW
    if "PASS" in line:
        return GREEN
    if line.strip().startswith("-"):
        return DIM
    return FG


def main():
    with open(TRANSCRIPT, encoding="utf-8") as fh:
        raw_lines = fh.read().rstrip("\n").split("\n")
    lines = []
    for line in raw_lines:
        wrapped = textwrap.wrap(
            line, MAX_CHARS, subsequent_indent="    ", break_long_words=False
        )
        lines.extend(wrapped if wrapped else [""])

    font = load_font()
    visible = (HEIGHT - 2 * MARGIN) // LINE_H

    # Reveal a few lines per frame; scroll so the newest line is visible.
    steps = []
    shown = 0
    while shown < len(lines):
        shown = min(len(lines), shown + 3)
        steps.append(shown)
    frames = []
    durations = []
    for shown in steps:
        frame = Image.new("RGB", (WIDTH, HEIGHT), BG)
        draw = ImageDraw.Draw(frame)
        start = max(0, shown - visible)
        y = MARGIN
        for line in lines[start:shown]:
            draw.text((MARGIN, y), line, font=font, fill=color_for(line))
            y += LINE_H
        frames.append(frame)
        durations.append(420)
    # Hold the final frame, then loop.
    durations[-1] = 3200

    frames[0].save(
        OUT,
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )
    print(f"wrote {OUT}: {len(frames)} frames, {len(lines)} lines")


if __name__ == "__main__":
    main()
