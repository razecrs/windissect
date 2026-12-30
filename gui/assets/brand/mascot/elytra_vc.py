"""Draws the Elytra mascot in VectorCraft (headless) and exports SVG + PNG.

Like Ferris, the Go gopher and Clawd: one simple creature in the brand colour with a face,
nothing else. Beetle hints only: a seam down the back where the wing cases (elytra) meet,
at the logo's blade angle, and two short antennae. Flat colours, no glow, no shine.

usage: python -I elytra_vc.py <out-name> [pose]     pose: idle wave happy wow sleep winter pixel
"""
import math, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vcmcp import VC
HERE = os.path.dirname(os.path.abspath(__file__))

BODY, DARK, INK, EYE = "#5b84f7", "#2f4fc0", "#0e1220", "#ffffff"
HAT, HAT_DARK, FROST, FROST_EDGE = "#d94848", "#a8323e", "#f1f4f9", "#c2cde0"

SHELL = "M60 352 C 60 222, 150 140, 256 140 C 362 140, 452 222, 452 352 C 452 412, 402 436, 256 436 C 110 436, 60 412, 60 352 Z"


def xl(y):  # blade angle (logo slope -56/256)
    return 272 - 0.21875 * (y - 200)


def ellipse_d(cx, cy, rx, ry, rot=0.0):
    k = 0.5522847498
    pts = [(rx, 0), (rx, ry * k), (rx * k, ry), (0, ry), (-rx * k, ry), (-rx, ry * k), (-rx, 0), (-rx, -ry * k),
           (-rx * k, -ry), (0, -ry), (rx * k, -ry), (rx, -ry * k), (rx, 0)]
    c, s = math.cos(math.radians(rot)), math.sin(math.radians(rot))
    P = [(cx + x * c - y * s, cy + x * s + y * c) for x, y in pts]
    d = f"M{P[0][0]:.2f} {P[0][1]:.2f}"
    for i in range(1, 13, 3):
        d += " C " + ", ".join(f"{P[j][0]:.2f} {P[j][1]:.2f}" for j in (i, i + 1, i + 2))
    return d + " Z"


class Draw:
    def __init__(self, v):
        self.v = v

    def path(self, d, **kw):
        return self.v.tool("draw_path", d=d, **kw)["id"]

    def clip(self, ids, clip_d):
        cid = self.path(clip_d, fill="#000000", stroke="none")
        return self.v.run("object.clippingMask.make", ids=ids + [cid])["id"]


def face(D, eyes, mouth, cy=318):
    for x in (206, 306):
        if eyes in ("open", "wow"):
            r = (24, 30) if eyes == "open" else (28, 34)
            D.path(ellipse_d(x, cy, *r), fill=INK, stroke="none")
            D.path(ellipse_d(x + 8, cy - 11, 8.5, 8.5), fill=EYE, stroke="none")
        elif eyes == "happy":
            D.path(f"M{x-20} {cy+8} Q{x} {cy-22} {x+20} {cy+8}", fill="none", stroke=INK, strokeWidth=12, cap="round")
        elif eyes == "shut":
            D.path(f"M{x-20} {cy} Q{x} {cy+15} {x+20} {cy}", fill="none", stroke=INK, strokeWidth=10, cap="round")
    if mouth == "smile":
        D.path(f"M240 {cy+48} Q256 {cy+62} 272 {cy+48}", fill="none", stroke=INK, strokeWidth=9, cap="round")
    elif mouth == "grin":
        D.path(f"M230 {cy+42} Q256 {cy+80} 282 {cy+42} Z", fill=INK, stroke=INK, strokeWidth=5, join="round")
    elif mouth == "o":
        D.path(ellipse_d(256, cy + 56, 10, 13), fill=INK, stroke="none")


def winter_hat(D):
    """Flat knitted winter beanie with folded ribbed cuff and pom-pom, perched between the antennae."""
    dome = "M208 144 C 208 89, 228 66, 256 66 C 284 66, 304 89, 304 144 Z"
    D.path(dome, fill=HAT, stroke="none")
    # Subtle darker vertical knit ribs on the dome
    D.clip([
        D.path("M232 68 Q226 104 226 144", fill="none", stroke=HAT_DARK, strokeWidth=5, cap="round"),
        D.path("M256 66 L256 144", fill="none", stroke=HAT_DARK, strokeWidth=5, cap="round"),
        D.path("M280 68 Q286 104 286 144", fill="none", stroke=HAT_DARK, strokeWidth=5, cap="round"),
        # Clean fair-isle frost band with clear red above and below
        D.path("M200 100 Q256 92 312 100 L312 114 Q256 106 200 114 Z", fill=FROST, stroke="none"),
    ], dome)
    # Pom-pom on top
    D.path(ellipse_d(256, 54, 17, 17), fill=FROST, stroke=FROST_EDGE, strokeWidth=3)
    # Folded ribbed cuff resting snugly on the crown
    cuff = "M198 145 C 198 132, 206 128, 218 128 Q256 122 294 128 C 306 128, 314 132, 314 145 C 314 157, 306 161, 294 161 Q256 155 218 161 C 206 161, 198 157, 198 145 Z"
    D.path(cuff, fill=FROST, stroke=FROST_EDGE, strokeWidth=3)
    for rx in (216, 229, 242, 256, 270, 283, 296):
        D.path(f"M{rx} 131 L{rx} 156", fill="none", stroke=FROST_EDGE, strokeWidth=3, cap="round")


def winter_scarf(D):
    """Flat winter scarf wrapped below the smile with a neat knot and hanging striped tail."""
    # Main wrap hugging the lower belly (slightly wider than the shell curve so it wraps around)
    wrap_clip = "M66 379 C 122 404, 390 404, 446 379 C 448 403, 436 419, 412 426 C 358 438, 154 438, 100 426 C 76 419, 64 403, 66 379 Z"
    D.path(wrap_clip, fill=HAT, stroke="none")
    # Crisp frost and berry stripes along the wrap
    D.clip([
        D.path("M60 403 Q256 425 452 403", fill="none", stroke=FROST, strokeWidth=8, cap="round"),
        D.path("M70 418 Q256 439 442 418", fill="none", stroke=HAT_DARK, strokeWidth=6, cap="round"),
    ], wrap_clip)
    # Shorter back tail peeking behind the main tail
    tail_back = "M304 420 L328 418 L338 456 C 340 462, 334 466, 326 466 L314 466 C 306 466, 302 462, 302 456 Z"
    D.path(tail_back, fill=HAT_DARK, stroke="none")
    D.clip([
        D.path("M298 444 L344 440", fill="none", stroke=FROST, strokeWidth=6, cap="butt"),
    ], tail_back)
    # Front hanging tail
    tail = "M318 412 L356 408 L368 461 C 370 467, 364 471, 356 471 L334 471 C 326 471, 322 467, 322 461 Z"
    D.path(tail, fill=HAT, stroke="none")
    D.clip([
        D.path("M318 446 L372 442", fill="none", stroke=FROST, strokeWidth=8, cap="butt"),
        D.path("M318 459 L372 455", fill="none", stroke=HAT_DARK, strokeWidth=5, cap="butt"),
    ], tail)
    # Short cozy fringe on the front tail (berry outline makes it crisp on light and dark themes)
    for fx in (330, 342, 354, 364):
        D.path(f"M{fx} 471 L{fx + 1} 481", fill="none", stroke=FROST_EDGE, strokeWidth=7.5, cap="round")
        D.path(f"M{fx} 471 L{fx + 1} 481", fill="none", stroke=FROST, strokeWidth=4.5, cap="round")
    # Cozy knot at the right chin where wrap meets tail
    D.path(ellipse_d(334, 412, 24, 16, -8), fill=HAT_DARK, stroke="none")
    D.path(ellipse_d(333, 410, 21, 13, -8), fill=HAT, stroke="none")
    D.path("M320 412 Q333 418 346 409", fill="none", stroke=HAT_DARK, strokeWidth=4, cap="round")


def build(v, pose="idle"):
    D = Draw(v)
    v.run("file.new", width=512, height=512, units="Pixels", backgroundContents="transparent")
    # stubby feet and arm nubs
    for x in (182, 330):
        D.path(ellipse_d(x, 436, 42, 20), fill=DARK, stroke="none")
    D.path(ellipse_d(66, 366, 22, 34, 24), fill=DARK, stroke="none")
    D.path(ellipse_d(452, 290, 22, 36, 34) if pose == "wave" else ellipse_d(446, 366, 22, 34, -24), fill=DARK, stroke="none")
    # short antennae
    for d in ("M214 150 C 206 118, 190 100, 168 94", "M298 150 C 306 118, 322 100, 344 94"):
        D.path(d, fill="none", stroke=DARK, strokeWidth=14, cap="round")
    for x in (166, 346):
        D.path(ellipse_d(x, 93, 14, 14), fill=DARK, stroke="none")
    # body + the seam where the wing cases meet
    D.path(SHELL, fill=BODY, stroke="none")
    D.clip([D.path(f"M{xl(120):.1f} 120 L{xl(262):.1f} 262", fill="none", stroke=DARK, strokeWidth=11, cap="round")], SHELL)

    if pose == "winter":
        winter_hat(D)
        winter_scarf(D)

    eyes, mouth = {"idle": ("open", "smile"), "wave": ("happy", "grin"), "happy": ("happy", "grin"),
                   "wow": ("wow", "o"), "sleep": ("shut", "o"), "winter": ("open", "smile")}[pose]
    face(D, eyes, mouth)


# Clawd-style pixel version (16 x 14). B body, D dark, E eye, W eye glint, S seam.
PIXELS = [
    "....D......D....",
    ".....D....D.....",
    "....BBBBBSBB....",
    "...BBBBBBSBBB...",
    "..BBBBBBSBBBBB..",
    "..BBBBBBSBBBBB..",
    ".DBBBBBBBBBBBBD.",
    "D.BBEWBBBBEWBB.D",
    "..BBEEBBBBEEBB..",
    "..BBBBBBBBBBBB..",
    ".DBBBBBEEBBBBBD.",
    "D.BBBBBBBBBBBB.D",
    "...BBBBBBBBBB...",
    "...DD......DD...",
]


def build_pixel(v):
    D = Draw(v)
    v.run("file.new", width=512, height=512, units="Pixels", backgroundContents="transparent")
    c, ox, oy = 30, 16, 46
    col = {"B": BODY, "D": DARK, "E": INK, "W": EYE, "S": DARK}
    for r, row in enumerate(PIXELS):
        for k, ch in enumerate(row):
            if ch in col:
                x, y = ox + k * c, oy + r * c
                D.path(f"M{x} {y} L{x+c} {y} L{x+c} {y+c} L{x} {y+c} Z", fill=col[ch], stroke="none")


if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else "elytra"
    pose = sys.argv[2] if len(sys.argv) > 2 else "idle"
    v = VC()
    try:
        build_pixel(v) if pose == "pixel" else build(v, pose)
        v.tool("export", path=os.path.join(HERE, name + ".svg"))
        v.tool("export", path=os.path.join(HERE, name + ".png"), options={"ppi": 72, "background": "transparent"})
        print("ok", name)
    finally:
        v.close()
