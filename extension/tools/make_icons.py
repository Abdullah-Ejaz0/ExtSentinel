"""Draw the ExtSentinel toolbar icons (a shield with a check mark) as PNG files.

Chrome needs PNG icons at several sizes. Run from the repository root:
    py -3 extension/tools/make_icons.py
Requires Pillow (pip install pillow). Output: extension/icons/icon{16,32,48,128}.png
"""

from pathlib import Path

from PIL import Image, ImageDraw

SIZES = (16, 32, 48, 128)
SCALE = 8  # draw large, then shrink: smooth edges at every size
BLUE = (37, 99, 235, 255)
WHITE = (255, 255, 255, 255)
OUT = Path(__file__).resolve().parent.parent / "icons"


def shield(size: int) -> Image.Image:
    s = size * SCALE
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    m = s * 0.06  # margin
    top, bottom, left, right, mid = m, s - m, m * 1.6, s - m * 1.6, s / 2
    d.polygon([
        (mid, top), (right, top + s * 0.14), (right, s * 0.50),
        (mid + s * 0.22, s * 0.80), (mid, bottom), (mid - s * 0.22, s * 0.80),
        (left, s * 0.50), (left, top + s * 0.14),
    ], fill=BLUE)
    w = max(SCALE * 2, int(s * 0.09))
    d.line([(s * 0.32, s * 0.50), (s * 0.45, s * 0.63), (s * 0.69, s * 0.36)], fill=WHITE, width=w, joint="curve")
    return img.resize((size, size), Image.LANCZOS)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for size in SIZES:
        shield(size).save(OUT / f"icon{size}.png")
        print(f"wrote {OUT / f'icon{size}.png'}")
