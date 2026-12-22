"""Generate multi-resolution Windows .ico for NetSentinel."""

import os
from PIL import Image, ImageDraw


def create_shield_icon(output_path: str) -> None:
    size = 256
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Shield polygon matching dashboard SVG
    shield_outer = [
        (128, 20),
        (36, 60),
        (36, 122),
        (46, 166),
        (74, 202),
        (128, 236),
        (182, 202),
        (210, 166),
        (220, 122),
        (220, 60),
    ]
    draw.polygon(shield_outer, fill=(232, 240, 254, 255), outline=(26, 115, 232, 255))

    # Draw thick shield border
    for i in range(len(shield_outer)):
        p1 = shield_outer[i]
        p2 = shield_outer[(i + 1) % len(shield_outer)]
        draw.line([p1, p2], fill=(26, 115, 232, 255), width=14)

    # Inner core circle
    cx, cy, r = 128, 122, 30
    draw.ellipse([cx - r, cy - r, cx + r, cy + r], fill=(26, 115, 232, 255))

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    img.save(
        output_path,
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )


if __name__ == "__main__":
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "netsentinel.ico")
    create_shield_icon(out)
    print(f"Generated {out}")
