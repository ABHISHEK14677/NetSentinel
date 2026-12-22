"""Generate PNG application icons for Linux desktop integration (hicolor theme)."""

import os
from PIL import Image, ImageDraw


def create_shield_icons(assets_dir: str) -> str:
    """Create 256x256 main PNG and standard hicolor sizes (16..512)."""
    size = 512
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    shield_outer = [
        (256, 40),
        (72, 120),
        (72, 244),
        (92, 332),
        (148, 404),
        (256, 472),
        (364, 404),
        (420, 332),
        (440, 244),
        (440, 120),
    ]
    draw.polygon(shield_outer, fill=(232, 240, 254, 255), outline=(26, 115, 232, 255))

    for i in range(len(shield_outer)):
        p1 = shield_outer[i]
        p2 = shield_outer[(i + 1) % len(shield_outer)]
        draw.line([p1, p2], fill=(26, 115, 232, 255), width=28)

    cx, cy, r = 256, 244, 60
    draw.ellipse([cx - r, cy - r, cx + r, cy + r], fill=(26, 115, 232, 255))

    os.makedirs(assets_dir, exist_ok=True)
    main_png = os.path.join(assets_dir, "netsentinel.png")
    img.resize((256, 256), Image.Resampling.LANCZOS).save(main_png, format="PNG")

    for px in (16, 24, 32, 48, 64, 128, 256, 512):
        sized_dir = os.path.join(assets_dir, "icons", f"{px}x{px}", "apps")
        os.makedirs(sized_dir, exist_ok=True)
        img.resize((px, px), Image.Resampling.LANCZOS).save(
            os.path.join(sized_dir, "netsentinel.png"), format="PNG"
        )

    return main_png


if __name__ == "__main__":
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")
    main_icon = create_shield_icons(out_dir)
    print(f"Generated {main_icon} and hicolor icon sizes")
