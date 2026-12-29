"""Make the Play Store graphics from the app logo.

Run from the project root:
    python scripts/make-store-graphics.py

Output goes to store-graphics/:
    feature-graphic.png   1024 x 500   (required by Play Console)
    icon-512.png          512 x 512    (required by Play Console)
    icon-192.png          192 x 192    (small icon)
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
LOGO = ROOT / "public" / "app-logo.png"
OUT = ROOT / "store-graphics"
FONT_BOLD = Path("C:/Windows/Fonts/segoeuib.ttf")
FONT_REG = Path("C:/Windows/Fonts/segoeui.ttf")


def font(path: Path, size: int):
    try:
        return ImageFont.truetype(str(path), size)
    except OSError:
        return ImageFont.load_default()


def vertical_gradient(size, top, bottom):
    image = Image.new("RGB", size, top)
    draw = ImageDraw.Draw(image)
    width, height = size
    for y in range(height):
        t = y / max(height - 1, 1)
        color = tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3))
        draw.line([(0, y), (width, y)], fill=color)
    return image


def feature_graphic():
    width, height = 1024, 500
    canvas = vertical_gradient((width, height), (8, 47, 73), (2, 6, 23))
    draw = ImageDraw.Draw(canvas, "RGBA")

    # Soft glow behind the logo.
    for radius in range(210, 20, -10):
        alpha = int(6 + (210 - radius) * 0.22)
        draw.ellipse(
            [250 - radius, height // 2 - radius, 250 + radius, height // 2 + radius],
            fill=(16, 185, 129, alpha),
        )

    logo = Image.open(LOGO).convert("RGBA")
    logo.thumbnail((240, 240), Image.LANCZOS)
    tile_size = 280
    tile = Image.new("RGBA", (tile_size, tile_size), (0, 0, 0, 0))
    tile.paste(logo, ((tile_size - logo.width) // 2, (tile_size - logo.height) // 2), logo)
    mask = Image.new("L", (tile_size, tile_size), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, tile_size - 1, tile_size - 1], radius=44, fill=255)
    tile.putalpha(Image.composite(tile.getchannel("A"), mask, mask))
    canvas.paste(tile, (250 - tile_size // 2, height // 2 - tile_size // 2), tile)
    draw.rounded_rectangle(
        [250 - tile_size // 2, height // 2 - tile_size // 2, 250 + tile_size // 2, height // 2 + tile_size // 2],
        radius=44,
        outline=(52, 211, 153, 200),
        width=3,
    )

    title_font = font(FONT_BOLD, 66)
    sub_font = font(FONT_REG, 28)
    tag_font = font(FONT_BOLD, 22)

    draw.text((440, 150), "Aegis Guard", font=title_font, fill=(255, 255, 255))
    draw.text((444, 240), "Secure chat with live AI threat checks", font=sub_font, fill=(191, 219, 254))
    draw.rounded_rectangle([444, 316, 444 + 470, 316 + 54], radius=27, fill=(6, 78, 59, 235))
    draw.rounded_rectangle([444, 316, 444 + 470, 316 + 54], radius=27, outline=(52, 211, 153, 255), width=2)
    draw.text((470, 331), "Blocks scam links  -  Warns on vishing calls", font=tag_font, fill=(209, 250, 229))

    canvas.save(OUT / "feature-graphic.png")
    print("wrote feature-graphic.png", canvas.size)


def icons():
    logo = Image.open(LOGO).convert("RGBA")
    for size in (512, 192):
        canvas = Image.new("RGBA", (size, size), (2, 6, 23, 255))
        inner = logo.copy()
        inner.thumbnail((int(size * 0.86), int(size * 0.86)), Image.LANCZOS)
        canvas.paste(inner, ((size - inner.width) // 2, (size - inner.height) // 2), inner)
        canvas.convert("RGB").save(OUT / f"icon-{size}.png")
        print("wrote", f"icon-{size}.png", canvas.size)


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    feature_graphic()
    icons()
