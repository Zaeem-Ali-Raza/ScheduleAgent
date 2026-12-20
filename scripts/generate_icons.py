from pathlib import Path
from PIL import Image, ImageDraw

ICONS_DIR = Path("static/icons")
ICONS_DIR.mkdir(parents=True, exist_ok=True)

def create_icon(size: int, output_path: Path):
    # Blue gradient/solid background with rounded corners
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    margin = int(size * 0.05)
    radius = int(size * 0.22)
    # Background rounded rectangle
    draw.rounded_rectangle(
        [margin, margin, size - margin, size - margin],
        radius=radius,
        fill=(37, 99, 235, 255) # Primary #2563eb
    )

    # Draw Calendar symbol inside
    cal_top = int(size * 0.26)
    cal_bottom = int(size * 0.74)
    cal_left = int(size * 0.26)
    cal_right = int(size * 0.74)

    # Calendar white body
    draw.rounded_rectangle(
        [cal_left, cal_top, cal_right, cal_bottom],
        radius=int(size * 0.08),
        fill=(255, 255, 255, 255)
    )

    # Calendar header bar (red/coral)
    bar_height = int((cal_bottom - cal_top) * 0.28)
    draw.rounded_rectangle(
        [cal_left, cal_top, cal_right, cal_top + bar_height],
        radius=int(size * 0.06),
        fill=(239, 68, 68, 255)
    )

    # Calendar grid dots
    dot_radius = max(2, int(size * 0.025))
    grid_start_y = cal_top + bar_height + int(size * 0.06)
    spacing_x = int((cal_right - cal_left) / 4)
    spacing_y = int((cal_bottom - grid_start_y) / 3)

    for row in range(2):
        for col in range(3):
            cx = cal_left + spacing_x * (col + 1)
            cy = grid_start_y + spacing_y * (row + 0.5)
            draw.ellipse([cx - dot_radius, cy - dot_radius, cx + dot_radius, cy + dot_radius], fill=(100, 116, 139, 255))

    img.save(str(output_path), "PNG")
    print(f"[OK] Generated PWA Icon: {output_path} ({size}x{size})")

if __name__ == "__main__":
    create_icon(192, ICONS_DIR / "icon-192.png")
    create_icon(512, ICONS_DIR / "icon-512.png")
