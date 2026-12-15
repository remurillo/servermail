#!/usr/bin/env python3
"""Generate all Tauri desktop and Web UI icons for ServerMail from assets/servermail-icon.svg."""
import os
import pathlib
import shutil
import subprocess
import tempfile
from PIL import Image

ROOT = pathlib.Path(__file__).resolve().parent.parent
SVG_SRC = ROOT / "assets" / "servermail-icon.svg"
MASTER_PNG = ROOT / "assets" / "servermail-icon-1024.png"
TAURI_ICONS = ROOT / "desktop" / "src-tauri" / "icons"
WEB_DIST = ROOT / "web" / "dist"


def render_master_png():
    svg = SVG_SRC.read_text(encoding="utf-8")
    html = f"""<!doctype html>
<html><head><style>
* {{ margin: 0; padding: 0; }}
html, body {{ width: 512px; height: 512px; background: transparent !important; overflow: hidden; }}
svg {{ display: block; width: 512px; height: 512px; }}
</style></head><body>{svg}</body></html>"""
    with tempfile.TemporaryDirectory() as td:
        html_path = os.path.join(td, "icon.html")
        pathlib.Path(html_path).write_text(html, encoding="utf-8")
        subprocess.run([
            "google-chrome",
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--default-background-color=00000000",
            "--force-device-scale-factor=2",
            "--window-size=512,512",
            f"--screenshot={MASTER_PNG}",
            f"file://{html_path}",
        ], check=True)


def save_resized(img: Image.Image, size: int, dst: pathlib.Path):
    dst.parent.mkdir(parents=True, exist_ok=True)
    resized = img.resize((size, size), Image.Resampling.LANCZOS)
    resized.save(dst, format="PNG", optimize=True)


def main():
    if not MASTER_PNG.exists() or SVG_SRC.stat().st_mtime > MASTER_PNG.stat().st_mtime:
        render_master_png()

    img = Image.open(MASTER_PNG).convert("RGBA")

    # Tauri desktop icons
    TAURI_ICONS.mkdir(parents=True, exist_ok=True)
    save_resized(img, 32, TAURI_ICONS / "32x32.png")
    save_resized(img, 128, TAURI_ICONS / "128x128.png")
    save_resized(img, 256, TAURI_ICONS / "128x128@2x.png")
    save_resized(img, 512, TAURI_ICONS / "icon.png")
    img.save(
        TAURI_ICONS / "icon.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )

    # Web UI assets (embedded in Go binary and synced to desktop/src)
    WEB_DIST.mkdir(parents=True, exist_ok=True)
    shutil.copy2(SVG_SRC, WEB_DIST / "favicon.svg")
    save_resized(img, 32, WEB_DIST / "favicon-32x32.png")
    save_resized(img, 180, WEB_DIST / "apple-touch-icon.png")
    save_resized(img, 192, WEB_DIST / "icon-192.png")
    save_resized(img, 512, WEB_DIST / "icon-512.png")
    img.save(
        WEB_DIST / "favicon.ico",
        format="ICO",
        sizes=[(16, 16), (32, 32), (48, 48)],
    )

    print("Generated all Tauri & Web icons successfully.")


if __name__ == "__main__":
    main()
