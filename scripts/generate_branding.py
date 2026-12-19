#!/usr/bin/env python3
"""Generate ShelbyThrone branding artifacts from the vector source.

The single source of truth is ``resources/branding/shelbythrone.svg``. The
script rasterizes it with headless Chrome (no extra Python packages beyond
Pillow are needed), downscales it with Pillow and builds multi-size ICO files.

Run with a Python environment that has Pillow installed::

    python scripts/generate_branding.py

Optional flags:
    --chrome PATH   explicit path to chrome.exe (or set CHROME_PATH)
    --no-copy       only write resources/branding, do not touch native/assets
    --qa            also write preview sheets into qa/screenshots-native/branding/

Outputs (resources/branding):
    shelbythrone.svg (source), brand-glyph.svg (theme-tinted app glyph),
    shelbythrone.png (512), shelbythrone-256.png, shelbythrone-128.png,
    shelbythrone-64.png, shelbythrone-32.png,
    shelbythrone.ico (16/24/32/48/64/128/256), tray.png, tray.ico (32)
Copies:
    native/assets/branding/{icon.ico,icon.png,icon-256.png,icon-128.png,icon-64.png,
                            icon-32.png,logo.svg,logo-glyph.svg,tray.png,tray.ico}
    native/ui/assets/{icon.png,brand-mark.png,brand-glyph.svg,tray*.png}

Chrome is needed only for this optional branding regeneration, not for building
or running the ShelbyThrone app itself.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageFilter

ROOT = Path(__file__).resolve().parent.parent
BRAND_DIR = ROOT / "resources" / "branding"
SVG_PATH = BRAND_DIR / "shelbythrone.svg"
GLYPH_PATH = BRAND_DIR / "brand-glyph.svg"
TRAY_ON_SVG = BRAND_DIR / "tray-on.svg"
TRAY_OFF_SVG = BRAND_DIR / "tray-off.svg"
NATIVE_BRAND_DIR = ROOT / "native" / "assets" / "branding"
NATIVE_UI_ASSETS = ROOT / "native" / "ui" / "assets"
QA_DIR = ROOT / "qa" / "screenshots-native" / "branding"

MASTER_SIZE = 512
ICO_SIZES = [16, 24, 32, 48, 64, 128, 256]
PNG_SIZES = [256, 128, 64, 32]
TRAY_SIZE = 32

CHROME_CANDIDATES = [
    os.environ.get("CHROME_PATH", ""),
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    shutil.which("chrome.exe") or "",
    shutil.which("chromium") or "",
    shutil.which("chromium-browser") or "",
    shutil.which("google-chrome") or "",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]


def find_chrome(explicit: str | None) -> Path:
    if explicit:
        candidates = [explicit]
    else:
        candidates = CHROME_CANDIDATES
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return Path(candidate)
    raise SystemExit(
        "Chrome/Chromium not found. Pass --chrome <path> or set CHROME_PATH."
    )


def render_svg_png(chrome: Path, vector: Path, size: int) -> Image.Image:
    """Rasterize a square SVG with a transparent background using headless Chrome."""
    if not vector.is_file():
        raise SystemExit(f"Vector source is missing: {vector}")
    with tempfile.TemporaryDirectory(prefix="shelby-brand-") as tmp:
        tmp_dir = Path(tmp)
        shot = tmp_dir / "master.png"
        profile = tmp_dir / "chrome-profile"
        url = vector.as_uri()
        cmd = [
            str(chrome),
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            "--no-first-run",
            "--no-default-browser-check",
            "--force-device-scale-factor=1",
            "--default-background-color=00000000",
            f"--window-size={size},{size}",
            f"--user-data-dir={profile}",
            f"--screenshot={shot}",
            url,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if not shot.is_file() or shot.stat().st_size == 0:
            raise SystemExit(
                "Chrome did not produce a screenshot.\n"
                f"exit={proc.returncode}\nstdout={proc.stdout}\nstderr={proc.stderr}"
            )
        with Image.open(shot) as opened:
            image = opened.convert("RGBA")
    if image.size != (size, size):
        raise SystemExit(
            f"Unexpected image size {image.size}; expected {(size, size)}"
        )
    corner = image.getpixel((0, 0))
    if corner[3] != 0:
        raise SystemExit(
            "Master background is not transparent (is --default-background-color supported?)."
        )
    return image


def render_master_png(chrome: Path) -> Image.Image:
    """Rasterize the main 512×512 brand mark with a transparent background."""
    return render_svg_png(chrome, SVG_PATH, MASTER_SIZE)


def resize_icon(master: Image.Image, size: int) -> Image.Image:
    """High quality downscale; tiny sizes get a gentle RGB sharpen."""
    frame = master.resize((size, size), Image.LANCZOS)
    if size <= 32:
        alpha = frame.getchannel("A")
        rgb = frame.convert("RGB").filter(
            ImageFilter.UnsharpMask(radius=0.7, percent=55, threshold=2)
        )
        frame = rgb.convert("RGBA")
        frame.putalpha(alpha)
    return frame


def _png_bytes(image: Image.Image) -> bytes:
    buffer = io.BytesIO()
    image.save(buffer, format="PNG", optimize=True)
    return buffer.getvalue()


def _bmp_frame(image: Image.Image) -> bytes:
    """32-bit bottom-up DIB (BITMAPINFOHEADER + XOR bitmap + AND mask)."""
    width, height = image.size
    pixels = image.load()
    xor = bytearray()
    for y in range(height - 1, -1, -1):
        for x in range(width):
            r, g, b, a = pixels[x, y]
            xor += bytes((b, g, r, a))
    and_row = ((width + 31) // 32) * 4
    and_mask = bytearray()
    for y in range(height - 1, -1, -1):
        row = bytearray(and_row)
        for x in range(width):
            if pixels[x, y][3] < 8:
                row[x // 8] |= 0x80 >> (x % 8)
        and_mask += row
    header = struct.pack(
        "<IiiHHIIiiII",
        40,  # biSize
        width,
        height * 2,  # XOR + AND
        1,  # planes
        32,  # bit count
        0,  # BI_RGB
        len(xor) + len(and_mask),
        0,
        0,
        0,
        0,
    )
    return header + bytes(xor) + bytes(and_mask)


def build_ico(frames: list[Image.Image]) -> bytes:
    """Pack frames into an ICO. 256px is PNG-compressed, smaller ones are DIBs."""
    entries: list[tuple[Image.Image, bytes]] = []
    for frame in frames:
        if frame.width >= 256:
            data = _png_bytes(frame)
        else:
            data = _bmp_frame(frame)
        entries.append((frame, data))
    header = struct.pack("<HHH", 0, 1, len(entries))
    directory = bytearray()
    offset = 6 + 16 * len(entries)
    for frame, data in entries:
        width, height = frame.size
        directory += struct.pack(
            "<BBBBHHII",
            width if width < 256 else 0,
            height if height < 256 else 0,
            0,
            0,
            1,
            32,
            len(data),
            offset,
        )
        offset += len(data)
    return header + bytes(directory) + b"".join(data for _, data in entries)


def validate_ico(path: Path, expected_sizes: list[int]) -> None:
    raw = path.read_bytes()
    reserved, kind, count = struct.unpack_from("<HHH", raw, 0)
    if (reserved, kind, count) != (0, 1, len(expected_sizes)):
        raise SystemExit(f"{path.name}: bad ICONDIR header {(reserved, kind, count)}")
    for index in range(count):
        w, h, colors, res, planes, bits, size, offset = struct.unpack_from(
            "<BBBBHHII", raw, 6 + 16 * index
        )
        dw, dh = w or 256, h or 256
        if size <= 0 or offset + size > len(raw):
            raise SystemExit(f"{path.name}: entry {index} points outside the file")
        payload = raw[offset : offset + size]
        if not (payload.startswith(b"\x89PNG\r\n\x1a\n") or len(payload) >= 40):
            raise SystemExit(f"{path.name}: entry {index} is neither PNG nor DIB")
    # Independent check: Pillow must be able to reopen every frame.
    with Image.open(path) as ico:
        sizes = {size[0] for size in ico.info.get("sizes", set())} or {
            size[0] for size in ico.sizes
        }
        missing = [size for size in expected_sizes if size not in sizes]
        if missing:
            raise SystemExit(f"{path.name}: Pillow sees no frames for sizes {missing}")
        for size in expected_sizes:
            frame = ico.ico.getimage((size, size)).convert("RGBA")
            if frame.size != (size, size):
                raise SystemExit(f"{path.name}: frame {size} has size {frame.size}")
            if frame.getpixel((size // 2, size // 2))[3] == 0:
                raise SystemExit(f"{path.name}: frame {size} is empty in the centre")
            # Lanczos ringing may leave a few alpha units in the corner.
            if frame.getpixel((0, 0))[3] > 8:
                raise SystemExit(f"{path.name}: frame {size} has no transparent corner")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_preview_sheets(master: Image.Image) -> None:
    QA_DIR.mkdir(parents=True, exist_ok=True)
    samples = [128, 64, 48, 32, 24, 16]
    width = 24 + sum(size + 20 for size in samples)
    row_height = 160

    def row(background: tuple[int, int, int, int]) -> Image.Image:
        strip = Image.new("RGBA", (width, row_height), background)
        x = 20
        for size in samples:
            icon = resize_icon(master, size)
            strip.alpha_composite(icon, (x, (row_height - size) // 2))
            x += size + 20
        return strip

    dark = row((26, 26, 28, 255))
    light = row((243, 243, 243, 255))
    sheet = Image.new("RGBA", (width, row_height * 2), (0, 0, 0, 255))
    sheet.paste(dark, (0, 0))
    sheet.paste(light, (0, row_height))
    sheet.save(QA_DIR / "branding-sizes.png")

    tray = resize_icon(master, 32)
    zoom = tray.resize((32 * 8, 32 * 8), Image.NEAREST)
    tray_sheet = Image.new("RGBA", (32 * 8 * 2 + 60, 32 * 8 + 40), (0, 0, 0, 255))
    tray_sheet.paste(Image.new("RGBA", (32 * 8 + 20, 32 * 8 + 40), (26, 26, 28, 255)), (0, 0))
    tray_sheet.paste(
        Image.new("RGBA", (32 * 8 + 20, 32 * 8 + 40), (243, 243, 243, 255)),
        (32 * 8 + 30, 0),
    )
    tray_sheet.alpha_composite(zoom, (10, 20))
    tray_sheet.alpha_composite(zoom, (32 * 8 + 40, 20))
    tray_sheet.save(QA_DIR / "branding-tray-32px.png")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chrome", default=None, help="path to chrome.exe / chromium")
    parser.add_argument("--no-copy", action="store_true", help="skip copies into native/assets/branding")
    parser.add_argument("--qa", action="store_true", help="write preview sheets to qa/screenshots-native/branding")
    args = parser.parse_args()

    chrome = find_chrome(args.chrome)
    BRAND_DIR.mkdir(parents=True, exist_ok=True)
    master = render_master_png(chrome)

    # --- PNG set ---------------------------------------------------------
    png_files: dict[int, Path] = {}
    master_path = BRAND_DIR / "shelbythrone.png"
    master.save(master_path, format="PNG", optimize=True)
    for size in PNG_SIZES:
        target = BRAND_DIR / f"shelbythrone-{size}.png"
        resize_icon(master, size).save(target, format="PNG", optimize=True)
        png_files[size] = target

    # --- Main ICO (16..256) ---------------------------------------------
    ico_frames = [resize_icon(master, size) for size in ICO_SIZES]
    ico_path = BRAND_DIR / "shelbythrone.ico"
    ico_path.write_bytes(build_ico(ico_frames))
    validate_ico(ico_path, ICO_SIZES)

    # --- Tray (32px) -----------------------------------------------------
    tray_png = BRAND_DIR / "tray.png"
    tray_on = render_svg_png(chrome, TRAY_ON_SVG, 64)
    tray_off = render_svg_png(chrome, TRAY_OFF_SVG, 64)
    tray_on_path = BRAND_DIR / "tray-on.png"
    tray_off_path = BRAND_DIR / "tray-off.png"
    tray_on.save(tray_on_path, format="PNG", optimize=True)
    tray_off.save(tray_off_path, format="PNG", optimize=True)
    resize_icon(tray_off, TRAY_SIZE).save(tray_png, format="PNG", optimize=True)
    tray_ico = BRAND_DIR / "tray.ico"
    tray_ico.write_bytes(build_ico([resize_icon(master, TRAY_SIZE)]))
    validate_ico(tray_ico, [TRAY_SIZE])
    tray_on_ico = BRAND_DIR / "tray-on.ico"
    tray_off_ico = BRAND_DIR / "tray-off.ico"
    tray_on_ico.write_bytes(build_ico([resize_icon(tray_on, TRAY_SIZE)]))
    tray_off_ico.write_bytes(build_ico([resize_icon(tray_off, TRAY_SIZE)]))
    validate_ico(tray_on_ico, [TRAY_SIZE])
    validate_ico(tray_off_ico, [TRAY_SIZE])

    # --- Copies ----------------------------------------------------------
    if not args.no_copy:
        NATIVE_BRAND_DIR.mkdir(parents=True, exist_ok=True)
        copies = {
            ico_path: NATIVE_BRAND_DIR / "icon.ico",
            master_path: NATIVE_BRAND_DIR / "icon.png",
            png_files[256]: NATIVE_BRAND_DIR / "icon-256.png",
            png_files[128]: NATIVE_BRAND_DIR / "icon-128.png",
            png_files[64]: NATIVE_BRAND_DIR / "icon-64.png",
            png_files[32]: NATIVE_BRAND_DIR / "icon-32.png",
            SVG_PATH: NATIVE_BRAND_DIR / "logo.svg",
            GLYPH_PATH: NATIVE_BRAND_DIR / "logo-glyph.svg",
            tray_png: NATIVE_BRAND_DIR / "tray.png",
            tray_ico: NATIVE_BRAND_DIR / "tray.ico",
            tray_on_path: NATIVE_BRAND_DIR / "tray-on.png",
            tray_off_path: NATIVE_BRAND_DIR / "tray-off.png",
            tray_on_ico: NATIVE_BRAND_DIR / "tray-on.ico",
            tray_off_ico: NATIVE_BRAND_DIR / "tray-off.ico",
        }
        for source, target in copies.items():
            shutil.copyfile(source, target)
        NATIVE_UI_ASSETS.mkdir(parents=True, exist_ok=True)
        ui_copies = {
            master_path: NATIVE_UI_ASSETS / "icon.png",
            png_files[256]: NATIVE_UI_ASSETS / "brand-mark.png",
            GLYPH_PATH: NATIVE_UI_ASSETS / "brand-glyph.svg",
            tray_png: NATIVE_UI_ASSETS / "tray.png",
            tray_on_path: NATIVE_UI_ASSETS / "tray-on.png",
            tray_off_path: NATIVE_UI_ASSETS / "tray-off.png",
        }
        for source, target in ui_copies.items():
            shutil.copyfile(source, target)

    if args.qa:
        write_preview_sheets(master)

    print(f"Chrome: {chrome}")
    print(f"{'file':<28} {'dimensions':<12} {'bytes':>9}  sha256")
    listed = [
        SVG_PATH,
        master_path,
        *[png_files[size] for size in PNG_SIZES],
        ico_path,
        tray_png,
        tray_ico,
        tray_on_path,
        tray_off_path,
    ]
    for path in listed:
        if path.suffix == ".svg":
            dims = "vector"
        elif path.suffix == ".ico":
            dims = ",".join(str(size) for size in ICO_SIZES) if path == ico_path else "32"
        else:
            with Image.open(path) as image:
                dims = f"{image.width}x{image.height}"
        print(f"{path.name:<28} {dims:<12} {path.stat().st_size:>9}  {sha256(path)[:16]}")
    if not args.no_copy:
        print(f"Copied brand assets -> {NATIVE_BRAND_DIR}")
    if args.qa:
        print(f"Preview sheets -> {QA_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
