#!/usr/bin/env python3
"""Generate the small country-flag PNG set bundled with ShelbyThrone.

The vector source is the MIT-licensed `flag-icons` npm package
(https://github.com/lipis/flag-icons). We rasterize all two-letter country
codes in one headless-Chrome sheet and crop it with Pillow, so the application
never downloads flags at runtime.

Usage:
    python scripts/generate_flags.py --icons path/to/flag-icons/flags/4x3
"""

from __future__ import annotations

import argparse
import re
import subprocess
import tempfile
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "native" / "ui" / "flags"
CHROME = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")

CELL_W, CELL_H = 40, 30
SCALE = 2
COLS = 16


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--icons", required=True, help="flag-icons flags/4x3 directory")
    parser.add_argument("--chrome", default=str(CHROME))
    args = parser.parse_args()

    icons = Path(args.icons)
    sources = sorted(
        (p for p in icons.glob("*.svg") if re.fullmatch(r"[a-z]{2}", p.stem.lower())),
        key=lambda p: p.stem.lower(),
    )
    if not sources:
        raise SystemExit(f"No two-letter SVG flags found in {icons}")

    rows = (len(sources) + COLS - 1) // COLS
    width, height = COLS * CELL_W, rows * CELL_H
    with tempfile.TemporaryDirectory(prefix="shelby-flags-") as tmp:
        tmp_dir = Path(tmp)
        html = tmp_dir / "sheet.html"
        shot = tmp_dir / "sheet.png"
        tags = "\n".join(
            f'<img src="{p.resolve().as_uri()}" width="{CELL_W}" height="{CELL_H}" alt="">'
            for p in sources
        )
        html.write_text(
            "<!doctype html><meta charset='utf-8'><style>"
            f"html,body{{margin:0;padding:0;width:{width}px;height:{height}px;overflow:hidden;background:#000}}"
            f"img{{display:block;float:left;width:{CELL_W}px;height:{CELL_H}px;object-fit:cover}}"
            "</style>" + tags,
            encoding="utf-8",
        )
        cmd = [
            args.chrome,
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            "--no-first-run",
            "--no-default-browser-check",
            f"--force-device-scale-factor={SCALE}",
            f"--window-size={width},{height}",
            f"--user-data-dir={tmp_dir / 'chrome-profile'}",
            f"--screenshot={shot}",
            html.resolve().as_uri(),
        ]
        subprocess.run(cmd, check=True, timeout=120, capture_output=True)
        sheet = Image.open(shot).convert("RGBA")
        expected = (width * SCALE, height * SCALE)
        if sheet.size != expected:
            raise SystemExit(f"Screenshot is {sheet.size}, expected {expected}")

        OUT_DIR.mkdir(parents=True, exist_ok=True)
        for old in OUT_DIR.glob("*.png"):
            old.unlink()
        for i, source in enumerate(sources):
            col, row = i % COLS, i // COLS
            cell = sheet.crop(
                (col * CELL_W * SCALE, row * CELL_H * SCALE,
                 (col + 1) * CELL_W * SCALE, (row + 1) * CELL_H * SCALE)
            )
            cell = cell.resize((CELL_W, CELL_H), Image.Resampling.LANCZOS)
            cell.save(OUT_DIR / f"{source.stem.lower()}.png", optimize=True)
    write_rust_index(sources)
    print(f"Generated {len(sources)} flags in {OUT_DIR}")
    return 0


def write_rust_index(sources: list[Path]) -> None:
    """Embed every small PNG so the portable exe works without loose UI files."""
    arms = []
    for source in sources:
        code = source.stem.lower()
        arms.append(f'        "{code}" => Some(include_bytes!("../ui/flags/{code}.png")),')
    rust = "\n".join(
        [
            "// Сгенерировано scripts/generate_flags.py из flag-icons (MIT).",
            "// Не редактировать вручную: добавьте SVG в набор и перегенерируйте.",
            "",
            "use std::cell::RefCell;",
            "use std::collections::HashMap;",
            "",
            "thread_local! {",
            "    static FLAG_CACHE: RefCell<HashMap<String, slint::Image>> = RefCell::new(HashMap::new());",
            "}",
            "",
            "fn bytes_for(code: &str) -> Option<&'static [u8]> {",
            "    match code {",
            *arms,
            "        _ => None,",
            "    }",
            "}",
            "",
            "/// Есть ли для этого двухбуквенного кода встроенный флаг.",
            "pub fn supports(code: &str) -> bool {",
            "    bytes_for(&code.trim().to_ascii_lowercase()).is_some()",
            "}",
            "",
            "/// Вернуть флаг из встроенного набора. Неизвестный код даёт пустое изображение.",
            "pub fn image_for(code: &str) -> slint::Image {",
            "    let key = code.trim().to_ascii_lowercase();",
            "    if let Some(image) = FLAG_CACHE.with(|cache| cache.borrow().get(&key).cloned()) {",
            "        return image;",
            "    }",
            "    let Some(bytes) = bytes_for(&key) else { return slint::Image::default(); };",
            "    // PNG декодируем уже подключённым крейтом image и отдаём Slint готовый RGBA-буфер.",
            "    let Ok(decoded) = image::load_from_memory(bytes) else { return slint::Image::default(); };",
            "    let rgba = decoded.to_rgba8();",
            "    let (width, height) = (rgba.width(), rgba.height());",
            "    let mut buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(width, height);",
            "    buffer.make_mut_bytes().copy_from_slice(rgba.as_raw());",
            "    let image = slint::Image::from_rgba8(buffer);",
            "    FLAG_CACHE.with(|cache| {",
            "        cache.borrow_mut().insert(key, image.clone());",
            "    });",
            "    image",
            "}",
            "",
        ]
    )
    (ROOT / "native" / "src" / "flags.rs").write_text(rust, encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
