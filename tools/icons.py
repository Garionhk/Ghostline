"""Turn the drawings in crates/gl-app/icons/source into icon files.

    python tools/icons.py [Edge or Chrome program]

Needs Pillow and uses the browser to draw the SVG files.
"""
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image

ICONS = Path(__file__).resolve().parent.parent / "crates/gl-app/icons"
UI = ICONS.parent / "ui"
BROWSERS = [
    *sys.argv[1:],
    "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/chromium",
]


def draw(name: str, folder: Path) -> Image.Image:
    svg = re.sub(r"<!--.*?-->", "", (ICONS / "source" / name).read_text(encoding="utf-8"), flags=re.S)
    page, png = folder / "page.html", folder / "page.png"
    page.write_text(f"<style>body{{margin:0}}svg{{display:block;width:1024px}}</style>{svg}")
    browser = next(b for b in BROWSERS if Path(b).exists())
    subprocess.run(
        [browser, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
         "--default-background-color=00000000", f"--user-data-dir={folder / 'profile'}",
         "--window-size=1024,1024", f"--screenshot={png}", page.as_uri()],
        check=True, capture_output=True)
    return Image.open(png).convert("RGBA").copy()


with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
    large = draw("icon.svg", Path(temp))
    small = draw("icon-small.svg", Path(temp))


def at(size: int) -> Image.Image:
    return (small if size <= 32 else large).resize((size, size), Image.LANCZOS)


sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
at(256).save(ICONS / "icon.ico", sizes=[(s, s) for s in sizes], append_images=[at(s) for s in sizes[:-1]])
at(512).save(ICONS / "icon.png")
# macOS expects a margin around the tile.
mac = Image.new("RGBA", (1024, 1024))
mac.paste(large.resize((880, 880), Image.LANCZOS), (72, 72))
mac.save(ICONS / "icon.icns")
for name in ("icon.svg", "icon-small.svg"):
    shutil.copy(ICONS / "source" / name, UI / name)
print("icons written")
