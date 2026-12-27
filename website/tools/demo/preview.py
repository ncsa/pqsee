"""Take the pictures behind the Start button: website/demo/preview-dashboard.webp and preview-shell.webp.

Usage: uv run --with playwright --with pillow python3 tools/demo/preview.py [ADDRESS OF THE DEMONSTRATION]
Needs Google Chrome. Run it again when the dashboard changes.
"""
import io, pathlib, sys
from PIL import Image
from playwright.sync_api import sync_playwright

page_address = sys.argv[1] if len(sys.argv) > 1 else 'https://postquantum.web.illinois.edu/demo/'
out = pathlib.Path(__file__).resolve().parents[2] / 'demo'
with sync_playwright() as p:
    browser = p.chromium.launch(channel='chrome')
    page = browser.new_page(viewport={'width': 1700, 'height': 1100}, device_scale_factor=2)
    page.goto(page_address)
    page.click('#boot')
    page.wait_for_selector('#cover', state='hidden', timeout=45000)
    page.click('[data-type*="lab.pcap"]')
    page.wait_for_timeout(32000)  # the background traffic fills the dashboard
    for name in ('dashboard', 'shell'):
        picture = page.locator(f'#{name[:4] if name == "dashboard" else name}').screenshot()
        file = out / f'preview-{name}.webp'
        Image.open(io.BytesIO(picture)).convert('RGB').save(file, quality=60, method=6)
        print(file, Image.open(file).size, file.stat().st_size)
    browser.close()
