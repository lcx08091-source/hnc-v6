"""Touch targets at a fractional device scale before and after browser UI resize.

Use three 395 CSS pixel wide mobile viewports with DPR 3.2. This reproduces
geometry changes inside Chromium, not a specific Android vendor's browser UI.
"""
import argparse
import json
from pathlib import Path

from playwright.sync_api import sync_playwright

from check_matrix import check, launch, open_preview
from check_optics import frames, touch, wait


def measure(browser, preview, folder, legacy):
    page, errors = open_preview(browser, preview.read_text(), scale=3.2, width=395, height=772,
                                freeze_time=1797560279.456)
    wait(page, "document.documentElement.dataset.wpReady==='1'")
    cdp = page.context.new_cdp_session(page)
    scope = page.evaluate("document.documentElement.dataset.lgScope")
    label = 'alpha2' if legacy else scope
    theme = 'alpha2' if legacy else 'liquid'
    if legacy:
        page.evaluate("setStyle('alpha2')")
    records = []

    def capture(name):
        frames(page)
        issues = check(page, theme)
        assert not issues, (label, name, issues)
        snapshot = page.evaluate("""() => {
          const box = el => el.getBoundingClientRect();
          const bar = box(document.querySelector('#tabbar'));
          const targets = [...document.querySelectorAll('#tabs [data-tab]')].map(tab=>{
            const b=box(tab);
            return tab.contains(document.elementFromPoint(b.x+b.width/2,b.y+b.height/2));
          });
          return {width:innerWidth, height:innerHeight, dpr:devicePixelRatio, barTop:bar.y,
            targets, theme:motionTheme(), appearance:document.documentElement.dataset.theme,
            path:HNCOptics.info.path, wallpaper:S.wpId, blur:S.wpBlur};
        }""")
        assert len(snapshot['targets']) == 5 and all(snapshot['targets']), (label, name, snapshot)
        snapshot['image'] = label + '-' + name + '.png'
        page.screenshot(path=folder / snapshot['image'])
        records.append(snapshot)

    for mode, height in [('dark', 772), ('light', 825)]:
        page.set_viewport_size({'width': 395, 'height': height})
        page.evaluate('mode=>setTheme(mode)', mode)
        page.wait_for_timeout(850)
        capture(mode)
    if not legacy:
        page.tap('.device-query .dd-btn')
        wait(page, "!!document.querySelector('.dd.open')")
        # The menu stays open while the browser toolbar consumes more space.
        page.set_viewport_size({'width': 395, 'height': 772})
        page.wait_for_timeout(620)
        capture('menu-resized')
        assert page.evaluate("""() => {
          const last = document.querySelector('.dd.open .dd-menu').lastElementChild;
          const b=last.getBoundingClientRect();
          return last.contains(document.elementFromPoint(b.x+20,b.y+b.height/2)) &&
            b.bottom<=document.querySelector('#tabbar').getBoundingClientRect().top;
        }""")
        page.tap('.device-query .dd-btn')
        wait(page, "!document.querySelector('.dd.open')")
        page.wait_for_timeout(480)
        page.set_viewport_size({'width': 395, 'height': 869})
        page.wait_for_timeout(600)
        x, y, end = page.evaluate("""() => {
          const a = document.querySelector('#tab-devices').getBoundingClientRect();
          const b = document.querySelector('#tab-vector').getBoundingClientRect();
          return [a.x+a.width/2, a.y+a.height/2, b.x+b.width/2];
        }""")
        touch(cdp, 'Start', x, y)
        for step in range(1, 10):
            touch(cdp, 'Move', x + (end - x) * step / 10, y)
        wait(page, "L.drag && L.contact>.9 && document.querySelector('#lens[data-bend]')")
        capture('tracking')
        touch(cdp, 'Cancel')
        wait(page, "!L.down && !L.raf && S.page==='devices' && !document.querySelector('#lens[data-bend]')")
        page.tap('#tab-apps')
        wait(page, "S.page==='apps' && !gliding.length")
        page.wait_for_timeout(550)
        capture('apps')
    assert not errors, errors
    page.context.close()
    print("PASS", label, len(records), "captures and all five navigation targets", flush=True)
    return records


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('layered', type=Path)
    parser.add_argument('full', type=Path)
    parser.add_argument('out', type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = launch(p)
        try:
            data = []
            for f, legacy in [(args.layered, False), (args.full, False), (args.layered, True)]:
                data.extend(measure(browser, f, args.out, legacy))
            (args.out / 'density.json').write_text(json.dumps(data, indent=2))
        finally:
            browser.close()
