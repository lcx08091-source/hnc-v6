"""Check the portable five-theme comparison, including real touch scrubbing."""
import argparse
from pathlib import Path

from check_matrix import launch, sync_playwright


# Label, number of scenes, number of appearances, number of images per view.
GROUPS = [
    ('分层与初代', 5, 2, 2), ('昼夜对照', 5, 1, 2), ('玻璃范围', 5, 2, 2),
    ('新旧对照', 5, 2, 2), ('五套主题', 5, 2, 5), ('全域配方', 3, 2, 2),
    ('壁纸', 1, 2, 13), ('控件', 1, 1, 11)
]
PAIR_GROUPS = [
    ('布局对照', 5, 2, 2), ('设备操作', 6, 2, 2), ('清透修复', 1, 2, 2),
    ('上版对照', 5, 2, 2), ('五套主题', 5, 2, 5), ('全域配方', 3, 2, 2),
    ('壁纸', 13, 2, 2), ('昼夜对照', 5, 1, 2)
]


def run(browser, preview, out):
    out.mkdir(parents=True, exist_ok=True)
    page = browser.new_page(viewport={'width': 320, 'height': 720}, is_mobile=True,
                            has_touch=True, locale='zh-CN', offline=True)
    errors = []
    page.on('pageerror', lambda err: errors.append(str(err)))
    page.on('request', lambda req: errors.append(req.url[:90]) if not req.url.startswith('data:') else None)
    page.set_content(preview.read_text())
    page.wait_for_selector('#stage img')
    labels = page.locator('nav button').all_text_contents()
    paired = page.locator('body.paired').count()
    groups = PAIR_GROUPS if paired else GROUPS
    assert labels == [g[0] for g in groups], labels
    total = 0
    for i, (label, scenarios, tones, images) in enumerate(groups):
        page.locator('nav button').nth(i).tap()
        mode, scene = page.locator('#mode'), page.locator('#scene')
        options = mode.locator('option:enabled').evaluate_all('opts=>opts.map(o=>o.value)')
        if not mode.is_visible():
            options = [mode.input_value()]
        assert len(options) == tones, label
        for tone in options:
            if mode.is_visible():
                mode.select_option(tone)
            keys = scene.locator('option').evaluate_all('opts=>opts.map(o=>o.value)')
            assert len(keys) == scenarios, (label, keys)
            for key in keys:
                if scene.is_visible():
                    scene.select_option(key)
                page.evaluate("""() => Promise.all(Array.from(document.images, img => {
                    img.loading='eager'; return img.decode();
                }))""")
                visible = page.locator('img:visible')
                assert visible.count() == images, (label, key, visible.count())
                assert visible.evaluate_all("""imgs=>imgs.every(i=>i.alt && i.naturalWidth
                      && i.src.startsWith('data:image/') && Math.abs(i.naturalWidth/i.naturalHeight-390/844)<.001)""")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), label
                if key == 'devices' and tone == 'dark' and i < 4:
                    page.screenshot(path=out / f'gallery-{i}.png')
                total += 1
        print('PASS', label, scenarios * tones)
    page.locator('nav button').first.tap()
    stage = page.locator('#stage')
    if paired:
        for value in (0,100,50):
            button = page.locator(f'#views [data-split="{value}"]')
            button.tap()
            assert button.get_attribute('aria-pressed')=='true'
            assert page.locator('#bar').is_visible() == (value==50)
            assert stage.evaluate("n=>getComputedStyle(n).getPropertyValue('--x')") == str(value)+'%'
    bounds = stage.bounding_box()
    touch = page.context.new_cdp_session(page)
    y = min(490, bounds['y']+bounds['height']*.4)
    for i, offset in enumerate((.5, .44, .28, .18, .4, .61, .82)):
        point = {'x': bounds['x'] + offset*bounds['width'], 'y': y}
        touch.send('Input.dispatchTouchEvent', {'type': 'touchStart' if not i else 'touchMove',
                                                'touchPoints': [point]})
    touch.send('Input.dispatchTouchEvent', {'type': 'touchEnd', 'touchPoints': []})
    split = page.locator('#split')
    value = float(split.input_value())
    assert 76 < value < 88, value
    for key, target in [('Home','0%'), ('End','100%')]:
        split.press(key)
        assert stage.evaluate("n=>getComputedStyle(n).getPropertyValue('--x')") == target
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), key
    page.set_viewport_size({'width': 1180, 'height': 810})
    page.get_by_role('button', name='五套主题').tap()
    page.evaluate("Promise.all([...document.images].map(i=>i.decode()))")
    assert len(set(page.locator('figure').evaluate_all('fs=>fs.map(f=>f.offsetTop)'))) == 1
    page.screenshot(path=out / 'gallery-wide.png')
    assert not errors, errors
    print(f'PASS {total} views, touch and keyboard, no network')
    page.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('gallery', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    with sync_playwright() as pw:
        chromium = launch(pw)
        run(chromium, args.gallery, args.output)
        chromium.close()
