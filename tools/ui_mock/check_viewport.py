"""Device controls in the real offline build, including interrupted touches.

python tools/ui_mock/check_viewport.py preview.html output_directory
Viewport resizing approximates Android adjustResize. Native keyboard insets
and OS gesture cancellation still need a WebView check on a phone.
"""
import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

from check_matrix import launch, open_preview
from check_optics import frames, touch, wait


def center(page, node):
    """Scroll within the actual pane. Keep the browser from auto-scrolling on tap."""
    node.evaluate("""el => {
      const host = el.closest('#dev-side,.page');
      const box = host.getBoundingClientRect(), r = el.getBoundingClientRect();
      host.scrollTop += r.top + r.height/2 - box.top - host.clientHeight/2;
    }""")
    frames(page)
    return hit_point(node)


def hit_point(node):
    point = node.evaluate("""el => {
      const r = el.getBoundingClientRect(), x = r.left + r.width/2, y = r.top + r.height/2;
      return el.contains(document.elementFromPoint(x,y)) ? [x,y] : null;
    }""")
    assert point, (str(node), "covered", node.bounding_box())
    return point


def phone(page, width, row_index, out):
    # Even the last row visible above the dock must reveal its own controls.
    row = page.locator("#dev-list .dev-h").nth(row_index)
    extra = row.locator(".dev-meta.extra")
    assert extra.count() and not extra.is_visible(), (width, "collapsed metadata")
    row.evaluate("""el => {
      const dock = document.querySelector('#tabbar').getBoundingClientRect();
      el.closest('.page').scrollTop += el.getBoundingClientRect().bottom - dock.top + 12;
    }""")
    frames(page)
    page.touchscreen.tap(*hit_point(row))
    page.wait_for_selector("#dev-list .dev.open [data-seg=dev-tab]")
    page.wait_for_timeout(700)  # let both native smooth scroll and disclosure finish
    page.screenshot(path=out / f"open-{width}.png")
    panel = page.locator("#dev-list .dev.open")
    assert panel.locator(".dev-meta.extra").is_visible()
    assert panel.locator(".dev-meta.extra").evaluate("""n=>{
      const css=getComputedStyle(n);
      return css.webkitLineClamp==='none' && n.scrollHeight<=n.clientHeight+1 &&
             n.scrollWidth<=n.clientWidth+1;
    }"""), (width, "expanded device metadata clipped")
    geometry = panel.evaluate("""el => {
      const bounds = q => document.querySelector(q).getBoundingClientRect();
      const title = el.querySelector('.dev-h .nm').getBoundingClientRect();
      const tabs = el.querySelector('[data-seg=dev-tab]').getBoundingClientRect();
      return [title.top - bounds('.header').bottom, bounds('#tabbar').top - tabs.bottom];
    }""")
    assert min(geometry) >= -1, (width, "device name or tabs obscured", geometry)
    for button in panel.locator("[data-seg=dev-tab] button").all():
        hit_point(button)


def title_and_tabs(page, out):
    """Check interrupted handoff and long scroll offsets on resting panes."""
    device = page.locator("#p-devices")
    title = page.locator("#htitle")
    session = page.context.new_cdp_session(page)
    # Simulate a finger held still in the handoff interval. Move the native
    # scroll offset directly so all compositor versions see the same 31px.
    touch(session, "Start", 6, 323)
    device.evaluate("n=>n.scrollTop=31")
    page.wait_for_timeout(525)
    moving = float(title.evaluate("n=>getComputedStyle(n).opacity"))
    assert .1 < moving < .8, ("title moved while held", moving)
    touch(session, "Cancel")
    wait(page, "getComputedStyle(document.getElementById('htitle')).opacity==='1'")
    assert device.evaluate("n=>n.scrollTop") == 31
    page.screenshot(path=out / "title-rest.png")
    device.evaluate("n=>n.scrollTop=9")
    wait(page, "getComputedStyle(document.querySelector('.brand')).opacity==='1'")
    # Preserve scroll when switching away, and under a reverse glide.
    def route(key):
        page.tap('#tab-'+key)
        wait(page, "S.page==='"+key+"' && !gliding.length")
        page.wait_for_timeout(400)

    # A reversal from the settled title uses a different origin than the
    # raw scroll position. Never paint two copies of the same title.
    route("apps")
    apps = page.locator('#p-apps')
    apps.evaluate("n=>n.scrollTop=28")
    wait(page, "getComputedStyle(document.getElementById('htitle')).opacity==='1'")
    touch(session, "Start", 6, 323)
    for pixels in (22, 19, 16, 14, 11, 8):
        apps.evaluate('(n, y) => n.scrollTop=y', pixels)
        frames(page)
        large, small = apps.evaluate('''e => [
          +getComputedStyle(e,'::before').opacity,
          +getComputedStyle(document.getElementById('htitle')).opacity]''')
        assert min(large, small) < .045, (pixels,large,small)
    touch(session, "Cancel")
    apps.evaluate("n=>n.scrollTop=0")
    route("devices")

    for y, destination in [(610, 'apps'), (100000, 'settings')]:
        offset = device.evaluate("(n,y)=>n.scrollTop=y",y)
        frames(page)
        before = device.evaluate("n=>n.scrollTop")
        assert before > 420 and before <= offset
        route(destination)
        parked = device.evaluate("n=>n.scrollTop")
        route("devices")
        restored = device.evaluate("n=>n.scrollTop")
        assert abs(before-parked)<=1 and abs(before-restored)<=1, (destination,before,parked,restored)
    page.evaluate("go('apps')")
    frames(page)
    page.evaluate("go('devices')")
    wait(page, "S.page==='devices' && !gliding.length")
    assert abs(device.evaluate("n=>n.scrollTop")-restored)<=1
    device.evaluate("n=>n.scrollTop=0")
    wait(page, "getComputedStyle(document.querySelector('.brand')).opacity==='1'")
    session.detach()


def search(page, out):
    field = page.locator("#q")
    page.touchscreen.tap(*hit_point(field))
    page.set_viewport_size({"width": 390, "height": 440})
    page.wait_for_selector("html.ime-open")
    page.keyboard.type("Mac")
    wait(page, "S.q === 'Mac' && document.querySelectorAll('#dev-list .dev').length === 1")
    page.wait_for_timeout(380)
    page.screenshot(path=out / "search-keyboard.png")
    hit_point(field)
    row = page.locator("#dev-list .dev-h")
    assert "Mac" in row.inner_text(), row.inner_text()
    hit_point(row)
    assert page.evaluate("""() => {
      const labels = [...document.querySelectorAll('.net-rates .net-label')];
      return labels.length === 2 && labels.every(el => el.offsetHeight < 28);
    }"""), "speed label wrapped in portrait keyboard layout"
    field.fill("")
    field.blur()
    page.set_viewport_size({"width": 390, "height": 844})
    wait(page, "!document.documentElement.classList.contains('ime-open') && !S.q")
    page.wait_for_timeout(400)


def landscape(page, out):
    rows = page.locator("#dev-list .dev-h")
    page.touchscreen.tap(*center(page, rows.nth(0)))
    side = page.locator("#dev-side")
    page.touchscreen.tap(*center(page, side.locator("[data-seg=dev-tab] [data-v=quota]")))
    page.wait_for_timeout(500)
    side.evaluate("el => el.scrollTop = el.scrollHeight")
    frames(page)
    assert side.evaluate("el => el.scrollTop > 100"), "test needs a scrolled side pane"
    title = side.locator(".side-head .t")
    hit_point(title)
    second = rows.nth(1)
    mac = second.evaluate("el => el.closest('[data-dev]').dataset.dev")
    page.touchscreen.tap(*center(page, second))
    page.wait_for_timeout(500)
    page.screenshot(path=out / "switched-device.png")
    assert side.locator("[data-side]").get_attribute("data-side") == mac
    assert side.evaluate("el => el.scrollTop < 1"), "old device scroll offset survived selection"
    hit_point(title)
    assert title.inner_text() == second.locator(".nm").inner_text()

    field = side.locator("input[data-f=down]")
    page.touchscreen.tap(*center(page, field))
    page.set_viewport_size({"width": 915, "height": 202})
    page.wait_for_selector("html.ime-open")
    for state in ("focus", "typed"):
        if state == "typed":
            page.keyboard.type("2.45")
        page.wait_for_timeout(480)
        page.screenshot(path=out / f"side-keyboard-{state}.png")
        hit_point(title)
        hit_point(field)
        assert field.evaluate("""el => {
          const r = el.getBoundingClientRect(), side = el.closest('#dev-side').getBoundingClientRect();
          const heading = document.querySelector('#dev-side .side-head').getBoundingClientRect();
          return document.activeElement === el && r.top >= heading.bottom - 1 && r.bottom <= side.bottom;
        }"""), (state, "focused rate field clipped")
    assert field.input_value() == "2.45"
    page.set_viewport_size({"width": 915, "height": 412})
    wait(page, "!document.documentElement.classList.contains('ime-open')")
    assert field.input_value() == "2.45"


def hold(page, out):
    # Only the terminal action is replaced. Use the real pointer handlers,
    # progress indicator, timer, route switch and cancellation logic.
    page.evaluate("""() => {
      if (!window.HNCMock) throw Error('offline preview required');
      window.holdAttempts = [];
      window.blockDevice = d => { holdAttempts.push([S.page, d.mac]); return Promise.resolve(true); };
    }""")
    session = page.context.new_cdp_session(page)
    page.touchscreen.tap(*hit_point(page.locator('.dev.open [data-seg=dev-tab] [data-v=conn]')))
    button = page.locator('.dev.open [data-act=hold]')
    button.wait_for()
    page.wait_for_timeout(450)
    mac = button.evaluate("el => el.closest('[data-dev]').dataset.dev")
    for reason in ("cancel", "drag", "blur", "leave", "complete"):
        x, y = center(page, button)
        touch(session, "Start", x, y)
        assert button.evaluate("el => el.classList.contains('run')"), (reason, "hold did not start")
        if reason == "cancel":
            touch(session, "Cancel")
        elif reason in ("drag", "blur"):
            if reason == "drag":
                # Horizontal motion stays on the wide button and avoids native
                # scroll cancellation. The gesture's own 10px guard must fire.
                touch(session, "Move", x + 28, y)
                touch(session, "Move", x + 36, y)
            else:
                # Headless tabs can all report focus, so simulate window blur.
                page.evaluate("window.dispatchEvent(new Event('blur'))")
            page.wait_for_timeout(900)
            assert not page.locator(".hold.run").count(), reason
            touch(session, "End")
        elif reason == "leave":
            # Keyboard navigation can change pages while a finger stays down.
            page.locator("#tab-apps").focus()
            page.keyboard.press("Enter")
            wait(page, "S.page === 'apps'")
            page.wait_for_timeout(900)
            touch(session, "End")
            page.screenshot(path=out / "interrupted-hold.png")
            page.tap("#tab-devices")
            wait(page, "S.page === 'devices' && !gliding.length && !L.raf")
        else:
            wait(page, "holdAttempts.length > 0", timeout=4)
            page.wait_for_timeout(900)  # a continued hold must not repeat
            touch(session, "End")
        frames(page)
        assert not page.locator(".hold.run").count(), reason
        attempts = page.evaluate("holdAttempts")
        assert attempts == ([["devices", mac]] if reason == "complete" else []), (reason, attempts)
    session.detach()


def check(browser, preview, out):
    out.mkdir(parents=True, exist_ok=True)
    html = preview.read_text(encoding="utf-8")
    for width, height in ((320, 720), (390, 844), (844, 390), (915, 412)):
        page, errors = open_preview(browser, html, width=width, height=height)
        try:
            page.evaluate("setStyle('liquid');setTheme('dark')")
            page.wait_for_timeout(600)
            if width == 915:
                landscape(page, out)
            else:
                if width == 390:
                    title_and_tabs(page, out)
                    search(page, out)
                phone(page, width, 1 if width == 390 else 0, out)
                if width == 390:
                    hold(page, out)
            assert not errors, errors
            print(f"PASS {width}×{height} device controls", flush=True)
        except Exception:
            page.screenshot(path=out / f"failure-{width}.png")
            raise
        finally:
            page.context.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("preview", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with sync_playwright() as engine:
        browser = launch(engine)
        check(browser, args.preview, args.output)
        browser.close()
