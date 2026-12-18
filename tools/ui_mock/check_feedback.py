"""Verify touch feedback on the actual offline HNC build in Chromium.

python tools/ui_mock/check_feedback.py preview.html output_folder
"""
import argparse
from io import BytesIO
from pathlib import Path

from PIL import Image, ImageChops, ImageStat
from playwright.sync_api import sync_playwright

from check_matrix import launch, open_preview
from check_optics import touch, wait


def check(browser, preview, out):
    page, errors = open_preview(browser, preview.read_text(), width=412, height=915, scale=2)
    session = page.context.new_cdp_session(page)
    page.evaluate("setStyle('liquid');setTheme('dark')")
    page.wait_for_timeout(550)

    def press(selector, kind):
        node = page.locator(selector).first
        node.wait_for()
        rect = node.bounding_box()
        if node.evaluate("el=>!!el.closest('.page')") and (rect["y"] < 95 or rect["y"] + rect["height"] > 788):
            node.evaluate("""el => {
              el.closest('.page').scrollTop+=el.getBoundingClientRect().top-290;
            }""")
            page.wait_for_timeout(450)
            rect = node.bounding_box()
        x, y = rect["x"] + rect["width"] * .45, rect["y"] + rect["height"] * .52
        touch(session, "Start", x, y)
        contacts = page.locator("[data-pressure]")
        if not kind:
            page.wait_for_timeout(260)
            assert not contacts.count(), selector
        else:
            wait(page, "document.querySelector('[data-pressure]')?._hncContact?.spring?.x > .8")
            assert contacts.count() == 1, (selector, contacts.all_inner_texts(), errors)
            assert contacts.get_attribute("data-pressure") == kind, selector
            if kind != "key":
                assert node.bounding_box() == rect, (selector, "hit area moved")
        return x, y

    def finish(end="Cancel"):
        touch(session, end)
        wait(page, "!document.querySelector('[data-pressure]')")
        assert not page.locator('[style*="--contact-"]').count()

    def capture(selector, name):
        box = page.locator(selector).first.bounding_box()
        raw = page.screenshot(path=out / (name + ".png"), clip=box)
        return Image.open(BytesIO(raw)).convert("RGB")

    # Toolbar and action glyphs stay sharp, move with a light drag, and
    # never sit on an opaque disc.
    for mode in ("dark", "light"):
        page.evaluate("mode=>setTheme(mode)", mode)
        page.wait_for_timeout(420)
        for selector, area, label in [("#bell", ".top-tools", "toolbar"),
                                      ("[data-key=gops]", ".device-actions", "action")]:
            node = page.locator(selector)
            idle = capture(area, mode + "-" + label + "-idle")
            color = node.evaluate("el=>getComputedStyle(el).backgroundColor")
            x, y = press(selector, "cap")
            data = node.evaluate("""el=>{
              const lens=getComputedStyle(el,'::after');
              return [getComputedStyle(el).backgroundColor, lens.backdropFilter,
                      lens.backgroundColor, +getComputedStyle(el.querySelector('svg')).scale];
            }""")
            assert data[0] == color and "hnc-fluid-" in data[1], data
            assert data[2].startswith("rgba(") and data[3] > 1.04, data
            held = capture(area, mode + "-" + label + "-hold")
            assert ImageChops.difference(idle, held).convert("L").getextrema()[1] > 10
            touch(session, "Move", x + 7, y)
            wait(page, "Number(document.querySelector('[data-pressure]').style.getPropertyValue('--contact-u'))>0")
            finish()

    # Difference the same pressed control with and without displacement.
    # Stripes are only a high-contrast optical target in this test.
    target = page.add_style_tag(content="""
      .top-tools { background:repeating-linear-gradient(64deg,#35495b 0 3px,#98dbf1 3px 6px)!important }
    """)
    press("#bell", "cap")
    wait(page, "!document.querySelector('#bell')._hncContact.spring.raf")
    bent = capture("#bell", "lens")
    page.locator("#bell").evaluate("el=>el.style.removeProperty('--contact-lens')")
    plain = capture("#bell", "plain")
    diff = ImageChops.difference(bent, plain).convert("L")
    diff.save(out / "displacement.png")
    w, h = diff.size
    middle = diff.crop((w * .35, h * .35, w * .65, h * .65))
    assert ImageStat.Stat(diff).mean[0] > max(3, ImageStat.Stat(middle).mean[0] * 2), "lens lacks edge displacement"
    finish()
    target.evaluate("el=>el.remove()")

    # List renders replace style attributes. A held or rebounding row must
    # keep its current pressure but take fresh business attributes/styles.
    # Long names and stacked badges can make a row taller than 158px.
    page.locator(".dev-h").first.evaluate("el=>el.style.minHeight='170px'")
    press(".dev-h", "row")
    page.evaluate("renderDevList(false)")
    assert page.evaluate("""() => {
      const row = document.querySelector('.dev-h'), before = row._hncContact;
      if (!before || !row.hasAttribute('data-pressure')) return false;
      const fresh = row.cloneNode(false);
      fresh.removeAttribute('data-pressure');
      fresh.style.cssText='--updated: 1';
      morphAttrs(row,fresh);
      return row._hncContact===before && row.dataset.pressure==='row' &&
        +row.style.getPropertyValue('--contact-load')>.8 &&
        row.style.getPropertyValue('--updated')==='1';
    }""")
    capture(".dev-h", "device")
    finish()
    assert page.locator(".dev-h").first.evaluate("el=>el.style.getPropertyValue('--updated')==='1'")
    x, y = press(".dev-h", "row")
    for dy in (5, 14, 30, 47, 86):
        touch(session, "Move", x, y - dy)
    finish("End")
    assert not page.locator(".dev.open").count()
    wait(page, "document.querySelector('#p-devices').scrollTop>10")
    page.evaluate("document.querySelector('#p-devices').scrollTop=0")
    page.wait_for_timeout(500)

    # One touch opens the action panel. A keyboard press closes it.
    press("[data-key=gops]", "cap")
    finish("End")
    wait(page, "S.open.gops && document.querySelector('#gops.open')")
    page.wait_for_timeout(700)
    page.locator("[data-key=gops]").focus()
    page.keyboard.down("Space")
    wait(page, "document.querySelector('[data-key=gops][data-pressure=cap]')")
    page.keyboard.up("Space")
    wait(page, "!S.open.gops && !document.querySelector('[data-pressure]')")

    # Release and immediately retarget the same physical surface during
    # recoil. Keep its position and velocity, including on a sub-frame tap.
    assert page.evaluate("""async () => {
      const b=document.querySelector('[data-key=gops]'), r=b.getBoundingClientRect();
      const send=t=>b.dispatchEvent(new PointerEvent('pointer'+t,{bubbles:true,
        isPrimary:true,pointerId:81,clientX:r.x+20,clientY:r.y+16}));
      send('down'); send('up');
      const spring=b._hncContact.spring;
      if (spring.v<=0) return false;
      await new Promise(requestAnimationFrame);
      const x=spring.x, v=spring.v;
      send('down');
      const kept=b._hncContact.spring===spring && x>0 && spring.x===x && spring.v===v;
      send('cancel');
      return kept;
    }""")
    wait(page, "!document.querySelector('[data-pressure]')")

    # Repeated interruption must reuse the same two profiles and free
    # every temporary style and controller when the last spring settles.
    page.evaluate("""async () => {
      const buttons=[...document.querySelectorAll('.hbtn,.device-actions button')];
      for (let j=0; j<6; j++) {
        for (let i=0; i<40; i++) {
          const b=buttons[i%buttons.length];
          const send=type=>b.dispatchEvent(new PointerEvent(type,
            {bubbles:true,isPrimary:true,pointerId:i,clientX:120,clientY:160}));
          send('pointerdown');
          send(i%3 ? 'pointerup' : 'pointercancel');
        }
        await new Promise(requestAnimationFrame);
      }
    }""")
    wait(page, "!document.querySelector('[data-pressure]')")
    assert page.locator("filter[id^=hnc-fluid-]").count() == 2
    assert not page.locator('[style*="--contact-"]').count()
    assert page.evaluate("![...document.querySelectorAll('.hbtn,.device-actions button')].some(b=>b._hncContact)")
    for selector, kind in ((".dd-btn", "cap"), (".search input", "field"), (".qpill", "pill")):
        press(selector, kind)
        finish()

    for route, selector, kind in (
        ("apps", "#p-apps .row-h", "row"),
        ("vector", "#p-vector .cc-tile", "key"),
        ("stats", "#p-stats .hbar-btn", "row"),
        ("settings", "[data-tool=notify]", "row"),
        ("settings", "#p-settings .scard-h", "row"),
        ("settings", "#p-settings .seg button", None),
    ):
        if page.evaluate("S.page") != route:
            page.evaluate("name=>go(name)", route)
            wait(page, "!gliding.length && !L.raf")
        press(selector, kind)
        if kind:
            capture(selector, route + "-" + selector.split()[-1].strip(".[]"))
        finish()

    # Motion settings and theme switches can change mid-gesture. Never
    # leave a dead spring, lens, or a second transform on the toolbar.
    press("#theme-btn", "cap")
    page.emulate_media(reduced_motion="reduce")
    wait(page, "!document.querySelector('[data-pressure]')")
    finish()
    press("#bell", None)
    finish()
    page.emulate_media(reduced_motion="no-preference")
    page.evaluate("FX.press=false;applyMotion()")
    press("#bell", None)
    finish()
    page.evaluate("FX.press=true;setLowFx(true,true)")
    press("#bell", None)
    finish()
    page.evaluate("setLowFx(false,true);HNCOptics.mode('lite')")
    press("#bell", "cap")
    assert page.locator("#bell").evaluate("el=>getComputedStyle(el,'::after').backdropFilter==='none'")
    finish()
    page.evaluate("HNCOptics.mode('auto')")
    press("#bell", "cap")
    page.evaluate("setStyle('alpha2')")
    wait(page, "!document.querySelector('[data-pressure]')")
    finish()
    page.wait_for_timeout(400)
    press("#bell", "key")
    finish()
    assert not errors, errors
    page.context.close()
    print("PASS toolbar optics, five pages, morph continuity, interruption, scroll, reduced motion and theme changes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preview", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as engine:
        browser = launch(engine)
        check(browser, args.preview, args.out)
        browser.close()
