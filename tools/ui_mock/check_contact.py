"""Test the short-lived SVG lenses and underlying controls in an offline build.

python tools/ui_mock/check_contact.py preview.html review/contact
"""
import argparse
from io import BytesIO
from pathlib import Path

from PIL import Image, ImageChops
from playwright.sync_api import sync_playwright

from check_matrix import launch, open_preview
from check_optics import touch, wait


def check(browser, preview, out):
    page, errors = open_preview(browser, preview.read_text(), width=412, height=915, scale=2)
    session = page.context.new_cdp_session(page)
    page.evaluate("setTheme('dark');go('settings')")
    wait(page, "S.page==='settings' && !gliding.length && !L.raf")

    def position(node):
        node.evaluate("""el => {
          const p=el.closest('.page');
          if(p)p.scrollTop+=el.getBoundingClientRect().top-300;
        }""")
        page.wait_for_timeout(560)
        return node.bounding_box()

    def capture(node, name):
        r = node.bounding_box()
        clip = dict(x=r["x"]-4, y=r["y"]-8, width=r["width"]+8, height=r["height"]+16)
        raw = page.screenshot(path=out/(name+".png"), clip=clip)
        return Image.open(BytesIO(raw)).convert("RGB")

    # Compare identical geometry and blur, with and without displacement.
    # Only the local test surface sees stripes, never the shipped app.
    stripes = page.add_style_tag(content="""
      html .set-top-meta .seg, html input.appearance-range {
        background:repeating-linear-gradient(80deg,#1c2836 1px 5px,#8de6ff 5px 10px)!important
      }""")
    cap = page.locator("[data-contact]")

    def sample(node, name, kind):
        cap.wait_for(state="attached")
        page.wait_for_timeout(520)
        assert cap.get_attribute("data-contact") == kind
        css = cap.evaluate('el=>getComputedStyle(el,"::after").backdropFilter')
        assert "hnc-fluid-"+kind in css, css
        bent = capture(node,name)
        cap.evaluate(r"""el=>{
            const value=getComputedStyle(el,'::after').backdropFilter;
            el.style.setProperty('--contact-optics',value.replace(/url\([^)]+\)/,''));
        }""")
        page.wait_for_timeout(120)
        plain = capture(node,name+"-neutral")
        cap.evaluate("el=>el.style.removeProperty('--contact-optics')")
        delta = ImageChops.difference(bent,plain).convert('L')
        assert delta.getextrema()[1] > 5, (kind,"missing displacement")
        delta.save(out/(name+"-delta.png"))

    def release(event="End"):
        touch(session,event)
        cap.wait_for(state="detached")

    segment = page.locator("#p-settings .set-top-meta .seg").first
    bounds = segment.locator("button").first.bounding_box()
    touch(session, "Start",bounds["x"]+bounds["width"]/2,bounds["y"]+bounds["height"]/2)
    sample(segment,"segment","segment")
    release("Cancel")
    page.locator('.sgrp[data-foldkey=scard-look] > .sgrp-h').first.evaluate("el=>el.click()")
    page.wait_for_timeout(850)
    for key in ("tint","blur","dim"):
        slider = page.locator("#appearance-"+key)
        box = position(slider)
        y = box["y"]+box["height"]/2
        touch(session,"Start",box["x"]+box["width"]*.35,y)
        for pct in (.40,.52,.63,.77,.94):
            touch(session,"Move",box["x"]+box["width"]*pct,y)
        page.wait_for_timeout(270)
        assert slider.evaluate("""el=>el.matches('[data-contact=knob]') && el.value/el.max>.9 &&
              el.value/el.max===+el.style.getPropertyValue('--range-fill')""")
        if key=="tint":
            sample(slider,"slider","knob")
        release()
    stripes.evaluate("el=>el.remove()")

    def press(box):
        touch(session,"Start",box["x"]+box["width"]/2,box["y"]+box["height"]/2)
        page.wait_for_timeout(250)

    box = position(slider)
    press(box)
    release("Cancel")
    page.evaluate("HNCOptics.mode('lite')")
    press(box)
    assert not cap.count()
    release()
    page.evaluate("HNCOptics.mode('auto')")
    page.emulate_media(reduced_motion="reduce")
    press(box)
    assert not cap.count()
    release()
    page.emulate_media(reduced_motion="no-preference")

    page.locator("[data-tool=notify]").first.evaluate("el=>el.click()")
    toggle = page.locator("[data-local=notify-enabled]")
    toggle.wait_for()
    page.wait_for_timeout(700)
    before = toggle.get_attribute("aria-checked")
    press(toggle.bounding_box())
    assert toggle.get_attribute("aria-checked") == before
    sample(toggle,"switch","knob")
    release()
    assert toggle.get_attribute("aria-checked") != before
    assert page.locator("filter[id^=hnc-fluid-]").count() == 2
    assert not errors, errors
    page.context.close()
    print("PASS local displacement, range progress, cancel, lite, reduced motion, single toggle")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preview", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as engine:
        browser=launch(engine)
        check(browser,args.preview,args.out)
        browser.close()
