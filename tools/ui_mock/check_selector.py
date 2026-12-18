"""Exercise Liquid Glass selectors against the actual offline UI.

python tools/ui_mock/check_selector.py preview.html output_folder
"""
import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

from check_matrix import SIZES, launch, open_preview
from check_optics import frames, touch, wait


def center(node):
    r = node.bounding_box()
    return r["x"] + r["width"]/2, r["y"] + r["height"]/2


def check(browser, preview, out):
    page, errors = open_preview(browser, preview.read_text())
    session = page.context.new_cdp_session(page)
    page.evaluate("""() => {
      setTheme('dark');
      window.picks = [];
      document.addEventListener('click', e => {
        const b = e.target.closest('.seg button,.qpill');
        if (b) picks.push(b.dataset.v || b.dataset.qpill);
      },true);
    }""")

    def route(name, selector):
        page.evaluate("name=>go(name)", name)
        wait(page, "!gliding.length && !L.raf")
        track = page.locator("#p-" + name + " " + selector).first
        track.evaluate("""el=>{
          el.closest('.page').scrollTop += el.getBoundingClientRect().y-230;
        }""")
        page.wait_for_timeout(360)
        assert track.get_attribute("data-slide") is not None, name
        return track

    def settled():
        wait(page, """!document.querySelector('[data-contact],[data-sliding],[data-over]') &&
          !Array.from(document.querySelectorAll('.seg,.quick-pills')).some(el=>el._sweep)""")

    def follow(track, target, name, cancel=False, tap=False):
        before = track.locator("button.on")
        next_button = track.locator(f'[data-qpill="{target}"],[data-v="{target}"]')
        x, y = center(before)
        end, _ = center(next_button)
        assert abs(end-x) > 10, (name, target)
        page.evaluate("picks=[]")
        touch(session, "Start", end if tap else x, y)
        if not tap:
            for progress in (.12, .26, .41, .58, .71, .88, 1):
                touch(session, "Move", x+(end-x)*progress, y)
        wait(page, """(() => {
          const b = document.querySelector('button[data-over]');
          const cap = document.querySelector('[data-contact=segment]');
          if (!b || !cap) return false;
          const x = el => {const r=el.getBoundingClientRect();return r.x+r.width/2};
          return Math.abs(x(b)-x(cap)) < 2 && +cap.style.getPropertyValue('--lift')>.8;
        })()""")
        assert not next_button.evaluate("b=>b.classList.contains('on')"), "committed before release"
        assert page.evaluate("picks.length") == 0
        page.screenshot(path=out/(name+".png"), clip=track.bounding_box())
        touch(session, "Cancel" if cancel else "End")
        settled()
        assert page.evaluate("picks") == ([] if cancel else [target]), (name, page.evaluate("picks"))
        assert abs(center(before)[0] - (x if cancel else end)) < 2, name
        cap = track.locator(".thumb,.qpill.on .qpill-fill")
        assert abs(center(before)[0] - center(cap)[0]) < 1.5, name

    for w, h in SIZES:
        page.set_viewport_size({"width": w, "height": h})
        frames(page)
        # Exercise each count without changing the underlying device filter.
        assert page.locator("#qpill-bar").evaluate("""rail=>{
          const list=Array.from(rail.children), result=list.map(b=>b.offsetLeft);
          if (list.length!==6) return false;
          const old=rail.querySelector('.on');
          try {
            return list.every(target=>{
              list.forEach(b=>b.classList.toggle('on',b===target));
              return rail.scrollWidth<=rail.clientWidth+1 && list.every((b,i)=>
                b.scrollWidth<=b.clientWidth+1 && Math.abs(result[i]-b.offsetLeft)<=1);
            });
          } finally {list.forEach(b=>b.classList.toggle('on',b===old))}
        }"""), w
    page.set_viewport_size({"width": 390, "height": 844})
    filters = route("devices", "#qpill-bar")
    follow(filters, "online", "tap", tap=True)
    follow(filters, "rmac", "filters")
    follow(filters, "blocked", "cancel", cancel=True)
    follow(filters, "all", "reverse")
    page.evaluate("picks=[]")
    filters.locator("[data-qpill=online]").focus()
    page.keyboard.press("Space")
    filters.locator("[data-qpill=all]").focus()
    page.keyboard.press("Enter")
    settled()
    assert page.evaluate("picks") == ["online", "all"]
    # Re-grab a travelling lens spanning two labels of different widths.
    # Reading both bounds in one task catches a one-frame teleport.
    assert filters.evaluate("""rail=>{
      const target=rail.querySelector('[data-qpill=online]');
      rail.querySelector('[data-qpill=rmac]').click();
      rail._sweep.pause();
      rail._sweep.currentTime=59;
      const cap=rail.querySelector('.qpill.on .qpill-fill'), before=cap.getBoundingClientRect();
      const rect=target.getBoundingClientRect();
      const send=type=>target.dispatchEvent(new PointerEvent('pointer'+type,{
        bubbles:true,isPrimary:true,pointerId:84,clientX:rect.x+rect.width/2,clientY:rect.y+rect.height/2
      }));
      send('down');
      renderDevices(false);
      const after=cap.getBoundingClientRect();
      const kept=target.isConnected && target.hasAttribute('data-over') && after.width>0 &&
        ['x','width','height'].every(key=>Math.abs(after[key]-before[key])<.5);
      send('cancel');
      return kept;
    }""")
    settled()
    assert page.evaluate("S.qpill==='rmac'")
    filters.locator("[data-qpill=all]").click()
    settled()
    print("PASS Seven layouts, tap preview, filter drag, cancellation, reverse and keyboard", flush=True)

    # Native scrolling wins both on vertical pans and when larger text
    # makes the rail itself horizontally scrollable.
    page.evaluate("picks=[]")
    x, y = center(filters.locator(".on"))
    top = page.locator("#p-devices").evaluate("p=>p.scrollTop")
    touch(session, "Start", x, y)
    for dy in (4, 14, 33, 61, 108):
        touch(session, "Move", x+3, y-dy)
    touch(session, "End")
    settled()
    assert page.locator("#p-devices").evaluate("p=>p.scrollTop") > top+10
    filters = route("devices", "#qpill-bar")
    large = page.add_style_tag(content="#qpill-bar .qpill{font-size:24px!important}")
    wait(page, "!document.querySelector('#qpill-bar[data-slide]')")
    x, y = center(filters)
    touch(session, "Start", x, y)
    for dx in (5, 22, 55, 97, 144):
        touch(session, "Move", x-dx, y)
    touch(session, "End")
    wait(page, "document.getElementById('qpill-bar').scrollLeft>10")
    assert page.evaluate("picks.length===0 && S.qpill==='all'")
    large.evaluate("el=>el.remove()")
    print("PASS Native page and overflow scrolling preserve the filter", flush=True)

    for name, key, target in [("apps","apps-sub","rules"), ("vector","v6-tab","privacy"),
                              ("stats","aseg","dpi"), ("settings","set-lv","diag")]:
        track = route(name, f'[data-seg="{key}"]')
        follow(track, target, name)

    # Compare both sides of the reversal in one task, before a frame can
    # elapse. Polling cannot steal a held lens or overwrite the new state.
    assert track.evaluate("""el=>{
      el.querySelector('[data-v=all]').click();
      el._sweep.pause();
      el._sweep.currentTime=57;
      const cap=el.querySelector('.thumb'), before=cap.getBoundingClientRect();
      el.querySelector('[data-v=adv]').click();
      const after=cap.getBoundingClientRect();
      return Math.abs(after.x-before.x)<.5 && Math.abs(after.width-before.width)<.5;
    }""")
    settled()
    x, y = center(track.locator("button.on"))
    touch(session, "Start", x, y)
    touch(session, "Move", *center(track.locator("[data-v=basic]")))
    wait(page, """document.querySelector('button[data-over]')?.dataset.v==='basic' &&
      +document.querySelector('[data-contact]')?.style.getPropertyValue('--lift')>.8""")
    page.evaluate("renderSettings(false)")
    frames(page)
    assert track.evaluate("""el=>el.hasAttribute('data-sliding') &&
      el.querySelector('button[data-over]')?.dataset.v==='basic' &&
      el.querySelector('button.on')?.dataset.v==='adv' &&
      +el.querySelector('[data-contact=segment]')?.style.getPropertyValue('--lift')>.8""")
    touch(session, "Cancel")
    settled()
    x, y = center(track.locator("button.on"))
    assert page.evaluate("""['guard-mode','studio-mode','dns-bm','qos-mode','q-act'].every(seg=>
      !HNCLiquid.canSlide({dataset:{seg}}))""")
    print("PASS Four category rails, interrupted travel, polling and action boundaries", flush=True)

    for key in ("pending", "reduced", "lite"):
        if key=="pending":
            track.evaluate("el=>el.classList.add('pending')")
        if key=="reduced":
            page.emulate_media(reduced_motion="reduce")
            wait(page, "!motionOn()")
        if key=="lite":
            page.evaluate("HNCOptics.mode('lite')")
        touch(session, "Start", x, y)
        frames(page)
        assert not page.locator("[data-contact]").count(), key
        touch(session, "Cancel")
        track.evaluate("el=>el.classList.remove('pending')")
        page.emulate_media(reduced_motion="no-preference")
        wait(page, "motionOn()")
    page.evaluate("HNCOptics.mode('auto')")
    touch(session, "Start", x, y)
    touch(session, "Move", x-80, y)
    wait(page, "!!document.querySelector('[data-sliding]')")
    page.evaluate("setStyle('alpha2')")
    settled()
    touch(session, "Cancel")
    assert page.evaluate("S.setLv==='adv' && motionTheme()==='alpha2'")
    assert not errors, errors
    page.context.close()
    print("PASS Pending, reduced motion, light renderer and mid-drag theme switch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preview", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = launch(playwright)
        check(browser, args.preview, args.out)
        browser.close()
