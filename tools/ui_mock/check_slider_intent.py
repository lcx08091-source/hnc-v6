"""Exercise touch input on real offline settings and lab sliders.

python tools/ui_mock/check_slider_intent.py preview.html --out gestures.json
"""
import argparse
import json
from pathlib import Path

from check_matrix import SKINS, launch, open_preview, sync_playwright
from check_optics import touch, wait


def check(browser, html, skin, size):
    page, errors = open_preview(browser, html, scale=1.5, width=size[0], height=size[1])
    session = page.context.new_cdp_session(page)
    page.evaluate("""skin => {
      if (!S.wpId || S.wpId==='none') { S.wpId='aurora'; applyWallpaper(); }
      setStyle(skin);
      go('settings');
      window.sliderEvents=[];
      for (const type of ['input','change']) document.addEventListener(type,e=>{
        if (e.target.type==='range') sliderEvents.push([type,e.target.value,e.isTrusted]);
      },true);
    }""", skin)
    wait(page, "S.page==='settings' && document.documentElement.dataset.wpReady && !gliding.length")
    page.locator('[data-key=scard-look]').first.tap()
    page.wait_for_timeout(740)
    rows = []

    def center(selector):
        node = page.locator(selector)
        node.evaluate("el=>el.scrollIntoView({block:'center',behavior:'instant'})")
        page.wait_for_timeout(320)
        rect = node.evaluate("""el=>{
          const r=el.getBoundingClientRect(), y=r.top+r.height/2;
          if(document.elementFromPoint(r.left+r.width*.91,y)!==el) throw Error('covered '+el.outerHTML);
          let sc=el.parentElement;
          while(sc && !/^(auto|scroll)$/.test(getComputedStyle(sc).overflowY)) sc=sc.parentElement;
          window.sliderScroller=sc||document.scrollingElement;
          return [r.left,r.width,y,sliderScroller.scrollTop,
                  sliderScroller.scrollHeight-sliderScroller.clientHeight];
        }""")
        return node, rect

    def reset_events():
        page.evaluate("sliderEvents.length=0")

    def snapshot(node):
        return node.evaluate("""el=>({
          value:el.value, dirty:el.getAttribute('data-dirty'), blur:S.wpBlur, manual:S.wpBlurManual,
          dim:S.wpDim, tint:S.glassTint, preset:HNCLab.snapshot(),
          saved:['wp_blur','wp_dim','glass_tint'].map(k=>LS.get('hnc6.'+k,null)),
          events:sliderEvents
        })""")

    def reject(selector, cancel=False):
        node, (left, width, y, top, extent) = center(selector)
        reset_events()
        before = snapshot(node)
        # Start far from the thumb. Chromium proposes this value immediately,
        # even when it will subsequently give the gesture to a scroll view.
        x = left + width * .91
        touch(session, 'Start', x, y)
        during = snapshot(node)
        sign = -1 if top <= extent / 2 else 1
        if cancel:
            touch(session, 'Move', x - 1, y + 2)
        else:
            for i in range(1, 13):
                touch(session, 'Move', x - i * .15, y + sign * 7 * i)
        touch(session, 'Cancel' if cancel else 'End')
        page.wait_for_timeout(330)  # Includes the delayed wallpaper preference write.
        after = snapshot(node)
        delta = round(page.evaluate('sliderScroller.scrollTop') - top, 1)
        assert during == after == before, (skin, selector, before, during, after)
        if not cancel and extent >= 60:
            assert abs(delta) > 12, (skin, selector, 'blocked vertical scroll', delta)
        rows.append(dict(slider=selector, gesture='cancel' if cancel else 'pan',
                         value=after['value'], scroll=delta, events=after['events']))

    def accept(selector):
        node, (left, width, y, _, _) = center(selector)
        step = node.evaluate("el=>+el.step")

        def verify(kind, minimum=1):
            events = page.evaluate("sliderEvents")
            assert len(events) >= minimum + 1 and all(e[0] == 'input' for e in events[:-1]), events
            assert events[-1] == ['change', node.input_value(), True], (selector, kind, events)
            assert events[-2][1] == node.input_value(), (selector, kind, events)
            if minimum == 1:
                assert len(events) == 2, (selector, kind, events)
            rows.append(dict(slider=selector, gesture=kind, events=events))
            reset_events()

        reset_events()
        touch(session, 'Start', left + width * .76, y)
        touch(session, 'End')
        verify('tap')
        previous = float(node.input_value())
        node.press("ArrowLeft")
        assert abs(float(node.input_value()) - previous + step) < 1e-6
        verify('keyboard')
        page.mouse.click(left + width * .17, y)
        verify('mouse')
        touch(session, 'Start', left + width * .25, y)
        for fraction in (.44, .69, .88, .60, .93):
            touch(session, 'Move', left + width * fraction, y + 1)
        assert node.evaluate("el=>+el.value > .85 * el.max"), (selector, 'no live drag')
        touch(session, 'End')
        verify('drag', 2)
        node.press('Home')
        verify('home')
        # One large movement back to the existing stop must discard the
        # initial tap even if the native slider has no new value to report.
        touch(session, 'Start', left + width * .8, y)
        touch(session, 'Move', left + 2, y)
        touch(session, 'End')
        assert node.evaluate("el=>el.value===el.min && sliderEvents.length===0"), selector
        rows.append(dict(slider=selector, gesture='return', value=node.input_value(), events=[]))
        page.wait_for_timeout(300)

    for field in ('blur', 'dim', 'tint'):
        if field == 'tint' and skin in ('default', 'cyber'):
            continue
        reject('#appearance-' + field)
    reject('#appearance-blur', cancel=True)
    accept('#appearance-blur')
    if skin == 'liquid':
        page.locator('#mode-pill').tap()
        page.locator('#visual-lab').wait_for()
        reject('#lab-wall-blur')
        reject('#visual-lab [data-adjust=tint]')
        page.locator('#visual-lab [data-group=optics]').tap()
        reject('#visual-lab [data-adjust=blur]')
        accept('#visual-lab [data-adjust=blur]')
    assert not errors, errors
    page.context.close()
    return rows


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('preview', type=Path)
    parser.add_argument('--out', type=Path)
    parser.add_argument('--size', default='390x762')
    parser.add_argument('--skins', nargs='+', default=['liquid'], choices=SKINS)
    args = parser.parse_args()
    size = tuple(map(int, args.size.split('x')))
    with sync_playwright() as p:
        browser = launch(p)
        result = {'browser': browser.version, 'size': size}
        for skin in args.skins:
            result[skin] = check(browser, args.preview.read_text(), skin, size)
            print(skin, len(result[skin]), 'gestures OK', flush=True)
        browser.close()
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
