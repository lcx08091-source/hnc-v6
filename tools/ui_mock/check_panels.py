"""Exercise the actual offline menus, disclosures, sheets and connection drawer.

python tools/ui_mock/check_panels.py preview.html [output_folder]
"""
import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

from check_matrix import launch, open_preview
from check_optics import frames, touch


def check(browser, file, output, theme):
    page, errors = open_preview(browser, file.read_text(encoding="utf-8"))
    if theme:
        page.evaluate("mode=>setTheme(mode)", theme)
    session = page.context.new_cdp_session(page)
    if output:
        output.mkdir(parents=True, exist_ok=True)

    def shot(name):
        if output:
            page.screenshot(path=output / (name + ".png"))

    def rest(selector):
        page.wait_for_function("""s => {
          const el = document.querySelector(s);
          return el && !el.getAnimations().some(a => a.playState !== 'finished');
        }""", arg=selector)

    def settled_sheet():
        page.wait_for_function("() => !SM.open && !SM.closing && !shSpring.raf && !_mh.inFlight && !_mh.scheduled")
        assert page.evaluate("""() => !$('#sheet').style.clipPath && !$('#sheet-body').style.opacity &&
            !$('#scrim').style.opacity && !$('#scrim').style.transition""")

    assert page.evaluate("motionTheme()==='liquid' && motionOn()")
    # Even when a dock/safe area leaves too little room below the capsule,
    # the last menu item should be touchable, not covered by a tab.
    for w, h in ((320, 720), (667, 320), (390, 844)):
        page.set_viewport_size({"width": w, "height": h})
        page.evaluate("""() => {
          const b = $('.dd-btn').getBoundingClientRect();
          if (innerWidth>innerHeight) $('#p-devices').scrollTop += b.top - 110;
          else $('#p-devices').scrollTop=0;
        }""")
        frames(page)
        page.tap(".dd-btn")
        rest(".dd.open .dd-menu")
        assert page.evaluate("""() => {
          const menu = $('.dd-menu'), last = menu.lastElementChild, r = last.getBoundingClientRect();
          return $('.dd-btn').getAttribute('aria-expanded') === 'true' &&
            menu.getBoundingClientRect().top >= $('.header').getBoundingClientRect().bottom - 1 &&
            r.bottom < $('#tabbar').getBoundingClientRect().top &&
            last.contains(document.elementFromPoint(r.left+16,r.top+r.height/2));
        }"""), (w, h)
        shot(f"menu-{w}")
        page.tap(".dd-btn")
        rest(".dd:not(.open) .dd-menu")
        assert page.evaluate("getComputedStyle($('.dd-menu')).visibility === 'hidden'")
    print("PASS 设备过滤菜单锚点、末项可点击、横竖屏与收起", flush=True)

    # Choosing an option also redraws the device list. The menu should
    # stay mounted and collapse back into its label during that redraw.
    for key in ("online_only", "recent"):
        page.tap(".dd-btn")
        rest(".dd.open .dd-menu")
        assert page.evaluate("""key => {
          const menu=$('.dd-menu'), btn=$('.dd-btn'), r=menu.getBoundingClientRect();
          menu.querySelector('[data-filter="'+key+'"]').click();
          const reversed=menu.getBoundingClientRect();
          return S.filter===key && menu.isConnected && btn.isConnected &&
            btn.getAttribute('aria-expanded')==='false' && !$('.dd.open') &&
            menu.getAnimations().some(a=>a.transitionProperty==='transform') &&
            Math.abs(reversed.top-r.top) < 1 && Math.abs(reversed.height-r.height) < 1;
        }""", key)
        rest(".dd:not(.open) .dd-menu")
    print("PASS 切换实际过滤选项，设备列表重绘保留弹性收拢", flush=True)

    # Pause the browser's actual grid interpolation and reverse it in the
    # same JS turn. A display:none shortcut would have no transition here.
    def interrupt(container, button):
        result = page.evaluate("""([owner, trigger]) => {
          const root = $(owner), fold = root.querySelector(':scope>.fold');
          const control = $(trigger), h = () => fold.getBoundingClientRect().height;
          const initial=h();
          control.click();
          const reveal = fold.getAnimations().find(a=>a.transitionProperty==='grid-template-rows');
          if (!reveal) throw Error('Missing disclosure animation: ' + owner);
          reveal.pause(); reveal.currentTime=90;
          const before=h(), full=fold.querySelector('.fold-in').scrollHeight;
          control.click();
          return {initial, before, after:h(), full, open:root.classList.contains('open')};
        }""", [container, button])
        assert result["initial"] == 0 and not result["open"], (container, result)
        assert 2 < result["before"] < result["full"] - 2, (container, result)
        assert abs(result["before"] - result["after"]) < 1.5, (container, result)
        rest(container + " > .fold")

    trigger = "[data-key=gops]"
    interrupt("#gops", trigger)
    page.tap(trigger)
    rest("#gops.open > .fold")
    page.wait_for_timeout(550)  # wait for the browser's smooth scroll to end
    assert page.evaluate("""() => {
      const r=$('[data-key=gops]').getBoundingClientRect();
      return r.top >= $('.header').getBoundingClientRect().bottom-1 &&
        $('[data-key=gops]').getAttribute('aria-expanded')==='true';
    }""")
    shot("actions")
    page.tap(trigger)
    rest("#gops:not(.open) > .fold")
    assert not page.locator("#gops").is_visible()
    interrupt("#dev-list > .dev", "#dev-list .dev-h")
    print("PASS 操作面板、设备折叠中途反向，自动滚动保留操作入口", flush=True)

    # Settings rows skip their collapsed contents. Reveal them before
    # the very first grid frame, including a reversal in this same task.
    page.tap('#tab-settings')
    page.wait_for_selector('#p-settings.on [data-foldkey="scard-look"]')
    page.wait_for_function("() => !gliding.length")
    interrupt('[data-foldkey="scard-look"]', '[data-key="scard-look"]')
    page.tap('#tab-devices')
    page.wait_for_function("() => S.page==='devices' && !gliding.length")
    print("PASS 设置组反向折叠，首帧可见且中断不归零", flush=True)

    for selector, kind in (("#sig-pill", "signal"), ("#bell", "alerts")):
        page.tap(selector)
        page.wait_for_function("k => SM.open && !shSpring.raf && $('#sheet').dataset.kind===k", arg=kind)
        shot(kind)
        # Closing invalidates data immediately. Its style must survive
        # until exit, otherwise the grabber/footers resize on frame one.
        state = page.evaluate("""() => {
          const s=$('#sheet'), bounds=()=>[s.getBoundingClientRect().top,s.offsetHeight,
            getComputedStyle(s.querySelector('.grab')).display, getComputedStyle(s).backgroundColor];
          const before=bounds();
          closeSheet(0);
          return {before, after:bounds(), kind:s.dataset.kind, closing:SM.closing};
        }""")
        assert abs(state["before"][0] - state["after"][0]) < .5, state
        assert state["before"][1:] == state["after"][1:] and not state["kind"] and state["closing"], state
        settled_sheet()

    page.tap("#bell")
    page.wait_for_function("() => SM.open && !shSpring.raf")
    # Losing pointer capture to the host during a drag must spring back,
    # even if the discarded gesture already crossed the close threshold.
    grab = page.locator("#sheet .grab")
    grab.evaluate("""el => el.addEventListener('gotpointercapture',
        e => el._testPointerId=e.pointerId, {once:true})""")
    g = grab.bounding_box()
    x, y = g["x"]+g["width"]/2, g["y"]+g["height"]/2
    page.mouse.move(x, y)
    page.mouse.down()
    page.mouse.move(x, y+110)
    assert page.evaluate("shSpring.x > 100 && $('#sheet').classList.contains('is-dragging')")
    grab.evaluate("el => el.releasePointerCapture(el._testPointerId)")
    page.mouse.move(x, y+114)
    page.mouse.up()
    page.wait_for_function("() => SM.open && !shSpring.raf && shSpring.x === 0")
    print("PASS 拖动中丢失指针捕获后恢复，保留当前弹层", flush=True)
    assert page.evaluate("""() => {
      const s=$('#sheet'), before = s.offsetHeight;
      confirmSheet('测试','取消后返回','确定');
      const fit=s._resizeAnim;
      if (!fit || Math.abs(before-s.offsetHeight)>1) return false;
      fit.pause();fit.currentTime=90;
      const mid=s.offsetHeight;
      closeSheet(0);
      return mid<before && s.offsetHeight===mid;
    }""")
    settled_sheet()
    print("PASS 信号、告警关闭首帧及二级确认中断，无高度/底色跳变", flush=True)

    # Close a shared-element reveal while its top is still near the icon.
    # Falling back to the bottom-sheet drag clamp used to skip over 80px.
    assert page.evaluate("""() => {
      const old=FX.morph, b=$('#sig-pill'), s=$('#sheet');
      FX.morph=true;
      b.dispatchEvent(new PointerEvent('pointerdown', {bubbles:true}));
      b.click();
      const a=s._morphAnim;
      if (!a) throw Error('Missing signal morph');
      a.pause();a.currentTime=55;
      const y=s.getBoundingClientRect().top, clip=getComputedStyle(s).clipPath;
      closeSheet(0);
      FX.morph=old;
      return SM.closing && Math.abs(y-s.getBoundingClientRect().top)<.5 &&
        clip!=='none' && clip===getComputedStyle(s).clipPath;
    }""")
    settled_sheet()
    assert page.evaluate("getComputedStyle($('#sheet')).visibility==='hidden'")
    print("PASS 共享元素展开时反向收起，保留屏幕位置和裁切边界", flush=True)

    assert page.evaluate("""() => {
      const old=FX.morph, b=$('#sig-pill'), s=$('#sheet');
      FX.morph=true;
      b.dispatchEvent(new PointerEvent('pointerdown', {bubbles:true}));
      b.click();
      const a=s._morphAnim;
      a.pause();a.currentTime=60;
      setLowFx(true, true);
      FX.morph=old;
      return !s._morphAnim && a.playState==='idle' && getComputedStyle(s).clipPath==='none'
        && s.classList.contains('show') && !s.classList.contains('is-spring');
    }""")
    page.evaluate("closeSheet(0)")
    settled_sheet()
    rest("#sheet")
    page.evaluate("setLowFx(false, true)")
    print("PASS 展开中切换简化动效，回收共享元素动画", flush=True)

    page.tap("#tabs [data-tab=vector]")
    page.wait_for_function("() => !gliding.length && vectorReady")
    page.tap('[data-seg="v6-tab"] button[data-v=troubleshoot]')
    entry = page.locator('#p-vector [data-v6-act=open-scalpel][data-scope=all]').first
    entry.evaluate("el=>el.click()")
    drawer = "#v6-scalpel-drawer"
    rest(drawer + ".show")
    r = page.locator(drawer + " .grab").bounding_box()
    assert r["height"] >= 3 and r["width"] >= 30, r
    x, y = r["x"]+r["width"]/2, r["y"]+r["height"]/2
    touch(session, "Start", x, y)
    touch(session, "Move", x, y+34)
    touch(session, "Move", x, y+104)
    page.wait_for_function("() => $('#v6-scalpel-drawer').classList.contains('is-dragging')")
    shot("drawer-pull")
    touch(session, "Cancel")
    page.wait_for_function("() => $('#v6-scalpel-drawer').matches('.show:not(.is-dragging,.is-spring)')")
    actual = page.locator(drawer + " .grab").bounding_box()
    assert abs(actual["y"]-r["y"]) < 1, (actual, r)
    # Back should remove just the top modal, including while the sheet
    # is arriving. A second Back must leave the underlying route intact.
    page.evaluate("""() => { confirmSheet('连接详情', '取消后返回', '确定') }""")
    page.wait_for_function("() => SM.open && _mh.curDepth===2")
    page.go_back()
    settled_sheet()
    assert page.evaluate("() => _mh.curDepth===1 && $('#v6-scalpel-drawer').matches('.show')")
    page.go_back()
    page.wait_for_function("() => $('#v6-scalpel-drawer').hidden && !_mh.curDepth && !_mh.inFlight")
    assert page.evaluate("S.page==='vector' && !document.documentElement.classList.contains('modal-open')")
    entry.evaluate("el=>el.click()")
    rest(drawer + ".show")
    page.locator(drawer + " [data-v6-act=scalpel-close]").tap()
    page.wait_for_function("() => $('#v6-scalpel-drawer').hidden && !_mh.inFlight")
    print("PASS 连接抽屉取消拖动、两层浏览器后退、重新打开与关闭", flush=True)

    page.emulate_media(reduced_motion="reduce")
    page.wait_for_function("() => !motionOn()")
    assert page.evaluate("""() => {
      go('devices');
      const btn=$('[data-key=gops]'), p=$('#gops');
      btn.click();const h=p.offsetHeight;
      btn.click();$('.dd-btn').click();closeDD();
      return h>50 && !p.offsetHeight && getComputedStyle($('.dd-menu')).visibility==='hidden';
    }""")
    assert not errors, errors
    page.close()
    print("PASS 系统减少动态效果，离线隔离与无脚本异常", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preview", type=Path)
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--theme", choices=("light", "dark"))
    args = parser.parse_args()
    with sync_playwright() as p:
        browser = launch(p)
        check(browser, args.preview, args.output, args.theme)
        browser.close()
