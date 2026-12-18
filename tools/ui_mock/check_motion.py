"""在 Chromium 中用真实触屏事件回归导航、弹层和动效设置。

node tools/ui_mock/build.js --variant=prism dist/preview.html
python tools/ui_mock/check_motion.py dist/preview.html
"""
import argparse
import shutil
from pathlib import Path

from playwright.sync_api import Error, sync_playwright


ROUTES = ["devices", "apps", "vector", "stats", "settings"]
VIEWPORTS = [(320, 720), (360, 800), (390, 844), (412, 915), (430, 932),
             (844, 390), (1024, 768)]


def check(page, file):
    failures = []
    requests = []
    url = "https://preview.hnc.invalid/"

    def load(route):
        if route.request.url == url:
            route.fulfill(path=file, content_type="text/html;charset=utf-8")
        else:
            requests.append(route.request.url)
            route.abort()

    page.on("pageerror", lambda err: failures.append(str(err)))
    page.route("**/*", load)
    page.set_default_timeout(18000)
    page.goto(url)
    page.wait_for_function("() => window.__HNC_MOCK_PREVIEW__ && S.booted && window.HNCMock")
    page.evaluate("HNCMock.pause()")
    assert page.evaluate("""() => {
      const saved = FX;
      try {
        return Object.entries(FX_PRESETS).every(([name, preset]) => {
          FX = Object.assign({}, preset);
          return fxPreset() === name;
        });
      } finally { FX = saved; }
    }""")
    print("PASS 所有动效预设可独立识别")
    cdp = page.context.new_cdp_session(page)

    def touch(phase, x=None, y=None):
        points = [] if x is None else [{"id": 1, "x": x, "y": y}]
        cdp.send("Input.dispatchTouchEvent", {"type": "touch" + phase, "touchPoints": points})

    def center(selector):
        box = page.locator(selector).first.bounding_box()
        return box["x"] + box["width"] / 2, box["y"] + box["height"] / 2

    def tab(index):
        return '#tabs [data-tab="' + ROUTES[index] + '"]'

    def settled(index):
        page.wait_for_function("() => !L.raf && !L.down && !L.drag")
        aligned = page.evaluate("""() => {
          const active = document.querySelector('#tabs [aria-selected=true].on');
          if (!active) throw Error('导航缺少选中项');
          const a = active.getBoundingClientRect(), b = lens.getBoundingClientRect();
          const r = bar.getBoundingClientRect();
          return {
            name: active.dataset.tab, page: S.page,
            delta: Math.abs(a.left + a.right - b.left - b.right)/2,
            bottom: innerHeight - r.bottom,
            fits: r.left >= -1 && r.right <= innerWidth + 1 && r.height >= 44
          };
        }""")
        assert aligned["name"] == aligned["page"] == ROUTES[index], aligned
        assert aligned["delta"] < 1 and aligned["fits"] and aligned["bottom"] >= -1, aligned
        return aligned

    def drag(cancel=False):
        x, y = center(tab(0))
        dest, _ = center(tab(4))
        touch("Start", x, y)
        for i in range(1, 6):
            touch("Move", x + (dest - x) * i / 8, y)
        page.wait_for_function("() => L.drag && L.tx>L.layout.padL+L.layout.w*2 && Math.abs(L.x-L.tx)<.5")
        assert page.evaluate("S.page==='devices' && L.x>L.layout.padL+L.layout.w*2")
        if cancel:
            touch("Cancel")
            settled(0)
        else:
            touch("Move", dest, y)
            touch("End")
            settled(4)

    for mode in ("liquid", "frosted", "default", "cyber", "alpha2"):
        page.evaluate("m => setStyle(m)", mode)
        page.wait_for_function("m => motionTheme() === m", arg=mode)
        page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
        settled(0)
        drag(cancel=True)
        drag()
        page.locator(tab(4)).press("Home")
        settled(0)
        page.locator(tab(0)).press("ArrowRight")
        settled(1)
        page.tap(tab(0))
        settled(0)
        print("PASS", mode, "拖动、触摸取消、键盘和点击")

    page.evaluate("setStyle('liquid')")
    for width, height in VIEWPORTS:
        page.set_viewport_size({"width": width, "height": height})
        for index in (4, 0):
            page.tap(tab(index))
            settled(index)
        print("PASS", width, height, "两端对齐")

    page.set_viewport_size({"width": 390, "height": 844})
    try:
        cdp.send("Emulation.setSafeAreaInsetsOverride", {"insets": {"bottom": 28}})
    except Error as err:
        if "wasn't found" not in str(err):
            raise
        print("SKIP 浏览器不支持模拟安全区")
    else:
        page.wait_for_function("() => innerHeight - bar.getBoundingClientRect().bottom >= 28")
        assert settled(0)["bottom"] >= 28
        cdp.send("Emulation.setSafeAreaInsetsOverride", {"insets": {}})
        print("PASS 28px 底部安全区")

    page.tap("#q")
    page.wait_for_function("() => getComputedStyle(bar).visibility === 'hidden'")
    page.evaluate("document.activeElement.blur()")
    page.wait_for_function("() => getComputedStyle(bar).visibility === 'visible'")
    settled(0)
    print("PASS 编辑时隐藏底栏，退出后恢复")

    # Interrupt the horizontal slide at a known fraction of its duration.
    # Both scrollers must retain their current positions through reversal.
    assert page.evaluate("""() => {
      go('apps');
      if (gliding.length!==2) return false;
      const p=document.querySelector('#p-devices'), a=document.querySelector('#p-apps');
      for (const {effect} of gliding) {effect.pause();effect.currentTime=85}
      const x=a.getBoundingClientRect().left, old=p.getBoundingClientRect().left;
      if (x<=0 || old>=0 || Math.abs(x-old-innerWidth)>1 || !p.inert) return false;
      go('devices');
      return !p.inert && a.inert && Math.abs(x-a.getBoundingClientRect().left)<1 &&
        Math.abs(old-p.getBoundingClientRect().left)<1;
    }""")
    page.wait_for_function("() => !gliding.length && !document.querySelector('.page[inert],.page[data-glide]')")
    settled(0)
    print("PASS 横向切页反向中断时保留两页位置，退出页不接收输入")
    assert page.evaluate("""() => {
      const rail=document.querySelector('#qpill-bar');
      const all=rail.querySelector('[data-qpill=all]');
      rail.querySelector('[data-qpill=blocked]').click();
      if (!rail._sweep || S.qpill!=='blocked') return false;
      rail._sweep.pause(); rail._sweep.currentTime=65;
      const before=rail.querySelector('.qpill.on .qpill-fill').getBoundingClientRect();
      all.click();
      const after=rail.querySelector('.qpill.on .qpill-fill').getBoundingClientRect();
      return all.isConnected && all.classList.contains('on') && S.qpill==='all' &&
        Math.abs(before.x-after.x)<1 && Math.abs(before.width-after.width)<1;
    }""")
    print("PASS 筛选透镜可在移动中反向，按钮保留原节点")

    # Evaluate both sides of the interruption in a single event callback.
    assert page.evaluate("""async () => {
      go('stats');
      await new Promise(r => requestAnimationFrame(r));
      const x=L.x, v=L.v;
      go('settings');
      return x === L.x && v === L.v && Math.abs(v) > 0;
    }""")
    settled(4)
    page.tap('#p-settings [data-tool="look"]')
    page.wait_for_function("() => SM.open && !shSpring.raf")
    x, y = center('#sheet .grab')
    touch("Start", x, y)
    touch("Move", x, y + 40)
    touch("Move", x, y + 115)
    page.wait_for_function("() => shSpring.x > 100")
    touch("Cancel")
    page.wait_for_function("() => SM.open && !shSpring.raf && shSpring.x === 0")
    assert page.evaluate("""async () => {
      closeSheet();
      await new Promise(r => requestAnimationFrame(r));
      const x=shSpring.x, v=shSpring.v;
      document.querySelector('#p-settings [data-tool="look"]').click();
      return SM.open && x === shSpring.x && v === shSpring.v && v > 0;
    }""")
    page.wait_for_function("() => !shSpring.raf && SM.open")
    page.tap("#sheet [data-close]")
    page.wait_for_function("() => !shSpring.raf && !SM.open && !SM.closing")
    print("PASS 导航与弹层打断保留位置和速度，取消下拉恢复")

    page.evaluate("HNCMotion.set({speed:2,stiffness:2,damping:.3,stretch:2,zoom:1.25})")
    page.tap(tab(0))
    settled(0)
    page.evaluate("HNCMotion.set({speed:.4,stiffness:.3,damping:.3})")
    page.tap(tab(2))
    settled(2)
    page.evaluate("HNCMotion.reset()")
    page.wait_for_function("""() => {
      const pg = document.querySelector('#p-vector');
      return pg.scrollHeight - pg.clientHeight > 64;
    }""")
    page.evaluate("document.querySelector('#p-vector').scrollTop = 64")
    page.wait_for_function("() => getComputedStyle(document.querySelector('#htitle')).opacity === '1'")
    assert page.evaluate("""() => {
      const t = document.querySelector('#htitle');
      const r = t.getBoundingClientRect();
      const clear = [...document.querySelectorAll('.header button')].every(button => {
        const b = button.getBoundingClientRect();
        return !b.width || r.right <= b.left || b.right <= r.left;
      });
      const collapsed = getComputedStyle(document.querySelector('#p-vector'), '::before').opacity === '0';
      FX.title = false;
      applyMotion();
      const disabled = getComputedStyle(t).display === 'none';
      FX.title = true;
      applyMotion();
      return t.textContent === '智能护航' && r.width > 0 && clear && collapsed && disabled;
    }""")
    print("PASS 滚动收起大标题、避让信号和工具按钮、手动关闭收起")
    page.emulate_media(reduced_motion="reduce")
    page.wait_for_function("() => !motionOn()")
    page.tap(tab(0))
    assert page.evaluate("!L.raf && L.x===L.tx && L.v===0")
    settled(0)
    print("PASS 动效参数组合与系统减少动态效果")
    assert not failures, failures
    assert not requests, requests


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preview", type=Path)
    parser.add_argument("--chromium", default=shutil.which("chromium"))
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        try:
            test = browser.new_page(viewport={"width": 390, "height": 844},
                                    is_mobile=True, has_touch=True, locale="zh-CN")
            check(test, args.preview.resolve())
        finally:
            browser.close()
