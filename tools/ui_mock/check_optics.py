"""在 Chromium 中检查离线预览和同一份 WebGL 光学引擎。

python tools/ui_mock/check_optics.py --preview dist/preview.html --background forest.jpg
python tools/ui_mock/check_optics.py --dpr 3 --out dist/optics-3

需要 Python Playwright、Chromium、Pillow、NumPy，未指定预览时用 Node 构建。
整页截图保留真实合成和触控路径。独立灰阶靶去掉 CSS 染色和阴影，测量
通道偏移，避免把壁纸和前景自身的颜色误算为色散。所有坐标为 CSS px。
"""
import argparse
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import numpy as np
from PIL import Image
from playwright.sync_api import sync_playwright


RECIPES = ("pure", "prism", "dew")
URL = "https://optics.invalid/"
# 靶面宽高与底图的移动距离都对齐到 32 px，避免低分辨率纹理的采样相位改变。
TARGET = """<!doctype html><html lang="zh-CN" data-lg-scope="full">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{margin:0;overflow:hidden}
canvas,#p-devices{position:fixed;inset:0;width:100%;height:100%}
canvas{pointer-events:none}
.net-overview{position:absolute;left:24px;top:36px;width:336px;height:220px;border-radius:36px}
.sample{position:absolute;left:40px;top:278px;width:126px;height:126px;border-radius:50%}
.search{position:absolute;left:194px;top:318px;width:178px;height:46px;border-radius:24px}
#front{position:absolute;left:98px;top:76px;color:#000;font:700 34px/36px sans-serif;
  background:#eee;padding:10px;width:100px}
</style>
<div class="mesh"></div>
<div id="p-devices">
  <div class="net-overview"><div id="front">21.56</div></div>
  <div class="sample"></div><div class="device-query"><div class="search"></div></div>
</div>
<script>
const S={style:'liquid',glassMode:'liquid',lgVariant:'prism',glassTint:50,page:'devices'};
const normLgVariant=v=>v, glassTintVars=()=>({up:0,dn:0}), motionOn=()=>true, fxOn=()=>true;
function scene(kind,dy=0) {
  const c=document.createElement('canvas'), d=Math.min(devicePixelRatio,2);
  c.width=innerWidth*d; c.height=innerHeight*d; c.className='current';
  const g=c.getContext('2d',{alpha:false});
  g.scale(d,d);
  g.fillStyle=kind==='flat'?'#797979':'white';
  g.fillRect(0,0,innerWidth,innerHeight);
  g.translate(0,-dy);
  if(kind==='grid') {
    g.fillStyle='black';
    for(let i=0;i<600;i+=12){g.fillRect(i,0,2,600);g.fillRect(0,i,400,2)}
  }
  function stripes(degrees,width,colors) {
    g.save();
    g.rotate(degrees*Math.PI/180);
    for(let i=-96/width;i<800/width;i++) {
      g.fillStyle=colors[(i+colors.length*100)%colors.length];
      g.fillRect(width*i,-600,width,1300);
    }
    g.restore();
  }
  if(kind==='diag')stripes(31,8,['#111','#eee']);
  if(kind==='color')stripes(27,32,['#e23','#64f','#ffc231','#0de','#000','#fff']);
  if(kind==='texture') {
    stripes(14,32,['#1d4052','#d3daa2','#57816b']);
    stripes(78,1,['#0008','transparent']);
    stripes(17,1,['#fff5','transparent','transparent']);
  }
  document.querySelector('.mesh').replaceChildren(c);
}
</script></html>"""


def wait(page, expr, timeout=10):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if page.evaluate(expr):
            return
        page.wait_for_timeout(40)
    state = page.evaluate("window.HNCOptics && HNCOptics.info")
    raise AssertionError(f"等待超时 {expr}，光学状态 {state}。请检查 WebGL 2 支持。")


def frames(page):
    page.evaluate("() => new Promise(ok=>requestAnimationFrame(()=>requestAnimationFrame(ok)))")


def capture(page, args, name):
    frames(page)
    page.screenshot(path=args.out / (name + ".png"))


def touch(session, event, x=0, y=0):
    points = [] if event in ("End", "Cancel") else [{"x": x, "y": y, "id": 1}]
    session.send("Input.dispatchTouchEvent", {"type": "touch" + event, "touchPoints": points})


def check_gestures(page, args):
    session = page.context.new_cdp_session(page)
    info = "HNCOptics.info"
    box = page.locator(".net-overview").bounding_box()
    before = page.evaluate(info)
    touch(session, "Start", box["x"] + 14, box["y"] + 48)
    wait(page, f"HNCOptics.info.draws>{before['draws']}")
    page.wait_for_timeout(120)
    capture(page, args, "press")
    pressed = page.evaluate(info)
    touch(session, "End")
    page.wait_for_timeout(300)
    capture(page, args, "release")
    released = page.evaluate(info)
    assert released["draws"] > pressed["draws"] and released["uploads"] == before["uploads"], released

    # A native dialog can take focus while the finger is still down. Inspect
    # the actual optical pixels *before* the host sends an eventual cancel.
    touch(session, "Start", box["x"] + 14, box["y"] + 48)
    wait(page, f"HNCOptics.info.draws>{released['draws']}")
    page.wait_for_timeout(150)
    capture(page, args, "press-before-blur")
    held = page.evaluate(info)
    page.evaluate("window.dispatchEvent(new Event('blur'))")
    wait(page, f"HNCOptics.info.draws>{held['draws']}")
    capture(page, args, "after-blur")
    touch(session, "Cancel")
    assert page.evaluate(info)['uploads']==before['uploads']

    # 在实际滚动和调低渲染分辨率期间，所有可见的窗口都必须继续折射。
    page.evaluate("""() => {
      const p=document.querySelector('#p-devices');
      let steps=0;
      function move(){
        p.scrollTop=32+Math.round(13*Math.sin(++steps*.32));
        if(steps<300)window.testFrame=requestAnimationFrame(move);
      }
      move();
    }""")
    wait(page, f"HNCOptics.info.quality<.65 && HNCOptics.info.draws>{released['draws']+2}")
    capture(page, args, "scroll-active")
    moving = page.evaluate("""() => ({...HNCOptics.info,
        hidden:document.querySelector('#hnc-optics').hidden,
        count:document.querySelectorAll('[data-refract]').length,
        width:document.querySelector('#hnc-optics').width})""")
    assert moving["path"] == "webgl" and not moving["hidden"] and moving["count"] == moving["windows"] > 0, moving
    assert moving["uploads"] == before["uploads"] and moving["quality"] < 1, moving
    assert page.locator(".net-overview[data-refract], #dev-list[data-refract]").count() == 2
    page.evaluate("""() => {
      cancelAnimationFrame(testFrame);
      document.querySelector('#p-devices').scrollTop=32;
    }""")
    frames(page)
    wait(page, "HNCOptics.info.path==='webgl' && HNCOptics.info.quality===1 && document.querySelector('.net-overview[data-refract]')")
    assert page.locator('#hnc-optics').evaluate("el=>el.width") > moving["width"]
    capture(page, args, "scrolled")
    rest = page.evaluate(info)
    new_box = page.locator(".net-overview").bounding_box()
    assert abs(box["y"] - new_box["y"] - 32) < 1, (box, new_box)
    assert rest["draws"] > moving["draws"] and rest["uploads"] == before["uploads"], rest
    page.wait_for_timeout(250)
    assert page.evaluate(info) == rest, "静止时仍在重绘"
    page.evaluate("document.querySelector('#p-devices').scrollTop=0")
    frames(page)
    wait(page, "HNCOptics.info.path==='webgl' && HNCOptics.info.quality===1")
    capture(page, args, "restored")

    def center(tab):
        rect = page.locator(f"#tabs [data-tab={tab}]").bounding_box()
        return rect["x"] + rect["width"] / 2, rect["y"] + rect["height"] / 2

    x, y = center("devices")
    dest, _ = center("stats")
    lens = page.locator("#lens")
    start = lens.bounding_box()
    touch(session, "Start", x, y)
    wait(page, "L.down && !L.drag && L.contact>.98 && !L.raf")
    held = lens.bounding_box()
    rail = page.locator("#tabbar").bounding_box()
    assert held["height"] > rail["height"] and held["y"] < rail["y"]
    assert held["width"] > start["width"] * 1.10
    assert page.locator("#dock-bend feDisplacementMap").count() == 3
    page.evaluate("window.testBend=document.querySelector('#dock-bend feImage')")
    capture(page, args, "lens-held")
    assert lens.bounding_box()["width"] > start["width"]
    for i in range(1, 7):
        touch(session, "Move", x + (dest - x) * i / 6, y)
    wait(page, "L.down && L.drag && L.contact>.8 && Math.abs(L.x-L.tx)<5")
    capture(page, args, "lens-drag")
    drag = lens.bounding_box()
    assert page.evaluate("testBend===document.querySelector('#dock-bend feImage')")
    assert drag["width"] > start["width"] and page.evaluate("S.page==='devices'"), drag
    touch(session, "End")
    wait(page, "S.page==='stats' && !L.raf && !L.down && !gliding.length && HNCOptics.info.path==='webgl' && HNCOptics.info.quality===1")
    capture(page, args, "lens-snapped")
    end = lens.bounding_box()
    assert abs(end["height"] - start["height"]) < 1
    assert not page.locator("#lens[data-bend],[data-aperture]").count()
    assert abs(end["width"] - start["width"]) < 1
    assert abs(end["x"] + end["width"] / 2 - dest) < 1
    assert abs(drag["x"] + drag["width"] / 2 - dest) < 7
    session.detach()
    return {"before": before, "pressed": pressed, "released": released, "scroll": moving,
            "settled": rest, "panel": box, "held": held, "rail": rail, "lens": [start, drag, end]}


def check_preview(page, args, preview, errors):
    def route(r):
        if r.request.url == URL:
            r.fulfill(path=preview, content_type="text/html; charset=utf-8")
        else:
            errors.append("意外网络请求 " + r.request.url[:120])
            r.abort()

    page.route("**/*", route)
    page.goto(URL)
    wait(page, "window.HNCMock && S.booted && S.devLoaded && window.HNCLab")
    page.evaluate("""() => {
      HNCMock.pause(); setStyle('liquid'); setTheme('light'); setGlassTint(50);
      HNCOptics.mode('auto'); HNCLab.probe('grid');
    }""")
    # The default layered page must keep its controls refractive without
    # allocating an optical window for the reading surfaces. Continue with
    # the existing large-panel measurements on the same canvas in full mode.
    page.evaluate("setLgScope('controls')")
    wait(page, """HNCOptics.info.path==='webgl' &&
      document.querySelector('.search[data-refract]') && document.querySelector('.top-tools[data-refract]') &&
      !document.querySelector('.net-overview[data-refract], #dev-list[data-refract]')""")
    page.evaluate("window.initialCanvas=document.querySelector('#hnc-optics')")
    for variant in RECIPES:
        page.evaluate("v=>setLgVariant(v)", variant)
        capture(page, args, "layered-" + variant)
        assert page.locator("#dock-bend feDisplacementMap").count() == (3 if variant == "prism" else 1)
        assert not page.locator(".net-overview[data-refract],#dev-list[data-refract]").count()
    page.evaluate("setLgScope('full')")
    active = "HNCOptics.info.path==='webgl' && !!document.querySelector('.net-overview[data-refract]')"
    wait(page, active)
    assert page.evaluate("initialCanvas===document.querySelector('#hnc-optics')")
    page.wait_for_timeout(500)
    assert not page.locator(".dev[data-refract],.dev [data-refract],#tabbar [data-refract]").count()
    for variant in RECIPES:
        page.evaluate("v=>setLgVariant(v)", variant)
        capture(page, args, "preview-" + variant)
        assert page.locator("#dock-bend feDisplacementMap").count() == (3 if variant == "prism" else 1)
    page.evaluate("setLgVariant('prism')")
    for kind in ("flat", "vivid", "bands"):
        uploads = page.evaluate("HNCOptics.info.uploads")
        page.evaluate("kind=>HNCLab.probe(kind)", kind)
        wait(page, f"{active} && HNCOptics.info.uploads>{uploads}")
        capture(page, args, "preview-" + kind)
    motion = check_gestures(page, args)
    page.evaluate("go('devices'); HNCLab.probe('none')")
    wait(page, active)
    capture(page, args, "default")
    if args.background:
        uploads = page.evaluate("HNCOptics.info.uploads")
        page.locator("#wp-file").set_input_files(args.background)
        wait(page, "document.documentElement.dataset.wpReady==='1'")
        wait(page, f"{active} && HNCOptics.info.uploads>{uploads}")
        page.wait_for_selector("#toast", state="hidden")
        capture(page, args, "wallpaper")
    page.evaluate("HNCOptics.mode('lite')")
    assert page.evaluate("HNCOptics.info.path==='native' && !document.querySelector('#hnc-optics,[data-refract]')")
    capture(page, args, "preview-native")
    page.evaluate("HNCOptics.mode('auto')")
    wait(page, active)
    return motion


def check_target(page, args, scripts):
    page.set_content(TARGET)
    for script in scripts:
        page.add_script_tag(content=script)
    page.evaluate("scene('grid'); liquidGlass()")
    wait(page, "HNCOptics.info.path==='webgl' && HNCOptics.info.windows===3")

    def sample(name, code):
        page.evaluate(code)
        capture(page, args, name)

    for recipe in RECIPES:
        sample("grid-" + recipe, f"S.lgVariant='{recipe}'; liquidGlass()")
    sample("flat", "S.lgVariant='prism'; liquidGlass(); scene('flat')")
    sample("diag", "scene('diag')")
    sample("diag-neutral", "HNCOptics.tune({dispersion:0})")
    sample("diag-none", "HNCOptics.tune({refraction:0})")
    sample("reference", "HNCOptics.mode('lite')")
    sample("color", "HNCOptics.tune({dispersion:1,refraction:1}); HNCOptics.mode('auto'); scene('color')")
    sample("color-scroll", "scene('color',32)")
    sample("color-flat-scroll", "HNCOptics.tune({refraction:0})")
    sample("color-flat", "scene('color')")
    sample("texture", "HNCOptics.tune({refraction:1}); scene('texture')")
    for _ in range(6):
        page.evaluate("S.style='cyber'; liquidGlass()")
        assert not page.locator("#hnc-optics,[data-refract]").count()
        page.evaluate("S.style='liquid'; liquidGlass()")
        wait(page, "HNCOptics.info.path==='webgl'")
        assert page.locator("#hnc-optics").count() == 1
    # 模拟 WebGL 2 不可用，应该返回原生路径而不留下半初始化的画布。
    page.evaluate("HNCOptics.mode('lite'); Hyalite.supported=()=>false; HNCOptics.mode('auto')")
    frames(page)
    assert page.evaluate("HNCOptics.info.path==='native' && !document.querySelector('#hnc-optics,[data-refract]')")


def measure(args, motion):
    def crop(name, box):
        x, y, w, h = [round(v * args.dpr) for v in box]
        with Image.open(args.out / (name + ".png")) as image:
            return np.asarray(image.crop((x, y, x+w, y+h)).convert("RGB"), dtype=np.int16)

    def diff(a, b, box):
        delta = np.abs(crop(a, box) - crop(b, box))
        return {"max": int(delta.max()), "mean": round(float(delta.mean()), 3),
                "pct": round(100 * np.count_nonzero(delta) / delta.size, 2)}

    edge = (62, 36, 260, 8)
    center = (82, 174, 210, 48)
    foreground = (123, 113, 115, 53)
    log = {"dpr": args.dpr, "motion": motion}
    for name in ["diag", "diag-neutral", "diag-none", "reference", "flat",
                 "grid-pure", "grid-prism", "grid-dew", "texture"]:
        rim, inner = crop(name, edge), crop(name, center)
        spread = np.ptp(rim, axis=-1)
        log[name] = {
            "edge-channel-max": int(spread.max()),
            "edge-channel-mean": round(float(spread.mean()), 2),
            "center-channel-max": int(np.ptp(inner, axis=-1).max()),
            "center-std": round(float(inner.std()), 2),
            "edge-range": [int(rim.min()), int(rim.max())],
        }
    log["refraction"] = diff("diag-neutral", "diag-none", edge)
    log["refraction-corner"] = diff("diag-neutral", "diag-none", (24, 36, 36, 36))
    log["refraction-center"] = diff("diag-neutral", "diag-none", (172, 100, 40, 12))
    log["foreground"] = diff("diag", "reference", foreground)
    log["foreground-scroll"] = diff("color-scroll", "reference", foreground)
    log["scroll"] = diff("color", "color-scroll", edge)
    # 仅底图上移 32 px。关闭放大时要求逐像素对齐，开启时取靠近光轴且避开
    # 文字的区域比较，不把靠近边缘处真实的透镜放大误判为底图漂移。
    x, y, w, h = 248, 100, 65, 60
    delta = crop("color-flat", (x, y+32, w, h)) - crop("color-flat-scroll", (x, y, w, h))
    after = crop("color-scroll", (x, y, w, h))
    errors = {dy: round(float(np.abs(crop("color", (x, y+dy, w, h))-after).mean()), 3)
              for dy in range(29, 36)}
    log["scroll-alignment"] = {"offset": min(errors, key=errors.get), "mae": errors,
                               "flat-max": int(np.abs(delta).max()), "flat-mae": round(float(np.abs(delta).mean()), 3)}
    panel = motion["panel"]
    panel_edge = (panel["x"], panel["y"] + 24, 12, 64)
    log["press"] = diff("press", "release", panel_edge)
    log["restored"] = diff("release", "restored", panel_edge)
    log["press-before-blur"] = diff("press-before-blur", "after-blur", panel_edge)
    log["released-on-blur"] = diff("after-blur", "release", panel_edge)
    start = motion["lens"][0]
    lens = (start["x"], start["y"], start["width"], start["height"])
    log["lens-motion"] = diff("restored", "lens-drag", lens)
    log["lens-energy"] = diff("restored", "lens-held", lens)
    return log


def verify(log):
    assert log["refraction"]["mean"] > 3
    assert log["refraction-corner"]["mean"] > 3
    assert log["refraction-center"]["mean"] < log["refraction"]["mean"]
    assert max(log["foreground"]["max"], log["foreground-scroll"]["max"]) <= 1
    assert abs(log["scroll-alignment"]["offset"] - 32) <= 1
    assert log["scroll-alignment"]["flat-max"] <= 2 and log["scroll-alignment"]["flat-mae"] < .1
    assert log["diag"]["edge-channel-mean"] > 1
    assert log["diag"]["center-channel-max"] <= 1
    assert log["diag-neutral"]["edge-channel-max"] <= 1
    assert log["flat"]["edge-channel-max"] <= 1
    assert log["flat"]["edge-range"][1] <= 123  # 灰度 121，检查假高光
    contrast = [log["grid-" + recipe]["center-std"] for recipe in ["dew", "prism", "pure"]]
    assert 0 < contrast[0] < contrast[1] < contrast[2]
    assert 0 < log["diag"]["center-std"] < log["reference"]["center-std"]
    assert log["restored"]["mean"] < 1
    assert log["released-on-blur"]["mean"] < 1
    for test in ["scroll", "lens-motion", "lens-energy", "press", "press-before-blur"]:
        assert log[test]["mean"] > 0.25, test


def run(args, preview):
    errors = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium, args=["--disable-dev-shm-usage"])

        def mobile(width, height):
            page = browser.new_page(viewport={"width": width, "height": height}, has_touch=True,
                                    device_scale_factor=args.dpr, is_mobile=True, offline=True, locale="zh-CN")
            page.on("pageerror", lambda err: errors.append(str(err)))
            return page

        preview_page = mobile(390, 844)
        motion = check_preview(preview_page, args, preview, errors)
        # 靶和成品使用完全相同的内联代码，支持在仓库外复核指定版本。
        scripts = preview_page.evaluate("""() => ['hyalite.js','js/optics.js'].map(name=>
          Array.from(document.scripts).find(s=>s.textContent.startsWith('/* '+name+' */')).textContent)""")
        preview_page.close()
        check_target(mobile(384, 544), args, scripts)
        assert not errors, errors
        result = {**measure(args, motion), "chromium": browser.version, "wallpaper": bool(args.background)}
        browser.close()
    (args.out / "metrics.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    verify(result)
    print(f"通过 {args.dpr}× 检查。截图与测量结果位于 {args.out}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preview", type=Path, help="指定完整的离线预览 HTML，默认临时构建")
    parser.add_argument("--out", type=Path, default=Path("dist/optics"))
    parser.add_argument("--dpr", type=int, choices=(1, 2, 3), default=2)
    parser.add_argument("--background", type=Path, help="通过壁纸导入控件加载本地照片")
    parser.add_argument("--chromium", default=shutil.which("chromium"))
    args = parser.parse_args()
    args.out.mkdir(exist_ok=True, parents=True)
    if args.preview:
        run(args, args.preview)
    else:
        with tempfile.TemporaryDirectory() as temp:
            html = Path(temp) / "preview.html"
            subprocess.run(["node", Path(__file__).resolve().with_name("build.js"), html], check=True)
            run(args, html)
