"""Liquid Glass 光学测试靶。需要 Python Playwright、Chromium、Pillow 和 NumPy。

python tools/ui_mock/check_optics.py --dpr 3 --out dist/optics --background forest.jpg

加载生产引擎，使用无染色、无阴影的样片测量背景通道。与全页截图分开，
避免把壁纸上原有的颜色、文字或主题配色误判为色散。
"""
import argparse
import base64
import json
import mimetypes
import shutil
from pathlib import Path

import numpy as np
from PIL import Image
from playwright.sync_api import sync_playwright


WEB = Path(__file__).resolve().parents[2] / "webroot"
TARGET = """<!doctype html>
<html lang="zh-CN" data-theme="light" data-glass="liquid">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{margin:0;overflow:hidden}
#source{position:absolute;inset:0;overflow:auto;scrollbar-width:none}
#back{position:absolute;top:-160px;left:-80px;width:560px;height:1000px}
[data-material]{backdrop-filter:var(--hyalite,blur(2px))}
#probe{position:absolute;left:24px;top:36px;width:342px;height:220px;border-radius:36px}
#tabbar{position:absolute;left:20px;width:350px;top:448px;height:64px;border-radius:40px}
.tabbar-bg{position:absolute;inset:0;border-radius:inherit}
#lens{position:absolute;left:4px;top:4px;bottom:4px;width:72px;border-radius:36px}
#circle{position:absolute;left:40px;top:278px;width:126px;height:126px;border-radius:50%}
#device{position:absolute;left:194px;top:278px;width:178px;height:126px;border-radius:24px}
#front{position:absolute;left:98px;top:76px;color:#000;font:700 34px/36px sans-serif;
  background:#eee;padding:10px;width:100px}
</style>
<div id="source"><div id="back"></div></div>
<div id="probe" data-optic="panel"><div id="front">21.56</div></div>
<div id="circle" data-optic="round"></div>
<div id="device" class="dev"><div class="glass"><span class="chip"></span></div></div>
<div id="tabbar"><div class="tabbar-bg"></div><div id="lens"></div></div>
<script>
var S={style:'liquid',glassMode:'liquid',lgVariant:'prism',glassTint:50};
var normLgVariant=v=>v, glassTintVars=()=>({up:0,dn:0}),motionOn=()=>false;
</script></html>"""
GRID = ("repeating-linear-gradient(90deg,#000 0 2px,transparent 2px 12px),"
        "repeating-linear-gradient(0deg,#000 0 2px,transparent 2px 12px),white")
MONO = "repeating-linear-gradient(31deg,#111 0 9px,#eee 9px 18px)"
COLOR = ("repeating-linear-gradient(27deg,#e23 0 32px,#64f 32px 64px,#ffc231 64px 96px,"
         "#0de 96px 128px,#000 128px 160px,#fff 160px 192px)")
TEXTURE = ("repeating-linear-gradient(78deg,#0008 0 1px,transparent 1px 2px),"
           "repeating-linear-gradient(17deg,#fff5 0 1px,transparent 1px 3px),"
           "repeating-linear-gradient(98deg,#1d4052 0 12px,#d3daa2 12px 30px,#57816b 30px 66px)")


def collect(page, args):
    failures = []
    page.on("pageerror", lambda err: failures.append(str(err)))
    page.set_content(TARGET)
    for script in ["hyalite.js", "js/optics.js"]:
        page.add_script_tag(content=(WEB / script).read_text(encoding="utf-8"))
    page.evaluate("liquidGlass()")
    page.wait_for_function("getComputedStyle(probe).backdropFilter.includes('hyalite')")
    assert page.locator("#device [data-material]").count() == 0

    def background(value):
        page.evaluate("v => { back.style.background = v }", value)

    def capture(name):
        page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
        page.screenshot(path=args.out / (name + ".png"))

    background(GRID)
    for variant in ("pure", "prism", "dew"):
        page.evaluate("v => { S.lgVariant=v; liquidGlass() }", variant)
        capture("grid-" + variant)
    page.evaluate("S.lgVariant='prism'; liquidGlass()")
    background("#797979")
    capture("flat")
    background(MONO)
    capture("diag")
    page.evaluate("HNCOptics.tune({dispersion:0})")
    capture("diag-neutral")
    page.evaluate("HNCOptics.tune({refraction:0})")
    capture("diag-none")
    page.evaluate("probe.dataset.optic='off'")
    capture("reference")
    page.evaluate("probe.dataset.optic='panel'; HNCOptics.tune({dispersion:1,refraction:1})")
    page.wait_for_function("getComputedStyle(probe).backdropFilter.includes('hyalite')")
    background(COLOR)
    capture("color")
    page.evaluate("source.scrollTop=14")
    capture("color-scroll")
    page.evaluate("source.scrollTop=0; lens.style.transform='translateX(174px)'")
    capture("color-move")
    page.evaluate("HNCOptics.lens(1)")
    capture("color-drive")
    background(TEXTURE)
    capture("texture")
    if args.background:
        mime = mimetypes.guess_type(str(args.background))[0]
        if mime not in ("image/png", "image/jpeg", "image/webp"):
            raise ValueError("背景需要 PNG、JPEG 或 WebP")
        data = base64.b64encode(args.background.read_bytes()).decode()
        background(f"center/cover url(data:{mime};base64,{data})")
        capture("wallpaper")
    # 模板增量更新、超长文档、切出液态玻璃和不支持 SVG 背景滤镜的路径。
    page.evaluate("probe.removeAttribute('data-material'); probe.removeAttribute('style')")
    page.wait_for_function("getComputedStyle(probe).backdropFilter.includes('hyalite')")
    page.evaluate("probe.style.height='10000px'")
    page.wait_for_function("getComputedStyle(probe).backdropFilter.startsWith('blur')")
    page.evaluate("probe.style.height=''")
    page.wait_for_function("getComputedStyle(probe).backdropFilter.includes('hyalite')")
    for i in range(6):
        page.evaluate("S.style='cyber'; liquidGlass()")
        assert page.locator("filter,[data-material]").count() == 0
        if i == 5:
            page.evaluate("Hyalite.force(false)")
        page.evaluate("S.style='liquid'; liquidGlass()")
        page.wait_for_selector("#probe[data-material]")
    assert page.locator("filter").count() == 0
    assert page.evaluate("getComputedStyle(probe).backdropFilter.startsWith('blur')")
    assert not failures, failures


def measure(args):
    def pixels(name):
        with Image.open(args.out / (name + ".png")) as img:
            return np.asarray(img.convert("RGB"), dtype=np.int16)

    def crop(frame, box):
        x, y, w, h = [v * args.dpr for v in box]
        return frame[y:y+h, x:x+w]

    def diff(first, second, box):
        delta = np.abs(crop(pixels(first), box) - crop(pixels(second), box))
        return {"max": int(delta.max()), "mean": round(float(delta.mean()), 2),
                "pct": round(100 * np.count_nonzero(delta) / delta.size, 2)}

    edge = (62, 36, 266, 8)
    center = (82, 174, 210, 48)
    foreground = (123, 113, 115, 53)
    lens = (198, 452, 72, 56)
    log = {"dpr": args.dpr}
    for name in ["diag", "diag-neutral", "diag-none", "reference", "flat",
                 "grid-pure", "grid-prism", "grid-dew", "texture"]:
        frame = pixels(name)
        rim = crop(frame, edge)
        inner = crop(frame, center)
        spread = np.ptp(rim, axis=-1)
        log[name] = {
            "edge-channel-max": int(spread.max()),
            "edge-channel-mean": round(float(spread.mean()), 2),
            "center-channel-max": int(np.ptp(inner, axis=-1).max()),
            "center-std": round(float(inner.std()), 2),
            "edge-range": [int(rim.min()), int(rim.max())],
        }
    log["refraction"] = diff("diag-neutral", "diag-none", edge)
    log["refraction-center"] = diff("diag-neutral", "diag-none", center)
    log["foreground"] = diff("diag", "reference", foreground)
    log["scroll"] = diff("color", "color-scroll", edge)
    # 固定表面、底图上移 14 CSS px。取未进入曲面边缘的同一块景物比较，
    # 检测背景采样发生变化但偏离真实滚动距离的情况。
    before = crop(pixels("color"), (center[0], center[1] + 14, center[2], center[3]))
    after = crop(pixels("color-scroll"), center)
    log["scroll-alignment"] = {"offset": 14, "max": int(np.abs(before - after).max())}
    log["lens-motion"] = diff("color", "color-move", lens)
    log["lens-energy"] = diff("color-move", "color-drive", lens)
    return log


def verify(log):
    assert log["refraction"]["mean"] > 3
    assert log["refraction-center"]["max"] <= 1
    assert log["foreground"]["max"] <= 1
    assert log["scroll-alignment"]["max"] <= 1
    assert log["diag"]["edge-channel-mean"] > 1
    assert log["diag"]["center-channel-max"] <= 1
    assert log["diag-neutral"]["edge-channel-max"] <= 1
    assert log["flat"]["edge-channel-max"] <= 1
    assert log["flat"]["edge-range"][1] <= 123  # 灰度 121，检查假高光
    contrast = [log["grid-" + recipe]["center-std"] for recipe in ["dew", "prism", "pure"]]
    assert 0 < contrast[0] < contrast[1] < contrast[2]
    assert 0 < log["diag"]["center-std"] < log["reference"]["center-std"]
    for test in ["scroll", "lens-motion", "lens-energy"]:
        assert log[test]["mean"] > 0.25, test


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("dist/optics"))
    parser.add_argument("--dpr", type=int, choices=(1, 2, 3), default=2)
    parser.add_argument("--background", type=Path)
    parser.add_argument("--chromium", default=shutil.which("chromium"))
    args = parser.parse_args()
    args.out.mkdir(exist_ok=True, parents=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        page = browser.new_page(viewport={"width": 390, "height": 560}, device_scale_factor=args.dpr,
                                is_mobile=True, offline=True)
        collect(page, args)
        result = {**measure(args), "chromium": browser.version}
        browser.close()
    (args.out / "metrics.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    verify(result)
    print(f"通过 {args.dpr}× 检查。截图与测量结果位于 {args.out}")
