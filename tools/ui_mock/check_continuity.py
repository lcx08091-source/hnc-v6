"""离线 Chromium 回归。固定同一位置，对比液态玻璃滚动与停止后的亮度。

python tools/ui_mock/check_continuity.py preview.html --before old.html --wallpaper forest.jpg
可选的旧版只记录结果。输出两版的 PNG 截图和 metrics.json。每次切页抽查一帧，
无法排除两次采样间偶发的闪屏，仍需设备实测。
"""
import argparse
from io import BytesIO
import json
from pathlib import Path

import numpy as np
from PIL import Image
from playwright.sync_api import sync_playwright

from check_matrix import ROUTES, launch, open_preview
from check_optics import wait


def snapshot(page, folder, name):
    raw = page.screenshot(path=folder / f"{name}.png")
    with Image.open(BytesIO(raw)) as image:
        return np.asarray(image.convert("L"), dtype=np.int16)


def compare(moving, settled):
    delta = moving - settled
    # 用 24 px 分块均值削弱亚像素排字、薄边色散和局部折射的影响。
    h, w = (d // 24 for d in delta.shape)
    tiles = delta[:h*24, :w*24].reshape(h, 24, w, 24).mean(axis=(1, 3))
    return {"shift": round(float(delta.mean()), 2),
            "tile_mae": round(float(np.abs(tiles).mean()), 2),
            "tile_p95": round(float(np.percentile(np.abs(tiles), 95)), 2)}


def sample(page, folder, name, y):
    # 先改变 scrollTop 触发原生滚动。收到真实事件后重复派发通知，保证截图时
    # 仍在滚动状态，不移动文字，也不依赖截图能在短暂的去抖计时器内完成。
    page.evaluate("""y => {
      const p = document.querySelector('.page.on');
      p.addEventListener('scroll', function begin(e) {
        if (!e.isTrusted) return;
        p.removeEventListener('scroll', begin);
        window.scrollHold = setInterval(() => p.dispatchEvent(new Event('scroll')), 16);
      });
      p.scrollTop = y;
    }""", y)
    wait(page, "!!window.scrollHold", timeout=3)
    page.wait_for_timeout(150)  # 等待标题和控件完成位移
    state = """() => ({y:document.querySelector('.page.on').scrollTop,
      renderer:HNCOptics.info.path, windows:HNCOptics.info.windows})"""
    moving = page.evaluate(state)
    a = snapshot(page, folder, name + "-scroll")
    page.evaluate("clearInterval(window.scrollHold);window.scrollHold=null")
    page.wait_for_timeout(400)
    wait(page, "HNCOptics.info.path==='webgl'")
    settled = page.evaluate(state)
    b = snapshot(page, folder, name + "-rest")
    assert moving["y"] == settled["y"] == y, (name, moving, settled)
    head, dock = page.evaluate("""() => [Math.ceil(document.querySelector('.header').getBoundingClientRect().bottom),
      Math.floor(document.querySelector('#tabbar').getBoundingClientRect().top)]""")
    return {"scroll": moving, "rest": settled,
            "header": compare(a[:head], b[:head]),
            "content": compare(a[head:dock, 16:-16], b[head:dock, 16:-16])}


def measure(browser, preview, folder, wallpaper):
    folder.mkdir(parents=True, exist_ok=True)
    results, failures, entries = {}, [], {}
    for theme in ("dark", "light"):
        page, errors = open_preview(browser, preview.read_text(encoding="utf-8"))
        page.evaluate("""mode => {
          setStyle('liquid'); setTheme(mode); setLgVariant('prism'); setGlassTint(38);
          HNCOptics.mode('auto');
        }""", theme)
        if wallpaper:
            page.evaluate("HNCLab.probe('none')")
            page.locator("#wp-file").set_input_files(wallpaper)
            page.wait_for_selector('html[data-wp-ready="1"]', state="attached")
        page.wait_for_selector("#toast", state="hidden")
        for route in ROUTES:
            name = f"{theme}-{route}"
            if route != "devices":
                page.evaluate("tab=>go(tab)", route)
                entry = snapshot(page, folder, name + "-entry")
                entries[name] = round(float(np.mean(entry[80:-100] >= 250)), 4)
                if entries[name] > .96:
                    failures.append(name + " blank entry")
            page.wait_for_timeout(740)
            wait(page, "HNCOptics.info.path==='webgl' && !L.raf")
            results[name] = sample(page, folder, name, 16)
            if route == "devices":
                results[name + "-list"] = sample(page, folder, name + "-list", 800)
                page.locator("#dev-list .dev-h").first.evaluate("el => el.click()")
                page.wait_for_selector("#dev-list .dev.open .dev-body")
                page.wait_for_timeout(850)
                results[name + "-detail"] = sample(page, folder, name + "-detail", 580)
        assert not errors, errors
        page.context.close()
    for name, row in results.items():
        for region in ("header", "content"):
            m = row[region]
            if abs(m["shift"]) > 4 or m["tile_mae"] > 6 or m["tile_p95"] > 16:
                failures.append(f"{name} {region} {m}")
    report = {"chromium": browser.version, "results": results, "entry_white_ratio": entries, "failures": failures}
    (folder / "metrics.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(folder, len(results), "pairs,", len(failures), "discontinuities", flush=True)
    return failures


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preview", type=Path)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--wallpaper", type=Path)
    parser.add_argument("--out", type=Path, default=Path("dist/continuity"))
    args = parser.parse_args()
    with sync_playwright() as pw:
        chromium = launch(pw)
        if args.before:
            measure(chromium, args.before, args.out / "before", args.wallpaper)
        failures = measure(chromium, args.preview, args.out, args.wallpaper)
        chromium.close()
    assert not failures, "\n".join(failures)
