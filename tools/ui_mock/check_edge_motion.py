"""Recover apparent glass displacement from real Chromium screenshots.

python tools/ui_mock/check_edge_motion.py Full.html Controls.html --before Previous.html --out review/edge
python tools/ui_mock/check_edge_motion.py Full.html Controls.html --gpu --swiftshader --out review/gpu-edge

Imports a 48 CSS px diagonal sinusoid as a local wallpaper. Blur attenuates
this signal, but does not move its phase. Refraction does. Report the signed
equivalent shift along x+y, *not* the physical path length of a ray. The
narrow magenta marker outside the glass registers actual presented scroll
positions without assuming screenshot timing or a frame rate.
Only enable SwiftShader for trusted local files in a fresh Chromium instance.
All captures measure pixels, not device frame rate.
"""
import argparse
from io import BytesIO
import json
from pathlib import Path
import shutil
from statistics import median

import numpy as np
from PIL import Image
from playwright.sync_api import sync_playwright

from check_matrix import launch, open_preview
from check_optics import touch, wait


WIDTH, HEIGHT, DPR = 390, 844, 2
PERIOD = 48
OMEGA = 2 * np.pi / PERIOD
SURFACES = {"tools": ".top-tools", "search": ".device-query .search",
            "filters": ".quick-pills", "panel": ".net-overview", "list": "#dev-list"}


def signal(channel, x, y, periods):
    # Integrate whole cycles so the constant tint cancels. Sample the green
    # channel because the prism's red and blue samples straddle this ray.
    start, row = round(x * DPR), round(y * DPR)
    end = start + periods * PERIOD * DPR
    yy, xx = np.mgrid[row-1:row+2, start:end]
    tone = np.exp(-1j * OMEGA * ((xx + yy + 1) / DPR))
    value = 2 * np.mean(channel[yy, xx] * tone)
    return round(float(np.angle(value) / OMEGA), 2), round(float(abs(value)), 2)


def extract(raw, boxes, slide_x=None):
    rgb = np.asarray(Image.open(BytesIO(raw)).convert("RGB"))
    assert rgb.shape[:2] == (HEIGHT * DPR, WIDTH * DPR)
    offset = 0
    if slide_x is None:
        r, g, b = rgb[:, DPR * 2].T
        marker = np.flatnonzero((r > 240) & (g < 12) & (b > 240))
        assert marker.size, "Scroll reference outside the viewport"
        offset = round(boxes["search"]["y"]) - int(marker[0]) / DPR
    shifts, amplitudes = {}, {}
    for name, box in boxes.items():
        bottom = name in ("tools", "panel")
        y = box["y"] - (0 if name == "tools" else offset)
        edge = y + (box["height"] - 3 if bottom else 3)
        # When reversing a tab change, sample just the visible straight
        # portion of each edge, excluding the two curved corners.
        origin = box["x"] + (0 if name == "tools" else slide_x or 0)
        left = max(0, origin + 26)
        right = min(WIDTH, origin + box["width"] - 26)
        n = int((right - left) // PERIOD)
        assert n > 0
        x = (left + right - n * PERIOD) / 2
        shift, amplitude = signal(rgb[:, :, 1], x, edge, n)
        # A solid surface has no measurable phase. Never report angular
        # noise on such a surface as refraction.
        shifts[name] = (-shift if bottom else shift) if amplitude >= 4 else None
        amplitudes[name] = amplitude
        if name == "search":
            # Quiet area to the right of the placeholder, well inside the
            # lens. A stale texture moving with the DOM would drift here.
            x = origin + box["width"] - PERIOD - 24
            assert x >= 0
            shifts["center"], amplitudes["center"] = signal(rgb[:, :, 1], x, y + box["height"]/2, 1)
    return {"scroll_y": offset, "shift": shifts, "contrast": amplitudes}


def evaluate(rows, scope):
    failures = []
    required = ("tools", "search", "filters") if scope == "controls" else tuple(SURFACES)
    ref = rows["static"]["shift"]
    for key in required:
        if (ref[key] or 0) < 1.5:
            failures.append(f"{key} has no measurable refraction at rest")
    for name, row in rows.items():
        for key in required:
            if key not in row["shift"]:
                continue
            val = row["shift"][key] or 0
            if val < max(.8, (ref[key] or 0) * .20):
                failures.append(f"{name} {key} lost edge at {val}px")
            if name.endswith("rest") and abs(val - (ref[key] or 0)) > 1.5:
                failures.append(f"{name} {key} did not recover")
        if scope == "controls":
            for key in ("panel", "list"):
                if row["contrast"].get(key, 0) >= 4:
                    failures.append(f"{name} wallpaper visible through solid {key}")
        if "center" in row["shift"]:
            if abs(row["shift"]["center"] - ref["center"]) > 3 or row["contrast"]["center"] < 4:
                failures.append(f"{name} wallpaper drift under search")
    for name in ("slow", "fast"):
        offsets = [s["scroll_y"] for k, s in rows.items() if k.startswith(name + "-move")]
        if max(offsets) - min(offsets) < 5:
            failures.append(f"{name} sampled insufficient travel")
    return failures


def measure(browser, file, target, folder, gpu=False, swiftshader=False):
    folder.mkdir(parents=True, exist_ok=True)
    page, errors = open_preview(browser, file.read_text(encoding="utf-8"), DPR, WIDTH, HEIGHT)
    page.evaluate("""() => {
      setStyle('liquid'); setTheme('dark'); setLgVariant('prism'); setGlassTint(38);
      setWpDim(0); setWpBlur(0); HNCLab.probe('none');
    }""")
    page.locator("#wp-file").set_input_files(target)
    wait(page, "S.wpId==='custom' && document.documentElement.dataset.wpReady")
    if gpu:
        page.evaluate("HNCOptics.mode('gpu')")
        wait(page, "HNCOptics.info.path==='webgpu' && HNCOptics.info.windows>0", 25)
    page.wait_for_selector("#toast", state="hidden")
    page.wait_for_timeout(450)
    scope = page.evaluate("document.documentElement.dataset.lgScope || 'full'")
    boxes = {k: page.locator(q).bounding_box() for k, q in SURFACES.items()}
    page.evaluate("""y => {
      const p = document.querySelector('#p-devices'), m = document.createElement('i');
      m.style.cssText = 'position:absolute;left:1px;width:4px;height:5px;z-index:888;'+
        'background:#ff00ff;pointer-events:none;top:' + (Math.round(y) - p.getBoundingClientRect().y) + 'px';
      p.appendChild(m);
    }""", boxes["search"]["y"])
    rows = {}

    def shot(name, slide_x=None):
        raw = page.screenshot(path=folder / (name + ".png"))
        rows[name] = extract(raw, boxes, slide_x)
        rows[name]["renderer_after_capture"] = page.evaluate("({...HNCOptics.info})")

    session = page.context.new_cdp_session(page)
    shot("static")
    touch(session, "Start", boxes["search"]["x"] + 82, boxes["search"]["y"] + 6)
    page.wait_for_timeout(145)
    shot("held")
    touch(session, "Cancel")
    page.wait_for_timeout(480)
    shot("released-rest")

    # Tap and undo a real filter. The app refreshes the list and moves
    # the selection at once, while the surrounding glass should stay put.
    for option in ("online", "all"):
        box = page.locator("#qpill-bar [data-qpill=" + option + "]").bounding_box()
        touch(session, "Start", box["x"] + box["width"]/2, box["y"] + box["height"]/2)
        touch(session, "End")
        wait(page, f"S.qpill==='{option}'")
        shot("filter-" + option)
    page.wait_for_timeout(520)
    shot("filter-rest")

    # A triangular scroll at two target velocities, with real scrollTop
    # changes sustained throughout capture, including direction changes.
    for name, speed in (("slow", 110), ("fast", 870)):
        page.evaluate("""speed => {
          const start=performance.now(), p=document.querySelector('.page.on');
          function move(t){
            p.scrollTop=20+Math.abs(((t-start)*speed/1000+185)%370-185);
            window.testMove=requestAnimationFrame(move);
          }
          window.testMove=requestAnimationFrame(move);
        }""", speed)
        page.wait_for_timeout(210)
        for i in range(4):
            shot(f"{name}-move-{i}")
        page.evaluate("cancelAnimationFrame(testMove); document.querySelector('.page.on').scrollTop=0")
        page.wait_for_timeout(620)
        shot(name + "-rest")

    # A software GPU readback can outlast the entire navigation. Hold
    # just the page animations at an intermediate frame after each real
    # touch. The second press reverses from the first sampled position.
    # The rail spring and the renderer keep running at their normal rate.
    for tab in ("apps", "devices"):
        box = page.locator("#tabs [data-tab=" + tab + "]").bounding_box()
        page.evaluate("""() => window.addEventListener('pointerup', () => {
          for (const p of document.querySelectorAll('.page[data-glide]')) {
            for (const a of p.getAnimations()) {
              if (!a.effect.getKeyframes().some(k => k.transform)) continue;
              a.pause();
              a.currentTime=a.effect.getTiming().duration*.22;
            }
          }
        }, {once:true})""")
        touch(session, "Start", box["x"] + box["width"]/2, box["y"] + box["height"]/2)
        touch(session, "End")
        wait(page, f"S.page==='{tab}'")
        page.wait_for_timeout(80)
        positions = page.evaluate("""['devices','apps'].map(t =>
          document.querySelector('#p-'+t).getBoundingClientRect().left)""")
        shot("switch-" + tab, slide_x=positions[0])
        rows["switch-" + tab]["pages_x"] = positions
        if not (positions[0] < -1 and positions[1] > 1 and abs(positions[1]-positions[0]-WIDTH) < 1):
            errors.append(f"Missed mid-transition sample for {tab}")
    page.evaluate("""document.querySelectorAll('.page[data-glide]').forEach(
      p => p.getAnimations().forEach(a => a.play()))""")
    wait(page, "!document.querySelector('.page[data-glide], .page[inert]') && !L.raf")
    page.wait_for_timeout(400)
    shot("switch-rest")
    session.detach()
    page.context.close()

    failures = errors + evaluate(rows, scope)
    if gpu and any(r["renderer_after_capture"]["path"] != "webgpu" for r in rows.values()):
        failures.append("WebGPU unavailable in at least one sample")
    report = {"scope": scope, "chromium": browser.version, "swiftshader_flag": swiftshader,
              "requested": "webgpu" if gpu else "auto", "surfaces": boxes,
              "samples": rows, "failures": failures}
    (folder / "metrics.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for group in ("static", "held", "filter-online", "filter-all", "slow-move", "fast-move", "switch-rest"):
        frames = [r["shift"] for key, r in rows.items() if key.startswith(group)]
        summary = {k: round(median(f[k] for f in frames), 2)
                   for k in frames[0] if all(f[k] is not None for f in frames)}
        print(folder.name, group, summary, flush=True)
    print(folder.name, len(failures), "anomalies", flush=True)
    return failures


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previews", type=Path, nargs="+")
    parser.add_argument("--before", type=Path, help="Record baseline without enforcing thresholds")
    parser.add_argument("--gpu", action="store_true", help="Require WebGPU for both candidates, baseline stays in auto")
    parser.add_argument("--swiftshader", action="store_true", help="Enable Chromium software WebGPU in a test process")
    parser.add_argument("--out", type=Path, default=Path("dist/edge"))
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    target = args.out / "phase.png"
    y, x = np.indices((HEIGHT, WIDTH))
    Image.fromarray(np.uint8(128 + 116 * np.cos(OMEGA * (x + y + 1)))).save(target)
    with sync_playwright() as pw:
        if args.swiftshader:
            chromium = pw.chromium.launch(executable_path=shutil.which("chromium"), args=[
                "--disable-dev-shm-usage", "--enable-unsafe-webgpu", "--use-angle=swiftshader",
                "--enable-features=Vulkan", "--use-vulkan=swiftshader"])
        else:
            chromium = launch(pw)
        if args.before:
            measure(chromium, args.before, target, args.out / "before", swiftshader=args.swiftshader)
        failures = []
        for preview in args.previews:
            failures.extend(measure(chromium, preview, target, args.out / preview.stem, args.gpu, args.swiftshader))
        chromium.close()
    assert not failures, "\n".join(failures)
