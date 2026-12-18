"""Measure HNC offline previews on the same Chromium installation, sequentially.

python tools/ui_mock/check_performance.py v1.html reference.html v2.html \
  --wallpaper forest.jpg --runs 3 --out results.json

No screenshots or artificial animation clock during the measurement. The display
timestamps come from Viz after composition in this headless browser, not rAF,
physical scan-out or Android hardware. Run on an otherwise idle host. Peaks above
100% CPU represent more than one core. Optional ablations affect only the
isolated test page. Backdrop counts sample visible DOM elements before input,
excluding pseudo-elements. They don't measure GPU render passes.
"""
import argparse
import asyncio
import hashlib
import json
import math
import os
import shutil
import statistics
import time
from pathlib import Path

from playwright.async_api import async_playwright


URL = "https://hnc-perf.invalid/"
FRAME_EVENT = "Display::FrameDisplayed"
WINDOW = {"width": 390, "height": 844}
STEPS = 108
HZ = 60


def intervals(timestamps):
    gaps = sorted((b - a) / 1000 for a, b in zip(timestamps, timestamps[1:]))
    if not gaps:
        return {}
    return {"p50_ms": round(statistics.median(gaps), 2),
            "p95_ms": round(gaps[math.ceil(.95 * len(gaps)) - 1], 2),
            "max_ms": round(max(gaps), 2),
            "gaps_over_50ms": sum(v > 50 for v in gaps)}


async def gesture(cdp, path):
    """Queue the same real-time input stream even if the browser is congested."""
    async def send(kind, xy):
        points = [] if xy is None else [{"id": 1, "x": xy[0], "y": xy[1]}]
        await cdp.send("Input.dispatchTouchEvent", {"type": kind, "touchPoints": points})

    tasks = []
    start = time.monotonic()
    departures = []
    for i in range(STEPS + 1):
        await asyncio.sleep(max(0, start + i / HZ - time.monotonic()))
        departures.append((time.monotonic() - start) * 1e6)
        tasks.append(asyncio.create_task(send("touchMove" if i else "touchStart", path(i / STEPS))))
    # Cancel instead of flinging or changing route. Avoid measuring the next page.
    await asyncio.gather(*tasks)
    await send("touchCancel", None)
    return {"dispatch_ms": round((time.monotonic() - start) * 1000, 2),
            "delivery": intervals(departures)}


async def counters(cdp, browser_cdp):
    proc = (await browser_cdp.send("SystemInfo.getProcessInfo"))["processInfo"]
    main = {m["name"]: m["value"] for m in (await cdp.send("Performance.getMetrics"))["metrics"]}
    return {"cpu": sum(p["cpuTime"] for p in proc),
            "gpu_process_cpu": sum(p["cpuTime"] for p in proc if p["type"] == "GPU"),
            "main_task": main["TaskDuration"], "main_script": main["ScriptDuration"],
            "main_layout": main["LayoutDuration"] + main["RecalcStyleDuration"],
            "time": time.monotonic()}


async def phase(page, cdp, browser_cdp, name, path=None):
    snapshot = await counters(cdp, browser_cdp)
    await page.evaluate("n=>performance.mark(n + '-start')", name)
    details = {}
    if path:
        details = await gesture(cdp, path)
    else:
        await asyncio.sleep(3)
    await page.evaluate("n=>performance.mark(n + '-end')", name)
    after = await counters(cdp, browser_cdp)
    for key in snapshot:
        if key != "time":
            details[key + "_pct"] = round(100 * (after[key] - snapshot[key]) / (after["time"] - snapshot["time"]), 1)
    return details


def summarize(events, result):
    stamps = {e["name"]: e["ts"] for e in events if e["cat"] == "blink.user_timing"}
    frames = sorted({e["ts"] for e in events if e["name"] == FRAME_EVENT})
    if not frames:
        raise RuntimeError("This Chromium build has no Viz display timestamps")
    for name in ("idle", "scroll", "drag"):
        start, end = stamps[name + "-start"], stamps[name + "-end"]
        times = [v for v in frames if start <= v < end]
        result[name].update({"duration_ms": round((end - start) / 1000, 2),
                             "frames": len(times),
                             "display_hz": round(len(times) * 1e6 / (end - start), 2),
                             **intervals(times),
                             "display_ms": [round((t - start) / 1000, 2) for t in times]})
        if name != "idle" and len(times) < 2:
            raise RuntimeError("Insufficient display feedback during " + name)


async def measure(browser, browser_cdp, html, wallpaper, args):
    page = await browser.new_page(viewport=WINDOW, is_mobile=True, has_touch=True,
                                  device_scale_factor=args.dpr, locale="zh-CN", offline=True)
    errors = []

    async def local(route):
        if route.request.url == URL:
            data = html
            if args.no_hyalite:
                # Use the original renderer's supported opt-out for a CSS-only baseline.
                data = data.replace("<html ", '<html data-hyalite="off" ', 1)
            await route.fulfill(body=data, content_type="text/html;charset=utf-8")
        else:
            errors.append(route.request.url[:90])
            await route.abort()

    page.set_default_timeout(60000)
    page.on("pageerror", lambda e: errors.append(str(e)))
    await page.route("**/*", local)
    cdp = await page.context.new_cdp_session(page)
    # Mobile emulation can report innerHeight=844 even when the real headless
    # contents end 87 px earlier. Viz then skips every bottom-bar-only swap.
    # Size the actual content too, before loading or beginning measurement.
    win = await cdp.send("Browser.getWindowForTarget")
    await cdp.send("Browser.setContentsSize", {
        "windowId": win["windowId"],
        "width": math.ceil(WINDOW["width"] * args.dpr),
        "height": math.ceil(WINDOW["height"] * args.dpr)})
    await page.goto(URL)
    await page.wait_for_selector("#dev-list .dev-h")
    if wallpaper:
        await page.evaluate('''() => {
          setTheme("dark"); setLgVariant("prism"); setGlassTint(38);
          setWpBlur(0); setWpDim(12);
        }''')
        await page.locator("#wp-file").set_input_files(wallpaper)
        await page.wait_for_function("() => S.wpId === 'custom' && document.documentElement.dataset.wpReady === '1'")
    if args.no_backdrop:
        await page.add_style_tag(content="* , *::before, *::after {backdrop-filter:none!important}")
    if args.no_list_backdrop:
        await page.add_style_tag(content="#dev-list,#dev-list::before,#dev-list::after{backdrop-filter:none!important}")
    if args.no_dock_backdrop:
        await page.add_style_tag(content=".lens,#lens,.lens::before,.tabbar-bg{backdrop-filter:none!important}")
    if args.no_css_motion:
        await page.add_style_tag(content="*{animation:none!important;transition:none!important}")
    await page.wait_for_timeout(2400)
    await cdp.send("Performance.enable")
    result = await page.evaluate('''() => {
      const all=[...document.querySelectorAll('body *')];
      const filters=all.filter(node=>{
        const css=getComputedStyle(node);
        if(css.backdropFilter==='none'||!node.checkVisibility({opacityProperty:true,visibilityProperty:true}))return false;
        const box=node.getBoundingClientRect();
        return box.width>0&&box.height>0&&box.bottom>0&&box.top<innerHeight&&box.left<innerWidth&&box.right>0;
      });
      return {theme:S.theme, recipe:S.lgVariant, tint:S.glassTint, wallpaper:S.wpId,
              wpDim:S.wpDim, wpBlur:S.wpBlur, devices:document.querySelectorAll('#dev-list .dev-h').length,
              renderer:window.HNCOptics?.info?.path || document.documentElement.dataset.optPath || 'unknown',
              optics:window.HNCOptics?.info ? {...HNCOptics.info} : null,
              infinite_motion:document.getAnimations()
                .filter(a=>a.playState==='running'&&a.effect?.getTiming().iterations===Infinity)
                .map(a=>a.animationName||a.effect.target?.id||'WAAPI'),
              backdrops:filters.map(n=>({id:n.id,classes:n.getAttribute('class'),height:n.clientHeight,
                                         filter:getComputedStyle(n).backdropFilter.slice(0,150)})),
              visible_backdrops:filters.length,
              visible_svg_backdrops:filters.filter(n=>getComputedStyle(n).backdropFilter.includes('url(')).length};
    }''')
    assert result["devices"] > 1 and result["recipe"] == "prism", result
    if wallpaper:
        assert result["wpBlur"] == 0 and result["tint"] == 38, result
    events = []
    completed = asyncio.Event()
    cdp.on("Tracing.dataCollected", lambda data: events.extend(data["value"]))
    cdp.on("Tracing.tracingComplete", lambda _: completed.set())
    await cdp.send("Tracing.start", {
        "categories": "blink.user_timing,disabled-by-default-display.framedisplayed",
        "transferMode": "ReportEvents"})
    result["idle"] = await phase(page, cdp, browser_cdp, "idle")
    # Freeze counters for the two gestures only. Do not alter the animation clock.
    await page.evaluate("HNCMock.pause()")
    await page.wait_for_timeout(600)
    result["scroll"] = await phase(page, cdp, browser_cdp, "scroll", lambda t: (220, 690 - 450 * t))
    await page.wait_for_timeout(650)
    distance = await page.evaluate("document.querySelector('.page.on').scrollTop")
    result["scroll"]["distance_px"] = distance
    assert distance > 300, ("Scroll did not reach the list", distance)
    await page.evaluate("document.querySelector('.page.on').scrollTop=0")
    await page.wait_for_timeout(950)

    x, y, final_x = await page.evaluate('''()=>{
      const box=tab=>document.querySelector('#tabs [data-tab="'+tab+'"]').getBoundingClientRect();
      const d=box('devices'), s=box('settings');
      window.travelSample={maxX:0,moves:0};
      window.addEventListener('pointermove',()=>{
        if(L.drag){travelSample.moves++; travelSample.maxX=Math.max(travelSample.maxX,L.tx)}
      },{passive:true});
      return [d.x+d.width*.5,d.y+d.height*.5,s.x+s.width*.5];
    }''')
    result["drag"] = await phase(page, cdp, browser_cdp, "drag",
                                 lambda t: (x + (final_x - x) * (1 - abs(2 * t - 1)), y))
    await page.wait_for_timeout(550)
    travel = await page.evaluate("travelSample")
    assert travel["maxX"] > (final_x - x) * .65, ("Lens did not travel", travel)
    result["drag"].update(travel)
    await cdp.send("Tracing.end")
    await asyncio.wait_for(completed.wait(), 15)
    summarize(events, result)
    assert not errors, errors
    await page.close()
    return result


async def run(args):
    results = {"dpr": args.dpr, "viewport": WINDOW, "css_backdrops_disabled": args.no_backdrop,
               "list_backdrop_disabled": args.no_list_backdrop, "dock_backdrop_disabled": args.no_dock_backdrop,
               "css_motion_disabled": args.no_css_motion,
               "hyalite_disabled": args.no_hyalite, "touch_hz": HZ, "touch_steps": STEPS, "trials": []}
    if args.wallpaper:
        results["wall_sha256"] = hashlib.sha256(args.wallpaper.read_bytes()).hexdigest()
    snapshots = {f: f.read_bytes() for f in args.files}
    # The ablation changes only the renderer argument in an in-memory copy.
    # Keep the same touch stream, eligibility, geometry and scheduling code.
    cases = []
    for file, data in snapshots.items():
        cases.append((file, data, False))
        if args.compare_fixed:
            line = b"renderer.draw(items,quality)"
            if data.count(line) != 1:
                raise ValueError(f"No unique adaptive draw call in {file}")
            cases.append((file, data.replace(line, b"renderer.draw(items,1)"), True))
    async with async_playwright() as pw:
        for i in range(args.runs):
            # Reverse order on alternating passes. Each file gets a fresh browser.
            for file, data, fixed in (cases if not i % 2 else reversed(cases)):
                browser = await pw.chromium.launch(executable_path=args.chromium)
                try:
                    browser_cdp = await browser.new_browser_cdp_session()
                    gpu = (await browser_cdp.send("SystemInfo.getInfo"))["gpu"]
                    results.update({"chromium": browser.version, "gpu": gpu["devices"][0]["deviceString"],
                                    "compositing": gpu["featureStatus"]["gpu_compositing"]})
                    for wp in ([None, args.wallpaper] if args.wallpaper else [None]):
                        if args.wall_only and not wp:
                            continue
                        scenario = "photo" if wp else "default"
                        print("Running", i + 1, file.name, scenario, "fixed" if fixed else "default", flush=True)
                        sample = await measure(browser, browser_cdp, data.decode(), wp, args)
                        sample.update({"file": file.name, "sha256": hashlib.sha256(snapshots[file]).hexdigest(),
                                       "scenario": scenario, "run": i + 1, "fixed_quality": fixed,
                                       "sample_sha256": hashlib.sha256(data).hexdigest()})
                        results["trials"].append(sample)
                        args.out.write_text(json.dumps(results, indent=2))
                        print("Idle CPU", sample["idle"]["cpu_pct"], "backdrops", sample["visible_backdrops"],
                              "SVG", sample["visible_svg_backdrops"], "scroll Hz", sample["scroll"]["display_hz"],
                              "p95", sample["scroll"]["p95_ms"], "drag Hz", sample["drag"]["display_hz"],
                              "p95", sample["drag"]["p95_ms"], flush=True)
                finally:
                    await browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", type=Path, nargs="+")
    parser.add_argument("--wallpaper", type=Path)
    parser.add_argument("--wall-only", action="store_true")
    parser.add_argument("--no-backdrop", action="store_true", help="Remove all CSS backdrop filters")
    parser.add_argument("--no-list-backdrop", action="store_true", help="Remove the device list backdrop")
    parser.add_argument("--no-dock-backdrop", action="store_true", help="Remove dock and lens backdrops")
    parser.add_argument("--no-css-motion", action="store_true", help="Remove DOM CSS animations and transitions")
    parser.add_argument("--compare-fixed", action="store_true",
                        help="Alternate the default renderer with a test-only full quality draw")
    parser.add_argument("--no-hyalite", action="store_true")
    parser.add_argument("--chromium", default=os.getenv("CHROMIUM_PATH") or shutil.which("chromium"))
    parser.add_argument("--out", type=Path, default=Path("perf.json"))
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--dpr", type=float, default=1)
    opts = parser.parse_args()
    if opts.wall_only and not opts.wallpaper:
        parser.error("--wall-only requires --wallpaper")
    asyncio.run(run(opts))
