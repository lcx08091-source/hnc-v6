"""Capture the actual app at 390 x 844, density 2. See check_matrix for input photos."""
import argparse
import time
from pathlib import Path
from check_matrix import (
    SKINS, ROUTES, SCENES, check, launch, open_preview, sync_playwright, wallpaper,
)


def capture(browser, args):
    page, errors = open_preview(browser, args.preview.read_text(), scale=args.dpr, freeze_time=args.freeze_time)
    page.set_default_timeout(45000)
    page.evaluate("document.fonts.ready")

    def sheet_ready(kind):
        # Keep the preview CSP intact. Playwright's wait_for_function may
        # re-evaluate a string inside the page after the first polling tick.
        end = time.monotonic() + 12
        while time.monotonic() < end:
            state = page.evaluate("""() => {
              if (SM.closing || shSpring.raf) return null;
              return SM.open ? document.getElementById('sheet').dataset.kind : '';
            }""")
            if state == kind:
                return
            page.wait_for_timeout(40)
        raise RuntimeError(f"Sheet did not settle to {kind!r}, last state {state!r}")

    def shot(name, delay=880, theme='liquid'):
        page.wait_for_timeout(delay)
        page.evaluate("document.fonts.ready")
        path = args.output / (name + ".png")
        path.parent.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=path)
        problems = check(page, theme)
        if problems:
            errors.append((name, problems))
        print(name, problems, flush=True)

    if args.section == "dual":
        # Capture both material scopes from a single paused session to keep
        # every rate, timestamp, graph and expansion state comparable.
        page.evaluate("() => {setStyle('liquid'); setLgVariant('prism'); setGlassTint(38)}")

        def pair(kind, mode):
            page.evaluate("m=>setTheme(m)", mode)
            page.wait_for_timeout(700)
            for scope in ("full", "controls"):
                page.locator("[data-scope="+scope+"]").evaluate("b=>b.click()")
                page.wait_for_function("s=>document.documentElement.dataset.lgScope===s", arg=scope)
                shot(f"dual/{scope}-{mode}-{kind}", 450)

        for route in ROUTES:
            page.evaluate("s=>go(s)", route)
            page.locator("#p-" + route + ".on").wait_for()
            for mode in ("dark", "light"):
                pair(route,mode)
        page.evaluate("go('devices')")
        page.wait_for_timeout(800)
        for recipe in ("pure", "dew"):
            page.evaluate("v=>setLgVariant(v)",recipe)
            for mode in ("dark","light"):
                pair(recipe,mode)
        page.evaluate("setLgVariant('prism')")
        page.locator("#dev-list .dev-h").first.tap()
        page.locator(".dev.open .dev-body").first.wait_for()
        page.wait_for_timeout(850)
        page.evaluate("""()=>{
          const p=document.querySelector('#p-devices');
          p.scrollTop+=document.querySelector('#dev-list .dev.open').getBoundingClientRect().top-85;
        }""")
        for mode in ("dark","light"):
            pair("detail",mode)
        page.locator("#dev-list .dev.open .dev-h").first.evaluate("el=>el.click()")
        page.wait_for_timeout(810)
        page.evaluate("document.querySelector('#p-devices').scrollTop=0")
        for scene in ("forest","clouds","night","bands","grid","none"):
            wallpaper(page,args.images,scene)
            for mode in ("dark","light"):
                pair(scene,mode)

    if args.section in ("gallery", "before", "all"):
        baseline = args.section == "before"
        for theme in (["liquid"] if baseline else args.themes):
            page.evaluate("s=>{go('devices');setStyle(s)}", theme)
            for mode in ["light", "dark"]:
                page.evaluate("m=>setTheme(m)", mode)
                for route in ROUTES:
                    page.evaluate("s=>go(s)", route)
                    page.locator("#p-" + route + ".on").wait_for()
                    name = f"before/{mode}-{route}" if baseline else f"pages/{theme}-{mode}-{route}"
                    shot(name, 1150, theme)

    if args.section in ("glass", "all"):
        page.evaluate("() => {go('devices');setStyle('liquid');setTheme('light');setLgVariant('prism')}")
        page.wait_for_timeout(650)
        builtins=page.evaluate("(window.__HNC_USER_WALLPAPERS||[]).map(x=>x.id)")
        for scene in builtins + ["grid"] + SCENES + ["lake"]:
            wallpaper(page, args.images, scene)
            for mode in ["light", "dark"]:
                page.evaluate("m=>setTheme(m)", mode)
                shot(f"wallpapers/{scene}-{mode}")
        # Compare recipes on the larger optical receivers, even when the file
        # initially opens in layered mode. Restore the scope for control shots.
        previous=page.evaluate("document.documentElement.dataset.lgScope")
        page.evaluate("setLgScope('full')")
        for mode in ["light", "dark"]:
            page.evaluate("m=>setTheme(m)", mode)
            for kind in ["pure", "prism", "dew"]:
                page.evaluate("k=>setLgVariant(k)", kind)
                shot(f"recipes/{mode}-{kind}")
        page.evaluate("s=>setLgScope(s)", previous)

    if args.section in ("surfaces", "all"):
        page.evaluate("() => {go('devices'); setStyle('liquid'); setLgVariant('prism'); setLgScope('full')}")
        builtins=page.evaluate("(window.__HNC_USER_WALLPAPERS||[]).map(x=>x.id)")
        wallpaper(page, args.images, builtins[0] if builtins else 'none')
        for mode in ("light","dark"):
            page.evaluate("m=>setTheme(m)",mode)
            for route in ROUTES:
                page.evaluate("s=>go(s)", route)
                page.locator("#p-"+route+".on").wait_for()
                shot(f"pages/full-{mode}-{route}", 1150)

    if args.section in ("detail", "all"):
        page.evaluate("() => {go('devices');setStyle('liquid');setTheme('dark');setLgScope('controls');setLgVariant('prism')}")
        builtins=page.evaluate("(window.__HNC_USER_WALLPAPERS||[]).map(x=>x.id)")
        if builtins:
            wallpaper(page, args.images, builtins[0])
        page.evaluate("document.querySelector('#p-devices').scrollTop=0")
        page.wait_for_timeout(940)
        page.tap('.device-query .dd-btn')
        shot('controls/menu')
        page.tap('.device-query .dd-btn')
        page.wait_for_timeout(500)
        page.tap('[data-key=gops]')
        shot('controls/actions', 1200)
        page.tap('[data-key=gops]')
        page.wait_for_timeout(670)
        page.evaluate("document.querySelector('#p-devices').scrollTop=0")
        page.wait_for_timeout(400)
        for key, kind in (('#bell','alerts'),('#sig-pill','signal')):
            page.tap(key)
            sheet_ready(kind)
            shot('controls/'+kind)
            page.evaluate('closeSheet(0)')
            sheet_ready('')
        page.tap('#v6-nav-btn')
        page.locator('#p-vector.on').wait_for()
        shot('controls/privacy', 1400)
        wallpaper(page, args.images, "none")
        page.evaluate("() => {go('devices');setTheme('light');setStyle('liquid');setLgVariant('prism')}")
        page.wait_for_timeout(900)
        page.locator("#mode-pill").tap()
        shot("controls/lab")
        page.locator("[data-group=optics]").tap()
        shot("controls/lab-optics")
        page.locator("#lab-close").tap()
        first = '.dev[data-dev="b2:39:7a:1f:ce:16"] '
        page.locator(first + ".dev-h").tap()
        shot("controls/expanded")
        page.locator(first + '[data-key^="dly-"]').tap()
        shot("controls/delay")
        page.locator(first + '[data-seg=dev-tab] button[data-v=quota]').tap()
        page.locator(first + '[data-key^="q-"]').tap()
        shot("controls/quota")
        page.locator("#tab-settings").tap()
        page.locator('#p-settings [data-tool="look"]').first.tap()
        shot("controls/appearance")

    page.close()
    assert not errors, errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("preview", "images", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--dpr", type=float, default=2)
    parser.add_argument("--freeze-time", type=int, help="Unix timestamp in seconds for matched mock rates across builds")
    parser.add_argument("--section", choices=["all", "gallery", "before", "glass", "detail", "surfaces", "dual"], default="all")
    parser.add_argument("--themes", nargs="+", default=SKINS, choices=SKINS)
    with sync_playwright() as engine:
        browser = launch(engine)
        capture(browser, parser.parse_args())
        browser.close()
