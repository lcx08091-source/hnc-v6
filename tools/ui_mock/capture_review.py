"""Capture the actual app at 390 x 844, density 2. See check_matrix for input photos."""
import argparse
from pathlib import Path
from check_matrix import (
    SKINS, ROUTES, SCENES, check, launch, open_preview, sync_playwright, wallpaper,
)


def capture(browser, args):
    page, errors = open_preview(browser, args.preview.read_text(), scale=args.dpr)
    page.set_default_timeout(45000)
    page.evaluate("document.fonts.ready")

    def shot(name, delay=880):
        page.wait_for_timeout(delay)
        page.evaluate("document.fonts.ready")
        path = args.output / (name + ".png")
        path.parent.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=path)
        problems = check(page)
        if problems:
            errors.append((name, problems))
        print(name, problems, flush=True)

    if args.section in ("gallery", "all"):
        for theme in args.themes:
            page.evaluate("s=>{go('devices');setStyle(s)}", theme)
            for mode in ["light", "dark"]:
                page.evaluate("m=>setTheme(m)", mode)
                for route in ROUTES:
                    page.evaluate("s=>go(s)", route)
                    page.locator("#p-" + route + ".on").wait_for()
                    shot(f"pages/{theme}-{mode}-{route}", 1150)

    if args.section in ("glass", "all"):
        page.evaluate("() => {go('devices');setStyle('liquid');setTheme('light');setLgVariant('prism')}")
        page.wait_for_timeout(650)
        for scene in ["grid"] + SCENES + ["lake"]:
            wallpaper(page, args.images, scene)
            for mode in ["light", "dark"]:
                page.evaluate("m=>setTheme(m)", mode)
                shot(f"wallpapers/{scene}-{mode}")
        for mode in ["light", "dark"]:
            page.evaluate("m=>setTheme(m)", mode)
            for kind in ["pure", "prism", "dew"]:
                page.evaluate("k=>setLgVariant(k)", kind)
                shot(f"recipes/{mode}-{kind}")

    if args.section in ("detail", "all"):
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
    parser.add_argument("--section", choices=["all", "gallery", "glass", "detail"], default="all")
    parser.add_argument("--themes", nargs="+", default=SKINS, choices=SKINS)
    with sync_playwright() as engine:
        browser = launch(engine)
        capture(browser, parser.parse_args())
        browser.close()
