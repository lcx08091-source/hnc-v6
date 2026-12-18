"""Run the offline preview in Chromium and export editable reference presets.

python tools/ui_mock/check_lab.py preview.html output-directory
"""
import argparse
import base64
import json
from pathlib import Path

from check_matrix import SKINS, launch, open_preview, sync_playwright


def check_appearance(page, folder):
    """Compare the layered and legacy materials from one paused device list."""
    initial = page.evaluate("HNCLab.snapshot()")
    wp = page.evaluate("S.wpId")
    assert page.locator("#lab-style option").evaluate_all("a=>a.map(o=>o.value)") == SKINS
    ids = page.evaluate("(window.__HNC_USER_WALLPAPERS || []).map(x=>x.id)")
    assert page.locator("#lab-scenes button").count() == len(ids)
    if ids:
        # A custom import is decoded asynchronously by the production UI.
        # A quick wallpaper button must not stay selected after it finishes.
        encoded = page.evaluate("HNCLab.probeImage('bands',180,360).toDataURL().split(',')[1]")
        page.locator("#wp-file").set_input_files({
            "name": "scene.png", "mimeType": "image/png", "buffer": base64.b64decode(encoded)
        })
        page.wait_for_function("""() => S.wpId==='custom' && document.querySelector('#lab-bg').value==='custom' &&
          !document.querySelector('#lab-scenes button[aria-pressed=true]')""")
        for key in [k for k in ids if k != wp] + [wp]:
            btn = page.locator(f"#lab-scenes button[data-scene={key}]")
            btn.tap()
            page.wait_for_function("id=>S.wpId===id && document.documentElement.dataset.wpReady==='1'", arg=key)
            assert btn.get_attribute("aria-pressed") == "true"
            assert btn.locator("img").evaluate("img=>img.decode().then(()=>img.naturalWidth>0)")
        assert page.evaluate("S.wpId") == wp
    for key in ("frosted", "default", "cyber", "liquid"):
        page.locator("#lab-style").select_option(key)
        assert page.evaluate("motionTheme()") == key
        assert page.locator("#lab-scope").is_visible() == (key == "liquid")
        assert page.locator("[data-adjust=tint]").is_enabled() == (key in ("liquid", "frosted"))
    switch = page.locator("#lab-alpha2").bounding_box()
    page.tap("#lab-alpha2")
    page.wait_for_function("""() => motionTheme()==='alpha2' && S.style==='alpha2' &&
      document.documentElement.dataset.style==='alpha2' && !document.documentElement.hasAttribute('data-glass') &&
      !document.querySelector('#hnc-optics,[data-refract]')""")
    assert page.locator("#lab-style").input_value() == "alpha2"
    assert abs(page.locator("#lab-liquid").bounding_box()["y"] - switch["y"]) < 1
    assert page.is_hidden("#lab-recipe") and page.is_hidden("#lab-scope")
    if ids:
        blur = page.locator("#lab-wall-blur")
        assert blur.input_value() == "8"
        blur.press("End")
        assert page.evaluate("S.wpBlurManual && S.wpBlur===24")
        page.tap("#lab-wall-reset")
        assert page.evaluate("!S.wpBlurManual && S.wpBlur===8")
        assert blur.input_value() == "8"
    page.tap("#lab-invert")
    assert page.locator("#lab-mode").input_value() == "dark"
    assert page.get_by_role("button", name="切到浅色", exact=True).count() == 1
    # The reference Alpha 2 screenshot uses daylight. The switch itself
    # preserves whichever appearance the reviewer is comparing.
    page.tap("#lab-invert")
    assert page.locator("#lab-mode").input_value() == "light"
    page.locator("[data-adjust=tint]").press("ArrowRight")
    assert page.evaluate("S.glassTint") == initial["tint"] + 1
    page.locator("[data-adjust=tint]").press("ArrowLeft")
    legacy = page.evaluate("HNCLab.snapshot()")
    assert legacy["tint"] == initial["tint"]
    assert legacy["style"] == "alpha2" and legacy["mode"] == "light"
    page.tap("[data-group=files]")
    with page.expect_download() as download:
        page.tap("#lab-export")
    path = folder / "HNC-alpha2.json"
    assert download.value.suggested_filename == path.name
    download.value.save_as(path)
    assert json.loads(path.read_text()) == legacy
    page.tap("[data-group=scene]")
    page.tap("#lab-liquid")
    assert page.evaluate("!S.wpBlurManual && S.wpBlur===0")
    page.wait_for_selector(".top-tools[data-refract]")
    page.tap("[data-group=files]")
    page.locator("#lab-json").set_input_files(path)
    page.get_by_text("已应用预设", exact=True).wait_for()
    assert page.evaluate("HNCLab.snapshot()") == legacy
    assert page.evaluate("p=>HNCLab.read(p)", initial)
    page.tap("[data-group=scene]")
    page.wait_for_selector(".top-tools[data-refract]")
    assert page.evaluate("HNCLab.snapshot()") == initial
    assert page.evaluate("S.wpId") == wp and page.evaluate("HNCMock.paused")
    return len(ids)


def check_perf_panel(page):
    """Exercise the actual timed sampler and its cancellation and export paths."""
    page.tap("[data-group=perf]")
    page.tap("[data-render=lite]")
    assert page.evaluate("HNCOptics.info.mode") == "lite"
    page.tap("#lab-record")
    assert page.is_hidden("#visual-lab")
    assert page.locator("#mode-pill[data-measuring]").count() == 1
    page.tap("#mode-pill")
    assert page.locator("#mode-pill[data-measuring]").count() == 0
    assert page.is_disabled("#lab-report")
    page.tap("#lab-record")
    page.wait_for_selector("#mode-pill:not([data-measuring])", timeout=20000)
    assert page.is_hidden("#visual-lab")
    page.tap("#mode-pill")
    assert page.locator("#lab-timing tbody tr").count() == 1
    with page.expect_download() as download:
        page.tap("#lab-report")
    assert download.value.suggested_filename == "HNC-raf.json"
    data = json.loads(Path(download.value.path()).read_text())
    assert data["format"] == "HNC-raf/1"
    run, = data["reports"]
    assert run["render"]["mode"] == "lite"
    assert run["durationMs"] >= 8000 and run["samples"] == len(run["intervals"]) > 0
    assert run["medianMs"] <= run["p95Ms"] <= run["maxMs"] == max(run["intervals"])
    assert run["above33ms"] == sum(v > 33 for v in run["intervals"])
    page.tap("[data-render=auto]")
    assert page.evaluate("HNCOptics.info.mode") == "auto"
    page.tap("[data-group=scene]")
    for kind in ("grid", "bands", "vivid", "flat"):
        page.locator("#lab-bg").select_option(kind)
        assert page.evaluate("""kind => {
            const chart = HNCLab.probeImage(kind, innerWidth, innerHeight, 1);
            return chart === document.querySelector('#lab-probe') && chart.dataset.kind === kind;
        }""", kind)
    page.locator("#lab-bg").select_option("none")
    assert not page.locator("#lab-probe").count()


def run(browser, html, folder):
    page, errors = open_preview(browser, html)
    page.on("console", lambda msg: errors.append(msg.text[:200]) if msg.type == "error" else None)

    def tap(selector):
        page.locator(selector).tap()

    def preset():
        return page.evaluate("HNCLab.snapshot()")

    tap("#mode-pill")
    tap("#lab-pause")
    assert not page.evaluate("HNCMock.paused")
    tap("#lab-pause")
    assert page.evaluate("HNCMock.paused")
    before_fold = preset()
    tap("#lab-fold")
    assert page.is_hidden("#visual-lab") and page.is_hidden("#mode-pill")
    tap(".header .brand[role=button]")
    assert page.is_visible("#visual-lab") and page.is_visible("#mode-pill")
    assert preset() == before_fold and page.evaluate("HNCMock.paused")
    page.locator("#lab-mode").select_option("light")
    assert page.locator("input[data-adjust]").count() == 19
    assert page.locator("input[data-adjust]:disabled").count() == 0
    # Scope switches must retain the actual graph, wallpaper and preset.
    initial = page.evaluate("document.documentElement.dataset.lgScope")
    assert initial in ("full", "controls")
    page.wait_for_selector(".top-tools[data-refract]")
    scope_snapshot = preset()
    page.evaluate("window.initialCanvas=document.querySelector('#hnc-optics')")
    for kind in ("controls" if initial == "full" else "full", initial):
        tap(f"[data-scope={kind}]")
        page.wait_for_function("""scope=> {
            const full = scope==='full';
            const fusion=document.documentElement.dataset.layout==='fusion';
            if (fusion || document.documentElement.dataset.layout==='focus') {
              return document.documentElement.dataset.lgScope===scope &&
                document.querySelector(fusion ? '.net-overview[data-refract]' : '.focus-monitor') &&
                !!document.querySelector('.focus-roster[data-refract]')===full &&
                !document.querySelector('.focus-roster [data-refract]');
            }
            return document.documentElement.dataset.lgScope===scope &&
              !!document.querySelector('.net-overview[data-refract]')===full &&
              !!document.querySelector('#dev-list[data-refract]')===full;
        }""", arg=kind)
        assert page.locator(f"[data-scope={kind}]").get_attribute("aria-pressed") == "true"
        assert page.evaluate("initialCanvas===document.querySelector('#hnc-optics') && HNCMock.paused")
        assert preset() == scope_snapshot
    count = check_appearance(page, folder)
    # Use the same JSON export path as a person reviewing the design.
    for recipe in ["pure", "dew", "prism"]:
        page.locator("#lab-recipe").select_option(recipe)
        tap("[data-group=files]")
        with page.expect_download() as download:
            tap("#lab-export")
        path = folder / download.value.suggested_filename
        download.value.save_as(path)
        assert json.loads(path.read_text()) == preset()
        assert preset()["recipe"] == recipe
        tap("[data-group=scene]")
    # Inspect the real optical field and switch shapes without a second context.
    tap("[data-group=optics]")
    tap("#lab-inspect")
    page.wait_for_selector("#study-lens[data-refract]")
    assert page.locator("#hnc-optics").count() == 1
    assert page.evaluate("HNCOptics.info.windows === 1")
    uploads = page.evaluate("HNCOptics.info.uploads")
    page.mouse.move(130, 260)
    page.mouse.down()
    page.mouse.move(230, 440, steps=8)
    page.mouse.up()
    page.wait_for_timeout(320)
    rect = page.locator("#study-lens").bounding_box()
    assert abs(rect["x"] + rect["width"]/2 - 230) < 1
    tap("#study-shape")
    rect = page.locator("#study-lens").bounding_box()
    assert rect["width"] > 2 * rect["height"]
    for choice in ("pure","dew","prism"):
        tap(f"#lab-study [data-recipe={choice}]")
        assert preset()["recipe"] == choice
    assert page.evaluate("HNCOptics.info.uploads") == uploads
    tap("#study-back")
    page.wait_for_selector(".top-tools[data-refract]")
    assert page.is_hidden("#lab-study")
    defaults = preset()
    for group, name in [("optics", "blur"), ("motion", "zoom")]:
        tap("[data-group=" + group + "]")
        page.locator("input[data-adjust=" + name + "]").press("ArrowRight")
    modified = preset()
    expected_zoom = round(defaults["values"]["zoom"] + .01, 2)
    assert modified["values"]["zoom"] == page.evaluate("HNCMotion.get().zoom") == expected_zoom
    assert modified["values"]["blur"] == 2.1
    tap("[data-group=files]")
    page.locator("#lab-name").fill("实验 01")
    tap("#lab-save")
    assert page.locator("#lab-list option").first.inner_text() == "实验 01"
    tap("#lab-default")
    assert preset()["values"] == defaults["values"]
    assert preset()["tint"] == defaults["tint"]
    # Existing files retain their own zoom after a change of default.
    assert page.evaluate("() => {const p=HNCLab.snapshot();p.values.zoom=1.08;return HNCLab.read(p)}")
    assert preset()["values"]["zoom"] == page.evaluate("HNCMotion.get().zoom") == 1.08
    tap("#lab-read")
    assert preset() == modified
    # Both partial and out-of-range data must be rejected atomically.
    assert not page.evaluate("HNCLab.read({})")
    assert not page.evaluate("() => {const p=HNCLab.snapshot();p.values.blur=15;return HNCLab.read(p)}")
    assert preset() == modified
    page.locator("#lab-json").set_input_files(folder / "HNC-prism.json")
    page.get_by_text("已应用预设", exact=True).wait_for()
    assert preset() == defaults
    page.evaluate("RENDER[S.page](false)")
    page.wait_for_timeout(170)
    assert page.evaluate("HNCOptics.info.windows === document.querySelectorAll('[data-refract]').length")
    # Exercise an actual lost context while a user keeps scrolling.
    page.evaluate("""() => {
      window.recovery = document.getElementById('hnc-optics').getContext('webgl2')
        .getExtension('WEBGL_lose_context');
      recovery.loseContext();
    }""")
    page.wait_for_selector("#hnc-optics[hidden]",state="attached")
    page.evaluate("document.getElementById('p-devices').scrollTop=165")
    page.wait_for_timeout(270)
    assert page.evaluate("HNCOptics.info.path==='native' && !document.querySelector('[data-refract]')")
    page.evaluate("recovery.restoreContext()")
    page.wait_for_selector("#hnc-optics:not([hidden])",state="attached")
    page.evaluate("document.getElementById('p-devices').scrollTop=0")
    check_perf_panel(page)
    assert preset() == defaults
    tap("#lab-dock")
    tap("#lab-close")
    assert not page.locator("#visual-lab").is_visible()
    tap("#mode-pill")
    tap("[data-group=scene]")
    tap("[data-scope=controls]" if initial=="full" else "[data-scope=full]")
    tap("#lab-alpha2")
    page.reload()
    page.wait_for_selector("#dev-list .dev-h")
    assert page.evaluate("document.documentElement.dataset.lgScope") == initial
    assert page.evaluate("motionTheme()") == "alpha2"
    tap("#mode-pill")
    tap("[data-group=files]")
    tap("#lab-read")
    assert preset() == modified
    tap("[data-group=scene]")
    tap("#lab-clear")
    with page.expect_navigation():
        tap("#lab-confirm")
    page.wait_for_selector("#dev-list .dev-h")
    assert not page.evaluate("HNCMock.paused")
    page.evaluate("HNCMock.jsonHealth()")
    page.locator("#sheet .jh-stats").wait_for()
    assert page.locator("#sheet .jh-files .jh-row").count() == 5
    assert page.locator("#sheet .jh-tests .ok").count() == 4
    assert not errors, errors
    page.close()
    print(f"PASS five themes, quick day/night, {count} bundled wallpapers, both scopes, 18 parameters + tint, "
          "pause/resume, 4 exported presets, import, validation, "
          "rAF sampler, render mode, 4 charts, "
          "save/reload, demo reset, no external requests or page errors")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("preview", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        instance = launch(pw)
        run(instance, args.preview.read_text(), args.output)
        instance.close()
