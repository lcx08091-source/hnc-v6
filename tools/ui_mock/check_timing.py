"""Record two real 8-second gestures and verify their private HTML reader.

python tools/ui_mock/check_timing.py a.html b.html --out checks/timing
The exports are tests of the reader. Compare browser presentation with
check_performance.py, which separately measures Viz timestamps.
"""
import argparse
import json
from pathlib import Path
import time

from check_matrix import launch, open_preview, sync_playwright
from check_optics import touch


READER = Path(__file__).with_name("timing.html")


def record(browser, html, dest):
    page, errors = open_preview(browser, html.read_text(), scale=2)
    session = page.context.new_cdp_session(page)
    try:
        page.tap("#mode-pill")
        page.tap("[data-group=perf]")
        for mode in ("auto", "lite"):
            page.tap(f"[data-render={mode}]")
            assert page.evaluate("HNCOptics.info.mode") == mode
            page.tap("#lab-record")
            page.wait_for_timeout(450)
            left, y, right = page.evaluate("""() => {
              const b=[...document.querySelectorAll('#tabs [data-tab]')].map(t=>t.getBoundingClientRect());
              const a=b[0], z=b[b.length-1];
              return [a.x+a.width/2, a.y+a.height/2, z.x+z.width/2];
            }""")
            touch(session, "Start", left, y)
            page.wait_for_timeout(200)
            # Drive three round trips at real time. Stop on the original page.
            start = time.monotonic()
            while (elapsed := time.monotonic() - start) < 6:
                x = left + (right - left) * (1 - abs(1 - elapsed % 2))
                touch(session, "Move", x, y)
                page.wait_for_timeout(8)
            touch(session, "Move", left, y)
            page.wait_for_timeout(120)
            assert page.evaluate("L.drag && S.page==='devices'")
            touch(session, "End")
            page.wait_for_selector("#mode-pill:not([data-measuring])", timeout=12000)
            page.tap("#mode-pill")
        assert page.locator("#lab-timing tbody tr").count() == 2
        with page.expect_download() as capture:
            page.tap("#lab-report")
        capture.value.save_as(dest)
        reports = json.loads(dest.read_text())["reports"]
        assert [r["render"]["mode"] for r in reports] == ["lite", "auto"]
        assert all(r["durationMs"] >= 8000 and r["samples"] > 30 for r in reports)
        assert not errors, errors
        return reports
    finally:
        page.context.close()


def verify(browser, width, height, color, files, out):
    errors = []
    page = browser.new_page(viewport={"width":width, "height":height}, color_scheme=color,
                            is_mobile=True, has_touch=True, offline=True, locale="zh-CN")
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("request", lambda req: errors.append(req.url[:80]))
    page.set_default_timeout(5000)
    page.set_content(READER.read_text())
    key = f"{width}x{height}-{color}"
    expected = json.loads(files[0].read_text())["reports"]

    def check_bounds():
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), key

    def verify_state(condition):
        # Only evaluate in the test harness. The offline page does not allow
        # the in-document eval used by Playwright's wait_for_function.
        until = time.monotonic() + 3
        while not page.evaluate(condition):
            assert time.monotonic() < until, (key, condition)
            page.wait_for_timeout(20)

    def load(value):
        page.locator("#file").set_input_files({
            "name":"HNC-raf.json","mimeType":"application/json",
            "buffer":json.dumps(value).encode(),
        })

    try:
        check_bounds()
        if width == 390:
            page.screenshot(path=out/(key+"-intro.png"), full_page=True)
        with page.expect_file_chooser() as pick:
            page.tap("#pick")
        pick.value.set_files(files[0])
        page.wait_for_selector("#runs article:nth-child(2)")
        check_bounds()
        rows = page.locator("#runs article")
        for i, r in enumerate(expected):
            row = rows.nth(i)
            values = row.locator("dd").all_text_contents()
            for j, stat in enumerate(["medianMs", "p95Ms", "maxMs"]):
                assert abs(float(values[j]) - r[stat]) < .051, (key, values, r[stat])
            assert values[3] == str(r["above33ms"]) + " 次"
            row.locator("button").tap()
            assert abs(float(row.locator(".gap").inner_text().split()[0]) - r["maxMs"]) < .051
        page.wait_for_timeout(260)
        page.screenshot(path=out/(key+".png"), full_page=True)
        # Drag the second plot. The first and second cursors must remain aligned.
        plot = rows.nth(1).locator(".signal")
        plot.scroll_into_view_if_needed()
        rect = plot.bounding_box()
        session = page.context.new_cdp_session(page)
        for n, fraction in enumerate((.2, .43, .75)):
            touch(session, "Start" if not n else "Move",
                  rect["x"]+rect["width"]*fraction, rect["y"]+30)
        touch(session, "End")
        verify_state("Math.abs(+seek.value/seek.max - .75)<.015")
        xs = page.locator(".signal i").evaluate_all("nodes=>nodes.map(e=>e.getBoundingClientRect().left)")
        assert len(xs) == 2 and abs(xs[0]-xs[1]) < 1
        page.locator("#seek").press("Home")
        assert page.locator("#time").inner_text() == "0.000 秒"
        page.locator("#seek").press("End")
        assert int(page.locator("#seek").input_value()) == max(r["durationMs"] for r in expected)
        # Reject mismatched units, damaged files and unrelated visual presets.
        for invalid in [{"format":"HNC-visual/1"}, {"format":"HNC-raf/1","intervalUnit":"ms",
                         "reports":[dict(expected[0],durationMs=10100+expected[0]["durationMs"])]}]:
            page.evaluate("document.querySelector('#message').textContent=''")
            load(invalid)
            verify_state("document.querySelector('#message').textContent.includes('仍显示')")
            assert rows.count() == 2
        page.locator("#file").set_input_files(files)
        verify_state("document.querySelector('article h2').textContent.startsWith('文件 1')")
        assert all("轻量" in meta for meta in page.locator(".meta").all_text_contents())
        check_bounds()
        load({"format":"HNC-raf/1", "intervalUnit":"ms","reports":[expected[1]]})
        verify_state("document.querySelectorAll('article').length===1")
        check_bounds()
        page.tap("#reset")
        assert not rows.count() and page.is_visible("#help")
        assert not errors, errors
        print("PASS", key, flush=True)
    finally:
        page.context.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previews", type=Path, nargs=2)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--reuse", action="store_true", help="Use the previous exported traces")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    files = [args.out / ("HNC-raf-" + letter + ".json") for letter in ("A","B")]
    with sync_playwright() as pw:
        browser = launch(pw)
        try:
            if not args.reuse:
                for file, output in zip(args.previews, files):
                    record(browser, file, output)
                    print("EXPORTED", output.name, flush=True)
            for size in [(390,844), (320,720), (915,412), (1024,768)]:
                for scheme in ("light", "dark"):
                    verify(browser, *size, scheme, files, args.out)
        finally:
            browser.close()
