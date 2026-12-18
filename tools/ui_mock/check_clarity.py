"""Test the two sealed HTML deliverables. Use --file for actual file:// navigation.

python tools/ui_mock/check_clarity.py standard.html focus.html out_dir
No service is started. A second pass simulates a shared document origin
and an Android file viewer denying access to both browser storage APIs.
"""
import argparse
import base64
import json
from pathlib import Path

from PIL import Image, ImageChops, ImageFilter, ImageStat
from playwright.sync_api import sync_playwright

from check_matrix import launch, ROUTES
from check_optics import wait

CLOCK = '2026-12-18T04:32:17Z'
A = ['standard','full','light','canopy',0,0,0]
B = ['focus','controls','dark','mountains',38,0,4]
STATE = """() => [document.documentElement.dataset.layout,
 document.documentElement.dataset.lgScope,S.theme,S.wpId,S.glassTint,S.wpBlur,S.wpDim]"""


def measure_wallpaper(folder):
    """Measure texture in actual captures, away from the text and the glass.

    Both review files open on photos. Sampling the 10 px gutters avoids
    treating the chart, status bar and nav ink as 'restored' texture.
    """
    sides=[(0,72,10,736),(380,72,390,736)]
    observations={}
    for name in ('A','B'):
        samples={}
        for scene in ('open','muted','restored'):
            with Image.open(folder/(name+'-'+scene+'.png')) as im:
                assert im.size==(390,844), im.size
                values=[]
                for box in sides:
                    band=im.crop(box).convert('L')
                    low=band.filter(ImageFilter.GaussianBlur(2))
                    values.append(round(ImageStat.Stat(ImageChops.difference(band,low)).mean[0],3))
            samples[scene]=values
        for first,muted,restored in zip(*samples.values()):
            assert first>1 and restored>first*.85 and restored>muted*4, (name,samples)
        observations[name]=samples
    (folder/'detail.json').write_text(json.dumps(dict(gutters=sides,
        metric='mean absolute grayscale detail vs Gaussian blur 2, range 0..255',
        samples=observations),indent=2))


def pair(browser, args, standalone=False, denied=False):
    real_file=standalone and args.file
    mode = ('file' if real_file else 'document') if standalone else ('no-storage' if denied else 'shared-origin')
    folder = args.out/mode
    folder.mkdir(exist_ok=True,parents=True)
    files = (args.standard.resolve(), args.focus.resolve())
    urls = [p.as_uri() if real_file else 'https://review.invalid/'+p.name for p in files]
    page = browser.new_page(viewport={'width':390,'height':844},is_mobile=True,
                            has_touch=True,locale='zh-CN',offline=True)
    page.clock.set_fixed_time(CLOCK)
    page.set_default_timeout(12000)
    errors, report = [], {}
    page.on('pageerror',lambda e:errors.append(str(e)))
    def request(r):
        if r.url!='about:blank' and r.url not in urls and not r.url.startswith(('data:','blob:')):
            errors.append(r.url[:92])
    page.on('request',request)
    if not standalone:
        for url, file in zip(urls,files):
            page.route(url,lambda r, req, f=file:r.fulfill(path=f,content_type='text/html;charset=utf-8'))
    if denied:
        page.add_init_script("""for (const key of ['localStorage','sessionStorage']) {
          Object.defineProperty(window, key, {get:()=>{throw new Error('denied in file viewer')}});
        }""")
    def ready():
        page.wait_for_selector('#dev-list .dev-h',state='attached')
        page.evaluate("HNCMock.pause()")
        wait(page,"document.documentElement.dataset.wpReady==='1' && !L.raf")
        assert page.evaluate("""!!window.__HNC_MOCK_PREVIEW__ && !!HNCMock.paused &&
          document.querySelector('meta[http-equiv=Content-Security-Policy]').content.includes("connect-src 'none'")""")
        page.wait_for_timeout(420)
        return page.evaluate(STATE)
    def shot(name):
        page.wait_for_timeout(400)
        page.screenshot(path=folder/(name+'.png'))
        report[name]=page.evaluate(STATE)

    for index, (url, expected) in enumerate(zip(urls,(A,B))):
        if standalone and not real_file:
            if index:
                page.goto('about:blank')
            page.set_content(files[index].read_text())
        else:
            page.goto(url)
        name = 'B' if index else 'A'
        first=ready()
        assert first==expected, (mode,name,first)
        if args.no_webgl:
            wait(page,"HNCOptics.info.path==='native'")
        shot(name+'-open')
        assert page.locator('#dev-list .dev-h').count()>16
        if standalone:
            page.tap('#mode-pill')
            page.tap('#lab-alpha2')
            page.tap('#lab-invert')
            page.tap('#lab-close')
            wait(page,"motionTheme()==='alpha2' && S.wpBlur===8")
            shot(name+'-legacy')
            assert page.evaluate(STATE)[2]!=first[2]
            page.tap('#mode-pill')
            page.tap('#lab-liquid')
            page.tap('#lab-close')
            wait(page,"motionTheme()==='liquid' && S.wpBlur===0")
            for route in ROUTES[1:]+ROUTES[:1]:
                page.tap('#tab-'+route)
                page.wait_for_selector('#p-'+route+'.on')
                wait(page,"!L.raf && !gliding.length")
                assert page.locator('.page.on').inner_text().strip(),route
            shot(name+'-daynight')
            continue

        # Recreate high blur + a dark mask. A zero tint alone should not
        # erase intentional manual settings or a preset on import.
        page.evaluate("""()=>{setWpBlur(24);setWpDim(65);setGlassTint(0)}""")
        assert page.evaluate(STATE)[4:]==[0,24,65]
        shot(name+'-muted')
        page.tap('#mode-pill')
        reset=page.locator('#lab-wall-state button')
        assert '24 px' in page.locator('#lab-wall-state').inner_text()
        assert '65%' in page.locator('#lab-wall-state').inner_text()
        shot(name+'-detected')
        reset.tap()
        assert page.evaluate(STATE)[4:]==[0,0,0]
        assert page.locator('#lab-wall-blur').input_value()=='0'
        assert '撤销' in reset.inner_text()
        reset.tap()
        assert page.evaluate(STATE)[4:]==[0,24,65]
        assert page.evaluate("S.wpBlurManual")
        reset.tap()
        assert not page.evaluate("S.wpBlurManual")
        page.tap('#lab-close')
        shot(name+'-restored')
        # Keyboard inspection must keep the graph anchored even when the
        # layout replaces the status line. No flow samples are created.
        page.locator('#spark').focus()
        top=page.locator('#spark').bounding_box()['y']
        page.keyboard.press('Home')
        assert page.locator('#spark').get_attribute('aria-valuenow')=='1'
        assert '峰值' in page.locator('#spark').get_attribute('aria-valuetext')
        page.keyboard.press('ArrowRight')
        assert page.locator('#spark').get_attribute('aria-valuenow')=='2'
        assert abs(top-page.locator('#spark').bounding_box()['y'])<.3
        page.keyboard.press('Escape')
        assert not page.locator('#spark[data-scrub]').count()
        # The production appearance picker also uses the named preset.
        page.tap('#tab-settings')
        page.tap('#p-settings [data-tool=look]')
        page.wait_for_selector('#sheet.show [data-look-tint]')
        page.evaluate("()=>{setWpBlur(11);setWpDim(45);setGlassTint(75);syncLookPicker()}")
        page.tap('#sheet [data-look-tint="0"]')
        assert page.evaluate(STATE)[4:]==[0,0,0]
        assert '撤销' in page.locator('#sheet [data-clear-wall]').inner_text()
        page.tap('#sheet [data-clear-wall]')
        assert page.evaluate(STATE)[4:]==[75,11,45]
        page.tap('#sheet [data-look-tint="0"]')
        if not denied:
            page.reload()
            assert ready()[4:]==[0,0,0]
            # Leave a contradictory value in A's storage before opening B.
            page.evaluate("()=>{setWpBlur(19);setWpDim(67);setGlassTint(93)}")
        else:
            page.tap('#sheet .look-title [data-close]')
        raw=page.evaluate("HNCLab.probeImage('bands',180,360).toDataURL().split(',')[1]")
        page.locator('#wp-file').set_input_files({'name':'bands.png','mimeType':'image/png','buffer':base64.b64decode(raw)})
        wait(page,"S.wpId==='custom' && !!S.wpCustom")
        assert not page.evaluate('wallState().undo')
        if denied:
            assert page.evaluate('!!S.wpSessionOnly')
    assert not errors,errors
    page.context.close()
    if not standalone:
        measure_wallpaper(folder)
    (folder/'report.json').write_text(json.dumps(report,indent=2))
    print('PASS',mode,len(report),'captures',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ('standard','focus','out'):
        parser.add_argument(arg,type=Path)
    parser.add_argument('--file',action='store_true',help='Navigate to file URLs where permitted by browser policy')
    parser.add_argument('--no-webgl',action='store_true',help='Assert the native backdrop path without a WebGL context')
    args=parser.parse_args()
    with sync_playwright() as p:
        browser=launch(p,no_webgl=args.no_webgl)
        try:
            pair(browser,args,standalone=True)
            pair(browser,args)
            pair(browser,args,denied=True)
        finally:
            browser.close()
