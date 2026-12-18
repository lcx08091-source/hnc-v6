"""Measure the selected label through the real compositor at minimum tint.

The white and black panels are diagnostic backgrounds behind the dock only.
All other shots use the live, unmodified UI and a built-in photo.
"""
import argparse
import json
from pathlib import Path

from check_harmony import inspect_controls
from check_lift import settled, screenshot_region
from check_matrix import ROUTES, launch, open_preview, sync_playwright, wallpaper
from check_optics import frames


def exercise(browser, file, out, dpr):
    out.mkdir(parents=True,exist_ok=True)
    page, errors = open_preview(browser, file.read_text(), scale=dpr, freeze_time=1797568337)
    page.evaluate("""() => {
      setGlassTint(0); setWpDim(0); setWpBlur(0); setLgVariant('prism');
    }""")
    wallpaper(page, out, 'canopy')
    report = {}

    def measure(key):
        box = dict(x=0,y=744,width=390,height=100)
        frames(page)
        screenshot_region(page,box,out / (key+'.png'))
        samples = inspect_controls(page,True)
        values = report[key] = {k:samples[k] for k in ['dock','inactive']}
        print(key,values,flush=True)

    for mode, background in [('dark','white'),('light','black')]:
        page.evaluate('mode => setTheme(mode)',mode)
        page.wait_for_timeout(650)
        for route in ROUTES:
            page.evaluate('k => go(k)',route)
            settled(page,route)
            page.wait_for_timeout(250)
            measure(mode+'-'+route)
        # Unbroken light behind dark glass and deep shadow behind light
        # glass are the limiting cases. Don't replace the real filter.
        test = page.add_style_tag(content='body::after{content:"";inset:0;position:fixed;'
                                  f'background:{background};z-index:59;pointer-events:none}}')
        measure(mode+'-'+background)
        test.evaluate('s=>s.remove()')

    page.evaluate("go('devices')")
    settled(page,'devices')
    if page.evaluate('focusLayout()'):
        state = page.evaluate("""() => {
          document.documentElement.classList.add('lowfx');
          const rail=getComputedStyle(document.querySelector('.tabbar-bg'));
          const search=getComputedStyle(document.querySelector('#device-finder'),'::before');
          return [rail,search].map(s=>[s.backgroundColor,s.backdropFilter]);
        }""")
        assert state[0]==state[1] and state[0][1]=='none',state
    page.context.close()
    (out/'contrast.json').write_text(json.dumps(dict(browser=browser.version,scale=dpr,
        percentiles=[10,50],measurements=report,errors=errors),indent=2,ensure_ascii=False)+'\n')
    assert not errors,errors
    for key,pair in report.items():
        for item,ratios in pair.items():
            assert ratios[1] >= 4.5,(key,item,ratios)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('preview',type=Path)
    parser.add_argument('output',type=Path)
    parser.add_argument('--dpr',type=float,default=2)
    args=parser.parse_args()
    with sync_playwright() as pw:
        browser=launch(pw)
        try:
            exercise(browser,args.preview,args.output,args.dpr)
        finally:
            browser.close()
