"""Capture A, B and (optionally) the previous full-glass file for review_gallery.js.

The initial views use each file's own defaults. Every matched pair uses the
same real wallpaper, clock, data and three preference values. The blur
reproduction is an explicit test input, not telemetry from a phone.
"""
import argparse
import json
from pathlib import Path

from check_matrix import (ROUTES, SCENES, SKINS, check, launch, open_preview,
                          sync_playwright, wallpaper)
from check_optics import frames, wait


def capture(browser, args):
    variant = args.variant
    old, focus = variant == 'old', variant == 'b'
    page, errors = open_preview(browser, args.preview.read_text(), scale=args.dpr,
                                freeze_time=args.freeze_time)
    page.evaluate("document.fonts.ready")
    page.wait_for_timeout(700)
    if not old:
        assert page.evaluate("focusLayout()") == focus
    runs = {}

    def shot(name, delay=820):
        page.wait_for_timeout(delay)
        page.evaluate("document.fonts.ready")
        frames(page)
        path = args.output / (name + '.png')
        path.parent.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=path)
        meta = page.evaluate("""()=>({
            theme:motionTheme(),mode:S.theme,route:S.page,wall:S.wpId,
            layout:document.documentElement.dataset.layout,
            scope:document.documentElement.dataset.lgScope,
            variant:S.lgVariant,tint:S.glassTint,blur:S.wpBlur,dim:S.wpDim
        })""")
        problems = check(page, meta['theme'])
        if problems:
            errors.append((name, problems))
        runs[name] = meta
        print(name,problems,flush=True)

    def look(mode):
        page.evaluate('m=>setTheme(m)',mode)
        page.wait_for_timeout(450)

    def route(key):
        page.evaluate('s=>go(s)',key)
        page.locator('#p-'+key+'.on').wait_for()
        page.wait_for_timeout(700)
        page.evaluate("document.querySelector('.page.on').scrollTop=0")

    def prepare():
        route('devices')
        page.evaluate("""() => {
            setStyle('liquid'); setLgVariant('prism');
            setGlassTint(0); setWpBlur(0); setWpDim(0);
        }""")
        wallpaper(page,args.images,'canopy')
        page.wait_for_timeout(550)
        page.evaluate("document.getElementById('toast').classList.remove('show')")
        assert page.evaluate("S.glassTint===0 && S.wpBlur===0 && S.wpDim===0")

    modes = ('light','dark')
    if 'defaults' in args.sections:
        shot('defaults/'+variant)
    prepare()
    if old and 'blur' in args.sections:
        page.evaluate('()=>{setGlassTint(0);setWpBlur(24);setWpDim(65)}')
        page.wait_for_timeout(710)
        page.evaluate("document.getElementById('toast').classList.remove('show')")
        for mode in modes:
            look(mode)
            shot('controls/blur-'+mode)
        prepare()
    if 'pages' in args.sections:
        for theme in (SKINS if variant=='a' else ['liquid']):
            page.evaluate('s=>setStyle(s)',theme)
            for mode in modes:
                look(mode)
                for key in ROUTES:
                    route(key)
                    prefix = 'before/' if old else ('pages/focus-' if focus else 'pages/'+theme+'-')
                    shot(prefix+mode+'-'+key,640)
        prepare()
    if not old and 'walls' in args.sections:
        for scene in ['canopy','mountains','grid'] + SCENES + ['lake']:
            wallpaper(page,args.images,scene)
            for mode in modes:
                look(mode)
                shot(('focus/' if focus else 'wallpapers/')+scene+'-'+mode)
        if not focus:
            for mode in modes:
                look(mode)
                for recipe in ('pure','prism','dew'):
                    page.evaluate('v=>setLgVariant(v)',recipe)
                    shot('recipes/'+mode+'-'+recipe)
        prepare()
    if not old and 'controls' in args.sections:
        def match(action):
            for mode in modes:
                look(mode)
                shot(f'controls/{variant}-{mode}-{action}')

        def position(selector, y):
            page.locator(selector).first.evaluate("""(el,y)=>{
              const p = el.closest('.page');
              p.scrollBy({top:el.getBoundingClientRect().top-y,behavior:'instant'});
            }""", y)
            page.wait_for_timeout(500)

        for key,selector in [('actions','#roster-more' if focus else '[data-key=gops]'),
                             ('filters','#roster-options' if focus else '.device-query .dd-btn')]:
            page.tap(selector)
            if focus:
                wait(page, "SM.open && !SM.closing && !shSpring.raf")
            match(key)
            if focus:
                page.evaluate('closeSheet(0)')
                wait(page,"!SM.open && !SM.closing && !shSpring.raf")
            else:
                page.tap(selector)
            page.wait_for_timeout(460)
        first = '.dev[data-dev="b2:39:7a:1f:ce:16"]'
        row_top = page.locator('.header').evaluate('el=>el.getBoundingClientRect().bottom + 12') if focus else 100
        position(first,row_top)
        page.locator(first+' .dev-h').tap()
        page.locator(first+'.open .dev-body').wait_for()
        page.wait_for_timeout(750)
        position(first,row_top)
        match('expanded')
        page.locator(first+' [data-key^="dly-"]').tap()
        page.wait_for_timeout(690)
        position(first+' [data-key^="dly-"]',254)
        match('delay')
        page.locator(first+' [data-seg=dev-tab] button[data-v=quota]').tap()
        page.wait_for_timeout(590)
        page.locator(first+' [data-key^="q-"]').tap()
        page.wait_for_timeout(690)
        position(first+' [data-key^="q-"]',284)
        match('quota')
        route('settings')
        page.locator('#p-settings [data-tool=look]').first.tap()
        wait(page,'SM.open && !SM.closing && !shSpring.raf')
        match('appearance')
    page.context.close()
    path = args.output / (variant+'-captures.json')
    summary = json.loads(path.read_text()) if path.exists() else {}
    summary.update(runs)
    path.write_text(json.dumps(summary,indent=2,ensure_ascii=False))
    assert not errors, errors


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('variant',choices=('a','b','old'))
    for name in ('preview','images','output'):
        parser.add_argument(name,type=Path)
    parser.add_argument('--freeze-time',type=int,default=1797568337)
    parser.add_argument('--dpr',type=float,default=2)
    sections = ['defaults','pages','blur','controls','walls']
    parser.add_argument('--sections',nargs='+',choices=sections,default=sections)
    with sync_playwright() as pw:
        app = launch(pw)
        try:
            capture(app,parser.parse_args())
        finally:
            app.close()
