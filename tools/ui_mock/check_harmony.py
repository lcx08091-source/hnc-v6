"""Cross-check night composition, label contrast and cached-pane rotation.

Run against the actual single-file review with both photos embedded.
python tools/ui_mock/check_harmony.py review.html output_directory
The sampled percentiles are diagnostic. They are not a WCAG certification.
"""
import argparse
from io import BytesIO
import json
from pathlib import Path

import numpy as np
from PIL import Image
from playwright.sync_api import sync_playwright

from check_matrix import launch, open_preview, wallpaper


def luminance(rgb):
    color = rgb / 255.
    return np.where(color <= .04045, color / 12.92, ((color+.055)/1.055)**2.4) @ [.2126,.7152,.0722]


def inspect_controls(page, visible_only=False):
    # Measure where the glyphs normally sit, after hiding just the ink. Sample
    # the composited pixels, so wallpaper, projection and masks are included.
    regions = page.evaluate("""visibleOnly=>{
      const selectors = {
        'search':'#q', 'days':'.device-query .dd-btn span,#roster-options span', 'batch':'.device-actions button',
        'online':'.quick-pills .qpill:not(.on)', 'selected':'.quick-pills .qpill.on',
        'brand':'.brand-title', 'carrier':'#sig-pill .sig-pill-txt',
        'menu':'#bell', 'title':'.device-heading h2,.roster-title h2', 'name':'#dev-list .dev-h .nm',
        'speed':'.net-readout b', 'caption':'#hero-spark-hud span',
        'state':'.net-head #fresh', 'dock':'#tabs .tab.on'
      };
      if (visibleOnly) selectors.inactive='.tabs .tab:not(.on)';
      if (visibleOnly && document.querySelector('.focus-roster')) {
        selectors.actions='#roster-more';
        selectors.finder='#device-finder';
      }
      const scale=devicePixelRatio, regions={};
      const sample=document.createElement('canvas').getContext('2d',{willReadFrequently:true});
      for(const [id,query] of Object.entries(selectors)) {
        const el=document.querySelector(query);
        if(!el || !el.offsetWidth || getComputedStyle(el).visibility==='hidden') {
          if(visibleOnly) continue;
          throw new Error('No '+id);
        }
        const rect=el.getBoundingClientRect();
        if (visibleOnly) {
          const mid = rect.top + rect.height / 2;
          if (mid < 0 || mid >= innerHeight || rect.right <= 0 || rect.left >= innerWidth) continue;
          const dock = document.querySelector('#tabs').getBoundingClientRect();
          if (id !== 'dock' && id !== 'inactive' && mid >= dock.top && mid <= dock.bottom &&
              rect.left < dock.right && rect.right > dock.left) continue;
        }
        const css=getComputedStyle(el,id==='search'?'::placeholder':null);
        // A color-mix result may be serialized as color(srgb ...) by
        // Chromium. Resolve via the compositor's colour conversion.
        sample.clearRect(0,0,1,1);
        sample.fillStyle=css.color;
        sample.fillRect(0,0,1,1);
        const color=Array.from(sample.getImageData(0,0,1,1).data);
        const opacity=Number(css.opacity)*color[3]/255;
        let w=rect.width;
        if(id==='search') w=Math.min(w,119);
        const dx=w*.116,dy=rect.height*.29;
        regions[id]={color:color.slice(0,3),opacity,box:[
          rect.left+dx,rect.top+dy,rect.left+w-dx,rect.bottom-dy
        ].map(px=>Math.round(px*scale))};
        el.setAttribute('data-audit-ink','');
      }
      return regions;
    }""", visible_only)
    # A resize can replace the chart caption spans before the compositor
    # captures the page. Keep the replacement glyphs out of the background.
    hide = page.add_style_tag(content="""
      [data-audit-ink],[data-audit-ink] *,[data-audit-ink]::placeholder,
      #hero-spark-hud span,#hero-spark-hud b,#fresh {
        -webkit-text-fill-color:transparent!important;text-shadow:none!important;
      }
      [data-audit-ink] svg, [data-audit-ink] .hbadge {visibility:hidden!important}
    """)
    try:
        pixels = np.asarray(Image.open(BytesIO(page.screenshot())).convert('RGB'), dtype=float)
    finally:
        hide.evaluate('s=>s.remove()')
        page.evaluate("""document.querySelectorAll('[data-audit-ink]').forEach(el=>el.removeAttribute('data-audit-ink'))""")
    result = {}
    for name, info in regions.items():
        x1, y1, x2, y2 = info['box']
        region = pixels[max(0,y1):y2, max(0,x1):x2]
        assert region.size, (name, info)
        a = info['opacity']
        ink = np.array(info['color'])*a + region*(1-a)
        bg, fg = luminance(region), luminance(ink)
        ratio = (np.maximum(fg,bg)+.05)/(np.minimum(fg,bg)+.05)
        result[name] = [round(float(v),2) for v in np.percentile(ratio,[10,50])]
    return result


def sample_walls(browser, preview, out, photos):
    """Exercise real crops in portrait and split view. Synthetic edges are diagnostic only."""
    out.mkdir(exist_ok=True, parents=True)
    page, errors = open_preview(browser, preview.read_text())
    cases, weakest = {}, {}
    probes = ['bands', 'grid', 'vivid']
    scenes = ['canopy', 'mountains']
    for photo in ['forest', 'night', 'clouds', 'portrait', 'fern', 'lake']:
        if (photos / (photo+'.jpg')).is_file():
            scenes.append(photo)
    for scene in scenes + probes:
        wallpaper(page, photos, scene)
        for width,height in [(390,844),(915,412),(320,720),(1024,768)]:
            page.set_viewport_size({'width':width,'height':height})
            page.wait_for_timeout(500)
            for mode in ('light','dark'):
                page.evaluate('m=>setTheme(m)',mode)
                page.wait_for_timeout(520)
                key = f'{scene}-{mode}-{width}'
                sample = cases[key] = inspect_controls(page, visible_only=True)
                assert 'dock' in sample and 'brand' in sample, key
                if scene in probes:
                    continue
                for control, (p10, median) in sample.items():
                    if control not in weakest or median < weakest[control]['median']:
                        weakest[control] = dict(case=key, median=median, p10=p10)
                if any(v[0]<3 for v in sample.values()):
                    page.screenshot(path=out/(key+'.jpg'), quality=94)
        print(scene, len(cases), flush=True)
    page.close()
    audit = dict(scenes=scenes, diagnostic=probes, percentiles=[10,50], weakest=weakest,
                 cases=cases, errors=errors)
    (out/'contrast.json').write_text(json.dumps(audit,indent=2,ensure_ascii=False)+'\n')
    print('Lowest photo medians', weakest, flush=True)
    assert not errors, errors
    # Personal photos can fall outside this range. Only enforce the two
    # embedded fixtures. Other crops remain useful as a diagnostic.
    check_embedded_contrast(cases)


def check_embedded_contrast(cases):
    for key, sample in cases.items():
        if not key.startswith(('canopy-', 'mountains-')):
            continue
        # Focus shows the chart caption only while inspecting a sample.
        for part in ('dock', 'speed', 'state', 'caption'):
            if part in sample:
                assert sample[part][1] >= 4.5, (key, part, sample[part])


def storage_free(browser, html):
    """No origin, blocked storage, no requests. Exercises content viewer fallback."""
    page = browser.new_page(viewport={'width':390, 'height':844}, is_mobile=True,
                            has_touch=True, offline=True, locale='zh-CN')
    failures = []
    page.on('request',lambda r: failures.append(r.url[:80]) if not r.url.startswith(('blob:','data:')) else None)
    page.on('pageerror',lambda e: failures.append(str(e)))
    page.set_default_timeout(12000)
    page.evaluate("""()=>{
      for(const key of ['localStorage','sessionStorage']) Object.defineProperty(window,key,
          {get(){throw new DOMException('Storage unavailable','SecurityError')}});
    }""")
    page.set_content(html)
    page.wait_for_selector('#dev-list .dev-h')
    page.evaluate('HNCMock.pause()')
    page.wait_for_timeout(750)
    assert page.evaluate("S.style==='liquid' && S.theme==='dark' && S.wpId==='canopy'")
    page.tap('#mode-pill')
    page.tap('#lab-alpha2')
    page.tap('#lab-invert')
    page.tap('#lab-close')
    page.wait_for_function("S.style==='alpha2' && S.wpBlur===8 && S.theme==='light' && !document.querySelector('#lg-scroll-edge')")
    page.tap('#mode-pill')
    page.tap('#lab-liquid')
    page.tap('#lab-close')
    page.wait_for_function("HNCOptics.info.path==='webgl' && S.wpBlur===0 && S.theme==='light'")
    for route in ['apps','vector','stats','settings','devices']:
        page.tap('#tab-'+route)
        page.wait_for_selector('#p-'+route+'.on')
        page.wait_for_timeout(510)
        assert page.locator('.page.on').inner_text().strip(), route
    assert not failures, failures
    page.close()


def run(browser, preview, out):
    out.mkdir(exist_ok=True,parents=True)
    html=preview.read_text()
    storage_free(browser,html)
    page,errors=open_preview(browser,html,scale=2)
    page.set_default_timeout(7000)
    page.wait_for_function("document.documentElement.dataset.wpReady && S.lgNightDim != null")
    page.wait_for_timeout(600)
    data={'scene':{}, 'contrast':{}}
    for wall in ['mountains','canopy']:
        page.evaluate('w=>HNCLab.probe(w)',wall)
        page.wait_for_function('w=>S.wpId===w',arg=wall)
        page.wait_for_timeout(740)
        for mode in ('light','dark'):
            page.evaluate('m=>setTheme(m)',mode)
            page.wait_for_timeout(740)
            key=wall+'-'+mode
            state=page.evaluate("""()=>{
               const dom=getComputedStyle(document.querySelector('#hnc-wallpaper .wp-scrim')).backgroundColor;
               const rgba=dom.match(/[0-9.]+/g).map(Number);
               return {css:rgba[3]??1,optic:HNCOptics.info.dim,base:S.wpDim/100,
                   auto:S.wpAutoNight,scope:document.documentElement.dataset.lgScope,
                   density:getComputedStyle(document.querySelector('html')).getPropertyValue('--lg-complexity'),
                   mask:getComputedStyle(document.querySelector('.pages')).maskImage};
            }""")
            assert state['scope']=='controls' and state['auto'],state
            assert state['mask']=='none', 'The route itself must never isolate backdrop filters'
            assert page.evaluate("document.querySelectorAll('#lg-scroll-edge:not([hidden])').length===1")
            assert abs(state['css']-state['optic'])<.003,state
            data['scene'][key]=state
            if mode=='light':
                assert abs(state['css']-state['base'])<.003,state
            else:
                assert state['css']>=state['base']-.003,state
            page.screenshot(path=out/(key+'.png'))
            data['contrast'][key]=inspect_controls(page)
            for section in ('speed','name','state','online','selected','days','search','batch','menu','carrier','brand','title','dock'):
                assert data['contrast'][key][section][1]>=4.5,(key,section,data['contrast'][key])
            print(key,state['css'],data['contrast'][key],flush=True)
    assert data['scene']['canopy-dark']['css']>data['scene']['mountains-dark']['css']+.04
    page.locator('#tab-settings').tap()
    page.wait_for_timeout(780)
    page.locator('[data-foldkey="scard-look"] .scard-h').first.tap()
    page.wait_for_timeout(650)
    switch=page.locator('#wp-panel [data-wp-night]').first
    for wanted in (False,True):
        switch.evaluate("b=>b.scrollIntoView({block:'center'})")
        page.wait_for_timeout(500)
        switch.tap()
        page.wait_for_timeout(600)
        actual=page.evaluate("""()=>[S.wpAutoNight,HNCOptics.info.dim,S.wpDim/100,
        document.querySelector('[data-wp-night]').getAttribute('aria-checked')]""")
        assert actual[0]==wanted and actual[3]==str(wanted).lower(),actual
        assert (actual[1]>actual[2]+.01)==wanted,actual
    page.screenshot(path=out/'night-switch.png')
    page.evaluate('setWpDim(0)')
    page.wait_for_timeout(280)
    assert page.evaluate('S.lgNightDim===0 && HNCOptics.info.dim===0')
    page.evaluate("setWpDim(12)")
    for w,h in [(1024,768),(390,844),(915,412),(320,720)]:
        page.set_viewport_size({'width':w,'height':h})
        page.wait_for_timeout(400)
        page.evaluate("go('devices')")
        page.wait_for_timeout(700)
        assert page.evaluate("!!document.querySelector('#p-devices .dev-split #dev-side')===wide()"),w
        assert page.evaluate("""()=>{const p=document.querySelector('.page.on');return p.scrollWidth<=p.clientWidth+1}"""),w
        page.screenshot(path=out/(str(w)+'-devices.png'))
        page.evaluate("go('settings')")
        page.wait_for_timeout(680)
        assert page.evaluate("!!document.querySelector('.set-lv-sec>.cols')===wide()"),w
    page.close()
    assert not errors, errors
    (out/'harmony.json').write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n')


if __name__ == '__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('preview',type=Path)
    cli.add_argument('out',type=Path)
    cli.add_argument('--sample-walls',type=Path,metavar='PHOTO_DIR',
                     help='Also sample visible controls across phone, tablet and landscape crops')
    cli.add_argument('--walls-only',action='store_true',
                     help='Sample either shipped layout without the standard navigation assertions')
    args=cli.parse_args()
    if args.walls_only and not args.sample_walls:
        cli.error('--walls-only requires --sample-walls')
    with sync_playwright() as engine:
        browser=launch(engine)
        try:
            if not args.walls_only:
                run(browser,args.preview,args.out)
            if args.sample_walls:
                sample_walls(browser,args.preview,args.out/'walls',args.sample_walls)
        finally:
            browser.close()
