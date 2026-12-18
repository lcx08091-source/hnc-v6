"""Exercise the real floating rail with touch input in either offline layout.

python tools/ui_mock/check_lift.py Preview.html out --sizes 390x844@3.2 320x720@2
Run again with --no-webgl to exercise Chromium's independent SVG path.
Only the separate diagnostic probes alter the content under the lens.
"""
import argparse
from io import BytesIO
import json
from pathlib import Path
import shutil

import numpy as np
from PIL import Image
from playwright.sync_api import sync_playwright

from check_matrix import open_preview
from check_optics import frames, touch, wait


GEOMETRY = """() => {
  function box(el) {
    const b=el.getBoundingClientRect();
    return {x:b.x+b.width/2,y:b.y+b.height/2,w:b.width,h:b.height};
  }
  const live=[...tabsEl.children],mirror=[...lensIn.children];
  return {
    page:S.page, target:L.index, active:live.filter(t=>t.ariaSelected==='true').map(t=>t.dataset.tab),
    rail:box(bar), thumb:box(lens), slots:live.map(box), inside:mirror.map(box),
    projected:bar.classList.contains('projecting'), crossing:lens.classList.contains('crossing'),
    cut:getComputedStyle(tabsEl).maskImage!=='none',
    bend:lens.hasAttribute('data-bend'),
    aperture:!!bar.querySelector('[data-aperture]'),
    filtered:getComputedStyle(lensIn.parentElement).filter.includes('dock-image'),
    hits:live.every(t=>{const c=box(t);return t.contains(document.elementFromPoint(c.x,c.y))}),
    zoom:HNCMotion.get().zoom
  };
}"""


def settled(page, route):
    wait(page, f"""S.page==='{route}' && !L.down && !L.raf && !gliding.length &&
        !bar.getAnimations().some(a=>a.playState==='running')""")
    frames(page)
    state = page.evaluate(GEOMETRY)
    assert state['hits'] and state['active'] == [route], state
    for key in ['projected', 'crossing', 'cut', 'bend', 'aperture', 'filtered']:
        assert not state[key], state
    slot = state['slots'][state['target']]
    assert all(abs(state['thumb'][k]-slot[k]) < .2 for k in ('x','y','w','h')), state
    return state


def move(page, cdp, x, y):
    touch(cdp, 'Move', x, y)
    # CDP can acknowledge a move before Blink has dispatched pointermove.
    wait(page, f"L.drag && Math.abs(L.lastX-{x})<.2 && !L.raf")


def screenshot_region(page, box, path=None):
    # CDP clip on a 7 px-wide rectangle can cull the rest of the backdrop
    # layer, even when the corresponding full screenshot is correct.
    # Capture the compositor's complete frame and crop physical pixels.
    frames(page)
    image = Image.open(BytesIO(page.screenshot())).convert('RGB')
    scale = image.width/page.viewport_size['width']
    x, y = box['x'], box['y']
    region = image.crop(tuple(round(v*scale) for v in (
        x, y, x+box['width'], y+box['height'])))
    if path:
        region.save(path)
    return np.asarray(region,dtype=float)


def monochrome(page, directory):
    """Isolate the moving ink, measuring real RGB split against zero dispersion."""
    diagnostic = page.add_style_tag(content="""
      #tabbar {--nav-ink:#111;--ink-brand:#111;--nav-selected:var(--ink-brand);--nav-tone:255 255 255}
      [data-theme=dark] #tabbar {--nav-ink:#eee;--ink-brand:#eee;--nav-tone:0 0 0}
      #tabbar .lens::after {background:rgb(var(--nav-tone));box-shadow:none}
      #tabbar .dot {visibility:hidden}
    """)
    values = page.evaluate("HNCLab.snapshot().values")
    night = page.evaluate("document.documentElement.dataset.theme==='dark'")
    rect = page.locator('#lens').bounding_box()

    def pixels(name):
        return screenshot_region(page,rect,directory/('probe-'+name+'.png'))

    try:
        prism = pixels('prism')
        page.evaluate("HNCOptics.tune({dispersion:0})")
        mono = pixels('mono')
        # The projected mask should keep the regular outside strokes,
        # the center of the two symbols and the UI behind the rail separate.
        h,w = prism.shape[:2]
        y,x = np.mgrid[-1:1:complex(h), -1:1:complex(w)]
        r = min(w,h)/w
        radius = np.hypot(np.maximum(0,abs(x)-1+r)/r, y)
        inside = radius < .94
        center = radius < .48
        level = np.mean(mono,axis=2)
        ink = inside & ((level > 135) if night else (level < 120))
        split = np.ptp(prism, axis=2) > 12
        unshifted = np.ptp(mono, axis=2) > 12
        stats = {
            'left':int((ink & (x < 0)).sum()), 'right':int((ink & (x > 0)).sum()),
            'prism':int((split & inside).sum()), 'zero':int((unshifted & inside).sum()),
            'center':int((split & center).sum())
        }
        assert min(stats['left'],stats['right']) > 5, stats
        assert stats['prism'] > stats['zero'] + 5 and stats['center'] < 3, stats
        page.evaluate('values=>HNCOptics.tune(values)',values)
        for variant in ['pure','dew']:
            page.evaluate('v=>setLgVariant(v)',variant)
            assert page.locator('#dock-image feDisplacementMap').count() == 1
            sample = pixels(variant)
            # These profiles keep the arc but don't split the mirror.
            stats[variant] = int(((np.ptp(sample,axis=2)>12) & inside).sum())
            assert stats[variant] <= stats['zero'] + 2, stats
            assert abs(np.mean(sample[inside]) - np.mean(mono[inside])) < 40
        return stats
    finally:
        diagnostic.evaluate('s=>s.remove()')
        page.evaluate("setLgVariant('prism')")
        page.evaluate('values=>HNCOptics.tune(values)',values)


def check_crossing(page):
    """Cross three centers and double back without recycling the image filter.

    Sample the production paint function at known positions/velocities inside
    one held touch. Real CDP move events may skip the center entirely.
    """
    filtered = page.evaluate("""() => {
        const {x, v, layout: g} = L;
        const steps = [[.5,4],[1,5],[1.5,5],[2,5],[2.5,4],[3,3],
                       [3.3,0],[3,-3],[2.5,-4],[2,-4],[1.5,-3],
                       [1.095,-.4],[1.03,0],[1.095,0],[1.25,1],[1,0]];
        try {
            return steps.map(([position,speed]) => {
                L.x = g.padL + position * g.w;
                L.v = speed * g.w;
                paintLens();
                return getComputedStyle(lensIn.parentElement).filter.includes('dock-image');
            });
        } finally {
            L.x = x; L.v = v; paintLens();
        }
    }""")
    assert filtered == [True]*12 + [False, False, True, False], filtered


def stress(page, cdp):
    """New touches while an earlier release and the search morph are in flight."""
    for route in ('apps','devices','vector','apps','devices','apps','devices'):
        r = page.locator('#tab-'+route).bounding_box()
        touch(cdp,'Start',r['x']+r['width']/2,r['y']+r['height']/2)
        touch(cdp,'End')
        wait(page,f"!L.down && S.page==='{route}'")
    start = settled(page,'devices')
    first = start['slots'][0]
    touch(cdp,'Start',first['x'],first['y'])
    wait(page,"L.down && L.contact>.99 && !L.raf")
    check_crossing(page)
    for zoom in (1,1.25,1.08,1.21,1.12):
        page.evaluate('z=>HNCMotion.set({zoom:z})',zoom)
        frames(page)
        state = page.evaluate(GEOMETRY)
        ghost = state['inside'][0]
        assert state['page']=='devices' and state['projected'] and not state['filtered']
        assert abs(ghost['w']/first['w']-zoom)<.01 and abs(ghost['h']/first['h']-zoom)<.01
    page.evaluate("HNCMotion.reset()")
    touch(cdp,'Cancel')
    settled(page,'devices')
    assert page.locator('#dock-image').count()==page.locator('#dock-bend').count()==1


def check_transparency_change(page, cdp):
    """Turn on system contrast protection mid-gesture in either palette."""
    slots = page.evaluate(GEOMETRY)['slots']
    touch(cdp, 'Start', slots[0]['x'], slots[0]['y'])
    move(page, cdp, (slots[0]['x'] + slots[1]['x']) / 2, slots[0]['y'])
    assert page.evaluate(GEOMETRY)['filtered']
    feature = 'prefers-reduced-transparency'
    cdp.send('Emulation.setEmulatedMedia', {'features':[{'name':feature,'value':'reduce'}]})
    try:
        wait(page, "matchMedia('(prefers-reduced-transparency: reduce)').matches && !document.querySelector('#dock-image')")
        frames(page)
        state = page.evaluate(GEOMETRY)
        assert not any(state[k] for k in ('bend', 'aperture', 'filtered')), state
        layers = page.evaluate("""() => {
            const finder = document.querySelector('#device-finder');
            const rail = bar.querySelector('.tabbar-bg');
            const styles = [getComputedStyle(rail), getComputedStyle(bar, '::before')];
            if (finder.offsetWidth) styles.push(getComputedStyle(finder, '::before'));
            return styles.map(style => style.backdropFilter);
        }""")
        assert all(value == 'none' for value in layers), layers
    finally:
        touch(cdp, 'Cancel')
        cdp.send('Emulation.setEmulatedMedia', {'features':[]})
    settled(page, 'devices')
    wait(page, "document.querySelector('#dock-image feImage')")


def check_finder(page, cdp, directory):
    """The separate search control must sample beyond its visible rim."""
    finder = page.locator('#device-finder')
    box = finder.bounding_box()
    radius = box['width']/2
    cx,cy = box['x']+radius, box['y']+radius
    assert box['width']==box['height']==page.locator('#tabbar').bounding_box()['height']
    clip = dict(x=box['x']-8,y=box['y']-8,width=box['width']+16,height=box['height']+16)

    def pixels(name):
        return screenshot_region(page,clip,directory/('search-'+name+'.png'))

    touch(cdp,'Start',cx,cy)
    wait(page,"document.querySelector('#device-finder')._hncContact?.spring?.x>.98")
    assert finder.evaluate("""el => el.dataset.pressure==='cap' &&
        parseFloat(getComputedStyle(el,'::before').top)<0 &&
        getComputedStyle(el,'::after').backdropFilter.includes('hnc-fluid-knob') &&
        getComputedStyle(el,'::before').backdropFilter===getComputedStyle(bar.querySelector('.tabbar-bg')).backdropFilter""")
    touch(cdp,'Move',cx+6,cy-3)
    pixels('hold')
    assert finder.bounding_box()==box
    touch(cdp,'Cancel')
    wait(page,"!document.querySelector('#device-finder')._hncContact")
    # Shift a neutral grating by half a cycle. The uncovered background
    # reverses contrast, but a correctly overscanned blur stays stable.
    stripe = page.evaluate_handle("""() => {
      const target=document.createElement('div');
      target.style.cssText='position:fixed;inset:0;pointer-events:none;z-index:59;'+
        'background:repeating-linear-gradient(90deg,#000 0 3px,white 3px 6px)';
      return document.body.appendChild(target);
    }""")
    try:
        def seam_energy():
            rail = page.locator('#tabbar').bounding_box()
            left = rail['x']+rail['width']
            assert 5 < box['x']-left < 12
            view = dict(x=left+1, y=cy-9, width=box['x']-left-2, height=18)
            return screenshot_region(page,view)

        a = pixels('phase1')
        seam = seam_energy()
        stripe.evaluate("el=>el.style.backgroundPositionX='3px'")
        b = pixels('phase2')
        seam_delta = float(np.percentile(np.abs(seam-seam_energy()).mean(axis=2),90))
        h,w = a.shape[:2]
        yy,xx = np.indices((h,w))
        d = np.hypot((yy+.5)/h-.5,(xx+.5)/w-.5)*clip['width']/radius
        change = abs(a-b).mean(axis=2)
        edge = float(np.percentile(change[(d>.85)&(d<.95)],90))
        outside = float(np.median(change[(d>1.06)&(d<1.2)]))
        # Chromium's software rasterizer can retain a low-amplitude
        # grating at integer DPR. Require at least 14× attenuation.
        assert outside>150 and edge*14<outside, (edge,outside)
        assert seam_delta*6 < outside, (seam_delta,outside)
    finally:
        stripe.evaluate('el=>el.remove()')

    finder.tap()
    wait(page,"""document.activeElement.id==='q' &&
        getComputedStyle(bar).visibility==='hidden' &&
        getComputedStyle(document.querySelector('#device-finder')).visibility==='hidden'""")
    page.tap('[data-focus-command=cancel-search]')
    wait(page,"document.querySelector('#roster-search').hidden && document.activeElement.id==='device-finder'")
    assert finder.is_visible() and finder.get_attribute('aria-expanded')=='false'
    page.evaluate("document.querySelector('#p-devices').scrollTo({top:0,behavior:'instant'})")
    settled(page,'devices')
    return dict(edgeP90=edge,seamP90=seam_delta,outsideMedian=outside)


def run(browser, html, folder, size, mode, no_gl, extra):
    viewport, density = size.split('@')
    w,h = map(int,viewport.split('x'))
    directory = folder / (size+'-'+mode)
    directory.mkdir(parents=True,exist_ok=True)
    page, errors = open_preview(browser, html, float(density), w,h,1797560279.456)
    cdp = page.context.new_cdp_session(page)
    page.evaluate("m=>{setStyle('liquid');setTheme(m);setLgVariant('prism')}",mode)
    wait(page, "document.querySelector('#dock-image feImage') && HNCOptics.info.path!=='off'")
    page.wait_for_timeout(520)
    layout, path = page.evaluate("[document.documentElement.dataset.layout,HNCOptics.info.path]")
    if no_gl:
        assert path == 'native', path
    records = {}

    def record(name):
        frames(page)
        state = page.evaluate(GEOMETRY)
        assert state['hits'], state
        records[name] = state
        screenshot_region(page,dict(x=0,y=h-90,width=w,height=90),directory/(name+'.png'))
        return state

    start = settled(page,'devices')
    slot = start['slots'][0]
    x,y,step = slot['x'],slot['y'],slot['w']
    record('rest')
    page.evaluate("""window.testMaps=[...document.querySelectorAll('#dock-bend feImage,#dock-image feImage')]
        .map(n=>[n,n.getAttribute('href')])""")
    touch(cdp,'Start',x,y)
    wait(page,"L.down && !L.drag && !L.raf && L.contact>.99")
    raised = record('lift')
    assert raised['thumb']['w'] > step * 1.1 and raised['thumb']['h'] > raised['rail']['h'], raised
    assert raised['bend'] and not raised['filtered'], raised
    for name,offset,dy in [('between',.5,0),('across',2.5,10),('reverse',1.5,-9)]:
        move(page,cdp,x+offset*step,y+dy)
        state = record(name)
        assert state['page']=='devices' and state['active']==['devices'],state
        assert all(state[k] for k in ('projected','cut','crossing','bend','filtered','aperture')),state
        assert abs(state['thumb']['x']-x-offset*step)<.2,state
        for old,real,ghost in zip(start['slots'],state['slots'],state['inside']):
            assert abs(real['x']-old['x'])<.1 and abs(ghost['x']-real['x'])<.12,state
            assert abs(real['y']-old['y'])<.1 and abs(ghost['y']-real['y'])<.12,state
            assert abs(ghost['w']/real['w']-state['zoom'])<.01,state
    assert page.evaluate("testMaps.length===2 && testMaps.every(([n,url])=>n.isConnected&&n.getAttribute('href')===url)")
    probe = monochrome(page,directory) if extra else None
    move(page,cdp,x+4*step,y)
    terminal = record('last')
    assert not terminal['filtered'], terminal
    edge = page.locator('#device-finder').bounding_box()['x'] if layout in ('focus','fusion') else page.viewport_size['width']
    tip = terminal['thumb']
    assert tip['x'] + tip['w']*.5 < edge and abs(tip['x']-x-4*step)<step*.19, terminal
    touch(cdp,'Cancel')
    settled(page,'devices')
    # Reverse twice near the stops without committing intermediate pages.
    touch(cdp,'Start',x,y)
    for i in (2,4,1,0,2,4):
        touch(cdp,'Move',x+i*step,y)
    wait(page,"L.drag && L.index===4 && S.page==='devices'")
    touch(cdp,'End')
    selected = settled(page,'settings')
    record('commit')
    if layout in ('focus','fusion'):
        assert selected['rail']['w'] > start['rail']['w'] + 40
        assert page.locator('#device-finder').is_disabled()
    # Catch the rail on its way back. Read the actual button halfway
    # through the search transition instead of assuming its old x.
    page.evaluate("HNCMotion.set({speed:.5})")
    page.tap('#tab-devices')
    wait(page,"S.page==='devices'")
    p = page.evaluate(GEOMETRY)['slots'][1]
    touch(cdp,'Start',p['x'],p['y'])
    wait(page,"L.down && L.index===1 && L.contact>.95")
    touch(cdp,'Cancel')
    page.evaluate("HNCMotion.reset()")
    settled(page,'devices')
    finder = check_finder(page,cdp,directory) if layout in ('focus','fusion') and extra else None
    if extra:
        stress(page,cdp)
        check_transparency_change(page,cdp)
        # Lite disables all optical renderers. The moving mask should
        # still expose both filled symbols and the five keyboard targets.
        page.evaluate("HNCOptics.mode('lite')")
        touch(cdp,'Start',x,y)
        move(page,cdp,x+step*.5,y)
        simple = record('lite')
        assert simple['projected'] and simple['cut'] and not simple['bend'] and not simple['filtered']
        touch(cdp,'Cancel')
        settled(page,'devices')
        page.evaluate("HNCOptics.mode('auto')")
        wait(page,"document.querySelector('#dock-image feImage')")
        page.emulate_media(reduced_motion='reduce')
        wait(page,"!motionOn()")
        touch(cdp,'Start',x,y)
        move(page,cdp,x+step,y)
        still = page.evaluate(GEOMETRY)
        assert not still['projected'] and not still['bend'] and still['active']==['devices']
        touch(cdp,'End')
        settled(page,'apps')
        page.locator('#tab-apps').press('End')
        settled(page,'settings')
        page.locator('#tab-settings').press('Home')
        settled(page,'devices')
        assert page.evaluate("document.activeElement.id==='tab-devices'")
    assert not errors,errors
    page.context.close()
    print('PASS',layout,size,mode,path,probe or '',flush=True)
    return dict(layout=layout,size=size,mode=mode,path=path,probe=probe,finder=finder,geometry=records)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('preview',type=Path)
    parser.add_argument('out',type=Path)
    parser.add_argument('--sizes',nargs='+',default=['390x844@3.2','320x720@2'])
    parser.add_argument('--modes',nargs='+',default=['light','dark'],choices=['light','dark'])
    parser.add_argument('--no-webgl',action='store_true')
    args = parser.parse_args()
    source = args.preview.read_text()
    with sync_playwright() as pw:
        flags = ['--disable-dev-shm-usage'] + (['--disable-webgl'] if args.no_webgl else [])
        b = pw.chromium.launch(executable_path=shutil.which('chromium'),args=flags)
        try:
            checks = [run(b,source,args.out,size,m,args.no_webgl,i==0)
                      for i,size in enumerate(args.sizes) for m in args.modes]
            (args.out / 'lift.json').write_text(json.dumps(checks,indent=2))
        finally:
            b.close()
