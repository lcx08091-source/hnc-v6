"""Capture the offline preview in Chromium. No HTTP listener, no outbound requests.
python check_matrix.py preview.html /path/to/local/photos output_directory
The five reference photos are ordinary user wallpapers. See the review guide.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
from playwright.sync_api import sync_playwright

SIZES = [(320,720),(360,800),(390,844),(412,915),(430,932),(1024,768),(915,412)]
SKINS = ['liquid','frosted','default','cyber','alpha2']
SCENES = ['none','flat','bands','vivid','clouds','forest','night','portrait','fern']
PACKAGED = ['canopy','mountains']
ROUTES = ['devices','apps','vector','stats','settings']


def launch(p):
    return p.chromium.launch(executable_path=shutil.which('chromium'), args=['--disable-dev-shm-usage'])


def open_preview(browser, html, scale=1, width=390, height=844, freeze_time=None):
    page = browser.new_page(viewport={'width':width,'height':height},device_scale_factor=scale,
                            is_mobile=True,has_touch=True,locale='zh-CN',offline=True)
    failures = []
    page.on('pageerror',lambda e: failures.append(str(e)))
    def local(request):
        if request.request.url=='https://review.invalid/':
            request.fulfill(content_type='text/html; charset=utf-8',body=html)
        else:
            failures.append(request.request.url[:120])
            request.abort()
    page.route('**/*',local)
    page.set_default_timeout(40000)
    # Freeze Date only for matched comparisons. Keep real RAF / animation
    # timelines and all production timeouts running at the normal speed.
    if freeze_time is not None:
        page.clock.set_fixed_time(datetime.fromtimestamp(freeze_time,timezone.utc))
    page.goto('https://review.invalid/')
    page.wait_for_selector('#dev-list .dev-h')
    page.evaluate("() => {HNCMock.pause();document.documentElement.style.setProperty('--scene-play','paused')}")
    return page, failures


def wallpaper(page,folder,scene):
    if scene in ['none','flat','grid','bands','vivid']:
        page.evaluate('s=>HNCLab.probe(s)',scene)
    else:
        page.evaluate("HNCLab.probe('none')")
        if scene in PACKAGED:
            if not page.evaluate("id=>(window.__HNC_USER_WALLPAPERS||[]).some(item=>item.id===id)", scene):
                raise ValueError(f'No built-in wallpaper {scene} in this file')
            page.evaluate("id=>HNCLab.probe(id)",scene)
        else:
            page.locator('#wp-file').set_input_files(folder/(scene+'.jpg'))
        page.locator('html[data-wp-ready="1"]').wait_for(state='attached')
        page.wait_for_timeout(450)
    page.evaluate("document.getElementById('toast').classList.remove('show')")


def check(page, expected=None):
    return page.evaluate('''expected=>{
        const route=document.querySelector('.page.on');
        const rect=q=>document.querySelector(q).getBoundingClientRect();
        const header=rect('.header'), bar=rect('#tabbar');
        const failures=[];
        if (expected && motionTheme() !== expected) failures.push('unexpected theme: ' + motionTheme());
        if (expected==='alpha2' && (S.style!=='alpha2' || document.documentElement.dataset.style!=='alpha2' ||
            document.documentElement.hasAttribute('data-glass') || document.querySelector('[data-refract]'))) {
          failures.push('alpha2 material');
        }
        if (header.right>innerWidth+1 || rect('#theme-btn').right>innerWidth+1) failures.push('header');
        if (bar.right>innerWidth+1 || bar.left< -1 || bar.bottom>innerHeight+1 || bar.top<0) failures.push('nav');
        if (route.scrollWidth>route.clientWidth+1) failures.push('horizontal: '+(route.scrollWidth-route.clientWidth));
        if (!route.innerText.trim()) failures.push('empty');
        if (document.documentElement.dataset.glass==='liquid') {
          const backdrop=getComputedStyle(document.querySelector('.tabbar-bg')).backdropFilter;
          if (!backdrop.includes('blur') || backdrop.includes('url(')) failures.push('nav backdrop');
          if (Hyalite.supported() && (HNCOptics.info.path!=='webgl' ||
              (route.id==='p-devices' && route.scrollTop===0 && (
                !route.querySelector('.search[data-refract]') ||
                !!route.querySelector('.net-overview[data-refract]')===(document.documentElement.dataset.lgScope==='controls'))) ||
              !document.querySelector('[data-refract]') || !document.getElementById('hnc-optics') ||
              document.getElementById('hnc-optics').hidden)) failures.push('optical surface');
        }
        return failures;
    }''', expected)


def run(args):
    folder=args.output
    folder.mkdir(exist_ok=True,parents=True)
    html=args.preview.read_text()
    with sync_playwright() as p:
        browser=launch(p)
        for skin in args.skins:
            page,errors=open_preview(browser,html)
            page.evaluate("s=>{setStyle(s);}",skin)
            page.wait_for_timeout(500)
            for scene in args.scenes:
                wallpaper(page,args.images,scene)
                for mode in ['light','dark']:
                    page.evaluate('m=>setTheme(m)',mode)
                    for w,h in SIZES:
                        page.set_viewport_size({'width':w,'height':h})
                        page.wait_for_timeout(440 if skin=='liquid' else 280)
                        name=f'{skin}-{scene}-{mode}-{w}'
                        page.screenshot(path=folder/(name+'.jpg'),quality=91)
                        flags=check(page,skin)
                        print(name,flags,flush=True)
                        if flags: errors.append([name,flags])
            (folder/(skin+'.json')).write_text(json.dumps({'version':browser.version,'failures':errors},ensure_ascii=False,indent=2))
            page.close()
        browser.close()
    for skin in args.skins:
        if json.loads((folder/(skin+'.json')).read_text())['failures']:
            raise SystemExit('Review '+skin+'.json')


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for field in ['preview','images','output']:
        parser.add_argument(field,type=Path)
    parser.add_argument('--skins',nargs='+',default=SKINS,choices=SKINS)
    parser.add_argument('--scenes',nargs='+',default=SCENES,choices=SCENES+['grid']+PACKAGED)
    run(parser.parse_args())
