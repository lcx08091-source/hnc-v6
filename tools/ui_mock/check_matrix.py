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


def launch(p, *, no_webgl=False):
    flags=['--disable-dev-shm-usage']
    if no_webgl:
        flags.append('--disable-webgl')
    return p.chromium.launch(executable_path=shutil.which('chromium'), args=flags)


def open_preview(browser, html, scale=1, width=390, height=844, freeze_time=None, *, controlled_clock=False):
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
    # Only the interrupted-edit regression needs to step individual RAFs.
    # Matched screenshots freeze Date alone and use real animation timelines.
    if controlled_clock:
        if freeze_time is not None:
            raise ValueError('use either a fixed Date or a controllable clock')
        page.clock.install()
    elif freeze_time is not None:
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
          const chart=route.querySelector('#spark');
          if (chart && chart.firstElementChild && chart.clientWidth>=60 &&
              (chart.viewBox.baseVal.width!==chart.clientWidth ||
              Math.abs(chart.viewBox.baseVal.height/chart.clientHeight-1)>.01)) failures.push('distorted spark');
          const backdrop=getComputedStyle(document.querySelector('.tabbar-bg')).backdropFilter;
          if (!backdrop.includes('blur') || backdrop.includes('url(')) failures.push('nav backdrop');
          const fusion=document.documentElement.dataset.layout==='fusion';
          const focus=fusion || document.documentElement.dataset.layout==='focus';
          const full=document.documentElement.dataset.lgScope==='full';
          const home=route.id==='p-devices' && route.scrollTop===0;
          if (focus && home) {
            const search=rect('#device-finder'), roster=rect('.focus-roster');
            if (search.width<44 || search.left<bar.right-1 || search.right>innerWidth+1) failures.push('search');
            if (!route.querySelector(fusion ? '.net-overview' : '.focus-monitor') || !route.querySelector('#roster-more')) failures.push('missing tools');
            if (fusion && Hyalite.supported() && !route.querySelector('.net-overview[data-refract]')) failures.push('monitor surface');
            const visible=roster.top<innerHeight && roster.bottom>route.getBoundingClientRect().top;
            if (Hyalite.supported() && (!!route.querySelector('.focus-roster[data-refract]')!==(full&&visible) ||
                route.querySelector('.focus-roster [data-refract]'))) failures.push('roster surface');
          }
          if (Hyalite.supported() && (HNCOptics.info.path!=='webgl' ||
              (home && !focus && (
                !route.querySelector('.search[data-refract]') ||
                !!route.querySelector('.net-overview[data-refract]')!==full)) ||
              !document.querySelector('[data-refract]') || !document.getElementById('hnc-optics') ||
              document.getElementById('hnc-optics').hidden)) failures.push('optical surface');
        }
        return failures;
    }''', expected)


def wait_for_device_layout(page):
    """A resize mounts the desktop inspector, then runs its entrance animation.

    Let the actual transition finish. The network graphs and the scanning status
    indicators may animate indefinitely, so don't wait for a globally idle page.
    """
    page.wait_for_function("""() => {
        const side = document.querySelector('#dev-side');
        if (!wide()) return !side;
        const pane = side?.firstElementChild;
        return !!pane && Number(getComputedStyle(pane).opacity) === 1 &&
            !pane.getAnimations().some(a => a.animationName === 'swap' &&
                (a.pending || a.playState === 'running'));
    }""")


def run(args):
    folder=args.output
    folder.mkdir(exist_ok=True,parents=True)
    html=args.preview.read_text()
    with sync_playwright() as p:
        browser=launch(p)
        for skin in args.skins:
            page,errors=open_preview(browser,html,freeze_time=args.freeze_time)
            page.evaluate("s=>{setStyle(s);}",skin)
            page.wait_for_timeout(500)
            for scene in args.scenes:
                wallpaper(page,args.images,scene)
                for mode in ['light','dark']:
                    page.evaluate('m=>setTheme(m)',mode)
                    for w,h in SIZES:
                        page.set_viewport_size({'width':w,'height':h})
                        page.wait_for_timeout(440 if skin=='liquid' else 280)
                        wait_for_device_layout(page)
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
    parser.add_argument('--freeze-time',type=int,help='Set the same Unix time for comparisons. Animation clocks remain live.')
    parser.add_argument('--scenes',nargs='+',default=SCENES,choices=SCENES+['grid']+PACKAGED)
    run(parser.parse_args())
