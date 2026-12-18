"""Capture real, deterministic Chromium frames of the single-file HNC preview.
Usage: python record.py /absolute/path/preview.html [/absolute/path/out.mp4] --wall lake.jpg
Requires playwright, /usr/bin/chromium and ffmpeg. Playwright's clock advances
at fixed intervals so CPU load on the render host cannot drop gesture samples.
This recording shows the UI, not native GPU frame times.
"""
import argparse
import base64
import datetime as dt
import json
import math
import os
from pathlib import Path
import subprocess
import time
from playwright.sync_api import sync_playwright

here = Path(__file__).parent.resolve()
parser = argparse.ArgumentParser()
parser.add_argument("preview", type=Path)
parser.add_argument("out", nargs='?', type=Path, default=here / "HNC-Interaction.mp4")
parser.add_argument("--wall", type=Path, required=True)
parser.add_argument("--fps", type=int, default=25)
parser.add_argument("--dpr", type=float, default=1)
parser.add_argument("--light", action="store_true", help="short trial with an abbreviated walkthrough")
parser.add_argument("--tint", type=int, default=27)
parser.add_argument("--dark", action="store_true")
args = parser.parse_args()
args.preview = args.preview.resolve()
args.out = args.out.resolve()
assert args.preview.is_file() and args.wall.is_file()
assert args.fps >= 4 and args.fps <= 60
args.out.parent.mkdir(parents=True, exist_ok=True)
frames = args.out.parent / (args.out.stem + '-frames')
frames.mkdir(exist_ok=True)
index = 0
trace = []
start = time.monotonic()

# Keep any native CSS/WAAPI transitions on the same review clock as
# requestAnimationFrame. No synthetic graphics, pointer overlay or tween frames.
step_css = """() => {
 const now=performance.now();
 const starts=window.__reviewStarts ||= new WeakMap();
 for (const a of document.getAnimations()) {
    // Scroll-driven apertures already run on the scroller's own clock.
    if (a.timeline && a.timeline !== document.timeline) continue;
    if (a.playState === 'idle' || a.playState === 'finished') continue;
    const end=a.effect.getComputedTiming().endTime;
    if (!starts.has(a)) {
      starts.set(a,now);
      a.pause();
    }
    const elapsed=(now-starts.get(a))*a.playbackRate;
    if (elapsed<end) a.currentTime=elapsed;
    else if (Number.isFinite(end)) a.finish();
 }
 return [now,S.page,Math.round(L.x),L.down,L.drag,Math.round(L.v),
         document.querySelector('.page.on').scrollTop,
         document.querySelectorAll('.page.on .dev.open').length,
         document.querySelector('#sheet').classList.contains('show')];
}"""

with sync_playwright() as playwright:
    b=playwright.chromium.launch(executable_path=os.getenv('CHROMIUM_PATH','/usr/bin/chromium'),
       args=['--no-sandbox','--disable-dev-shm-usage'])
    page=b.new_page(viewport={'width':390,'height':844},is_mobile=True,has_touch=True,
                    locale='zh-CN',color_scheme='dark' if args.dark else 'light',device_scale_factor=args.dpr)
    page.set_default_timeout(24000)
    errors=[]
    page.on('pageerror',lambda e:errors.append(e.stack))
    url='http://review.hnc.invalid/'
    page.route('**/*',lambda route: route.fulfill(path=args.preview,content_type='text/html; charset=utf-8')
        if route.request.url == url else route.abort())
    page.clock.install()
    def ready(expr):
        # Check via DevTools without adding unsafe-eval to the offline page.
        end = time.monotonic() + 25
        while time.monotonic() < end:
            if page.evaluate(expr):
                return
            page.wait_for_timeout(40)
        raise AssertionError((expr, errors))

    page.goto(url)
    ready("window.__HNC_MOCK_PREVIEW__ && window.S && S.booted && !L.raf")
    page.evaluate("HNCLab.probe('none')")
    page.locator('#wp-file').set_input_files(args.wall)
    ready("document.documentElement.dataset.wpReady === '1'")
    page.evaluate('([t,d])=>{setTheme(d?"dark":"light");setLgVariant("prism");setGlassTint(t);}',[args.tint,args.dark])
    ready('HNCOptics.info.path==="webgl" && !!document.querySelector(".net-overview[data-refract]")')
    page.wait_for_timeout(450)
    review_time=dt.datetime.fromtimestamp(page.evaluate("Date.now()")/1000,dt.timezone.utc)+dt.timedelta(seconds=4)
    page.clock.pause_at(review_time)
    cdp=page.context.new_cdp_session(page)
    cdp.send('Animation.enable')
    cdp.send('Animation.setPlaybackRate',{'playbackRate':0})
    page.clock.run_for(410)

    def frame():
        global index
        ms = round(1000*(index+1)/args.fps)-round(1000*index/args.fps)
        page.clock.run_for(ms)
        state = page.evaluate(step_css)
        data=cdp.send('Page.captureScreenshot',{'format':'jpeg','quality':97,'fromSurface':True,
          'clip':{'x':0,'y':0,'width':390,'height':844,'scale':args.dpr}})
        (frames / f'{index:04d}.jpg').write_bytes(base64.b64decode(data['data']))
        trace.append(state)
        if index % args.fps==0:
            print(f'{index}/{args.fps} | {time.monotonic()-start:.1f}s',state,flush=True)
        index += 1
        if errors: raise AssertionError(errors)

    def hold(duration):
        for _ in range(max(1,round(duration*args.fps))): frame()

    def ease(duration,change):
        n = max(2,round(duration*args.fps))
        for i in range(1,n+1):
            f = i/n
            change(f*f*(3-2*f))
            frame()

    def center(selector):
        r = page.locator(selector).first.bounding_box()
        assert r and 0 < r['y']+r['height']*.5 < 844, (selector,r)
        return r['x']+r['width']*.5,r['y']+r['height']*.5

    def tap(selector,linger=.12):
        x,y=center(selector)
        page.mouse.move(x,y)
        page.mouse.down()
        hold(linger)
        page.mouse.up()
        frame()

    def tab(name):
        return '#tabs [data-tab='+name+']'

    def drag(a,b,duration,turn=False):
        x,y=center(tab(a))
        dest,_=center(tab(b))
        page.mouse.move(x,y)
        page.mouse.down()
        hold(.20)
        far=dest+22 if turn else dest
        ease(duration,lambda f:page.mouse.move(x+(far-x)*f,y-7*math.sin(math.pi*f)))
        if turn: ease(.42,lambda f:page.mouse.move(far+(dest-far)*f,y))
        hold(.10)
        page.mouse.up()
        frame()
        assert page.evaluate('S.page')==b

    def scrollTo(top,duration):
        old = page.evaluate("document.querySelector('.page.on').scrollTop")
        ease(duration,lambda f:page.evaluate("y=>document.querySelector('.page.on').scrollTop=y", old+(top-old)*f))

    hold(.55)
    drag('devices','apps',.42)
    hold(.48)
    tap(tab('devices'),.08)
    hold(.60)
    tap('[data-qpill=blocked]',.09)
    hold(.46)
    tap('[data-qpill=all]',.09)
    hold(.48)
    assert page.evaluate("S.qpill==='all' && S.page==='devices'")
    if not args.light:
        # Show how the same material bends the background without any text.
        tap('#mode-pill', .08)
        tap('#visual-lab [data-group=optics]', .08)
        tap('#lab-inspect', .08)
        hold(.35)
        assert page.evaluate("HNCOptics.info.windows === 1")
        page.mouse.move(195, 304)
        page.mouse.down()
        ease(1.10, lambda f: page.mouse.move(195+82*math.sin(math.pi*f),304+213*f))
        ease(1.20, lambda f: page.mouse.move(195-99*math.sin(math.pi*f),517-275*f))
        page.mouse.up()
        hold(.30)
        tap('#study-shape')
        hold(.38)
        tap('#study-back', .08)
        tap('#lab-close', .08)
        hold(.42)
    scrollTo(154, .87)
    hold(.25)
    tap('.dev-h')
    hold(.65)
    assert page.evaluate("!!document.querySelector('.dev.open')")
    scrollTo(page.evaluate("Math.round(document.querySelector('.dev.open').getBoundingClientRect().top+document.querySelector('.page.on').scrollTop-96)"), .85)
    hold(.80)
    drag('devices','stats',1.32,True)
    hold(.9)
    if not args.light:
        tap(tab('apps'))
        hold(.9)
        drag('apps','vector',.68)
        hold(.94)
        tap(tab('settings'))
        hold(.82)
        tap('#p-settings [data-tool=look]')
        hold(1.05)
        x,y=center('#sheet .grab')
        page.mouse.move(x,y)
        page.mouse.down()
        ease(.48,lambda f:page.mouse.move(x,y+148*f))
        page.mouse.up()
        hold(.74)
        assert page.evaluate("!SM.open")
    tap(tab('devices'))
    hold(.67)
    tap('.dev.open .dev-h')
    hold(.45)
    scrollTo(0,.87)
    hold(.67)
    b.close()
    (frames/'trace.json').write_text(json.dumps(trace))
    print('frames',index,'elapsed',time.monotonic()-start)

subprocess.run(['ffmpeg','-hide_banner','-loglevel','error','-y','-framerate',str(args.fps),
    '-i',str(frames/'%04d.jpg'),'-frames:v',str(index),'-an','-vf','scale=trunc(iw/2)*2:trunc(ih/2)*2:in_range=pc:out_range=tv',
    '-vcodec','libx264','-threads','2','-preset','fast','-crf','15','-pix_fmt','yuv420p','-movflags','+faststart',str(args.out)],check=True)
print(args.out)
