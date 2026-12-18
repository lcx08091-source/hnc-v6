"""Capture real, deterministic Chromium frames of the single-file HNC preview.
Usage: python record.py /absolute/path/preview.html [/absolute/path/out.mp4] --wall lake.jpg
Day/night and Alpha 2: python record.py preview.html output.mp4 --harmony --fps 30 --dpr 2
Clear / Focus: python record.py offline.html clip.mp4 --review
Paired navigation: python record.py offline.html rail.mp4 --rail-only --fps 60 --dpr 3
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
parser.add_argument("--wall", type=Path)
parser.add_argument("--harmony", action="store_true",
                    help="record the layered walkthrough and Alpha 2 from an offline review with embedded wallpaper")
parser.add_argument("--review", action="store_true",
                    help="capture the current layout with touch gestures and export the chapter positions")
parser.add_argument("--rail-only", action="store_true",
                    help="record just the first review gesture, for compare_motion.py")
parser.add_argument("--fps", type=int, help="defaults to 30 with --harmony, otherwise 25")
parser.add_argument("--dpr", type=float, help="defaults to 2 with --harmony, otherwise 1")
parser.add_argument("--light", action="store_true", help="short trial with an abbreviated walkthrough")
parser.add_argument("--tint", type=int, default=27)
parser.add_argument("--dark", action="store_true")
args = parser.parse_args()
if args.rail_only:
    args.review = True
if args.review:
    args.harmony = True
if args.fps is None:
    args.fps = 30 if args.harmony else 25
if args.dpr is None:
    args.dpr = 2 if args.harmony else 1
args.preview = args.preview.resolve()
args.out = args.out.resolve()
if not args.harmony and not (args.wall and args.wall.is_file()):
    parser.error("provide --wall or use --harmony with a review build containing wallpaper")
if not args.preview.is_file():
    parser.error("preview file does not exist")
if not 4 <= args.fps <= 60 or not math.isfinite(args.dpr) or args.dpr <= 0:
    parser.error("expected 4–60 fps and a positive DPR")
args.out.parent.mkdir(parents=True, exist_ok=True)
frames = args.out.parent / (args.out.stem + '-frames')
frames.mkdir(exist_ok=True)
index = 0
trace = []
chapters = []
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
                    locale='zh-CN',offline=args.harmony,timezone_id='Asia/Shanghai' if args.harmony else None,
                    color_scheme='dark' if args.dark or args.harmony else 'light',device_scale_factor=args.dpr)
    page.set_default_timeout(24000)
    errors=[]
    page.on('pageerror',lambda e:errors.append(e.stack))
    url='http://review.hnc.invalid/'
    page.route('**/*',lambda route: route.fulfill(path=args.preview,content_type='text/html; charset=utf-8')
        if route.request.url == url else route.abort())
    if args.harmony:
        # Freeze the app clock before navigation. A slower wallpaper decode
        # or shader compilation must not pick a different traffic sample.
        origin = dt.datetime(2026, 12, 18, 4, 32, 17, tzinfo=dt.timezone.utc)
        page.clock.install(time=origin)
        page.clock.pause_at(origin + dt.timedelta(seconds=2))
    else:
        page.clock.install()
    def ready(expr):
        # Check via DevTools without adding unsafe-eval to the offline page.
        end = time.monotonic() + 25
        while time.monotonic() < end:
            if page.evaluate(expr):
                return
            if args.harmony:
                page.clock.run_for(40)
            page.wait_for_timeout(40)
        raise AssertionError((expr, errors))

    page.goto(url)
    if args.harmony:
        page.clock.run_for(1600)
        ready("window.__HNC_MOCK_PREVIEW__ && window.HNCMock")
        page.evaluate("HNCMock.pause()")
    ready("window.__HNC_MOCK_PREVIEW__ && window.S && S.booted && !L.raf")
    if not args.harmony:
        page.evaluate("HNCLab.probe('none')")
        page.locator('#wp-file').set_input_files(args.wall)
    ready("document.documentElement.dataset.wpReady === '1'")
    if not args.harmony:
        page.evaluate('([t,d])=>{setTheme(d?"dark":"light");setLgVariant("prism");setGlassTint(t);}',[args.tint,args.dark])
    ready('HNCOptics.info.path==="webgl" && !!document.querySelector(".top-tools[data-refract]")')
    page.wait_for_timeout(450)
    if args.harmony:
        page.clock.run_for(1200)
    else:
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

    def walkthrough():
        """Press and drag real controls. Only page scroll positions are scripted."""
        # The compositor may enqueue pointer moves after the CDP command
        # returns. Wait for the actual sample before advancing the app clock.
        page.evaluate("""() => {
            addEventListener('pointermove', e => {
                if (e.pointerType === 'touch') window.__reviewPoint = [e.clientX,e.clientY];
            }, {capture:true, passive:true});
        }""")

        def finger(action, x=0, y=0):
            points = [] if action == 'End' else [{'x': x, 'y': y}]
            cdp.send('Input.dispatchTouchEvent', {'type': 'touch' + action, 'touchPoints': points})

            if action == 'Move':
                expires = time.monotonic() + 3
                while not page.evaluate("""([x,y]) => {
                    const p = window.__reviewPoint;
                    return p && Math.abs(x-p[0])<.1 && Math.abs(y-p[1])<.1;
                }""", [x, y]):
                    if time.monotonic() > expires:
                        raise AssertionError(("touch move not delivered", index, x, y))
                    page.wait_for_timeout(6)

        def press(selector, duration=.14):
            x, y = center(selector)
            finger('Start', x, y)
            hold(duration)
            finger('End')

        def expect(expr):
            if not page.evaluate(expr):
                raise AssertionError((expr, index, trace[-1] if trace else None, errors))

        def slide(selector, destination, duration, back=0):
            x, y = center(selector)
            end, _ = center(destination)
            finger('Start', x, y)
            hold(.18)
            sign = 1 if end > x else -1
            far = end + sign * back
            ease(duration, lambda t: finger('Move', x+(far-x)*t, y-4*math.sin(math.pi*t)))
            if back:
                ease(.38, lambda t: finger('Move', far+(end-far)*t, y))
            hold(.10)
            finger('End')

        def align(selector, target, duration):
            y = page.locator(selector).first.bounding_box()['y']
            scrollTo(page.evaluate("document.querySelector('.page.on').scrollTop") + y-target, duration)

        if args.review:
            expect("S.style==='liquid' && S.page==='devices'")
            focus = page.evaluate("focusLayout()")
            fusion = page.evaluate("typeof fusionLayout==='function' && fusionLayout()")
            tag = 'C' if fusion else 'B' if focus else 'A'

            def chapter(name, caption, box):
                chapters.append([name, caption, index, None, box, []])

            def mark(text):
                chapters[-1][-1].append([text, index])

            def end_chapter():
                chapters[-1][3] = index-1

            hold(.65)
            chapter(tag+' 底栏', '按住「设备」缓缓滑过「应用」，再折回「护航」。松手前，前景页面保持不动。',
                    (0, 664, 390, 844))
            x, y = center(tab('devices'))
            dx = center(tab('apps'))[0] - x
            hold(.2)
            mark('按住')
            finger('Start', x, y)
            hold(.32)
            ease(.43, lambda t: finger('Move', x+dx*.5*t, y-4*t))
            mark('两项之间')
            hold(.29)
            expect("L.down && L.drag && S.page==='devices' && lens.classList.contains('crossing')")
            ease(.98, lambda t: finger('Move', x+dx*(.5+2.84*t), y-4+9*math.sin(math.pi*t)))
            mark('折返')
            ease(.57, lambda t: finger('Move', x+dx*(3.34-1.28*t), y-4+5*t))
            hold(.12)
            mark('松开')
            finger('End')
            hold(.75)
            expect("S.page==='vector' && !L.down")
            end_chapter()
            if args.rail_only:
                return
            hold(.32)
            chapter(tag+' 换页', '拖回「设备」，观察选中位置和搜索入口。' if focus else
                    '拖回「设备」，留意图标随透镜经过依次变成实心。', (0, 622, 390, 844))
            hold(.15)
            mark('按住')
            x,y = center(tab('vector'))
            end,_ = center(tab('devices'))
            finger('Start',x,y)
            hold(.23)
            mark('横拖')
            ease(.95, lambda t: finger('Move', x+(end-x)*t, y-5*math.sin(math.pi*t)))
            hold(.15)
            mark('松开')
            finger('End')
            hold(.8)
            end_chapter()
            expect("S.page==='devices'")

            if fusion:
                chapter('C 筛选', '从全部滑到限速，确认设备列表随松手更新，再返回全部。',
                        (0, 333, 390, 634))
                mark('滑选')
                slide('[data-qpill=all]', '[data-qpill=shaped]', .75, 65)
                mark('松开')
                hold(.85)
                expect("S.qpill==='shaped'")
                press('[data-qpill=all]')
                hold(.63)
                expect("S.qpill==='all'")
                end_chapter()
            if focus:
                chapter(tag+' 操作', '点设备标题右侧的更多按钮，展开操作面板，轻拉后让它回弹。',
                        (0, 255, 390, 708))
                hold(.20)
                mark('轻点')
                press('#roster-more', .19)
                hold(.68)
                expect("SM.open && !!document.querySelector('.focus-action-list')")
                x,y = center('#sheet .grab')
                mark('下拉')
                finger('Start', x, y)
                hold(.1)
                ease(.4, lambda t: finger('Move', x, y+65*t))
                mark('松开')
                finger('End')
                hold(.56)
                expect("SM.open && !SM.closing")
                end_chapter()
                press('#sheet [data-close]')
                hold(.61)
                expect("!SM.open")
                press('#roster-options')
                hold(.75)
                press('#sheet [data-choice=shaped]')
                hold(.62)
                press('#sheet [data-close]')
                hold(.7)
                expect("!SM.open && S.qpill==='all'")
            else:
                chapter('A 筛选', '从全部滑过限速，再回到限速一项松手。', (0, 355, 390, 634))
                hold(.14)
                mark('按住')
                slide('[data-qpill=all]', '[data-qpill=shaped]', .79, 113)
                mark('松开')
                hold(.77)
                expect("S.qpill==='shaped'")
                mark('复位')
                press('[data-qpill=all]')
                hold(.58)
                end_chapter()
                expect("S.qpill==='all'")
                align('[data-key=gops]', 89, .8)
                press('[data-key=gops]', .22)
                hold(.95)
                expect("S.open.gops")
                press('[data-key=gops]')
                hold(.55)
                expect("!S.open.gops")

            # A scripted page scroll moves rows beneath the fixed glass.
            # Align before expansion so Chromium doesn't start a second,
            # wall-clock smooth scroll during a deterministic capture.
            align('#dev-list .dev-h', 147 if focus else 120, .93)
            hold(.28)
            chapter(tag+' 详情', '展开第一台设备，查看网络控制。没有提交限速操作。',
                    (0, 69, 390, 498))
            hold(.16)
            mark('按住')
            press('#dev-list .dev-h', .23)
            mark('展开')
            hold(1.12)
            expect("!!document.querySelector('.dev.open')")
            mark('收起')
            press('.dev.open .dev-h', .18)
            hold(.61)
            end_chapter()
            expect("!document.querySelector('.dev.open')")
            scrollTo(0, .79)
            hold(.45)
            press('#theme-btn', .21)
            hold(1.25)
            expect("S.page==='devices'")
            return

        # The wallpaper and traffic sample stay the same across both themes.
        expect("S.style==='liquid' && S.page==='devices' && isDark()")
        hold(1.12)
        press('.device-query .dd-btn', .21)
        hold(.81)
        expect("!!document.querySelector('.dd.open')")
        press('.device-query .dd-btn')
        hold(.56)
        expect("!document.querySelector('.dd.open')")
        # Bring the trigger to the top of the scroll area first. This also
        # gives its content enough space to unfold without scroll correction.
        action = '[data-key=gops]'
        align(action, 85, .88)
        hold(.22)
        press(action, .23)
        hold(1.10)
        expect("!!S.open.gops")
        press(action)
        hold(.59)
        expect("!S.open.gops")
        scrollTo(0, .82)
        hold(.26)

        press('#bell', .31)
        hold(1.14)
        expect("SM.open && document.querySelector('#sheet').dataset.kind==='alerts'")
        x, y = center('#sheet .grab')
        finger('Start', x, y)
        hold(.08)
        # Release below the dismissal threshold to show the sheet's own
        # restoring spring, then press the actual Close button.
        ease(.35, lambda t: finger('Move', x, y+58*t))
        finger('End')
        hold(.47)
        expect("SM.open && !SM.closing")
        press('#sheet .al-foot-btns [data-close]', .23)
        hold(.62)
        expect("!SM.open && !SM.closing")

        slide('[data-qpill=all]', '[data-qpill=shaped]', .82, 117)
        hold(.83)
        expect("S.qpill==='shaped'")
        press('[data-qpill=all]')
        hold(.63)
        expect("S.qpill==='all'")
        press('#dev-list .dev-h', .21)
        hold(.51)
        expect("!!document.querySelector('.dev.open')")
        align('.dev.open .dev-h', 103, .92)
        hold(.85)
        press('.dev.open .dev-h')
        hold(.56)
        expect("!document.querySelector('.dev.open')")
        scrollTo(0, .87)
        hold(.37)

        slide(tab('devices'), tab('stats'), 1.22, 54)
        hold(.95)
        expect("S.page==='stats'")
        press(tab('devices'))
        hold(.74)
        press('#theme-btn', .23)
        hold(1.43)
        expect("!isDark() && S.page==='devices'")

        slide(tab('devices'), tab('settings'), 1.23)
        hold(.81)
        expect("S.page==='settings'")
        press('#p-settings [data-tool=look]')
        hold(1.17)
        expect("SM.open")
        press('#sheet [data-style-pick=alpha2]', .18)
        hold(1.32)
        expect("S.style==='alpha2' && !isDark()")
        press('#sheet .look-title [data-close]')
        hold(.81)
        expect("!SM.open && !SM.closing")
        press(tab('devices'))
        hold(1.0)
        expect("S.page==='devices' && S.style==='alpha2' && !isDark()")
        scrollTo(288, 1.05)
        hold(.39)
        scrollTo(0, .95)
        hold(1.12)

    if args.harmony:
        walkthrough()
    else:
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
    # The synthetic review clock must agree with the encoded presentation time.
    if args.harmony:
        for i, state in enumerate(trace, 1):
            elapsed_ms = state[0] - trace[0][0] + round(1000 / args.fps)
            if abs(elapsed_ms - 1000 * i / args.fps) > 1:
                raise AssertionError(('review clock drift', i, elapsed_ms))
    b.close()
    (frames/'trace.json').write_text(json.dumps(trace))
    if args.review:
        (frames/'review.json').write_text(json.dumps(dict(
            fps=args.fps, dpr=args.dpr, chapters=chapters
        ), ensure_ascii=False, indent=2))
    else:
        (frames/'review.json').unlink(missing_ok=True)
    print('frames',index,'elapsed',time.monotonic()-start)

subprocess.run(['ffmpeg','-hide_banner','-loglevel','error','-y','-framerate',str(args.fps),
    '-i',str(frames/'%04d.jpg'),'-frames:v',str(index),'-an','-vf','scale=trunc(iw/2)*2:trunc(ih/2)*2:in_range=pc:out_range=tv',
    '-vcodec','libx264','-threads','2','-preset','fast','-crf','15','-pix_fmt','yuv420p','-movflags','+faststart',str(args.out)],check=True)
print(args.out)
