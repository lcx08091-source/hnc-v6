"""Check both the active and released optical layer during appearance edits.

python tools/ui_mock/check_edit_quality.py Preview.html results [--swiftshader]
Use --swiftshader only for locally built, trusted previews on a test host.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
import shutil

from playwright.sync_api import sync_playwright
from check_matrix import open_preview
from check_optics import wait, frames

STATE = """() => {
    const canvas = document.getElementById('hnc-optics');
    const {quality,outputScale,path,draws,uploads} = HNCOptics.info;
    return {quality,outputScale,path,draws,uploads,w:canvas?.width,h:canvas?.height,
            visible:!!canvas&&!canvas.hidden,labels:document.querySelectorAll('#tabs [data-tab]').length,
            active:[...document.querySelectorAll('.wp-img')].filter(i=>i.style.opacity==='1').length};
}"""

SWEEP = """async key=>{
    const frames=[], set={blur:setWpBlur,dim:setWpDim,tint:setGlassTint}[key];
    const paint = () => new Promise(r=>requestAnimationFrame(r));
    const snapshot = SNAPSHOT;
    for(const t of [1,2,3,5,3,2,1,0]){
        set(key==='tint'?38+t*6:t,true);
        await paint();
        frames.push(snapshot());
    }
    await paint();
    frames.push(snapshot());
    return frames;
}""".replace('SNAPSHOT',STATE)


def inspect_slider(page, width, height):
    """The live palette and the document palette must agree on release."""
    page.set_viewport_size({'width':width,'height':height})
    page.evaluate("go('settings')")
    page.wait_for_timeout(840)
    slider = page.locator('#appearance-tint')
    if not slider.is_visible():
        page.locator('#p-settings.on [data-key=scard-look]:visible').first.tap()
    slider.wait_for(state='visible')
    page.wait_for_timeout(660)
    slider.evaluate("n=>n.scrollIntoView({block:'center',behavior:'instant'})")
    standard = page.locator('#p-settings.on .settings-anchor').count()>0
    rows = []
    for scope in ('full', 'controls'):
        page.evaluate("s=>setLgScope(s)",scope)
        for mode in ('light','dark'):
            page.evaluate("m=>setTheme(m)",mode)
            page.wait_for_timeout(620)
            for target in (96, 4, 50):
                sample=slider.evaluate("""async (input,target) => {
                    const list = document.querySelectorAll('.sample,.top-tools,.tabbar-bg,'+
                      '#p-settings .settings-query,#p-settings .scard-stack.glass,'+
                      '#p-settings .tool-rack.glass,#p-settings .set-top-meta>.seg,'+
                      '#p-settings .set-top-meta>.linkish,#p-settings .wrap>.foot,'+
                      '#p-settings .focus-settings,#p-settings .set-lv-hd');
                    const read=()=>Array.from(list,el=>{
                        const s=getComputedStyle(el);
                        return [el.className,s.backgroundColor,s.backdropFilter];
                    });
                    const start=read();
                    const next=()=>new Promise(r=>requestAnimationFrame(r));
                    await next();
                    // Reproduce sustained input. On a software WebGPU
                    // adapter a single frame can exceed the 150 ms settle
                    // timer, especially just after resizing both columns.
                    let count=0, gaps=[];
                    for(let turn=0;turn<6 && !count;turn++){
                        const sent=performance.now();
                        input.value=target;
                        input.dispatchEvent(new Event('input',{bubbles:true}));
                        await next();
                        gaps.push(Math.round(performance.now()-sent));
                        count=[...list].filter(el=>el.style.getPropertyValue('--edit-fill')).length;
                    }
                    const moving=read();
                    input.dispatchEvent(new Event('change',{bubbles:true}));
                    await next();
                    const left=document.querySelectorAll('[style*="--edit-fill"],[style*="--edit-micro"]').length;
                    const nativeColumns=[...list].filter(i=>i.matches('.scard-stack:not([data-refract])') &&
                        getComputedStyle(i).backdropFilter!=='none' && i.getBoundingClientRect().left>innerWidth/2);
                    return {count,left,start,moving,final:read(),columns:nativeColumns.length,
                            value:S.glassTint,path:HNCOptics.info.path,gaps};
                }""",target)
                assert sample['count']>=3 and not sample['left'] and sample['value']==target, sample
                assert sample['moving']==sample['final'] and sample['start']!=sample['moving'], sample
                if standard and width>=1024 and scope=='full':
                    assert sample['columns']>0, sample
                rows.append(dict(scope=scope,mode=mode,level=target,width=width,surfaces=sample['count'],
                                 nativeRightColumns=sample['columns'],frameGaps=sample['gaps']))
    # Leave the page with a pointer still down. A missing change event
    # must not retain the source node or suppress a later theme update.
    slider.evaluate("""input=>{
        input.value=64;
        input.dispatchEvent(new Event('input',{bubbles:true}));
        go('devices');
    }""")
    page.wait_for_timeout(850)
    assert page.evaluate("""S.glassTint===64 && !document.querySelector('[style*="--edit-fill"]') &&
        document.documentElement.style.getPropertyValue('--gx-up')==='0.280'""")
    return rows


def test(browser, path, dest, gpu):
    page, errors = open_preview(browser, path.read_text(), scale=2, width=390, height=844,
                                controlled_clock=True)
    wait(page, "HNCOptics.info.path==='webgl' && document.documentElement.dataset.wpReady==='1'")
    page.evaluate("setTheme('light'); setGlassTint(38); setWpBlur(0); setWpDim(0)")
    engine = 'webgpu' if gpu else 'webgl'
    if gpu:
        page.evaluate("HNCOptics.mode('gpu')")
    report = dict(browser=browser.version, path=engine, preview=path.name)

    def settled():
        wait(page, f"""HNCOptics.info.path==='{engine}' && HNCOptics.info.quality===1 &&
                       HNCOptics.info.outputScale===1 && document.querySelector('#hnc-optics:not([hidden])')""", 25)
        frames(page)
        s = page.evaluate(STATE)
        assert (s['w'],s['h'],s['active'],s['labels'])==(780,1688,1,5), s
        return s

    settled()
    for scope in ('full','controls'):
        page.evaluate("s=>setLgScope(s)",scope)
        page.wait_for_timeout(660)
        trial = report[scope] = {'before':settled()}
        for name,cap in [('blur',.42),('dim',.65),('tint',.65)]:
            before = settled()
            sweep = page.evaluate(SWEEP,name)
            assert all(i['visible'] and i['active']==1 and i['labels']==5 for i in sweep), sweep
            if scope=='full':
                assert any(i['outputScale']==cap and i['quality']==1 and i['w']==round(780*cap) for i in sweep), sweep
            else:
                assert all(i['outputScale']==1 for i in sweep), sweep
            page.wait_for_timeout(410)
            after = settled()
            if name!='blur':
                assert before['uploads']==after['uploads'], [before,after]
            assert page.evaluate("[+S.wpBlur,+S.wpDim,+S.glassTint]")==[0,0,38]
            trial[name]={'samples':sweep,'restored':after}
        page.screenshot(path=dest/(engine+'-'+scope+'-restored.png'))
        print('PASS',engine,scope,'3 edits, foreground intact and canvas restored',flush=True)

    page.evaluate("setLgScope('full')")
    page.wait_for_timeout(440)
    settled()
    # At the final value, use the "follow theme" action immediately.
    # If the radius is unchanged, there will be no new wallpaper upload
    # to trigger the last full-resolution paint.
    # The triggering reset has to fit inside a 150 ms interval, even on
    # a test host that takes longer than that to render a single frame.
    moment=page.evaluate("Date.now()")/1000+2
    page.clock.pause_at(datetime.fromtimestamp(moment,timezone.utc))
    page.evaluate("setWpBlur(6)")
    page.clock.run_for(80)
    page.evaluate("setWpBlur(0,true)")
    page.clock.run_for(64)
    report['same_radius']=page.evaluate("""() => {
        const scale=HNCOptics.info.outputScale;
        resetWpBlur();
        return {scale,manual:S.wpBlurManual,radius:S.wpBlur};
    }""")
    assert report['same_radius']==dict(scale=.42,manual=False,radius=0), report['same_radius']
    page.clock.run_for(360)
    assert page.evaluate(STATE)['outputScale']==1, page.evaluate(STATE)
    page.clock.resume()
    report['same_radius_restored']=settled()
    # Simulate the visibility listener while a gesture is in flight.
    # Android OS background suspension still needs a real phone.
    page.evaluate("""async () => {
        // Keep the edit active through a slow software GPU's first frame.
        for (let i=0; i<6; i++) {
            setWpDim(8+i,true);
            await new Promise(r=>requestAnimationFrame(r));
            if (HNCOptics.info.outputScale===.65) break;
        }
        if(HNCOptics.info.outputScale!==.65) throw Error('no active edit');
        Object.defineProperty(document,'hidden',{value:true,configurable:true});
        document.dispatchEvent(new Event('visibilitychange'));
    }""")
    hidden = page.evaluate(STATE)
    page.wait_for_timeout(280)
    assert page.evaluate('HNCOptics.info.draws')==hidden['draws']
    page.evaluate("delete document.hidden;document.dispatchEvent(new Event('visibilitychange'))")
    report['resume']=settled()
    page.evaluate("setWpDim(0,true);setStyle('frosted')")
    wait(page,"HNCOptics.info.path==='off'")
    page.wait_for_timeout(250)
    assert page.locator('#hnc-optics:not([hidden])').count()==0
    page.evaluate("setStyle('liquid')")
    report['reenter']=settled()
    page.wait_for_timeout(600)
    before = page.evaluate(STATE)
    page.wait_for_timeout(380)
    assert page.evaluate('HNCOptics.info.draws')==before['draws']
    report['live_swatch_parity']=inspect_slider(page,390,844)+inspect_slider(page,1024,768)
    assert not errors,errors
    page.context.close()
    print('PASS',engine,'visibility, theme interruption and stable idle',flush=True)
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('preview',type=Path)
    parser.add_argument('out',type=Path)
    parser.add_argument('--swiftshader',action='store_true')
    args=parser.parse_args()
    args.out.mkdir(parents=True,exist_ok=True)
    flags=['--disable-dev-shm-usage']
    if args.swiftshader:
        flags.extend(['--enable-unsafe-webgpu','--use-angle=swiftshader',
                      '--enable-features=Vulkan','--use-vulkan=swiftshader'])
    with sync_playwright() as pw:
        b=pw.chromium.launch(executable_path=shutil.which('chromium'),args=flags)
        try:
            data=test(b,args.preview,args.out,args.swiftshader)
            (args.out/'edit.json').write_text(json.dumps(data,indent=2)+'\n')
        finally:
            b.close()
