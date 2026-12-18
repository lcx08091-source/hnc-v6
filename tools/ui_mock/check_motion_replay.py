"""Exercise the single-file clip reviewer with touch input and disabled network."""
import argparse
from pathlib import Path

from check_matrix import SIZES, launch, sync_playwright


def check(browser, file, out):
    out.mkdir(parents=True, exist_ok=True)
    page=browser.new_page(viewport={'width':390,'height':844}, is_mobile=True,
                          has_touch=True, device_scale_factor=2, offline=True,
                          reduced_motion='reduce', locale='zh-CN')
    errors=[]
    page.on('request',lambda req: errors.append(req.url[:100]) if not req.url.startswith('data:') else None)
    page.on('pageerror',lambda exc: errors.append(str(exc)))
    page.set_content(file.read_text())
    page.set_default_timeout(8000)
    nav=page.locator('#chapters button')
    names = nav.all_text_contents()
    if names and names[0].startswith('C '):
        assert names == ['C 底栏','C 换页','C 筛选','C 操作','C 详情'], names
    else:
        assert nav.count()==8
    frame=page.locator('#frame')
    images=page.evaluate("""async()=>{
      const unique=new Set(data.clips.flatMap(c=>c.frames));
      for(const id of unique){
        const image=new Image();
        image.src=data.frames[id];
        await image.decode();
        if(!image.naturalWidth || image.naturalWidth>780) throw Error('Bad crop '+id);
      }
      return [data.clips.reduce((n,c)=>n+c.frames.length,0),unique.size];
    }""")
    print('frame count / distinct crops',images,flush=True)
    for width,height in SIZES+[(844,390),(740,360)]:
        page.set_viewport_size(dict(width=width,height=height))
        for i in range(nav.count()):
            nav.nth(i).tap()
            assert nav.nth(i).get_attribute('aria-pressed')=='true'
            assert page.locator('#prev').is_disabled()
            assert page.evaluate('()=>document.documentElement.scrollWidth<=innerWidth+1')
            assert page.evaluate('()=>innerHeight < 500 || document.querySelector(".transport").getBoundingClientRect().bottom<=innerHeight+1'), (width,height)
            assert page.evaluate('()=>!raf')
            if width==390:
                phase_buttons=page.locator('#stops button')
                for j in range(phase_buttons.count()):
                    phase_buttons.nth(j).tap()
                    assert phase_buttons.nth(j).get_attribute('aria-current')=='step'
                    frame.evaluate('el=>el.decode()')
                page.screenshot(path=out/f'clip-{i}.png')
                pos=int(page.locator('#progress').input_value())
                page.tap('#next')
                assert int(page.locator('#progress').input_value())==pos+1
                page.tap('#prev')
                assert int(page.locator('#progress').input_value())==pos
        print('PASS',width,height,flush=True)
        page.screenshot(path=out/f'{width}.png')
    page.set_viewport_size(dict(width=390,height=844))
    page.emulate_media(reduced_motion='no-preference')
    page.select_option('#rate','1')
    nav.nth(4).tap()
    page.get_by_role('button',name='重播',exact=True).wait_for()
    assert page.locator('#next').is_disabled()
    page.tap('#play')
    page.tap('#play')
    assert page.evaluate('()=>!raf && index<clip.frames.length-1')
    page.locator('#progress').focus()
    page.keyboard.press('Home')
    assert page.locator('#progress').input_value()=='0'
    rect=page.locator('#stage').bounding_box()
    x,y=rect['x']+10,rect['y']+rect['height']/2
    session=page.context.new_cdp_session(page)
    for kind,extra in [('touchStart',0),('touchMove',118),('touchMove',142),('touchEnd',0)]:
        session.send('Input.dispatchTouchEvent',dict(type=kind,touchPoints=[] if kind=='touchEnd' else [dict(x=x+extra,y=y)]))
    page.evaluate("()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>done())))")
    assert page.evaluate('()=>index>4 && !raf && !drag')
    session.detach()
    assert not errors, errors
    page.context.close()
    print('PASS phases, scrubbing, step buttons, replay, pause and offline',flush=True)


if __name__=='__main__':
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument('file',type=Path)
    args.add_argument('out',type=Path)
    options=args.parse_args()
    with sync_playwright() as pw:
        chromium=launch(pw)
        try:
            check(chromium, options.file, options.out)
        finally:
            chromium.close()
