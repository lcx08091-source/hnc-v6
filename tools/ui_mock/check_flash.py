"""Inspect live Chromium compositor samples for white flashes on a dark wallpaper.

Uses real touch input, the sealed demo and a clock which is never paused.
Chrome can coalesce delivered frames. This is a regression probe, not an FPS
measurement and not proof of behaviour on Android SurfaceFlinger.
"""
import argparse
from base64 import b64decode
from io import BytesIO
import json
from pathlib import Path

import numpy as np
from PIL import Image
from playwright.sync_api import sync_playwright

from check_matrix import launch, open_preview
from check_optics import touch, wait


def inspect(payload):
    with Image.open(BytesIO(payload)) as frame:
        lum = np.asarray(frame.convert('L'))
    h, w = lum.shape
    # Search all offsets with summed areas. A 16 px sample is smaller than
    # a white switch thumb. Use it only for the header where there are no
    # switches. Elsewhere, check for a larger patch and retain the small
    # peak for inspection. The two limits are independent of DPR (fixed 1).
    assert (w,h) == (390,844), (w,h)
    integral = np.pad(lum, ((1,0),(1,0))).cumsum(0,dtype=np.int32).cumsum(1,dtype=np.int32)

    def peak(size):
        return (integral[size:,size:] + integral[:-size,:-size] -
                integral[:-size,size:] - integral[size:,:-size])

    small, patch = peak(16), peak(30)
    y,x = np.unravel_index(np.argmax(small), small.shape)
    return dict(detail16=round(float(small[y,x])/256,1), xy=[int(x),int(y)],
                brightest=round(float(patch.max())/900,1),
                header=round(float(small[:48].max())/256,1),
                mean=round(float(lum.mean()),2),
                white=round(float((lum>235).mean()),4))


def suspect(values):
    return values['header']>226 or values['brightest']>232 or values['white']>.095


def calibration():
    # Synthetic controls test the detector itself, never the app or its images.
    for width,x,y,expected in [(26,288,560,False),(20,300,24,True),(36,200,140,True)]:
        plane=Image.new('RGB',(390,844),(40,42,44))
        plane.paste((255,255,255),(x,y,x+width,y+width))
        data=BytesIO()
        plane.save(data,'PNG')
        assert suspect(inspect(data.getvalue())) == expected, (width,y)


def check(browser, preview, out):
    page, errors = open_preview(browser,preview.read_text(),scale=1)
    page.evaluate("""() => {
      if(!window.__HNC_MOCK_PREVIEW__ || !HNCMock.paused) throw Error('preview required');
      setStyle('liquid'); setTheme('dark');
    }""")
    canvas = BytesIO()
    Image.new('RGB',(512,1024),(44,59,79)).save(canvas,'PNG')
    page.locator('#wp-file').set_input_files({'name':'blue.png','mimeType':'image/png','buffer':canvas.getvalue()})
    wait(page,"S.wpId==='custom' && document.documentElement.hasAttribute('data-wp-ready')")
    page.wait_for_timeout(900)
    page.evaluate("document.getElementById('toast').classList.remove('show')")
    focus = page.evaluate("typeof focusLayout==='function' && focusLayout()")
    session = page.context.new_cdp_session(page)
    frames = []
    scene = 'initial'
    def receive(event):
        frames.append((scene, event['metadata']['timestamp'], event['data']))
        session.send('Page.screencastFrameAck',{'sessionId':event['sessionId']})

    session.on('Page.screencastFrame',receive)
    session.send('Page.startScreencast',dict(format='jpeg',quality=94,
                 maxWidth=390, maxHeight=844,everyNthFrame=1))
    def hold(selector,ms=220,end='Cancel'):
        box=page.locator(selector).first.bounding_box()
        assert box,selector
        touch(session,'Start',box['x']+box['width']/2,box['y']+box['height']/2)
        page.wait_for_timeout(ms)
        touch(session,end)
        page.wait_for_timeout(320)

    try:
        page.wait_for_timeout(100)
        controls = ['#roster-options','#roster-more','#device-finder'] if focus else ['.dd-btn','[data-key=gops]']
        for selector in ['#bell','#v6-nav-btn','#sig-pill',*controls]:
            scene='press-'+selector
            hold(selector)
        scene='menu'
        page.tap(controls[0])
        if focus:
            wait(page,"SM.open && !shSpring.raf")
            page.tap('#sheet [data-choice=online_only]')
            page.tap('#sheet [data-focus-command=apply]')
            wait(page,"!SM.open && !SM.closing && !shSpring.raf")
        else:
            page.wait_for_timeout(400)
            page.tap('[data-filter=online_only]')
        wait(page,"S.filter==='online_only'")
        page.wait_for_timeout(460)
        scene='actions'
        page.tap(controls[1])
        if focus:
            wait(page,"SM.open && !shSpring.raf")
            page.tap('#sheet [data-focus-command=maintenance]')
            page.wait_for_timeout(350)
            page.tap('#sheet [data-close]')
            wait(page,"!SM.open && !SM.closing && !shSpring.raf")
        else:
            page.wait_for_timeout(175)
            page.tap('[data-key=gops]')
        page.wait_for_timeout(670)
        scene='scroll'
        touch(session,'Start',318,656)
        for y in range(649,105,-34):
            touch(session,'Move',318,y)
            page.wait_for_timeout(18)
        touch(session,'End')
        page.wait_for_timeout(300)
        page.tap('#tab-devices')
        wait(page,"document.querySelector('#p-devices').scrollTop===0")
        scene='alerts'
        hold('#bell',190,'End')
        wait(page,"SM.open && $('#sheet').dataset.kind==='alerts'")
        page.wait_for_timeout(420)
        page.go_back()
        wait(page,'!SM.open')
        page.wait_for_timeout(500)
        scene='glide'
        for name in ['apps','vector','stats','settings','devices']:
            page.tap('#tab-'+name)
            page.wait_for_timeout(265)
        wait(page,"S.page==='devices' && !gliding.length")
        page.wait_for_timeout(450)
        scene='drag'
        touch(session,'Start',56,798)
        for x in [80,118,154,175,206,230,253,280,310,260,212,165,118,60]:
            touch(session,'Move',x,798)
            page.wait_for_timeout(22)
        touch(session,'End')
        page.wait_for_timeout(650)
    finally:
        session.send('Page.stopScreencast')
        session.detach()
        page.context.close()
    assert not errors,errors
    out.mkdir(exist_ok=True,parents=True)
    results, maxima, flagged = [], {}, []
    for i,(key,stamp,encoded) in enumerate(frames):
        data=b64decode(encoded)
        values=inspect(data)
        results.append(dict(frame=i,ms=round((stamp-frames[0][1])*1000),section=key,**values))
        score=values['header'] if key.startswith('press') else values['brightest']
        if score>maxima.get(key,-1):
            maxima[key]=score
            (out/(key+'.jpg')).write_bytes(data)
        if suspect(values):
            flagged.append(i)
            if len(flagged)<9:
                (out/f'flag-{i}.jpg').write_bytes(data)
    for key in maxima:
        if key.startswith('press'):
            group=[(t,data) for section,t,data in frames if section==key]
            _,sample=min(group,key=lambda pair:abs(pair[0]-group[0][0]-.15))
            (out/('hold-'+key[6:]+'.jpg')).write_bytes(b64decode(sample))
    (out/'screencast.json').write_text(json.dumps(dict(browser=browser.version,frames=results,
                                maxima=maxima,anomalies=flagged),indent=2))
    print(preview.name,len(frames),'frames',maxima,len(flagged),'suspects',flush=True)
    assert len(frames)>30 and {'menu','actions','scroll','alerts','glide','drag'}<=maxima.keys()
    assert not flagged, flagged


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('preview',type=Path)
    parser.add_argument('out',type=Path)
    args=parser.parse_args()
    calibration()
    with sync_playwright() as pw:
        browser=launch(pw)
        try:
            check(browser,args.preview,args.out)
        finally:
            browser.close()
