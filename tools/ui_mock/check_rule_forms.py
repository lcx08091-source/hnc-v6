"""Tap through the real device forms in a sealed, offline build.

Checks unit conversion, storage in the simulation, another device, leaving
and returning to the active tab, and a reset through the visual lab. This
test rejects ordinary production frontends before touching any controls.
"""
import argparse
import json
from pathlib import Path
import time

from check_matrix import launch, open_preview, sync_playwright

FIRST='b2:39:7a:1f:ce:16'
DEVICE=f'#dev-list .dev[data-dev="{FIRST}"]'
READ="""async mac=>{
  if(!window.__HNC_MOCK_PREVIEW__ || !window.HNCMock || !HNCMock.paused)
      throw Error('paused, isolated mock required');
  const rows=(await api.get('/api/live',{devices:1})).devices;
  const fields=d=>[Number(d.down_mbps||0),Number(d.up_mbps||0),Number(d.delay_ms||0),
    Number(d.jitter_ms||0),Number(d.loss_pct||0),Number(d.quota?.daily_gb||0),
    Number(d.quota?.monthly_gb||0)];
  return {target:fields(rows.find(d=>d.mac===mac)),
          others:Object.fromEntries(rows.filter(d=>d.mac!==mac).map(d=>[d.mac,fields(d)]))};
}"""


def exercise(browser, html, skin, width, height, out):
    page,errors=open_preview(browser,html,width=width,height=height)
    page.set_default_timeout(9000)
    assert page.evaluate('window.__HNC_MOCK_PREVIEW__===true && HNCMock.paused')
    page.evaluate('mode=>setStyle(mode)',skin)
    page.wait_for_timeout(900)
    assert page.evaluate('motionTheme()')==skin
    scope=page.evaluate('document.documentElement.dataset.lgScope')
    key=f'{skin}-{scope}-{width}'
    before=page.evaluate(READ,FIRST)
    device=page.locator(DEVICE)
    checks={}

    def target(selector):
        el=device.locator(selector).first
        el.wait_for(state='visible')
        el.evaluate("""async node=>{
          for(let i=0;i<3;i++){
            node.scrollIntoView({block:'center',behavior:'instant'});
            await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
            const r=node.getBoundingClientRect();
            if(node.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2)))return;
          }
          throw Error('Covered device control: '+node.outerHTML.substring(0,130));
        }""")
        return el

    def tap(selector,delay=540):
        target(selector).tap()
        page.wait_for_timeout(delay)

    def fill(name,value):
        field=target(f'[data-f="{name}"]')
        field.fill(str(value))
        field.blur()

    def save(name,expected):
        tap(f'[data-act="{name}"]',320)
        end=time.monotonic()+6
        while True:
            state=page.evaluate(READ,FIRST)
            if state['target'][:len(expected)]==expected:
                break
            if time.monotonic()>end:
                raise AssertionError((name,expected,state['target'],page.locator('#toast').inner_text()))
            page.wait_for_timeout(120)
        assert state['others']==before['others'],name
        checks[name]=state['target']
        print(key,name,checks[name],flush=True)
        page.wait_for_timeout(630)

    try:
        tap('.dev-h',920)
        fill('down',.75)
        fill('up',.25)
        save('apply-limit',[6,2])
        tap('[data-key^="dly-"]',710)
        fill('delay',125)
        fill('jitter',18)
        fill('loss',2.4)
        save('apply-delay',[6,2,125,18,2.4])
        tap('[data-seg="dev-tab"] [data-v="quota"]')
        tap('[data-key^="q-"]',710)
        fill('q-daily',12.5)
        fill('q-month',160)
        tap('[data-seg="q-act"] [data-v="throttle"]',280)
        fill('q-thr',.5)
        fill('q-thr-up',.125)
        save('quota-save',[6,2,125,18,2.4,12.5,160])
        page.screenshot(path=out/(key+'-saved.png'))
        for name in ('apps','devices'):
            page.tap('#tab-'+name)
            page.wait_for_selector('#p-'+name+'.on')
            page.wait_for_timeout(740)
        assert page.evaluate(READ,FIRST)['target']==checks['quota-save']
        assert page.evaluate("""mac=>{
          const d=devBy(mac);
          return d?.limitOn && d.hasDelay && +d.down===6 && +d.delay===125 && +d.quota?.daily_gb===12.5
        }""",FIRST)
        page.tap('#mode-pill')
        page.tap('#lab-clear')
        with page.expect_navigation(wait_until='domcontentloaded'):
            page.tap('#lab-confirm')
        page.wait_for_selector('#dev-list .dev-h')
        page.evaluate('HNCMock.pause()')
        assert page.evaluate(READ,FIRST)==before, 'reset must restore the initial mock rules'
        assert not errors, errors
        (out/(key+'.json')).write_text(json.dumps(checks,indent=2))
        print('PASS',key,'other devices unchanged, navigation, reset, no external calls',flush=True)
    except Exception:
        page.screenshot(path=out/(key+'-failed.png'))
        print(key,page.evaluate('()=>[motionTheme(), S.page, document.querySelector("#toast").textContent]'),flush=True)
        raise
    finally:
        page.context.close()


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('preview',type=Path)
    cli.add_argument('out',type=Path)
    cli.add_argument('--skins',nargs='+',default=['liquid','alpha2'])
    cli.add_argument('--size',default='390x844')
    args=cli.parse_args()
    source=args.preview.read_text()
    if "connect-src 'none'" not in source or '__HNC_MOCK_PREVIEW__' not in source:
        cli.error('requires an offline preview built with --sealed')
    args.out.mkdir(exist_ok=True,parents=True)
    w,h=map(int,args.size.split('x'))
    with sync_playwright() as pw:
        instance=launch(pw)
        try:
            for skin in args.skins:
                exercise(instance,source,skin,w,h,args.out)
        finally:
            instance.close()
