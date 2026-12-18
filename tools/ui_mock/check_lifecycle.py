"""Cycle the real preview repeatedly and measure retained browser resources.

Run with an isolated Chromium tab. Explicit GC reduces scheduling noise. The
heap counters exclude textures, the compositor and most native allocations.
"""
import argparse
import json
from pathlib import Path
from statistics import median

from check_matrix import launch, open_preview, sync_playwright
from check_optics import wait

DRIVE = """async n => {
  const sleep = ms=>new Promise(done=>setTimeout(done,ms));
  const state = () => ({
    canvas:document.querySelectorAll('#hnc-optics').length,
    filter:document.querySelectorAll('#dock-bend').length,
    edges:document.querySelectorAll('#lg-scroll-edge').length,
    wallpaper:document.querySelectorAll('#hnc-wallpaper .wp-img').length,
    rasters:document.querySelectorAll('.wp-img canvas').length,
    path:HNCOptics.info.path,
    style:motionTheme(),
    active:document.querySelectorAll('.page.on').length
  });
  const samples=[];
  if(!window.__HNC_MOCK_PREVIEW__ || !HNCMock.paused) throw Error('offline preview required');
  go('apps');
  await sleep(100);
  go('vector');
  await sleep(110);
  go('stats');
  await sleep(100);
  go('settings');
  await sleep(380);
  setTheme('light');
  setStyle('alpha2');
  await sleep(125);
  samples.push(state());
  setStyle('cyber');
  await sleep(90);
  samples.push(state());
  setStyle('default');
  await sleep(90);
  samples.push(state());
  setStyle('frosted');
  await sleep(150);
  samples.push(state());
  setTheme('dark');
  go('devices');
  setStyle('liquid');
  setLgScope(n%2?'full':'controls');
  setWpBlur(3,true);
  await sleep(100);
  setWpBlur(17,true);
  await sleep(140);
  setWpBlur(0,true);
  setLgScope('controls');
  await sleep(850);
  samples.push(state());
  return samples;
}"""


def run(browser, preview, cycles, report):
    page, errors = open_preview(browser, preview.read_text(), scale=1)
    cdp = page.context.new_cdp_session(page)
    alerts = []
    def notice(message):
        if 'Too many active WebGL' in message.text or 'CONTEXT_LOST' in message.text:
            alerts.append(message.text[:180])
    page.on('console',notice)
    wait(page, "HNCOptics.info.path==='webgl' && document.documentElement.hasAttribute('data-wp-ready')")
    # Give lazy renderers and the first snapshot time to populate each
    # cached pane. The deliberately interrupted glides below are shorter
    # than the first-load debounce on a slow compositor.
    for route in ['apps','vector','stats','settings','devices']:
        page.tap('#tab-'+route)
        page.wait_for_selector('#p-'+route+'.on > .wrap')
        wait(page, "!gliding.length && !enterT")
        page.wait_for_timeout(1100)
    rows = []
    for n in range(1,cycles+1):
        states = page.evaluate(DRIVE,n)
        for state in states:
            assert state['canvas']<=1 and state['edges']<=1 and state['filter']<=1, state
            assert state['wallpaper']==2 and state['rasters']<=2 and state['active']==1, state
            if state['style']!='liquid':
                assert state['canvas']==state['edges']==0, state
        wait(page, "HNCOptics.info.path==='webgl' && !gliding.length")
        page.wait_for_timeout(550)
        for _ in range(2):
            cdp.send('HeapProfiler.collectGarbage')
            page.wait_for_timeout(70)
        js = cdp.send('Runtime.getHeapUsage')
        row = cdp.send('Memory.getDOMCounters')
        row.update(cycle=n, usedKiB=int(js['usedSize']/1024),
                   backingKiB=int(js.get('backingStorageSize',0)/1024))
        row.update(page.evaluate("""()=>({
          dom:document.getElementsByTagName('*').length,
          panes:Array.from(document.querySelectorAll('.page'),p=>p.getElementsByTagName('*').length),
          objects:document.querySelectorAll('filter,canvas').length,
          pressures:document.querySelectorAll('[data-pressure]').length,
          masks:document.querySelectorAll('[data-refract]').length,
          path:HNCOptics.info.path, draws:HNCOptics.info.draws
        })"""))
        print(n, {k:row[k] for k in ['usedKiB','nodes','dom','jsEventListeners','objects','masks','panes']},flush=True)
        assert row['pressures']==0 and row['path']=='webgl'
        rows.append(row)
    page.wait_for_timeout(900)
    idle=page.evaluate('HNCOptics.info.draws')-rows[-1]['draws']
    report.parent.mkdir(exist_ok=True,parents=True)
    def growth(key):
        return round(median(r[key] for r in rows[-3:])-median(r[key] for r in rows[1:4]),1)
    growths = {k:growth(k) for k in ['usedKiB','nodes','dom','jsEventListeners','objects']}
    data=dict(samples=rows, browser=browser.version, change=growths, idleDraws=idle, errors=errors, warnings=alerts)
    report.write_text(json.dumps(data,ensure_ascii=False,indent=2))
    print('change',growths, 'idle draws',idle, 'errors',errors,'warnings',alerts,flush=True)
    assert not alerts and not errors
    assert idle==0 and growths['objects']<=1
    assert growths['jsEventListeners']<15 and growths['nodes']<240
    cdp.detach()
    page.context.close()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('preview',type=Path)
    parser.add_argument('report',type=Path)
    parser.add_argument('--cycles',type=int,default=12)
    args=parser.parse_args()
    if args.cycles<7:
        parser.error('at least 7 cycles required')
    with sync_playwright() as pw:
        instance=launch(pw)
        try:
            run(instance,args.preview,args.cycles,args.report)
        finally:
            instance.close()
