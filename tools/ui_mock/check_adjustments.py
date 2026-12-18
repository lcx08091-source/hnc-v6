"""Benchmark appearance inputs with a fixed sequence of DOM events.

Run on an idle host, using self-contained previews with the same photograph.
This measures browser event and presentation scheduling, not phone scan-out.
"""
import argparse
import json
from pathlib import Path
from statistics import median

from check_matrix import PACKAGED, launch, open_preview, sync_playwright, wallpaper
from check_optics import wait

DRIVE = """async task=>{
  if(!window.HNCMock || !window.__HNC_MOCK_PREVIEW__) throw Error('offline mock only');
  const input = document.getElementById('appearance-'+task);
  const el = input.getBoundingClientRect(), cx = el.left+el.width/2, cy = el.top+el.height/2;
  if(document.elementFromPoint(cx,cy)!==input) throw Error('slider obscured: '+task+' '+cy);
  const sleep=ms=>new Promise(done=>setTimeout(done,ms));
  const frames=[], events=[], tasks=[];
  const observer=new PerformanceObserver(list=>{
    for(const entry of list.getEntries())tasks.push(entry.duration);
  });
  observer.observe({type:'longtask'});
  let id;
  const tick=t=>{frames.push(t); id=requestAnimationFrame(tick)};
  id=requestAnimationFrame(tick);
  const start=performance.now();
  const updates=HNCOptics.info.uploads;
  const writes=HNCOptics.info.draws;
  for(let i=1;i<=24;i++){
    await sleep(Math.max(0,start+i*30-performance.now()));
    const before=performance.now();
    input.value=i*(task==='tint'?4:1);
    input.dispatchEvent(new Event('input',{bubbles:true}));
    events.push(performance.now()-before);
  }
  input.dispatchEvent(new Event('change',{bubbles:true}));
  const elapsed=performance.now()-start;
  await sleep(820);
  cancelAnimationFrame(id);
  observer.disconnect();
  const deltas=frames.slice(1).map((x,i)=>x-frames[i]);
  const quantile=(a,x)=>[...a].sort((p,q)=>p-q)[Math.ceil(x*a.length)-1];
  const round=n=>Math.round(n*10)/10;
  const value=task==='tint'?S.glassTint:task==='blur'?S.wpBlur:S.wpDim;
  if(+input.value!==value || value!==(task==='tint'?96:24)) throw Error('stale slider');
  if(!document.querySelector('[data-wp-ready]') ||
     document.querySelectorAll('.wp-img[style]').length!==2)throw Error('wallpaper layer count');
  const active=[...document.querySelectorAll('.wp-img')].filter(el=>el.style.opacity==='1');
  if(active.length!==1)throw Error('incorrect visible layer count');
  if(active[0].style.backgroundImage==='none' && !active[0].querySelector('canvas:not([hidden])')){
    throw Error('blank wallpaper');
  }
  return {input:task, final:value, target_ms:720, sequence_ms:round(elapsed),
    event_p50_ms:round(quantile(events,.5)), event_p95_ms:round(quantile(events,.95)),
    long_tasks:tasks.length, longest_ms:round(Math.max(0,...tasks)), frames:frames.length,
    raf_max_ms:round(Math.max(...deltas)), uploads:HNCOptics.info.uploads-updates,
    draws:HNCOptics.info.draws-writes};
}"""


def measure(browser, preview, task, scale, photo=None):
    page, errors = open_preview(browser, preview.read_text(), scale=scale)
    try:
        wait(page, "document.documentElement.hasAttribute('data-wp-ready')")
        if photo:
            wallpaper(page, Path('.'), photo)
            page.evaluate("setGlassTint(38); setWpDim(12); setLgVariant('prism')")
            assert page.evaluate("key => S.wpId===key && +S.glassTint===38 && +S.wpDim===12", photo)
        page.evaluate("setStyle('liquid');setTheme('dark');setWpBlur(0,true);go('settings')")
        trigger = page.locator('#p-settings.on [data-key=scard-look]:visible').first
        trigger.wait_for()
        page.wait_for_timeout(720)
        trigger.tap()
        field = page.locator('#appearance-'+task)
        field.wait_for(state='attached')
        page.wait_for_timeout(740)
        field.evaluate("n=>n.scrollIntoView({block:'center',behavior:'instant'})")
        page.wait_for_timeout(600)
        result = page.evaluate(DRIVE, task)
        assert not errors, errors
        return result
    finally:
        page.context.close()


def run(pw, args):
    if args.runs < 1:
        raise ValueError("at least one run required")
    samples = []
    browser = launch(pw)
    try:
        for run_index in range(args.runs):
            order = args.preview if run_index % 2 == 0 else args.preview[::-1]
            for task in args.inputs:
                for html in order:
                    result = measure(browser, html, task, args.dpr, args.match_photo)
                    samples.append(dict(file=html.name, run=run_index+1, **result))
                    print(html.name, task, result['sequence_ms'], 'ms', result['long_tasks'], 'long tasks', flush=True)
        metrics = ['sequence_ms','event_p50_ms','event_p95_ms','long_tasks','raf_max_ms','uploads']
        summary = {}
        for preview in args.preview:
            summary[preview.name] = {}
            for task in args.inputs:
                rows = [s for s in samples if s['input'] == task and s['file'] == preview.name]
                summary[preview.name][task] = {k: median(r[k] for r in rows) for k in metrics}
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(dict(browser=browser.version, dpr=args.dpr, photo=args.match_photo,
                                             samples=samples, medians=summary), indent=2))
    finally:
        browser.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('preview', nargs='+', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--inputs', nargs='+', choices=['blur', 'dim', 'tint'], default=['blur', 'dim', 'tint'])
    parser.add_argument('--runs', type=int, default=1)
    parser.add_argument('--match-photo', choices=PACKAGED, help='Use the same built-in photo and tint in both layouts')
    parser.add_argument('--dpr', type=float, default=2)
    with sync_playwright() as pw:
        run(pw, parser.parse_args())
