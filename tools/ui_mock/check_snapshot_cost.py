"""Compare complete mock snapshots using two sealed builds from the same review.

Only the embedded mock and its ledger run, offline, in Chromium. Use one fixed
timeline and deterministic radio samples. Measure synchronous generation plus
response copying separately from the latency timer, UI work and JSON comparison.
Use check_simulation.js to exercise the actual app and normal request machinery.
"""
import argparse
import hashlib
import json
import math
import statistics
from pathlib import Path

from playwright.sync_api import sync_playwright

from check_matrix import launch


BOOT = """
window.__HNC_MOCK_PREVIEW__=true;
window.clockMs=Date.UTC(2026,11,18,15,59,41);
Date.now=()=>window.clockMs;
let seed=39407;
Math.random=()=>((seed=Math.imul(seed,1664525)+1013904223>>>0)/4294967296);
function HttpError(msg,status,body) { return Object.assign(new Error(msg),{status,body}); }
"""

EXERCISE = """async () => {
  const times=[], checks=[];
  const read=path=>requestMock('GET','/api/'+path);
  const action=(action,params)=>requestMock('POST','/api/action',{action,params});
  const mac='b2:39:7a:1f:ce:16';
  const host=mode=>action('self_firewall_set',{uid:10234,mode});
  const bytes=new TextEncoder();
  async function check(value) {
    const hash=await crypto.subtle.digest('SHA-256',bytes.encode(JSON.stringify(value)));
    checks.push(Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,'0')).join(''));
  }
  function snapshot() {
    const start=performance.now();
    const sync=read('vector_sync');
    times.push(+(performance.now()-start).toFixed(3));
    if(sync.live.hotspot_flows!==sync.scalpel.hotspot_flows ||
       sync.live.host_flows!==sync.scalpel.host_flows ||
       sync.live.devices_sig!==sync.devices_sig ||
       sync.live.rx_bps!==sync.devices.reduce((n,d)=>n+d.rx_bps,0))
      throw Error('inconsistent snapshot #'+sync.seq);
    return sync;
  }
  // Cross midnight and sample automatic arrival and departure of devices.
  for(let i=0;i<96;i++) {
    const s=snapshot();
    await check(s);
    window.clockMs+=1010;
  }
  // Several writes in the same second should be visible to the very next read.
  for(const change of [
    ()=>action('app_limit_set',{mac,app_id:'youtube',down_mbps:'.2'}),
    ()=>action('quota_set',{mac,daily_gb:'.001',action:'throttle'}),
    ()=>action('quota_clear',{mac}), ()=>action('bl_add',{mac}), ()=>action('bl_del',{mac}),
    ()=>host('block_cleartext'), ()=>host('block_cellular'), ()=>host('block_all'), ()=>host('allow'),
    ()=>action('hotspot_stop',{}), ()=>action('hotspot_start',{})
  ]) {
    change();
    const s=snapshot(), apps=read('local_apps/traffic?period=boot&include_system=0');
    const hg=s.host_guardian;
    if(hg.total_rx_bps!==apps.summary.total_rx_bps || hg.total_tx_bps!==apps.summary.total_tx_bps ||
       hg.tracked_apps!==apps.apps.length) throw Error('guardian summary #'+s.seq);
    await check([s,apps,read('live?devices=1'),read('devices'),read('run_status')]);
  }
  // Use a non-system app with a mix of cleartext, DNS and TLS connections.
  const uid=10294;
  for(const mode of ['allow','block_cleartext','block_cellular','block_all','allow']) {
    action('self_firewall_set',{uid,mode});
    const s=snapshot();
    const flows=s.scalpel.flows.filter(f=>f.uid===uid);
    const rate=net=>read('local_apps/traffic?net='+net).apps.find(a=>a.uid===uid);
    const cell=rate('cell'), wifi=rate('wifi'), all=rate('all');
    const clear=flows.some(f=>f.dport===80);
    if ((mode==='allow' && (!clear || !cell.total_bps || !wifi.total_bps)) ||
        (mode==='block_cleartext' && (clear || !flows.some(f=>f.dport===443))) ||
        (mode==='block_cellular' && (cell.total_bps || !wifi.total_bps)) ||
        (mode==='block_all' && (flows.length || all.total_bps)))
      throw Error('incorrect simulated mode '+mode);
    if(cell.rx_bps+wifi.rx_bps!==all.rx_bps || cell.tx_bps+wifi.tx_bps!==all.tx_bps ||
       all.active_conns!==flows.length) throw Error('network split '+mode);
    await check([s,cell,wifi,all]);
  }
  // Serialisation must keep every consumer independent, including repeats
  // of a nested object within a single aggregated response.
  const first=snapshot();
  first.live.thermo.battery.temp_c=-1;
  first.scalpel.flows[0].flow_key='changed';
  const next=snapshot();
  if(first.thermo.battery.temp_c===-1 || first.v6.scalpel.flows[0].flow_key==='changed' ||
      next.live.thermo.battery.temp_c===-1 || next.scalpel.flows[0].flow_key==='changed')
    throw Error('mutation leaked across response sections or reads');
  return {checks, timing_ms:times.slice(8,96)};
}"""


def extracted(file):
    data = file.read_text()
    if "connect-src 'none'" not in data or "window.__HNC_MOCK_PREVIEW__=true" not in data:
        raise ValueError('Expected a sealed offline mock')
    meta = data.split('window.__HNC_MOCK_META = ', 1)[1].split(';', 1)[0]
    boot = BOOT + 'window.__HNC_MOCK_META=' + json.dumps(json.loads(meta)) + ';\n'

    def script(name):
        start = data.index('<script>/* tools/ui_mock/' + name + '.js */') + len('<script>')
        return data[start:data.index('</script>', start)]

    fake = script('fake_api')
    marker = '  window.req = function (method, path, body) {'
    if fake.count(marker) != 1 or 'resolve(clone(route(method, path, body)))' not in fake:
        raise ValueError('Check the mock request boundary before measuring')
    immediate = '  window.requestMock = (method,path,body) => clone(route(method,path,body));'
    return '<!doctype html><script>' + boot + script('traffic') + '</script><script>' + fake.replace(
        marker, immediate + '\n' + marker) + '</script>'


def measure(browser, file):
    page = browser.new_page(offline=True, timezone_id='Asia/Shanghai')
    errors = []
    url = 'https://mock-cost.invalid/'
    data = extracted(file)
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.route('**/*', lambda route: route.fulfill(body=data, content_type='text/html;charset=utf-8')
               if route.request.url == url else route.abort())
    try:
        page.goto(url)
        if errors:
            raise RuntimeError(errors)
        result = page.evaluate(EXERCISE)
        if errors:
            raise RuntimeError(errors)
        times = sorted(result['timing_ms'])
        result.update(file=file.name, sha256=hashlib.sha256(file.read_bytes()).hexdigest(),
                      median_ms=round(statistics.median(times), 3), p95_ms=times[math.ceil(len(times)*.95)-1])
        return result
    finally:
        page.context.close()


def run(args):
    with sync_playwright() as p:
        browser = launch(p)
        try:
            report = {'chromium': browser.version, 'results': []}
            for i in range(args.runs):
                for file in (args.files if i % 2 == 0 else reversed(args.files)):
                    result = measure(browser, file)
                    if report['results']:
                        base = report['results'][0]['checks']
                        if len(base) != len(result['checks']):
                            raise AssertionError('Different snapshot counts')
                        for n, (a, b) in enumerate(zip(base, result['checks'])):
                            if a != b:
                                raise AssertionError(('different snapshot', file.name, n))
                    print(file.name, i+1, 'snapshots', len(result['checks']), 'median', result['median_ms'],
                          'P95', result['p95_ms'], flush=True)
                    report['results'].append(result)
                    args.out.write_text(json.dumps(report, indent=2))
        finally:
            browser.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('files', type=Path, nargs='+')
    parser.add_argument('--runs', type=int, default=3)
    parser.add_argument('--out', type=Path, default=Path('mock-cost.json'))
    opts = parser.parse_args()
    if opts.runs < 1:
        parser.error('--runs must be positive')
    run(opts)
