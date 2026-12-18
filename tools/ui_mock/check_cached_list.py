"""Exercise device-list continuity in the actual offline mobile preview.

python tools/ui_mock/check_cached_list.py preview.html
"""
import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

from check_matrix import launch, open_preview


def check(browser, preview):
    page, errors = open_preview(browser, preview.read_text(encoding="utf-8"))
    # Keep the fixture fixed across go() calls. Leave scroll, animation,
    # event dispatch and all production list renderers on their real clocks.
    page.wait_for_function("""() => {
      if (!window.__HNC_MOCK_PREVIEW__ || !S.booted || booting || !tickN || pollBusy) return false;
      clearTimeout(pollT); stopSlowPolls(); window.schedulePoll=()=>{};
      return true;
    }""")
    page.evaluate("""() => {
      FX.list=true; applyMotion();
      const redraw=window.renderDevices, rows=window.renderDevList;
      window.writes={page:0, list:0};
      window.renderDevices=function(...args){writes.page++;return redraw(...args)};
      window.renderDevList=function(...args){writes.list++;return rows(...args)};
    }""")
    assert page.evaluate("motionTheme()==='liquid' && motionOn() && S.page==='devices'")
    failures = []

    def verify(title, passed, sample):
        print("PASS" if passed else "FAIL", title, sample, flush=True)
        if not passed:
            failures.append(title)

    def settled():
        page.wait_for_function("""() => !gliding.length && !enterT && !L.raf &&
          !$('#dev-list').getAnimations({subtree:true}).some(a =>
            a.playState==='running' && Number.isFinite(a.effect.getTiming().iterations))""")

    # The scope menu only changes the roster. The chart and bar must not
    # redraw during its exit, even if the user repeats an active choice.
    for key, updates in [('online_only',1), ('online_only',0), ('recent',1)]:
        settled()
        snap = page.evaluate("""key => {
          const page=writes.page, list=writes.list, chart=$('#spark'), dd=$('.dd-btn');
          dd.click();
          const row=$('[data-filter="'+key+'"]');
          row.click();
          const option=FILTERS.find(f=>f[0]===key);
          return [writes.page-page, writes.list-list, chart===$('#spark'), S.filter===key,
            $('.dd-menu .on')===row, $('.dd-btn span').textContent===option[1],
            dd.getAttribute('aria-label')==='设备过滤：'+option[2],
            dd.getAttribute('aria-expanded')==='false',
            $$('#dev-list > .dev').length===visibleDevs().length];
        }""", key)
        verify("过滤菜单仅刷新名单 "+key, snap[:2]==[0,updates] and all(snap[2:]), snap)

    def select(key):
        settled()
        return page.evaluate("""async key => {
          const before=writes.list;
          document.querySelector('[data-qpill="'+key+'"]').click();
          await new Promise(r=>requestAnimationFrame(r));
          const shown=$$('#dev-list > .dev');
          const moving=shown.filter(row=>row._moveRow?.playState==='running');
          const entering=shown.filter(row=>row._entrance?.playState==='running');
          return {renders:writes.list-before, moves:moving.length, enters:entering.length,
                  filter:S.qpill, count:shown.length};
        }""", key)

    for key in ("blocked", "all"):
        result = select(key)
        verify("筛选只执行一组动画 " + key,
               result["filter"] == key and result["count"] > 0 and
               result["renders"] == 1 and result["moves"] == 0 and result["enters"] > 0, result)
    same = select("all")
    verify("重复点击不重绘", not (same["renders"] or same["moves"] or same["enters"]), same)
    # The search and quick-filter paths can interrupt each other before
    # the next animation frame. Both must keep a single active row motion.
    for first in ("search", "pill"):
        settled()
        result = page.evaluate("""first => {
          const q=$('#q'), mac=$$('#dev-list > .dev')[1].dataset.dev;
          const search=()=>{q.value=mac;q.dispatchEvent(new Event('input',{bubbles:true}))};
          const pill=()=>$('[data-qpill="'+(S.qpill==='all'?'online':'all')+'"]').click();
          const row=()=>$('#dev-list > .dev[data-dev="'+mac+'"]');
          (first==='search'?search:pill)();
          const initial=(first==='search'?row()._moveRow:row()._entrance)?.playState;
          (first==='search'?pill:search)();
          const moves=[row()._moveRow,row()._entrance].filter(a=>a?.playState==='running');
          return {initial,active:moves.length,count:$$('#dev-list > .dev').length};
        }""", first)
        verify("搜索和快速筛选互相打断 " + first,
               result["initial"] == "running" and result["active"] == result["count"] == 1, result)
        page.evaluate("""() => {
          const q=$('#q');q.value='';q.dispatchEvent(new Event('input',{bubbles:true}));
        }""")
    page.evaluate("FX.list=false")
    no_stagger = select("blocked")
    verify("关闭错峰仍保留单次行过渡",
           no_stagger["moves"] > 0 and not no_stagger["enters"], no_stagger)
    select("online")
    settled()

    # Compare the rendered rows and their identities after a hidden page
    # receives a live update. Rates alone must not rebuild the cached list.
    for scenario in ("unchanged", "rates", "roster"):
        page.evaluate("""() => {
          window.prior={rows:$$('#dev-list > .dev'), body:$('#dev-list'), hero:$('#spark')};
          go('stats');
        }""")
        settled()
        result = page.evaluate("""scenario => {
          const on=S.devices.find(d=>d.online), off=S.devices.find(d=>!d.online);
          if (scenario==='rates') on.rx+=123456;
          if (scenario==='roster') {
            on.online=false; off.online=true;
            S.devices.find(d=>d.online && d!==off).name='已更新的设备名';
          }
          writes.page=writes.list=0;
          go('devices');
          const current=$$('#dev-list > .dev'), expected=visibleDevs();
          const correct=current.length===expected.length && expected.every(d =>
            current.some(row=>row.dataset.dev===d.mac && row.querySelector('.nm').textContent===d.name));
          return {...writes, correct,
            preserved:prior.body===$('#dev-list') && prior.hero===$('#spark') &&
              prior.rows.every(row=>!expected.some(d=>d.mac===row.dataset.dev) || current.includes(row)),
            animated:current.some(row=>row._moveRow?.playState==='running' || row._entrance?.playState==='running')};
        }""", scenario)
        verify("缓存设备页 " + scenario, result["correct"] and result["preserved"] and
               not result["animated"] and not result["page"] and
               result["list"] == int(scenario == "roster"), result)
        settled()

    # Interrupt the browser's smooth scroll on its first real movement.
    # Keep sampling past the normal completion time to catch delayed jumps.
    drift = page.evaluate("""() => new Promise((resolve,reject)=>{
      const pg=$('#p-devices'), button=$('[aria-controls=gops]');
      const timeout=setTimeout(()=>reject(Error('Operation panel did not auto-scroll')),5000);
      function moving(){
        if (pg.scrollTop<1) return;
        pg.removeEventListener('scroll',moving);
        clearTimeout(timeout);
        const before=pg.scrollTop;
        button.click();
        setTimeout(()=>resolve({before,after:pg.scrollTop,open:S.open.gops}),750);
      }
      pg.addEventListener('scroll',moving);
      button.click();
    })""")
    verify("收起操作面板立即中止自动滚动",
           not drift["open"] and 0 < drift["before"] < 260 and
           abs(drift["before"] - drift["after"]) <= 1, drift)
    assert not errors, errors
    page.close()
    assert not failures, failures


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preview", type=Path)
    args = parser.parse_args()
    with sync_playwright() as p:
        browser = launch(p)
        try:
            check(browser, args.preview)
        finally:
            browser.close()
