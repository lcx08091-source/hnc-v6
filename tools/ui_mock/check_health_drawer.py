"""Verify that folding one health report cannot conceal a new fault.

python tools/ui_mock/check_health_drawer.py standard.html focus.html out_dir
The test changes a paused simulation in a disposable page, without a service.
"""
import argparse
import json
from pathlib import Path

from check_matrix import SKINS, launch, open_preview, sync_playwright


TOGGLE = '#p-vector [data-v6-act=toggle-health]'
DRAWER = '#v6-health-drawer'


def exercise(browser, source, folder, layout, skin):
    page, errors = open_preview(browser, source, freeze_time=1797568337)
    page.emulate_media(reduced_motion='reduce')
    page.evaluate("s=>{setStyle(s); setTheme('dark')}", skin)
    page.tap('#tab-vector')
    button = page.locator(TOGGLE)
    button.wait_for()
    # pause() takes one last reading. Wait for it to finish, then hold
    # background polls in this disposable page while feeding each report.
    page.wait_for_function("""() => {
        if (!HNCMock.paused || !S.booted || pollBusy ||
                typeof v6RefreshHeroDom!=='function') return false;
        clearTimeout(pollT);
        stopSlowPolls();
        return true;
    }""")
    assert page.evaluate('focusLayout()') == (layout == 'focus')
    data = {}

    def report(kind):
        page.evaluate("""kind=>{
            const unknown = kind==='unknown';
            S.coreHealthy = kind!=='engine-and-core';
            S.vectorSyncState='ok';
            S.coreSyncErr=null;
            S.workLanes={};
            S.coreSnap=unknown ? null : {observedAt:Date.now(),ttlMs:60000};
            S.bulkheads=unknown ? null : {
                dataplane:{healthy:!kind.startsWith('engine')},
                dpi_shm:{healthy:kind!=='dpi'},
                android_bridge:{healthy:true},storage:{healthy:true}
            };
            v6RefreshHeroDom();
        }""", kind)

    def check(name, expanded, explicit=False):
        value=button.evaluate("""el=>{
            const drawer=document.getElementById(el.getAttribute('aria-controls'));
            return {expanded:el.getAttribute('aria-expanded'),visible:!!drawer?.offsetHeight,
                explicit:V6.healthOpen,label:el.innerText,detail:drawer?.innerText};
        }""")
        assert value['visible'] == expanded, (layout,skin,name,value)
        assert value['expanded'] == str(expanded).lower(), (layout,skin,name,value)
        assert value['explicit'] == explicit, (layout,skin,name,value)
        data[name]=value
        if skin == 'liquid' and name in ('initial','same','changed','healthy'):
            page.screenshot(path=folder/f'{layout}-{name}.png')

    try:
        report('unknown')
        check('initial',True)
        button.tap()
        check('fold',False)
        report('unknown')
        check('same',False)
        report('engine')
        check('changed',True)
        button.tap()
        report('engine')
        check('same-engine',False)
        report('engine-and-core')
        check('new-core',True)
        button.tap()
        report('dpi')
        check('different-engine',True)
        button.tap()
        report('healthy')
        check('healthy',False)
        report('dpi')
        check('recurrence',True)
        button.tap()
        button.tap()
        check('explicit',True,True)
        report('healthy')
        check('user-reading',True,True)
        button.tap()
        report('healthy')
        check('closed',False)
        assert not errors,errors
        print('PASS', layout, skin, len(data), 'health states', flush=True)
        return data
    finally:
        page.context.close()


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for field in ('standard','focus','out'):
        parser.add_argument(field,type=Path)
    args=parser.parse_args()
    args.out.mkdir(exist_ok=True,parents=True)
    results={}
    with sync_playwright() as p:
        browser=launch(p)
        try:
            for layout,skins in [('standard',SKINS),('focus',['liquid'])]:
                source=getattr(args,layout).read_text()
                for skin in skins:
                    results[f'{layout}-{skin}']=exercise(browser,source,args.out,layout,skin)
        finally:
            browser.close()
    (args.out/'health.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
