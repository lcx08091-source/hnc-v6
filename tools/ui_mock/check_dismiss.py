"""回归遮罩二次触摸穿透，仅接受独立离线模拟预览。

python tools/ui_mock/check_dismiss.py preview.html
"""
import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

from check_matrix import launch, open_preview


def without_animation_api(page):
    page.evaluate("""() => {
      for(const mask of document.querySelectorAll('#scrim,#v6-scalpel-scrim'))
        Object.defineProperty(mask,'getAnimations',{value:undefined,configurable:true});
    }""")
    assert page.evaluate("!document.getElementById('scrim').getAnimations")


def check(browser, file, fallback=False):
    page, errors = open_preview(browser, file.read_text(encoding="utf-8"))
    assert page.evaluate("window.__HNC_MOCK_PREVIEW__ === true && motionTheme()==='liquid'")
    if fallback:
        without_animation_api(page)
    cdp = page.context.new_cdp_session(page)

    def rest():
        page.wait_for_function("""() => !SM.open && !SM.closing && !shSpring.raf &&
            !_mh.curDepth && !_mh.inFlight && !_mh.scheduled &&
            !$('#sheet').classList.contains('show') && getComputedStyle($('#scrim')).pointerEvents==='none'""")

    def dialog():
        page.evaluate("() => { confirmSheet('测试触摸', '点按遮罩取消'); }")
        page.wait_for_function("""() => _mh.curDepth===1 && !shSpring.raf &&
            $('#sheet').matches('.show:not(.closing)') && !$('#sheet').getAnimations().length""")
        assert page.evaluate("([x,y]) => document.elementFromPoint(x,y)===$('#scrim')", xy)

    page.locator("#dev-list .dev-h").first.tap()
    page.locator('#dev-list [data-act="apply-limit"]').first.wait_for()
    page.wait_for_function("() => !$('#dev-list .dev .fold').getAnimations().length")
    # Let the device row's own smooth scroll settle, then place the button under
    # the point where the user dismisses the prompt. Block clicks before the
    # business handler even when running this test against an unfixed preview.
    page.wait_for_timeout(420)
    xy = page.evaluate("""() => {
      const b=$('#dev-list [data-act="apply-limit"]');
      $('#p-devices').scrollTop += b.getBoundingClientRect().top - 425;
      const r=b.getBoundingClientRect(), x=Math.round(r.left+r.width/2), y=Math.round(r.top+r.height/2);
      if (b.disabled || !b.contains(document.elementFromPoint(x,y))) throw Error('Missing control');
      window.dismissTest={hits:[],downs:[]};
      window.addEventListener('pointerdown', e=>{
        if (e.clientX===x && e.clientY===y) dismissTest.downs.push([e.target.id,SM.closing]);
      },true);
      window.addEventListener('click', e=>{
        if (!e.target.closest('[data-act="apply-limit"]')) return;
        dismissTest.hits.push(e.type);
        e.stopImmediatePropagation();e.preventDefault();
      },true);
      return [x,y];
    }""")
    dialog()
    # Slow just the exit to keep the second physical tap in flight even on
    # headless Chromium without hardware compositing.
    page.evaluate("HNCMotion.set({speed:.25})")
    page.touchscreen.tap(*xy)
    page.touchscreen.tap(*xy)
    trace = page.evaluate("dismissTest")
    assert trace == {"downs":[["scrim", False], ["scrim", True]], "hits":[]}, trace
    # A third finger starts while the dialog still exits but lifts afterwards.
    cdp.send("Input.dispatchTouchEvent", {"type":"touchStart","touchPoints":[{"x":xy[0],"y":xy[1]}]})
    assert page.evaluate("dismissTest.downs.length===3 && dismissTest.downs[2][0]==='scrim'")
    page.evaluate("HNCMotion.reset()")
    rest()
    cdp.send("Input.dispatchTouchEvent", {"type":"touchEnd","touchPoints":[]})
    assert page.evaluate("!dismissTest.hits.length")
    print("PASS 遮罩双击及跨退场抬手均未触发下层控件", flush=True)

    dialog()
    assert page.evaluate("""() => {
      closeSheet(0);
      if (!SM.closing) return false;
      confirmSheet('重新打开', '检查返回栈');
      return !!$('#scrim.show') && !$('#scrim.dismissing');
    }""")
    page.wait_for_function("() => _mh.curDepth===1 && !_mh.inFlight && !shSpring.raf")
    page.go_back()
    rest()
    assert page.evaluate("S.page==='devices' && !document.documentElement.classList.contains('modal-open')")
    print("PASS 退场中重新打开与浏览器后退", flush=True)

    # The optional shared-origin reveal runs on the compositor. Reverse it
    # while the opening clip is still visible rather than waiting for rest.
    assert page.evaluate("""([x,y]) => {
      const previous=FX.morph, btn=$('#sig-pill');
      FX.morph=true;
      btn.dispatchEvent(new PointerEvent('pointerdown', {bubbles:true}));
      btn.dispatchEvent(new PointerEvent('pointerup', {bubbles:true}));
      btn.click();
      const anim=$('#sheet')._morphAnim;
      if (!anim) throw Error('Missing reveal');
      anim.pause(); anim.currentTime=90;
      closeSheet(0);
      FX.morph=previous;
      return SM.closing && anim.playbackRate<0 && document.elementFromPoint(x,y)===$('#scrim');
    }""", xy)
    rest()
    print("PASS 共享元素展开中反向收起，退场遮罩按时解除", flush=True)

    dialog()
    page.evaluate("() => { closeSheet(0); setLowFx(true,true); }")
    rest()
    dialog()
    assert page.evaluate("""() => {
      closeSheet(0);
      return !SM.closing && getComputedStyle($('#scrim')).pointerEvents==='auto';
    }""")
    rest()
    page.evaluate("setLowFx(false,true)")
    page.emulate_media(reduced_motion="reduce")
    page.wait_for_function("() => !motionOn()")
    dialog()
    page.touchscreen.tap(*xy)
    rest()
    assert page.evaluate("!dismissTest.hits.length")
    print("PASS 中途切换简化动效、CSS 退场及系统减少动态效果", flush=True)

    page.evaluate("$('#p-devices').scrollTop=0")
    page.tap(".dd-btn")
    assert page.locator(".dd.open").count()==1
    page.tap(".dd-btn")
    assert not page.locator(".dd.open").count()
    page.tap('#tabs [data-tab="apps"]')
    assert page.evaluate("S.page==='apps' && !$('#scrim.dismissing')")
    print("PASS 关闭后设备筛选菜单与底栏可正常点按", flush=True)

    page.emulate_media(reduced_motion="no-preference")
    page.wait_for_function("() => motionOn()")
    page.tap('#tabs [data-tab="vector"]')
    page.wait_for_function("() => vectorReady && !gliding.length")
    page.tap('[data-seg="v6-tab"] button[data-v=troubleshoot]')
    entry = page.locator('#p-vector [data-v6-act=open-scalpel][data-scope=all]').first
    entry.evaluate("el=>el.click()")
    page.wait_for_function("""() => _mh.curDepth===1 && $('#v6-scalpel-drawer.show')
        && !$('#v6-scalpel-drawer').getAnimations().length""")
    page.evaluate("() => { confirmSheet('连接详情', '取消后回到抽屉'); }")
    page.wait_for_function("() => _mh.curDepth===2 && !shSpring.raf")
    page.go_back()
    page.wait_for_function("""() => _mh.curDepth===1 && !SM.closing && !$('#scrim.dismissing')
        && $('#v6-scalpel-drawer.show')""")
    # Close and immediately reopen before the old hide timer can run.
    assert entry.evaluate("""el => {
      closeScalpelDrawer(false);
      if (document.elementFromPoint(32,34)!==$('#v6-scalpel-scrim')) return false;
      el.click();
      return !!$('#v6-scalpel-drawer.show');
    }""")
    page.wait_for_function("""() => _mh.curDepth===1 && !_mh.inFlight &&
        !$('#v6-scalpel-scrim.dismissing') && !$('#v6-scalpel-drawer').getAnimations().length""")
    page.evaluate("HNCMotion.set({speed:.25})")
    page.go_back()
    page.wait_for_function("() => !!$('#v6-scalpel-scrim.dismissing')")
    assert page.evaluate("document.elementFromPoint(32,34)===$('#v6-scalpel-scrim')")
    page.wait_for_function("() => $('#v6-scalpel-drawer').hidden && !$('#v6-scalpel-scrim.dismissing')")
    rest()
    assert page.evaluate("S.page==='vector' && !document.documentElement.classList.contains('modal-open')")
    assert not errors, errors
    page.close()
    print("PASS 连接抽屉二级弹窗、退场重开及逐层后退，无外部请求", flush=True)


def check_theme_exit(browser, file, fallback=False):
    """A change of theme must not leave a second, invisible exit transition."""
    page, errors = open_preview(browser, file.read_text(encoding="utf-8"))
    assert page.evaluate("window.__HNC_MOCK_PREVIEW__===true")
    if fallback:
        without_animation_api(page)
    page.set_default_timeout(12000)
    page.evaluate("setTheme('light')")
    page.wait_for_timeout(730)
    for style in ['alpha2', 'cyber', 'default', 'frosted', 'liquid']:
        page.tap('#tab-settings')
        page.wait_for_selector('#p-settings.on [data-tool=look]')
        page.wait_for_timeout(610)
        page.tap('#p-settings [data-tool=look]')
        page.wait_for_function("() => SM.open && !shSpring.raf && !$('#sheet')._morphAnim")
        page.tap(f'#sheet [data-style-pick="{style}"]')
        page.wait_for_function("value => motionTheme()===value", arg=style)
        page.wait_for_timeout(880)
        page.evaluate("""() => {
          const modal=$('#sheet'), scrim=$('#scrim'), tab=$('#tab-devices');
          const data=window.exitAudit={blocked:0,hidden:null,ready:null};
          modal.querySelector('.look-title [data-close]').addEventListener('click',()=>{
            const start=performance.now();
            function sample(){
              const time=Math.round(performance.now()-start);
              const bounds=tab.getBoundingClientRect();
              const top=document.elementFromPoint(bounds.left+bounds.width/2,bounds.top+bounds.height/2);
              const gone=(modal.getBoundingClientRect().top>=innerHeight ||
                getComputedStyle(modal).visibility==='hidden') && +getComputedStyle(scrim).opacity===0;
              if(gone && data.hidden===null)data.hidden=time;
              if(tab.contains(top)){
                data.ready=time;
                data.clear=gone;
                return;
              }
              if(gone)data.blocked++;
              if(time<5500)requestAnimationFrame(sample);
            }
            requestAnimationFrame(sample);
          },{once:true});
        }""")
        page.tap('#sheet .look-title [data-close]')
        page.wait_for_function('() => exitAudit.ready!==null')
        audit=page.evaluate('exitAudit')
        print('appearance exit', style, audit, flush=True)
        assert audit['clear'] and audit['blocked']<=2, (style, audit)
        page.tap('#tab-devices')
        page.wait_for_selector('#p-devices.on')
        page.wait_for_timeout(540)
    assert not errors, errors
    page.context.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preview", type=Path)
    parser.add_argument('--fallback', action='store_true',
                        help='Mask getAnimations on both scrims to simulate an older host')
    args=parser.parse_args()
    with sync_playwright() as p:
        browser = launch(p)
        try:
            check(browser, args.preview, args.fallback)
            check_theme_exit(browser, args.preview, args.fallback)
        finally:
            browser.close()
