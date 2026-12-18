"""Touch and keyboard checks for the sealed, offline Focus review.

    node tools/ui_mock/build.js --sealed --layout=focus focus.html
    python tools/ui_mock/check_focus.py focus.html out/focus

The critical path runs at every requested size. The longer walk through all
the menu actions, themes, and reset runs once at the first size. The viewport
resize approximates a keyboard inset. It does not replace Android validation.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from check_matrix import ROUTES, SKINS, launch, open_preview, sync_playwright
from check_optics import wait as wait_for

READY = """() => S.booted && S.devLoaded && HNCMock.paused &&
    !S.devicesStale && !S.rulesStale && $('#roster-options')"""
IDLE = """() => !L.raf && !L.down && !L.drag && !gliding.length &&
    !$('#tabbar').getAnimations().length && !$('#device-finder').getAnimations().length"""
DIALOG = """() => $('#sheet.show') && !shSpring.raf && !SM.closing &&
    !$('#sheet').getAnimations().length && !_mh.scheduled && !_mh.inFlight &&
    _mh.curDepth === 1 && history.state?.hncModalDepth === 1"""
CLOSED = """() => !$('#sheet.show') && !SM.closing && !shSpring.raf &&
    !_mh.curDepth && !_mh.scheduled && !_mh.inFlight &&
    getComputedStyle($('#scrim')).pointerEvents === 'none'"""
LAYOUT = """() => {
    const rect = s => $(s).getBoundingClientRect();
    const nav = rect('#tabbar'), search = $('#device-finder'), b = rect('#device-finder');
    const dock = rect('#tabs [aria-selected=true]'), lens = rect('#lens');
    const route = $('.page.on'), sh = $('#sheet-body');
    const hasSearch = getComputedStyle(search).visibility === 'visible' && b.width > 0;
    return {
        layout:document.documentElement.dataset.layout, theme:motionTheme(),
        mode:document.documentElement.dataset.theme, route:route.dataset.page,
        tabs: $$('#tabs [data-tab]').length,
        visible:!search.disabled && hasSearch,
        searchWidth:b.width, tabWidth:dock.width,
        trackWidth:nav.width, space:b.left-nav.right,
        lensOffset:Math.abs((dock.left+dock.right-lens.left-lens.right)/2),
        within:nav.left>=-1 && nav.right<=innerWidth+1 && nav.bottom<=innerHeight+1 &&
            (!hasSearch || (b.right<=innerWidth+1 && b.bottom<=innerHeight+1)),
        overflow: Math.max(route.scrollWidth-route.clientWidth,
            $('#sheet.show') ? sh.scrollWidth-sh.clientWidth : 0)
    };
}"""


def drag(page, start, end, cancel=False):
    """Dispatch an actual touch sequence, including native pointer cancellation."""
    def center(selector):
        box = page.locator(selector).first.bounding_box()
        return box['x'] + box['width'] / 2, box['y'] + box['height'] / 2

    x, y = center(start)
    tx, ty = center(end) if isinstance(end, str) else (x, y + end)
    cdp = page.context.new_cdp_session(page)
    try:
        for i in range(9):
            if i:
                page.wait_for_timeout(33)
            point = {'id': 1, 'x': x + (tx-x)*i/8, 'y': y + (ty-y)*i/8}
            cdp.send('Input.dispatchTouchEvent',
                     {'type': 'touchMove' if i else 'touchStart', 'touchPoints': [point]})
        # Let the finger come to rest before lifting. Sending all eight
        # positions as a fling can consume the next unrelated tap in Blink.
        # Rapid interruptions are covered separately by check_lift.py.
        if not cancel:
            page.wait_for_timeout(100)
        cdp.send('Input.dispatchTouchEvent',
                 {'type': 'touchCancel' if cancel else 'touchEnd', 'touchPoints': []})
        page.evaluate("() => new Promise(ok => requestAnimationFrame(() => requestAnimationFrame(ok)))")
    finally:
        cdp.detach()


def check(browser, html, out, size, deep=False):
    width, height = map(int, size.split('x'))
    out = out / size
    out.mkdir(exist_ok=True, parents=True)
    page, errors = open_preview(browser, html, width=width, height=height, freeze_time=1797568337)
    page.set_default_timeout(12500)
    state = {'size': size, 'browser': browser.version, 'views': {}, 'checks': [],
             'keyboard': {}, 'errors': errors}
    wait = page.wait_for_function
    evaluate = page.evaluate

    def tap(selector):
        page.locator(selector).first.tap()

    def view(name):
        # Resize and contact feedback may outlive the initiating click. A
        # shrinking finder is intentionally not a hit target during IME entry.
        wait(IDLE)
        result = evaluate(LAYOUT)
        state['views'][name] = result
        page.screenshot(path=out/(name + '.png'))
        assert result['overflow'] <= 1 and result['within'], (name, result)
        assert result['tabs'] == 5 and result['tabWidth'] >= 43, (name, result)
        if result['visible']:
            assert result['space'] >= 3 and result['searchWidth'] >= 44, (name, result)
        assert result['lensOffset'] <= 1, (name, result)
        assert not errors, errors
        return result

    def roster():
        rows = page.locator('#dev-list > .dev').count()
        label = int(page.locator('#roster-count').inner_text())
        assert rows == label, (rows, label)
        return rows

    def done(label):
        state['checks'].append(label)
        print(f'PASS {size} {label}', flush=True)

    def modal(selector):
        tap(selector)
        wait(DIALOG)

    def close():
        page.keyboard.press('Escape')
        wait(CLOSED)

    def keyboard(key):
        # Start at the dialog itself, then cross both tab boundaries.
        assert evaluate("$('#sheet').getAttribute('aria-label') && $('#sheet').getAttribute('aria-modal')==='true'")
        inside = [evaluate("$('#sheet').contains(document.activeElement)")]
        for direction in ('Tab', 'Shift+Tab', 'Shift+Tab', 'Tab'):
            page.keyboard.press(direction)
            inside.append(evaluate("$('#sheet').contains(document.activeElement)"))
        state['keyboard'][key] = inside
        assert all(inside), state['keyboard']

    def go(route):
        tap('#tabs [data-tab=' + route + ']')
        wait('() => S.page === "' + route + '"')
        return view('tab-' + route)

    def action(command):
        modal('#roster-more')
        if command in ('clear-all', 'release', 'clean-offline'):
            modal('#sheet [data-focus-command=maintenance]')
        tap('#sheet ' + ('[data-tool=hotspot]' if command == 'hotspot' else
                         '[data-act=' + command + ']'))

    def switch_layout(name):
        tap('#mode-pill')
        tap('#lab-layout [data-layout-pick=' + name + ']')
        tap('#lab-close')
        result = view('layout-' + name)
        assert result['layout'] == name and result['visible'] == (name == 'focus')
        assert page.locator('#q').input_value() == 'iphone'

    def switch_skin(name):
        tap('#mode-pill')
        page.locator('#lab-style').select_option(name)
        wait('() => motionTheme() === "' + name + '"')
        tap('#lab-close')
        wait(IDLE)
        page.wait_for_timeout(430)

    try:
        assert evaluate("window.__HNC_MOCK_PREVIEW__ === true && !!window.HNCMock && focusLayout()")
        wait(READY)
        initial = view('start')
        assert initial['visible'] and initial['route'] == 'devices'
        total = roster()
        assert total >= 10
        # A staged filter must survive dismissals without applying a partial choice.
        before = evaluate('[S.filter,S.qpill]')
        modal('#roster-options')
        view('filters')
        keyboard('filter')
        tap('#sheet [data-choice=blocked]')
        assert evaluate('[S.filter,S.qpill]') == before
        assert evaluate('history.state && history.state.hncModalDepth === 1')
        page.go_back(wait_until='commit')
        wait(CLOSED)
        assert evaluate('[S.filter,S.qpill]') == before and roster() == total
        assert evaluate("document.activeElement === $('#roster-options')")
        modal('#roster-options')
        tap('#sheet [data-choice=online_only]')
        tap('#sheet [data-choice=shaped]')
        count = int(page.locator('#sheet [data-choice=shaped] b').inner_text())
        tap('#sheet [data-focus-command=apply]')
        wait(CLOSED)
        assert 0 < count < total and count == roster()
        assert evaluate('[S.filter,S.qpill]') == ['online_only', 'shaped']
        view('filtered')
        modal('#roster-options')
        tap('#sheet [data-focus-command=reset]')
        tap('#sheet [data-focus-command=apply]')
        wait(CLOSED)
        assert evaluate('[S.filter,S.qpill]') == before and roster() == total
        done('筛选草稿、后退、范围与状态联合筛选、重置')

        # Start at the end, so a locator scroll cannot hide a broken search jump.
        evaluate("$('#p-devices').scrollTop=100000")
        tap('#device-finder')
        wait("""() => document.activeElement === $('#q') &&
            $('#q').getBoundingClientRect().top > $('.header').getBoundingClientRect().bottom &&
            $('#q').getBoundingClientRect().bottom < innerHeight""")
        wait("() => Math.abs($('#roster').getBoundingClientRect().top - $('#p-devices').getBoundingClientRect().top - 14) < 2")
        before_query = page.locator('#q').bounding_box()['y']
        page.keyboard.type('iphone')
        assert 0 < roster() < total
        assert abs(page.locator('#q').bounding_box()['y']-before_query)<2
        if deep and height > width:
            page.set_viewport_size({'width': width, 'height': round(height * .5)})
            wait("""() => {
                const q = $('#q').getBoundingClientRect();
                const r = $('#dev-list .dev-h').getBoundingClientRect();
                return q.top >= $('.header').getBoundingClientRect().bottom &&
                    r.bottom <= innerHeight && $('#q') === document.activeElement &&
                    getComputedStyle($('#tabbar')).visibility === 'hidden';
            }""")
            assert not view('search-keyboard')['visible']
            page.set_viewport_size({'width': width, 'height': height})
            wait("() => !document.documentElement.classList.contains('ime-open')")
            assert view('search-keyboard-dismissed')['visible']
        page.keyboard.press('Enter')
        wait("() => document.activeElement !== $('#q') && !document.documentElement.classList.contains('ime-open')")
        assert page.locator('#q').input_value() == 'iphone'
        tap('#device-finder')
        page.locator('#q').fill('iphone00000')
        assert roster() == 0
        assert not view('empty')['visible']
        if width >= 900 and page.locator('[data-side]').count():
            # A short result can push a sticky identity above its parent.
            # Check the visible intersection as well as the element itself.
            for y in (0, 150):
                page.locator('#dev-side').evaluate('(el, y) => el.scrollTop = y', y)
                wait("""() => {
                    const rect = q => $(q).getBoundingClientRect();
                    const page = rect('#p-devices'), side = rect('#dev-side');
                    const head = rect('.side-head'), note = rect('#outside-filter');
                    return note.width > 0 && head.top >= page.top - 1 &&
                        note.top >= Math.max(page.top, side.top) - 1 &&
                        note.bottom <= Math.min(page.bottom, side.bottom) + 1;
                }""")
            view('side-filter')
        page.keyboard.press('Escape')
        assert roster() == total and page.locator('#q').is_visible()
        page.keyboard.press('Escape')
        wait(IDLE)
        assert roster() == total and not page.locator('#q').is_visible()
        done('列表底部搜索、回车、无结果、逐级退出')

        modal('#roster-more')
        view('actions')
        keyboard('tools')
        modal('#sheet [data-focus-command=maintenance]')
        view('maintenance')
        keyboard('maintenance')
        modal('#sheet [data-focus-command=tools]')
        tap('#sheet [data-act=batch]')
        wait(CLOSED)
        tap('#dev-list > .dev .dev-h')
        assert evaluate("S.batch && Object.keys(S.picked).length===1 && $('#picked-n').textContent==='1'")
        tap('#device-finder')
        page.locator('#q').fill('no-match-for-batch-test')
        assert roster() == 0 and '1' in page.locator('#picked-hidden').inner_text()
        assert not view('batch-outside')['visible']
        tap('[data-focus-command=cancel-search]')
        wait(IDLE)
        assert page.locator('#picked-hidden').inner_text() == ''
        tap('.batchbar [data-act=b-all]')
        assert evaluate('Object.keys(S.picked).length') == total
        tap('.batchbar [data-act=b-none]')
        assert evaluate('Object.keys(S.picked).length') == 0
        tap('.batchbar [data-act=batch]')
        assert evaluate('!S.batch')
        done('键盘焦点、设备操作与二级返回、批选隐藏提示及清空')

        # Confirmations are cancelled; no simulated rule should be written.
        before = evaluate('[api.writeGen,S.cfg.whitelist_mode,S.devices.length]')
        prompts = [('wl-mode','白名单模式'), ('release','释放并重启')]
        if deep:
            prompts += [('clear-all','暂时撤销'), ('clean-offline','清理离线设备')]
        for cmd, label in prompts:
            action(cmd)
            cancel = page.locator('#sheet [data-close]').filter(has_text='取消').first
            cancel.wait_for()
            wait(DIALOG)
            assert label in page.locator('#sheet').inner_text()
            assert evaluate("$('#sheet').contains(document.activeElement)")
            view('cancel-' + cmd)
            if deep and cmd == 'release':
                page.go_back(wait_until='commit')
            else:
                cancel.tap()
            wait(CLOSED)
            assert evaluate('[api.writeGen,S.cfg.whitelist_mode,S.devices.length]') == before, cmd
            assert evaluate("document.activeElement === $('#roster-more')"), cmd
        done('白名单与维护确认取消，模拟状态未变')

        if deep:
            for cmd, label in [('tpl','模板'), ('quick-health','体检'), ('hotspot','热点性能')]:
                action(cmd)
                wait(DIALOG)
                assert label in page.locator('#sheet').inner_text(), cmd
                close()
            action('refresh')
            wait(CLOSED)
            wait("() => $('#toast').textContent.includes('已刷新')")
            done('模板、体检、热点及刷新')
        scroll = evaluate("$('#p-devices').scrollTop")
        for name in (ROUTES[1:] if deep else ['apps']):
            route = go(name)
            assert route['route'] == name and not route['visible']
            assert route['trackWidth'] > initial['trackWidth'] + 32
        route = go('devices')
        assert route['visible'] and abs(route['trackWidth']-initial['trackWidth']) < 1
        assert abs(evaluate("$('#p-devices').scrollTop") - scroll) <= 3
        done('页面切换、搜索收放和底栏对齐')

        if deep:
            drag(page, '#tab-devices', '#tab-settings', cancel=True)
            assert view('tab-interrupted')['route'] == 'devices'
            modal('#roster-options')
            tap('#sheet [data-choice=blocked]')
            drag(page, '#sheet .grab', 120, cancel=True)
            wait(DIALOG)
            assert evaluate("rosterFilterDraft.view === 'blocked' && S.qpill === 'all'")
            drag(page, '#sheet .grab', 120)
            wait(CLOSED)
            assert evaluate("!rosterFilterDraft && S.qpill === 'all'")
            done('触摸中断、下拉回弹与丢弃筛选草稿')

            tap('#device-finder')
            page.keyboard.type('iphone')
            page.locator('#q').blur()
            switch_layout('standard')
            assert page.locator('#qpill-bar').is_visible()
            switch_layout('focus')
            assert page.locator('#roster-options').is_visible()
            for skin in SKINS[1:]:
                switch_skin(skin)
                result = view('theme-' + skin)
                assert result['theme'] == skin and not result['visible'], result
                assert page.locator('#q').input_value() == 'iphone'
            switch_skin('liquid')
            wait(IDLE)
            assert view('theme-liquid')['visible']
            done('标准与聚焦互切、各主题返回及搜索保留')

            # Use the production appearance sheet after a real scrub. An
            # opener which gets detached here strands keyboard focus.
            modal('#roster-more')
            tap('#sheet [data-act=batch]')
            wait(CLOSED)
            tap('#dev-list > .dev .dev-h')
            selected = evaluate('Object.keys(S.picked)')
            assert len(selected) == 1
            drag(page, '#tab-devices', '#tab-settings')
            wait(IDLE)
            field = page.locator('#set-q')
            field.fill('主题')
            field.blur()
            for skin, layout in [('alpha2', 'standard'), ('liquid', 'focus')]:
                modal('#p-settings [data-tool=look]')
                if layout == 'standard':
                    modal('#sheet [data-layout-pick=standard]')
                modal('#sheet [data-style-pick=' + skin + ']')
                if layout == 'focus':
                    modal('#sheet [data-layout-pick=focus]')
                assert evaluate("$('#sheet').contains(document.activeElement)")
                if skin == 'liquid':
                    drag(page, '#sheet .grab', 120)
                else:
                    page.go_back(wait_until='commit')
                wait(CLOSED)
                assert evaluate("document.activeElement === $('#p-settings [data-tool=look]')")
                assert field.input_value() == '主题'
                drag(page, '#tab-settings', '#tab-devices')
                wait(IDLE)
                result = view('appearance-' + skin)
                assert result['route'] == 'devices' and result['layout'] == layout
                assert page.locator('#q').input_value() == 'iphone'
                assert evaluate('S.batch && Object.keys(S.picked)') == selected
                if skin == 'alpha2':
                    go('settings')
            done('主题外观弹层、返回栈、跨主题搜索词和批选状态')

            tap('#mode-pill')
            tap('#lab-clear')
            with page.expect_navigation(wait_until='domcontentloaded'):
                tap('#lab-confirm')
            wait("() => !!window.HNCMock && S.booted && S.devLoaded")
            evaluate("HNCMock.pause()")
            wait(READY)
            assert view('reset')['visible'] and roster() == total
            assert evaluate("!S.batch && !S.q && !$('#sheet.show')")
            done('模拟数据重置与离线重载')
        assert not errors, errors
    except Exception:
        page.screenshot(path=out/'failure.png')
        state['failure'] = evaluate("""() => ({
            focus: document.activeElement.id, route: S.page, modal: _mh.curDepth,
            pending: _mh.inFlight, currentSheet: $('#sheet').dataset.kind,
            scrim: getComputedStyle($('#scrim')).pointerEvents,
            labHidden: $('#visual-lab').hidden
        })""")
        raise
    finally:
        (out/'report.json').write_text(json.dumps(state, ensure_ascii=False, indent=2))
        page.close()


def check_live_filter(browser, html):
    # A simulated guest joins while the user is reading the sheet. Do
    # not mutate device rows or issue a synthetic click to repaint counts.
    start = 1797568337
    page, errors = open_preview(browser, html, freeze_time=start)
    try:
        wait_for(page, 'S.booted && HNCMock.paused && S.devLoaded && S.connected')
        page.evaluate('HNCMock.resume()')
        page.tap('#roster-options')
        wait_for(page,'SM.open && !shSpring.raf')
        page.tap('#sheet [data-choice=online]')
        before = page.evaluate("[S.qpill,api.writeGen,S.devices.filter(d=>d.online).length]")
        page.clock.set_fixed_time(datetime.fromtimestamp(start+53, timezone.utc))
        wait_for(page,f"S.devices.filter(d=>d.online).length > {before[2]} && !pollBusy")
        current = page.evaluate("[S.qpill,api.writeGen,S.devices.filter(d=>d.online).length]")
        assert current[:2] == before[:2]
        assert page.inner_text('#sheet [data-choice=online] b') == str(current[2])
        assert page.inner_text('#sheet [data-focus-command=apply]') == f'显示 {current[2]} 台设备'
        page.tap('#sheet [data-focus-command=apply]')
        wait_for(page,"!SM.open && !SM.closing && S.qpill==='online'")
        assert page.inner_text('#roster-count') == str(current[2])
        assert not errors,errors
        print('PASS 筛选展开期间设备上线，计数同步，用户确认后筛选生效',flush=True)
    finally:
        page.context.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('preview', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('--sizes', nargs='+', default=['390x844','320x720','915x412'])
    args = parser.parse_args()
    html = args.preview.read_text(encoding='utf-8')
    if "connect-src 'none'" not in html or 'window.__HNC_MOCK_PREVIEW__=true' not in html:
        parser.error('请使用 --sealed --layout=focus 生成的离线预览')
    with sync_playwright() as p:
        browser = launch(p)
        try:
            check_live_filter(browser,html)
            for i, size in enumerate(args.sizes):
                check(browser, html, args.out, size, i == 0)
        finally:
            browser.close()


if __name__ == '__main__':
    main()
