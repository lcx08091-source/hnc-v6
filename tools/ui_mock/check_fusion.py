"""Exercise the sealed Fusion preview using the actual controls.

python tools/ui_mock/check_fusion.py dist/HNC-Fusion.html checks/fusion
python tools/ui_mock/check_fusion.py dist/HNC-Fusion.html checks/native --no-webgl

Only the simulated clock is frozen. Gesture and navigation animations run at
normal speed. The phone keyboard, address bar and Android Back still need a
physical device.
"""
import argparse
import json
from pathlib import Path

from check_focus import CLOSED, DIALOG, IDLE, LAYOUT, READY, drag
from check_matrix import ROUTES, launch, open_preview, sync_playwright, wait_for_device_layout
from check_optics import touch


ROSTER = """() => {
    const buttons = $$('#roster [data-fusion-view]');
    return {
        count: Number($('#roster-count').textContent),
        rows: $$('#dev-list > .dev').map(n=>n.dataset.dev).sort(),
        expected: visibleDevs().map(d=>d.mac).sort(),
        view: S.qpill, range: S.filter, query: S.q,
        active: buttons.filter(n=>n.getAttribute('aria-pressed')==='true').map(n=>n.dataset.fusionView),
        choices: buttons.map(n=>n.dataset.fusionView),
        counts: Object.fromEntries(buttons.map(n=>[n.dataset.fusionView, $('b',n)?.textContent])),
        expectedCounts: Object.fromEntries(deviceViewCounts(S.filter).map(([key,,n])=>[key, String(n)]))
    };
}"""


def scroll_list(page):
    """Pan on the list side of a split screen, clear of the fixed dock."""
    x, y = page.evaluate("""() => {
        const r = $('#roster').getBoundingClientRect();
        return [r.left+r.width*.42, $('#tabbar').getBoundingClientRect().top-35];
    }""")
    session = page.context.new_cdp_session(page)
    try:
        touch(session, 'Start', x, y)
        for i in range(1, 11):
            touch(session, 'Move', x, y - (y - 90) * i / 10)
            page.wait_for_timeout(22)
        page.wait_for_timeout(110)
        touch(session, 'End')
    finally:
        session.detach()


def slide_shortcuts(page):
    """Dragging previews a new selection without hiding or moving counts."""
    coords = """() => $$('.fusion-views [data-qpill]').map(button => {
        const b = button.getBoundingClientRect();
        return [b.x + b.width/2,b.y + b.height/2,$('b',button).offsetWidth];
    })"""
    before = page.evaluate(coords)
    x, y, _ = before[0]
    end = before[2][0]
    session = page.context.new_cdp_session(page)
    try:
        touch(session, 'Start', x, y)
        for i in range(1, 9):
            touch(session, 'Move', x + (end-x)*i/8, y)
            page.wait_for_timeout(25)
        page.wait_for_function("""() => S.qpill === 'all' &&
          !!$('.fusion-views[data-sliding] [data-qpill=shaped][data-over]')""")
        after = page.evaluate(coords)
        assert all(w for _, _, w in after) and before == after, (before, after)
        touch(session, 'End')
        page.wait_for_function("() => S.qpill === 'shaped'")
    finally:
        session.detach()


def check(browser, html, folder, size):
    width, height = map(int, size.split('x'))
    folder.mkdir(parents=True, exist_ok=True)
    page, errors = open_preview(browser, html, width=width, height=height, freeze_time=1797568337)
    page.set_default_timeout(12000)
    read, wait = page.evaluate, page.wait_for_function
    report = {'size': size, 'browser': browser.version, 'screens': {}, 'counts': {}, 'errors': errors}

    def tap(selector):
        node = page.locator(selector).first
        # Mobile Chrome may consider an element behind the dock visible.
        # Reveal only obscured scrollable content. The tap itself must hit.
        node.evaluate("""el => {
            if (!el.closest('.page')) return;
            const b=el.getBoundingClientRect();
            if (b.top<$('.header').getBoundingClientRect().bottom ||
                b.bottom>$('#tabbar').getBoundingClientRect().top) {
                el.scrollIntoView({block:'center',inline:'nearest',behavior:'instant'});
            }
        }""")
        node.tap()

    def capture(name, route='devices', layout='fusion'):
        wait(IDLE)
        state = read(LAYOUT)
        report['screens'][name] = state
        page.screenshot(path=folder / (name+'.png'))
        assert state['route'] == route and state['layout'] == layout, (name, state)
        assert state['overflow'] <= 1 and state['within'], (name, state)
        assert state['tabs'] == 5 and state['lensOffset'] <= 1, (name, state)
        assert state['visible'] == (route == 'devices' and layout != 'standard'), (name, state)
        if state['visible']:
            assert state['searchWidth'] >= 44 and state['space'] >= 3, (name, state)
        assert not errors, errors

    def roster(view, scope='recent', query=''):
        data = read(ROSTER)
        assert [data['view'], data['range'], data['query']] == [view, scope, query], data
        assert data['rows'] == data['expected'] and len(data['rows']) == data['count'], data
        tail = view if view in ('sqm', 'rmac') else 'blocked'
        assert data['choices'] == ['all', 'online', 'shaped', tail], data
        assert data['active'] == [view], data
        assert data['counts'] == {k:data['expectedCounts'][k] for k in data['choices']}, data
        return data['count']

    def quick(view):
        tap('#roster [data-fusion-view=' + view + ']')
        wait('v => S.qpill === v', arg=view)

    def switch_layout(name):
        tap('#mode-pill')
        tap('#lab-layout [data-layout-pick=' + name + ']')
        wait('v => document.documentElement.dataset.layout === v', arg=name)
        tap('#lab-close')
        wait(IDLE)
        assert read('focusLayout()') == (name != 'standard')
        assert bool(page.locator('#roster [data-fusion-view]').count()) == (name == 'fusion')
        assert page.locator('#p-devices .net-overview.glass').is_visible() == (name != 'focus')
        assert page.locator('#p-devices .focus-monitor').is_visible() == (name == 'focus')
        assert page.locator('#q').input_value() == 'iphone'
        assert read('S.qpill') == 'online'
        capture('layout-' + name, layout=name)

    try:
        wait(READY)
        wait_for_device_layout(page)
        assert read('window.__HNC_MOCK_PREVIEW__ && !!window.HNCMock && focusLayout()')
        assert page.locator('#p-devices .net-overview.glass #spark').is_visible()
        assert page.locator('#roster.focus-roster .dev-h').first.is_visible()
        assert read('document.documentElement.dataset.layout') == 'fusion'
        initial = read('document.documentElement.dataset.theme')
        generation = read('api.writeGen')
        total = roster('all')
        assert total > 10
        choices = read(ROSTER)['choices']
        for mode in [initial, 'light' if initial == 'dark' else 'dark']:
            if mode != initial:
                tap('#theme-btn')
                wait('m => document.documentElement.dataset.theme === m', arg=mode)
            # Include the theme reveal in the review, but never capture it mid-wipe.
            page.wait_for_timeout(680)
            wait("""() => !Hyalite.supported() || HNCOptics.info.path==='native' ||
                 $('#p-devices .net-overview').hasAttribute('data-refract')""")
            report[mode] = read("""() => ({
                path:HNCOptics.info.path, scope:document.documentElement.dataset.lgScope,
                overview:$('.net-overview').hasAttribute('data-refract'),
                list:$('#roster').hasAttribute('data-refract')
            })""")
            surface = report[mode]
            if surface['path'] in ('webgl', 'webgpu'):
                assert surface['overview'] and (surface['scope'] == 'full' or not surface['list']), surface
            capture('home-' + mode)
        slide_shortcuts(page)
        assert 0 < roster('shaped') < total
        quick('all')
        assert roster('all') == total
        scroll_list(page)
        wait("() => $('#p-devices').scrollTop > 70")
        capture('scroll')

        # A single state controls the shortcuts and the modal. Dismissed
        # drafts must not change the active shortcut or its result set.
        for view in choices:
            quick(view)
            report['counts'][view] = roster(view)
        quick('online')
        online = roster('online')
        assert 0 < online < total
        tap('#roster-options')
        wait(DIALOG)
        assert page.get_attribute('#sheet [data-choice=online]', 'aria-pressed') == 'true'
        tap('#sheet [data-choice=blocked]')
        assert roster('online') == online
        page.keyboard.press('Escape')
        wait(CLOSED)
        assert roster('online') == online
        tap('#roster-options')
        wait(DIALOG)
        tap('#sheet [data-choice=online_only]')
        tap('#sheet [data-choice=shaped]')
        shaped = int(page.inner_text('#sheet [data-choice=shaped] b'))
        capture('filter')
        tap('#sheet [data-focus-command=apply]')
        wait(CLOSED)
        assert 0 < shaped < online and roster('shaped', 'online_only') == shaped
        quick('all')
        assert roster('all', 'online_only') == online
        # Each advanced view temporarily occupies the last shortcut.
        # A single tap on any of the other slots must restore "blocked".
        for advanced in ('sqm', 'rmac'):
            tap('#roster-options')
            wait(DIALOG)
            tap('#sheet [data-choice=' + advanced + ']')
            n = int(page.inner_text('#sheet [data-choice=' + advanced + '] b'))
            tap('#sheet [data-focus-command=apply]')
            wait(CLOSED)
            assert roster(advanced, 'online_only') == n
            quick('all')
            assert roster('all', 'online_only') == online
        tap('#roster-options')
        wait(DIALOG)
        tap('#sheet [data-focus-command=reset]')
        tap('#sheet [data-focus-command=apply]')
        wait(CLOSED)
        assert roster('all') == total

        quick('online')
        tap('#device-finder')
        wait("() => document.activeElement === $('#q')")
        page.keyboard.type('iphone')
        page.keyboard.press('Enter')
        wait("() => !document.documentElement.classList.contains('ime-open')")
        matches = roster('online', query='iphone')
        assert 0 < matches < online
        for name in ('focus', 'standard', 'fusion'):
            switch_layout(name)
        assert roster('online', query='iphone') == matches
        tap('#device-finder')
        page.locator('#q').fill('no-matching-device-hnc')
        assert roster('online', query='no-matching-device-hnc') == 0
        tap('#roster-search [data-focus-command=cancel-search]')
        assert roster('online') == online
        quick('all')
        assert roster('all') == total
        tap('#roster-more')
        wait(DIALOG)
        assert page.locator('#sheet [data-focus-command=maintenance]').is_visible()
        assert not page.locator('#sheet [data-act=batch]').count()
        capture('actions')
        page.keyboard.press('Escape')
        wait(CLOSED)

        tap('#roster-batch')
        wait('() => S.batch && !!$(".batchbar")')
        assert page.locator('#p-devices [data-act=batch]').count() == 1
        tap('#dev-list > .dev .dev-h')
        assert read("Object.keys(S.picked).length") == 1
        assert page.inner_text('#picked-n') == '1'
        capture('batch')
        tap('#roster-batch')
        wait('() => !S.batch && !$(".batchbar")')
        assert read("Object.keys(S.picked).length") == 0

        tap('#dev-list > .dev .dev-h')
        wait("""() => wide() ?
            $('#dev-side [data-side]')?.dataset.side === $('#dev-list .dev').dataset.dev :
            !!$('#dev-list .dev.open [data-f=down]')""")
        editor = '#dev-side' if read('wide()') else '#dev-list > .dev.open'
        page.locator(editor + ' [data-f=down]').first.wait_for()
        capture('detail')
        for tab in ('quota', 'conn', 'limit'):
            tap(editor + ' [data-seg=dev-tab] [data-v=' + tab + ']')
            page.locator(editor + ' [data-seg=dev-tab] [data-v=' + tab + '].on').first.wait_for()

        for route in ROUTES[1:]:
            tap('#tabs [data-tab=' + route + ']')
            wait('route => S.page === route', arg=route)
            capture(route, route)
            hero = page.locator('.page.on .fd-hero:visible')
            assert hero.count() == 1, route
            assert not hero.locator('[data-refract]').count(), route
        search = page.locator('#set-q')
        search.fill('融合布局')
        wait("""() => $('#p-settings .tool-rack').classList.contains('searching') &&
            $('#p-settings [data-tool=look]').offsetHeight && !$('.focus-settings').offsetHeight""")
        search.fill('zz-no-setting')
        wait("() => $('#set-empty').offsetHeight && !$('#p-settings .tool-rack').offsetHeight")
        search.fill('')
        wait("""() => $('#p-settings .set-top-meta').offsetHeight &&
            $$('#p-settings .tool-rack button:not([hidden])').length === 4""")
        # The real Settings entry must update the same preference as the
        # preview controls and restore the hidden device route correctly.
        tap('#p-settings [data-tool=look]')
        wait(DIALOG)
        for layout in ('focus', 'fusion'):
            tap('#sheet [data-layout-pick=' + layout + ']')
            wait("""name => document.documentElement.dataset.layout === name &&
                $('#sheet [data-layout-pick][aria-pressed=true]')?.dataset.layoutPick === name""", arg=layout)
        page.keyboard.press('Escape')
        wait(CLOSED)
        drag(page, '#tab-settings', '#tab-devices')
        wait("() => S.page==='devices' && !!$('#roster [data-fusion-view]')")
        assert roster('all') == total
        capture('returned')
        assert read('api.writeGen') == generation
        assert not errors, errors
        print('PASS', size, report['counts'], flush=True)
    except Exception:
        page.screenshot(path=folder / 'failure.png')
        raise
    finally:
        (folder / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2))
        page.context.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('preview', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('--sizes', nargs='+', default=['390x844', '320x720', '915x412'])
    parser.add_argument('--no-webgl', action='store_true')
    args = parser.parse_args()
    html = args.preview.read_text(encoding='utf-8')
    if "connect-src 'none'" not in html or 'window.__HNC_MOCK_PREVIEW__=true' not in html:
        parser.error('Use a sealed offline preview built with --layout=fusion')
    with sync_playwright() as pw:
        browser = launch(pw, no_webgl=args.no_webgl)
        try:
            for size in args.sizes:
                check(browser, html, args.out / size, size)
        finally:
            browser.close()
