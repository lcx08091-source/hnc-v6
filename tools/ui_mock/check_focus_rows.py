"""Verify device drafts and keyboard navigation in a sealed offline preview.

    node tools/ui_mock/build.js --sealed --layout=focus focus.html
    python tools/ui_mock/check_focus_rows.py focus.html out/rows
    python tools/ui_mock/check_focus_rows.py focus.html out/landscape --landscape-only
"""
import argparse
import json
from pathlib import Path

from check_matrix import launch, open_preview, sync_playwright

# Keep references, not just a copy of each value. Replacing an input with
# identical text still breaks composition and caret editing on mobile.
CAPTURE = """() => {
    const macs = $$('#dev-list .dev').slice(0, wide() ? 1 : 3).map(row => row.dataset.dev);
    if (wide()) S.sel = macs[0];
    for (const mac of macs) {
        S.devTab[mac] = 'quota';
        for (const prefix of ['', 'dly-', 'q-', 'app-limits-']) S.open[prefix + mac] = true;
    }
    renderDevices(false);
    const editor = mac => $('[' + (wide() ? 'data-side' : 'data-dev') + '="' + mac + '"]');
    const drafts = macs.map((mac, i) => {
        const form = editor(mac);
        const button = $('[data-seg=q-act] button:not(.on)', form);
        button.click();
        const fields = $$('input[data-f], [data-applim] input', form)
            .filter(el => el.type === 'number' && !el.disabled).map((el, j) => {
                const key = el.dataset.f || 'app:' + el.closest('[data-app]').dataset.app;
                const value = String((i + 1) * 10 + j + 1);
                el.value = value;
                el.dispatchEvent(new Event('input', {bubbles:true}));
                el.dispatchEvent(new Event('change', {bubbles:true}));
                return {el, key, value, base:el.dataset.dirtyBase};
            });
        return {mac, fields, action:button.dataset.v};
    });
    $('[data-f=q-daily]', editor(macs[0])).focus();
    return () => drafts.map(({mac, fields, action}) => {
        const form = editor(mac);
        const issues = [];
        if (!form) return {keys: [], issues:['missing-device']};
        if (action !== $('[data-seg=q-act] button.on', form)?.dataset.v) issues.push('action');
        for (const {el, key, value, base} of fields) {
            if (!form.contains(el) || el.value !== value || el.dataset.dirty !== '1' ||
                el.dataset.dirtyBase !== base ||
                key !== (el.dataset.f || 'app:' + el.closest('[data-app]')?.dataset.app)) issues.push(key);
        }
        return {keys: fields.map(f => f.key), issues};
    });
}"""

IDLE = """() => !gliding.length && S.page === 'devices' && !$('#p-devices').inert &&
    !!$('#dev-list .focus-info') === focusLayout()"""
REQUIRED = {'down', 'up', 'delay', 'jitter', 'loss', 'q-daily', 'q-month', 'q-thr', 'q-thr-up'}

# These mutations are fixtures in a sealed page, not actions on the bridge.
# In particular the new upload limit invalidates an edited download value
# because pressing Apply would submit both fields together.
FENCES = """() => {
    const mac = $('#dev-list .dev').dataset.dev;
    const host = () => $('[data-dev="' + mac + '"]');
    const query = value => { S.q = value; renderDevList(false); };
    const result = {};
    S.open[mac] = true;
    for (const [reason, change] of [
        ['upstream-change', d => { d.eff = null; d.up = d.targetUp = 64; }],
        ['simulation', d => d.sim = !d.sim],
        ['address', d => d.ip = '192.0.2.71'],
        ['commit', () => api.bumpWriteGen()],
        ['explicit-clear', () => clearDevDirty(mac)],
        ['device-removed', () => {
            const list = S.devices;
            S.devices = list.filter(d => d.mac !== mac);
            renderDevList(false);
            S.devices = list;
        }],
    ]) {
        renderDevices(false);
        const d = devBy(mac), before = {...d}, field = $('[data-f=down]', host());
        field.value = '5.88';
        field.dispatchEvent(new Event('input', {bubbles:true}));
        query('no-match-draft-test');
        const parked = !field.isConnected && parkedDeviceEdits.has(mac);
        change(d);
        query('');
        const fresh = $('[data-f=down]', host());
        result[reason] = parked && fresh !== field && !fresh.hasAttribute('data-dirty') &&
            fresh.value === fresh.defaultValue && !parkedDeviceEdits.has(mac);
        Object.assign(d, before);
    }
    return result;
}"""


def check_move(page, split, original, verify, initial):
    generation = page.evaluate('api.writeGen')
    if not split:
        page.evaluate("S.q = 'no-match-draft-test'; renderDevList(false)")
        assert not page.locator('#dev-list .dev').count()
        page.evaluate("S.q = ''; renderDevList(false)")
        assert verify.evaluate('read => read()') == initial
    target = (412, 915) if split else (915, 412)
    for width, height in [target, original]:
        page.set_viewport_size({'width': width, 'height': height})
        page.wait_for_function("() => !!$('#dev-side') === wide() && !gliding.length")
        if width >= 900:
            # The previously active dirty device should be selected. Switching
            # panels must not transfer its input into a different device.
            assert page.evaluate("S.sel === $('#dev-list .dev').dataset.dev")
            rows = page.locator('#dev-list .dev-h')
            rows.nth(1).press('Enter')
            assert page.evaluate("$('#dev-side [data-f=down]').value !== '11'")
            rows.first.press('Enter')
    assert page.evaluate('api.writeGen') == generation
    assert verify.evaluate('read => read()') == initial


def check_keyboard(page, layout):
    row = page.locator('#dev-list .dev').first
    heading = row.locator('.dev-h')
    fold = row.locator(':scope > .fold')
    # Close with nested editors open. Inner disclosures set visibility:
    # visible, so clipping the parent alone leaves these in the tab order.
    assert row.locator('[data-applim] input').first.is_visible()
    assert row.locator('[data-f=q-daily]').is_visible()
    heading.press('Enter')
    assert heading.get_attribute('aria-expanded') == 'false' and fold.evaluate('el => el.inert')
    page.keyboard.press('Tab')
    assert page.evaluate("document.activeElement === $$('#dev-list .dev-h')[1]"), layout
    heading.press('Enter')
    assert heading.get_attribute('aria-expanded') == 'true' and not fold.evaluate('el => el.inert')
    page.keyboard.press('Tab')
    assert fold.evaluate('el => el.contains(document.activeElement)'), layout


def check_selection(page, layout, split):
    rows = page.locator('#dev-list .dev-h')
    if split:
        assert page.locator('#dev-list [aria-current=true]').count() == 1
        target = rows.nth(1 if rows.first.get_attribute('aria-current') == 'true' else 0)
        target.press('Enter')
        assert page.locator('#dev-list [aria-current=true]').count() == 1
        assert target.get_attribute('aria-current') == 'true'
        assert target.evaluate("el => el.closest('[data-dev]').dataset.dev === $('[data-side]').dataset.side")
    else:
        check_keyboard(page, layout)
    page.evaluate('S.batch = true; S.picked = {}; renderDevices(false)')
    row = rows.first
    assert row.get_attribute('aria-pressed') == 'false'
    assert not row.evaluate("el => el.matches('[aria-expanded],[aria-current]')")
    row.press('Enter')
    assert row.get_attribute('aria-pressed') == 'true'
    page.evaluate('renderDevices(false)')
    assert row.get_attribute('aria-pressed') == 'true'
    row.press('Enter')
    assert row.get_attribute('aria-pressed') == 'false'
    page.evaluate('S.batch = false; renderDevices(false)')
    assert row.get_attribute('aria-pressed') is None


def check_landscape(page, folder):
    """Tap as a user would. Do not scroll to a field to make it pass."""
    page.evaluate("setLgLayout('focus')")
    page.wait_for_function(IDLE)
    page.locator('#dev-list .dev-h').first.tap()
    page.wait_for_function("""() => wide()
        ? $('#dev-side [data-side]')?.dataset.side === $('#dev-list .dev').dataset.dev
        : !!$('#dev-list .dev.open [data-f=down]')""")
    page.wait_for_timeout(780)
    metrics = page.evaluate("""() => {
        const editor = wide() ? $('#dev-side') : $('#dev-list .dev.open');
        const bounds = editor.getBoundingClientRect();
        const top = Math.max(bounds.top, $('.header').getBoundingClientRect().bottom);
        const bottom = Math.min(bounds.bottom, $('#tabbar').getBoundingClientRect().top);
        const targets = {
            identity:wide() ? '.side-head .t' : '.dev-h .nm',
            network:'[data-seg=dev-tab] [data-v=limit]',
            usage:'[data-seg=dev-tab] [data-v=quota]',
            connections:'[data-seg=dev-tab] [data-v=conn]',
            down:'[data-f=down]', up:'[data-f=up]',
            template:'[data-act=tpl]', clear:'[data-act=clear-limit]', apply:'[data-act=apply-limit]'
        };
        const controls = {};
        for (const [key, selector] of Object.entries(targets)) {
            const node = $(selector, editor), r = node.getBoundingClientRect();
            const hit = document.elementFromPoint(r.left + r.width/2, r.top + r.height/2);
            controls[key] = {top:r.top, bottom:r.bottom, width:r.width,
                hit:key === 'identity' ? hit?.closest('.dev-h,.side-head') === node.closest('.dev-h,.side-head') :
                    node.contains(hit)};
        }
        return {top, bottom, controls, overflow:editor.scrollWidth - editor.clientWidth};
    }""")
    page.screenshot(path=folder/'landscape-open.png')
    assert metrics['overflow'] <= 1, metrics
    for key, control in metrics['controls'].items():
        assert control['hit'] and control['width'] > 0, (key, metrics)
        assert control['top'] >= metrics['top'] - 1 and control['bottom'] <= metrics['bottom'] + 1, (key, metrics)
    return metrics


def check(browser, html, out, size, start, landscape_only=False):
    width, height = map(int, size.split('x'))
    folder = out / size
    folder.mkdir(exist_ok=True, parents=True)
    page, errors = open_preview(browser, html, width=width, height=height, freeze_time=1797568337)
    page.set_default_timeout(12000)
    state = {'size': size, 'browser': browser.version, 'start': start,
             'fields': [], 'checks': [], 'errors': errors}
    try:
        page.wait_for_function("""() => {
            if (!S.booted || !S.devLoaded || !HNCMock.paused || pollBusy || !S.polSupport) return false;
            clearTimeout(pollT);
            stopSlowPolls();
            return true;
        }""")
        if landscape_only or (width >= 600 and 320 <= height <= 500):
            state['landscape'] = check_landscape(page, folder)
            state['checks'].append('visible-editor')
            assert not errors, errors
            if landscape_only:
                print(size, 'identity, tabs, rate inputs and actions visible')
                return
        page.evaluate('name => setLgLayout(name)', start)
        page.wait_for_function(IDLE)
        split = page.evaluate('wide()')
        verify = page.evaluate_handle(CAPTURE)
        initial = verify.evaluate('read => read()')
        assert len(initial) == (1 if split else 3), initial
        for row in initial:
            assert REQUIRED.issubset(row['keys']) and any(k.startswith('app:') for k in row['keys']), row
            assert not row['issues'], row
            state['fields'].append(row['keys'])
        other = 'standard' if start == 'focus' else 'focus'
        for name, expected, action in [
            ('switch', other, f"setLgLayout('{other}')"),
            ('restore', start, f"setLgLayout('{start}')"),
            ('legacy', 'alpha2', "setStyle('alpha2')"),
            ('liquid', start, "setStyle('liquid')"),
            ('offscreen-apps', other, f"go('apps');setLgLayout('{other}');go('devices')"),
            ('offscreen-settings', start, f"go('settings');setLgLayout('{start}');go('devices')"),
            ('stale', start, "S.appLimitsStale = S.devicesStale = true;renderDevices(false)"),
            ('recovered', start, "S.appLimitsStale = S.devicesStale = false;renderDevices(false)"),
            ('live', start, 'patchRates()'),
        ]:
            page.evaluate(action)
            page.wait_for_function(IDLE)
            mode = page.evaluate("S.style === 'liquid' ? document.documentElement.dataset.layout : S.style")
            assert mode == expected and page.evaluate('focusLayout()') == (expected == 'focus'), name
            result = verify.evaluate('read => read()')
            assert result == initial, (name, result)
            state['checks'].append(name)
        check_move(page, split, (width, height), verify, initial)
        state['checks'].append('rotation-and-filter')
        verify.dispose()
        for layout in (start, other):
            page.evaluate('name => setLgLayout(name)', layout)
            page.wait_for_function(IDLE)
            assert page.evaluate('focusLayout()') == (layout == 'focus')
            check_selection(page, layout, split)
            state['checks'].append('keyboard-' + layout)
        if not split:
            state['fences'] = page.evaluate(FENCES)
            assert all(state['fences'].values()), state['fences']
        assert not errors, errors
        print(size, sum(map(len, state['fields'])), 'drafts', len(state['checks']), 'checks passed')
    except Exception:
        page.screenshot(path=folder/'error.png')
        raise
    finally:
        (folder/'report.json').write_text(json.dumps(state, ensure_ascii=False, indent=2))
        page.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('preview', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('--landscape-only', action='store_true', help='只检查横屏展开后的可见范围与点击命中')
    parser.add_argument('--sizes', nargs='+')
    args = parser.parse_args()
    if not args.sizes:
        args.sizes = (['600x320', '667x360', '844x390', '899x500', '900x320', '915x412']
                      if args.landscape_only else ['320x720', '390x844', '844x390', '1024x768', '1180x820'])
    html = args.preview.read_text(encoding='utf-8')
    if "connect-src 'none'" not in html or 'window.__HNC_MOCK_PREVIEW__=true' not in html:
        parser.error('请使用 --sealed 生成的离线预览')
    with sync_playwright() as p:
        browser = launch(p)
        try:
            for index, size in enumerate(args.sizes):
                start = 'standard' if index % 2 and not args.landscape_only else 'focus'
                check(browser, html, args.out, size, start, args.landscape_only)
        finally:
            browser.close()


if __name__ == '__main__':
    main()
