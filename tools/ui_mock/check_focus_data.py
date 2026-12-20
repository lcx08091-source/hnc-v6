"""Offline touch, keyboard, and data-state checks for Focus and Fusion.

    node tools/ui_mock/build.js --sealed --layout=focus focus.html
    python tools/ui_mock/check_focus_data.py focus.html out/focus-data
    node tools/ui_mock/build.js --sealed --layout=fusion fusion.html
    python tools/ui_mock/check_focus_data.py fusion.html out/fusion-data

Every size runs the interaction checks. A fresh page at the first size also
runs the empty, partial, warning, expiry and accessible chart fixtures. The
Chromium accessibility tree is observable here, Android TalkBack is not.
"""
import argparse
import json
from pathlib import Path

from check_focus import CLOSED, DIALOG, IDLE, READY, drag
from check_matrix import launch, open_preview, sync_playwright


# Include open disclosures, even below the fold. A scrollable table and a
# text input may intentionally have a larger scrollWidth than clientWidth.
OVERFLOW = """() => {
    const route = $('.page.on'), pane = $('.focus-data', route), errors = [];
    if (!pane) return [['missing focus panel']];
    if (route.scrollWidth > route.clientWidth + 1) errors.push(['page', route.scrollWidth]);
    const nodes = 'div,section,header,button,ol,li,input,textarea,.fd-name,.chip,.tx,.t,.s,.l,.v';
    const flexible = 'input,textarea,.box,.bar,.bcol,.bars,.axis,.axis span,.thumb,.tbl,.seg,.btns';
    for (const el of pane.querySelectorAll(nodes)) {
        const b = el.getBoundingClientRect(), fold = el.closest('.fold');
        if (!b.height || !b.width || getComputedStyle(el).visibility === 'hidden' ||
            (fold && !fold.clientHeight)) continue;
        const extra = el.scrollWidth - el.clientWidth;
        if (b.right > innerWidth + 2 || b.left < -2 ||
            (extra > 4 && el.clientWidth && !el.matches(flexible))) {
            errors.push([el.className || el.tagName, b.left, b.right, extra, el.innerText.slice(0,40)]);
        }
    }
    return errors.slice(0,10);
}"""
CURSOR = """e => {
    const cell = e.parentElement.querySelector('.fd-col.on');
    const labels = $$('#fd-legend .num').map(n => n.innerText);
    return {
        index: +e.value, max: +e.max, text: e.getAttribute('aria-valuetext'),
        caption: $('#fd-selected').innerText, labels,
        aligned: e.parentElement.children[+e.value] === cell &&
            $('#fd-selected').innerText === cell.dataset.caption &&
            e.getAttribute('aria-valuetext') === cell.dataset.detail &&
            labels.join() === [cell.dataset.cell,cell.dataset.wifi,cell.dataset.shared].join()
    };
}"""


class Review:
    def __init__(self, page, out, state):
        self.page, self.out, self.state = page, out, state
        self.loc = page.locator
        self.evaluate = page.evaluate
        self.wait = page.wait_for_function

    def verify(self, name, passed, detail=None):
        assert passed, (name, detail)
        assert not self.state['errors'], self.state['errors']
        self.state['checks'].append(name)
        print(f"PASS {self.state['size']} {name}", flush=True)

    def bounds(self, name):
        errors = self.evaluate(OVERFLOW)
        self.verify('布局 · ' + name, not errors, errors)

    def photo(self, name):
        self.page.screenshot(path=self.out / (name + '.png'))

    def go(self, route):
        self.loc('#tabs [data-tab=' + route + ']').tap()
        self.wait('r => S.page === r && !enterT', arg=route)
        self.wait(IDLE)
        if route == 'apps':
            self.wait("() => $('#apps-sub .fd-rank') && S.self && S.appUsage[1]?.d")
        else:
            self.wait("() => !puRead && $('input.fd-scrub') && $('#bars .bcol')")

    def center(self, selector):
        el = self.loc(selector).first
        el.evaluate("e => e.scrollIntoView({block:'center',inline:'center',behavior:'instant'})")
        return el

    def tap(self, selector):
        self.center('.page.on ' + selector).tap()

    def choose(self, group, value):
        selector = f'[data-seg="{group}"] [data-v="{value}"]'
        self.tap(selector)
        self.loc('.page.on ' + selector + '.on').wait_for()

    def expand(self, key):
        selector = f'[data-key="{key}"]'
        self.tap(selector)
        self.wait("""s => {
            const button = $('.page.on ' + s);
            const pane = button?.closest('[data-foldkey],#detail');
            return pane?.classList.contains('open') &&
                !pane.querySelector(':scope > .fold').getAnimations().length;
        }""", arg=selector)
        flag = self.loc('.page.on ' + selector).first.get_attribute('aria-expanded')
        self.verify('展开 · ' + key, flag in (None, 'true'), flag)

    def drafts(self, label, selector, expected):
        # Run the same switch as the appearance panel without moving focus out
        # of the draft. Preview storage is deliberately not carried across runs.
        layouts = ('standard', 'focus', 'fusion') if self.state['layout'] == 'fusion' else ('standard', 'focus')
        for layout in layouts:
            self.evaluate('v => setLgLayout(v)', layout)
            self.wait('v => liquidLayout() === v', arg=layout)
            if selector in ('#fw-pkg-apps', '#rules-text'):
                generation = self.evaluate('api.writeGen')
                selected = self.loc('[data-seg=apps-sub] button.on').get_attribute('data-v')
                self.choose('apps-sub', 'rules' if selected == 'active' else 'active')
                self.evaluate('paintAppsObservation(); renderApps(false)')
                assert self.loc(selector).is_hidden(), (label, layout)
                self.choose('apps-sub', selected)
                self.loc(selector).wait_for()
                assert self.evaluate('api.writeGen') == generation, (label, layout)
            values = self.loc(selector).evaluate_all("""nodes => nodes.map(n => n.value)""")
            if selector == '#rules-text':
                values.append(self.loc(selector).get_attribute('data-needs-merge'))
            self.verify(label + ' · ' + layout, values == expected, values)

    def fusion_surface(self, name, summary, reader):
        if self.state['layout'] != 'fusion':
            return
        result = self.evaluate("""([summary, reader]) => {
            const route = $('.page.on'), hero = $('.fd-hero', route), detail = $('.focus-surface', route);
            return $$('.fd-hero', route).length === 1 && $$('.focus-surface', route).length === 1 &&
                hero.nextElementSibling === detail && !!$(summary, hero) && !!$(reader, detail) &&
                !hero.querySelector('[data-refract]');
        }""", [summary, reader])
        self.verify('摘要与阅读区分离 · ' + name, result)

    def app_switch(self):
        # Hit the numbers directly, cancel once, then move through all
        # destinations. Polling must leave the labels and active tab intact.
        selector = '.fd-tabs button[data-v="{}"]'
        for start, end, cancel in [('active', 'local', True), ('active', 'local', False),
                                   ('local', 'rules', False), ('rules', 'active', False)]:
            self.center(selector.format(start))
            drag(self.page, selector.format(start), selector.format(end), cancel=cancel)
            expected = start if cancel else end
            self.wait("v => $('.fd-tabs button.on')?.dataset.v === v", arg=expected)
            self.evaluate('paintAppsObservation()')
            result = self.evaluate("""() => {
                const buttons = $$('.fd-tabs button');
                return [S.appsSub === 'rules' ? 'rules' : S.appsScope || 'active',
                        buttons.filter(b => b.querySelector('.num')?.textContent &&
                            b.lastElementChild?.textContent && b.scrollWidth <= b.clientWidth + 1).length];
            }""")
            self.verify('应用滑动 · ' + ('取消' if cancel else end), result == [expected, 3], result)

    def apps(self):
        self.go('apps')
        self.bounds('热点')
        self.photo('apps-hotspot')
        self.fusion_surface('应用', '[data-seg=apps-sub]', '.fd-rank')
        if self.state['layout'] == 'fusion':
            self.app_switch()
        for key in ('fd-others', 'fd-ifaces'):
            self.expand(key)
            self.bounds(key)
        self.choose('apps-sub', 'local')
        self.bounds('本机')
        self.photo('apps-phone')
        query = self.loc('#app-q')
        query.fill('bili')
        self.evaluate('paintAppsObservation()')
        self.verify('轮询保留应用搜索与焦点',
                    query.evaluate("e => e === document.activeElement && e.value === 'bili'"))
        query.fill('')
        query.blur()
        self.expand('fwexcl')
        self.loc('#fw-pkg-apps').fill('com.example.draft')
        self.drafts('代理包名草稿', '#fw-pkg-apps', ['com.example.draft'])
        self.bounds('代理排除')
        self.choose('apps-sub', 'rules')
        self.bounds('规则')
        self.photo('apps-rules')
        for key in ('fd-approved', 'fd-shared', 'fd-sni', 'fd-unknown'):
            self.expand(key)
        self.bounds('规则详情')
        self.expand('rules')
        draft = '{"rules":[{"app":"飞书"}]}'
        self.loc('#rules-text').fill(draft)
        self.evaluate("$('#rules-text').dataset.needsMerge = '1'")
        self.drafts('自定义规则草稿与合并标志', '#rules-text', [draft, '1'])
        self.evaluate('paintAppsObservation()')
        self.loc('#rules-text').blur()
        self.bounds('自定义规则')

    def chart(self):
        field = self.center('input.fd-scrub')
        box = field.bounding_box()
        y = box['y'] + box['height'] / 2
        for ratio in (.12, .66, .92):
            self.page.touchscreen.tap(box['x'] + ratio * box['width'], y)
            value = field.evaluate(CURSOR)
            self.verify(f'按位置选柱 · {ratio}', value['aligned'] and
                        abs(value['index'] - ratio * value['max']) <= 1, value)
        cdp = self.page.context.new_cdp_session(self.page)
        try:
            for i, ratio in enumerate((.95, .86, .73, .59, .33, .18, .05)):
                p = {'x': box['x'] + ratio * box['width'], 'y': y, 'id': 1}
                cdp.send('Input.dispatchTouchEvent', {
                    'type': 'touchMove' if i else 'touchStart', 'touchPoints': [p]})
            cdp.send('Input.dispatchTouchEvent', {'type': 'touchEnd', 'touchPoints': []})
        finally:
            cdp.detach()
        value = field.evaluate(CURSOR)
        self.verify('横向拖动同步日期与分项流量', value['aligned'] and value['index'] < 3, value)
        field.press('Home')
        self.verify('键盘回到首个时段', field.input_value() == '0')
        field.press('ArrowRight')
        self.verify('方向键选择时段', field.input_value() == '1')
        self.evaluate('paintPU()')
        value = field.evaluate(CURSOR)
        self.verify('轮询保留所选时段', value['index'] == 1 and value['aligned'], value)

    def period(self, key):
        self.choose('pu-period', key)
        self.wait("""k => !puRead && S.puPeriod === k &&
            $('.fd-timeline')?.dataset.period === k""", arg=key)

    def stats(self):
        self.go('stats')
        self.bounds('分析')
        self.photo('analytics')
        self.fusion_surface('账单', '.fd-scrub', '#pu-folds')
        self.chart()
        for period in ('today', '7d', '30d', 'cycle'):
            self.period(period)
            counts = self.evaluate("""() => {
                const data = S.pu[S.puPeriod].r;
                return [$$('.fd-col').length,
                    (S.puPeriod === 'today' ? data.by_hour : data.by_day).length];
            }""")
            self.verify('账单采样数 · ' + period, counts[0] == counts[1] > 0, counts)
            self.bounds('账单 · ' + period)
            self.photo('usage-' + period)
        self.expand('fd-sims')
        self.bounds('套餐')
        self.tap('[data-act=pu-sim-edit][data-slot="2"]')
        self.bounds('校准')
        for key, value in [('plan', '350'), ('bd', '19'), ('anc', '12.55')]:
            self.loc('#pu-in-' + key + '-2').fill(value)
        self.drafts('SIM 套餐与校准草稿', '.pu-sim-editor input', ['350', '19', '12.55'])
        self.bounds('校准草稿')
        self.expand('fd-sources')
        self.bounds('流量来源')
        self.expand('puset')
        self.loc('#pu-p1').fill('150')
        self.drafts('月套餐草稿', '#pu-p1', ['150'])
        self.expand('detail')
        self.bounds('流量明细')
        for key, count in [('week', 7), ('month', 30), ('today', 24)]:
            self.choose('range', key)
            self.wait("n => $$('#bars .bcol').length === n", arg=count)
            self.wait("() => !$('.chart-h .thumb').getAnimations().length")
            error = self.evaluate("""() => {
                const frame = s => $('.chart-h ' + s).getBoundingClientRect();
                const a = frame('.thumb'), b = frame('button.on');
                return Math.max(Math.abs(a.left-b.left), Math.abs(a.right-b.right));
            }""")
            self.verify('热点历史与选中位置 · ' + key,
                        self.evaluate('S.statsRange') == key and error < 2, error)
            self.bounds('历史表格 · ' + key)
        self.choose('aseg', 'dpi')
        self.wait("() => $('#dpi-cov-ring')")
        self.bounds('DPI')
        self.photo('dpi')
        self.fusion_surface('DPI', '#dpihero-card', '#dpi-studio-slot')
        if self.state['layout'] == 'fusion':
            self.expand('dpiexp')
            fields = ['#exp-from', '#exp-to', '#exp-notes']
            values = ['2026-12-11T11:10', '2026-12-11T11:44', '自定义时段']
            for selector, value in zip(fields, values):
                self.loc(selector).fill(value)
            self.drafts('诊断导出草稿', ','.join(fields), values)
            self.bounds('诊断导出')
        for key in ('fd-training', 'fd-history', 'fd-clients', 'fd-ident', 'fd-unmatched', 'fd-health'):
            self.expand(key)
            self.bounds(key)
        self.choose('dflt', 'active')
        self.verify('筛选活跃客户端', self.evaluate("S.dpiFilter === 'active'"))
        self.choose('hist', '3')
        self.verify('三天流量历史', self.evaluate('S.dpiDays === 3'))
        self.tap('[data-act=go-rules-hub]')
        self.wait(IDLE)
        self.verify('分析返回规则中心', self.evaluate(
            "S.page === 'apps' && S.appsSub === 'rules' && !!$('#rules-text')"))

    def committed_forms(self):
        # Start the action and leave in one JS task, before the mock can
        # deliver a response. An accepted write advances writeGen twice.
        self.choose('apps-sub', 'local')
        self.tap('[data-key=fwexcl]')
        field = self.loc('#fw-pkg-apps')
        field.fill('org.example.notapplied')
        start = self.evaluate("""() => {
            const gen = api.writeGen;
            const tab = v => $('[data-seg=apps-sub] [data-v=' + v + ']').click();
            $('#apps-sub [data-act=fw-add]').click();
            tab('active');
            tab('local');
            const submit = $('#apps-sub [data-act=fw-add]');
            if (!submit.disabled) throw Error('切换分段丢失添加按钮忙碌状态');
            submit.click();
            tab('active');
            return gen;
        }""")
        self.wait("""() => !api.queuedActions && !api.writeInFlight &&
            S.cfg.flywheel_exclude_user.includes('org.example.notapplied')""")
        self.choose('apps-sub', 'local')
        self.verify('切换中添加只提交一次，成功后清空包名',
                    field.input_value() == '' and self.evaluate('api.writeGen') == start + 2)
        self.choose('apps-sub', 'rules')
        self.tap('[data-key=rules]')
        editor = self.loc('#rules-text')
        editor.fill('{"rules":[{"id":"user_draft","app":"草稿","suffixes":["hnc-editor.example"]}]}')
        self.evaluate("$('#rules-text').dataset.needsMerge = '1'")
        for action in ('rules-import', 'rules-reset'):
            self.tap('[data-act=' + action + ']')
            self.wait(DIALOG)
            start = self.evaluate("""() => {
                const gen = api.writeGen;
                $('#cf-ok').click();
                $('[data-seg=apps-sub] [data-v=active]').click();
                return gen;
            }""")
            self.wait(CLOSED)
            self.wait('g => api.writeGen > g && !api.writeInFlight', arg=start)
            assert self.evaluate("S.appsSub === 'active'")
            self.choose('apps-sub', 'rules')
            assert self.evaluate('api.writeGen') == start + 2
            assert not editor.get_attribute('data-needs-merge')
            if action == 'rules-import':
                ids = [entry['id'] for entry in json.loads(editor.input_value())['rules']]
                self.verify('离开规则页时完成保存并保留已合并内容',
                            ids.count('user_draft') == 1 and 'user_kuaikan' in ids, ids)
            else:
                self.verify('恢复内置后旧规则草稿不回填',
                            not editor.input_value() and not editor.get_attribute('data-exported'))
        self.choose('apps-sub', 'active')

    def app_fixtures(self):
        self.go('apps')
        self.committed_forms()
        partial = {'history_status': 'partial', 'readable': False,
                   'total_down': 1000, 'total_up': 50,
                   'by_app': [{'id': '_unknown', 'name': '未知', 'down': 1000, 'up': 50}]}
        long_name = {'history_status': 'available', 'total_down': 18_000_000_000_000,
                     'total_up': 800_000_000_000,
                     'by_app': [{'id': 'huge', 'name': 'Huge' * 27, 'category': '网络<other>',
                                 'active_sec': 370000, 'inferred_bytes': 3_000_000_000_000,
                                 'up': 800_000_000_000, 'down': 18_000_000_000_000}]}
        for key, fixture, expected in [
            ('loading', None, '读取今日'),
            ('error', {'err': '错误 <b>标签</b> 测试'}, '错误 <b>标签</b> 测试'),
            ('empty', {'d': {'history_status': 'empty'}}, '暂无应用历史'),
            ('unavailable', {'d': {'history_status': 'unavailable',
                                   'history_reason': 'read_failed'}}, '历史读取失败'),
            ('unreadable', {'d': {'readable': False}}, '按应用统计不可用'),
            ('partial', {'d': partial}, '部分记录'),
            ('long', {'d': long_name}, 'Huge'),
        ]:
            self.evaluate("d => { S.appUsage[1] = d; paintAppsObservation() }", fixture)
            text = self.loc('#apps-sub').inner_text()
            self.verify('热点样本 · ' + key, expected in text, text[:120])
            if key == 'partial':
                self.verify('残缺记录不计算占比', '%' not in text and not self.loc('.fd-meter').count())
            self.bounds('热点样本 · ' + key)
            if key in ('partial', 'long'):
                self.photo('hotspot-' + key)
        self.choose('apps-sub', 'local')
        query = self.loc('#app-q')
        query.fill('zzz')
        self.verify('搜索无结果', '未找到' in self.loc('#apps-sub').inner_text())
        query.fill('')
        query.blur()
        rows = self.loc('#apps-sub [data-foldkey^=app] > .row-h')
        assert rows.count() > 0, '缺少模拟 UID 样本'
        self.evaluate("""() => {
            S.self = S.studio = S.dpi = null;
            S.connected = false;
            paintAppsObservation();
        }""")
        self.bounds('离线')
        self.verify('断线撤回 UID 归属', rows.count() == 0)
        self.evaluate('S.connected = true')

    def accessible_chart(self):
        field = self.loc('.fd-scrub')
        cdp = self.page.context.new_cdp_session(self.page)
        try:
            for i, key in enumerate(('cycle', 'today', '7d', '30d', 'cycle')):
                self.period(key)
                for action in ('Home', 'End', 'ArrowLeft', 'ArrowLeft', 'ArrowLeft'):
                    field.press(action)
                self.evaluate('paintPU()')
                value = field.evaluate(CURSOR)
                self.verify('时段切换后游标与读数一致 · ' + key, value['aligned'], value)
                root = cdp.send('DOM.getDocument')['root']['nodeId']
                node = cdp.send('DOM.querySelector', {'nodeId': root, 'selector': '.fd-scrub'})
                ax = cdp.send('Accessibility.getPartialAXTree', node)['nodes'][0]
                # Some Chromium builds expose only the range index as
                # valuetext. Verify the actual referenced description too.
                raw = next((p['value']['value'] for p in ax.get('properties', [])
                            if p['name'] == 'valuetext'), '')
                desc = ax.get('description', {}).get('value', '')
                name = ax.get('name', {}).get('value', '')
                self.state['chart'].append({'period': key, 'name': name, 'description': desc,
                                            'value': raw})
                readable = all(t in desc for t in [value['caption'], *value['labels']])
                self.verify(f'无障碍图表读数 {i+1} · {key}',
                            ax['role']['value'] == 'slider' and '流量' in name and
                            (raw == value['text'] or readable), self.state['chart'][-1])
        finally:
            cdp.detach()

    def stats_fixtures(self):
        self.go('stats')
        self.accessible_chart()
        sample = {'date': '2026-12-02', 'cell': 0, 'wifi': 0, 'hotspot': 0}
        alert = {'by_sim': [{'slot': 1, 'plan_bytes': 1_200_000_000, 'cycle_used': 1_164_000_000, 'used_pct': 97},
                            {'slot': 2, 'plan_bytes': 400_000_000, 'cycle_used': 480_000_000, 'used_pct': 120}],
                 'sources': {'error': '验证源失败'}}
        for key, fixture, expected in [
            ('error', {'err': '读取失败'}, ['读取失败']),
            ('empty', {'r': {'by_day': []}}, ['还没有流量明细']),
            ('zero', {'r': {'by_day': [sample]}}, ['没有记录到流量增量']),
            ('single', {'r': {'totals': {'cellular': {'total': 1234}},
                              'by_day': [dict(sample, cell=1234)]}}, ['12-02']),
            ('alert', {'r': alert}, ['接近套餐上限', '已达套餐上限', '验证源失败']),
        ]:
            self.evaluate('d => { S.pu[S.puPeriod] = d; paintPU() }', fixture)
            text = self.loc('#pu-body').inner_text()
            self.verify('账单样本 · ' + key, all(t in text for t in expected), text[:180])
            self.bounds('账单样本 · ' + key)
        self.photo('alerts')
        self.choose('aseg', 'dpi')
        self.wait("() => $('#dpi-cov-ring')")
        self.evaluate("() => { S.dpi = null; S.connected = false; paintDpi(true) }")
        self.verify('DPI 过期撤回覆盖率', self.loc('#dpi-cov-ring').count() == 0)
        self.bounds('DPI 离线')
        self.photo('dpi-offline')


def check(browser, html, out, size, deep=False):
    width, height = map(int, size.split('x'))
    out = out / size
    out.mkdir(exist_ok=True, parents=True)
    state = {'size': size, 'browser': browser.version, 'checks': [], 'errors': [], 'chart': []}
    # Use a new context for the injected fixtures. A disconnected snapshot
    # must not influence the normal interaction sequence at any size.
    for fixtures in ([False, True] if deep else [False]):
        page, errors = open_preview(browser, html, width=width, height=height, freeze_time=1797568337)
        page.set_default_timeout(12500)
        state['errors'] = errors
        view = Review(page, out, state)
        try:
            assert view.evaluate("window.__HNC_MOCK_PREVIEW__ === true && !!window.HNCMock && focusLayout()")
            view.wait(READY)
            state['layout'] = view.evaluate('liquidLayout()')
            if fixtures:
                # Reconnection would replace the intentionally disconnected
                # snapshot mid-assertion. Only pause background polling in
                # this disposable context. Page entry still loads mock data.
                view.evaluate('() => { clearTimeout(pollT); stopSlowPolls(); window.schedulePoll = () => {} }')
                view.wait('() => !pollBusy && !dpiRead')
                view.app_fixtures()
                view.stats_fixtures()
            else:
                view.apps()
                view.stats()
            assert not errors, errors
        except Exception as exc:
            state['failure'] = str(exc)
            view.photo('failure')
            raise
        finally:
            (out/'report.json').write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding='utf-8')
            page.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('preview', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('--sizes', nargs='+', default=['390x844', '320x720', '915x412'])
    args = parser.parse_args()
    html = args.preview.read_text(encoding='utf-8')
    if "connect-src 'none'" not in html or 'window.__HNC_MOCK_PREVIEW__=true' not in html:
        parser.error('请使用 --sealed 和 --layout=focus 或 --layout=fusion 生成的离线预览')
    with sync_playwright() as p:
        browser = launch(p)
        try:
            for i, size in enumerate(args.sizes):
                check(browser, html, args.out, size, i == 0)
        finally:
            browser.close()


if __name__ == '__main__':
    main()
