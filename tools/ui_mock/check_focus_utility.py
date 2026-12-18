"""Exercise guard and settings in the compact offline layouts.
python tools/ui_mock/check_focus_utility.py preview.html [--layout fusion] [--shots directory]
"""
import argparse
from pathlib import Path
from playwright.sync_api import expect, sync_playwright
from check_matrix import check, launch, open_preview


def exercise(browser, html, width, height, mode, shots, preferred='focus'):
    page, errors = open_preview(browser, html, width=width, height=height, freeze_time=1797568337)
    page.set_default_timeout(8000)
    page.evaluate("([m,p]) => { setTheme(m); setLgLayout(p); go('vector') }", [mode,preferred])
    assert page.get_attribute('html', 'data-layout') == preferred
    get = page.locator

    def tap(selector):
        button = get(selector).first
        button.evaluate("b => b.scrollIntoView({block:'center', behavior:'instant'})")
        button.tap()

    def verify(stage):
        problems = check(page, 'liquid') + errors
        assert not problems, (width, height, mode, stage, problems)
        if shots:
            page.wait_for_timeout(400)
            page.screenshot(path=shots / f'{width}x{height}-{mode}-{stage}.png')

    def roundtrip(drafts):
        layouts = ['standard']
        if page.locator('#lab-layout [data-layout-pick=fusion]').count():
            layouts.append('focus' if preferred == 'fusion' else 'fusion')
        for layout in [*layouts, preferred]:
            page.evaluate('layout => setLgLayout(layout)', layout)
            for selector, value in drafts.items():
                expect(get(selector)).to_have_value(value)
                expect(get(selector)).to_have_attribute('data-dirty', '1')

    def edit(selector, value):
        field = get(selector)
        field.fill(value)
        field.blur()
        expect(field).to_have_attribute('data-dirty', '1')

    health = '[data-v6-act=toggle-health]'
    expect(get(health)).to_be_visible()
    verify('guard')
    tap(health)
    expect(get('#v6-health-drawer')).to_be_visible()
    tap(health)
    expect(get('#v6-health-drawer')).to_be_hidden()

    drafts = {}
    for key in ('shortcuts', 'express', 'leash', 'thermo'):
        opener = f'[aria-controls=v6-info-{key}]'
        control = get(f'#v6-card-{key} [data-v6-tog={key}]')
        state = control.get_attribute('aria-checked') if key != 'shortcuts' else None
        tap(opener)
        expect(get(opener)).to_have_attribute('aria-expanded', 'true')
        if key in ('leash', 'thermo'):
            tap(f'[data-v6-fold={key}] summary')
            values = {'#v6-ul-grace': '237', '#v6-ul-kbps': '1820'} if key == 'leash' else {
                '#v6-th-t1': '41', '#v6-th-t2': '46'}
            for selector, value in values.items():
                edit(selector, value)
            drafts.update(values)
            roundtrip(drafts)
        tap(opener)
        expect(get(opener)).to_have_attribute('aria-expanded', 'false')
        if state is not None:
            expect(control).to_have_attribute('aria-checked', state)

    tabs = '[data-seg=v6-tab]'
    tap(f'{tabs} [data-v=host]')
    verify('host')
    tap(f'{tabs} [data-v=privacy]')
    records = '#lgd-stream-list details[data-lgd-id]'
    expect(get(records).first).to_be_visible()
    expect(get('[data-v6-act=lgd-copy-raw]:visible')).to_have_count(0)
    tap(records + ' summary')
    expect(get('[data-v6-act=lgd-copy-raw]:visible')).to_have_count(1)
    details = '[data-v6-act=lgd-toggle-btn]:visible'
    tap(details)
    expect(get(details)).to_have_text('收起原文')
    tap(details)
    expect(get(details)).to_have_text('查看原文')
    verify('record')
    tap(records + ':nth-of-type(2) summary')
    expect(get(records + '[open]')).to_have_count(1)
    tap(records + '[open] summary')
    expect(get('[data-v6-act=lgd-copy-raw]:visible')).to_have_count(0)
    filter_bar = '[data-v6-fold=focusFilter] summary'
    tap(filter_bar)
    for selector in ('[data-v6-act=lgd-origin-filter][data-origin=host]',
                     '[data-v6-act=lgd-filter][data-type=GPS]'):
        tap(selector)
        expect(get(selector)).to_have_attribute('aria-pressed', 'true')
    tap(filter_bar)
    expect(get(filter_bar)).to_contain_text('本机应用 · 精准定位')
    verify('privacy')
    tap(f'{tabs} [data-v=troubleshoot]')
    tap('[data-v6-fold=focusDevices] summary')
    expect(get('[data-v6-fold=focusDevices] [data-v6-act=open-scalpel]').first).to_be_visible()
    tap('[data-v6-fold=focusDevices] summary')
    tap('#v6-card-scalpel [data-scope=host]')
    expect(get('#v6-sc-title')).to_be_visible()
    expect(get('#v6-sc-title')).to_contain_text('本机')
    tap('[data-v6-act=scalpel-close]')
    expect(get('#sheet.show')).to_be_hidden()
    verify('connections')

    page.evaluate("go('settings')")
    search = get('#set-q')
    expect(search).to_be_visible()
    verify('settings')
    tap('[data-seg=set-lv] [data-v=adv]')
    expect(get('[data-lv-sec=adv]')).to_be_visible()
    expect(get('[data-lv-sec=basic]')).to_be_hidden()
    search.fill('频段')
    expect(get('#p-settings [data-tool=radio]')).to_be_visible()
    search.fill('nonexistent-settings-key')
    expect(get('#set-empty')).to_be_visible()
    search.fill('')
    expect(get('#set-empty')).to_be_hidden()
    expect(get('[data-lv-sec=basic]')).to_be_hidden()
    tap('[data-seg=set-lv] [data-v=all]')
    tap('[data-key=scard-alert]')
    tap('[data-key=ud]')
    edit('#ud-qs', '21')
    roundtrip({'#ud-qs': '21'})
    if width == 390:
        for w, h in [(915, 412), (width, height)]:
            page.set_viewport_size({'width': w, 'height': h})
            page.wait_for_function("""twoColumns => {
                const left = key => document.querySelector('[data-key=scard-' + key + ']').getBoundingClientRect().left;
                return (left('alert') - left('hs') > 100) === twoColumns;
            }""", arg=w > h)
            expect(get('#ud-qs')).to_have_value('21')
            expect(get('#ud-qs')).to_have_attribute('data-dirty', '1')
    verify('alerts')
    page.close()
    print(f'{width}x{height} {mode}: OK', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('html', type=Path)
    parser.add_argument('--shots', type=Path)
    parser.add_argument('--layout', choices=['focus', 'fusion'], default='focus')
    args = parser.parse_args()
    if args.shots:
        args.shots.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = launch(playwright)
        source = args.html.read_text(encoding='utf-8')
        for view in [(320, 720, 'dark'), (390, 844, 'light'), (915, 412, 'dark')]:
            exercise(browser, source, *view, args.shots, args.layout)
        browser.close()
