"""Compose the PNGs from capture_pair.py into printable, offline review sheets.

python tools/ui_mock/print_review.py ./gallery ./review
"""
import argparse
from base64 import b64encode
from html import escape
from pathlib import Path

from check_matrix import SKINS, ROUTES, launch, sync_playwright


LOGO = """<svg width="22" height="22" viewBox="0 0 28 28" fill="none"
 stroke="currentColor" stroke-width="3.9" stroke-linecap="round">
 <path d="M4 9v10M24 9v10M10.7 4.5v19M17.3 4.5v19"/>
 <path d="M11 14h6" stroke-width="3.25"/></svg>"""

CSS = """
*{box-sizing:border-box}
body{background:#f2f4f7;color:#191c23;margin:0;padding:26px;
 font:15px/1.45 Arial,"Noto Sans CJK SC",sans-serif}
header,b,figcaption{display:flex;align-items:center}
header,figcaption{justify-content:space-between}
b{gap:6px;font-size:20px;letter-spacing:-.045em;color:#1055ae}
small,span{font-size:14px;color:#616978}
header small{font-variant-numeric:tabular-nums}
main{display:grid;gap:24px 18px}
h1{font-size:26px;font-weight:700;margin:18px 0 4px}
p{margin:0 0 24px;color:#495262}
figure{margin:0}
figcaption{font-size:17px;font-weight:600;margin:0 0 8px}
figcaption span{font-weight:400}
img{display:block;width:100%}
img,.detail{border-radius:4px;box-shadow:0 1px 2px #10172212,0 4px 12px #1017220b}
.detail{height:180px;overflow:hidden;position:relative;margin-top:10px}
.detail img{width:200%;position:absolute;left:0;top:-590px;box-shadow:none}
"""


def make_sheets(src, output, browser):
    def sheet(name, title, intro, cols, width, cards, detail=False):
        view = 52 + 18 * (cols - 1) + cols * width
        page = browser.new_page(viewport={'width': view, 'height': 800},
                                device_scale_factor=2, offline=True, locale='zh-CN')
        doc = [f'<!doctype html><html lang="zh-CN"><meta charset="utf-8"><style>{CSS}</style>',
               f'<header><b>{LOGO} HNC</b><small>WebUI　 /　390 × 844　·　Chromium</small></header>',
               f'<h1>{escape(title)}</h1><p>{escape(intro)}</p>',
               f'<main style="grid-template-columns:repeat({cols},{width}px)">']
        for path, heading, note in cards:
            data = b64encode((src / (path + '.png')).read_bytes()).decode()
            image = f'<img src="data:image/png;base64,{data}" alt="">'
            doc.append(f'<figure><figcaption>{escape(heading)}<span>{escape(note)}</span></figcaption>')
            doc.append(image)
            if detail:
                doc.append('<div class="detail">' + image + '</div>')
            doc.append('</figure>')
        doc.append('</main></html>')
        page.set_content(''.join(doc))
        page.evaluate('document.fonts.ready')
        assert page.evaluate('Array.from(document.images).every(i=>i.complete && i.naturalWidth===780 && i.naturalHeight===1688)')
        assert page.evaluate('document.body.scrollWidth===innerWidth')
        path = output / f'HNC-{name}.jpg'
        page.screenshot(path=path, full_page=True, quality=95)
        page.close()
        print(path.name, flush=True)

    modes = [('light', '浅色'), ('dark', '深色')]
    sheet('First-Look', '两种布局', '按住底栏的「设备」向右拖动，停在两项之间，再折回松手。', 2, 390, [
        ('defaults/a', 'A　标准布局', '全域玻璃 · 树影'),
        ('defaults/b', 'B　聚焦布局', '分层玻璃 · 雪山')])
    sheet('Clarity', '壁纸为什么消失了', '四张图的玻璃浓度都是 0。第一张用上版模拟叠加模糊和遮罩的效果，参数为复现示例。其余三张都清除了这两项。', 4, 330, [
        ('controls/blur-light', '上版模拟', '模糊 24 px · 遮罩 65%'),
        ('before/light-devices', '上版', '全域玻璃'),
        ('pages/liquid-light-devices', 'A　标准布局', '全域玻璃'),
        ('pages/focus-light-devices', 'B　聚焦布局', '分层玻璃')])
    sheet('Device-Actions', '设备操作与筛选', 'B 把常驻工具收进设备标题旁的菜单。点「…」打开操作，点时间范围选择筛选条件。', 2, 390, [
        (f'controls/{v}-light-{scene}', label, note) for scene, notes in [
            ('actions', ('原位展开', '独立操作面板')),
            ('filters', ('快捷筛选', '时间与状态'))]
        for v, label, note in zip('ab', ['A　标准布局', 'B　聚焦布局'], notes)])
    sheet('Five-Themes', '五套主题', '同一时刻的模拟流量与设备。上排浅色，下排深色。初代玻璃保留 6.3.0 Alpha 2 的界面风格。', 5, 310, [
        (f'pages/{skin}-{mode}-devices', title, note) for mode, note in modes
        for skin, title in zip(SKINS, ['液态玻璃', '经典毛玻璃', '极简精密', '赛博机甲', '初代玻璃'])])
    sheet('Focus-Pages', 'B　聚焦布局', '五个页面使用同一张树影壁纸。上排浅色，下排深色。主要读数与操作分区，详情按需展开。', 5, 310, [
        (f'pages/focus-{mode}-{route}', title, note) for mode, note in modes
        for route, title in zip(ROUTES, ['设备', '应用', '智能护航', '分析', '设置'])])
    sheet('Recipes', '透镜与湖面', 'A 版全域玻璃，浓度 0。每张截图下方放大了同一处边缘，便于观察玻璃内的岩壁与水面。', 3, 390, [
        (f'recipes/{mode}-{recipe}', title, note) for mode, note in modes
        for recipe, title in [('pure', '纯透无框'), ('prism', '棱镜色散'), ('dew', '凝脂水滴')]], detail=True)
    sheet('Wallpapers', '不同壁纸下的明暗适配', '同一列使用同一张照片、相同明暗与玻璃浓度。上排为 A，下排为 B。', 4, 330, [
        (f'{folder}/{photo}-{mode}', title, label) for folder, label in [
            ('wallpapers', 'A · 全域'), ('focus', 'B · 分层')]
        for photo, mode, title in [('clouds', 'light', '蓝天'), ('forest', 'light', '森林'),
                                   ('night', 'dark', '城市'), ('mountains', 'dark', '雪山')]])


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('gallery', type=Path)
    cli.add_argument('output', type=Path)
    args = cli.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        br = launch(pw)
        make_sheets(args.gallery, args.output, br)
        br.close()
