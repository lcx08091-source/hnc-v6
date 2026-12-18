"""Render check_optics.py crops and measurements as a single review sheet.

python optics_report.py ./optics HNC-Optical-Samples.png
"""
import argparse
from base64 import b64encode
from io import BytesIO
import json
from pathlib import Path

from PIL import Image
from check_matrix import launch, sync_playwright

STYLE = """
*{box-sizing:border-box}
body{background:#f8f8f8;margin:0;padding:48px;color:#16181c;
 font:24px/1.5 Arial,"Noto Sans CJK SC",sans-serif;font-variant-numeric:tabular-nums}
header{display:flex;justify-content:space-between;align-items:center;color:#505259}
b{color:#1253a3;letter-spacing:.02em}
h1{font-size:52px;margin:16px 0 11px;letter-spacing:-.03em}
p{margin:0;color:#474a51}
section{margin-top:36px;border-top:1px solid #c7cbd1;padding-top:23px}
h2{font-size:31px;margin:0 0 19px}
h2 b{font:530 23px ui-monospace,monospace;margin-right:16px}
div{display:grid;grid-template-columns:repeat(3,1fr);gap:18px;margin-bottom:12px}
img{display:block;width:100%;height:auto}
figure{margin:0;min-width:0}
figcaption{margin:10px 0 4px;font-size:25px;font-weight:640}
small{display:block;color:#4c5157;font-size:21px}
footer{font:20px/1.55 Arial,"Noto Sans CJK SC",sans-serif;color:#4f5359;margin-top:32px}
"""


def report(folder, output):
    values=json.loads((folder/'metrics.json').read_text())
    if values['dpr']!=2:
        raise ValueError('Run check_optics.py at DPR 2 for this crop layout')
    content=['''<!DOCTYPE html><html lang="zh-CN"><meta charset="utf-8"><style>'''+STYLE+'''</style>
    <header><b>HNC &nbsp; / &nbsp; 液态玻璃</b><span>Chromium &nbsp; · &nbsp; WebGL 2 &nbsp; · &nbsp; DPR 2</span></header>
    <h1>玻璃边缘与透射</h1>
    <p>前三组用生产光学引擎绘制测试图，最后一组截自离线审核版。所有局部均取自浏览器截图。</p>''']

    def group(code, title, figures, note):
        content.append(f'<section><h2><b>{code}</b>{title}</h2><div>')
        for filename,box,label,stat in figures:
            with Image.open(folder/(filename+'.png')) as screen:
                if box[2]>screen.width or box[3]>screen.height:
                    raise ValueError(filename)
                png=BytesIO()
                screen.crop(box).save(png,'PNG')
                uri='data:image/png;base64,'+b64encode(png.getvalue()).decode()
            content.append(f'<figure><img src="{uri}"><figcaption>{label}</figcaption><small>{stat}</small></figure>')
        content.append(f'</div><p>{note}</p></section>')

    rim=(14,24,356,214)
    number=(204,173,564,373)
    dock=(0,1500,780,1660)
    names=[('grid-pure','纯透无框'),('grid-prism','棱镜色散'),('grid-dew','凝脂水滴')]
    group('01', '同一块网格，三种配方',
          [(name,rim,title,'中心标准差 %.2f'%values[name]['center-std']) for name,title in names],
          '观察左上角的线条弯曲幅度。此处记录同一中心区域的像素标准差，数值越低，网格的黑白反差越小。')
    names=[('diag-none','仅柔化'),('diag-neutral','加入折射'),('diag','再加入色散')]
    group('02', '打开和关闭色散',
          [(name,rim,title,'边缘通道差均值 %.2f'%values[name]['edge-channel-mean']) for name,title in names],
          '背景只有黑白条纹。逐像素计算最亮和最暗颜色通道之差，再取上边缘的均值。色散开启后，中心区域的最大通道差为 %d。'%values['diag']['center-channel-max'])
    group('03', '纯色和文字对照',
          [('flat',rim,'纯灰背景','边缘最大通道差 %d'%values['flat']['edge-channel-max']),
           ('diag',number,'静止时的数字','前景最大像素差 %d'%values['foreground']['max']),
           ('color-scroll',number,'背景移动后的数字','前景最大像素差 %d'%values['foreground-scroll']['max'])],
          '白底数字与关闭光学效果时的同一前景区域比较。彩色底图移动 32 个 CSS 像素，靠近中心的取样区域测得位移为 %d 个 CSS 像素。'%values['scroll-alignment']['offset'])
    group('04','底栏选中透镜',
          [('lens-held',dock,'按住','设备'),('lens-drag',dock,'拖动','经过分析'),('lens-snapped',dock,'松开','停在分析')],
          '高对比色带用来观察玻璃边缘和移动轨迹，正常使用时可换回自己的壁纸。')
    content.append('<footer>这些数值用于比较同一浏览器、同一场景下的光学变化。不同手机的合成方式和实际触控帧率需要在设备上复测。</footer></html>')
    with sync_playwright() as pw:
        browser=launch(pw)
        page=browser.new_page(viewport={'width':1212,'height':900},offline=True)
        page.set_content(''.join(content))
        page.evaluate('document.fonts.ready')
        assert page.evaluate('Array.from(document.images).every(i=>i.complete && i.naturalWidth)')
        assert page.evaluate('document.body.scrollWidth===innerWidth')
        page.screenshot(path=output,full_page=True)
        browser.close()


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('optics', type=Path)
    cli.add_argument('out', type=Path)
    args=cli.parse_args()
    report(args.optics,args.out)
