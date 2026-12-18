"""Mobile PDF from the actual offline captures. No external resources.

python tools/ui_mock/phone_review.py gallery lift/b/390x844@3.2-light review.pdf
"""
from argparse import ArgumentParser
from base64 import b64encode
from html import escape
from pathlib import Path

from check_matrix import launch, sync_playwright
from print_review import LOGO

CSS = """
@page{size:480px 736px;margin:0}
*{box-sizing:border-box;print-color-adjust:exact;-webkit-print-color-adjust:exact}
body,figure,figcaption,h1,p{margin:0}
body{font:14px/1.54 Arial,"Noto Sans CJK SC",sans-serif}
section{
  --ink:#131923;--muted:#415169;--line:#cbd3df;--accent:#095cbb;
  background:#f4f7fb;color:var(--ink);padding:22px 24px 18px;
  width:480px;height:736px;display:flex;flex-direction:column;
  break-after:page;break-inside:avoid;overflow:hidden
}
section:last-child{break-after:auto}
section.dark{
  --ink:#f4f7fa;--muted:#bcc9db;--line:#354458;--accent:#8dcbff;
  background:#121922
}
header,header b,figcaption,footer{display:flex;align-items:center}
header,figcaption{justify-content:space-between}
header b{gap:5px;font-size:18px;letter-spacing:-.045em;color:var(--accent)}
header span{font-weight:600;font-size:12px;letter-spacing:.04em;color:var(--muted)}
h1{font:700 25px/1.3 "Noto Sans CJK SC";letter-spacing:-.04em;margin:17px 0 6px}
p{height:46px;color:var(--muted)}
main{margin-top:17px;display:grid;align-items:start;gap:12px;grid-template-columns:repeat(2,1fr)}
img{display:block;width:100%;border-radius:9px}
figure{margin:0;overflow:hidden}
figcaption{font-size:14px;font-weight:700;margin:0 0 7px}
figcaption span{font:12px/1.45 "Noto Sans CJK SC";color:var(--muted)}
footer{
  padding-top:10px;border-top:1px solid var(--line);color:var(--muted);
  margin-top:auto;font-size:13px;line-height:1.56;min-height:52px
}
.motion,.recipes{grid-template-columns:1fr;gap:12px}
.motion figure,.recipes figure{display:flex;align-items:center;justify-content:space-between}
.motion img{width:304px;border-radius:7px}
.motion figcaption,.recipes figcaption{display:block;margin:0;width:116px}
.motion span,.recipes span{display:block;margin-top:3px}
.reference{gap:5px}
.reference img{width:326px}
.reference figcaption{width:95px}
.reference figure:nth-child(odd){color:var(--accent)}
.reference figure:nth-child(2n + 3){margin-top:14px}
.recipes{gap:18px}
.recipes img{width:285px;height:148px;object-fit:cover;object-position:50% 14%}
.recipes figcaption{width:125px;font-size:16px}
.recipes span{font-size:13px;line-height:1.65;margin-top:7px}
.six{grid-template-columns:repeat(3,1fr);row-gap:18px}
.six figcaption{font-size:13px}
.six img{height:207px;object-fit:cover;object-position:top}
.notes{gap:22px;align-items:center}
.notes aside{display:grid;gap:18px}
.notes div{font-size:13px;line-height:1.67;color:var(--muted)}
.notes b{display:block;color:var(--ink);font-size:15px;margin-bottom:4px}
"""

def build(gallery, lift, reference_bars=None):
    def image(file,alt):
        data=b64encode(file.read_bytes()).decode('ascii')
        return f'<img alt="{escape(alt)}" src="data:image/png;base64,{data}">'

    def figure(file,label,note='',folder=gallery):
        caption=f'<figcaption>{escape(label)}<span>{escape(note)}</span></figcaption>'
        return '<figure>'+caption+image(folder/(file+'.png'),label)+'</figure>'

    def pair(a,b):
        return '<main>'+figure(*a)+figure(*b)+'</main>'

    chapters=[]
    def add(topic,title,intro,content,foot,dark=False):
        chapters.append((topic,title,intro,content,foot,dark))

    add('离线审核','两种设备页',
        'A 保留常用入口和全域玻璃。B 让速率直接落在壁纸上，把操作收进列表。两版共用同一套设备和流量数据。',
        pair(('defaults/a','A　标准布局','浅色 · 林间晴空'),
             ('defaults/b','B　聚焦布局','深色 · 雪山暮色')),
        '先试 HNC-Focus.html。想在同一张照片上切换布局，可以在设置的「主题外观」里单独改变布局和玻璃范围。')

    add('清透','壁纸为什么会变成色块',
        '上一版的「清透」只改玻璃浓度。壁纸自身仍可带模糊和遮罩。左图用实验参数复现，右图把这两项也一起归零。',
        pair(('controls/blur-light','上版复现','24 px · 遮罩 65%'),
             ('pages/liquid-light-devices','点清透后','0 px · 遮罩 0%')),
        '左图的参数用于复现实验，无法从手机截图反推原值。手调浓度仍保留壁纸设置。「一键清透」旁的撤销可恢复原来的搭配。')

    add('层次','先看速率，再看设备',
        '选同一张照片、同一组流量和浓度，比较两种信息密度。B 把批量、搜索和六个常驻筛选收起来，首屏留给设备。',
        pair(('before/dark-devices','上版','全域玻璃'),
             ('pages/focus-dark-devices','B　聚焦布局','分层玻璃')),
        'B 默认让列表保持实底，长时间读数字时背景不会干扰行文。喜欢透出照片，可以保留聚焦布局，单独改为全域玻璃。',True)

    if reference_bars:
        # Use explicitly selected bar crops only. Don't embed a personal video
        # or capture the contents of other applications in the review.
        samples=[('lift','按住首项'),('last','移到末项'),('between','停在两项间')]
        pairs=''.join(figure(key,'参考录屏',name,folder=reference_bars)+
                      figure(key,'HNC · B',name,folder=lift) for key,name in samples)
        add('动作参考','从四项到五项',
            '对照录屏和 B 的三个停点。先看透镜能否抬出底栏，再看末端与搜索钮的间距，最后看镜片两侧的图标。',
            '<main class="motion reference">'+pairs+'</main>',
            '两组底栏截图等比缩放，按相近动作配对。HNC 多一项，透镜随每格的宽度调整，搜索钮单独响应点击。')

    stops=[('rest','静止','保留当前选中项'),('lift','按下','透镜越过轨道边缘'),
           ('between','停在两项之间','两侧符号同时入镜'),('across','向右滑','图标仍在原位'),
           ('reverse','折回','接续当前位置'),('commit','松手吸附','落定后切换页面')]
    add('底部导航','透镜滑过固定的图标',
        '长按「设备」，沿底栏慢慢滑到两项中间。观察镜片两侧的图标和文字，接着快速折返，松手时才选定页面。',
        '<main class="motion">'+''.join(figure(*row,folder=lift) for row in stops)+'</main>',
        '这里是多次触控检查里的六个停点。连续动作见 HNC-B.mp4。想逐帧查看可打开 HNC-Motion.html。')

    add('设备管理','筛选和操作分开',
        '设备标题旁的「…」打开操作面板。点时间范围可以组合筛选，确认前先看符合条件的设备数量。',
        pair(('controls/b-light-actions','设备操作','常用项在首层'),
             ('controls/b-light-filters','筛选设备','范围和状态')),
        '搜索入口是设备页底栏旁的圆形放大镜。清理离线记录、撤销运行规则等入口放进「维护与清理」，原有确认步骤保留。')

    add('设备详情','在设备行内改策略',
        '点开设备，切换网络控制、应用与配额、连接详情。分段切换时保留正在输入的数值。各项策略仍需单独提交。',
        pair(('controls/b-dark-delay','弱网模拟','延迟与抖动'),
             ('controls/b-dark-quota','用量管理','配额与进度')),
        '独立预览使用内存中的模拟设备。限速、丢包、封锁和配额操作都不会接触真实热点或系统规则。',True)

    add('应用与护航','先看谁在用，再看风险',
        '应用页把识别结果和用量放在一起。护航页保留运行状态与常用开关，检查证据和设备明细按需展开。',
        pair(('pages/focus-dark-apps','应用','流量与分类'),
             ('pages/focus-dark-vector','智能护航','状态与提醒')),
        '深色底栏单独限制高亮背景的透光量，避免壁纸中的天空冲淡选中项。壁纸本身保持原有亮暗。',True)

    add('分析与设置','先看趋势，再找选项',
        '分析页把时间、流量走势和来源放到同一阅读面。设置保留搜索、常用入口和分组，复杂选项在展开后出现。',
        pair(('pages/focus-light-stats','分析','时间与流量'),
             ('pages/focus-light-settings','设置','搜索与常用项')),
        '设备页的实时曲线支持按住查看读数。调整外观时，沿滑杆竖向滑动会滚动页面，横向拖动才会改值。')

    recipes=[('pure','纯透无框','边缘更薄，背景细节保留得多，透射更直接。'),
             ('prism','棱镜色散','在高反差边缘分开取样。纯色背景不会出现固定彩边。'),
             ('dew','凝脂水滴','曲面更宽，光学柔化更强，圆角过渡更缓。')]
    add('材质','同一湖面上的三种配方',
        '同一组数据和同一张壁纸，下面都选了清透。浓度改变玻璃的底色，配方另行控制曲率、折射和柔化。',
        '<main class="recipes">'+''.join(figure('recipes/dark-'+key,a,b) for key,a,b in recipes)+'</main>',
        '这里展示相同位置的局部。查看整页可打开 HNC-Compare.html。导出调试预设时，壁纸本身和网络设置不会写入 JSON。',True)

    themes=[('liquid','A · 标准布局'),('focus','B · 聚焦布局'),('alpha2','初代玻璃'),
            ('frosted','经典毛玻璃'),('default','极简精密'),('cyber','赛博机甲')]
    add('主题','五套主题，六种组合',
        '两种布局都属于液态玻璃。喜欢 6.3.0 Alpha 2 的外观，可以直接切换到第五套主题「初代玻璃」。',
        '<main class="six">'+''.join(figure('pages/'+k+('-light' if n<3 else '-dark')+'-devices',v)
                                      for n,(k,v) in enumerate(themes))+'</main>',
        '截图取设备页上半部分。HNC-Layout-Matrix.zip 收录手机、平板和横屏的原始截图。解压后打开 index.html 可筛选比较。')

    notes=[('先固定读数','在「调试」里暂停模拟，然后收起入口。回到页首轻点 HNC 可以再打开。'),
           ('换自己的壁纸','从「设置 → 主题外观」导入照片。确认模糊和遮罩的数值，再决定是否用一键清透。'),
           ('看实际滑动','慢拖、快速折返、滑出后松手，再试连续切页。可以用调试面板中的性能自测记录帧间隔。'),
           ('保留喜欢的设置','在调试面板保存和导出预设。另记布局、玻璃范围、模糊与遮罩，方便复现。')]
    add('手机复核','用自己的照片再试一次',
        '解压离线包后，用支持本地脚本的浏览器打开其中一份 HTML。每个文件都可以单独使用，无需安装模块。',
        '<main class="notes">'+figure('controls/b-light-appearance','主题外观','B · 浅色')+
        '<aside>'+''.join(f'<div><b>{a}</b>{b}</div>' for a,b in notes)+'</aside></main>',
        '本册采用 Chromium 实际截图。Android WebView 的滤镜兼容、键盘避让、手势区和高刷跟手感仍需在手机上确认。')

    body=[]
    for no,(topic,title,intro,main,footer,dark) in enumerate(chapters,1):
        body.append(f'<section class="{"dark" if dark else "light"}"><header><b>{LOGO}HNC</b>'+
                    f'<span>{topic}　 {no:02} / {len(chapters)}</span></header>'+
                    f'<h1>{title}</h1><p>{intro}</p>{main}<footer>{footer}</footer></section>')
    return ('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'+
            '<title>HNC · 玻璃与布局审核</title><style>'+CSS+'</style></head><body>'+
            ''.join(body)+'</body></html>')


def print_pdf(browser, html, output, proofs):
    page=browser.new_page(viewport={'width':480,'height':736},offline=True,locale='zh-CN')
    page.set_content(html)
    page.evaluate('Promise.all(Array.from(document.images, i=>i.decode()))')
    # Keep the text selectable and the original screenshot dimensions.
    # Chromium can embed a JPEG stream directly in the phone PDF. Keep
    # the small optical crops lossless so RGB edges can be inspected.
    page.evaluate("""async () => {
        const codec=document.createElement('canvas');
        const ctx=codec.getContext('2d',{alpha:false});
        for (const shot of document.querySelectorAll('main:not(.motion) img')) {
            codec.width=shot.naturalWidth;
            codec.height=shot.naturalHeight;
            ctx.drawImage(shot,0,0);
            shot.src=codec.toDataURL('image/jpeg',.94);
            await shot.decode();
        }
        codec.width=codec.height=0;
    }""")
    page.evaluate('document.fonts.ready')
    errors=page.evaluate("""Array.from(document.querySelectorAll('section,main,figure,p,footer')).filter(
        e=>e.scrollWidth>e.clientWidth+2 || e.scrollHeight>e.clientHeight+2
    ).map(e=>[e.nodeName,e.textContent.slice(0,34),e.scrollHeight,e.clientHeight])""")
    if errors:
        raise ValueError(errors)
    if proofs:
        proofs.mkdir(exist_ok=True,parents=True)
        for i,section in enumerate(page.locator('section').all(),1):
            section.screenshot(path=proofs/f'{i:02}.jpg',quality=92)
    page.pdf(path=output,prefer_css_page_size=True,print_background=True,tagged=True)
    page.close()


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__)
    for field in ('gallery','lift','output'):
        parser.add_argument(field,type=Path)
    parser.add_argument('--proofs',type=Path)
    parser.add_argument('--reference-bars',type=Path,
                        help='optional private folder with lift, last, between PNG crops of the reference bar')
    args=parser.parse_args()
    html=build(args.gallery,args.lift,args.reference_bars)
    with sync_playwright() as pw:
        chromium=launch(pw)
        print_pdf(chromium,html,args.output,args.proofs)
        chromium.close()
