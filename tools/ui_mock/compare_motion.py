"""Make a phone-sized, synchronized motion comparison from two Chromium runs.

python record.py A.html A.mp4 --rail-only --fps 60 --dpr 3
python record.py B.html B.mp4 --rail-only --fps 60 --dpr 3
python compare_motion.py A-frames B-frames HNC-Lens.mp4

Only the captions are typeset here. Both views use source frames from the
same device-relative touch path. Slow replay uses every source frame at 30
fps with no generated or interpolated UI frames.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from check_matrix import launch, sync_playwright
from print_review import LOGO

WIDTH, HEIGHT = 390, 572
CROP = 164
POSITIONS = (96,296)
FPS = 30
CAPTIONS = [
    ('先看完整手势','从「设备」往右拖，再折回「护航」松手。'),
    ('按住「设备」','选中透镜抬起，轮廓略高于底栏。'),
    ('停在两项之间','透镜两侧同时映出相邻的图标。'),
    ('向右滑过图标','滑动时镜片拉长，图标留在原位。'),
    ('折回「护航」','反向时透镜先回缩，再跟着手指向左。'),
    ('松手吸附','此时才切换页面，B 的搜索按钮随之收起。')
]

LAYOUT = """
<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<style>
*{box-sizing:border-box}
body{margin:0;color:#171b23;background:#f2f5f9;
  font:500 14px/1.45 "Noto Sans CJK SC",sans-serif}
header,header div,section,footer div{display:flex;align-items:center}
header,section{padding-inline:18px;justify-content:space-between}
header{height:60px}
header div{gap:4px;font-size:19px;color:#0857aa;font-weight:700;letter-spacing:-.2px}
header i{margin:0 6px;width:1px;height:17px;background:#b7c8d9}
header b{font-size:17px;color:#162238}
header small{font-size:13px;font-variant-numeric:tabular-nums;color:#304358}
section{height:36px;font-size:12px;color:#435670;background:#fff}
section b{font-size:14px;color:#15263f}
section.night{background:#202733;color:#b5cce3}
section.night b{color:#f1f6ff}
main{height:164px}
footer{height:112px;padding:17px 18px 0}
footer div{height:3px;gap:3px}
footer i{background:#ccdae8;height:100%;flex:1}
footer i.on{background:#2077cd}
h1{margin:10px 0 3px;font-size:22px}
p{margin:0;color:#31465f;font-size:14px}
</style>
<header><div>__logo__ HNC<i></i><b>底栏对照</b></div><small></small></header>
<section class="night"><b>B　聚焦布局</b>深色 · 分层玻璃</section><main></main>
<section><b>A　标准布局</b>浅色 · 全域玻璃</section><main></main>
<footer><div></div><h1></h1><p></p></footer>
</html>
""".replace('__logo__',LOGO)


def timing(folder,tag):
    meta=json.loads((folder/'review.json').read_text())
    trace=json.loads((folder/'trace.json').read_text())
    chapter=meta['chapters'][0]
    assert chapter[0]==tag+' 底栏' and meta['fps'] in (30,60)
    marks=dict(chapter[-1])
    n=chapter[3]+1
    assert all(row[1]=='devices' and row[3] for row in trace[marks['按住']:marks['松开']])
    assert all(row[1]=='vector' and not row[3] for row in trace[marks['松开']:n])
    assert max(row[2] for row in trace[:n])>trace[n-1][2]+35
    assert all((folder/f'{i:04}.jpg').is_file() for i in range(n))
    return dict(fps=meta['fps'],scale=meta['dpr'],count=n,marks=marks)


def render_slate(tmp,dpr):
    with sync_playwright() as pw:
        browser=launch(pw)
        page=browser.new_page(viewport={'width':WIDTH,'height':HEIGHT},
                              offline=True,device_scale_factor=dpr)
        page.set_content(LAYOUT)
        for i,(title,info) in enumerate(CAPTIONS):
            assert page.evaluate("""async ([i,title,info])=>{
                const q=s=>document.querySelector(s);
                q('footer div').innerHTML=Array.from({length:i?5:1},(_,j)=>
                    '<i class="'+(j<i?'on':'')+'"></i>').join('');
                q('small').textContent=i?'0.5× 慢放':'1× 原速';
                q('h1').textContent=title;
                q('p').textContent=info;
                await document.fonts.ready;
                return document.body.scrollHeight===572 &&
                    q('p').offsetHeight<25 && q('p').getBoundingClientRect().bottom<=566 &&
                    [...document.querySelectorAll('main')].every((e,k)=>
                     e.getBoundingClientRect().height===164 && e.getBoundingClientRect().top===[96,296][k]);
            }""",[i,title,info])
            page.screenshot(path=tmp/f'title-{i}.png')
        browser.close()


def frame_ids(data):
    count,fps,marks=data['count'],data['fps'],data['marks']
    for i in range(0,count,fps//FPS):
        yield (i,0)
    starts=[marks['按住']+round(fps*.31),marks['两项之间']+round(fps*.29),
            marks['折返'],marks['松开']]
    # 60 Hz capture maps one to one to a 30 Hz half-speed replay.
    for i in range(count):
        for _ in range(2*FPS//fps):
            yield (i,1+sum(i>=start for start in starts))


def link(src,dst):
    try:
        os.link(src,dst)
    except OSError:
        shutil.copyfile(src,dst)


def compose(a,b,output):
    data=timing(a,'A')
    assert data==timing(b,'B')
    scale=int(data['scale'])
    assert data['scale']==scale and scale in (2,3)
    output.parent.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(prefix='rail-',dir=output.parent) as folder:
        tmp=Path(folder)
        render_slate(tmp,scale)
        order=list(frame_ids(data))
        for j,(i,t) in enumerate(order):
            link(tmp/f'title-{t}.png',tmp/f't-{j:04}.png')
            link(a/f'{i:04}.jpg',tmp/f'a-{j:04}.jpg')
            link(b/f'{i:04}.jpg',tmp/f'b-{j:04}.jpg')
        inputs=[]
        for key,ext in [('t','png'),('b','jpg'),('a','jpg')]:
            inputs+=['-threads','1','-framerate',str(FPS),'-i',str(tmp/(key+'-%04d.'+ext))]
        cuts=''.join(
            f'[{j}:v]crop={WIDTH*scale}:{CROP*scale}:0:{(844-CROP)*scale},'
            f'scale=iw:ih:in_range=pc:out_range=tv,format=yuv420p[c{j}];'
            for j in (1,2))
        w,h=(1080,1584) if scale==3 else (780,1144)
        graph=cuts+(
            '[0:v]format=yuv420p[slate];'
            f'[slate][c1]overlay=0:{POSITIONS[0]*scale}:shortest=1[first];'
            f'[first][c2]overlay=0:{POSITIONS[1]*scale}:shortest=1,'
            f'scale={w}:{h}:flags=lanczos,setsar=1[out]')
        subprocess.run(['ffmpeg','-y','-loglevel','error',*inputs,'-filter_complex_threads','1',
                        '-filter_complex',graph,'-map','[out]','-frames:v',str(len(order)),
                        '-an','-vcodec','libx264','-threads','2','-preset','fast','-crf','14',
                        '-pix_fmt','yuv420p','-movflags','+faststart',output],check=True)
        stream=json.loads(subprocess.check_output([
            'ffprobe','-v','error','-show_streams','-of','json',output]))['streams'][0]
        assert (stream['width'],stream['height'],int(stream['nb_frames']))==(w,h,len(order))
        print(f'{len(order)} frames at {FPS} fps, {stream["duration"]} s, {w}×{h}')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('standard','focus','output'):
        parser.add_argument(key,type=Path)
    args=parser.parse_args()
    compose(args.standard,args.focus,args.output)
