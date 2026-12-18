"""Build a portable motion loupe from record.py --harmony --fps 30 --dpr 2.

python replay_motion.py HNC-WebUI-Review-frames HNC-Motion.html
python replay_motion.py B-frames HNC-Motion.html --pair A-frames
The frame offsets are specific to the 30 Hz walkthrough. No tweening, touch
overlay or animations are added to the browser captures. Boxes use CSS pixels.
"""
import argparse
import base64
import hashlib
import json
from io import BytesIO
from pathlib import Path

from PIL import Image

# UI label, caption, first / last (inclusive), crop, phase boundaries.
CHAPTERS = [
    ('底栏', '拖过「分析」再折返，观察透镜的拉伸和吸附。', 526, 616,
     (0, 574, 390, 844), [('按住', 533), ('横拖', 538), ('回拉', 575), ('松开', 589)]),
    ('筛选', '回拉到「限速」后松手，留意选中块和名单更新的顺序。', 301, 376,
     (0, 358, 390, 633), [('按住', 308), ('横拖', 313), ('回拉', 338), ('松开', 352)]),
    ('菜单', '从「近 7 天活跃」展开，再点同一处收起。', 28, 84,
     (174, 384, 386, 691), [('按住', 34), ('展开', 40), ('再按', 64), ('收起', 68)]),
    ('操作', '看「操作」下方的面板怎样带动设备行让出空间。', 111, 179,
     (0, 54, 390, 447), [('按住', 118), ('展开', 125), ('再按', 158), ('收起', 162)]),
    ('铃铛', '观察手指按下时图标周围的小块玻璃和后面的枝叶。', 205, 237,
     (233, 0, 390, 103), [('按住', 213), ('松开', 222)]),
    ('告警', '下拉告警面板 58 像素，在关闭阈值前松手。', 249, 281,
     (0, 213, 390, 493), [('按住', 256), ('下拉', 258), ('松开', 268)]),
    ('详情', '点第一台设备，观察速率、设备名和详情区的位置。', 393, 420,
     (9, 472, 381, 742), [('按住', 400), ('展开', 406)]),
    ('换肤', '从浅色分层切到初代玻璃，观察主题外观面板。', 789, 845,
     (0, 105, 390, 519), [('按住', 801), ('切换', 806)])
]


def read_chapters(folder):
    trace=json.loads((folder/'trace.json').read_text())
    if not trace or any(abs(s[0]-trace[0][0]-i*1000/30)>1 for i,s in enumerate(trace)):
        raise ValueError('Capture must use --fps 30')
    if (folder/'review.json').exists():
        meta = json.loads((folder/'review.json').read_text())
        if meta['fps'] != 30 or meta['dpr'] != 2:
            raise ValueError('Expected --review --fps 30 --dpr 2')
        for name, _, first, last, box, phases in meta['chapters']:
            if not 0<=first<last<len(trace) or not all(first<=t<=last for label,t in phases):
                raise ValueError('Invalid chapter '+name)
        return meta['chapters']
    if len(trace)!=1014 or trace[605][1]!='stats' or trace[800][1]!='settings':
        raise ValueError('Capture does not match the expected route sequence')
    return CHAPTERS


def build(folder, destination, pair=None):
    frames, seen, clips = [], {}, []
    sources = [folder, pair] if pair else [folder]
    # Keep complementary actions adjacent for easy A/B comparisons.
    chapters = [read_chapters(src) for src in sources]
    if pair and (len(chapters[0]) != len(chapters[1]) or chapters[0][0][0]==chapters[1][0][0]):
        raise ValueError('Expected matching A and B --review captures')
    sequence = [(src, action) for pair_actions in zip(*chapters) for src,action in zip(sources, pair_actions)]
    for folder, (name, caption, first, last, box, phases) in sequence:
        indices = []
        for fid in range(first,last+1):
            with Image.open(folder/f'{fid:04d}.jpg') as original:
                if original.size!=(780,1688):
                    raise ValueError('Capture must use --dpr 2')
                crop = original.crop(tuple(x*2 for x in box))
            key = (crop.size, hashlib.sha256(crop.tobytes()).digest())
            if key not in seen:
                blob=BytesIO()
                crop.save(blob,format='WEBP',quality=90,method=4)
                seen[key]=len(frames)
                frames.append('data:image/webp;base64,'+base64.b64encode(blob.getvalue()).decode())
            indices.append(seen[key])
        clips.append(dict(name=name,caption=caption,first=first,frames=indices,phases=phases))
        print(name,len(indices),'frames',flush=True)
    html=Path(__file__).with_name('motion_replay.html').read_text()
    payload=json.dumps(dict(clips=clips,frames=frames),ensure_ascii=False,separators=(',',':'))
    marker='{"clips":[],"frames":[]}'
    assert html.count(marker)==1
    destination.write_text(html.replace(marker,payload))
    print(destination,len(frames),'unique crops',destination.stat().st_size,'bytes')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('frames',type=Path)
    parser.add_argument('output',type=Path)
    parser.add_argument('--pair', type=Path, help='second --review capture for paired playback')
    args=parser.parse_args()
    build(args.frames,args.output,args.pair)
