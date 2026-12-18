"""Keep the full decimal rate, unit and trend stable across powers of ten.

python tools/ui_mock/check_readout.py HNC-WebUI-Rebuild-Preview.html HNC-Focus.html checks/readout
"""
import argparse
import json
from pathlib import Path

from check_matrix import SIZES, launch, open_preview, sync_playwright
from check_optics import frames, wait

# Change only the rate inputs for this isolated visual stress test.
READOUT = """async () => {
    const previous=S.live, evidence=[];
    const draw=(down,up,animate=false)=>{
        S.live=Object.assign({},previous,{rx_bps:down*1000000,tx_bps:up*1000000});
        paintHero(animate);
    };
    const snapshot=()=>{
        const columns=[...document.querySelectorAll('#p-devices .net-readout')].map(el=>{
            const unit=el.querySelector('small'), number=el.querySelector('b');
            const range=document.createRange();
            range.selectNodeContents(number);
            const a=range.getBoundingClientRect(), b=unit.getBoundingClientRect();
            const col=el.getBoundingClientRect();
            return {
                value:number.textContent,
                size:parseFloat(getComputedStyle(number).fontSize),
                intact: range.getClientRects().length===1 && unit.textContent==='MB/s',
                aligned:b.left>=a.right && b.top<a.bottom && b.bottom>a.top,
                fits:a.left>=col.left-.5 && b.right<=col.right+.5
            };
        });
        return {columns,chart:document.querySelector('#spark').getBoundingClientRect().top};
    };
    try {
        for (const [down,up] of [[15.18,1.31],[0,0],[99.99,99.99],[100,5.01],[125.01,313.95],
                                 [2,1000],[1248.05,1234.56],[2,2]]) {
            draw(down,up);
            const measured=snapshot();
            measured.expected=[down.toFixed(2),up.toFixed(2)];
            evidence.push(measured);
        }
        // Interrupt a falling value with a new one on the opposite side.
        draw(1248,8);
        draw(9.9,125,true);
        const frame=()=>new Promise(r=>requestAnimationFrame(r));
        for(let n=0;n<8;n++){
            if(n===3) draw(9.8,1002,true);
            await frame();
            evidence.push(snapshot());
        }
        return evidence;
    } finally {S.live=previous;paintHero(false)}
}"""


def check(browser,path,expected):
    page,errors=open_preview(browser,path.read_text(),width=390,height=844)
    wait(page,"S.live && S.connected && !S.ratesStale && HNCMock.paused")
    assert page.evaluate("focusLayout()")==(expected=='focus')
    results={}
    for w,h in [*SIZES,(600,360),(740,360),(844,390),(768,1024)]:
        page.set_viewport_size({'width':w,'height':h})
        page.wait_for_timeout(410)
        frames(page)
        size=f'{w}x{h}'
        samples=page.evaluate(READOUT)
        for row in samples:
            cells=row['columns']
            issue=(expected,size,row)
            assert len(cells)==2,issue
            if 'expected' in row:
                assert [c['value'] for c in cells]==row['expected'],issue
            assert abs(row['chart']-samples[0]['chart'])<1,issue
            assert all(c['intact'] and c['aligned'] and c['fits'] and c['size']>=16 for c in cells),issue
            assert abs(cells[1]['size']-cells[0]['size'])<.15,issue
        results[size]=samples
        print('PASS',expected,size,len(samples),'rate samples',flush=True)
    assert not errors,errors
    page.context.close()
    return results


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('standard','focus','output'):
        parser.add_argument(name,type=Path)
    args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    with sync_playwright() as pw:
        b=launch(pw)
        try:
            for name in ('standard','focus'):
                data=check(b,getattr(args,name),name)
                (args.output/(name+'.json')).write_text(json.dumps(data,indent=2)+'\n')
        finally:
            b.close()
