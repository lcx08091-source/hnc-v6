// node test/js/header_layout.cjs [预览 HTML]
// 只使用拦截后的本地预览，分别验证原始页面样式和演示专属样式。
'use strict';
const pausePreview = require('./preview_idle.cjs');
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {chromium} = require('playwright');
const path = require('node:path'), fs = require('node:fs'), os = require('node:os');

async function check(page,html) {
  const url='http://hnc.invalid/', errors=[];
  await page.route('**/*',r=>r.request().url()===url ?
    r.fulfill({path:html,contentType:'text/html;charset=utf-8'}) : r.abort());
  page.on('pageerror',e=>errors.push(String(e)));
  await page.goto(url);
  await pausePreview(page, 'signal');
  await page.addStyleTag({content:'.header, .header * { transition:none !important; animation:none !important; }'});
  await page.evaluate(async()=>{
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('仅允许隔离预览');
    await api._q;
    // 信号有多个频段时保留完整文本，由 CSS 省略过长的部分。
    S.signal={...S.signal, available:true, is_5ga:true, display_rat:'5G-A', band_combo:'n41+n78+n79+n28'};
    paintSignalPill();
    window.demoStyle=Array.from(document.styleSheets).find(s=>s.ownerNode.textContent.includes('#mode-pill.sample'));
    if (!window.demoStyle) throw Error('未找到预览样式表');
  });
  const bad=[];
  const widths = [320,340,360,375,390,412,430,460,480,481,540,768,769,810,899,900,901,960,1024,1040,1041,1280];
  for (const width of widths) {
    await page.setViewportSize({width,height:844});
    const results=await page.evaluate(()=>{
      const root=document.documentElement, header=document.querySelector('.header');
      const title=document.querySelector('#htitle'), signal=document.querySelector('#sig-pill');
      const mode=document.querySelector('#mode-pill');
      const failures=[];
      header.classList.add('hs-on');
      header.style.setProperty('--st',1);
      for (const glass of ['liquid','frosted']) for (const preview of [false,true]) {
        root.dataset.glass=glass;
        demoStyle.disabled=!preview;
        if (!preview) mode.style.display='none';
        else mode.style.removeProperty('display');
        for (const name of ['设置','智能护航']) for (const hidden of [false,true]) {
          title.textContent=name;
          signal.hidden=hidden;
          const box=title.getBoundingClientRect();
          if (!preview && getComputedStyle(header).paddingLeft==='60px' && innerWidth<=600) throw Error('预览覆盖样式仍有效');
          const info=[glass,preview?'预览':'生产样式',name,hidden?'无信号':'有信号'];
          if (preview) {
            header.classList.remove('hs-on');
            header.style.setProperty('--st',0);
            const r=mode.getBoundingClientRect(), css=getComputedStyle(mode);
            if (r.width<36 || r.height<12 || +css.opacity<0.9 || css.visibility!=='visible' ||
                mode.scrollWidth>mode.clientWidth || r.left<0 || r.right>innerWidth)
              failures.push([...info,'首屏演示标识不可见']);
            for(const child of header.querySelectorAll('.hbtn, #sig-pill, .brand')) {
              const c=child.getBoundingClientRect();
              if(c.width&&c.right>r.left&&c.left<r.right)failures.push([...info,'演示标识遮挡',child.id||'brand']);
            }
            header.classList.add('hs-on');
            header.style.setProperty('--st',1);
          }
          if (box.width<29 || title.scrollWidth>title.clientWidth || Math.abs((box.left+box.right-innerWidth)/2)>1)
            failures.push([...info,'标题截断或偏移']);
          for (const child of header.querySelectorAll('.hbtn, #sig-pill, .brand')) {
            const r=child.getBoundingClientRect();
            if (r.width && r.right>box.left-4 && r.left<box.right+4)
              failures.push([...info,child.id||'brand','遮挡或距离小于 4px',Math.round(r.left),Math.round(r.right),Math.round(box.left),Math.round(box.right)]);
            if (child.classList.contains('hbtn') && (r.width<36 || r.left<0 || r.right>innerWidth))
              failures.push([...info,child.id,'触控目标被挤压']);
          }
          if (!hidden && signal.getBoundingClientRect().width<42) failures.push([...info,'信号按钮不可用']);
        }
        if (preview && mode.textContent!=='演示数据') failures.push([glass,'缺少预览标识']);
      }
      // 预览角标仅适用于预览。关闭其专用样式，用实际设备卡验证混合列表中的模拟标签。
      demoStyle.disabled=true;
      const sample={...S.devices[0],sim:true,blocked:false,limitOn:true,down:10,sqm:false,appQos:true,name:'测试用模拟设备'};
      const list=document.getElementById('dev-list');
      for(const source of ['devicesStale','rulesStale']) {
        S[source]=true;
        S.open[sample.mac]=true;
        S.busy[sample.mac]=true;
        list.innerHTML=devCard(sample);
        const title=list.querySelector('.dev-h');
        const labels=Array.from(title.querySelectorAll('.badge'));
        const text=labels.map(x=>x.textContent);
        if(!text.includes('模拟')||!text.includes('缓存')||text.length!==2) failures.push([source,'缓存标记错误',text]);
        const parent=title.getBoundingClientRect();
        for(const item of labels){
          const r=item.getBoundingClientRect(),css=getComputedStyle(item);
          if(!r.width||!r.height||css.visibility!=='visible'||+css.opacity<0.9||r.left<parent.left||r.right>parent.right)
            failures.push([source,'标签不可见',item.textContent]);
        }
        if(!title.innerText.includes('待刷新')) failures.push([source,'过期速率仍可见']);
        if(!wide()){
          if(!list.innerText.includes('这是模拟设备'))failures.push([source,'展开模拟警告缺失']);
          if(!list.querySelector('[data-cc-tog="sqm"]:disabled'))failures.push([source,'冲突时仍可开启 SQM']);
          for(const action of ['apply-limit','clear-limit','apply-delay','clear-delay']){
            if(!list.querySelector('[data-act="'+action+'"]:disabled'))failures.push([source,'设备忙但按钮可用',action]);
          }
        }
        S[source]=false;
        delete S.busy[sample.mac];
        delete S.open[sample.mac];
      }
      return failures;
    });
    if (results.length) bad.push({width, count:results.length, examples:results.slice(0,3)});
  }
  assert.deepEqual(errors,[]);
  assert.equal(bad.length,0,JSON.stringify(bad));
  console.log('PASS 生产样式与预览顶栏，液态与磨砂玻璃，'+widths.length+' 种宽度，长短标题与有无信号，模拟与缓存标识及忙态保护');
}

async function main() {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hnc-header-'));
  const html=process.argv[2] || path.join(dir,'preview.html');
  let browser;
  try {
    if (!process.argv[2]) execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),html]);
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    await check(await browser.newPage({viewport:{width:390,height:844},isMobile:true,hasTouch:true,
      locale:'zh-CN',reducedMotion:'reduce'}),html);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
}
main().catch(e=>{console.error(e);process.exitCode=1;});
