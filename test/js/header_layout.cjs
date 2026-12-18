// node test/js/header_layout.cjs [预览 HTML]
// 只使用拦截后的本地预览，分别验证五种主题的顶栏、分区标题、调试入口、忙态保护与设备缓存标记。
'use strict';
const pausePreview = require('./preview_idle.cjs');
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {chromium} = require('playwright');
const path = require('node:path'), fs = require('node:fs'), os = require('node:os');

async function check(page,html) {
  const url='http://hnc.invalid/', errors=[];
  await page.route('**/*',r=>{
    if (r.request().url()===url) return r.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    errors.push('外部请求 ' + r.request().url());
    return r.abort();
  });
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
    HNCMock.pause();
  });
  await page.locator('#mode-pill').tap();
  await page.locator('#visual-lab:not([hidden])').waitFor();
  await page.locator('#lab-close').tap();
  const bad=[];
  const widths=[320,340,360,375,390,412,430,460,480,481,540,768,769,810,900,960,1024,1280];
  for (const width of widths) {
    await page.setViewportSize({width,height:844});
    const results=await page.evaluate(async()=>{
      const issues=[];
      for (const style of ['liquid','frosted','default','cyber','alpha2']) {
        setStyle(style);
        // 等待主题的 DOM 观察器更新图标。所有宽度直接测量实际 CSS 布局。
        await Promise.resolve();
        if (motionTheme()!==style) throw Error('主题没有切换到 ' + style);
        const header=document.querySelector('.header'), brand=header.querySelector('.brand');
        const signal=document.querySelector('#sig-pill'), mode=document.querySelector('#mode-pill');
        const failures=[];
        // 模拟层只负责显示调试入口。关闭入口后使用同一套生产样式和真实图标。
        for (const preview of [false,true]) for (const hasSignal of [false,true]) {
          mode.hidden=!preview;
          signal.hidden=!hasSignal;
          const info=[preview?'预览':'生产布局',hasSignal?'有信号':'无信号'];
          const controls=[brand,signal,mode,...header.querySelectorAll('.hbtn')];
          const boxes=[];
          const shell=header.getBoundingClientRect();
          if (shell.left<0 || shell.right>innerWidth || header.scrollWidth>header.clientWidth)
            failures.push([...info,'顶栏溢出',header.scrollWidth,header.clientWidth]);
          if (preview && (mode.textContent!=='调试' || !mode.getAttribute('aria-label')?.includes('演示数据')))
            failures.push([...info,'调试标识缺失']);
          for (const child of controls) {
            const id=child.id||'品牌', r=child.getBoundingClientRect(), css=getComputedStyle(child);
            if (child.hidden) {
              if (r.width || r.height) failures.push([...info,id,'隐藏后仍占位']);
              continue;
            }
            const minWidth=child===mode?32:child===signal?42:36;
            const minHeight=child===brand?18:child===mode?30:36;
            if (r.width<minWidth || r.height<minHeight || css.visibility!=='visible' || +css.opacity<.9)
              failures.push([...info,id,'尺寸不足或隐藏',r.width,r.height]);
            if (r.left<shell.left || r.right>shell.right || r.top<shell.top || r.bottom>shell.bottom)
              failures.push([...info,id,'超出顶栏']);
            if ((child===brand || child===mode) && child.scrollWidth>child.clientWidth)
              failures.push([...info,id,'文字溢出']);
            if (child!==brand && !child.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2)))
              failures.push([...info,id,'中心无法点击']);
            for (const prior of boxes) {
              if (r.right>prior.r.left && prior.r.right>r.left && r.bottom>prior.r.top && prior.r.bottom>r.top)
                failures.push([...info,id,'与'+prior.id+'重叠']);
            }
            boxes.push({id,r});
          }
        }
        mode.hidden=false;
        signal.hidden=false;
        // 标题位于各自的滚动页，使用实际伪元素样式计算完整文字所需宽度。
        const old=document.querySelector('.page.on');
        old.classList.remove('on');
        for (const [id,label] of [['settings','设置'],['vector','智能护航']]) {
          const section=document.getElementById('p-'+id);
          section.classList.add('on');
          const css=getComputedStyle(section,'::before');
          const sample=document.createElement('span');
          Object.assign(sample.style,{position:'fixed',whiteSpace:'nowrap',visibility:'hidden',
            fontFamily:css.fontFamily,fontWeight:css.fontWeight,fontSize:css.fontSize,letterSpacing:css.letterSpacing});
          sample.textContent=label;
          document.body.appendChild(sample);
          const needed=sample.getBoundingClientRect().width;
          const padding=css.boxSizing==='border-box'?parseFloat(css.paddingLeft)+parseFloat(css.paddingRight):0;
          if (section.dataset.title!==label || !css.content.includes(label) || css.display==='none' ||
              // CSSOM rounds a serialized width (e.g. 79.328125 to
              // 79.3281). Stay below one Chromium layout unit (1/64 px).
              css.visibility!=='visible' || parseFloat(css.width)-padding+.001<needed ||
              section.getBoundingClientRect().top<header.getBoundingClientRect().bottom)
            failures.push([label,'分区标题被截断或遮挡',css.content,css.width,needed,css.display,css.visibility,
              section.getBoundingClientRect().top,header.getBoundingClientRect().bottom]);
          sample.remove();
          section.classList.remove('on');
        }
        old.classList.add('on');
        // 使用真实设备卡验证混合列表中的模拟标签与忙态保护。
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
        if (failures.length) issues.push({style,count:failures.length,examples:failures.slice(0,3)});
      }
      return issues;
    });
    if (results.length) {
      console.error('顶栏异常',width,JSON.stringify(results));
      bad.push({width,results});
    }
  }
  assert.deepEqual(errors,[]);
  assert.equal(bad.length,0,JSON.stringify(bad));
  console.log('PASS 五套主题 × 18 种宽度，生产布局与预览顶栏、触控遮挡、分区标题、有无信号、模拟与缓存标识及忙态保护');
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
