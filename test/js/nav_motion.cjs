// node test/js/nav_motion.cjs [预览 HTML]
// 用真实滚动事件检查紧凑顶栏的中间状态。与只检查静态端点的 header_layout.cjs 互补。
'use strict';
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { execFileSync } = require('node:child_process');
const pausePreview = require('./preview_idle.cjs');

async function trace(page, glass, mode) {
  await page.emulateMedia({reducedMotion:mode === 'system' ? 'reduce' : 'no-preference'});
  await page.waitForFunction(reduce => calm === reduce, mode === 'system');
  return page.evaluate(async ({glass,mode}) => {
    const hdr = document.querySelector('.header'), scroller = document.querySelector('#p-devices');
    const signal = document.querySelector('#sig-pill'), title = document.querySelector('#htitle');
    const frame = () => new Promise(resolve=>requestAnimationFrame(resolve));
    const changes = () => hdr.getAnimations({subtree:true}).filter(a =>
      a.effect && Number.isFinite(a.effect.getTiming().iterations) && a.playState === 'running');
    const settle = async () => {
      await Promise.all(changes().map(a=>a.finished.catch(()=>{})));
      await frame();
    };
    S.motion = mode !== 'manual';
    setStyle(glass);
    await document.fonts.ready;
    await frame();
    await settle();
    if (motionOn() !== (mode === 'normal') || motionTheme() !== glass)
      throw Error('未切换至目标主题或动画模式');
    const read = () => {
      const children = [...hdr.querySelectorAll('.brand,#sig-pill,#mode-pill,#htitle,.hbtn')];
      const boxes = children.map(el => {
        const r = el.getBoundingClientRect(), css = getComputedStyle(el);
        return {name:el.id || 'brand',l:r.left,r:r.right,t:r.top,b:r.bottom,
          alpha:r.width && r.height && css.visibility==='visible' ? +css.opacity : 0};
      });
      const visible = boxes.filter(b => b.alpha > .15).sort((a,b) => a.l-b.l);
      const hits = [];
      for (let i=1;i<visible.length;i++) {
        const a=visible[i-1], b=visible[i];
        if (a.r > b.l+1 && Math.min(a.b,b.b)>Math.max(a.t,b.t)+1) hits.push([a.name,b.name,Math.round(a.r-b.l)]);
      }
      const r = signal.getBoundingClientRect();
      const active = signal.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2));
      const alpha = name=>boxes.find(b=>b.name===name).alpha;
      const tools = [...hdr.querySelectorAll('#sig-pill,#mode-pill,.hbtn')].map(el=>{
        const box=el.getBoundingClientRect(), x=box.left+box.width/2, y=box.top+box.height/2;
        return {name:el.id,x,y,active:el.contains(document.elementFromPoint(x,y))};
      });
      return {y:scroller.scrollTop,x:Math.round(r.left),title:title.textContent,
        st:alpha('htitle'),brand:alpha('brand'),demo:alpha('mode-pill'),hits,tools,
        available:r.width>=42 && r.left>=0 && r.right<=innerWidth && alpha('sig-pill')>.9 && active,
        running:changes().map(a=>a.transitionProperty || a.animationName || 'animation')};
    };
    const points = [];
    const positions = mode==='normal' ? Array.from({length:21},(_,i)=>i*5) : [0, 35, 70];
    for (const y of [...positions, 144, ...positions.slice().reverse()]) {
      scroller.scrollTop = y;
      // 一帧派发 scroll 并排队，下一帧读取产品提交后的几何，避免依赖固定的帧率。
      await frame(); await frame();
      if (y===0 || y===144) await settle();
      points.push(read());
    }
    // 快速甩动或点按回顶时，浏览器可在一帧内跨过整个区间。按动画的实际
    // 时间轴取样，否则慢速 CI 可能恰好跳过品牌和标题发生遮挡的那一帧。
    const fling=[];
    if (mode==='normal') for (const y of [56,0,144,0]) {
      scroller.scrollTop=y;
      await frame(); await frame();
      const animations=changes();
      const duration=Math.max(0,...animations.map(a=>a.effect.getComputedTiming().endTime));
      for (const a of animations) a.pause();
      for (let n=0;n<=10;n++) {
        for (const a of animations) a.currentTime=duration*n/10;
        fling.push(read());
      }
      for (const a of animations) a.finish();
    }
    return {points,fling};
  },{glass,mode});
}

// 手指停在折叠途中时系统或性能设置可能改变。不要再派发 scroll 掩盖旧进度未更新的问题。
async function changeMotionWhileIdle(page) {
  const sample = () => page.evaluate(async () => {
    const header=document.querySelector('.header'), signal=document.querySelector('#sig-pill');
    const frame=()=>new Promise(resolve=>requestAnimationFrame(resolve));
    await frame(); await frame();
    const changes=header.getAnimations({subtree:true}).filter(a=>a.playState==='running' && Number.isFinite(a.effect.getTiming().iterations));
    await Promise.all(changes.map(a=>a.finished.catch(()=>{})));
    return {x:signal.getBoundingClientRect().left,y:document.querySelector('#p-devices').scrollTop,
      title:+getComputedStyle(document.getElementById('htitle')).opacity};
  });
  const scroll = y => page.locator('#p-devices').evaluate((el,n)=>{el.scrollTop=n;},y);
  // 上一个用例已切换为系统减少动效。
  await scroll(0);
  const start=await sample();
  await page.emulateMedia({reducedMotion:'no-preference'});
  await page.waitForFunction(()=>motionOn());
  // 保持触点，避免测试执行时间跨过 155 ms 自动归位的阈值。松开后另验归位。
  const input = await page.context().newCDPSession(page);
  await input.send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[{x:156,y:410,id:1}]});
  await scroll(42);
  const mid=await sample();
  assert.ok(Math.abs(mid.x-start.x)<1 && mid.y===42 && mid.title>.1 && mid.title<.9,
    '需要在标题交接途中开始切换动效 '+JSON.stringify(mid));
  for (const setting of ['system','lowfx']) {
    const toggle = async on => {
      if (setting==='system') {
        await page.emulateMedia({reducedMotion:on?'reduce':'no-preference'});
        await page.waitForFunction(reduced=>calm===reduced,on);
      } else await page.evaluate(enabled=>setLowFx(enabled,true),on);
    };
    await toggle(true);
    const reduced=await sample();
    // 系统减少动态效果切换到紧凑端点。低配模式保留手指直接驱动的透明度。
    const target=setting==='system'?1:mid.title;
    assert.ok(reduced.y===mid.y && Math.abs(reduced.x-start.x)<1 && Math.abs(reduced.title-target)<.01,
      setting+' 原地切换时标题进度错误 '+JSON.stringify(reduced));
    await toggle(false);
    const restored=await sample();
    assert.ok(restored.y===mid.y && Math.abs(restored.x-mid.x)<1 && Math.abs(restored.title-mid.title)<.01,
      setting+' 未恢复当前滚动位置对应的进度 '+JSON.stringify({mid,restored}));
  }
  await input.send('Input.dispatchTouchEvent',{type:'touchCancel',touchPoints:[]});
  await input.detach();
  await page.waitForFunction(()=>Number(getComputedStyle(document.getElementById('htitle')).opacity)===1);
  const settled=await sample();
  assert.equal(settled.y,mid.y,'松手后标题归位不应改变页面位置');
  console.log('PASS 静止时切换系统减少动态效果与低配模式，标题进度立即同步，信号原位保留');
}

async function closeAppearance(page) {
  await page.tap('#tabs [data-tab=settings]');
  await page.tap('#p-settings [data-tool=look]');
  await page.locator('#sheet.show .look-title').waitFor();
  await page.waitForFunction(()=>!shSpring.raf);
  const sizes=await page.evaluate(() => {
    const sheet=document.querySelector('#sheet'),title=sheet.querySelector('.look-title');
    const read=()=>({height:sheet.offsetHeight,titleY:title.getBoundingClientRect().top-sheet.getBoundingClientRect().top});
    // 关闭入口应沿用展开时的布局，在弹层运动前同步检查，排除整体平移。
    const initial=read();
    sheet.querySelector('[data-close]').click();
    return [initial,read(),sheet.classList.contains('closing')];
  });
  assert.ok(sizes[2],'需要实际触发弹层关闭动画');
  assert.ok(sizes[0].height>0 && sizes[0].height===sizes[1].height && Math.abs(sizes[0].titleY-sizes[1].titleY)<1,
    '主题面板收起时发生二次排版 '+JSON.stringify(sizes));
  console.log('PASS 主题面板收起前后高度和标题相对位置不跳变');
}

async function check(page, html) {
  const url = 'http://hnc.invalid/', errors=[];
  page.on('pageerror',e=>errors.push(String(e)));
  await page.route('**/*',r => r.request().url()===url ?
    r.fulfill({path:html,contentType:'text/html;charset=utf-8'}) : r.abort());
  await page.goto(url);
  await pausePreview(page,'signal');
  const glassThemes=['liquid','frosted'];
  // 旧版审核文件没有第五主题。两版共用同一套定位与交接断言。
  if (await page.locator('#look-picker').evaluate(t=>!!t.content.querySelector('[data-style-pick=alpha2]'))) {
    glassThemes.push('alpha2');
  }
  for (const width of [320,390]) {
    await page.setViewportSize({width,height:844});
    for (const glass of glassThemes) {
      for (const mode of ['normal','manual','system']) {
        const {points,fling} = await trace(page,glass,mode);
        const start=points[0], end=points.at(-1), index=points.findIndex(p=>p.y===144);
        const compact=points[index], label = [width,glass,mode].join(' ');
        // navigation.css 让 HNC 标识和紧凑标题共享左侧位置。信号、预览
        // 按钮和三个工具键在往返滚动及中途甩动的每一帧都必须原位可点。
        assert.ok(compact && start.y===0 && end.y===0,label+' 未到达紧凑端点或未回顶');
        for (const p of [start,end]) assert.ok(p.brand>.9 && p.demo>.9 && p.st<.1,label+' 品牌与演示标识未恢复');
        assert.ok(compact.st>.9 && compact.brand<.1 && compact.title==='设备',label+' 紧凑标题错误');
        assert.equal(start.tools.length,5,label+' 顶栏操作缺失');
        const bad=points.concat(fling).find(p=>p.hits.length || !p.available || p.demo<.9 ||
          p.tools.some((b,i)=>!b.active || Math.abs(b.x-start.tools[i].x)>1 || Math.abs(b.y-start.tools[i].y)>1) ||
          (mode!=='normal' && (p.running.length || ![0,1].includes(p.st) || ![0,1].includes(p.brand))));
        assert.ok(!bad,label+' 遮挡、操作漂移、不可点或减弱动效残留 '+JSON.stringify(bad));
        if (mode==='normal') {
          for (const seq of [points.slice(0,index+1),points.slice(index).reverse()]) {
            for (const values of [seq.map(p=>p.st),seq.map(p=>1-p.brand)]) {
              assert.ok(new Set(values.filter(x=>x>.03 && x<.97)).size>=3 &&
                values.slice(1).every((x,i)=>x>=values[i] && x-values[i]<.35),
                label+' 标题交接跳变 '+values.join(' '));
            }
          }
        }
      }
    }
    await page.locator('#p-devices').evaluate(el=>{el.scrollTop=144;});
    await page.waitForFunction(()=>+getComputedStyle(document.querySelector('#htitle')).opacity>.9);
    await page.tap('#sig-pill');
    await page.locator('#sheet.show .sg-panel').waitFor();
    await page.tap('#sheet [data-close]');
    await page.locator('#sheet.show').waitFor({state:'hidden'});
    console.log('PASS',width,glassThemes.join('/'),'标题交接、快速回顶、固定按键、减弱动效、紧凑信号点击');
  }
  await page.evaluate(()=>setStyle('liquid'));
  await changeMotionWhileIdle(page);
  await closeAppearance(page);
  assert.deepEqual(errors,[]);
}

(async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hnc-nav-'));
  const file=process.argv[2] || path.join(dir,'preview.html');
  let browser;
  try {
    if (!process.argv[2]) execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),file]);
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    const page = await browser.newPage({viewport:{width:320,height:844},isMobile:true,hasTouch:true,locale:'zh-CN'});
    page.setDefaultTimeout(6000);
    await check(page,file);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e=>{console.error(e);process.exitCode=1;});
