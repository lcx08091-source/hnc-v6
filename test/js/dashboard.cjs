// node test/js/dashboard.cjs [preview.html]
// 拦截预览页的全部请求，验证五种外观、触控入口和速率缺样。真实 HTTP 契约另测。
'use strict';
const {chromium} = require('playwright');
const {execFileSync} = require('node:child_process');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const pausePreview = require('./preview_idle.cjs');

async function inspect(page, file, width) {
  const errors = [], url = 'http://hnc.invalid/';
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', r => {
    if (r.request().url() === url) return r.fulfill({path:file, contentType:'text/html;charset=utf-8'});
    errors.push(r.request().url());
    return r.abort();
  });
  await page.goto(url);
  await pausePreview(page, 'signal');
  const tap = sel => page.locator(sel).tap({timeout:5000});
  const close = async () => {
    await page.evaluate(() => closeSheet(0));
    await page.locator('#sheet.show').waitFor({state:'hidden'});
  };
  const tools = ['radio','notify','hotspot','look'];
  const styles = ['liquid','frosted','default','alpha2','cyber'];
  const rack = tab => page.locator('#p-'+tab+' .tool-rack button:visible').evaluateAll(nodes=>nodes.map(n=>n.dataset.tool));
  const fit = async (selector,ctx) => {
    const bad = await page.locator(selector).evaluateAll(nodes=>nodes.filter(b=>{
      const r=b.getBoundingClientRect();
      return r.left < 0 || r.right > innerWidth || b.scrollWidth > b.clientWidth+1 ||
        (b.matches('button') && (r.height<44 || r.width<44)) || (b.matches('b') && r.width<10);
    }).map(b=>b.outerHTML.slice(0,120)));
    assert.deepEqual(bad,[],JSON.stringify({width,ctx,bad}));
  };
  const settings = async () => {
    await tap('#tabs [data-tab=settings]');
    await page.locator('#set-q').waitFor();
    assert.deepEqual(await rack('settings'),tools);
  };
  const home = async () => {
    await page.locator('#p-devices.on .net-readout b').first().waitFor();
    assert.equal(await page.locator('#p-devices .tool-rack, #p-devices [data-tool]:visible').count(),0);
  };
  const checkLayout = async value => {
    assert.equal(await page.locator('html').getAttribute('data-layout'),value);
    const pressed = page.locator('#sheet [data-layout-pick][aria-pressed=true]:visible');
    assert.deepEqual(await pressed.evaluateAll(els=>els.map(e=>e.dataset.layoutPick)),[value]);
  };
  await home();
  // 聚焦预览可用同一套回归。先从实际外观面板切回标准，再检查标准布局特有的筛选栏。
  const initialLayout = await page.locator('html').getAttribute('data-layout');
  if (['focus','fusion'].includes(initialLayout)) {
    await settings();
    await tap('#p-settings [data-tool=look]');
    await checkLayout(initialLayout);
    await tap('#sheet [data-layout-pick=standard]');
    await checkLayout('standard');
    await close();
    await tap('#tabs [data-tab=devices]');
    await home();
  }
  if (width === 390) {
    // 跨过双栏断点时必须保留增强渲染入口。旧的静态函数引用会清空筛选栏和设置搜索。
    const resize = async w => {
      await page.setViewportSize({width:w,height:844});
      await page.evaluate(()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>done()))));
    };
    await tap('#qpill-bar [data-qpill=online]');
    for (const w of [1180,width]) {
      await resize(w);
      assert.equal(await page.locator('#qpill-bar button:visible').count(),6);
      assert.equal(await page.locator('#qpill-bar [data-qpill=online]').getAttribute('aria-pressed'),'true');
    }
    await tap('#qpill-bar [data-qpill=all]');
    await settings();
    await page.fill('#set-q','PCI');
    for (const w of [1180,width]) {
      await resize(w);
      assert.equal(await page.locator('#set-q:visible').count(),1);
      assert.equal(await page.locator('#set-q').inputValue(),'PCI');
      assert.deepEqual(await rack('settings'),['radio']);
    }
    await page.fill('#set-q','');
    const fold = '#p-settings [data-act=set-fold-toggle]';
    const group = key => tap('#p-settings [data-seg=set-lv] [data-v='+key+']');
    await group('basic');
    if (await page.locator(fold).innerText()==='全部收起') await tap(fold);
    await tap(fold);
    assert.equal(await page.locator(fold).innerText(),'全部收起');
    await group('adv');
    if (await page.locator('#p-settings [data-lv-sec=adv] .scard.open').count()) await tap(fold);
    assert.equal(await page.locator(fold).innerText(),'全部展开');
    await group('basic');
    assert.equal(await page.locator(fold).innerText(),'全部收起');
    await tap(fold);
    await group('all');
    // 通过真实文件选择器载入测试用双色 PNG，避免只检查无壁纸样式。
    const png=await page.evaluate(()=>{
      const el=document.createElement('canvas'), c=el.getContext('2d');
      el.width=320; el.height=640;
      c.fillStyle='#a6df32'; c.fillRect(0,0,320,320);
      c.fillStyle='#2887ed'; c.fillRect(0,320,320,320);
      return el.toDataURL().split(',')[1];
    });
    // .set-top-meta 只负责布局。分别检查实际显示背景的分段控件和分组标题。
    const surfaces = ['.set-top-meta .seg','.set-lv-hd'];
    // 在就绪标记变更时同步取样，避免 Playwright 的下一次往返错过首帧。
    await page.evaluate(surfaces=>{
      const root=document.documentElement;
      const observer=new MutationObserver(()=>{
        if (S.wpId!=='custom' || root.dataset.wpReady!=='1') return;
        observer.disconnect();
        window.firstWallpaperRadii=surfaces.map(selector=>
          getComputedStyle(document.querySelector('#p-settings '+selector)).borderTopLeftRadius);
      });
      observer.observe(root,{attributes:true,attributeFilter:['data-wp-ready']});
    },surfaces);
    await page.locator('#wp-file').setInputFiles({name:'contrast.png',mimeType:'image/png',buffer:Buffer.from(png,'base64')});
    // 有内置壁纸时，解码期间保留旧图和 ready 标志。等到新图写入的那一帧再读取取样值。
    await page.waitForFunction(()=>S.wpId==='custom' && document.documentElement.dataset.wpReady==='1' &&
      !!window.firstWallpaperRadii,null,{timeout:8000});
    const first = await page.evaluate(()=>window.firstWallpaperRadii);
    assert.equal(first.length,surfaces.length);
    for (const [i,selector] of surfaces.entries()) {
      const radius = await page.locator('#p-settings '+selector).first().evaluate(el=>getComputedStyle(el).borderTopLeftRadius);
      assert.ok(parseFloat(radius) > 0,'壁纸模式下设置分组的圆角消失 '+selector);
      assert.equal(first[i],radius,'壁纸就绪首帧的圆角应与稳定后相同 '+selector);
    }
    await tap('#tabs [data-tab=devices]');
    await home();
    assert.equal(await page.locator('.net-overview .net-label').evaluateAll(ns=>new Set(ns.map(n=>getComputedStyle(n).color)).size),2);
    console.log('PASS 跨屏重绘保留筛选、搜索和分组状态，启用自定义壁纸后上下行颜色分离');
  }
  for (const style of styles) {
    for (const tone of ['dark','light']) {
      const ctx = style+' '+tone;
      await settings();
      await tap('#p-settings [data-tool=look]');
      await tap('#sheet [data-style-pick='+style+']');
      await tap('#sheet [data-theme-pick='+tone+']');
      await page.waitForFunction(([s,t])=>{
        const d=document.documentElement.dataset;
        return (d.glass || d.style || 'default') === s && d.theme === t;
      },[style,tone],{timeout:4500});
      assert.deepEqual(await page.locator('#sheet [data-style-pick][aria-pressed=true], #sheet [data-theme-pick][aria-pressed=true]').evaluateAll(els => els.map(e=>e.dataset.stylePick||e.dataset.themePick)),[style,tone]);
      assert.equal(await page.locator('#sheet .look-grid button:visible').count(),5);
      assert.equal(await page.locator('#sheet .look-modes button:not([data-layout-pick]):visible').count(),style==='liquid' ? 8 : 3);
      const layouts = await page.locator('#sheet .look-modes [data-layout-pick]:visible').evaluateAll(els=>els.map(e=>e.dataset.layoutPick));
      assert.deepEqual(layouts,style==='liquid' ? ['standard','focus','fusion'] : []);
      await fit('#sheet .look-grid button, #sheet .look-modes button:visible',ctx);
      if (style==='liquid') {
        await checkLayout('standard');
        for (const value of ['focus','fusion','standard']) {
          await tap('#sheet [data-layout-pick='+value+']');
          await checkLayout(value);
          assert.deepEqual(await rack('settings'),tools);
          assert.equal(await page.locator('#set-q:visible').count(),1);
        }
      }
      await tap('#sheet [data-close]');
      await page.locator('#sheet.show').waitFor({state:'hidden'});
      await fit('#p-settings .tool-rack [data-tool]',ctx);
      if (tone==='light') {
        for (const [tool,selector] of [['radio','.radio-lock summary'],['hotspot','#hf-read'],['notify','#notify-save']]){
          await tap('#p-settings [data-tool='+tool+']');
          await page.locator('#sheet.show '+selector).waitFor({timeout:5000});
          if (tool==='radio') {
            await page.locator(selector+' .badge').waitFor({state:'visible',timeout:3000});
            assert.match(await page.locator(selector).innerText(),/频段.*频点.*PCI 诊断[\s\S]*只读/);
            assert.equal(await page.locator('#radio-limits:visible').count(),0,'demo must not offer live lock controls');
          }
          await fit('#sheet, #sheet-body',ctx+' '+tool);
          await close();
        }
      }
      await tap('#tabs [data-tab=devices]');
      await home();
      const rates = page.locator('#p-devices .net-readout b');
      assert.equal(await rates.count(),2);
      for(const rate of await rates.allTextContents()) assert.match(rate,/^\d+\.\d{2}$/,ctx);
      await fit('#p-devices, #p-devices .net-readout b, #p-devices .device-query',ctx);
      await tap('#sig-pill');
      await page.locator('#sheet.show .sg-panel .sg-readings').waitFor({timeout:5000});
      await fit('#sheet, #sheet-body, .sg-panel, .sg-readings, .sg-link, .sg-values',ctx+' signal');
      await close();
    }
  }
  console.log('PASS', width, '五主题深浅模式、双列速率、设置直达四项、信号直达及宽度检查');
  await tap('[aria-controls=gops]');
  await page.locator('#gops.open [data-tool=hotspot]').waitFor();
  await tap('[aria-controls=gops]');
  assert.equal(await page.locator('#gops').isVisible(),false);
  for (const key of ['online_only','recent']) {
    await tap('#p-devices .device-query .dd-btn');
    const choice = '#p-devices .device-query [data-filter='+key+']';
    await page.locator('#p-devices .device-query .dd.open').waitFor({timeout:3000});
    await fit('#p-devices .device-query .dd-menu','filter '+key);
    await tap(choice);
    await page.waitForFunction(()=>{
      const menu=document.querySelector('#p-devices .device-query .dd-menu');
      return !menu.closest('.dd.open') && getComputedStyle(menu).pointerEvents==='none' && getComputedStyle(menu).opacity==='0';
    },null,{timeout:3000});
    assert.equal(await page.locator('#p-devices .device-query .dd-btn span').innerText(),key==='recent'?'近 7 天活跃':'只看在线');
  }
  await settings();
  for (const [text,key] of [['锁频段','radio'],['锁频点','radio'],['PCI','radio'],['4G','radio'],['免打扰','notify'],['通知栏','notify'],['USB','hotspot'],['赛博','look'],['初代','look'],['Alpha 2','look'],['分层玻璃','look']]) {
    await page.fill('#set-q',text);
    await page.locator('#p-settings .searching [data-tool='+key+']:visible').waitFor({timeout:3000});
    assert.deepEqual(await rack('settings'),[key]);
  }
  await page.fill('#set-q','没有这个设置XYZ');
  await page.locator('#set-empty:visible').waitFor({timeout:3000});
  await page.fill('#set-q','');
  await page.locator('#p-settings .tool-rack:not(.searching) button:visible').first().waitFor();
  assert.deepEqual(await rack('settings'),tools);
  await tap('#p-settings [data-tool=notify]');
  await page.locator('#sheet.show #notify-save').waitFor();
  await close();
  await tap('#tabs [data-tab=devices]');
  await page.locator('#spark').waitFor();
  const results = await page.evaluate(()=>{
    function sample(rx,tx,iface,available=true){
      applyLive({...S.live,hotspot_active:true,rx_bps:rx,tx_bps:tx,hotspot_iface:iface,devices_available:available});
      S.devicesStale=false;
      drawSpark(); paintHero(false);
      // 只检查实际画出的系列，赛博主题的 <defs> 中即便没有数据也有渐变。
      return [!!$('#spark g.line-rx path'),!!$('#spark g.line-tx path'),$('#h-up').textContent,$('#hero-spark-hud').textContent];
    }
    return [sample(20,30,'test0'),sample(21,0,'test0'),sample(22,null,'test0'),sample(23,34,'test0'),
      sample(24,35,'test0'),sample(25,36,'test1'),sample(0,0,'test1',false)];
  });
  assert.deepEqual(results.map(x=>x.slice(0,2)), [[false,false],[true,true],[true,false],[true,false],[true,true],[false,false],[false,false]]);
  assert.equal(results[1][2],'0.00');
  assert.equal(results[2][2],'—');
  assert.match(results[4][3],/5 次采样|采样 5 次/);
  assert.match(results[6][3],/不可用/);
  assert.deepEqual(errors,[]);
  console.log('PASS', width, '展开和收起全局操作、切换设备过滤、关键词与空结果、缺样、真实零值、切换接口时重置历史、未发起外部请求');
}

(async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'dashboard-'));
  const file=process.argv[2]||path.join(dir,'preview.html');
  let browser;
  try {
    if (!process.argv[2]) execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),file]);
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    for (const width of [320,390]){
      const page=await browser.newPage({viewport:{width,height:844},isMobile:true,hasTouch:true,locale:'zh-CN',reducedMotion:'reduce'});
      await inspect(page,file,width);
      await page.close();
    }
  }finally{
    if(browser)await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e=>{console.error(e);process.exitCode=1;});
