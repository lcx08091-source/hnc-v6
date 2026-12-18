// node test/js/signal_colors.cjs [预览 HTML]
// 只向隔离演示页提供分级样本。通过实际渲染颜色检查主题覆盖和刷新残留。
'use strict';
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const {execFileSync} = require('node:child_process');
const pause = require('./preview_idle.cjs');

async function exercise(p, file) {
  const errors = [], url = 'http://hnc.invalid/';
  p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>r.request().url()===url ? r.fulfill({path:file,contentType:'text/html;charset=utf-8'}) : r.abort());
  await p.goto(url);
  await pause(p,'signal');
  await p.tap('#sig-pill');
  await p.waitForSelector('#sheet.show .sg-readings');
  await p.waitForFunction(()=>!_sigPollBusy);
  await p.evaluate(()=>{ stopSignalSheetPoll(); window.sampleSignal = JSON.parse(JSON.stringify(S.signal)); });
  const sample = async (q, noReading=false) => p.evaluate(async ({q,noReading})=>{
    const sig = JSON.parse(JSON.stringify(window.sampleSignal));
    Object.assign(sig,{quality:q, bars:{good:3,fair:2,weak:1}[q] || 0,
      rsrp_dbm:-87, sinr_db:8, rsrq_db:-19, has_sinr:true, has_rsrq:true});
    if (noReading) Object.assign(sig,{rsrp_dbm:null,has_sinr:false,has_rsrq:false});
    _renderSignalSheetInPlace(sig,true);
    // 减少动效也会产生极短的 CSS 颜色过渡，先等真实过渡完成再读最终色。
    const targets = document.querySelectorAll('#sig-pill, #sheet');
    for (const node of targets) {
      const transitions = node.getAnimations({subtree:true}).filter(a=>a.transitionProperty);
      await Promise.all(transitions.map(t=>t.finished));
    }
    await new Promise(requestAnimationFrame);
    const cells = [...document.querySelectorAll('#sheet .sg-readings > div')];
    const color = node=>getComputedStyle(node).color;
    return {
      power: [...document.querySelectorAll('#sig-pill .sig-ic rect')].map(r=>Number(getComputedStyle(r).fillOpacity)),
      carrier:color(document.querySelector('.sg-head h3')),
      detail:color(document.querySelector('.sg-values span')),
      bar:color(document.querySelector('#sig-pill .sig-ic')),
      text:color(document.querySelector('#sig-pill .sig-pill-txt')),
      values:cells.map(el=>color(el.querySelector('b'))),
      labels:cells.map(el=>el.querySelector('em').innerText),
      fits:cells.every(el=>el.scrollWidth<=el.clientWidth+1)
    };
  },{q,noReading});
  const capture = async name=>{
    if (process.env.HNC_SIGNAL_SHOTS) await p.screenshot({path:path.join(process.env.HNC_SIGNAL_SHOTS,name+'.png')});
  };
  for (const width of [390,320]) {
    await p.setViewportSize({width,height:width===390 ? 844 : 680});
    for (const style of ['liquid','frosted','default','cyber','alpha2']) {
      for (const theme of ['light','dark']) {
        await p.evaluate(([s,t,accent])=>{setStyle(s);setTheme(t);setLookAccent(accent);},[style,theme,width===320?'#BB0044':'']);
        const state = await sample('fair');
        const id = [width,style,theme].join('-');
        for (const text of [state.carrier,state.detail]) {
          const brightness = text.match(/\d+/g).slice(0,3).map(Number).reduce((a,b)=>a+b,0)/3;
          assert(theme==='dark' ? brightness>140 : brightness<125,id+' 运营商和载波信息需要与背景明暗分离 '+text);
        }
        assert.ok(state.fits,id+' 指标越界');
        assert.deepEqual(state.labels,['良好','轻度干扰','较差'],id);
        const [green,amber,red] = state.values.map(c=>c.match(/\d+/g).map(Number));
        assert.ok(green[1]>green[0] && green[1]>green[2],id+' 良好应为绿色');
        assert.ok(amber[0]>amber[1] && amber[1]>amber[2],id+' 中间档应为黄或琥珀色');
        assert.ok(red[0]>red[1] && red[0]>red[2] && red[2]>red[1],id+' 较差应为红色');
        assert.equal(state.bar,state.values[1],id+' 综合质量应与中间档同色');
        assert.equal(state.text,state.bar,id+' 顶栏文字与图标颜色');
        if (style==='liquid' || theme==='dark') await capture(id);
        assert.equal((await sample('good')).bar,state.values[0],id);
        assert.equal((await sample('weak')).bar,state.values[2],id);
        const zero = await sample('critical');
        assert.equal(zero.power.length,4);
        assert(zero.power.every(o=>o < .5),id+' 极弱时 0 格不能渲染成四格亮色 '+zero.power);
        const unknown = await sample('unknown',true);
        assert(!state.values.includes(unknown.bar),id+' 未知质量沿用旧色');
        assert.equal(new Set(unknown.values).size,1,id);
        assert.deepEqual(unknown.labels,['未上报','未上报','未上报']);
      }
    }
    console.log('PASS',width,'五主题及明暗模式，分项和综合质量独立变色，刷新成未知时清除旧颜色');
  }
  assert.deepEqual(errors,[]);
}
(async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hnc-sig-'));
  let browser;
  try {
    const file=process.argv[2] || path.join(dir,'preview.html');
    if (!process.argv[2]) execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),file]);
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    const p=await browser.newPage({viewport:{width:390,height:844},isMobile:true,hasTouch:true,locale:'zh-CN',reducedMotion:'reduce'});
    p.setDefaultTimeout(9000);
    await exercise(p,file);
  } finally {
    if(browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e=>{console.error(e);process.exitCode=1;});
