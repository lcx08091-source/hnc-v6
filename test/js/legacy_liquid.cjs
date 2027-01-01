// ./tools/netns/unit.sh node test/js/legacy_liquid.cjs
// 只读本地页面。按旧 WebView 的解析结果去掉 inset，实际发送触摸事件，不借助自动滚入视口。
'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const { chromium } = require('playwright');
const root = path.resolve(__dirname, '../../webroot');
const origin = 'https://legacy.invalid';
const live = {hotspot_active:false,hotspot_state_available:true,online:0,total:0,devices_available:true,rules_available:true};

async function inspect(browser, noReplace, large) {
  const p = await browser.newPage({viewport:{width:360,height:648},hasTouch:true,isMobile:true,offline:true,reducedMotion:'reduce'});
  const errors = [];
  p.setDefaultTimeout(8000);
  p.on('pageerror',e=>errors.push(e.message));
  await p.addInitScript(({noReplace,large})=>{
    localStorage.setItem('hnc6.style','liquid');
    localStorage.setItem('hnc6.page','settings');
    localStorage.setItem('hnc6.set_lv','all');
    if (noReplace) delete Element.prototype.replaceChildren;
    if (large) {
      // 只让第一次绘制拿不到画布。其余组件仍须完成注册，切换主题后应能重试。
      const get = HTMLCanvasElement.prototype.getContext;
      HTMLCanvasElement.prototype.getContext = function () {
        if (arguments[0] === '2d') {
          HTMLCanvasElement.prototype.getContext = get;
          return null;
        }
        return get.apply(this,arguments);
      };
    }
    window.EventSource=class extends EventTarget { close(){} };
  },{noReplace,large});
  await p.route('**/*',async r=>{
    const u = new URL(r.request().url()), f = u.pathname;
    if (u.origin!==origin) return r.abort();
    if (f==='/') return r.fulfill({path:path.join(root,'index.html')});
    if (/^\/(?:js\/|css\/)?[\w.-]+\.(?:js|css)$/.test(f)) {
      const file = path.join(root,f);
      if (f==='/css/base.css') {
        let body = fs.readFileSync(file,'utf8').replace(/([;{])\s*inset\s*:[^;}]+/g,'$1');
        if (large) body+='\n#p-settings * {font-size: 21px !important}';
        return r.fulfill({contentType:'text/css',body});
      }
      return r.fulfill({path:file});
    }
    const replies = {'/api/live':live, '/api/vector_sync':{ok:true,live}, '/api/devices':{...live,devices:[]},'/api/app_limits':{ok:true,items:[]}};
    return r.fulfill({json:replies[f] || {}});
  });
  try {
    await p.goto(origin+'/');
    await p.locator('#set-q').waitFor();
    assert.equal(await p.evaluate(()=>typeof window.HNCLiquid),'object');
    for (const width of [372,360]) {
      await p.evaluate(()=>setStyle('default'));
      await p.waitForFunction(()=>!document.documentElement.dataset.glass);
      await p.setViewportSize({width,height:648});
      await p.evaluate(()=>setStyle('liquid'));
      await p.waitForFunction(()=>document.documentElement.dataset.glass==='liquid' &&
        document.querySelector('.mesh').childElementCount===1 && !!document.querySelector('.mesh canvas.current'));
    }
    const cdp = await p.context().newCDPSession(p);
    const touch = (type,y)=>cdp.send('Input.dispatchTouchEvent',{type,touchPoints:y?[{x:178,y}]:[]});
    const center = ()=>p.evaluate(()=>{
      const el=document.querySelector('[data-key=scard-about]'), rect=el.getBoundingClientRect();
      const x=rect.x+rect.width/2,y=rect.y+rect.height/2;
      return el.contains(document.elementFromPoint(x,y)) ? {x,y} : null;
    });
    assert.equal(await center(),null);
    for (let i=0;i<12 && !await center();i++) {
      await touch('touchStart',495);
      for (let y=462;y>=99;y-=33) await touch('touchMove',y);
      await touch('touchEnd');
      await p.waitForTimeout(80);
    }
    await p.waitForFunction(()=>document.querySelector('#p-settings').scrollTop>0);
    const pos=await center();
    assert(pos,'最下方的关于与调试入口应能触达');
    await p.touchscreen.tap(pos.x,pos.y);
    await p.locator('[data-foldkey=scard-about].open').waitFor();
    assert.deepEqual(errors,[]);
    console.log('PASS 液态设置页', {noReplace,large,scrollTop:await p.locator('#p-settings').evaluate(el=>el.scrollTop),tap:pos});
  } finally { await p.context().close(); }
}

(async()=>{
  const b=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {
    for (const noReplace of [true,false]) for (const large of [false,true]) await inspect(b,noReplace,large);
  } finally { await b.close(); }
})().catch(e=>{console.error(e);process.exitCode=1;});
