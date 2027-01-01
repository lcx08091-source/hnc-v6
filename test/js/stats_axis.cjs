// ./tools/netns/unit.sh node test/js/stats_axis.cjs
// 用浏览器排版后的文字边界核对柱心，避免空白占位和宽度为零的容器掩盖错位。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const fs = require('node:fs'), path = require('node:path');
const panel = require('./reports_http.cjs');

const pad = i => String(i).padStart(2,'0');
const hours = Array.from({length:24},(_,i) => pad(i)+':00');
const dates = n => Array.from({length:n},(_,i) => '10-'+pad(i+1));
const bytes = 2**30;
const traffic = h => h===12 ? bytes-1 : h===2 ? 1 : 0;
const failures = [];

// 模拟不认识 color-mix 的旧引擎，连同 @supports 一起交给浏览器解析，断言渲染后的颜色。
async function withoutColorMix(page) {
  const root = process.argv[2] || path.join(__dirname,'../../webroot');
  const css = fs.readFileSync(path.join(root,'css/base.css'),'utf8');
  await page.route('**/css/base.css',route=>route.fulfill({
    contentType:'text/css',body:css.replaceAll('color-mix(','unsupported-mix(')}));
}

async function verify(browser,layout,width,large,style='liquid',legacy=false) {
  const count = large ? 31 : 1;
  const focused = layout !== 'standard';
  const phoneBars = focused ? '.fd-col' : '.stk .c';
  const phoneAxis = focused ? '.fd-axis' : '.stk-ax';
  const {page,origin,errors} = await panel(browser,'stats',async url => {
    if (url.pathname === '/api/devices' || url.pathname === '/api/live') return {json:{
      online:1,total:1,rx_bps:0,tx_bps:0,devices_available:true,rules_available:true,hotspot_active:true,
      devices:[{mac:'02:00:00:00:00:01',ip:'192.0.2.2',hostname:'测试设备',online:true}]}};
    if (url.pathname === '/api/phone_usage') {
      const period = url.searchParams.get('period');
      const days = dates({cycle:count,'7d':7,'30d':30,today:1}[period]);
      return {json:{period,config:{billing_day:1,warn_percent:80},
        totals:{cellular:{total:bytes},wifi:{total:0},local:{total:bytes},hotspot:{total:0}},
        by_hour:hours.map((_,h)=>({h,local:h===12 ? bytes : 0,hotspot:0})),
        by_day:days.map((day,i)=>({date:'2026-'+day,local:i===days.length-1 ? bytes : 0,hotspot:0}))}};
    }
    if (url.pathname === '/api/stats') {
      const result = range => ({ok:true,range,data_status:'ok',buckets:
        (range==='today' ? hours : dates(range==='week' ? 7 : 30)).map((label,i)=>
          ({label,rx:i===0 ? bytes : 0,tx:i===0 ? bytes/2 : 0,sampled:true}))});
      return {json:{...result(url.searchParams.get('range')),included:{week:result('week'),month:result('month')}}};
    }
    if (url.pathname === '/api/app_usage' && large) return {json:{ok:true,history_status:'available',
      total_up:0,total_down:bytes,by_app:[{name:'测试',up:0,down:bytes}],
      by_hour:hours.map((_,h)=>({h,up:0,down:traffic(h)}))}};
    if (url.pathname === '/api/dpi_history') return {json:{ok:true,history_status:'available',sample_count:3,
      total_rx:bytes,total_tx:0,by_app:[{name:'测试',rx:bytes,tx:0}],
      by_hour:hours.map((_,hour)=>({hour,rx:traffic(hour),tx:0,sampled:[1,2,12].includes(hour)}))}};
  },layout);
  async function check(bars,axis,labels,peak) {
    await page.waitForFunction(([s,n])=>document.querySelectorAll(s).length===n,[bars,labels.length]);
    const {centers,ticks,left,right,heights} = await page.evaluate(([bars,axis]) => {
      const center = r => (r.left+r.right)/2;
      const cols = Array.from(document.querySelectorAll(bars));
      const centers = cols.map(b=>center(b.getBoundingClientRect()));
      // offsetHeight 直接取布局高度，忽略新柱子入场时的纵向缩放。
      const heights = cols.map(col=>col.matches('i') ? col.offsetHeight :
        Array.from(col.children).reduce((sum,b)=>sum+b.offsetHeight,0));
      const ticks = Array.from(document.querySelectorAll(axis+' span')).filter(s=>s.innerText && s.getBoundingClientRect().height).map(s=>{
        const range = document.createRange();
        range.selectNodeContents(s);
        const r = range.getBoundingClientRect();
        return {label:s.innerText,left:r.left,right:r.right,center:center(r)};
      });
      const card = document.querySelector(axis).closest('.pu,.chart,.fd-hero,.ctrl,.focus-surface,.glass');
      const {left,right}=card.getBoundingClientRect();
      return {centers,ticks,left,right,heights};
    },[bars,axis]);
    const name = [layout,width,axis,labels.length].join(' ');
    if (!heights[peak] || heights.indexOf(Math.max(...heights))!==peak) failures.push(name+' 峰值位置错误');
    if (axis===phoneAxis && heights.filter(Boolean).length!==1) failures.push(name+' 空白时段出现流量');
    if (axis.includes('mini-axis')) {
      const titles=await page.locator(bars).evaluateAll(cols=>cols.slice(0,3).map(c=>c.title));
      assert.match(titles[0],axis.includes('data-trend') || !large ? /暂无采样/ : /0 B/);
      assert.match(titles[1],/0 B/);
      assert.match(titles[2],/1 B/);
      if (heights[0] || heights[1] || !heights[2]) failures.push([name,titles,heights.slice(0,3)]);
    }
    const shown = ticks.map(t=>t.label);
    const required = [labels[0],labels[labels.length-1]];
    if (labels.length===24) required.push(labels[12]);
    for (const key of required) if (!shown.includes(key)) failures.push(name+' 缺少 '+key);
    const offsets = ticks.map((t,i) => {
      const delta = t.center-centers[labels.indexOf(t.label)];
      if (!(Math.abs(delta)<1)) failures.push(name+' '+t.label+' 偏移 '+delta.toFixed(2));
      if (t.left<Math.max(0,left) || t.right>Math.min(width,right) || t.left>=t.right || (i && t.left<=ticks[i-1].right)) failures.push(name+' 重叠或越界 '+t.label);
      return t.label+'='+delta.toFixed(2);
    });
    console.log(name,'刻度中心与柱心差值(px)',offsets.join(' '));
  }
  try {
    if (legacy) await withoutColorMix(page);
    await page.setViewportSize({width,height:780});
    await page.emulateMedia({colorScheme:large?'dark':'light'});
    await page.goto(origin+'/');
    if (style!=='liquid') await page.evaluate(style=>{S.style=style;applyTheme();},style);
    if (large) await page.addStyleTag({content:'#p-stats,#p-stats *,#dev-list,#dev-list *{-webkit-text-size-adjust:150%!important}'});
    assert.equal(await page.locator('html').getAttribute('data-theme'),large ? 'dark' : 'light');
    await check(phoneBars,phoneAxis,dates(count),count-1);
    await page.locator('[data-seg="pu-period"] [data-v="today"]').tap();
    await check(phoneBars,phoneAxis,hours,12);
    await check('#bars .bcol','#axis',hours,0);
    for (const [range,period,n] of [['week','7d',7],['month','30d',30]]) {
      await page.locator('[data-seg="pu-period"] [data-v="'+period+'"]').tap();
      await check(phoneBars,phoneAxis,dates(n),n-1);
      await page.locator('[data-seg="range"] [data-v="'+range+'"]').tap();
      await check('#bars .bcol','#axis',dates(n),0);
    }
    const colors = await page.evaluate(()=>{
      const read=s=>getComputedStyle(document.querySelector(s));
      const [rx,tx]=Array.from(document.querySelectorAll('.chart .legend i'),el=>getComputedStyle(el).backgroundColor);
      const bars=['#bars .rx','#bars .tx','#tbl .pct i'].map(read);
      return {rx,tx,solid:bars.map(b=>b.backgroundColor),images:bars.map(b=>b.backgroundImage)};
    });
    if (legacy) {
      console.log('无 color-mix 的图例与柱色',colors);
      if (colors.solid[0]!==colors.rx || colors.solid[1]!==colors.tx || colors.solid.includes('rgba(0, 0, 0, 0)')) failures.push(colors);
    } else if (style==='liquid') assert.ok(colors.images.every(image=>image!=='none'));
    if (!focused) {
      await page.locator('[data-seg="aseg"] [data-v="dpi"]').tap();
      await check('#dpi-hist .mini-bars i','#dpi-hist .mini-axis',hours.map((_,i)=>String(i)),12);
      if (legacy) {
        const fill=await page.locator('#dpi-hist .mini-bars i').nth(12).evaluate(el=>getComputedStyle(el).backgroundColor);
        if (fill!==colors.rx) failures.push(['小时分布柱色',fill,colors.rx]);
      }
      assert.match(await page.locator('#dpi-hist').innerText(),large ? /内核连接表/ : /样本合计/);
      await page.locator('#tabs [data-tab="devices"]').tap();
      await page.locator('#dev-list .dev-h').tap();
      await page.locator('#dev-list [data-seg="dev-tab"] [data-v="conn"]').tap();
      await page.locator('[data-act="trend"]').tap();
      await check('[data-trend] .mini-bars i','[data-trend] .mini-axis',hours.map((_,i)=>i ? String(i) : '0 时'),12);
    }
    assert.deepEqual(errors,[]);
  } finally {await page.context().close();}
}

// 双卡摘要较长时，折叠状态也不能把整张计费卡和编辑入口撑出屏幕。
async function billingZoom(browser,style,width) {
  const config={billing_day:17,warn_percent:80,plan_sim1_gb:0.03125,plan_sim2_gb:30.25,use_netstats:'off'};
  const writes=[];
  const {page,origin,errors} = await panel(browser,'stats',async (url,req)=>{
    if (url.pathname==='/api/action') {
      const {action,params}=req.postDataJSON();
      if (action!=='phone_usage_set') errors.push(action);
      writes.push(params);
      config.plan_sim1_gb=Number(params.plan_sim1_gb);
      return {json:{ok:true}};
    }
    if (url.pathname==='/api/stats') {
      const [rx,tx]=writes.length ? [100.25*bytes,105.5*bytes] : [bytes,bytes/2];
      const result=range=>({ok:true,range,data_status:'ok',buckets:[{label:'00:00',rx,tx,sampled:true}]});
      return {json:{...result(url.searchParams.get('range')),included:{week:result('week')}}};
    }
    if (url.pathname==='/api/app_usage') return {json:{ok:true,history_status:'available',
      total_up:0,total_down:930*2**20,by_app:[{name:'样例视频',up:0,down:930*2**20}]}};
    if (url.pathname==='/api/phone_usage') return {json:{period:'cycle',
      config:{...config},
      cycle_start_date:'2026-12-17',cycle_end_inclusive:'2027-01-16',billing_timezone:'UTC+00:00',
      calibration:{status:'disabled',reason:'disabled'},
      by_sim:[{slot:1,carrier:'示例运营商',cycle_used:16*2**20,plan_bytes:config.plan_sim1_gb*bytes,is_default_data:true,hotspot_total:0},
        {slot:2,cycle_used:0,plan_bytes:config.plan_sim2_gb*bytes,hotspot_total:0}],
      totals:{cellular:{total:8*bytes},wifi:{total:2*bytes},hotspot:{total:1.5*bytes},local:{total:8.5*bytes}},
      by_day:[{date:'2026-12-17',local:8.5*bytes,hotspot:1.5*bytes}]}};
  },'standard');
  const numbers = async (stage,selector)=>{
    const readings = await page.locator(selector).evaluateAll(items=>items.map(el=>{
      const style=getComputedStyle(el),rect=el.getBoundingClientRect();
      const width=el.clientWidth-parseFloat(style.paddingLeft)-parseFloat(style.paddingRight);
      const ctx=document.createElement('canvas').getContext('2d');
      ctx.font=style.font;
      const text=el.value || el.textContent;
      const required=el.value ? ctx.measureText(text).width : el.scrollWidth;
      return {field:el.id || el.className,text,required,available:width,scroll:el.scrollWidth,
        client:el.clientWidth,font:style.fontSize,inside:rect.left>=-1 && rect.right<=innerWidth+1};
    }));
    console.log(style,width,stage,JSON.stringify(readings));
    assert.ok(readings.length);
    for (const r of readings) if (!r.inside || !r.required || r.required>r.available+1 || r.scroll>r.client+1)
      failures.push([style,width,stage,r]);
    return readings.map(r=>r.text);
  };
  const check = async stage=>{
    const {pageWidth,clipped}=await page.evaluate(()=>{
      const root=document.querySelector('#p-stats'), card=document.querySelector('.pu').getBoundingClientRect();
      const clipped=Array.from(document.querySelectorAll('.pu *')).filter(el=>{
        if (!(el instanceof HTMLElement) || !el.clientWidth) return false;
        const r=el.getBoundingClientRect();
        return r.left<card.left-1 || r.right>card.right+1 || el.scrollWidth>el.clientWidth+1;
      }).map(el=>el.id || el.className || el.textContent.slice(0,12));
      return {pageWidth:root.scrollWidth,clipped};
    });
    console.log(style,width,'150%',stage,'页面宽度',pageWidth,'出界或裁切',clipped);
    if (pageWidth>width || clipped.length) failures.push([style,width,stage,pageWidth,...clipped]);
  };
  try {
    if (style==='liquid') await withoutColorMix(page);
    await page.setViewportSize({width,height:648});
    await page.goto(origin+'/');
    await page.locator('.pu-sim-act').first().waitFor();
    await page.evaluate(style=>{S.style=style;applyTheme();},style);
    const font=()=>page.locator('.pu-cyc').evaluate(el=>parseFloat(getComputedStyle(el).fontSize));
    const normal=await font();
    const edit=page.locator('.pu-sim-act').first(), plan=page.locator('#pu-in-plan-1');
    const cancel=page.locator('[data-act="pu-sim-edit"][data-slot="0"]');
    await page.waitForFunction(()=>document.getElementById('day-rx').textContent==='1.00');
    const stat='.stat .v.num';
    assert.deepEqual(await numbers('100% 统计',stat),['1.00GB','0.50GB']);
    await edit.tap();
    assert.deepEqual(await numbers('100% 卡1套餐','#pu-in-plan-1'),['0.03125']);
    const normalPlan=await plan.evaluate(el=>parseFloat(getComputedStyle(el).fontSize));
    await plan.fill('0.0625');
    await cancel.tap();
    assert.equal(writes.length,0);
    await page.addStyleTag({content:'#p-stats,#p-stats *{-webkit-text-size-adjust:150%!important}'});
    assert.ok(await font()>=normal*1.49);
    const usage = page.locator('#st-apps .hbar .v').first();
    await usage.waitFor();
    assert.equal(await usage.textContent(),'930.0 MB · 100%');
    const fits = await usage.evaluate(el => {
      const card = document.querySelector('#st-apps').getBoundingClientRect();
      const box = el.getBoundingClientRect();
      return box.right <= card.right + 1 && el.scrollWidth <= el.clientWidth + 1;
    });
    if (!fits) failures.push([style,width,'应用用量与占比出界']);
    await check('计费周期');
    const track=await page.locator('.pu-sim .pbar').first().evaluate(el=>getComputedStyle(el).backgroundColor);
    if (track==='rgba(0, 0, 0, 0)') failures.push([style,width,'套餐进度轨道透明']);
    assert.deepEqual(await numbers('150% 统计',stat),['1.00GB','0.50GB']);
    await edit.tap();
    await plan.waitFor();
    assert.ok(await plan.evaluate(el=>parseFloat(getComputedStyle(el).fontSize))>=normalPlan*1.49);
    assert.deepEqual(await numbers('150% 卡1套餐','#pu-in-plan-1'),['0.03125']);
    await check('卡1校准');
    // number 输入框的 scrollWidth 不含被浏览器截短的占位文字，单独测量字宽。
    const hint=await page.locator('#pu-in-anc-1').evaluate(input=>{
      const style=getComputedStyle(input), label=document.createElement('span');
      Object.assign(label.style,{position:'fixed',visibility:'hidden',whiteSpace:'pre',font:style.font,
        letterSpacing:style.letterSpacing,webkitTextSizeAdjust:'100%'});
      label.textContent=input.placeholder;
      document.body.append(label);
      const textWidth=label.getBoundingClientRect().width;
      label.remove();
      return {textWidth,available:input.clientWidth-parseFloat(style.paddingLeft)-parseFloat(style.paddingRight)};
    });
    if (!hint.textWidth || hint.textWidth>hint.available) failures.push([style,width,'校准提示裁切',hint]);
    await page.locator('[data-key="puset"]').tap();
    await page.locator('#pu-p2').waitFor();
    await check('套餐设置');
    assert.deepEqual(await numbers('150% 双卡套餐','#pu-p1,#pu-p2'),['0.03125','30.25']);
    await plan.fill('0.0625');
    await page.locator('[data-act="pu-inline-save"]').tap();
    await plan.waitFor({state:'detached'});
    assert.deepEqual(writes,[{plan_sim1_gb:'0.0625'}]);
    assert.match(await page.locator('.pu-sim .v').first().textContent(),/64\.0 MB/);
    await edit.tap();
    assert.deepEqual(await numbers('150% 保存回读','#pu-in-plan-1'),['0.0625']);
    await plan.fill('0.03125');
    await cancel.tap();
    assert.equal(writes.length,1);
    await edit.tap();
    assert.equal(await plan.inputValue(),'0.0625');
    await page.evaluate(()=>refreshStats());
    await page.waitForFunction(()=>document.getElementById('day-rx').textContent==='100.25');
    assert.deepEqual(await numbers('150% 三位数统计',stat),['100.25GB','105.50GB']);
    await check('三位数统计');
    assert.deepEqual(errors,[]);
  } finally {await page.context().close();}
}

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {
    await verify(browser,'standard',360,true,'default');
    await verify(browser,'focus',430,true);
    await verify(browser,'standard',390,false,'liquid',true);
    await verify(browser,'standard',320,true);
    await verify(browser,'fusion',320,true);
    await billingZoom(browser,'default',360);
    await billingZoom(browser,'default',320);
    await billingZoom(browser,'liquid',320);
    await billingZoom(browser,'liquid',360);
    assert.deepEqual(failures,[]);
    console.log('PASS 计费、热点与应用流量刻度和大字套餐布局');
  } finally {await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
