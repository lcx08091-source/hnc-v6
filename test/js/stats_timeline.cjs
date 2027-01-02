// ./tools/netns/unit.sh node test/js/stats_timeline.cjs
// 手机已到次日，浏览器仍在前一天。请求只由离线路由回答。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

async function verify(browser) {
  const mac = '02:00:00:00:19:21', g = 2**30;
  const day = '2026-10-07', stamp = {window_end:day};
  const device = {mac,hostname:'测试设备',ip:'192.0.2.2',online:true};
  let stats = {}, sample = {}, usage = {}, phone = {}, online = {}, dpi = {}, status = 200;
  const {page,origin,errors} = await panel(browser,'stats',async (url) => {
    const range = url.searchParams.get('range');
    if (url.pathname === '/api/stats') {
      const bucket = {label:'00:00',sampled:true,rx:g,tx:0,...sample};
      const result = key => ({ok:true,range:key,data_status:'ok',...stamp,...stats,
        buckets:key==='today' ? [bucket] : [{label:'10-06',sampled:true,rx:g/2,tx:0},{...bucket,label:'10-07'}]});
      return {json:{...result(range),included:{week:result('week'),month:result('month')}}};
    }
    if (url.pathname === '/api/usage_month') return {status,json:{ok:true,data_status:'ok',devices:{[mac]:{rx:g,tx:0}},...usage}};
    if (url.pathname === '/api/phone_usage') return {json:{
      period:'cycle',config:{billing_day:5,warn_percent:80},sources:phone,
      totals:Object.fromEntries(['cellular','wifi','local','hotspot'].map(k=>[k,{total:0}]))}};
    if (url.pathname === '/api/online_hours') return {json:{ok:true,...stamp,online_min:{[mac]:{'20261006':120,'20261007':7}},...online}};
    if (url.pathname === '/api/devices' || url.pathname === '/api/live') return {json:{online:1,total:1,rx_bps:0,tx_bps:0,devices:[device],devices_available:true,rules_available:true,hotspot_active:true}};
    if (url.pathname === '/api/dpi_history') return {json:dpi};
    if (url.pathname === '/api/app_usage') return {json:{ok:true,history_status:'empty'}};
  });
  const text = selector => page.locator(selector).textContent();
  const failures = [];
  function check(name,value,match,exclude) {
    console.log(name,value);
    if (!match.test(value) || (exclude && exclude.test(value))) failures.push(name);
  }
  try {
    await page.clock.setFixedTime(new Date(2026,9,6,16,15));
    await page.goto(origin+'/');
    await page.waitForFunction(()=>S.booted && !enterT && S.stats.today && S.usage && !puRead);
    const refresh = range => page.evaluate(range=>{ S.statsRange=range; return refreshStats(); },range);
    for (const range of ['today','week','month']) {
      stats={data_status:'partial'};
      await refresh(range);
      check('部分记录 '+range,await text('#tbl'),/1\.00 GB/,/%|占比/);
    }
    stats={counter_unverified:true};
    await refresh('today');
    check('首次计数',await text('#day-rx-tr')+await text('#tbl'),/起点/,/%|占比/);
    stats={counter_unverified:true,data_status:'empty'};
    await refresh('today');
    check('只有首笔',await text('#day-rx-tr'),/起点.*暂无采样/,/%/);
    stats={clock_pending:true};
    await refresh('today');
    check('日期待确认',await text('#chart-title')+await text('#day-rx-tr'),/时间待确认/,/今日|昨日|%/);
    check('待确认时保留统计日期',await text('#chart-title'),/10-07/);
    stats={};
    await refresh('today');
    check('正常恢复',await text('#tbl')+await text('#day-rx-tr'),/占比.*100%.*较前一日/,/待确认/);
    check('异地分时',await text('#chart-title'),/10-07.*分时/,/今日/);
    for (const [rx,unit] of [[1,'B'],[1024,'KB'],[2**20,'MB'],[g,'GB']]) {
      sample={rx};
      await refresh('today');
      const ticks=await page.locator('#bars .gridt').allTextContents();
      const amount=await text('#day-rx')+await text('#day-rx + .u');
      console.log('刻度',rx,ticks,amount);
      if (ticks.length!==3 || parseFloat(ticks[1])<=0 || parseFloat(ticks[2])<=parseFloat(ticks[1]) ||
          !ticks[2].endsWith(unit[0]) || parseFloat(amount)!==1 || !amount.endsWith(unit)) failures.push('刻度 '+rx);
    }
    sample={rx:1023};
    await refresh('today');
    const zoom=await page.addStyleTag({content:'.chart,.chart *{-webkit-text-size-adjust:150%!important}'});
    const clipped=await page.evaluate(()=>{
      const left=$('.chart').getBoundingClientRect().left, right=$('#bars .bcol').getBoundingClientRect().left;
      return $$('#bars .gridt').filter(el=>{
        const text=document.createRange();
        text.selectNodeContents(el);
        const box=text.getBoundingClientRect();
        return text.getClientRects().length!==1 || box.left<left || box.right>right;
      }).map(el=>el.textContent);
    });
    await zoom.evaluate(el=>el.remove());
    if (clipped.length) failures.push('纵轴刻度与柱重叠或换行 '+clipped);
    stats={sim_included:true,sim_rx:g/4,sim_tx:0};
    sample={...stats,rx:g};
    for (const range of ['today','week','month']) {
      await refresh(range);
      check('模拟量 '+range,await text('#chart-source'),/模拟.*256\.0 MB.*0 B/,/按可见的内核计数/);
      check('明细来源 '+range,await text('#tbl'),/模拟/);
      await page.locator('#bars .bcol').last().tap();
      check('柱子来源 '+range,await text('#bars .btip'),/含模拟/);
      if (range!=='today') check('实测日 '+range,await text('#tbl tbody tr:first-child'),/10-06/,/模拟/);
    }
    stats={};sample={};
    await refresh('today');
    check('恢复实测',await text('.fd-history'),/分时/,/模拟/);
    phone={history_incomplete:true,history_note:'上期计数起点缺失'};
    await page.evaluate(()=>refreshPU(true));
    check('本机缺口',await text('#pu-body'),/上期计数起点缺失/);
    const bill=()=>page.evaluate(async()=>{await loadUsage();morph($('#pu-dev-rank'),hsMonthRankHtml());});
    for (const [reason,pattern] of [['counter_unverified',/起点/],['counter_pending',/等待.*计数/],['handoff_unverified',/合并.*归属/],['writer_failed',/历史.*写入/],['read_failed',/读取.*历史/],['truncated',/超出.*范围/],['invalid_row',/缺少有效计数/]]) {
      usage={history_reason:reason,data_status:'partial'};
      await bill();
      check(reason,await text('#pu-dev-rank'),pattern,/%/);
      status=503;usage={ok:false,available:false,data_status:'unavailable',history_reason:reason};
      await bill();
      check(reason+' 503',await text('#pu-dev-rank'),pattern,/%|0 B/);
      status=200;
    }
    status=503;usage={ok:false,history_reason:'period_unverified'};
    await bill();
    check('上次账期边界丢失',await text('#pu-dev-rank'),/账期.*核实/,/%|0 B/);
    status=200;
    usage={clock_pending:true};
    await bill();
    check('账期待确认',await text('#pu-dev-rank'),/时间待确认/,/%/);
    dpi={ok:true,clock_pending:true,history_status:'partial',sample_count:1,total_rx:g,total_tx:0,
      by_app:[{name:'测试应用',rx:g,tx:0}],by_hour:[{hour:0,rx:g,tx:0,sampled:true},{hour:1,rx:0,tx:0,sampled:false}]};
    await page.evaluate(()=>$('[data-seg="aseg"] [data-v="dpi"]').click());
    await page.waitForFunction(()=>$('#dpi-hist .hbar'));
    check('DPI 缺口',await text('#dpi-hist'),/时间待确认.*1\.00 GB/,/%/);
    check('DPI 缺样',await page.locator('#dpi-hist .mini-bars i').last().getAttribute('title'),/无.*样/,/0 B/);
    await page.evaluate(() => $('#tabs [data-tab=devices]').click());
    await page.waitForFunction(()=>!enterT && $('#oh-020000001921') && !S.onlineRead && !pollBusy);
    await page.evaluate(()=>clearTimeout(pollT));
    const minutes=()=>text('#oh-020000001921');
    check('手机日期',await minutes(),/7 分钟/,/2 小时/);
    online={clock_pending:true};
    await page.evaluate(()=>loadOnlineHours());
    check('在线记录待确认',await minutes(),/时间待确认.*7 分钟/,/今日|2 小时/);
    const read = patch => page.evaluate(({mac,patch})=>{
      const d=devBy(mac);
      d.quota={state:'warn',daily_gb:1,action:'block',...patch};
      S.open[mac]=S.open['q-'+mac]=true;S.devTab[mac]='quota';S.polSupport=true;
      renderDevList(false);
      const el=document.getElementById('quota-progress-'+mac);
      return el.textContent+' '+Array.from(document.querySelectorAll('[data-quota-pct]')).map(el=>el.textContent).join(' ');
    },{mac,patch});
    for (const used_today of [null,-1,undefined]) check('异常用量 '+used_today,await read({used_today}),/待核实/,/0 B|%|-1 B/);
    check('实测零用量',await read({state:'ok',used_today:0}),/0 B.*0%/);
    check('未达配额',await read({used_today:g-1}),/<100%/,/· 100%|配额 100%/);
    check('首次配额',await read({state:'unknown',history_status:'partial',history_reason:'counter_unverified',used_today:g/2}),/起点.*512\.0 MB/,/%/);
    const detail=await page.evaluate(async mac=>{
      const box=document.createElement('section');
      box.innerHTML='<div data-trend></div>';
      await loadTrend(devBy(mac),box);
      return box.textContent+' '+box.querySelector('.mini-bars i:last-child').title;
    },mac);
    check('设备 DPI 缺样',detail,/时间待确认.*暂无采样/,/0:00 · 0 B|1:00 · 0 B/);
    usage={devices:{[mac]:{rx:0,tx:0}}};
    await page.evaluate(()=>loadUsage());
    const snap = (gap,full) => page.evaluate(({device,gap,full})=>{
      const d={...device,effective:{},rx_bps:0,tx_bps:0,quota:{state:'ok',daily_gb:1,used_today:0}};
      if(gap){delete d.ip;d.counter_gap='ipv6_without_ipv4';}
      if(full)applyDevices({devices:[d],hotspot_active:true});
      else if(!patchVectorDevicesInPlace([d]))throw Error('简表未生效');
      renderDevList(false);
      return [$('#mu-020000001921').textContent,$('[data-rx]').textContent,
        document.getElementById('quota-progress-'+d.mac).textContent,hsMonthRankHtml().replace(/<[^>]+>/g,'')];
    },{device,gap,full});
    for (const full of [true,false]){
      const [usageText,rate,quota,rank]=await snap(true,full);
      check('仅 IPv6 '+full,usageText,/仅见 IPv6.*暂未计量/,/0 B|%/);
      check('仅 IPv6 速率 '+full,rate,/—/,/0 B/);
      check('仅 IPv6 配额 '+full,quota,/仅见 IPv6.*待核实/,/0 B|%/);
      check('仅 IPv6 账单 '+full,rank,/IPv6/,/0 B|%/);
      const ok=await snap(false,false);
      check('恢复 IPv4 '+full,ok.join(' '),/本期 0 B.*0 B.*0%/,/仅见 IPv6|暂未计量/);
    }
    usage={data_status:'partial',devices:{[mac]:{rx:0,tx:0}}};
    await page.evaluate(()=>loadUsage());
    check('部分账单零值',await text('#mu-020000001921'),/不完整/,/0 B|%/);
    const stale=await page.evaluate(async()=>{
      const reads=[loadOnlineHours(),loadUsage(),loadStats('today')];
      api.bumpWriteGen();
      await Promise.all(reads);
      return [S.onlineStatus,S.usageUnavailable,S.statsStatus.today];
    });
    assert.deepEqual(stale,['unavailable',true,'unavailable']);
    assert.deepEqual(errors,[]);
    assert.deepEqual(failures,[]);
    console.log('PASS 计量缺口、日期与配额显示');
  } finally {await page.context().close();}
}

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {await verify(browser);} finally {await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
