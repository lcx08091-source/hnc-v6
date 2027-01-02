// node test/js/reports_billing.cjs [webroot]
// 移动端真实编辑、切换与保存，逐次控制写入和套餐回读的先后顺序。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

// 使用后端返回的一位小数百分比和整数计费字节，核对同一回执在卡片、折叠摘要与提醒区的显示。
async function thresholds(browser) {
  const plan = 30 * 2**30, limit = 24 * 2**30, gap = 8 * 2**20;
  const sim = (cycle_used,used_pct,plan_bytes=plan) => ({cycle_used,used_pct,plan_bytes});
  let cards = [sim(plan-gap,100),sim(limit-gap,80)], warn = 80;
  const {page,origin,errors} = await panel(browser,'stats',async url => {
    if (url.pathname === '/api/phone_usage') return {json:{
      period:url.searchParams.get('period'), config:{billing_day:1,warn_percent:warn},
      by_sim:cards.map((v,i)=>({...v,slot:i+1})),
      totals:Object.fromEntries(['cellular','wifi','hotspot','local'].map(k=>[k,{total:0}]))
    }};
  });
  const read = () => page.evaluate(()=>({
    details:[...document.querySelectorAll('.pu-sim')].map(el=>el.textContent),
    bars:[...document.querySelectorAll('.pu-sim .pbar')].map(el=>el.className),
    summary:document.querySelector('[data-key="fd-sims"]').textContent,
    alarms:[...document.querySelectorAll('#pu-body .note.warn')].map(el=>el.textContent).join('')
  }));
  const refresh = async (a,b,percent=80) => {
    cards = [a,b]; warn = percent;
    await page.evaluate(()=>refreshPU(true));
    return read();
  };
  try {
    await page.goto(origin+'/');
    await page.locator('#pu-bd').waitFor({state:'attached'});
    let r = await read();
    console.log('套餐临界值',r);
    assert.match(r.details[0],/<100% · 剩余 8\.0 MB/);
    assert.match(r.details[1],/<80% · 剩余/);
    assert.match(r.summary,/卡1 <100% · 卡2 <80%/);
    assert.match(r.alarms,/卡1 <100% 接近套餐上限/);
    assert.doesNotMatch(r.alarms,/已达套餐上限|卡2/);
    assert.deepEqual(r.bars,['pbar warn','pbar']);

    r = await refresh(sim(plan,100),sim(limit,80));
    assert.match(r.details[0],/100% · 已达套餐上限/);
    assert.doesNotMatch(r.details[0],/已超出|剩余/);
    assert.match(r.alarms,/卡1 100% 已达套餐上限.*卡2 80% 接近套餐上限/);
    assert.deepEqual(r.bars,['pbar over','pbar warn']);

    r = await refresh(sim(plan+1,100),sim(plan-1,100),100);
    assert.match(r.details[0],/>100% · 已超出套餐 1 B/);
    assert.match(r.details[1],/<100% · 剩余 1 B/);
    assert.doesNotMatch(r.alarms,/接近套餐上限|卡2/);
    assert.deepEqual(r.bars,['pbar over','pbar']);

    r = await refresh(sim(limit,80,plan+1),sim(limit+1,80,plan+1));
    assert.doesNotMatch(r.alarms,/卡1/);
    assert.match(r.alarms,/卡2 80% 接近套餐上限/);
    assert.deepEqual(r.bars,['pbar','pbar warn']);

    r = await refresh(sim(16 * 2**20,50,32 * 2**20),sim(0,0,30.25 * 2**30));
    console.log('小数套餐',r.details);
    assert.match(r.details[0],/16\.0 MB \/ 32\.0 MB.*50% · 剩余 16\.0 MB/);
    assert.match(r.details[1],/0 B \/ 30\.25 GB/);

    r = await refresh(sim(undefined,120),sim(0,null,0));
    assert.match(r.details[0],/本期用量暂不可用/);
    assert.doesNotMatch(r.details[0],/已用|0 B|剩余|已超出/);
    assert.match(r.details[1],/未设套餐.*本期已用 0 B/);
    assert.doesNotMatch(r.summary+r.alarms,/120%|套餐上限/);
    assert.deepEqual(r.bars,[]);
    assert.deepEqual(errors,[]);
  } finally {
    await page.context().close();
  }
}

async function billingWindows(browser) {
  const g = 2**30, start = Date.parse('2026-09-30T15:59:35Z'), boundary = (start+25000)/1000;
  const config = {billing_day:1,warn_percent:80,plan_sim1_gb:10,anchor_sim1_gb:null};
  let end = boundary, cycleUnknown = 0, calibration;
  const writes = [];
  const {page,origin,errors} = await panel(browser,'stats',async (url,req) => {
    if (url.pathname === '/api/phone_usage') {
      const period = url.searchParams.get('period');
      return {json:{period,config,calibration,cycle_end:end,billing_timezone:'UTC+08:00',
        unattributed_cell_bytes:period==='7d' ? 16*2**20 : 0,unattributed_cycle_bytes:cycleUnknown,
        by_sim:[{slot:1,cycle_used:Math.round((config.anchor_sim1_gb || 0)*g),plan_bytes:Math.round(config.plan_sim1_gb*g),
          cycle_used_source:config.anchor_sim1_gb == null ? undefined : 'carrier_anchor'}],
        totals:Object.fromEntries(['cellular','wifi','hotspot','local'].map(k => [k,{total:0}]))}};
    }
    if (url.pathname === '/api/action') {
      const {params} = req.postDataJSON();
      writes.push(params);
      for (const [k,v] of Object.entries(params)) config[k] = v==='-1' ? null : Number(v);
      return {json:{ok:true}};
    }
  },'standard');
  const at = ms => page.clock.setFixedTime(new Date(start+ms));
  const open = () => page.locator('[data-act="pu-sim-edit"][data-slot="1"]').tap();
  const save = async () => {
    await page.locator('[data-act="pu-inline-save"]').tap();
    await page.waitForFunction(()=>!puSaving && !puRead);
  };
  const view = async key => {
    await page.locator('[data-seg="pu-period"] [data-v="'+key+'"]').tap();
    await page.waitForFunction(key=>S.puPeriod===key && !puRead && S.pu[key]?.r,key);
  };
  const refresh = () => page.evaluate(()=>refreshPU(true));
  const plan = page.locator('#pu-in-plan-1'), anchor = page.locator('#pu-in-anc-1');
  try {
    await at(0);
    await page.goto(origin+'/');
    await page.waitForFunction(()=>S.booted && !enterT && !puRead && S.pu.cycle?.r);
    for (const age of [59999,60000]) {
      for (const rollover of [false,true]) {
        await at(0);
        end = rollover ? boundary : boundary+31*86400;
        config.plan_sim1_gb = 10;
        config.anchor_sim1_gb = rollover ? 4.5 : null;
        await refresh();
        await at(30000);
        end = boundary+31*86400;
        config.anchor_sim1_gb = rollover ? null : 4.5;
        await view('7d');
        const note = await page.locator('#pu-body').innerText();
        await at(age);
        await view('cycle');
        await open();
        const shown = await anchor.inputValue();
        await plan.fill('20');
        await save();
        console.log('套餐单项提交',age,rollover,shown,writes.at(-1));
        assert.deepEqual(writes.at(-1),{plan_sim1_gb:'20'});
        assert.equal(shown,rollover ? '' : '4.5');
        assert.match(note,/所选时段.*未归属.*16\.0 MB/);
        assert.doesNotMatch(note,/已计入总账期/);
      }
    }
    await view('7d');
    for (const amount of [2**20,undefined]) {
      cycleUnknown=amount;
      await refresh();
      const note = await page.locator('#pu-body').innerText();
      assert.match(note,/所选时段.*未归属.*16\.0 MB/);
      if (amount) assert.match(note,/本账期.*未归属.*1\.0 MB/);
      else assert.doesNotMatch(note,/本账期.*未归属/);
    }
    await open();
    for (const p of [0,1/g,0.0037,29.999,30,30+1/g]) {
      config.plan_sim1_gb=p;
      await refresh();
      assert.deepEqual(await page.locator('.pu-pre-chips .on').allTextContents(),
        p===0 ? ['不设套餐'] : p===30 ? ['30 GB'] : [],'套餐 '+p);
    }
    await at(0);
    end = boundary;
    await refresh();
    await page.locator('[data-pu-pre="30"]').tap();
    await plan.fill('29.999');
    assert.equal(await page.locator('.pu-pre-chips .on').count(),0);
    calibration = {status:'ok'};
    config.anchor_sim1_gb = 4.5;
    await refresh();
    assert.equal(await anchor.inputValue(),'4.5');
    assert.equal(await plan.inputValue(),'29.999','其他面板校准时保留本地套餐草稿');
    await plan.fill('50');
    assert.deepEqual(await page.locator('.pu-pre-chips .on').allTextContents(),['50 GB']);
    await anchor.fill('6.7');
    await at(30000);
    end = boundary+31*86400;
    config.anchor_sim1_gb = null;
    await save();
    assert.equal(writes.length,4,'跨期校准应先核对新账期');
    assert.match(await page.locator('#toast-t').textContent(),/计费周期已变化/);
    assert.equal(await anchor.inputValue(),'');
    assert.equal(await plan.inputValue(),'50');
    await save();
    assert.deepEqual(writes.slice(4),[{plan_sim1_gb:'50'}]);

    // 数字输入未完成时 value 也是空串，重建表单不能把它当作用户清空校准。
    config.anchor_sim1_gb = 4.5;
    await refresh();
    await open();
    await anchor.fill('');
    await anchor.pressSequentially('5e');
    assert.equal(await anchor.evaluate(el => el.validity.badInput),true);
    await page.locator('.pu-sim .h .v').first().tap();
    for (const target of ['#tabs [data-tab=settings]','#p-settings [data-tool=look]',
      '#sheet [data-layout-pick=fusion]','#sheet .look-title [data-close]','#tabs [data-tab=stats]']) {
      await page.locator(target).tap();
    }
    await page.waitForFunction(()=>S.page==='stats' && !enterT && !puRead);
    await plan.fill('60');
    await save();
    assert.equal(writes.length,5,'未完成的数字不能清空已保存的校准');
    assert.match(await page.locator('#toast-t').textContent(),/校准值输入无效/);
    await anchor.fill('');
    await save();
    assert.deepEqual(writes.at(-1),{plan_sim1_gb:'60',anchor_sim1_gb:'-1'});
    assert.deepEqual(errors,[]);
  } finally {
    await page.context().close();
  }
}

async function billing(browser) {
  const config = {billing_day:5,warn_percent:80,plan_sim1_gb:10,plan_sim2_gb:20,
    anchor_sim1_gb:0.125,anchor_sim2_gb:null,use_netstats:'auto'};
  let mode, pause, resume;
  const writes = [];
  const {page,origin,errors,calls} = await panel(browser,'stats',async (url,req) => {
    if (url.pathname === '/api/phone_usage') {
      if (mode === 'verifying') await pause;
      if (mode === 'unreadable') return {status:503,json:{error:'流量读取失败'}};
      return {json:{period:url.searchParams.get('period'),config:{...config},
        cycle_start_date:'2026-09-'+String(config.billing_day).padStart(2,'0'),
        by_sim:[{slot:1,cycle_used_source:config.anchor_sim1_gb == null ? undefined : 'carrier_anchor'},{slot:2}],
        totals:Object.fromEntries(['cellular','wifi','hotspot','local'].map(k => [k,{total:0}]))}};
    }
    if (url.pathname !== '/api/action') return;
    const {action,params} = req.postDataJSON();
    if (action !== 'phone_usage_set') errors.push(action);
    writes.push(params);
    if (mode === 'rejected') return {status:503,json:{error:'写入失败'}};
    if (mode === 'pending') await pause;
    if (mode !== 'unchanged') for (const [key,value] of Object.entries(params)) {
      config[key] = key === 'use_netstats' ? value : value === '-1' ? null : Number(value);
    }
    if (mode === 'committed') await pause;
    return {json:{ok:true}};
  });
  const locate = selector => page.locator(selector);
  const send = async (next,selector) => {
    mode = next;
    if (['pending','verifying','committed'].includes(next)) pause = new Promise(done => { resume = done; });
    const sent = page.waitForRequest(req => new URL(req.url()).pathname === '/api/action');
    await locate(selector).tap();
    await sent;
  };
  const feedback = async pattern => {
    await page.waitForFunction(() => !api.writeInFlight && !puRead && !document.querySelector('#p-stats [aria-busy="true"]'));
    const text = await locate('#toast-t').textContent();
    console.log(writes[writes.length - 1],text);
    assert.match(text,pattern);
  };
  const source = '[data-seg="pu-ns"]', off = source + ' button[data-v="off"]';
  const selected = () => locate(source + ' button.on').getAttribute('data-v');
  const save = '[data-act="pu-save"]', inline = '[data-act="pu-inline-save"]';
  try {
    await page.goto(origin+'/');
    await locate('#pu-bd').waitFor({state:'attached'});
    // 对账结果的时效、样本量和转发差额互相独立。复用页面实际的渲染函数。
    const labels = await page.evaluate(() => {
      const read = html => {
        const el = document.createElement('div');
        el.innerHTML = html;
        return el.textContent;
      };
      const result = extra => read(calHtml({calibration:{
        status:'ok',offload_gap_pct:25,offload_kind:'unknown',text_cn:['转发计数差额'],...extra
      }}));
      const prev = S.sh;
      S.sh = {issues:[],stats_sample_status:'ok',last_stats_sample_age:2,clock_sane:true,
        calibration_status:'ok',calibration_low_volume:true,hnc_vs_netstats_pct:-85,offload_kind:'unknown',offload_gap_pct:25};
      const health = read(statsHealthHtml());
      S.sh = prev;
      return {health, unknown:result({}), bpf:result({offload_kind:'bpf'}), hw:result({offload_kind:'hw'}),
        expired:result({stale:true,offload_kind:'hw'}), cycle:result({stale:true,reason:'cycle_changed'}),
        low:result({low_volume:true}), partial:result({status:'unavailable',reason:'netstats_incomplete_cycle'}),
        auto:read(calSimLine({}, {cycle_used_source:'netstats_auto'}))};
    });
    assert.match(labels.unknown,/转发计数差额/);
    assert.match(labels.unknown,/与系统统计一致/);
    assert.doesNotMatch(labels.unknown + labels.bpf + labels.auto,/硬件|半途装机/);
    assert.match(labels.auto,/自动.*系统统计/);
    assert.match(labels.hw,/硬件加速兜底/);
    assert.match(labels.expired,/已过期/);
    assert.match(labels.cycle,/计费周期刚切换/);
    assert.doesNotMatch(labels.expired + labels.cycle,/转发计数差额|硬件|与系统统计一致/);
    assert.match(labels.low,/样本不足/);
    assert.match(labels.partial,/未覆盖本账期/);
    assert.match(labels.health,/原因未确认/);
    assert.match(labels.health,/样本不足/);
    assert.doesNotMatch(labels.health + labels.low,/与系统统计一致|系统统计对账一致|分流漏计|85\.0%/);
    await locate('[data-key="puset"]').tap();
    await send('rejected',off);
    await feedback(/写入失败/);
    assert.equal(await selected(),'auto');
    await send('unchanged',off);
    await feedback(/不一致/);
    assert.equal(await selected(),'auto');
    const verifying = page.waitForRequest(req => new URL(req.url()).pathname === '/api/phone_usage');
    await send('verifying',off);
    await verifying;
    assert.equal(await selected(),'auto','回读之前不点亮新来源');
    assert.equal(await locate(source).getAttribute('aria-busy'),'true');
    await locate('#pu-warn').fill('75');
    await locate(save).tap();
    resume();
    await feedback(/流量数据来源.*仅 HNC/);
    assert.equal(await selected(),'off');
    assert.equal(await locate('#pu-warn').inputValue(),'75','切换来源不影响未提交字段');
    await locate('#pu-warn').fill('80');
    assert.deepEqual(writes,[{use_netstats:'off'},{use_netstats:'off'},{use_netstats:'off'}]);

    await locate('#pu-bd').fill('11');
    await send('unchanged',save);
    await feedback(/不一致/);
    assert.equal(await locate('#pu-bd').inputValue(),'11');
    await send('pending',save);
    await locate('#pu-bd').fill('17');
    resume();
    await feedback(/已保存套餐设置.*后续修改待保存/);
    assert.equal(await locate('#pu-bd').inputValue(),'17');
    assert.equal(await locate('#pu-bd').evaluate(el => el.defaultValue),'11');
    await send('unreadable',save);
    await feedback(/未能核对|读回未确认/);
    mode = 'retry';
    await locate('#pu-set [data-act="pu-reload"]').tap();
    await locate('#pu-bd').waitFor();
    assert.equal(await locate('#pu-bd').inputValue(),'17');

    await locate('[data-key="fd-sims"]').tap();
    await locate('[data-act="pu-sim-edit"][data-slot="1"]').tap();
    await locate('#pu-in-plan-1').fill('0.0037');
    await send('pending',inline);
    await locate('#pu-in-plan-1').fill('30.25');
    resume();
    await feedback(/已保存卡1.*后续修改待保存/);
    assert.equal(await locate('#pu-in-plan-1').inputValue(),'30.25');
    assert.equal(await locate('#pu-in-plan-1').evaluate(el => el.defaultValue),'0.0037');
    await locate('#pu-in-anc-1').fill('');
    await send('pending',inline);
    await locate('[data-act="pu-sim-edit"][data-slot="2"]').tap();
    await locate('#pu-in-plan-2').fill('31');
    resume();
    await feedback(/已保存卡1/);
    assert.equal(await locate('#pu-in-plan-2').inputValue(),'31');
    await send('accepted',inline);
    await feedback(/已保存卡2/);
    assert.equal(await locate('.pu-sim-editor').count(),0);
    assert.deepEqual(writes.slice(3),[{billing_day:'11'},{billing_day:'11'},{billing_day:'17'},
      {plan_sim1_gb:'0.0037'},{plan_sim1_gb:'30.25',anchor_sim1_gb:'-1'},{plan_sim2_gb:'31'}]);

    // 写入期间改回原值也是新草稿。校准说明的出现和消失不能重建编辑器。
    const edit = locate('[data-act="pu-sim-edit"][data-slot="1"]');
    const plan = locate('#pu-in-plan-1'), anchor = locate('#pu-in-anc-1');
    await edit.tap();
    await anchor.fill('4.5');
    await send('pending',inline);
    await anchor.fill('');
    await plan.fill('20');
    resume();
    await feedback(/已保存卡1.*后续修改待保存/);
    assert.equal(await plan.inputValue(),'20');
    assert.equal(await anchor.inputValue(),'');
    assert.equal(await anchor.evaluate(el => el.defaultValue),'4.5');
    await send('accepted',inline);
    await feedback(/已保存卡1/);
    assert.deepEqual(writes.slice(-2),[{anchor_sim1_gb:'4.5'},{plan_sim1_gb:'20',anchor_sim1_gb:'-1'}]);

    // 回读时账期已变化。只丢弃旧账期的校准，提示必须与剩下的草稿一致。
    await edit.tap();
    for (const [day,nextPlan] of [['26',null],['27','40']]) {
      await locate('#pu-in-bd-1').fill(day);
      await plan.fill('30');
      await send('pending',inline);
      await anchor.fill('4.5');
      if (nextPlan) await plan.fill(nextPlan);
      resume();
      await feedback(/已保存卡1.*计费周期已变化.*校准/);
      assert.equal((await locate('#toast-t').textContent()).includes('待保存'),!!nextPlan);
      assert.equal(await anchor.inputValue(),'');
      assert.equal(await plan.inputValue(),nextPlan || '30');
    }
    await send('accepted',inline);
    await feedback(/已保存卡1/);
    assert.deepEqual(writes.slice(-3),[{billing_day:'26',plan_sim1_gb:'30'},{billing_day:'27'},{plan_sim1_gb:'40'}]);

    // 另一时段可能先读到已写入的值，再收到保存回执。
    await edit.tap();
    await plan.fill('45');
    await send('committed',inline);
    await plan.fill('40');
    await locate('[data-seg="pu-period"] [data-v="7d"]').tap();
    await page.waitForFunction(() => S.pu['7d']?.r && !puRead);
    assert.equal(await plan.inputValue(),'40','刷新后保留改回原值的套餐');
    resume();
    await feedback(/已保存卡1.*后续修改待保存/);
    await locate('#pu-in-bd-1').fill('28');
    await send('committed',inline);
    await locate('[data-seg="pu-period"] [data-v="cycle"]').tap();
    await page.waitForFunction(() => S.pu.cycle?.r && !puRead);
    await anchor.fill('4.5');
    resume();
    await feedback(/已保存卡1.*后续修改待保存/);
    assert.doesNotMatch(await locate('#toast-t').textContent(),/周期已变化/);
    assert.equal(await anchor.inputValue(),'4.5','保留在新账期填入的校准');
    await send('accepted',inline);
    await feedback(/已保存卡1/);
    assert.deepEqual(writes.slice(-3),[{plan_sim1_gb:'45'},{billing_day:'28',plan_sim1_gb:'40'},{anchor_sim1_gb:'4.5'}]);
    // 写入已完成，切换时段先读到新配置，原来的回读最后才到。
    await edit.tap();
    await anchor.fill('5.5');
    const read = () => page.waitForRequest(req => new URL(req.url()).pathname === '/api/phone_usage');
    const cycle = read();
    await send('verifying',inline);
    await cycle;
    await anchor.fill('6.7');
    mode = 'retry';
    await locate('[data-seg="pu-period"] [data-v="7d"]').tap();
    await page.waitForFunction(()=>S.pu['7d']?.r && !puRead);
    resume();
    await feedback(/已保存卡1.*后续修改待保存/);
    assert.equal(await anchor.inputValue(),'6.7');
    await send('accepted',inline);
    await feedback(/已保存卡1/);
    assert.deepEqual(writes.slice(-2),[{anchor_sim1_gb:'5.5'},{anchor_sim1_gb:'6.7'}]);

    // 回读失败时仍能重试，原表单中正在输入的下一次修改应保留。
    await locate('#pu-warn').fill('77');
    const failed = read();
    await send('verifying',save);
    await failed;
    await locate('#pu-warn').fill('76');
    mode = 'unreadable';
    resume();
    await feedback(/未能核对/);
    mode = 'retry';
    assert.equal(await locate('#pu-set [data-act="pu-reload"]').count(),1);
    await locate('#pu-set [data-act="pu-reload"]').tap();
    await locate('#pu-warn').waitFor();
    assert.equal(await locate('#pu-warn').inputValue(),'76');
    await send('accepted',save);
    await feedback(/已保存套餐设置/);
    assert.deepEqual(writes.slice(-2),[{warn_percent:'77'},{warn_percent:'76'}]);
    // 提交后转到后台，分别挂起写入和回读。可见性恢复时应重新核对或重画最新结果。
    const count = () => calls.filter(p => p === '/api/phone_usage').length;
    const hide = hidden => page.evaluate(value => {
      if (value) Object.defineProperty(document,'hidden',{value:true,configurable:true});
      else delete document.hidden;
      document.dispatchEvent(new Event('visibilitychange'));
    },hidden);
    await edit.tap();
    await plan.fill('41');
    const beforeHide = count();
    await send('pending',inline);
    await plan.fill('42');
    await hide(true);
    resume();
    await feedback(/未能核对/);
    assert.equal(count(),beforeHide);
    await hide(false);
    await page.waitForFunction(()=>S.pu[S.puPeriod]?.r && !puRead);
    assert.equal(await plan.inputValue(),'42','回到前台仍保留提交后的编辑');
    await send('accepted',inline);
    await feedback(/已保存卡1/);
    assert.deepEqual(writes.slice(-2),[{plan_sim1_gb:'41'},{plan_sim1_gb:'42'}]);
    for (const [pending,v] of [['pending','prefer'],['verifying','auto']]) {
      const before = count();
      const read = pending === 'verifying' && page.waitForRequest(req => new URL(req.url()).pathname === '/api/phone_usage');
      await send(pending,source + ' button[data-v="' + v + '"]');
      if (read) await read;
      await hide(true);
      resume();
      await feedback(read ? /流量数据来源/ : /未能核对/);
      assert.equal(count(),before + (read ? 1 : 0));
      await hide(false);
      await page.waitForFunction(value => document.querySelector('[data-seg="pu-ns"] button.on')?.dataset.v === value,v);
      assert.equal(count(),before + 1);
    }
    assert.deepEqual(errors,[]);
  } finally {
    if (resume) resume();
    await page.context().close();
  }
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try { await thresholds(browser); await billing(browser); await billingWindows(browser); } finally { await browser.close(); }
})().catch(e => {console.error(e);process.exitCode=1;});
