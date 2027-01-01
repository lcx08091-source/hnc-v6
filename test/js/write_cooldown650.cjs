// node test/js/write_cooldown650.cjs [webroot]
// 离线页面拦截 HTTP 回包。本机桥接只在独立上下文传递字符串，不执行命令。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');
const root = path.resolve(process.argv[2] || path.join(__dirname, '../../webroot'));
const limited = sec => ({ok:false, error:'write rate limited (60/min)', retry_after_sec:sec});

async function manager() {
  const window = {}, pending = new Set(), writes = [];
  let reply = limited(41), code = 429;
  window.ksu = {exec(cmd, cb) {
    if (cmd.startsWith('printf ')) return window[cb](0,'HNC_A\nHNC_B\n','');
    if (cmd.startsWith('cat ')) return window[cb](0,'a'.repeat(64),'');
    writes.push(cmd);
    window[cb](0, JSON.stringify(reply)+'\n__HNC_HTTP__'+code, '');
  }};
  const ctx = vm.createContext({window, matchMedia:()=>({}),
    setTimeout:f => { pending.add(f); return f; }, clearTimeout:f => pending.delete(f)});
  vm.runInContext(fs.readFileSync(path.join(root,'js/core.js'),'utf8'),ctx);
  await assert.rejects(ctx.api.action('alert_mark_seen',{ids:'one'}), e =>
    e.status === 429 && e.body.retry_after_sec === 41 && /41 秒后手动重试/.test(ctx.errText(e)));
  for (const sec of [undefined,null,false,-1,0,1.5,61,'5x']) {
    reply = limited(sec);
    await assert.rejects(ctx.api.post('/api/rollback_ack',{}), /稍后手动重试/);
  }
  assert.equal(writes.length,9);
  assert.ok(writes.every(cmd => cmd.includes('-X POST') && cmd.includes('X-HNC-CSRF: 1')));
  assert.equal(pending.size,0,'写入被拒后不应有重试任务');
  assert.equal(ctx.api.writeInFlight + ctx.api.queuedActions,0);
  reply = {ok:true};
  code = 200;
  assert.equal((await ctx.api.action('alert_mark_seen',{ids:'two'})).ok,true);
  assert.equal(writes.length,10);
}

async function browserCheck(browser) {
  const writes = [];
  let reply = {status:429,headers:{'Retry-After':'17'},json:limited(17)};
  const {page,origin,errors} = await panel(browser,'devices',async (url,req) => {
    if (req.method() !== 'POST') return;
    writes.push(url.pathname);
    return reply;
  });
  try {
    await page.setViewportSize({width:320,height:640});
    await page.clock.install();
    await page.goto(origin+'/');
    await page.waitForFunction(() => S.booted && S.connected && !booting);
    // 横幅的失败处理只给通用文案。仍需显示冷却提示，原操作保持可见。
    await page.evaluate(() => showRollbackBanner({record_id:'first',rolled:true,from_name:'6.5.0',to_name:'6.3.0-rc.4'}));
    const button = page.locator('#rollback-banner button').last();
    await button.click();
    await page.waitForFunction(() => $('#toast.show') && $('#toast-t').textContent.includes('17 秒后手动重试'));
    assert.equal(await page.locator('#toast').getAttribute('role'),'status');
    assert.ok(await button.isVisible());
    assert.ok(await page.evaluate(() => {
      const toast = $('#toast').getBoundingClientRect(), banner = $('#rollback-banner').getBoundingClientRect();
      return toast.top >= banner.bottom && toast.left >= 0 && toast.right <= innerWidth;
    }), '窄屏上的等待提示不能被横幅遮挡');
    await page.clock.fastForward(65000);
    assert.deepEqual(writes,['/api/rollback_ack']);
    const action = () => page.evaluate(async () => {
      try { await api.action('alert_mark_seen',{ids:'one'}); return null; }
      catch (e) { return [e.status,e.body.error,errText(e)]; }
    });
    // 旧版回包缺等待字段时只采信完整的整数秒，其他类型的 429 保留各自说明。
    reply = {status:429,headers:{'Retry-After':'3'},json:limited(undefined)};
    assert.deepEqual(await action(),[429,reply.json.error,'写入过于频繁，请在 3 秒后手动重试']);
    reply = {status:429,headers:{'Retry-After':'5s'},json:limited(null)};
    assert.deepEqual(await action(),[429,reply.json.error,'写入过于频繁，请稍后手动重试']);
    reply = {status:429,headers:{'Retry-After':'8'},json:{error:'busy',detail:'正在试发，请等待回执'}};
    assert.deepEqual(await action(),[429,'busy','busy · 正在试发，请等待回执']);
    await page.clock.fastForward(65000);
    assert.deepEqual(writes,['/api/rollback_ack','/api/action','/api/action','/api/action']);
    reply = {status:200,json:{acknowledged:true,record_id:'first'}};
    await button.click();
    await button.waitFor({state:'detached'});
    assert.equal(writes.length,5);
    assert.equal(await page.evaluate(() => { toast('已完成'); return $('#toast').style.top; }), '');
    assert.deepEqual(errors,[]);
  } finally { await page.context().close(); }
}

(async()=>{
  await manager();
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try { await browserCheck(browser); } finally { await browser.close(); }
  console.log('PASS 管理写入冷却，浏览器与本机桥接提示、等待字段回退、手动恢复及无自动重发');
})().catch(e => { console.error(e); process.exitCode=1; });
