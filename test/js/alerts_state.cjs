// node test/js/alerts_state.cjs — 使用真实 api.action、api.post、getSafe 和读取校验，仅替换网络与界面。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ctx = vm.createContext({ window: {}, matchMedia: () => ({}), setTimeout, clearTimeout });
vm.runInContext(fs.readFileSync(path.resolve(__dirname, '../../webroot/js/core.js'), 'utf8'), ctx);
const { S, api } = ctx;
const bell = {}, sheet = { dataset: { kind: 'alerts' } };
const reads = [], writes = [];
let renders = 0;
ctx.$ = selector => selector === '#bell-n' ? bell : sheet;
ctx.renderAlertsSheet = () => { renders++; };
ctx.req = (method, url, body) => new Promise((resolve, reject) => {
  if (method === 'GET') {
    assert.equal(url, '/api/alerts');
    reads.push({resolve, reject});
  } else {
    writes.push({key: url === '/api/action' ? body.action : url, resolve, reject});
  }
});

function read() {
  const done = ctx.loadAlerts();
  const request = reads.shift();
  assert.ok(request, '应发出一次告警读取');
  return result => {
    if (result instanceof Error) request.reject(result);
    else request.resolve(result);
    return done;
  };
}

async function write(key) {
  const done = key.startsWith('/') ? api.post(key, {}) : api.action(key, {});
  await new Promise(resolve => setImmediate(resolve));
  const request = writes.shift();
  assert.equal(request.key, key);
  assert.equal(api.writeInFlight, 1);
  return error => {
    if (error) request.reject(error);
    else request.resolve({ok:true});
    return done;
  };
}

const old = {ok:true, unread:1, alerts:[{id:'旧告警'}]};
const empty = {ok:true, unread:0, alerts:[]};
const seen = {ok:true, unread:0, alerts:[{id:'旧告警', seen:true}]};
async function test() {
  const before = read(), clear = await write('alert_clear'), during = read();
  await clear();
  assert.equal(api.writeGen, 2);
  await before(old);
  await during(old);
  assert.equal(renders, 0, '写入前和写入中的回包在操作完成后都已过期');
  await read()(empty);
  assert.equal(bell.hidden, true);

  const older = read(), newer = read();
  await newer(old);
  await older(empty);
  assert.equal(S.alerts.list[0].id, '旧告警', '较早读取不能覆盖新快照');
  assert.equal(bell.textContent, 1);

  const lateError = read();
  await read()(old);
  await lateError({...empty, error_hint:'旧错误'});
  assert.ok(!S.alerts.failed, '更早发起的失败请求不能抹掉新回执');
  for (const bad of [new Error('断网'), {ok:true, unread:0, alerts:null}, {ok:true, alerts:[]}, {...empty, alerts:[null]},
    {...empty, error_hint:'读取告警日志失败'}]) {
    await read()(old);
    const dismiss = await write('alert_dismiss_all');
    await dismiss();
    const valid = read(), poll = read(), count = renders;
    await poll(bad);
    assert.equal(renders, count + 1, '面板应及时显示读取失败');
    assert.equal(S.alerts.failed, true);
    assert.equal(S.alerts.list[0].id, '旧告警', '失败或损坏的回包不能清空告警');
    assert.equal(S.alerts.unread, 1);
    assert.equal(bell.textContent, 1);
    await valid(seen);
    assert.equal(bell.hidden, true, '无效轮询不能抢先占用已读回包的序号');
    assert.equal(S.alerts.list[0].seen, true);
  }

  const failedBatch = ctx.applyVectorSyncPayload({alerts:{...empty,error_hint:'日志不可读'}});
  assert.equal(failedBatch.alerts, false);
  assert.equal(S.alerts.failed, true);
  assert.equal(S.alerts.list[0].id, '旧告警', '汇总中的读错不能当作空列表');
  assert.equal(ctx.applyVectorSyncPayload({alerts:{list:seen.alerts,unread:0}}).alerts, true);
  assert.ok(!S.alerts.failed, '兼容旧版汇总字段');

  const late = read(), mark = await write('alert_mark_seen');
  await mark();
  const after = read(), rule = await write('rule_set');
  await after(seen);
  await rule();
  await late(old);
  assert.equal(S.alerts.list[0].seen, true, '无关写入不能丢弃有效回读，旧回包不能恢复已读告警');
  const refresh = read(), other = await write('/api/config');
  await other();
  await refresh(old);
  assert.equal(bell.hidden, false, '无关写入完成后仍接受告警回读');

  const stale = read(), purge = await write('/api/leakguard/clear');
  await purge();
  await stale(empty);
  assert.equal(S.alerts.unread, 1, 'LeakGuard 也会清理告警，旧回包应丢弃');
  const failed = await write('alert_clear');
  await read()(empty);
  assert.equal(S.alerts.unread, 1, '写入尚未结束时不能采纳轮询结果');
  await assert.rejects(failed(new Error('清空失败')), /清空失败/);
  await read()(seen);
  assert.equal(S.alerts.unread, 0, '写入失败后允许刷新');
  const previousSession = read();
  S.dpiSession = 2;
  await previousSession(old);
  assert.equal(S.alerts.unread, 0);
  assert.equal(api.writeInFlight, 0);
  assert.equal(reads.length, 0, '不额外补发读取');
  console.log('PASS 告警回读顺序、失败轮询、写入隔离和会话切换');
}
const timeout = setTimeout(() => { throw Error('告警回归测试未完成'); }, 5000);
test().catch(e => { console.error(e); process.exitCode = 1; }).finally(() => clearTimeout(timeout));
