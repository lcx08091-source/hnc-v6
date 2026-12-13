// 执行真实 core.js，模拟管理器 Java 重载。也可传入压缩后的 core.js 验证发布产物。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const settleCallbacks = () => new Promise(resolve => setImmediate(resolve));
const source = fs.readFileSync(process.argv[2] || path.resolve(__dirname, '../../webroot/js/core.js'), 'utf8');
const good = '{"ok":true,"text":"__HNC_HTTP__500"}\r\n__HNC_HTTP__200\r\n';
const header = 'X-HNC-Local-Admin: ';
function bridge(kind, responses = [good]) {
  const calls = { probes: 0, keys: 0, requests: [], commands: [] };
  const window = {};
  function exec(...args) {
    const cmd = args[0], arity = args.length;
    const probe = cmd.startsWith('printf ');
    if (probe) calls.probes++;
    if (kind === 'three' && arity !== 3) throw Error('invalid arity');
    if (kind === 'three') assert.equal(args[1], '{}');
    if (kind === 'single' && arity !== 1) throw Error('invalid arity');
    let stdout;
    if (probe) {
      // 模拟固定、只读的 printf，避免测试实现与探测字符串细节绑定。
      const match = /^printf '([A-Za-z0-9_\\]+)'$/.exec(cmd);
      assert.ok(match);
      stdout = match[1].replace(/\\n/g, '\n').trim();
    } else if (cmd.startsWith('cat ')) {
      stdout = (++calls.keys === 1 ? 'a' : 'b').repeat(64);
    } else if (cmd.startsWith('curl ')) {
      calls.requests.push(cmd);
      stdout = responses.shift();
    } else {
      calls.commands.push(cmd);
      if (cmd === 'no-reply') return;
      stdout = 'done';
    }
    if (kind === 'promise') return Promise.resolve({ stdout, errno: 0, stderr: '' });
    if (kind === 'single') return stdout;
    if (arity === 1 || kind === 'truncated') return stdout.split('\n').pop();
    const cb = window[args[arity - 1]];
    setTimeout(() => cb(cmd === 'failed' ? 7 : 0, stdout, ''), 0);
    if (kind === 'next1') return 'queued';
  }
  // Android JavascriptInterface 可能报告 length=0 或 1，单参只返回末行。
  Object.defineProperty(exec, 'length', { value: kind === 'next1' ? 1 : 0 });
  if (kind !== 'browser') window.ksu = { exec };
  const ctx = vm.createContext({ window, setTimeout, clearTimeout, matchMedia: () => ({}) });
  vm.runInContext(source, ctx);
  return { ctx, calls, window };
}

async function test() {
  for (const kind of ['next0', 'next1', 'three', 'promise', 'single']) {
    const { ctx, calls, window } = bridge(kind, [good, good]);
    const [a, b] = await Promise.all([ctx.api.get('/api/live'), ctx.api.get('/api/live')]);
    assert.equal(a.text, '__HNC_HTTP__500');
    assert.equal(b.ok, true);
    assert.equal(calls.keys, 1);
    assert.equal(calls.requests.length, 2);
    assert.ok(calls.requests.every(cmd => cmd.includes(header + 'a'.repeat(64))));
    assert.equal(calls.probes, { next0: 1, next1: 1, three: 3, promise: 2, single: 2 }[kind]);
    assert.equal((await ctx.execRaw('resume')).out, 'done');
    assert.deepEqual(calls.commands, ['resume']);
    assert.deepEqual(Object.keys(window).filter(k => k.startsWith('__hnc6_cb_')), []);
  }
  for (const response of ['__HNC_HTTP__200', '\n__HNC_HTTP__200', '{"ok":true}', 'oops\n__HNC_HTTP__200',
    '{"ok":true}\n__HNC_HTTP__000', '{}\n__HNC_HTTP__401', '{"error":"test"}\n__HNC_HTTP__500']) {
    const { ctx, calls } = bridge('next0', [response]);
    await assert.rejects(ctx.api.post('/api/action', { action: 'example' }));
    assert.equal(calls.requests.length, 1);
    assert.ok(calls.requests[0].includes('X-HNC-CSRF: 1'));
    assert.equal(ctx.api.writeInFlight, 0);
  }
  {
    const { ctx, calls } = bridge('next1', ['{}\n__HNC_HTTP__401', good]);
    assert.equal((await ctx.api.get('/api/live')).ok, true);
    assert.equal(calls.keys, 2);
    assert.equal(calls.requests.length, 2);
    assert.ok(calls.requests[1].includes(header + 'b'.repeat(64)));
  }
  {
    const { ctx, calls, window } = bridge('next1');
    assert.equal((await ctx.execRaw('failed')).code, 7);
    assert.equal((await ctx.execRaw('no-reply', 5)).code, -1);
    assert.deepEqual(Object.keys(window).filter(k => k.startsWith('__hnc6_cb_')), []);
    assert.deepEqual(calls.commands, ['failed', 'no-reply']);
  }
  {
    // Next 先同步执行 shell，再向 WebView 排队投递回调。虚拟时钟跳过
    // 2 秒模拟冷启动，不实际等待，也不允许超时后重新执行写入。
    const { ctx, window } = bridge('next0');
    let now = 0, writes = 0;
    const timers = new Map();
    ctx.setTimeout = (fn, delay) => { timers.set(fn, now + delay); return fn; };
    ctx.clearTimeout = fn => timers.delete(fn);
    window.ksu.exec = (cmd, name) => {
      now += 2000;
      if (cmd === 'pause') writes++;
      ctx.setTimeout(() => window[name](0, cmd === 'pause' ? 'paused' : 'HNC_A\nHNC_B', ''), 1);
    };
    const result = ctx.execRaw('pause', 1000);
    for (let i = 0; i < 2; i++) {
      await settleCallbacks();
      const [fn, due] = [...timers].sort((a, b) => a[1] - b[1])[0];
      timers.delete(fn);
      now = Math.max(now, due);
      fn();
    }
    await settleCallbacks();
    assert.equal(timers.size, 0);
    assert.equal(writes, 1);
    assert.equal((await result).out, 'paused');
  }
  {
    const { ctx, calls } = bridge('truncated');
    assert.equal((await ctx.execRaw('pause')).code, -1);
    assert.equal(calls.commands.length, 0);
  }
  {
    const { ctx, calls, window } = bridge('next1');
    window.__HNC_MOCK_PREVIEW__ = true;
    assert.equal((await ctx.execRaw('pause')).code, -1);
    assert.equal(calls.probes, 0);
  }
  {
    const { ctx, calls } = bridge('next1');
    ctx.hncControlBlocked = () => true;
    await assert.rejects(ctx.api.post('/api/action', {}), /暂停/);
    assert.equal(calls.probes, 0);
    assert.equal((await ctx.execRaw('resume')).out, 'done');
  }
  {
    const { ctx, calls } = bridge('next1');
    let blocked = false;
    ctx.hncControlBlocked = () => blocked;
    const pending = ctx.api.get('/api/live');
    blocked = true;
    await assert.rejects(pending, /暂停/);
    assert.equal(calls.requests.length, 0);
  }
  {
    const { ctx } = bridge('browser');
    ctx.hncControlBlocked = () => true;
    ctx.fetch = async () => ({ status: 200, ok: true, text: async () => '{"ok":true}' });
    assert.equal((await ctx.api.get('/api/live')).ok, true);
  }
  for (const controller of [undefined, AbortController]) {
    const { ctx } = bridge('browser');
    ctx.AbortController = controller;
    let release, requests = 0;
    ctx.fetch = async () => {
      requests++;
      return { status: 200, ok: true, text: () => new Promise(resolve => { release = resolve; }) };
    };
    await assert.rejects(ctx.api.action('rule_set', {}, { timeout: 30 }), /超时/);
    assert.equal(ctx.api.writeInFlight, 0);
    release('{"ok":true}');
    await settleCallbacks();
    assert.equal(requests, 1);
    ctx.fetch = async () => ({ ok: true, status: 200, text: async () => '{"ok":"false"}' });
    await assert.rejects(ctx.api.action('rule_set', {}), /失败|无效/);
    ctx.fetch = async () => ({ ok: true, status: 200, text: async () => '{"ok":true}' });
    assert.equal((await ctx.api.action('rule_set', {})).ok, true, '超时或无效响应不能永久堵塞串行队列');
  }
  {
    const { ctx } = bridge('browser');
    ctx.location = { pathname: '/pair' };
    let writes = 0;
    ctx.fetch = async () => { writes++; return { status: 401, ok: false, text: async () => '{}' }; };
    await assert.rejects(ctx.api.action('example'), e => e.status === 401);
    assert.equal(writes, 1);
  }
  {
    const { ctx, calls } = bridge('next0', [good, good, good, good]);
    const action = 'dataplane_verify_run';
    await ctx.api.action(action, {resync:'1'});
    await ctx.api.action(action, {repair:' YES '});
    await ctx.api.action(action, {repair:'0', resync:'false'});
    await ctx.api.action('rule_set', {resync:'1'});
    assert.deepEqual(calls.requests.map(c=>Number(c.match(/--max-time (\d+)/)[1])), [175,175,30,10],
      '只有核验动作的显式修复使用长超时');
  }
  {
    const {ctx}=bridge('browser');
    let finish, timer, requests=[];
    ctx.setTimeout = (fn,ms) => { timer=ms; return setTimeout(fn,ms); };
    ctx.fetch = async (url,opt) => {
      requests.push(JSON.parse(opt.body));
      return {ok:true,status:200,text:()=>new Promise(resolve=>{finish=resolve;})};
    };
    const repair=ctx.api.action('dataplane_verify_run',{repair:'true'});
    const rejected = p => p.then(()=>{throw Error('不应排队后执行');},e=>e);
    const second=rejected(ctx.api.action('dataplane_verify_run',{resync:'on'}));
    const ordinary=rejected(ctx.api.action('rule_set',{}));
    await settleCallbacks();
    assert.equal(timer,180000);
    assert.equal(ctx.api.repairBusy,true);
    assert.equal(ctx.api.writeInFlight,1);
    for (const pending of [second,ordinary]) {
      const e=await Promise.race([pending,settleCallbacks()]);
      assert(e && e.status===409 && /修复/.test(e.message), '立即报告修复占用，不挂起等待');
    }
    finish('{"ok":true}'); await repair; await ctx.api._q;
    assert.equal(ctx.api.repairBusy,false);
    assert.equal(ctx.api.writeInFlight,0);
    assert.equal(requests.length,1);
    const device=ctx.api.action('rule_set',{});
    await settleCallbacks();
    assert.equal(timer,12000);
    const busy=await rejected(ctx.api.action('dataplane_verify_run',{resync:1}));
    assert.equal(busy.status,409);
    finish('{"ok":true}'); await device;
    ctx.fetch=async()=>{throw Error('断开');};
    await assert.rejects(ctx.api.action('dataplane_verify_run',{resync:true}),/断开/);
    assert.equal(ctx.api.repairBusy,false);
    assert.equal(ctx.api.writeInFlight,0);
  }
  console.log('OK: 管理器重载、多行输出、鉴权、写入单次执行、正文超时、释放请求队列、预览隔离与浏览器路径');
}
test().catch(err => { console.error(err); process.exitCode = 1; });
