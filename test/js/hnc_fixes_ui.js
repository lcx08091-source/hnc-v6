// test/js/hnc_fixes_ui.js — HNC-01..08 前端修复的严格回归检查器。
//
// 与交接包的 test/js/check-ui.cjs 同源: 用 test/js/extract_fns.js 从 webroot/js/*.js 抽出
// 「真实函数体」放进干净的 vm 上下文执行 —— 测的是仓库里的真实代码, 不是测试里重写的一份。
// 严格模式: 抽取不到函数直接失败(不再容忍缺失函数), 也不接受任何固定返回值式的假实现。
//
// 用法: node test/js/hnc_fixes_ui.js <仓库根> [用例名|--list]   (通过 exit 0, 失败打印原因 exit 1)
'use strict';
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { load } = require('./extract_fns.js');

const root = process.argv[2] || path.resolve(__dirname, '../..');
const which = process.argv[3] || '__all__';
const js = (n) => path.join(root, 'webroot/js', n + '.js');
const srcOf = (n) => fs.readFileSync(js(n), 'utf8');
const plain = (h) => String(h).replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
// 本地增强抽取器: 与 test/js/extract_fns.js 同样「按名字抽真实函数体」,
// 但额外跳过正则字面量(共享抽取器遇到 /[&<>"']/ 这类正则会误判引号导致括号失配)。
// 允许一次从共享脚本和按需加载的设置面板抽取函数，保留同一个执行上下文。
function extractSafe(src, name) {
  const re = new RegExp('(^|\\n)function ' + name + '\\s*\\(');
  const m = re.exec(src);
  if (!m) throw new Error('function not found: ' + name);
  const start = m.index + m[1].length;
  let i = src.indexOf('{', m.index + m[0].length);
  let depth = 0;
  let prev = '';
  for (; i < src.length; i++) {
    const c = src[i];
    if (c === '"' || c === "'" || c === '`') {
      const q = c;
      for (i++; i < src.length && src[i] !== q; i++) if (src[i] === '\\') i++;
      prev = q;
      continue;
    }
    if (c === '/' && src[i + 1] === '/') { const nl = src.indexOf('\n', i); i = nl < 0 ? src.length : nl; continue; }
    if (c === '/' && src[i + 1] === '*') { i = src.indexOf('*/', i) + 1; continue; }
    if (c === '/' && '(,=:[!&|?{};+-*%<>~^'.indexOf(prev) >= 0) {
      let inClass = false;
      for (i++; i < src.length; i++) {
        const r = src[i];
        if (r === '\\') { i++; continue; }
        if (r === '[') inClass = true;
        else if (r === ']') inClass = false;
        else if (r === '/' && !inClass) break;
      }
      prev = '/';
      continue;
    }
    if (c === '{') depth++;
    else if (c === '}' && --depth === 0) return src.slice(start, i + 1);
    if (!/\s/.test(c)) prev = c;
  }
  throw new Error('unbalanced function: ' + name);
}

function loadSafe(file, names, globals) {
  const vm = require('vm');
  const src = [].concat(file).map(f => fs.readFileSync(f, 'utf8')).join('\n');
  const ctx = vm.createContext(Object.assign({}, globals || {}));
  vm.runInContext(names.map((n) => extractSafe(src, n)).join('\n'), ctx, { filename: String(file) });
  return ctx;
}


function fail(msg) { console.log('FAIL: ' + msg); process.exit(1); }
function assert(cond, msg) { if (!cond) fail(msg); }

const cases = {};

cases['power-sample-validity'] = function () {
  const sla=loadSafe(js('settings'),['slaCaptureRows'],{sItem:(_,t,h,v)=>t+' '+h+' '+v,val:String});
  const unknown=sla.slaCaptureRows({dpid_restart_count:0,dpid_crash_recent:null,qos_fallback_active:null,uplink_unsupported:false});
  assert(/0 \/ 未统计/.test(unknown) && /未知 \/ 无/.test(unknown),'无记录、记录为零和标记不可用必须区分');
  const shown=sla.slaCaptureRows({dpid_restart_count:3,dpid_crash_recent:1,qos_fallback_active:false,uplink_unsupported:true});
  assert(/含启动预记/.test(shown) && /3 \/ 1/.test(shown) && /无 \/ 有/.test(shown) && !/崩溃|重启/.test(shown),'保护记录并非崩溃次数');
  const el = {}, sm = {}, S = { power: null };
  const h = loadSafe(js('settings'), ['powerSchedule', 'powerSummary', 'paintPower'], {
    S, $: id => id === '#pwr-sum' ? sm : el, esc: String, val: String, ago: () => '刚刚'
  });
  h.paintPower();
  assert(sm.textContent.includes('读取失败') && el.innerHTML.includes('pwr-refresh'), '读取失败应提示重试');
  S.power = { available: false, reason_code: 'power_stats_stale', total: { cpu_pct_5m: 0 },
    processes: [{ name: 'hnc_httpd', alive: true, window_5m_s: 300, cpu_pct_5m: 0, wakeups_per_min: 0 }] };
  h.paintPower();
  assert(sm.textContent.includes('过期') && !el.innerHTML.includes('0.00%'), '旧数据不能当作有效 CPU 占用');
  S.power.available = true;
  S.power.reason_code = '';
  S.power.total.cpu_available = true;
  h.paintPower();
  assert(sm.textContent.includes('0.00%') && sm.textContent.includes('调度数据不可用'), '有效零占用与无调度数据必须区分');
  S.power.processes[0].schedule_available = true;
  h.paintPower();
  assert(el.innerHTML.includes('线程调度约 0 次/分'), '可用的零值应显示');
};

// ── HNC-02 前端: 黑名单联查提示 ────────────────────────────────────────
cases['hnc02-blacklist-hint'] = function () {
  const h = loadSafe(js('settings_panel'), ['dpvBlacklistHintHtml', 'dpvStr', 'dpvEsc', 'dpvHasBadToken'], {});
  const ready = plain(h.dpvBlacklistHintHtml({ reason_code: 'blacklist_rules_ready', evidence: 'rule_ready', verdict: 'hit' }));
  assert(/规则就绪/.test(ready) && /流量命中/.test(ready), 'rule_ready 必须说明「规则就绪≠流量命中」: ' + ready);
  assert(/blacklist_rules_ready/.test(ready), '必须显示原因码: ' + ready);
  const v4 = plain(h.dpvBlacklistHintHtml({ reason_code: 'blacklist_v4_only', evidence: 'rule_ready', verdict: 'hit' }));
  assert(/仅 IPv4/.test(v4), '单栈必须写明仅 IPv4: ' + v4);
  const unavail = plain(h.dpvBlacklistHintHtml({ reason_code: 'iptables_read_failed', verdict: 'unavailable' }));
  assert(/不可读/.test(unavail) && !/正常/.test(unavail), '不可读不得显示正常: ' + unavail);
  const missing = plain(h.dpvBlacklistHintHtml({ reason_code: 'blacklist_v6_missing', verdict: 'missing_rule' }));
  assert(/未形成有效全量阻断/.test(missing) && /blacklist_v6_missing/.test(missing), '缺失必须提示重下发并带原因码: ' + missing);
  console.log('ok: hnc02-blacklist-hint');
};

cases['hnc02-source-guards'] = function () {
  const src = srcOf('settings_panel');
  assert(/reason_code: dpvStr\(d\.reason_code/.test(src), 'normalize 必须透传设备 reason_code');
  assert(/evidence: dpvStr\(d\.evidence/.test(src), 'normalize 必须透传设备 evidence');
  assert(/var blStats = \{/.test(src), '必须汇总黑名单联查统计');
  assert(/blacklistLine \+/.test(src), '详情页必须渲染黑名单汇总行');
  assert(/dpvBlacklistHintHtml\(dev\)/.test(src), '设备卡必须挂黑名单联查提示');
  console.log('ok: hnc02-source-guards');
};

// ── HNC-05 前端: 五态健康判定 ──────────────────────────────────────────
function bhAll(overrides) {
  const base = {
    dataplane: { healthy: true, circuit_state: 'closed' },
    dpi_shm: { healthy: true, circuit_state: 'closed' },
    android_bridge: { healthy: true, circuit_state: 'closed' },
    storage: { healthy: true, circuit_state: 'closed' }
  };
  return Object.assign(base, overrides || {});
}

cases['hnc05-bulkhead-states'] = function () {
  const S = { bulkheads: null };
  const h = load(js('vector_v6'), ['v6BulkheadHumanHtml', 'v6DataplaneTierZh'], { S, V6: {}, escapeHtml: String });

  // 1) 没有任何数据 → 全部未知, 不得出现「：正常」
  let words = plain(h.v6BulkheadHumanHtml());
  assert(!/：正常/.test(words), '无数据时不得出现正常: ' + words);
  assert(/待检测/.test(words), '无数据应显示待检测: ' + words);
  assert(h.v6BulkheadHumanHtml(true).overall.state === 'unknown', '总判定应为 unknown');

  // 2) 有数据但没有观测元数据(未确认新鲜) → 不得显示正常
  S.bulkheads = bhAll();
  words = plain(h.v6BulkheadHumanHtml());
  assert(!/：正常/.test(words), '没有新鲜观测时不得显示正常: ' + words);
  assert(/待确认/.test(words), '应显示待确认: ' + words);

  // 3) 新鲜 + 四项都正常 → 才显示总体正常
  S.coreSnap = { observedAt: Date.now(), ttlMs: 60000 };
  words = plain(h.v6BulkheadHumanHtml());
  assert((words.match(/：正常/g) || []).length === 4, '四项新鲜正常才显示正常: ' + words);
  let v = h.v6BulkheadHumanHtml(true);
  assert(v.overall.ok === true && v.overall.state === 'ok', '总判定应为 ok: ' + JSON.stringify(v.overall));

  // 4) 观测过期 → 数据过期, 不得显示正常
  S.coreSnap = { observedAt: Date.now() - 120000, ttlMs: 60000 };
  words = plain(h.v6BulkheadHumanHtml());
  assert(!/：正常/.test(words) && /数据过期/.test(words), '过期必须显示数据过期: ' + words);
  assert(h.v6BulkheadHumanHtml(true).overall.state === 'stale', '总判定应为 stale');

  // 5) 真实异常即使观测过期也必须显示
  S.bulkheads = bhAll({ dataplane: { healthy: false, circuit_state: 'open' } });
  words = plain(h.v6BulkheadHumanHtml());
  assert(/熔断降级/.test(words), '熔断必须显示降级: ' + words);
  assert(!/：正常/.test(words), '有异常时其余项不得显示正常: ' + words);
  assert(h.v6BulkheadHumanHtml(true).overall.state === 'bad', '总判定应为 bad');

  // 6) 未接入(后端明确标记未接入) → 不得报业务正常
  S.bulkheads = bhAll({ storage: { healthy: true, wired: false } });
  S.coreSnap = { observedAt: Date.now(), ttlMs: 60000 };
  words = plain(h.v6BulkheadHumanHtml());
  assert(/未接入/.test(words), '未接入必须显示未接入: ' + words);
  assert((words.match(/：正常/g) || []).length === 3, '未接入项不得显示正常: ' + words);
  v = h.v6BulkheadHumanHtml(true);
  assert(v.overall.ok === false && v.overall.state === 'partial', '未接入不得判总体正常: ' + JSON.stringify(v.overall));

  // 7) 旧版接口不支持 → 全部未接入
  S.vectorSyncState = 'unsupported';
  words = plain(h.v6BulkheadHumanHtml());
  assert(!/：正常/.test(words) && /未接入/.test(words), '接口不支持必须显示未接入: ' + words);
  assert(h.v6BulkheadHumanHtml(true).overall.state === 'not_integrated', '总判定应为 not_integrated');
  console.log('ok: hnc05-bulkhead-states');
};

cases['hnc05-freshness'] = function () {
  const S = {};
  const h = load(js('core'), ['noteCoreSnap', 'num'], { S });
  const t0 = 1000000;
  const snap = (seq, gen, up) => ({ seq: seq, generated_at: gen, core_uptime_sec: up, refresh_interval_ms: 1500, healthy: true, bulkheads: { dataplane: { healthy: true } } });

  h.noteCoreSnap(snap(10, 100, 50), t0);
  assert(S.coreSnap && S.coreSnap.seq === 10 && S.coreSnap.observedAt === t0, '首次观测应记录');
  assert(S.coreSnap.ttlMs === 60000, '刷新周期 1.5s 时新鲜度窗口应不低于 60s, got ' + S.coreSnap.ttlMs);

  // 连续收到同一旧快照 → 不得续期
  h.noteCoreSnap(snap(10, 100, 51), t0 + 30000);
  assert(S.coreSnap.observedAt === t0, '同一快照不得续期: ' + S.coreSnap.observedAt);
  assert(S.coreSnap.lastSeenAt === t0 + 30000, '应记录最近接收时间');

  // 新快照 → 续期
  h.noteCoreSnap(snap(11, 130, 81), t0 + 31000);
  assert(S.coreSnap.observedAt === t0 + 31000 && S.coreSnap.seq === 11, '新快照应刷新观测时间');

  // 服务重启(运行时长回退 + 序号重置) → 接受
  h.noteCoreSnap(snap(1, 200, 1), t0 + 40000);
  assert(S.coreSnap.observedAt === t0 + 40000 && S.coreSnap.seq === 1, '重启后应接受序号重置');

  // 旧快照重放(序号更小且生成时间更旧) → 不得续期
  h.noteCoreSnap(snap(0, 50, 1), t0 + 50000);
  assert(S.coreSnap.observedAt === t0 + 40000, '旧快照重放不得续期: ' + S.coreSnap.observedAt);

  // 旧版后端(没有 seq) → 按内容签名判断是否更新
  const S2 = {};
  const h2 = load(js('core'), ['noteCoreSnap', 'num'], { S: S2 });
  h2.noteCoreSnap({ healthy: true, bulkheads: { a: { healthy: true } } }, t0);
  const first = S2.coreSnap.observedAt;
  assert(S2.coreSnap.source === 'signature', '无 seq 时应退化为签名判定');
  h2.noteCoreSnap({ healthy: true, bulkheads: { a: { healthy: true } } }, t0 + 20000);
  assert(S2.coreSnap.observedAt === first, '内容不变不得续期');
  h2.noteCoreSnap({ healthy: true, bulkheads: { a: { healthy: false } } }, t0 + 40000);
  assert(S2.coreSnap.observedAt === t0 + 40000, '内容变化应视为新观测');

  // 没有健康数据的响应不建立观测
  const S3 = {};
  const h3 = load(js('core'), ['noteCoreSnap', 'num'], { S: S3 });
  h3.noteCoreSnap({ live: {} }, t0);
  assert(!S3.coreSnap, '没有健康数据不得建立观测');
  console.log('ok: hnc05-freshness');
};

cases['hnc05-source-guards'] = function () {
  const vec = srcOf('vector_v6');
  assert(!/已稳定运行/.test(vec), '运行时间不得表述为「已稳定运行」');
  assert(/进程已运行/.test(vec), '运行时间只标运行时长');
  assert(/v6BulkheadHumanHtml\(true\)/.test(vec), '首页必须与详情共用同一判定');
  const core = srcOf('core');
  assert(/coreHealthy: null/.test(core), '初始健康必须为未知');
  assert(/function noteCoreSnap/.test(core), '必须记录快照观测元数据');
  assert(/S\.coreSnap = null/.test(core), '接口不支持时必须清空观测');
  console.log('ok: hnc05-source-guards');
};

// ── HNC-03 / HNC-04 前端: 严格复算(不依赖交接检查器是否存在) ──────────
cases['hnc03-04-strict'] = async function () {
  const S = { caps: { tc_htb: true, uplink_supported: false, uplink_police_supported: false } };
  const core = load(js('core'), ['cap', 'htbOk', 'upOk', 'fmtRate', 'num', 'trim0', 'mbpsToMBs','rateIssue','delayIssue','controlOutcome','controlText'], { S });
  const calls = [], messages = [];
  const noop = () => {};
  const d = load(js('devices'), ['limitParams', 'limitIssue', 'delayControlIssue', 'doLimit', 'applyTemplate', 'policyState','manualDeviceBlock', 'deviceBlockSources', 'effLine', 'effWhat', 'quotaFold', 'policyBadges'], {
    ...core, S,
    api: { action: async (op, args) => { calls.push([op, args]); return { ok: true }; } },
    _tplApplying: false,
    toast: (m, k) => messages.push([m, k]),
    freezeList: noop, setBusy: noop, loadDevices: async () => {}, templateDraft: () => noop, clearDevDirty: noop, resetCleanDevInputs: noop,
    esc: String, EFF_SRC: { quota: '流量配额' }, seg: () => '', dFold: (k, c, t, s, body) => body
  });
  const mac = '02:00:00:00:00:01', target = { mac: mac, limitOn: true, down: 10 };
  await d.applyTemplate([target], { name: '仅上行', down: 0, up: 2, delay: 0, jitter: 0, loss: 0 });
  assert(calls.length === 0, '仅上行模板在不支持上行时不得发出任何写请求: ' + JSON.stringify(calls));
  assert(messages.some(([s, k]) => (k === 'warn' || k === 'err') && /不支持|跳过|失败|不可用/.test(s)), '必须给出未改动提示: ' + JSON.stringify(messages));

  const x = { mac: mac, atl: [], cblocks: [], quota: { state: 'exceeded', applied: true, action: 'block' }, eff: { reason: 'quota', blocked: true, apply_error: 'mock failure' } };
  const words = plain(d.effLine(x) + ' ' + d.quotaFold(x).split('</div>')[0] + ' ' + d.policyBadges(x));
  assert(/失败|未生效/.test(words), '矛盾响应必须显示失败/未生效: ' + words);
  assert(!(/已自动断网|当前生效.{0,4}断网|超配额\s*·\s*断网/.test(words)), '落地失败时不得显示已自动断网: ' + words);
  console.log('ok: hnc03-04-strict');
};

// 单独运行原检查器和新增的快照、写盘与恢复用例，让 Shell 测试套件自动覆盖两组检查。
for (const [name, file, args] of [
  ['handoff-checker', 'check-ui.cjs', ['fixed']],
  ['r2-health-regressions', 'review-ui.cjs', []]
]) {
  cases[name] = function () {
    const checker = path.join(root, 'test/js', file);
    if (!fs.existsSync(checker)) fail('源码树缺少 ' + file);
    const r = spawnSync(process.execPath, [checker, root, ...args], { encoding: 'utf8' });
    if (r.error) throw r.error;
    if (r.status !== 0) fail(file + ' 未通过\n' + (r.stdout || '') + (r.stderr || ''));
    console.log('ok: ' + name);
  };
}

// ── HNC-03-3: 模板附加延迟 / 批量入口 / 撤销 必须消费结构化结果 ──────────
cases['hnc03-template-delay-batch-undo'] = async function () {
  const S = { caps: { tc_htb: true, uplink_supported: false, uplink_police_supported: false }, busy: {}, page: 'devices', devices: [] };
  const core = load(js('core'), ['devBy','cap', 'htbOk', 'upOk', 'fmtRate', 'num', 'trim0', 'mbpsToMBs','rateIssue','delayIssue','controlOutcome','controlText'], { S });
  const calls = [], messages = [], undos = [];
  const noop = () => {};
  const d = loadSafe(js('devices'), ['limitParams', 'limitIssue', 'delayControlIssue', 'doLimit', 'doDelay', 'applyTemplate', 'limitDoneText', 'devAct'], {
    ...core, S,
    api: { action: async (op, args) => { calls.push([op, args]); return { ok: true, status: 'applied', steps: { down: 'applied', up: 'applied' } }; } },
    _tplApplying: false,
    toast: (m, k) => messages.push([m, k]),
    undoToast: (m, fn, opt) => { undos.push({ m: m, fn: fn, opt: opt }); },
    freezeList: noop, setBusy: noop, pend: noop,
    loadDevices: async () => {}, templateDraft: () => noop, clearDevDirty: noop, resetCleanDevInputs: noop,
    refreshCard: noop, updateStatsCounters: noop, renderDevList: noop,
    sheetSettled: () => Promise.resolve(),
    errText: (e) => String((e && e.message) || e),
    netemOk: () => true,
    clamp: (v, lo, hi) => Math.max(lo, Math.min(hi, v)),
    esc: String, EFF_SRC: { quota: '流量配额' }, seg: () => '', dFold: (k, c, t, s, body) => body
  });

  // 1) 模板带附加延迟 + 仅上行不支持 → 整项跳过: 不得发 rule_clear, 也不得动原有延迟
  const real = { mac: '02:00:00:00:00:02', name: '真机', limitOn: true, down: 10, hasDelay: true, delay: 40 };
  await d.applyTemplate([real], { name: '仅上行+延迟', down: 0, up: 2, delay: 30, jitter: 0, loss: 0 });
  assert(calls.length === 0, '仅上行不支持时不得发出任何写请求(含延迟): ' + JSON.stringify(calls));
  assert(messages.some(([m, k]) => (k === 'warn' || k === 'err') && /未改动/.test(m)), '必须提示未改动: ' + JSON.stringify(messages));

  // 2) 批量入口: 混合设备 —— 计数必须反映真实生效台数, 被跳过的设备不得被清掉原有延迟
  calls.length = 0; messages.length = 0;
  const sim = { mac: '02:5e:00:00:00:01', name: '模拟', sim: true, limitOn: true, down: 10 };
  const real2 = { mac: '02:00:00:00:00:03', name: '真机2', limitOn: true, down: 10, hasDelay: true, delay: 40 };
  S.devices = [sim, real2];
  d.loadDevices = async () => ({ devices_available: true, rules_available: true, devices: [
    { mac: sim.mac, sim: true, limit_enabled: true, down_mbps: 0, up_mbps: 2, delay_enabled: true, delay_ms: 30, jitter_ms: 0, loss_pct: 0 },
    { mac: real2.mac, limit_enabled: true, down_mbps: 10, delay_enabled: true, delay_ms: 40 }
  ] });
  await d.applyTemplate([sim, real2], { name: '仅上行+延迟', down: 0, up: 2, delay: 30, jitter: 0, loss: 0 });
  const ops = calls.map(([op]) => op);
  assert(ops.indexOf('rule_clear') < 0, '批量入口不得发 rule_clear: ' + JSON.stringify(calls));
  assert(ops.indexOf('rule_set') >= 0 && ops.indexOf('delay_set') >= 0, '可下发设备应同时拿到限速与延迟: ' + JSON.stringify(calls));
  assert(!calls.some(([op, a]) => (op === 'delay_clear' || op === 'delay_set') && a.mac === real2.mac),
    '被整项跳过的设备不得被改延迟: ' + JSON.stringify(calls));
  const lastMsg = messages.length ? messages[messages.length - 1][0] : '';
  assert(/已应用 1\/2 台/.test(lastMsg) && /1 台未改动/.test(lastMsg), '批量计数必须反映真实生效台数: ' + lastMsg);

  // 3) 撤销必须消费结构化结果: 部分生效时提示实际生效方向, 并用 warn 语气
  calls.length = 0; messages.length = 0; undos.length = 0;
  d.api.action = async (op, args) => { calls.push([op, args]); return { ok: true, status: 'partial', steps: { down: 'applied', up: 'unsupported' } }; };
  const target = { mac: '02:00:00:00:00:04', name: '设备D', limitOn: true, down: 10, up: 0 };
  const prev = { down: 10, up: 0 };
  const okApply = await d.devAct(target.mac, () => d.doLimit(target, 10, 2), (res) => d.limitDoneText(res, target.name), null, {
    undo: function () {
      return d.devAct(target.mac, () => d.doLimit(target, prev.down, prev.up), (res) => d.limitDoneText(res, target.name));
    }
  });
  assert(okApply === true, 'devAct 应完成');
  assert(undos.length === 1, '必须提供撤销入口');
  assert(/上行未生效/.test(undos[0].m), '撤销胶囊必须显示实际生效方向: ' + undos[0].m);
  assert(undos[0].opt && undos[0].opt.kind === 'warn', '部分生效必须用 warn 提示: ' + JSON.stringify(undos[0].opt));

  // 执行撤销: 必须按原有限速恢复, 不得退化成 rule_clear
  calls.length = 0;
  await undos[0].fn();
  assert(calls.length === 1 && calls[0][0] === 'rule_set', '撤销必须按原有限速下发: ' + JSON.stringify(calls));
  assert(calls[0][1].rate_down === '10mbit' && !calls[0][1].rate_up, '撤销参数必须是原值: ' + JSON.stringify(calls[0][1]));

  // 4) 撤销/应用在仅上行不支持时不得报成功, 也不得给出撤销胶囊
  calls.length = 0; messages.length = 0; undos.length = 0;
  const okSkip = await d.devAct(target.mac, () => d.doLimit(target, 0, 2), (res) => d.limitDoneText(res, target.name), null, {
    undo: function () { return d.devAct(target.mac, () => d.doLimit(target, 0, 2), (res) => d.limitDoneText(res, target.name)); }
  });
  assert(okSkip === false, '仅上行不支持时不得算成功');
  assert(undos.length === 0, '失败时不得提供撤销胶囊');
  assert(calls.length === 0, '不得发出任何写请求: ' + JSON.stringify(calls));
  assert(messages.some(([m, k]) => k === 'err'), '必须给出错误提示: ' + JSON.stringify(messages));
  console.log('ok: hnc03-template-delay-batch-undo');
};

cases['control-fields'] = function () {
  const h = load(js('core'), ['num', 'trim0', 'mbpsToMBs', 'mbsToMbps', 'fmtRate', 'fieldNumber', 'rateIssue', 'delayIssue']);
  // 限速输入、设备卡片与首页的实时速率采用同一十进制口径。累计字节和配额维持原有换算。
  const S = { connected: true, hotspot: { active: true }, devices: [], live: { rx_bps: 2000000, tx_bps: 500000 } };
  const els = { '#h-dn': {}, '#h-up': {} }, frames = [];
  const rates = loadSafe([js('core'), js('devices'), js('fx')], ['num', 'liveRateMBs', 'bps', 'bytes', 'gb', 'paintHero', 'tween', 'clamp', 'setReading'], {
    S, $: id => els[id], simOn: () => false, paintLimiterBar: () => {}, _scrollBusyUntil: 0,
    performance: { now: () => 0 }, themePhys: () => ({ mode: 'liquid', numDur: 250 }), motionOn: () => true,
    requestAnimationFrame: fn => frames.push(fn)
  });
  for (const tw of [false, true]) {
    els['#h-dn'].textContent = els['#h-up'].textContent = '0.00';
    rates.paintHero(tw);
    assert(frames.length === (tw ? 2 : 0), '首页速率动画路径错误');
    frames.splice(0).forEach(fn => fn(250));
    const dn = els['#h-dn'].textContent, up = els['#h-up'].textContent;
    assert(dn === '2.00' && up === '0.50', '首页 16/4 Mbps 应显示 2.00/0.50 MB/s，实际 ' + dn + '/' + up);
  }
  for (const [raw, text] of [[0, '0 B/s'], [999, '999 B/s'], [1000, '1 KB/s'], [500000, '500 KB/s'],
                             [1000000, '1.00 MB/s'], [1048576, '1.05 MB/s'], [2000000, '2.00 MB/s']]) {
    const rate = rates.bps(raw);
    assert(rate.v + ' ' + rate.u === text, raw + ' B/s 应显示 ' + text + '，实际 ' + rate.v + ' ' + rate.u);
  }
  S.live = {rx_bps:3000000, tx_bps:250000};
  rates.paintHero(true);
  assert(frames.length === 2, '可见读数开始动画');
  S.scrollBusyUntil = 170;
  frames.splice(0).forEach(fn => fn(16));
  assert(!frames.length && els['#h-dn'].textContent === '3.00' && els['#h-up'].textContent === '0.25',
    '手势打断数字动画后应立即显示最终读数，并停止申请动画帧');
  S.scrollBusyUntil = 0;
  S.live = { rx_bps: 0, tx_bps: null };
  rates.paintHero(false);
  assert(els['#h-dn'].textContent === '0.00' && els['#h-up'].textContent === '—', '零流量与不可用必须区分');
  S.ratesStale = true;
  rates.paintHero(false);
  assert(els['#h-dn'].textContent === '—', '切换接口后不得显示上一接口速率');
  S.ratesStale = false;
  S.devicesStale = true;
  rates.paintHero(true);
  assert(els['#h-dn'].textContent === '—' && !frames.length, '过期数据不得显示速率动画');
  assert(rates.bytes(1048576) === '1.0 MB' && rates.gb(1073741824) === 1, '实时速率换算不能影响累计流量与配额');
  // 固定整数序列，覆盖小速率、最大允许值和各类非整数 Mbps 的往返。
  for (const kbit of [64, 65, 100, 999, 1000, 1001, 10240000, 10485760, ...Array.from({ length: 2048 }, (_, i) => 64 + (i * 8011) % 10485697)]) {
    const input = h.mbpsToMBs(kbit / 1000);
    const mbps = h.mbsToMbps(input);
    assert(!h.rateIssue(mbps, 0), '有效速率不应拒绝 ' + kbit + ' kbit/s');
    assert(h.fmtRate(mbps) === (kbit % 1000 ? kbit + 'kbit' : kbit / 1000 + 'mbit'), '回填丢失精度 ' + kbit + ' kbit/s');
  }
  for (const n of [NaN, -1, Infinity, 0.0001, 0.063, 10485.761]) assert(h.rateIssue(0, n), '不应接受 ' + n + ' Mbps');
  assert(Number.isNaN(h.fieldNumber({ value: '', validity: { badInput: true } })), '非法数字不能变成清除');
  assert(h.fieldNumber({ value: '' }) === 0, '明确留空表示不限速');
  assert(!h.delayIssue(10000, 5000, 100) && !h.delayIssue(0, 0, 0.01), '弱网边界');
  assert(h.delayIssue(5001, 0, 0, true) && h.delayIssue(0, 0, 0.001) && h.delayIssue(0, 0.01, 0), '禁止越界与隐式舍入');
};

cases['template-readback'] = async function () {
  const a = { mac: '02:00:00:00:00:01', hasDelay: false }, b = { mac: '02:00:00:00:00:02', hasDelay: false };
  const S = { caps: {}, busy: {}, devices: [a, b] };
  const core = load(js('core'), ['devBy','cap','htbOk','upOk','netemOk','fmtRate','trim0','rateIssue','delayIssue','controlOutcome','controlText'], { S });
  const off = { name: '解除全部', down: 0, up: 0, delay: 0, jitter: 0, loss: 0 };
  const row = { mac: a.mac, limit_enabled: false, up_mbps: 0, down_mbps: 0, delay_enabled: false,
    delay_pending_sync: false, limit_pending_sync: false, delay_apply_mode: 'none' };
  const changed = { ...row, mac: b.mac, delay_enabled: true, delay_ms: 200, jitter_ms: 7, loss_pct: 1.25, delay_apply_mode: 'full' };
  const snapshot = (...devices) => ({ devices_available: true, rules_available: true, devices });
  const noop = () => {};
  async function apply(targets, raw, tpl = off) {
    const calls = [], ack = [];
    let msg, tone, read;
    const d = load(js('devices'), ['limitParams','limitIssue','delayControlIssue','doLimit','doDelay','applyTemplate'], {
      ...core, S, _tplApplying: false, freezeList: noop, setBusy: noop, resetCleanDevInputs: noop,
      api: { writeGen: 11, action: async (op, p) => {
        calls.push([op, p.mac]);
        return { ok: true, status: 'applied', steps: { down: 'verified', up: 'verified' } };
      } },
      templateDraft: mac => () => ack.push(mac),
      loadDevices: async (gen, full) => { read = [gen, full]; if (raw instanceof Error) throw raw; return raw; },
      toast: (m, k) => { msg = m; tone = k; }
    });
    await d.applyTemplate(targets, tpl);
    return { calls, ack, msg, tone, read };
  }
  // 另一管理器在旧快照之后启用 B 的弱网。rule_clear 仅撤销限速，不会动共享的 netem。
  const batch = await apply([a, b], snapshot(row, changed));
  assert(batch.tone === 'warn' && /已应用 1\/2 台.*状态已变化/.test(batch.msg), '限速已清但弱网仍生效时不能报模板全部成功 ' + batch.msg);
  assert(batch.read.join() === '11,true' && batch.ack.join() === a.mac, '仅确认本次完整回读一致的设备');
  assert(batch.calls.map(x => x[0]).join() === 'rule_clear,rule_clear', '回读发现另一端的新策略后不应重写或补删');
  // 原生清除无规则的设备时不会创建空规则，读取结果也没有限速开关或数值。
  const empty = { ...row, limit_enabled: undefined, down_mbps: undefined, up_mbps: undefined };
  const clear = await apply([a], snapshot(empty));
  assert(clear.tone === 'ok' && clear.ack.join() === a.mac, '清除无规则设备应为幂等操作 ' + clear.msg);
  S.devices = [a, { ...b, hasDelay: true, delay: 200 }];
  const refreshed = await apply([b], snapshot(changed));
  assert(!refreshed.calls.length && refreshed.tone === 'warn' && /未改动/.test(refreshed.msg), '排队时已看到新弱网时拒绝使用旧配置');
  S.devices = [a, b];
  for (const raw of [null, new Error('timeout'), snapshot(), snapshot(row, row), snapshot({ ...row, sim: true }),
    { ...snapshot(row), rules_available: false }, { devices: [row] }]) {
    const bad = await apply([a], raw);
    assert(bad.tone === 'warn' && /已应用 0\/1 台.*未核验/.test(bad.msg) && !bad.ack.length, '完整回读失败或身份不符必须保留草稿 ' + bad.msg);
  }
  const custom = { ...off, down: 2.5, up: 0.064, delay: 200, jitter: 7, loss: 1.25 };
  const applied = { ...changed, limit_enabled: true, down_mbps: '2.5', up_mbps: 0.064 };
  const ok = await apply([b], snapshot(applied), custom);
  assert(ok.tone === 'ok' && ok.ack.join() === b.mac, '双向限速和弱网全部匹配时应确认 ' + ok.msg);
  for (const diff of [{ down_mbps: 0 }, { up_mbps: 0 }, { delay_ms: 201 }, { jitter_ms: 8 }, { loss_pct: 1.24 },
    { delay_apply_mode: 'egress_only' }, { delay_pending_sync: true }, { limit_pending_sync: true }]) {
    const bad = await apply([b], snapshot({ ...applied, ...diff }), custom);
    assert(bad.tone === 'warn' && /已应用 0\/1 台/.test(bad.msg) && !bad.ack.length, '双向状态或数值变化 ' + JSON.stringify(diff));
  }
};

cases['control-results'] = function () {
  const h = load(js('core'), ['controlOutcome', 'controlText']);
  function result(status, down, up) {
    return h.controlOutcome({ ok: true, status, steps: { down, up } }, true, true, true, false);
  }
  const verified = result('verified', 'verified', 'verified');
  assert(verified.complete && verified.mode === 'verified' && h.controlText(verified, '限速').includes('已核验'), '双向核验');
  assert(result('applied', 'applied', 'verified').mode === 'applied', '单方向核验不可泛化');
  assert(result('applied', 'applied', 'failed').mode === 'partial', '上行失败应覆盖整体成功');
  assert(result('partial', 'pending', 'unsupported').mode === 'pending', '离线优先待同步');
  assert(result('partial', 'pending', 'failed').mode === 'partial', '已知失败不可被待同步掩盖');
  for (const up of [undefined, 'unknown', 'not_applicable']) {
    const r = result('applied', 'applied', up);
    assert(!r.complete && r.tone === 'warn', '不应确认未下发的方向 ' + up);
  }
  assert(h.controlOutcome({ ok: true }, true, false, true).mode === 'unknown', '兼容旧版的应答');
  const restore = steps => h.controlOutcome({ok:true,status:'partial',steps},false,false,false);
  const downOnly = {down:'applied', up:'unsupported'};
  const restored = restore({...downOnly,delay:'verified',sqm:'partial'});
  assert(!restored.complete && restored.tone==='warn' && /弱网已清除.*低延迟.*仅.*下行/.test(h.controlText(restored,'弱网')),
    '弱网已清除时，必须区分低延迟恢复的单向降级');
  for (const steps of [downOnly, {...downOnly,delay:'failed',sqm:'partial'}, {...downOnly,delay:'verified',sqm:'failed'}]) {
    assert(!/已清除/.test(h.controlText(restore(steps),'弱网')), '旧接口和失败回执无法确认弱网已清除');
  }
  for (const [status, app, expected] of [['verified','pending',/已核验.*应用限速待同步/],['applied','failed',/已下发.*应用限速同步失败/]]) {
    const res=h.controlOutcome({ok:true,status,steps:{down:status,app_limits:app}},true,false,true);
    const text=h.controlText(res,'限速');
    assert(!res.complete && res.tone==='warn' && expected.test(text) && !/上行/.test(text),'应用异常不能误报上行状态 '+text);
  }
  for(const dir of ['down','up']){
    const appOnly=h.controlOutcome({ok:true,status:'partial',steps:{[dir]:'applied',app_limits:'failed'}},dir==='down',dir==='up',true);
    assert(!appOnly.complete && /已下发.*应用限速同步失败/.test(h.controlText(appOnly,'限速')) &&
      !/未生效/.test(h.controlText(appOnly,'限速')),'仅应用未同步，未请求的方向不能显示失败 '+dir);
  }
  const readback=h.controlOutcome({ok:true,status:'applied',steps:{down:'applied',readback:'verified',app_limits:'pending'}},true,false,true);
  assert(/已核验.*应用限速待同步/.test(h.controlText(readback,'限速')),'独立设备读回必须有对应提示');
  const degraded=h.controlOutcome({ok:true,status:'partial',steps:{down:'applied',up:'unsupported',app_limits:'pending'}},true,true,false);
  assert(/仅下行.*上行未生效.*应用限速待同步/.test(h.controlText(degraded,'限速')),'方向降级与应用待同步必须同时保留');
  for (const r of [null, {}, { ok: false, status: 'partial' }, { ok: true, status: 'failed' }]) {
    let failed = false;
    try { h.controlOutcome(r, true, true, true); } catch (e) { failed = true; }
    assert(failed, '不能把失败标成已完成');
  }
};

cases['templates-and-addresses'] = function () {
  const h = load(js('core'), ['parseTemplates', 'num', 'trim0', 'rateIssue', 'delayIssue'], { DEFAULT_TEMPLATES: [] });
  const d = load(js('devices'), ['appLimNote', 'tplDesc'], { num: h.num, rateIssue: h.rateIssue, delayIssue: h.delayIssue, S: {} });
  const items = h.parseTemplates({
    '旧版': { down_mbps: '1.001' }, '损坏': { up_mbps: null }, '非数': { down_mbps: 'NaN' },
    '意外空对象': {}
  }, [{ name: '旧版', down: 10 }, { name: '本机', loss: '1.23' }]);
  assert(items.length === 4 && items[0].down === 1.001 && items[0].up === 0 && items[3].loss === 1.23, '合并时优先后端兼容旧版，禁止空对象');
  assert(d.tplDesc(items[1]).includes('有误') && d.tplDesc(items[2]).includes('有误'), '损坏的模板不可变成解除限速');
  const note = d.appLimNote({ down_mbps: 1, ips_total: 7, ips_shared_skipped: 2, ips_limited: 5 });
  assert(note.includes('5 个候选') && note.includes('跳过 2') && !note.includes('已限速'), '候选地址不能被认为已生效');
  assert(d.appLimNote({ down_mbps: 1, ips_total: 7, ips_candidates: 3, ips_limited: 5 }).includes('3 个候选'), '优先采用新候选字段');
  assert(d.appLimNote({ down_mbps: 1, ips_total: 0, ips_unscoped: 2 }).includes('缺少设备归属'), '旧版无 MAC 的缓存不能用于限速');
  assert(!d.appLimNote({ down_mbps: 1, ips_total: 0 }).includes('自动生效'), '尚未识别服务器时不保证效果');
};

cases['offline-evidence'] = function () {
  const S = { hotspot: { active: false }, appLimits: [] };
  const h = load(js('core'), ['num', 'ago', 'trim0', 'mbpsToMBs', 'clearDeviceActivity', 'mapDevice'], {
    S, devName: (d, m) => m, isMac: () => false, isRandomMac: () => false,
    identText: () => '', devIcon: () => '', appQosOf: () => false
  });
  const tag = { textContent: '' };
  const card = {getAttribute: key => key === 'data-dev' ? 'a' : '', setAttribute() {}};
  const view = loadSafe([js('devices'), js('fx')], ['manualDeviceBlock', 'deviceBlockSources', 'offlineDeviceText', 'patchRates', 'deviceTint', 'setReading'], {
    ...h, S, $$: () => [card], $: name => name === '[data-offline-seen]' ? tag : null
  });
  const ts = Math.floor(Date.now() / 1000);
  function render(last, source, status, effective) {
    const d = h.mapDevice({mac:'a', last_seen:last, last_seen_source:source, status:status, effective:effective, online:false});
    S.devices = [d];
    view.patchRates();
    assert(tag.textContent === view.offlineDeviceText(d), '局部刷新也必须更新先前显示的时间');
    return tag.textContent;
  }
  assert(/最后出现 .*秒前/.test(render(ts-20, 'observed')), '应显示真实在线观测');
  assert(/规则记录 .*分钟前/.test(render(ts-120, 'rule')), '旧规则时间不能声称是在线时间');
  for (const t of [0, -1, true, ts + 10000, ts + 'x', ts - 0.25, [ts - 20], {ts}]) {
    assert(render(t, 'observed') === '上次在线时间未知', '无效时间不能显示刚刚在线 ' + t);
  }
  assert(render(ts-20, 'observed', 'blocked', {manual_blocked:true}) === '手动黑名单', '保留手动黑名单提示');
  assert(render(ts-20, 'observed', 'blocked', {manual_blocked:false,schedule_blocked:true}) === '时段断网', '临时断网应单列来源');
  assert(render(ts-20, 'observed', 'blocked') === '封锁来源待核对', '旧快照不能推断手动来源');
};

cases['policy-observation'] = function () {
  const S = { hotspot: { active: true }, appLimits: [] };
  const h = load(js('core'), ['num', 'trim0', 'mbpsToMBs', 'clearDeviceActivity', 'mapDevice'], {
    S, devName: (d, m) => m, isMac: () => false, isRandomMac: () => false,
    identText: () => '', devIcon: () => '', appQosOf: () => false
  });
  const c = loadSafe(js('devices'), ['policyState', 'effWhat', 'manualDeviceBlock', 'deviceBlockSources', 'effLine', 'policyBadges', 'modeSuffix', 'shapeOf', 'queueConflict'], {
    ...h, S, EFF_SRC: { quota: '配额' }, esc: String
  });
  const old = h.mapDevice({ mac: 'a', online: true, limit_enabled: false, down_mbps: 2,
    delay_enabled: false, delay_ms: 21, jitter_ms: 5, loss_pct: 0.01, delay_pending_sync: true });
  assert(!old.limitOn && !old.down && !old.hasDelay && !old.delay && old.delayPending && old.hasRule, '关闭时旧值不再回填，保留待同步标志');
  const doc = { mac: 'a', online: true, limit_target_up_mbps: 1, down_mbps: 2, delay_ms: 7,
    delay_apply_mode: 'egress_only', limit_apply_mode: 'down_only', limit_pending_sync: true };
  const d = h.mapDevice(doc);
  assert(c.modeSuffix('delay', d).includes('仅下行') && c.modeSuffix('limit', d).includes('待同步'), '降级和待同步要区分');
  S.devices = [d];
  const sig = c.shapeOf(); d.limitPending = false;
  assert(c.shapeOf() !== sig, '待同步完成必须刷新卡片');
  d.quota = { action: 'block', state: 'exceeded', triggered: true, applied: true, verified: true };
  const stable = { reason: 'quota', applied: true, verified: true, apply_state: 'verified', blocked: true,
    observation_available: true, observed: { blocked: true } };
  d.eff = stable;
  assert(c.policyState(d, true) === '规则已核验', '成功须有动作及核验');
  for (const [extra, expect] of [
    [{ apply_state: 'saved', applied: false }, '已保存'],
    [{ apply_state: 'unavailable', observation_available: false }, '无法读取'],
    [{ observed: { blocked: false } }, '未同步'],
    [{ pending_sync: true }, '待同步'],
    [{ steps: { up: 'unknown' } }, '待核验'],
    [{ steps: { up: 'failed' } }, '部分完成'],
    [{ apply_error: '不可写' }, '失败'],
    [{ sim: true }, '模拟']
  ]) {
    d.eff = { ...stable, ...extra };
    for (const t of [c.policyBadges(d), c.effLine(d)]) assert(t.includes(expect) && !t.includes('规则已核验'), '状态错误 ' + t);
  }
  d.eff = { ...stable, blocked: false, down_mbps: 1.25, blocked_pending_release: true };
  assert(c.effLine(d).includes('仍保持断网') && c.effLine(d).includes('规则读回 · 断网'), '阻断待解除必须明说');
  const saved = c.shapeOf(); d.eff.observed = { blocked: false, down_mbps: 0.125 };
  assert(saved !== c.shapeOf(), '规则观察变化需要重绘');
  assert(!c.queueConflict(d, 'sqm') && c.queueConflict(d, 'app'), '弱网期间 SQM 可暂存，应用队列互斥');
  d.hasDelay = false; d.sqm = true;
  assert(c.queueConflict(d, 'appqos') && c.queueConflict(d, 'app'), '单设备低延迟与应用队列互斥');
  d.sqm = false; S.appLimits.push({ mac: 'A', down_mbps: 1 });
  assert(c.queueConflict(d, 'sqm') && !c.queueConflict(d, 'appqos'), '同设备应用队列允许共存');
};

cases['restore-warnings'] = async function () {
  const rec = [], S = { page: 'devices' }, vault = {};
  let gets = 0, writes = 0;
  let result = { ok: true, restored_count: 3, policy_warning: '请核对原手动速度', dataplane_reloaded: false, warnings: ['部分未同步'] };
  const h = loadSafe(js('settings_panel'), ['backupWarnings', 'setVaultConfirmAndRestore', 'setVaultSyncMeta', 'setVaultRefresh'], {
    api: { post: async () => { writes++; if(result instanceof Error) throw result; return result; } },
    loadSettingsData: async () => { gets++; }, confirmSheet: async () => true, toast: (msg, tone) => rec.push([msg, tone]),
    SET_VAULT: vault, S, num: Number, esc: String, errText: e => e.message
  });
  const restore = () => h.setVaultConfirmAndRestore({ preview: { files: {}, file_count: 3, sha256: 'abcd' }, raw: '{"files":{},"file_count":3,"sha256":"abcd"}' }, '快照');
  assert(await restore() && rec[0][1] === 'warn', '配置已保存但规则未同步必须告警');
  assert(['原手动速度', '重载未确认', '部分未同步'].every(t => vault.lastWarning.includes(t)), '恢复问题在设置页持久可见');
  result = { ok: true };
  assert(!(await restore()) && rec[1][1] === 'err', '缺少实际恢复数不能宣称成功');
  result = { ok: true, restored_count: 2, dataplane_reloaded: true };
  assert(await restore() && !vault.lastWarning && rec[2][0].includes('2 项'), '按实际恢复数展示，成功后移除旧告警');
  result = Object.assign(new Error('超时'),{status:0});
  assert(!(await restore()) && /未确认.*已重新读取/.test(vault.lastWarning) && gets===4 && writes===4, '恢复回执丢失只回读配置');
  result = Object.assign(new Error('同步占用'),{status:409});
  assert(!(await restore()) && /拒绝/.test(rec.at(-1)[0]) && gets===4, '明确拒绝时不声称已经恢复');
  const actions=[], observed=[], V6={};
  let attempt, read, current = true;
  const rep = {complete:true,restored_at_ms:42};
  const r = loadSafe([js('core'),js('vector_v6')], ['HttpError','errText','v6ValidMac','v6ConfirmedIPv6Partial','v6RestoreSubtrees'], {
    api:{
      post:async (url,p)=>{actions.push(p.action);if (Object.prototype.toString.call(attempt)==='[object Error]') throw attempt; return attempt;},
      get:async ()=>{actions.push('get');if (read instanceof Error) throw read; return read;}
    }, V6_API:{nativeSubtrees:'/api/v6/native_subtrees'}, V6,
    busyWhile:(_,p)=>p, num:v=>Number(v)||0, statusReader:()=>()=>current,
    v6ApplyScreenshotPackSummary:p=>observed.push(p.native_subtrees.full_restores), v6RefreshActiveSubviewDom:()=>{},
    toast:(msg,tone)=>rec.push([msg,tone])
  });
  for (const [post,get,text,ok] of [
    [rep,rep,/已核对本次报告/,true],
    [rep,{...rep,restored_at_ms:45},/未完整核验/],
    [rep,{...rep,complete:false},/未完整核验/],
    [rep,{...rep,app_limit_pending:2},/2 项应用限速待同步/],
    [rep,{...rep,warnings:['接口有变化']},/接口有变化/],
    [new Error('断开'),rep,/未确认/],
    [rep,new Error('读取失败'),/回读失败/]
  ]) {
    actions.length=0;
    attempt=post instanceof Error ? post : {ok:true,report:post};
    read=get instanceof Error ? get : {ok:true,last_restore:get,counters:{full_restores:3}};
    assert((await r.v6RestoreSubtrees())===!!ok && text.test(rec.at(-1)[0]),'重放与实际报告核对 '+text);
    assert(!V6.restoringSubtrees && actions.join(',')==='full_restore,get','释放忙态且仅回读一次');
  }
  assert(observed.length===6 && observed.every(n=>n===3),'回读真实 counters.full_restores');

  // 同一套 HTTP 500 可能携带已核实的 IPv6 覆盖缺口，也可能是真正的写入失败。
  const mac = '02:5a:00:00:00:05', detail = '部分设备的 IPv6 地址归属冲突或超过上限，仅恢复了可确认的地址';
  const row = {mark_id:5,selected:16,conflicts:0,over_capacity:1};
  const limited = {restored_at_ms:1797225822820,complete:false,firewall_updated:true,downstream_ifaces:['wlan2'],
    devices_restored:0,ipv6_addrs_synced:16,warnings:['设备 '+mac+' IPv6 已选 16 个地址，归属冲突 0 个，超过上限 1 个',detail],
    ipv6_partial:{[mac]:row}};
  const failure = {ok:false,status:'partial',error:detail,detail,report:limited};
  const conflict = {...limited,ipv6_addrs_synced:0,warnings:['设备 '+mac+' IPv6 已选 0 个地址，归属冲突 1 个，超过上限 0 个',detail],
    ipv6_partial:{[mac]:{...row,selected:0,conflicts:1,over_capacity:0}}};
  for (const [name,body,expected,latest=body.report,code=500] of [
    ['地址超限',failure,'warn'],
    ['归属冲突',{...failure,report:conflict},'warn'],
    ['其他 HTTP 错误',failure,'err',limited,503],
    ['后端无部分状态',{...failure,status:undefined},'err'],
    ['硬失败同时带有覆盖缺口',{ok:false,error:'IFB 读回失败',report:limited},'err'],
    ['其它资源部分失败',{...failure,error:'应用未恢复',detail:'应用未恢复',report:{...limited,warnings:['应用未恢复']}},'err'],
    ['其他部分结果',{...failure,report:{...limited,ipv6_partial:undefined}},'err'],
    ['缺少逐设备证据',{...failure,report:{...limited,ipv6_partial:{}}},'err'],
    ['没有下游接口',{...failure,report:{...limited,downstream_ifaces:[]}},'err'],
    ['未完成分类器同步',{...failure,report:{...limited,ipv6_addrs_synced:15}},'err'],
    ['错误槽位',{...failure,report:{...limited,ipv6_partial:{[mac]:{...row,mark_id:0}}}},'err'],
    ['存在无效设备',{...failure,report:{...limited,ipv6_partial:{[mac]:row,bad:row}}},'err'],
    ['没有缺口',{...failure,report:{...limited,ipv6_partial:{[mac]:{...row,over_capacity:0}}}},'err'],
    ['未提交防火墙',{...failure,report:{...limited,firewall_updated:false}},'err'],
    ['无有效时间',{...failure,report:{...limited,restored_at_ms:0}},'err'],
    ['回读越代',failure,'err',{...limited,restored_at_ms:limited.restored_at_ms+1}],
    ['回读完成状态相反',failure,'err',{...limited,complete:true}],
    ['同时间但地址缺口不同',failure,'err',conflict],
    ['回读被新请求取代',failure,'err'],
    ['无回读报告',failure,'err',null],
    ['回读断开',failure,'err',new Error('断开')]
  ]) {
    current = name!=='回读被新请求取代';
    actions.length = rec.length = 0;
    attempt = r.HttpError(body.error+(body.detail?' · '+body.detail:''),code,body);
    read = latest instanceof Error ? latest : {ok:true,last_restore:JSON.parse(JSON.stringify(latest))};
    assert(await r.v6RestoreSubtrees()===false && !V6.restoringSubtrees && actions.join(',')==='full_restore,get',name+' 未成功且不重复提交');
    assert(rec.length===1 && rec[0][1]===expected,name+' 提示级别错误 '+JSON.stringify(rec));
    const msg = rec[0][0];
    assert(msg.split(detail).length<=2 && !msg.includes('重放完成'),name+' 重复原因或误报成功 '+msg);
    if (expected==='warn') assert(/部分覆盖|部分恢复/.test(msg) && msg.includes(detail) && !msg.includes('未确认'),name+' 显示已核验缺口');
    if (!body.detail) assert(msg.includes(body.error),name+' 必须保留硬失败原因');
  }
  current = true;
  for (const bad of [{...limited,complete:true}, {...rep,restored_at_ms:'42'}]) {
    attempt = {ok:true,report:bad};
    read = {ok:true,last_restore:bad};
    assert(await r.v6RestoreSubtrees()===false && !rec.at(-1)[0].includes('重放完成'),'矛盾或无效的成功回执');
  }
};

cases['shaper-capability-and-actual'] = function () {
  {
    const V6={express:{forced_macs:[]},_committed:{},mutUntil:{express:0}},S={hotspot:{active:true}};
    const fn=loadSafe(js('vector_v6'),['v6IsHotspotActive','v6RecordTier','v6ValidMac','v6ExpressSnapshot','v6ExpressConfig',
      'v6ApplyExpressData','v6ExpressReading','v6ExpressPlan','v6ExpressMatches'],{V6,S});
    const target='02:00:00:00:00:01', other='02:00:00:00:00:02';
    const base={ok:true,enabled:true,auto_detect:true,forced_macs:[],active:true,escorted_macs:[target],dataplane_mode:'full'};
    const read=(status,fields={})=>{
      fn.v6ApplyExpressData({ok:true,snapshot:{...base,dataplane_status:status,...fields}},true);
      return fn.v6ExpressReading(V6.express);
    };
    assert(read('verified').verified && read('verified').tone==='ok','仅有完整回执时展示双向核验');
    assert(!read('verified',{dataplane_mode:''}).verified,'方向未知');
    assert(!read('verified',{active:false}).verified,'策略未选择目标时无双向核验');
    assert(!read('pending_sync').verified && /待同步/.test(read('pending_sync').text),'策略 active 不代表执行成功');
    assert(!read('partial',{dataplane_mode:'down_only'}).verified,'部分成功不自动推断下行核验');
    assert(read('failed',{enabled:false}).tone==='err','关闭后清理失败仍要告警');
    assert(!read(null).verified,'旧后端不能推测执行状态');
    read('verified');
    fn.v6ApplyExpressData({...base,dataplane_status:'failed'},false,true);
    assert(fn.v6ExpressReading(V6.express).verified,'旧聚合缓存不能覆盖新明细');
    S.hotspot.active=false;
    assert(!fn.v6ExpressReading(V6.express).verified,'热点停止后不得继续宣称优先规则生效');
    S.hotspot.active=true;
    V6.express.readAt-=31000;
    assert(!fn.v6ExpressReading(V6.express).verified,'过期数据');
    fn.v6ApplyExpressData(null,true);
    assert(!V6.express.configKnown && !V6.express.escorted_macs.length,'无配置回读失效时不保留当前目标');
    const cfg=fn.v6ExpressConfig(base), current={...cfg,forced_macs:[other]};
    const op={mac:target,add:true};
    const plan=fn.v6ExpressPlan(cfg,current,op,true);
    assert(plan.body.expected_forced_macs.join()===other && plan.body.forced_macs.join()===[target,other].join(),'并发修改其他设备后只补本设备');
    assert(!fn.v6ExpressPlan(cfg,{...cfg,forced_macs:[target]},op,true),'目标已被其他人变更，不重复写入');
    assert(!fn.v6ExpressPlan(cfg,{...cfg,enabled:false},op,true),'自动开启前总开关状态已变化');
    assert(!fn.v6ExpressPlan(cfg,{...cfg,forced_macs:null},op,true),'没有完整名单时不覆盖');
    assert(!fn.v6ExpressMatches(cfg,plan.body),'保存回执不一致');
  }
  const ifaceState={multiIface:{}};
  let clock=100;
  const iface=loadSafe(js('vector_v6'),['v6ApplyMultiIfaceData','v6MultiIfaceReading'],{
    V6:ifaceState,freshNetworkSample:t=>t>0 && clock>=t && clock-t<=15,fmtClockTs:t=>'T'+t
  });
  const report={shape_targets:['ap0'],managed_downstreams:[{iface:'ap0'}],primary_downstream:'ap0',updated_at:100,
    tun0_guard:{vpn_active:true,ip_rules_known:true,loop_risk_detected:false,low16_mark_safe:true}};
  const read=(r,cache=false)=>{
    iface.v6ApplyMultiIfaceData(r,cache);
    return iface.v6MultiIfaceReading(ifaceState.multiIface);
  };
  assert(/上次探测 T100/.test(read(report,true).targets) && !ifaceState.multiIface.probed,'聚合结果只能当作历史');
  assert(read({ok:true,snapshot:report}).cls==='b-ok','本轮有证据时才给出明确的检查结果');
  assert(read({...report,tun0_guard:{...report.tun0_guard,ip_rules_known:false}}).cls==='b-warn','VPN 与下游同时活动而无法读策略时不宣称安全');
  assert(read({...report,tun0_guard:{...report.tun0_guard,loop_risk_detected:true}}).cls==='b-bad','明确的防环风险不能被默认值掩盖');
  assert(/暂无整形目标/.test(read({...report,shape_targets:[],managed_downstreams:[]}).targets) && !ifaceState.multiIface.primary_downstream,'确认无目标时清空旧接口');
  assert(!read({...report,shape_targets:null,managed_downstreams:null}).current && !ifaceState.multiIface.primary_downstream,'未知时不沿用旧整形目标');
  assert(!read(report,true).current && ifaceState.multiIface.shape_targets===null,'聚合缓存不得覆盖失败结果');
  read(report);clock+=16;
  assert(!iface.v6MultiIfaceReading(ifaceState.multiIface).current,'探测结果过期后不继续展示正常');
  assert(!read(null).current && !read({...report,updated_at:118},true).current,'读取失败后不能用缓存替代现场探测');
  const S = {};
  const h = load(js('core'), ['applyShaperObservation'], { S });
  let now = 100;
  const V6 = { express: { forced_macs: [] }, _committed: {}, mutUntil: { express: 0 } };
  S.hotspot = { active: true, iface: 'wlan1' };
  const v = load(js('vector_v6'), ['v6DataplaneTierZh'], { S, Date: { now: () => now * 1000 } });
  const view = load(js('settings'), ['shaperObservationText'], v);
  h.applyShaperObservation({ active_tier: 'tier1_ebpf_edt', shaper_backend: 'tc_shell', shaper_status: 'partial', global_down_kbps: 1001, global_up_kbps: 0 });
  let text = view.shaperObservationText(S.shaper);
  assert(text.includes('探测能力') && text.includes('tc 脚本') && text.includes('部分') && text.includes('1.001') && !text.includes('实测'), '能力与下发方式混淆 ' + text);
  assert(!text.includes('EDT') && text.includes('待核验'), '旧版未确认 EDT 不能显示就绪 ' + text);
  h.applyShaperObservation({ active_tier: 'tier3_atomic_batch', shaper_status: 'pending_sync' });
  text = view.shaperObservationText(S.shaper);
  assert(text.includes('批处理') && text.includes('待同步') && !text.includes('tc 脚本') && !text.includes('不限'), '不得保留旧执行器或虚构目标 ' + text);
  h.applyShaperObservation({ active_tier: 'tier2_native_netlink' });
  assert(view.shaperObservationText(S.shaper).includes('暂无'), '能力探测不能充当实际下发信息');
  assert(view.shaperObservationText(S.shaper).includes('此前探测'), '旧版 Netlink 能力只能注明此前探测');
  const probe = { active_tier: 'tier1_ebpf_edt', probe_stale: false, edt_ready: true, probed_at: 95, valid_until: 106, probed_iface: 'wlan1', shaper_backend: 'netlink_htb' };
  const inspect = (extra = {}) => { h.applyShaperObservation({ ...probe, ...extra }); return view.shaperObservationText(S.shaper); };
  assert(inspect().includes('EDT'), '就绪且有效的 EDT 能力仍须展示');
  for (const extra of [{ edt_ready: false }, { probe_stale: true }, { probed_at: 101 }, { valid_until: 100 }, { probed_iface: 'ap1' }]) {
    text = inspect(extra);
    assert(text.includes('待核验') && text.includes('Netlink HTB') && !text.includes('EDT'), '过期或未确认能力不能覆盖最近下发方式 ' + text);
  }
  S.hotspot.active = false;
  assert(inspect().includes('待核验'), '未开启热点不能展示旧接口能力');
  S.hotspot.active = true;
  const express = load(js('vector_v6'), ['v6RecordTier', 'v6ValidMac', 'v6ExpressSnapshot', 'v6ExpressConfig', 'v6ApplyExpressData'], { V6 });
  express.v6ApplyExpressData({ dataplane: { qdisc: 'fq' }, dataplane_tier: probe });
  const label = () => v.v6DataplaneTierZh(V6.express.tier, V6.express.tierProbe);
  assert(label().includes('EDT'), '护航页应保留完整探测证据');
  now = 106;
  assert(label().includes('待核验') && view.shaperObservationText(S.shaper).includes('待核验'), '前端保留的快照应在依据失效时同步变更');
  now = 185;
  assert(inspect({ valid_until: undefined }).includes('待核验'), '无截止时间的能力最多缓存 90 秒');
  now = 100;
  express.v6ApplyExpressData({ dataplane_tier: 'tier1_ebpf_edt' });
  assert(label().includes('待核验'), '新快照不能继承上次 EDT 确认');
  express.v6RecordTier([{ probe_stale: true }, { active_tier: 'tier2_native_netlink' }]);
  assert(label().includes('待核验') && !label().includes('Netlink'), '明确失效不能回退到历史探测');
};

cases['diagnostics-observations'] = function () {
  const S = { hotspot: { active: true }, cfg: {}, offload: {}, appLimits: [], devices: [] };
  const h = load(js('core'), ['num', 'hasActiveControlPolicy', 'offloadGuardTakenOver'], { S });
  const d = loadSafe(js('settings_panel'), [
    'dpvHasBadToken', 'dpvStr', 'dpvEsc', 'dpvNum', 'dpvInt', 'dpvBytes', 'dpvDeltaBytes',
    'dpvRateMbps', 'dpvQueueText', 'dpvObsRate', 'dpvFormatMarkHex', 'dpvFormatCheckedTime',
    'dpvVerdictMeta', 'dpvAppLabel', 'dpvExtractGuidancePaths', 'dpvDefaultData', 'dpvNormalize', 'dpvSummaryState',
    'dpvBlacklistHintHtml', 'dpvRenderDeviceItemHtml', 'dpvRenderBypassOrUnavailBoxHtml', 'dpvClsactState', 'dpvRenderSelfCheckSummaryHtml', 'dpvRenderCardHtml', 'dpvRenderSheetContentHtml', 'dpvIsLeakToggleOn'
  ], { S, ...h, DPV_APP_NAMES: {}, DPV_STATE: {}, DPV_ICONS: {}, setHasActiveControlPolicy: () => true });
  const raw = {
    ok: true, hotspot_active: true, engine: { label: '报告引擎' },
    bpf_maps: { bpf_map_readable: false, tether_limit_zeroed: true, tether_bpf_detected: false },
    offload_guard: { mode: 'on', tether_offload_disabled: true, hwnat: 'detected_no_knob' },
    devices: [{ mac: 'a', online: true, down_observed_kbps_ready: false, up_observed_kbps_ready: false,
      down_observed_kbps: 0, up_observed_kbps: 0, down_sent_bytes: 4096,
      app_classes: [{ app_id: 'foo', app_name: '应用示例', observed_kbps_ready: false,
        observed_kbps: 1099, queue: { backlog_bytes: 50, qlen: 3 }, class_present: false }] }]
  };
  const a = d.dpvNormalize(raw), b = d.dpvNormalize(a);
  for (const report of [a, b]) {
    const dev = report.devices[0], app = dev.app_classes[0];
    assert(dev.down_observed_ready === false && dev.up_observed_ready === false, '重复归一化时不能把尚未就绪变成实测');
    assert(app.observed_kbps_ready === false && app.queue && app.queue.qlen === 3, '丢失应用队列或采样状态');
    assert(app.app_label === '应用示例' && app.class_present === false, '不应丢失应用名或虚报队列');
    assert(dev.verdict !== 'hit', '历史累计字节不代表当前命中');
    assert(report.bpf_maps.bpf_map_readable === false && !report.netd_low16_known, '未知不能显示为已知');
    const item = d.dpvRenderDeviceItemHtml(dev, 'ap0');
    assert(item.includes('采样未就绪') && !item.includes('1.10 Mbps'), '未就绪时不能显示上次观测速率');
    const card = d.dpvRenderCardHtml(report, false);
    assert(!/已压制防绕过|硬件加速已受控|高通|100% 生效/.test(card) && /不可读|未确认/.test(card), 'BPF 不可读时错误承诺接管');
  }
  assert(JSON.stringify(a) === JSON.stringify(b), '重复处理同一份诊断应得到同一份语义');
  // 同时显示用户目标、服务端校准值、内核读回，三者均独立于流量采样。
  const target={...raw.devices[0],down_limit_mbps:10.001,up_limit_mbps:2.003,
    down_calibrated_kbps:7501,down_scale_percent:75,down_kernel_ceil_kbps:7498,up_kernel_ceil_kbps:2005,
    app_classes:[{...raw.devices[0].app_classes[0],down_limit_mbps:1.025,down_calibrated_kbps:512,down_scale_percent:50}]};
  const renderLimit=patch=>{
    const report=d.dpvNormalize({...raw,devices:[{...target,...patch}]});
    return d.dpvRenderDeviceItemHtml(d.dpvNormalize(report).devices[0],'ap0');
  };
  const calibrated=renderLimit({});
  assert(/限速 ↓10\.001 Mbps \/ ↑2\.003 Mbps.*校准后下行 7\.501 Mbps（75%）.*内核上限 ↓7\.498 Mbps \/ ↑2\.005 Mbps/.test(calibrated),
    '目标、校准下行与内核读回应按顺序分别显示');
  assert(calibrated.includes('限速 1.025 Mbps') && calibrated.split('校准后').length===2 && !calibrated.includes('校准后上行'),
    '只能校准设备下行，不能套用到应用队列或上行');
  const missing=renderLimit({down_kernel_ceil_kbps:0});
  assert(missing.includes('校准后下行 7.501 Mbps（75%）') && missing.includes('内核上限 ↓— / ↑2.005 Mbps'),
    '缺少内核读回不能拿校准值代替');
  assert(renderLimit({down_limit_mbps:0.128,down_calibrated_kbps:64,down_scale_percent:50}).includes('校准后下行 64 Kbps（50%）') &&
    renderLimit({down_calibrated_kbps:12001,down_scale_percent:120}).includes('校准后下行 12.001 Mbps（120%）'),'校准比例边界或小速率丢失');
  for (const patch of [{down_limit_mbps:0},{down_calibrated_kbps:undefined,down_scale_percent:undefined},
    ...[undefined,null,-1,0,1.5,Infinity,Number.MAX_SAFE_INTEGER+1,'7501'].map(down_calibrated_kbps=>({down_calibrated_kbps})),
    ...[undefined,null,49,100,121,75.5,NaN,'75'].map(down_scale_percent=>({down_scale_percent}))]){
    const body=renderLimit(patch);
    assert(!body.includes('校准后')&&body.includes('内核上限 ↓7.498 Mbps'),'缺省或无效校准值应隐藏，内核读回应保留');
  }
  const dev = raw.devices[0];
  dev.down_observed_kbps_ready = true;
  dev.app_classes[0].observed_kbps_ready = true;
  dev.app_classes[0].observed_kbps = 0;
  dev.app_classes[0].class_present = true;
  const sampled = d.dpvNormalize(raw);
  const card = d.dpvRenderCardHtml(sampled, false);
  assert(card.includes('映射不可读') && card.includes('控制受限') && !card.includes('已压制防绕过'), '计数器和 eBPF 能力须分别判读');
  const zero = sampled.devices[0];
  const item = d.dpvRenderDeviceItemHtml(zero, 'ap0');
  assert(zero.down_observed_ready && item.includes('0 Kbps') && item.includes('3 包'), '真零值及应用队列应保留');
  assert(!d.dpvRenderCardHtml({ ...raw, verdict: 'bypass' }, false).includes('高通'), '通用旁路迹象不能推断芯片厂商');
  for (const reason_code of ['tether_bpf_bypass', 'hw_offload_bypass', 'qcom_tether_bpf_bypass']) {
    const old = reason_code.startsWith('qcom') ? '高通平台' : '';
    const report = d.dpvNormalize({ ...raw, devices: [{ ...dev, reason_code, verdict: 'bypass', reason: old, status_label: old, fix: old }],
      summary: { overall_status: 'fail', reason_code, headline: old, advice: old } });
    const body = d.dpvRenderCardHtml(report, false) + d.dpvRenderDeviceItemHtml(report.devices[0], 'ap0');
    assert(report.is_bypass && body.includes('疑似') && !/高通|100%/.test(body), '旁路只作风险提示 ' + reason_code);
  }
  for (const ready of [false, true, null]) {
    const report = d.dpvNormalize({ ...raw, bpf_maps: {
      bpf_map_readable: ready !== true, tether_bpf_detected: true, tether_limit_readable: ready, tether_limit_zeroed: true
    } });
    const body = d.dpvRenderCardHtml(report, false);
    assert(body.includes('已观察到清零') === (ready === true), '两种映射独立核验，未读取的值不能证明清零');
    if (ready === false) assert(body.includes('tether_limit 不可读') && !body.includes('未清零'), '读取失败并非未清零');
  }
  for (const [check, attached, reason, label] of [
    [true, true, 'ok', '双向挂载已核验'], [true, false, 'not_attached', '未挂载'],
    [true, false, 'egress_degraded', '出口分流降级'], [true, false, 'binding_mismatch', '映射绑定不符'],
    [true, false, 'map_missing', '缺少分流映射'], [false, false, 'iface_changed', '接口已切换'],
    [false, false, 'map_unreadable', '映射不可读'], [false, false, 'binding_unavailable', '映射绑定待核验'],
    [false, false, 'check_unavailable', '挂载待核验'], [false, true, 'ok', '挂载待核验'],
    [true, true, 'unknown', '挂载待核验'], [undefined, true, undefined, '挂载待核验']
  ]) {
    const report = d.dpvNormalize({ ...raw, bpf_maps: {
      bpf_map_readable: true, mac_mark_entries: 7, clsact_attached: attached,
      clsact_check_available: check, clsact_reason: reason
    } });
    const verified = check === true && attached && reason === 'ok';
    for (const html of [d.dpvRenderCardHtml(report, false), d.dpvRenderSelfCheckSummaryHtml(report), d.dpvRenderSheetContentHtml(report, false)]) {
      assert(html.includes(label) && html.includes('双向挂载已核验') === verified, '同一核验状态应展示相同证据 ' + label);
      assert(html.includes('未挂载') === (reason === 'not_attached'), '不可读、旧接口或单侧挂载不能显示未挂载 ' + reason);
    }
  }
  const policyHint = d.dpvRenderSheetContentHtml({ ...raw, ipv6_quic_controlled: true }, false);
  assert(policyHint.includes('IPv6 QUIC 策略') && !/已闭环管控|BPF mac_mark 0 项/.test(policyHint), '策略不代表实际效果，映射不可读时不能以零代替');
  for (const summary of [{ hitting_count: 2 }, { hitting_count: 1, rule_ready_count: 1 }]) {
    const report = d.dpvNormalize({ ...raw, summary, devices: [
      { mac: 'a', verdict: 'hit', blacklisted: true, reason_code: 'blacklist_rules_ready', evidence: 'rule_ready' },
      { mac: 'b', verdict: 'hit', down_delta_bytes: 1 }
    ] });
    const body = d.dpvRenderCardHtml(report, false);
    assert(report.summary.hitting_count === 1 && report.summary.rule_ready_count === 1 && body.includes('队列命中 1 台 · 规则就绪 1 台'), '新旧 API 均应区分规则就绪与队列实际命中');
  }
  for (const reason_code of ['uplink_pending', 'sqm_down_only', 'netem_down_only', 'tc_up_read_failed', 'police_counter_unavailable']) {
    const report = d.dpvNormalize({ ...raw, reason_code, devices: [{
      ...dev, reason_code, verdict: 'unavailable', down_observed_kbps: 1200, up_observed_kbps_ready: true, up_observed_kbps: 9000
    }] });
    const device = d.dpvNormalize(report).devices[0];
    assert(device.down_observed_ready && !device.up_observed_ready, '保留明确可读的下行，不虚报上行 ' + reason_code);
    const sheet = d.dpvRenderSheetContentHtml(report, false);
    assert(sheet.includes('1.200 Mbps') && !sheet.includes('9.000 Mbps') && sheet.includes('上行状态待核验'), '弹窗也须保留单向样本 ' + reason_code);
    const body = d.dpvRenderDeviceItemHtml(device, 'ap0');
    assert(body.includes('1.200 Mbps') && !body.includes('9.000 Mbps') && d.dpvSummaryState(report).text === '上行待核验', '方向核验状态 ' + reason_code);
  }
  for (const reason_code of ['baseline', 'pending_sync', 'tc_read_failed']) {
    const verdict = reason_code === 'tc_read_failed' ? 'unavailable' : 'idle';
    const report = d.dpvNormalize({ ...raw, devices: [{ ...dev, reason_code, verdict, down_observed_kbps: 55000 }] });
    assert(JSON.stringify(report) === JSON.stringify(d.dpvNormalize(report)), '归一化应保持稳定 ' + reason_code);
    const body = d.dpvRenderDeviceItemHtml(report.devices[0], 'ap0');
    const hint = d.dpvSummaryState(report);
    assert(!/55(?:\.00)? Mbps|0 Kbps/.test(body), '无有效增量不能展示实测速率 ' + reason_code);
    if (reason_code === 'baseline') assert(hint.text === '首次采样' && body.includes('等待第二次采样'), '建立基线须等待后续计数');
    else assert(body.includes('队列统计不可用') && hint.text === (verdict === 'idle' ? '待同步' : '暂不可读'), '待同步与不可读应区分');
  }
};

cases['offload-and-lan'] = function () {
  const S = { hotspot: { active: true }, cfg: { clsact_bpf_mode: 'on' }, offload: {}, appLimits: [], devices: [] };
  const guard = load(js('core'), ['num', 'offloadGuardTakenOver', 'applyOffloadStatus', 'offloadPresentation', 'hasActiveControlPolicy', 'offloadRisk'], { S });
  for (const og of [{ clsact: 'installed' }, { clsact_attached: true }, { tether_offload_disabled: true },
    { tether_limit_zeroed: true }, { fallback_active: true, hwnat: 'already_disabled' }, { fallback_active: true, clsact: 'degraded' }, { fallback_active: true, hwnat: 'detected_no_knob' }]) {
    assert(!guard.offloadGuardTakenOver(og), '证据不足或降级不能显示全面接管 ' + JSON.stringify(og));
  }
  const c = loadSafe(js('settings'), ['clsactSummary'], { S });
  assert(!c.clsactSummary({ check_available: false, clsact: false }).repair, '未读到不能提示修复缺失队列');
  assert(c.clsactSummary({ check_available: true, clsact: false }).repair, '明确缺少队列可修复');
  assert(c.clsactSummary({ check_available: true }).label.includes('未上报'), '未报告的巡检情况不能认定为异常');
  assert(guard.offloadGuardTakenOver({ slowpath: 'ok' }) && guard.offloadGuardTakenOver({ fallback_active: true }), '真实接管信息不应丢失');
  guard.applyOffloadStatus({ active: true, detail: 'CAPABLE', hint: '缺少采样', offload_guard: { sample_available: false } });
  assert(!S.offload.active && guard.offloadPresentation().hint === '缺少采样', '能力并非活跃，保留提示');
  guard.applyOffloadStatus({ active: false, detail: 'IDLE', hwnat: 'detected_no_knob', offload_guard: {} });
  assert(guard.offloadPresentation().warning && !guard.offloadPresentation().taken, '未控制硬件路径需提示核验');
  guard.applyOffloadStatus({ active: true, detail: 'ACTIVE', sample_available: false, offload_guard: { fallback_active: true, stale: true } });
  assert(!S.offload.active && !guard.offloadPresentation().taken, '过期 guard 和未取得计数样本不能证明接管或活跃');
  const healthState = { hotspot: { active: true, iface: 'ap1' } };
  const health = loadSafe(js('settings'), ['statsHealthHtml', 'statsSampleReading'], {
    S: healthState, val: String, uiSvg: () => '', esc: String, sFold: (_id, _icon, _title, _sub, body) => body
  });
  for (const [fields, expected] of [
    [{ hotspot_iface: 'ap1', offload_guard_known: true, offload_guard_active: true }, '已介入，效果待核验'],
    [{ hotspot_iface: 'ap2', offload_guard_known: true, offload_guard_active: true }, '状态不可用'],
    [{ offload_guard_known: null, offload_guard_active: true }, '状态不可用'],
    [{ offload_guard_known: true, offload_guard_active: false }, '未介入'],
    [{ offload_guard_known: false, offload_guard_active: true }, '状态不可用'],
    [{ hotspot_up: false, offload_guard_active: true }, '热点未开启 · 待命'],
    [{ offload_guard_active: true }, '已介入，效果待核验'],
    [{ offload_guard_active: false, offload_guard_mode: 'auto' }, '未介入 · 自动'],
    [{}, '状态不可用']
  ]) {
    healthState.sh = fields;
    const row = health.statsHealthHtml().match(/<dt>分流兜底<\/dt><dd>([^<]*)<\/dd>/);
    assert(row && row[1].includes(expected) && !/生效/.test(row[1]), '分流介入与效果应分开显示 ' + JSON.stringify(fields));
  }
  const stat = loadSafe(js('stats'), ['dpiL3ProbeRow', 'stRow'], { ...guard, S, esc: String });
  const text = stat.dpiL3ProbeRow({}, false);
  assert(!/接管中|满速|零损耗/.test(text), '配置和有策略不能证明已接管');
  const d = loadSafe(js('settings'), ['lanSelfConsistencyHtml', 'evalAcc', 'evalCoverage'], { ...guard, pct100: n => 100 * n });
  const lan = obj => d.lanSelfConsistencyHtml({ lan_self_consistency: obj });
  for (const lc of [{}, { checked_ips: 0, paired_dual_stack: 0, cm_conflict_rate: 0, he_v4v6_parity: 1 }]) {
    assert(!/%|未绕过|正常/.test(lan(lc)), '无样本不能展示 100% 一致或 0% 冲突');
  }
  const sampled = lan({ checked_ips: 2, paired_dual_stack: 1, cm_conflict_rate: 0, he_v4v6_parity: 1 });
  assert(sampled.includes('0.0%') && sampled.includes('100.0%'), '真实样本应保留上下边界');
  assert(d.evalCoverage({ samples: 0, coverage: 1 }) === '—' && d.evalCoverage({ samples: 2, coverage: 0 }) === '0%', '覆盖率仅使用有效样本');
  assert(d.evalAcc({ judged: 0, accuracy: 1 }) === '—' && d.evalAcc({}) === '—' && d.evalAcc({ judged: 1, accuracy: 0 }) === '0%', '准确率仅使用可判定样本');
};

cases['stats-health-sample'] = async function () {
  const S = { hotspot: { active: true } }, replies = [];
  const request = () => new Promise((resolve, reject) => replies.push({resolve, reject}));
  const view = loadSafe(js('settings'), ['loadStatsHealth', 'statsHealthHtml', 'statsSampleReading'], {
    S, api: { get: request, getSafe: () => request().catch(() => null) }, shReadSeq: 0,
    SH_LV: { error: 'fail', warn: 'warn', info: 'info' },
    sItem: (_ic,t,s,v) => [t,s,v].join(' '), sFold: (_k,_ic,_t,s,body,badge) => [s,body,badge].join(' '),
    num: n => Number(n) || 0, uiSvg: () => '', val: String, esc: String
  });
  const sample = { issues: [], stats_sample_status: 'ok', last_stats_sample_age: 0, clock_sane: true };
  const first = view.loadStatsHealth(), next = view.loadStatsHealth();
  replies[1].resolve(sample); await next;
  replies[0].resolve({ ...sample, last_stats_sample_age: 12 }); await first;
  assert(S.sh.last_stats_sample_age === 0, '旧设置请求不能覆盖新的有效零秒样本');
  const old = view.loadStatsHealth(), failed = view.loadStatsHealth();
  replies[3].reject({status:503}); await failed;
  replies[2].resolve(sample); await old;
  const failure = plain(view.statsHealthHtml());
  assert(/暂不可用|读取失败/.test(failure) && !/不支持|秒前|正常/.test(failure), '服务重启不能误报不支持或旧结果');
  for (const status of [404,405,403,0]) {
    const pending = view.loadStatsHealth(); replies.at(-1).reject({status}); await pending;
    assert(/不支持/.test(plain(view.statsHealthHtml())) === (status === 404 || status === 405), '区分接口缺少和暂时故障 ' + status);
  }
  const bad = view.loadStatsHealth(); replies.at(-1).resolve({ok:true}); await bad;
  assert(!/正常|不支持/.test(plain(view.statsHealthHtml())), '不完整响应不是正常或后端过旧');
  const restored = view.loadStatsHealth(); replies.at(-1).resolve(sample); await restored;
  assert(/设备流量采样 0 秒前 系统时钟 可信/.test(plain(view.statsHealthHtml())), '真实零秒可以正常显示');
  S.sh = { ...sample, issues: [{level:'warn', id:'ct_events_off', text_cn:'连接事件未订阅'},
    {level:'error', id:'clock_insane', text_cn:'时钟不可信'}] };
  const alerted = view.statsHealthHtml();
  assert(/data-shid="ct_events_off"/.test(alerted) && /data-shid="clock_insane"/.test(alerted) &&
    /1 项错误/.test(alerted), '设置脚本拆分后出现警告或错误仍应可完整渲染');
  for (const [status, reason, age, expect, timed] of [
    ['stale','stale',1800,/30 分钟前.*过期/,true], ['partial','invalid_tail',35,/35 秒前.*不完整/,true],
    ['pending','missing',null,/等待采样/], ['busy','locked',null,/正忙/], ['busy','changed',null,/变更/],
    ['invalid','invalid_rows',null,/无效/], ['invalid','too_large',null,/过大/],
    ['unavailable','read_error',0,/不可用/], ['clock_untrusted','future_ts',null,/未来/],
    ['clock_untrusted','clock_insane',null,/时钟不可信/], ['ok','ok','0',/未知/],
    [undefined,undefined,5,/旧版.*5 秒前/,true]
  ]) {
    S.sh = { ...sample, stats_sample_status:status, stats_sample_reason:reason, last_stats_sample_age:age, clock_sane:undefined };
    const html = view.statsHealthHtml(), row = html.match(/<dt>设备流量采样<\/dt><dd>([^<]*)<\/dd>/);
    assert(row && expect.test(row[1]) && (timed || !/秒前|分钟前/.test(row[1])), '采样状态与年龄 ' + status + '/' + reason);
    assert(!/各统计口径正常/.test(html) && /系统时钟 未知/.test(plain(html)), '缺少时钟证据不应显示可信或全部正常');
  }
};

cases['eval-clear-feedback'] = async function () {
  const S = { evalDays: 7 }, pending = [], notices = [], reads = [];
  let approve = false;
  const ui = loadSafe(js('settings'), ['clearEvalSamples', 'evalClearResult'], {
    S, evalReqSeq: 6, confirmSheet: () => Promise.resolve(approve),
    api: { action: action => new Promise((resolve,reject) => pending.push({action,resolve,reject})) },
    busyWhile: (_btn,p) => p, errText: e => e.message, toast: (text,kind) => notices.push([text,kind]),
    loadEval: (days,refresh) => { reads.push([days,refresh]); return Promise.resolve(); }
  });
  await ui.clearEvalSamples({});
  assert(!pending.length && !reads.length && !S.evalClearing, '取消不应清理或发起读写');
  approve = true;
  const verified = { data:'verified',run:'verified',cache:'verified' };
  for (const [result, error, want] of [
    [{status:'partial', detail:'已移除部分文件', steps:{...verified,run:'failed'}},true,/部分.*已移除/],
    [{status:'failed', detail:'正在读取样本'},true,/未完成.*正在读取样本/],
    [null,true,/未确认.*断线/],
    [{ok:true},false,/未核验/],
    [{ok:true,status:'verified',steps:{...verified,data:'partial'}},false,/未核验/],
    [{ok:true,status:'verified',steps:verified},false,/已清理本批样本/]
  ]) {
    const count = pending.length;
    const clear = ui.clearEvalSamples({});
    await ui.clearEvalSamples({});
    assert(pending.length===count+1 && pending[count].action==='dpi_eval_clear', '重复点击只能提交一次清理');
    if (error) pending[count].reject({body:result,message:'断线'});
    else pending[count].resolve(result);
    await clear;
    const [message,kind] = notices[count];
    assert(want.test(message) && !S.evalClearing, '按清理回执反馈并释放忙状态 ' + message);
    assert(kind ? S.evalClearNotice===message : !S.evalClearNotice, '只有完整回执可以清除上一次异常提示');
    assert(reads.length===count+1 && reads[count][0]===7 && reads[count][1]===true, '清理后强制重读当前时间窗一次');
  }
};

cases['eval-history'] = async function () {
  const S = { evalDays: 1 }, body = { setAttribute() {} }, sum = {}, replies = [];
  const ui = loadSafe(js('settings'), ['loadEval', 'paintEval', 'evalSumTxt', 'evalFootHtml',
    'evalReadError', 'evalHistoryState', 'evalHistoryReason', 'evalForegroundHtml',
    'evalAcc', 'evalCoverage', 'lanSelfConsistencyHtml'], {
    S, api: { get: (_p, args) => new Promise((resolve, reject) => replies.push({ args, resolve, reject })) },
    evalReqSeq: 0, errText: e => e.message, num: n => Number(n) || 0, esc: String, ago: () => '刚刚', pct100: n => 100 * n,
    $: id => id === '#eval-sum' ? sum : body, seg: () => '', placeSegs: () => {}, EVAL_M: []
  });
  const output = () => [sum.textContent, plain(body.innerHTML)].join(' ');
  const fg = { switches_24h: 3, source: 'usage', last_pkg: 'test.app', last_ts: 123 };
  const sample = { samples: 4, apps: 2, methods: { combined: { samples: 4, coverage: .5, judged: 1, accuracy: 0 } } };
  const paint = values => {
    S.eval = { enabled: true, ok: true, ...values };
    ui.paintEval();
    return output();
  };
  const flow = { samples: 1, classes: 0, model_acc: 0, manual_acc: 0, manual_samples: 0, note: '训练不足' };
  const partialFlow = paint({ ...sample, flow_cls: flow });
  assert(/训练不足/.test(partialFlow) && !/智能模型 0%|固定规则 0%/.test(partialFlow), '只有考题没有训练结果时不伪造零分');
  const noManual = paint({ ...sample, flow_cls: { ...flow, samples: 60, classes: 2 } });
  assert(/智能模型 0%/.test(noManual) && /固定规则 —/.test(noManual), '保留真实零分，缺少可比样本不报固定规则零分');
  const measuredFlow = paint({ ...sample, flow_cls: { ...flow, samples: 60, classes: 2, manual_samples: 20, model_acc: 0.75 } });
  assert(/智能模型 75%/.test(measuredFlow) && /固定规则 0%/.test(measuredFlow), '模型和固定规则按各自有效样本展示');
  let text = paint({ ...sample, history_status: 'unavailable', history_reason: 'read_failed', fg_truth: { ...fg, history_status: 'available' } });
  assert(/样本.*不可用/.test(sum.textContent) && /读取失败/.test(text) && /切换 3 次/.test(text) && /test\.app/.test(text) &&
    !/准确率|覆盖率|条样本|暂无评估/.test(text) && /data-act="eval-refresh"/.test(body.innerHTML), '标签失效要隐藏统计并单独保留可用前台样本和刷新');
  text = paint({ history_status: 'empty', fg_truth: { ...fg, history_status: 'partial', history_reason: 'invalid_record' } });
  assert(/暂无评估样本/.test(text) && /前台.*不完整/.test(text) && /已读.*3 次/.test(text) && /test\.app/.test(text), '评估窗口空时仍展示已读前台数据');
  text = paint({ ...sample, history_status: 'partial', history_reason: 'changed', capped: true,
    fg_truth: { ...fg, history_status: 'unavailable', history_reason: 'too_large' } });
  assert(/部分/.test(sum.textContent) && /仅基于已读样本/.test(text) && /50%/.test(text) && /准确 0%/.test(text) && /单日上限/.test(text) &&
    /前台.*不可用/.test(text) && !/test\.app|切换 3 次|暂时还没有/.test(text), '部分统计保留实测零，前台异常不能复用旧读数');
  text = paint({ ...sample, history_status: 'available', fg_truth: { ...fg, history_status: 'empty' } });
  assert(/暂无.*切换/.test(text) && !/系统限制|test\.app/.test(text), '空窗口不能推断系统限制');
  text = paint({ ...sample, fg_truth: fg });
  assert(/4 条样本.*50%.*0%/.test(text) && /切换 3 次/.test(text) && !/不完整|不可用/.test(text), '兼容旧版成功响应');
  assert(/未开启/.test(paint({enabled:false})) && /data-act="eval-enable"/.test(body.innerHTML), '保留开启入口');
  const first = ui.loadEval(7), last = ui.loadEval(1, true);
  replies[1].reject(Error('连接中断')); await last;
  replies[0].resolve({ enabled: true, ...sample }); await first;
  assert(/不可用/.test(sum.textContent) && /连接中断/.test(output()) && /data-act="eval-refresh"/.test(body.innerHTML) &&
    !/未开启|条样本/.test(output()), '断线及迟到旧请求均不能伪造关闭状态或旧统计');
  const restored = ui.loadEval(1, true);
  replies[2].resolve({ enabled:true, history_status:'available', ...sample }); await restored;
  assert(replies[2].args.refresh === 1 && /4 条样本/.test(output()) && !/不可用|连接中断/.test(output()), '刷新后恢复到新统计');
};

cases['diagnostics-concurrent-read'] = async function () {
  const state = {loading:false,seq:0,lastData:null,leakEnabled:false};
  const calls = [];
  const c = loadSafe(js('settings_panel'), ['dpvFetchVerifyStrict','dpvLoadSilent','dpvReadFailure'], {
    DPV_STATE:state, DPV_API_PATH:'/api/dataplane_verify',
    api:{get:(url,params)=>new Promise((resolve,reject)=>calls.push({url,params,resolve,reject}))},
    dpvRefreshRenderedViews:()=>{},dpvNormalize:(value)=>({...value,sampled_ok:true}),errText:e=>e.message
  });
  const a=c.dpvLoadSilent(), b=c.dpvLoadSilent();
  const sheet=c.dpvFetchVerifyStrict(false,true);
  assert(calls.length===1 && calls[0].url==='/api/dataplane_verify' && !calls[0].params,
    '进入设置后立即展开核验，不能同时向服务端请求三个相同诊断');
  calls[0].resolve({ok:true,id:1});
  assert((await sheet).id===1,'详情应等到同一次核验的响应');
  await Promise.all([a,b]);
  assert(state.lastData.id===1,'回读完成后使用最新结果');
  const next=c.dpvFetchVerifyStrict(false,true);
  assert(calls.length===2,'已完成的样本不能复用为下一次核验');
  const different=c.dpvFetchVerifyStrict(true,true);
  assert(calls.length===2,'不同选项等待正在执行的读取结束');
  calls[1].reject(new Error('读取中断'));
  try { await next; throw Error('不应吞掉读取错误'); } catch (e) { assert(e.message==='读取中断','读取应返回实际错误'); }
  assert(calls.length===3 && calls[2].params.goroutineleak==='1','前次失败后按新选项再读');
  calls[2].resolve({ok:true,id:3});
  assert((await different).id===3,'不同选项不能收到旧数据');
  const retry=c.dpvFetchVerifyStrict(true,true);
  assert(calls.length===4,'失败或成功后都应释放占用');
  calls[3].resolve({ok:true,id:4});
  assert((await retry).id===4,'重复核验仍读取新数据');
};

cases['diagnostics-stale'] = async function () {
  const state = { loading: false, seq: 0, lastData: null };
  const responses = [];
  const c = loadSafe(js('settings_panel'), ['dpvSummaryState', 'dpvLoadSilent', 'dpvReadFailure'], {
    DPV_STATE: state, dpvFetchVerifyStrict: () => new Promise((resolve, reject) => responses.push({ resolve, reject })),
    dpvRefreshRenderedViews: () => {}, errText: e => e.message,
    dpvNormalize: r => ({ ...r, sampled_ok: true, is_unavailable: !r.available })
  });
  const a = c.dpvLoadSilent(), b = c.dpvLoadSilent();
  responses[1].reject(new Error('读取失败')); await b;
  responses[0].resolve({ sampled_ok: true, id: '旧结果' }); await a;
  assert(state.lastData.is_unavailable && c.dpvSummaryState(state.lastData).text === '暂不可读', '过期成功不得覆盖新一轮失败');
  state.loading = true;
  await c.dpvLoadSilent();
  assert(responses.length === 2, '手工检查进行中不应再发起后台核验');
  assert(c.dpvSummaryState({ sampled_ok: true, restore_issue: { detail: '部分失败' } }).cls === 'b-warn', '仅获取新报告不证明重下发已完成');
};

cases['app-history-state'] = function () {
  const limit={app_id:'test',name:'示例应用',minutes:1,usage_available:false,used_sec:73,used_min:1,exhausted:true,enforced:true};
  const d={mac:'aa',atl:[limit],cblocks:[],appControlsPending:true};
  const data={ok:true,history_status:'unavailable',history_reason:'aliases_unavailable',apps:[],total_active_sec:0,app_time_limits:[limit]};
  const S={devices:[d],appTime:{aa:{r:data}},dpiDays:1,dpiUnk:{},appUsage:{},dpiHist:{}};
  const els={}, plain=s=>s.replace(/<[^>]*>/g,'');
  const env={S,num:x=>Number(x)||0,esc:String,fmtDur:n=>n+'秒',bytes:n=>n+'B',clamp:(v,l,h)=>Math.min(h,Math.max(l,v)),
    dFold:(_k,_v,_t,label,body)=>label+' '+body,fgNowHtml:()=>'',atNeed:()=>{},sum:(arr,get)=>arr.reduce((s,x)=>s+get(x),0),
    $:s=>s.startsWith('#')?s:null,morph:(key,html)=>{els[key]=plain(html);},activeHistColors:()=>Array(8).fill('blue'),appNmH:(_id,n)=>n,TUNNEL_ID:'tunnel'};
  const stats=loadSafe([js('devices'),js('observations'),js('stats'),js('fx')],['setReading','appClockWarning','appHistoryReading','appUsageBars','dpiHistoryReading','timeTicks','miniHourChart','paintDpiHist','paintUnkTraffic'],env);
  env.appHistoryReading=stats.appHistoryReading;
  const dev=loadSafe(js('devices'),['appUsageKnown','appUsageLabel','appClockWarning','appTimeInner','appTimeFold','policyBadges','appControlsMissing','appControlsWaiting','shapeOf'],env);
  const html=()=>dev.appTimeFold(d)+dev.policyBadges(d);
  const known=s=>/73秒|已用完|时长用完|class="pbar|今天共 0秒/.test(s);
  const unavailable=html();
  assert(!known(unavailable),'不可核验的时长仍显示已用或已耗尽');
  assert(/时长待核实/.test(unavailable)&&/设备归属不可用/.test(unavailable)&&/防火墙待同步/.test(unavailable)&&/data-atl="test"/.test(unavailable),'账本不可读时仍须可改旧配置');
  const gap={...limit,used_sec:0,exhausted:false,enforced:false};
  const real=loadSafe(js('devices'),['fmtDur','appUsageKnown','appUsageLabel','appClockWarning','appTimeInner','appTimeSheet','appControlsMissing','appControlsWaiting'],
    {...env,$:()=>({}),sheet:h=>{els.sheet=plain(h);}});
  const interrupted=()=>{
    real.appTimeSheet(d,gap.app_id,gap.name);
    return [real.appTimeInner(d),els.sheet];
  };
  d.atl=[gap];data.app_time_limits=[gap];data.history_reason='writer_failed';
  assert(interrupted().every(s=>/时长待核实/.test(s)&&!/(^|[^0-9])0 分|已用完|class="pbar/.test(s)),'首次写入失败，不能声称零用量');
  Object.assign(data,{history_status:'partial',total_active_sec:10});
  Object.assign(gap,{usage_lower_bound:true,used_sec:10});
  assert(interrupted().every(s=>/至少 10 秒/.test(s)&&!/已用完|class="pbar/.test(s)),'保留已核实下界，不能按完整用量画进度');
  assert(/时长待核实/.test(html())&&!/时长用完/.test(html()),'下界未达限不能声称用完');
  Object.assign(gap,{used_sec:60,exhausted:true,enforced:true});
  assert(interrupted().every(s=>/至少 1 分/.test(s)&&/已用完/.test(s)&&!/class="pbar/.test(s))&&/时长用完/.test(html()),'已核实下界达限应保留用完状态');
  S.appTime.aa.day='previous';
  assert(interrupted().every(s=>!/至少|已用完/.test(s)),'跨日不得继续使用下界');
  delete S.appTime.aa.day;
  data.app_time_limits=[{...limit}];
  assert(interrupted().every(s=>!/至少|已用完/.test(s)),'详情失去证据时不能沿用列表下界');
  d.atl=[limit];data.total_active_sec=0;
  const shape=dev.shapeOf();
  data.history_status='available';data.history_reason='';
  data.app_time_limits=[{...limit,usage_available:true}];
  assert(!known(html()),'设备列表时长不可用时不能以缓存覆盖');
  limit.usage_available=true;
  assert(/73秒.*已用完/.test(html())&&shape!==dev.shapeOf(),'证据恢复后应重绘已确认用量');
  limit.enforced=false;
  assert(/已用完.*重新计时.*拦截待核验/.test(html())&&!/时长待核实|未实际拦截/.test(html()),'时长已确认和拦截未核验应分别展示');
  const okShape=dev.shapeOf(), layout=dev.shapeOf(true); limit.used_sec++;
  assert(dev.shapeOf()!==okShape,'仅秒数变化也应刷新');
  assert(dev.shapeOf(true)===layout,'仅秒数变化不应重排设备列表');
  for (const key of ['exhausted','enforced','usage_available']) {
    limit[key]=!limit[key];
    assert(dev.shapeOf(true)!==layout,'应用限时状态改变必须刷新策略 '+key);
    limit[key]=!limit[key];
  }
  data.app_time_limits[0].usage_available=false;
  assert(/时长待核实/.test(html())&&!known(html()),'详情读取失败不能沿用旧耗尽标记');
  Object.assign(limit,{used_sec:0,exhausted:false});data.app_time_limits=[limit];data.history_status='empty';
  assert(/0秒 \/ 60秒/.test(html())&&!/今天共 0秒|已用完/.test(html()),'新一天从零开始计时，空历史不能声称汇总为零');
  Object.assign(data,{history_status:'partial',history_reason:'invalid_day',total_active_sec:45,apps:[{id:'x',active_sec:45}]});
  assert(/部分记录/.test(html())&&/45秒/.test(html())&&!/今天共/.test(html()),'部分样本保留已读时长');
  S.appTime.aa.day='previous';
  assert(!/45秒/.test(html())&&/时长待核实/.test(html()),'跨日后不可沿用昨日时长和耗尽状态');
  S.appTime.aa.day=new Date().toDateString();
  delete limit.usage_available;delete data.history_status;delete data.history_reason;
  assert(/今天共 45秒/.test(html())&&/0秒 \/ 60秒/.test(html()),'旧后端兼容');
  const row={ok:true,readable:false,history_status:'unavailable',history_reason:'aliases_unavailable',
    by_app:[{id:'id',name:'示例应用',up:7,down:8}],total_up:7,total_down:8,total_unknown_bytes:40,items:[]};
  S.dpiHist[1]={d:{history_status:'empty'}};S.appUsage[1]={d:row};S.dpiUnk[1]={d:row};
  const both=()=>{stats.paintDpiHist(); stats.paintUnkTraffic(); return [els['#dpi-hist'],els['#dpi-unk2']];};
  assert(both().every(x=>/设备归属不可用/.test(x)&&!/合计|40B|15B|暂无未识别/.test(x)),'异常历史不展示旧总量或正常空态');
  assert(/设备归属不可用/.test(stats.dpiHistoryReading(row).note),'DPI 历史提示别名不可用');
  row.history_status='empty';row.history_reason='no_samples';
  assert(both().every(x=>/暂无/.test(x)&&!/40B|15B|0B/.test(x)),'无记录');
  row.history_status='partial';row.history_reason='read_failed';
  const part=both();
  assert(part.every(x=>/部分记录/.test(x))&&/15B/.test(part[0])&&/40B/.test(part[1])&&!/100%/.test(part[0]),'历史部分可用应保留已知数值，不能按完整比例展示');
  row.history_reason='unknown_destinations_incomplete';
  const omitted=both()[1];
  assert(/部分记录.*去向.*模拟流量.*省略/.test(omitted)&&/40B/.test(omitted)&&!/包含模拟预览/.test(omitted),
    '旧记录中无法排除模拟流量的去向须说明省略原因，保留真实总量');
  row.history_status='available';row.history_reason='';
  assert(/当前.*连接表/.test(both()[0])&&/15B/.test(both()[0]),'连接表暂不可读不应丢失已存历史');
  // 拿同一批有样本的四天对比零值、缺失与损坏，检查流量和时长两个实际渲染入口。
  const coverage={total_days:5,covered_days:4,missing_dates:['20260703'],zero_dates:[],error_dates:[]};
  data.coverage=row.coverage=coverage;
  data.history_status='available';
  const views=()=>[both()[0],html()];
  assert(views().every(v=>/样本覆盖 4\/5 天.*无样本 1 天/.test(v)&&!/部分记录/.test(v)),'缺一天须披露覆盖，不能断言当天损坏');
  Object.assign(coverage,{covered_days:5,zero_dates:coverage.missing_dates,missing_dates:[]});
  assert(views().every(v=>/样本覆盖 5\/5 天.*零值 1 天/.test(v)),'显式零值应计入覆盖');
  data.history_status=row.history_status='partial';
  Object.assign(coverage,{covered_days:4,error_dates:coverage.zero_dates,zero_dates:[]});
  assert(views().every(v=>/部分记录.*样本覆盖 4\/5 天.*读取异常 1 天/.test(v)),'读取失败不能归为无样本');
  data.history_reason=row.history_reason='writer_failed';
  const saved=new Date(2026,6,3,10,15,30);
  data.history_last_commit=row.history_last_commit={'20260703':saved.getTime()/1000};
  assert(views().every(v=>/部分记录.*写入失败/.test(v)&&v.includes(saved.toLocaleString())&&/写入异常 1 天/.test(v)&&!/读取异常/.test(v)), '应用流量和时长应显示写入失败及上次保存时间');
  data.history_last_commit=row.history_last_commit={'20260703':0};
  assert(views().every(v=>/写入失败/.test(v)&&!/1970/.test(v)), '没有成功提交的日表不能显示 1970 年');
  data.history_reason=row.history_reason='read_failed';
  assert(views().every(v=>/历史读取失败/.test(v)), '不得掩盖真实的历史读取错误');
  delete data.history_last_commit; delete row.history_last_commit;
  delete row.coverage; delete data.coverage;
  data.history_reason='events_lost';
  data.event_loss=[{reason:'invalid_event',time_mac:'aa:bb:cc:00:00:01'},{reason:'invalid_event',time_mac:'*'}];
  assert(/时长.*可能少计/.test(html())&&!/流量和时长|丢失连接事件/.test(html()), '仅活跃时长有缺口，不能误报字节或连接事件丢失');
  data.event_loss.push({reason:'queue_full'});
  assert(/丢失连接事件.*流量和时长可能少计/.test(html()), '混合缺口不能抹去采集事件丢失');
  delete data.event_loss;
  assert(/丢失连接事件.*流量和时长可能少计/.test(html()), '旧事件缺口仍显示原有提示');
  delete row.history_status; row.readable=true;
  assert(/15B.*100%/.test(both()[0]),'旧版统计页兼容');
};

cases['dpi-sample-health'] = function () {
  cases['app-history-state']();
  const S = { dpiSpark: { packets: [], dns_events: [], tls_events: [], kernel_drops: [] } };
  const h = load(js('core'), ['dpiClockAnchor', 'dpiServerNow', 'dpiObservation', 'ingestDpiState'], { S });
  const status = (capture_status, extra = {}) => ({
    available: true, capture_status, capture_available: capture_status === 'active',
    state: { mode: 'ok', generated_at: 101, stats_sampled_at: 100, stats: { packets: 9, dns_events: 1 },
      capture_status: 'active', capture_available: true, ...extra }
  });
  const active = status('active');
  h.ingestDpiState(active);
  h.ingestDpiState(active);
  assert(h.dpiObservation().active && S.dpiSpark.packets.length === 1, '同一采样时间不可重复加入趋势');
  for (const code of ['blind', 'stale', 'unknown', 'disabled', 'idle']) {
    h.ingestDpiState(status(code));
    const obs = h.dpiObservation();
    assert(obs.status === code && !obs.active && !obs.hasStats, 'HTTP 顶层状态优先于旧快照 ' + code);
  }
  h.ingestDpiState(status('waiting', { stats: { packets: 0 } }));
  assert(!h.dpiObservation().active && h.dpiObservation().hasStats && S.dpiSpark.packets[0] === 0, '等待阶段真实采样的零包数应保留');
  h.ingestDpiState(status('waiting', { stats_sampled_at: 0, stats: { packets: 0 } }));
  assert(!h.dpiObservation().hasStats, '未采样的零包数不能当作真实计数');
  h.ingestDpiState(status('active', { stats_sampled_at: 1 }));
  assert(!h.dpiObservation().active && !h.dpiObservation().hasStats, '过期采样不能展示为实时');
  h.ingestDpiState({ available: true, state: { mode: 'ok', stats: { packets: 38 } } });
  assert(!h.dpiObservation().active && !h.dpiObservation().hasStats, '旧版只有历史计数不能证明当前采集可用');
  h.ingestDpiState(status('active'));
  S.dpiReadAt -= 46000;
  assert(h.dpiObservation().status === 'stale', '离开页面期间缓存也要过期');
  h.ingestDpiState(status('active'), '超时');
  assert(!h.dpiObservation().active && !h.dpiObservation().hasStats && !S.self, '读失败不能沿用旧实时状态');
  const cached = status('active', { capture_checked_at: 130, last_capture_event_at: 85 });
  h.ingestDpiState(cached);
  assert(h.dpiObservation().active, '服务端核验时事件尚在第 45 秒');
  S.dpiReadAt -= 1100;
  assert(h.dpiObservation().status === 'waiting' && h.dpiObservation().hasStats, '事件先于包计数到期，当前采样仍有效');
  h.ingestDpiState(cached);
  assert(h.dpiObservation().status === 'waiting', '缓存命中不能续期相同的事件');
  h.ingestDpiState(status('active', { capture_checked_at: 146, last_capture_event_at: 100 }));
  assert(h.dpiObservation().status === 'stale', '读到已过期的采样，不能从读取时重新计时');
  h.ingestDpiState(status('active', { capture_checked_at: 100, last_capture_event_at: 106 }));
  assert(!h.dpiObservation().active, '将来的事件不能当成现在');
  h.ingestDpiState(status('active', { last_capture_event_at: 50 }));
  assert(!h.dpiObservation().active, '旧服务端有事件时间时也要核验');
  const legacy = status('active', { generated_at: 211, stats_sampled_at: 210 });
  h.ingestDpiState(legacy); S.dpiReadAt -= 47000; h.ingestDpiState(legacy);
  assert(h.dpiObservation().status === 'stale', '复读同一旧版本快照不能将过期样本改为实时');
  for (let i = 1; i < 90; i++) {
    h.ingestDpiState(status('active', { generated_at: i + 100, stats_sampled_at: i + 100, stats: { packets: i } }));
  }
  assert(S.dpiSpark.packets.length === 30 && !S.dpiSpark.tls_events.length, '趋势窗口和缺失计数器');
  h.ingestDpiState(status('active', { generated_at: 190, stats_sampled_at: 190, stats: { packets: 1 } }));
  assert(S.dpiSpark.packets.length === 1, '同接口重绑计数器回退时重置趋势');

  const data={history_status:'available',sample_count:1,total_rx:0,total_tx:0,by_hour:[],by_app:[]};
  const b=loadSafe([js('observations'),js('stats')],['dpiHistoryReading','dpiRebindFeedback'],{errText:e=>e.message});
  const history=(code,extra)=>b.dpiHistoryReading({...data,history_status:code,...extra});
  assert(/合计 0 B/.test(history('available').note),'有效零字节样本要如实显示');
  assert(/暂无可用/.test(history('empty').note),'无样本');
  assert(/仅汇总已读取.*记录异常/.test(history('partial',{history_reason:'invalid_row'}).note),'损坏行部分统计');
  assert(/仅汇总已读取.*截断/.test(history('partial',{history_reason:'truncated'}).note),'截断部分统计');
  for(const reason of ['writer_failed','read_failed']) {
    const reported=history('unavailable',{history_reason:reason,total_rx:128});
    assert(reported.warn && /不可用/.test(reported.note) && !reported.total,'历史采集不可用时不展示流量合计');
  }
  assert(!history('available',{sample_count:0}).total && !/0 B/.test(history(undefined).note),'无样本和旧接口的零值不能冒充有效样本');
  assert(history('available',{by_hour:[null],total_rx:1}).warn,'缺失明细不得显示完整统计');
  assert(history('available',{total_tx:-1}).warn && !history('available',{total_rx:null}).total,'无效字节数不可展示');
  const ack=(status,steps,ok=true)=>b.dpiRebindFeedback({ok,status,steps});
  assert(ack('verified',{binding:'verified'}).tone==='ok' && /新采样/.test(ack('verified',{binding:'verified'}).text),'核验的是绑定，不是新流量');
  assert(ack('verified',{}).tone==='warn' && ack(undefined,{}).tone==='warn','旧版缺少绑定回执不能宣称已恢复');
  assert(/待同步/.test(ack('pending_sync',{binding:'pending'},false).text),'待热点');
  assert(/已保存/.test(ack('partial',{config:'verified',binding:'failed'},false).text),'仅配置已保存');
  assert(ack('failed',{binding:'failed'},false).tone==='err','绑定失败告警');
  assert(/不支持/.test(ack('unsupported',{binding:'unsupported'},false).text),'旧采集器不能重绑');
  assert(b.dpiRebindFeedback(null,{status:409,message:'忙'}).skip,'占用时不发请求');
  assert(b.dpiRebindFeedback(null,{status:0,message:'断连'}).tone==='warn','断线不等于重绑失败');
};

cases['dpi-probe-recovery'] = async function () {
  const S={page:'devices',dpiDays:1,procHealthOk:false,hotspot:{active:true,iface:'ap1'}};
  const reads=[], diag={lastData:null}, status={label:'状态未知'}, noop=()=>{};
  let now=1700000000100;
  const api={writeGen:0,writeInFlight:0,getSafe:path=>new Promise((resolve,reject)=>{
    assert(path==='/api/dpi_probe','不应额外请求其他探测'); reads.push({resolve,reject});
  })};
  const h=loadSafe(js('stats'),['loadDpi','loadDpiProbe','currentDpiProbe','dpiProbeKey','dpiL2ProbeRow','dpiL3ProbeRow','stRow'],{
    S,api,KSU:false,Date:{now:()=>now},dpiProbeRead:null,loadDpiState:()=>true,
    loadAppUsage:noop,loadDpiUnk:noop,loadDpiHist:noop,loadDisc:noop,loadSelfStudio:noop,paintAppsDot:noop,
    esc:s=>String(s||''),DPV_STATE:diag,offloadPresentation:()=>status
  });
  const probe={af_packet_available:true,conntrack_readable:true,offload_hint:true,
    offload_sample_available:true,offload_sample_ttl_ms:1000,offload_sample_iface:'ap1'};
  const good={available:true,probe}, start=()=>h.loadDpi(true,true);
  const read=async data=>{const job=start();reads.at(-1).resolve(data);assert(await job,'辅助探测不应改写 DPI 状态读取结果');};
  const l2=()=>h.dpiL2ProbeRow(h.currentDpiProbe()), l3=()=>h.dpiL3ProbeRow(h.currentDpiProbe(),false);
  const hinted=()=>/采样曾发现/.test(l3());
  await h.loadDpi(false);
  assert(!reads.length,'轻量轮询不得新增能力探测');
  const old=h.loadDpi(true), joined=h.loadDpi(true), fresh=start();
  assert(reads.length===2,'同一周期复用探测，手动刷新允许替换旧请求');
  reads[1].resolve(null);await fresh;
  reads[0].resolve(good);await Promise.all([old,joined]);
  assert(!S.probe && /未上报/.test(l2()),'后发失败不能被旧成功覆盖');
  for(const data of [null,{...good,available:false},{...good,ok:false},{...good,available:'true'},
      {probe},{available:true,probe:[]},{available:true,probe:{}},{available:true,probe:{conntrack_readable:'false'}},
      {available:true,probe:{...probe,af_packet_available:0}},{available:true,probe:{...probe,timestamp:-1}}]){
    await read(data);
    assert(!S.probe && /未上报/.test(l2()) && !hinted(),'不可用或格式异常的探测不得生效');
  }
  const prior=start();api.writeGen+=2;
  const active=h.loadDpi(true);reads.at(-1).resolve(good);await active;
  reads.at(-2).reject(Error('之前的请求超时'));await prior;
  assert(/启动时可读/.test(l2()) && hinted(),'前一代的失败不能覆盖当前启动快照和新样本');
  const before=start();api.writeGen+=2;reads.at(-1).resolve(good);await before;
  assert(!S.probe,'没有后续读取时也不能接受写入前的旧成功');
  const busy=start();api.writeInFlight=1;reads.at(-1).resolve(good);await busy;api.writeInFlight=0;
  assert(!S.probe,'写入过程中不能发布');
  await read({available:true,probe:{conntrack_readable:false}});
  assert(/启动时不可读/.test(l2()) && !hinted(),'启动时不可读与未报告分开');
  await read({available:true,probe:{af_packet_available:true}});
  assert(/未上报/.test(l2()),'旧端没有上报连接表状态');
  for(const patch of [{offload_sample_available:false},{offload_sample_available:undefined},{offload_sample_available:1},
      {offload_hint:'true'},{offload_sample_iface:'ap2'},{offload_sample_iface:undefined},
      ...[undefined,0,-1,1.5,'1000',90001].map(offload_sample_ttl_ms=>({offload_sample_ttl_ms}))]){
    await read({...good,probe:{...probe,...patch}});
    assert(!hinted(),'缺少有效的当前接口与采样凭据 '+JSON.stringify(patch));
  }
  const delayed=start(); now+=1000;reads.at(-1).resolve(good);await delayed;
  assert(!hinted(),'回包前有效期已耗尽');
  await read(good);now+=999;
  assert(hinted() && /启动时可读/.test(l2()),'仍有效的旁路提醒');
  now+=1;assert(!hinted() && /启动时可读/.test(l2()),'采样过期不影响已标明来源的启动快照');
  await read(good);now-=1;assert(!hinted(),'时钟回拨不能恢复过期判断');now+=1;
  diag.lastData={sampled_ok:true,iface:'ap1',checked_at:Math.floor(now/1000),verdict:'ok',is_bypass:false};
  assert(!hinted(),'同一时刻或更新的明确核验优先');
  diag.lastData.checked_at-=10;
  assert(!hinted(),'手动核验晚于旧样本时优先，不可用请求时间代替采样时间');
  diag.lastData.is_bypass=true;
  assert(/上次核验提示/.test(l3()),'保留同设备近期独立核验的异常结果');
  diag.lastData.checked_at-=91;
  assert(hinted()&&!/上次核验提示/.test(l3()),'过期核验不得冒充当前结果');
  diag.lastData.iface='ap2';diag.lastData.checked_at+=91;
  assert(hinted(),'其他热点核验不能覆盖当前提示');
  S.offload={guard:{iface:'ap1',offload_state:'IDLE',sample_available:true,last_check:Math.floor(now/1000)-5}};
  assert(!hinted(),'同接口更新的静默采样优先');
  S.offload.guard.stale=true;assert(hinted(),'过期静默采样不能抹去有效提示');
  S.hotspot.active=false;
  assert(!hinted()&&!S.probe,'热点关闭后撤下上一轮探测');
  S.hotspot.active=true;assert(!hinted(),'同名热点重新开启不得恢复旧样本');
  const flap=start();S.hotspot.active=false;h.currentDpiProbe();S.hotspot.active=true;
  reads.at(-1).resolve(good);await flap;
  assert(!S.probe,'期间已经观察到停用，同名热点重新启用不能复用停用前的在途读取');
  const crossing=start();S.hotspot.iface='ap2';reads.at(-1).resolve(good);await crossing;
  assert(!S.probe,'切换接口后不接纳旧结果');
  await read(good);assert(!hinted(),'接口不匹配时不启用动态提示');
  const failed=start();reads.at(-1).reject(Error('探测失败'));await failed;
  assert(!S.probe,'失败时清除旧数据');
};

cases['dpi-read-coalescing'] = async function () {
  const S = { dpiSpark: {} }, reqs = [];
  const api = { writeGen: 0, get: () => new Promise((resolve, reject) => reqs.push({resolve, reject})) };
  const h = load(js('core'), ['dpiClockAnchor', 'dpiServerNow', 'dpiObservation', 'ingestDpiState', 'loadDpiState'], { S, api, errText: e => e.message, dpiRead: null });
  const a = h.loadDpiState(), b = h.loadDpiState();
  assert(reqs.length === 1, '应用页和分析页同时读取应合并请求');
  api.writeGen++;
  const newer = h.loadDpiState();
  reqs[1].resolve({ available: true, state: { capture_status: 'disabled' } });
  await newer;
  reqs[0].resolve({ available: true, state: { capture_status: 'idle' } });
  await Promise.all([a, b]);
  assert(h.dpiObservation().status === 'disabled', '旧请求不可覆盖新状态');
  const fail = h.loadDpiState(); reqs[2].reject(new Error('状态读取超时')); await fail;
  assert(h.dpiObservation().reason.includes('超时') && !h.dpiObservation().active, '错误状态可见');
  const restored = h.loadDpiState(); reqs[3].resolve({ available: true, state: { capture_status: 'idle' } }); await restored;
  assert(h.dpiObservation().status === 'idle' && !S.dpiErr, '失败后可重新采集');

  S.dpiHist={}; S.appUsage={}; S.dpiUnk={};
  const bHist=loadSafe([js('observations'),js('stats')],['loadUsageWindow','loadDpiHist','loadAppUsage','loadDpiUnk'],{S,api,usageWindowReads:{},errText:e=>e.message});
  for (const [method,layer] of [['loadDpiHist','dpiHist'],['loadAppUsage','appUsage'],['loadDpiUnk','dpiUnk']]) {
    reqs.length=0;
    const old=bHist[method](1,true), joined=bHist[method](1), next=bHist[method](1,true);
    assert(reqs.length===2,'普通读取可合并，显式刷新必须重新读取 '+method);
    reqs[1].reject(Error('新请求失败'));await next;
    reqs[0].resolve({old:true});await Promise.all([old,joined]);
    assert(S[layer][1].err==='新请求失败' && !S[layer][1].d,'历史流量旧请求不能覆盖新失败 '+method);
    const before=bHist[method](1), other=bHist[method](7);
    reqs[2].resolve({ok:true,one:true}); reqs[3].resolve({ok:true,seven:true}); await Promise.all([before,other]);
    assert(S[layer][1].d.one && S[layer][7].d.seven,'历史窗口隔离 '+method);
    const inflight=bHist[method](1,true);
    api.writeGen++;
    reqs[4].resolve({old:true}); await inflight;
    assert(!S[layer][1].d && /状态已变化/.test(S[layer][1].err),'写入前的响应不能覆盖新代次 '+method);
  }
  reqs.length=0;
  const failedRead=bHist.loadDpiHist(1,true);
  reqs[0].resolve({history_status:'unavailable',history_reason:'writer_failed'}); await failedRead;
  S.dpiHist[1].at-=16000;
  const retried=bHist.loadDpiHist(1);
  assert(reqs.length===2,'短暂失效不可缓存五分钟');
  reqs[1].resolve({history_status:'available',sample_count:1});await retried;
  S.dpiHist[1].at-=16000;
  const cached=await bHist.loadDpiHist(1);
  assert(reqs.length===2 && cached.sample_count===1,'有效历史缓存不应增加轮询开销');
};

cases['studio-sampler-status'] = function () {
  const S = { studio: null, self: null };
  let usable = false;
  const h = loadSafe([js('core'),js('observations'),js('apps')], ['dpiClockAnchor', 'dpiServerNow', 'studioExpired', 'studioCurMode', 'studioStatus', 'selfAttribution', 'appRows'], { S, appName: a => a.pkg || 'uid', num: x => Number(x) || 0, dpiObservation: () => ({ usable }) });
  assert(h.studioStatus().cls === 'warn' && h.studioCurMode() === '', '尚未读取配置不可展示为开启或已关闭');
  S.studio = { capture: { mode: 'smart_screen', enabled: true, capturing_now: true } };
  assert(h.studioStatus().cls !== 'ok', '允许采集不代表实际正在采集');
  S.self = { enabled: true, apps_by_uid: { app: { active_conns: 1 } } };
  assert(!h.appRows().length && h.studioStatus().cls !== 'ok', '历史快照不能作为实时归因');
  usable = true;
  assert(h.studioStatus().cls === 'ok', '策略与采集端一致后显示已开启');
  S.self.attribution_status = 'unavailable';
  assert(!h.appRows().length, '采集接口可用但无法读取 UID 时不可使用旧应用列表');
  const now = Math.floor(Date.now() / 1000);
  S.dpi = {state:{capture_checked_at:now}};
  Object.assign(S.self, { attribution_status: 'partial', attribution_sources: 2, attribution_expected: 4,
    package_map_available: false, last_attrib_tick: now, observed_at: now });
  S.self.apps_by_uid.app.pkg = 'old.app';
  assert(h.selfAttribution().note.includes('2/4') && h.selfAttribution().note.includes('无包名') &&
    h.appRows()[0].name === 'uid' && S.self.apps_by_uid.app.pkg === 'old.app', '部分可见只显示 UID，不能污染缓存');
  Object.assign(S.self, { attribution_status: 'active', package_map_available: true, attribution_sources: 4 });
  assert(h.selfAttribution().complete && h.appRows()[0].name === 'old.app', '归属恢复重新显示应用');
  S.self.last_attrib_tick = now - 10;
  assert(h.selfAttribution().complete, '第十秒内仍然可读');
  S.dpi.state.capture_checked_at = now + 1;
  assert(!h.appRows().length && h.selfAttribution().status === 'stale', '快照生成时间不能覆盖服务端核验时间');
  S.dpi.state.capture_checked_at = now;
  S.self.last_attrib_tick = now - 11;
  assert(!h.appRows().length && h.selfAttribution().status === 'stale', '过期应用归属不得展示为实时');
  S.studio.capture.capturing_now = false;
  S.studio.capture.screen_known = false;
  assert(h.studioStatus().v === '暂停采集', '无法确认屏幕状态不能当成已熄屏');
  S.studio.capture = { mode: 'smart_screen', capture_requested: true, capture_state_known: false, capturing_now: false };
  assert(h.studioStatus().cls === 'warn', '未收到采集端确认不可显示已暂停');
  S.studio.capture.capture_state_known = true;
  assert(h.studioStatus().cls === 'warn', '已请求但接口未打开时需警告');
  S.studio.capture.capturing_now = true; usable = false;
  assert(h.studioStatus().v.includes('接口已打开') && h.studioStatus().cls === 'ok', '采集端已打开句柄不代表有可解析事件');
  S.studio.capture.sync_error = 'write';
  assert(h.studioStatus().cls === 'warn', '运行标记调和失败不可显示正常');
  S.studio.capture = { mode: 'off', enabled: false };
  assert(h.studioStatus().v === '已关闭', '已明确关闭');
};

cases['app-limits-snapshot'] = async function () {
  const S = { appLimits: [{ mac: 'a' }] };
  let reply = null;
  const api = { writeGen: 0, getSafe: () => Promise.resolve(reply) };
  const h = load(js('core'), ['statusReader', 'loadAppLimits'], { S, api, statusReadSeq: 0 });
  await h.loadAppLimits();
  assert(S.appLimitsStale && S.appLimits.length === 1, '读取失败不可抹掉原有限速');
  reply = { items: [] };
  await h.loadAppLimits();
  assert(!S.appLimitsStale && S.appLimits.length === 0, '可信空快照可以清空');
};

cases['panel-device-reads'] = async function () {
  const mac = '02:00:00:00:00:aa';
  const S = { booted: true, connected: true, page: 'devices', refreshMode: 'balanced',
    devices: [], devLoaded: true, hotspot: {}, spark: [], sparkTx: [], cfg: {}, vectorSyncState: 'unsupported' };
  const requests = [], messages = [];
  let limitsReads = 0, limitsOK = true;
  let sig = 'a'.repeat(40), iface = 'ap0', limit = 5, legacy = false, rowsOnly = false, broken = false;
  const api = { writeGen: 0, writeInFlight: 0, get: async (path, query) => {
    requests.push([path, query]);
    const summary = { devices_sig: sig, hotspot_active: true, hotspot_iface: iface, rx_bps: 100, tx_bps: 0, online: 1 };
    const list = { ...summary, devices_available: true, rules_available: !broken, app_controls_available: false,
      devices: [{ mac, online: true, down_mbps: limit, status: 'allowed' }] };
    if (rowsOnly && path === '/api/live') delete list.app_controls_available;
    return path === '/api/devices' || (!legacy && query && (query.devices || query.devices_if_changed && query.devices_if_changed !== sig))
      ? list : summary;
  } };
  api.getSafe = async path => {
    assert(path === '/api/app_limits', '仅额外读取应用限速表');
    limitsReads++;
    return limitsOK ? { items: [] } : null;
  };
  const noop = function () {};
  const h = loadSafe([js('core'), js('devices'), js('main')], [
    'statusReader', 'clearDeviceActivity', 'resetConnectionReads', 'hotspotChanged', 'deviceSnapshotError', 'num', 'isMac',
    'applyDevices', 'loadDevices', 'applyLive', 'loadLive', 'loadLiveAndDevices', 'loadAppLimits', 'readDeviceBlocks', 'globalRefresh', 'pollOnce'
  ], { S, api, statusReadSeq: 0, deviceRead: null, cleanVer: x => x || '', mapDevice: d => ({ ...d, name: '手机' }),
    renderDevList: noop, resetCleanDevInputs: noop, paintHero: noop, drawSpark: noop, paintFresh: noop,
    toast: msg => messages.push(msg), document: { hidden: false }, shapeOf: () => 'row', tickN: 0, pollBusy: false,
    patchRates: noop, schedulePoll: noop, reportsReady: false, loadConnCounts: noop });
  const tick = async () => {
    h.tickN = 0;
    h.pollOnce(); await new Promise(resolve => setImmediate(resolve));
    assert(!h.pollBusy, '轮询未完成');
  };
  const once = () => {
    const read = requests.shift();
    assert(!requests.length && read && read[0] === '/api/live', '本次刷新应仅请求一次实时接口');
    return read[1] || {};
  };
  assert(await h.globalRefresh('已刷新'), '手动刷新失败');
  assert(limitsReads === 1 && !S.appLimitsStale, '刷新应单独同步应用限速表一次');
  assert(once().devices === 1 && S.devices[0].down_mbps === 5, '手动刷新应同步设备和摘要');
  await tick();
  assert(once().devices_if_changed === sig, '无需整表时保留按签名查询');
  limit = 11; sig = 'b'.repeat(40); iface = 'ap1';
  await tick();
  once();
  assert(S.devices[0].down_mbps === 11 && S.hotspot.iface === 'ap1' && !S.devicesStale, '切网时采纳同一帧的设备与规则');
  S.devRefreshPending = 0; S.fullDevicesAt = Date.now() - 30000; limit = 13;
  await tick();
  assert(once().devices === 1 && S.devices[0].down_mbps === 13, '同签名也必须按期读完整规则');
  let confirmed;
  await h.globalRefresh(null, null, result => { confirmed = result; return { text: '核对' }; });
  assert(once().devices === 1 && confirmed.rows[mac].status === 'allowed', '批量操作只可使用实际采纳的完整回读');
  legacy = true; sig = 'c'.repeat(40); limit = 17;
  await tick();
  assert(requests.length === 2 && requests[1][0] === '/api/devices' && S.devices[0].down_mbps === 17,
    '旧接口忽略按签名查询时补读完整列表');
  requests.length = 0; legacy = false; rowsOnly = true;
  await h.globalRefresh('已刷新');
  assert(requests.length === 2 && requests[1][0] === '/api/devices' && S.devices[0].appControlsUnknown,
    '只附带设备行的旧后端须补读名单级的管控状态');
  requests.length = 0; broken = true; rowsOnly = false;
  assert(!(await h.globalRefresh('已刷新')) && S.rulesStale && messages.at(-1).includes('失败'), '规则不可用时不得宣称已刷新');
  once();
  broken = false;
  limitsOK = false;
  assert(!(await h.globalRefresh('已刷新')) && S.appLimitsStale && messages.at(-1).includes('失败'), '应用限速列表不可用时不能报告刷新成功');
  once();
  limitsOK = true;
  const stale = h.globalRefresh(null, null, result => { confirmed = result; return { text: '核对' }; });
  api.writeGen++;
  await stale;
  assert(once().devices === 1 && !confirmed, '跨写入代次的回执不得用于核对批量操作');
};

cases['snapshot-read-order'] = async function () {
  const S = { devices: [], devLoaded: false, hotspot: {}, spark: [], sparkTx: [], cfg: {} };
  const requests = [];
  const api = { writeGen: 0, writeInFlight: 0, get: path => new Promise((resolve, reject) => requests.push({ path, resolve, reject })) };
  const h = loadSafe(js('core'), [
    'statusReader', 'clearDeviceActivity', 'resetConnectionReads', 'hotspotChanged', 'deviceSnapshotError', 'num', 'isMac', 'applyDevices', 'loadDevices', 'applyLive', 'loadLive', 'loadLiveAndDevices',
    'patchVectorDevicesInPlace', 'computeVecDevSig', 'noteCoreSnap', 'configSnapshotValid', 'readSettingsSnapshot', 'loadConfig', 'applyVectorSyncPayload', 'loadVectorSync'
  ], {
    S, api, statusReadSeq: 0, deviceRead: null, V6_SYNC_PATH: '/api/vector_sync',
    cleanVer: x => x || '', mapDevice: d => ({ ...d, name: '终端', down: d.down_mbps || 0, blocked: d.status === 'blocked' })
  });
  const mac = '0a:00:00:00:00:01';
  const device = { mac, ip: '10.0.0.8', online: true, down_mbps: 2, status: 'blocked' };
  const full = { devices: [device], rules_available: true, devices_available: true, hotspot_active: true, devices_sig: '1' };
  const live = { hotspot_active: true, online: 1, rx_bps: 100, tx_bps: 0, devices: [{ mac, ip: device.ip, online: true }] };
  h.applyDevices({ devices_available: false, devices: [] });
  assert(!S.devLoaded && S.devicesStale, '首次快照缺失不能当成无设备');
  h.applyDevices(full);
  const known = S.devices[0], at = S.fullDevicesAt;
  assert(S.devLoaded && !S.devicesStale && known.down === 2 && known.blocked, '完整快照应清除过期提示');
  h.applyDevices({ devices: [{ mac }], rules_available: false });
  assert(S.rulesStale && S.devices[0] === known && known.down === 2 && S.fullDevicesAt === at, '规则缺失保留最后一次完整结果');
  assert(!h.patchVectorDevicesInPlace(live.devices), '简版列表不能宣布完整规则已恢复');
  h.applyDevices(full);
  assert(h.patchVectorDevicesInPlace(live.devices) && S.devices[0].blocked, '简版列表省略 status 不能解除缓存中的封锁');
  h.applyVectorSyncPayload({ live: { ...live, devices_available: false, devices: [] } });
  assert(S.devicesStale && S.devices[0].online && S.devices[0].blocked, '简版设备不可读不能把历史在线改成离线');
  const first = h.loadDevices(), same = h.loadDevices();
  assert(requests.length === 1, '合并同一代次的全量请求');
  api.writeGen++;
  const after = h.loadDevices();
  requests[1].resolve({ ...full, devices: [{ ...device, down_mbps: 5 }] });
  await after;
  requests[0].resolve(full);
  await Promise.all([first, same]);
  assert(S.devices[0].down === 5 && !S.devicesStale, '迟到的写前读取不得覆盖最新设备');
  const old = h.loadLiveAndDevices(), newer = h.loadDevices();
  requests[3].resolve({ ...full, devices: [{ ...device, down_mbps: 7 }] });
  await newer;
  requests[2].resolve({ ...live, ...full });
  await old;
  assert(S.devices[0].down === 7 && S.live.rx_bps === 100, '同一代次按汇总与设备分别比较响应次序');
  const syncOld = h.loadVectorSync(), syncNew = h.loadVectorSync();
  requests[5].resolve({ live });
  await syncNew;
  requests[4].reject({ status: 404 });
  const stale = await syncOld;
  assert(stale.stale && S.vectorSyncState === 'supported' && !S.coreSyncErr, '旧的聚合请求失败不能污染新版后端能力');
  const bad = h.loadVectorSync();
  requests[6].resolve({});
  await bad.then(() => fail('空聚合响应不可作为在线证明'), () => {});
  assert(S.coreSyncErr && S.vectorSyncState === 'supported', '畸形响应应触发普通接口降级');
  const failure = h.loadDevices();
  requests[7].reject(new Error('超时'));
  await failure.then(() => fail('设备读取错误不得吞掉'), () => {});
  assert(S.devicesStale && S.rulesStale && S.devices[0].down === 7, '请求失败后保留完整记录');
  const restored = h.loadDevices();
  requests[8].resolve({ ...full, devices: [] });
  await restored;
  assert(!S.devicesStale && !S.rulesStale && !S.devRetryAt && S.devices.length === 0, '可读的空列表应清除缓存');
  h.applyLive({ ...live, hotspot_iface: 'ap0' });
  assert(S.spark.length && S.sparkTx.length, '零上行仍是有效采样');
  h.applyDevices({ ...full, hotspot_iface: 'ap1', devices: [] });
  assert(!S.spark.length && !S.sparkTx.length, '完整列表先发现切换时清空旧接口速率');
  h.applyLive({ ...live, hotspot_iface: 'ap1' });
  assert(S.spark.length === 1 && S.sparkTx.length === 1, '新接口从首个采样开始');

  const recent = { live, seq: 5, healthy: true, generated_at: 91 };
  h.applyVectorSyncPayload(recent);
  S.coreSnap.observedAt -= 120000;
  const seen = S.lastOk;
  const expired = h.loadVectorSync();
  requests[9].resolve({ ...recent, live: { ...live, rx_bps: 999 } });
  await expired.then(() => fail('重复收到过期快照应回退到实时接口'), () => {});
  assert(S.lastOk === seen && S.live.rx_bps === 100, '过期聚合数据不得覆盖实时读数');

  // 旧后端只给汇总。列表在途时先收到汇总，回退应复用该列表，且严格读取可确认它。
  const summary = { hotspot_active: true, online: 1, rx_bps: 200, tx_bps: 0 };
  const next = { ...full, devices: [{ ...device, down_mbps: 9 }] };
  const offset = requests.length;
  const confirm = h.loadDevices(api.writeGen, true), fallback = h.loadLiveAndDevices();
  requests[offset + 1].resolve(summary);
  await Promise.resolve();
  assert(S.live.rx_bps === 200 && requests.length === offset + 2, '汇总先返回时应合并已有列表请求');
  requests[offset].resolve(next);
  const [accepted] = await Promise.all([confirm, fallback]);
  assert(accepted === next && S.devices[0].down === 9 && S.devices[0].online, '汇总缺少设备数组不能抢占在途列表的序号');

  // 有明确失败或可信空列表时，迟到的读取必须仍然作废。
  for (const payload of [{ rules_available: false }, { devices_available: false }, { devices: [] }]) {
    const slot = requests.length;
    const before = h.loadDevices(api.writeGen, true), compound = h.loadLiveAndDevices();
    requests[slot + 1].resolve({ ...summary, ...payload });
    await compound;
    requests[slot].resolve(full);
    assert(await before === null, '明确失败或空快照后不能再将旧列表用作清理确认');
    assert(payload.devices ? !S.devices.length : S.devices[0].down === 9 && (S.devicesStale || S.rulesStale),
      '迟到的旧列表不能覆盖不可读或空快照');
  }
  const base = requests.length;
  const lateSummary = h.loadLiveAndDevices(), current = h.loadDevices();
  requests[base + 1].resolve(full);
  await current;
  requests[base].resolve(summary);
  await lateSummary;
  assert(requests.length === base + 2 && S.devices[0].down === 2, '新列表已生效，旧汇总不应再发起回退查询');

  const oldRate = h.loadLive(), currentInterface = h.loadDevices();
  requests.at(-1).resolve({ ...full, hotspot_iface: 'ap2' });
  await currentInterface;
  requests.at(-2).resolve({ ...live, hotspot_iface: 'ap1', rx_bps: 6666 });
  await oldRate;
  assert(S.hotspot.iface === 'ap2' && !S.spark.length && S.live.rx_bps !== 6666, '迟到的汇总不能复活旧网卡');
  h.applyLive({ ...live, hotspot_iface: 'ap2' });

  // 晚到的实时读与后发但仍命中旧缓存的聚合读都不能取代完整配置。
  const prior = h.loadLive(), read = h.loadConfig();
  const cfg = { remote_enabled:false, hotspot_autostart:false, whitelist_mode:false, global_shaper_enabled:false,
    autorate:{ enabled:true, down_max_mbps:6, up_max_mbps:2, updated_at:12 } };
  requests.at(-1).resolve(cfg);
  await read;
  const saved = JSON.stringify(cfg);
  const staleRate = { enabled:true, down_max_mbps:320, up_max_mbps:80, cur_down_mbps:180, state:'active' };
  requests.at(-2).resolve({ ...summary, autorate:staleRate });
  await prior;
  assert(JSON.stringify(S.cfg) === saved, '迟到的实时读不能改写自适应配置');
  let seq = recent.seq;
  for (const autorate of [
    staleRate, undefined, { enabled:false }, [], { enabled:true, up_max_mbps:80 },
    { ...cfg.autorate, updated_at:11, cur_down_mbps:5 },
    { ...cfg.autorate, updated_at:undefined, cur_down_mbps:5 },
    { ...cfg.autorate, up_max_mbps:undefined, cur_down_mbps:5 },
    { ...cfg.autorate, up_max_mbps:80, cur_down_mbps:5 }
  ]) {
    h.applyVectorSyncPayload({ healthy:true, seq:++seq, live:{ ...summary, autorate } }, h.statusReader());
    assert(JSON.stringify(S.cfg) === saved, '缺少配置的聚合读不能改写开关和上下限');
    assert(!S.autorate || !S.autorate.cur_down_mbps, '不能把旧策略的目标显示成当前目标');
  }
  const currentRate = { ...cfg.autorate, state:'active', cur_down_mbps:5, rtt_ms:28 };
  h.applyVectorSyncPayload({ healthy:true, seq:++seq, live:{ ...summary, autorate:currentRate } }, h.statusReader());
  assert(S.autorate.cur_down_mbps === 5 && S.autorate.rtt_ms === 28, '匹配策略的观测继续更新');
  assert(JSON.stringify(S.cfg) === saved, '实时目标不能写回配置');
  h.applyLive({ ...summary, autorate:{ ...currentRate, updated_at:16, cur_down_mbps:4 } });
  h.applyVectorSyncPayload({ healthy:true, seq:++seq, live:{ ...summary, autorate:{ ...currentRate, updated_at:14 } } }, h.statusReader());
  assert(S.autorate.cur_down_mbps === 4, '缓存观测不能覆盖同策略下更新的目标');
  h.applyLive(summary);
  assert(S.autorate.enabled && !S.autorate.cur_down_mbps && !S.autorate.rtt_ms, '无新观测时保留已配置状态并清除旧目标');
  const disabled = { ...cfg, autorate:{...cfg.autorate, enabled:false} };
  h.applyVectorSyncPayload({ healthy:true, seq:++seq, config:disabled, live:{ ...summary, autorate:currentRate } }, h.statusReader());
  assert(!S.cfg.autorate.enabled && !S.autorate, '完整配置关闭时不能再展示旧策略');
  const disabledRead = h.loadConfig();
  requests.at(-1).resolve(disabled);
  await disabledRead;
  h.applyLive({ ...summary, autorate:currentRate });
  assert(!S.cfg.autorate.enabled && !S.autorate, '旧实时目标不得重新启用已关闭的配置');
};

cases['quota-history-state'] = function () {
  const GB = 1073741824;
  const q = { state: 'warn', action: 'block', daily_gb: 1, monthly_gb: 2, used_today: GB * .9, used_month: GB };
  const d = { mac: 'aa', quota: q, atl: [], cblocks: [], eff: { reason: 'quota', blocked: true, apply_state: 'verified', applied: true, verified: true } };
  const helpers = load(js('core'), ['num', 'clamp', 'bytes', 'trim0', 'mbpsToMBs', 'quotaReading', 'counterNotice']);
  const h = loadSafe(js('devices'), ['policyState', 'effWhat', 'manualDeviceBlock', 'deviceBlockSources', 'effLine', 'policyBadges', 'quotaPct', 'qBar', 'quotaFold', 'shapeOf'], {
    ...helpers, GB, S: { devices: [d] }, EFF_SRC: { quota: '配额' }, esc: String, seg: () => '', dFold: (k, c, t, s, body) => s + ' ' + body
  });
  const badge = () => plain(h.policyBadges(d)), fold = () => h.quotaFold(d);
  assert(badge().includes('90%') && plain(fold()).includes('50%'), '旧版无历史状态的健康配额仍显示进度');
  q.history_status = 'partial';
  assert(badge().includes('部分记录') && plain(fold()).includes('部分记录') && plain(fold()).includes('1.00 GB') &&
    !/%|pbar/.test(fold() + badge()), '不完整历史不能用准确百分比或进度条描述');
  Object.assign(q, { state: 'exceeded', used_month: GB * 3, exceeded_period: 'monthly', triggered: true, applied: true, verified: true });
  assert(badge().includes('已达配额') && plain(fold()).includes('本月已达配额') && plain(fold()).includes('规则已核验') &&
    !/%|pbar/.test(fold()), '部分记录下已确认的超额下限仍有效');
  d.eff.apply_state = 'failed';
  assert(badge().includes('执行失败') && !plain(fold()).includes('规则已核验'), '已达配额也不能声称执行成功');
  d.eff.apply_state = 'verified';
  Object.assign(q, { state: 'unknown', preserved: true, triggered: false, history_status: 'unavailable', used_month: 0, used_today: 0 });
  const words = badge() + plain(fold()) + plain(h.effLine(d));
  assert(/历史不可用/.test(words) && /暂保留/.test(badge()) && /待核实/.test(words) && /暂保留/.test(plain(h.effLine(d))) &&
    !/已超|超配额|已达配额|用量超额|0 B|%/.test(words), '上次已执行的规则暂保留，无法重算时不可称已核实超额或当前零用量');
  q.preserved = false;
  assert(!/暂保留/.test(badge() + plain(fold()) + plain(h.effLine(d))) && /历史不可用/.test(badge()), '从未接管时不虚构保留规则');
  for (const [key, value] of Object.entries({ used_today: 23, used_month: 42, billing_day: 7, history_status: 'partial',
    history_reason: 'invalid_row', preserved: true, exceeded_period: 'daily', apply_error: '失败' })) {
    const prev = h.shapeOf(), layout = h.shapeOf(true);
    q[key] = value;
    assert(h.shapeOf() !== prev, '配额信息未进入重绘签名 ' + key);
    assert((layout === h.shapeOf(true)) === /^used_/.test(key), '只有配额用量允许只刷新进度 ' + key);
  }
  Object.assign(q, { state: 'ok', preserved: false, history_status: 'ok', used_today: GB / 8, used_month: GB / 4 });
  assert(plain(fold()).includes('13%') && !/暂保留|待核实|部分记录|历史不可用/.test(plain(fold()) + badge()), '完整采样恢复后进度和警告同步恢复');
};

cases['usage-month-contract'] = async function () {
  const S = { devices: [{ mac: 'aa' }, { mac: 'bb' }], alertCfg: { monthly_quota: { enabled: true, limit_bytes: 100, warn_at_pct: 80 } } };
  const slots = { 'mu-aa': { style: {} }, 'mu-bb': { style: {} } }, queue = [], el = slots['mu-aa'];
  const api = { writeGen: 3, get: path => new Promise(resolve => {
    assert(path === '/api/usage_month', '设备卡月用量须使用本计费周期端点');
    queue.push(resolve);
  }) };
  const bytes = n => n + ' B';
  const h = loadSafe(js('core'), ['statusReader', 'num', 'loadUsage', 'usageOf', 'paintUsage', 'quotaReading', 'counterNotice'], {
    S, api, statusReadSeq: 0, bytes, document: { getElementById: k => slots[k] }
  });
  const stats = loadSafe(js('stats'), ['hsMonthRankHtml'], {
    S, bytes, esc: String, num: Number, devBy: () => null, activeHistColors: () => ['blue'],
    sum: (a, f) => a.reduce((v, x) => v + f(x), 0)
  });
  const rank = () => plain(stats.hsMonthRankHtml());
  const read = async r => { const p = h.loadUsage(); queue.shift()(r); await p; };
  const full = { ok: true, available: true, data_status: 'ok', devices: { aa: { rx: 90, tx: 30 }, bb: { rx: 40, tx: 0 } } };
  await read({ devices: { aa: { RX: 90, TX: 30 }, bb: { RX: 40, TX: 0 } } });
  assert(h.usageOf('aa') === 120 && el.textContent.includes('120 B') && el.textContent.includes('120%') &&
    el.style.color === 'var(--badge-red)' && /120 B · 75%/.test(rank()), '旧计费路径 RX/TX 应同时显示在卡片和排行');
  await read({ devices: { AA: { rx: 0, RX: 0, tx: 81, TX: 81 } } });
  assert(h.usageOf('aa') === 81 && el.style.color === 'var(--badge-warn)' && !rank().includes('162 B'), '重复大小写字段不得双计，明确零不能被忽略');
  await read({ ...full, data_status: 'partial', history_reason: 'invalid_row' });
  assert(/部分.*120 B/.test(el.textContent) && !/配额|%/.test(el.textContent) && !el.style.color &&
    /部分.*120 B/.test(rank()) && !rank().includes('%'), '部分记录保留读数，撤下准确占比和超额颜色');
  await read({ ...full, data_status: 'partial', devices: {} });
  assert(/不完整|部分/.test(el.textContent) && /不完整|部分/.test(rank()) && !el.textContent.includes('0 B'), '缺损且无已读数不能伪装成实测零');
  await read({ ...full, devices: { aa: { rx: 0, tx: 0 } } });
  assert(h.usageOf('aa') === 0 && el.textContent.includes('0 B') && rank().includes('0 B') && !slots['mu-bb'].textContent.includes('0 B'), '真实零与无记录设备分开');
  await read({ devices: { aa: { RX: 0, TX: 0 } } });
  assert(!el.textContent && rank().includes('暂无'), '旧版零值缺少采样证明，保留原显示');
  await read({ ...full, data_status: 'empty', devices: {} });
  assert(!S.usageUnavailable && rank().includes('暂无') && !el.textContent.includes('0 B'), '合法空周期应明确无记录');
  await read({ ...full, devices: { aa: { rx: 90, tx: null }, bb: { rx: 40, tx: 0 } } });
  assert(/不完整|部分/.test(el.textContent) && !el.textContent.includes('90 B') && /部分.*40 B/.test(rank()), '单个损坏设备不得污染已知读数');
  for (const bad of [{ ...full, available: false }, { ...full, data_status: 'unavailable' }, { ...full, ok: false }, null,
    { devices: { aa: { RX: 90 } } }, { devices: { aa: { rx: -1, tx: 90 } } }, { devices: { aa: { rx: '90a', tx: 30 } } },
    { devices: { aa: { rx: Number.MAX_SAFE_INTEGER, tx: 1 } } }]) {
    await read(bad);
    assert(!S.usage && el.textContent.includes('不可用') && !el.style.color && rank().includes('暂不可用'), '不可用和非法数值不得沿用旧配额或伪装零');
  }
  const GB = 1073741824, period = 1700000000;
  const perDevice = { daily_gb: 0, monthly_gb: 10, month_start: period, used_month: 2 * GB, history_status: 'ok', state: 'ok' };
  const usage = { ...full, period_start: period, since: period, oldest_data: period + 3 * 86400, devices: {
    aa: { rx: 2 * GB, tx: 0 }, bb: { rx: GB, tx: 0 }
  } };
  S.devices[0].quota = perDevice;
  S.devices[1].quota = { daily_gb: 5, monthly_gb: 0 };
  S.alertCfg.monthly_quota = { enabled: true, limit_bytes: GB, warn_at_pct: 95 };
  await read(usage);
  assert(el.textContent.includes('20%') && !el.style.color && !el.title.includes('已被清理') &&
    slots['mu-bb'].textContent.includes('100%') && slots['mu-bb'].style.color === 'var(--badge-red)',
    '单机月配额优先，仅配每日限额的设备仍沿用全局月度告警；最早应用记录不能证明清理');
  S.alertCfg.enabled = false;
  S.devices[0].quota = { ...perDevice, used_month: 8 * GB, state: 'warn' };
  await read({ ...usage, devices: { ...usage.devices, aa: { rx: 8 * GB, tx: 0 } } });
  assert(el.textContent.includes('80%') && el.style.color === 'var(--badge-warn)' &&
    !slots['mu-bb'].textContent.includes('%') && !slots['mu-bb'].style.color, '独立配额不跟随全局告警开关或预警值');
  S.alertCfg.enabled = true;
  for (const bad of [{history_status: 'partial'}, {history_status:'unavailable'}, {state:'unknown'}, {month_start: period - 86400}]) {
    S.devices[0].quota = { ...perDevice, ...bad };
    await read(usage);
    assert(!el.textContent.includes('%') && !el.style.color, '单机配额未核实或跨期不能改用全局百分比');
  }
  S.devices[0].quota = perDevice;
  for (const missing of [{...usage, devices: {}}, {...usage, data_status: 'partial'}, {...usage, data_status: 'empty'}]) {
    await read(missing);
    assert(!el.textContent.includes('%') && !el.style.color, '月样本缺失时不得借用另一份配额快照');
  }
  S.devices[0].quota = null;
  await read(usage);
  assert(el.textContent.includes('200%') && el.style.color === 'var(--badge-red)', '移除单机月额度后恢复全局告警口径');
  S.alertCfg.monthly_quota = { enabled: true, limit_bytes: 100, warn_at_pct: 80 };
  const stale = h.loadUsage(), current = h.loadUsage();
  queue.pop()(full); await current;
  queue.shift()(null); await stale;
  assert(h.usageOf('aa') === 120 && el.textContent.includes('120%') && rank().includes('75%') &&
    !rank().includes('部分'), '恢复后重新显示当前比例，迟到的失败不能覆盖');
};

cases['offline-policy-rows'] = function () {
  const S = {hotspot:{active:false}, devices:[], q:'', filter:'offline_rules'};
  const h = loadSafe([js('core'),js('devices')], ['mapDevice','isMac','isRandomMac','devName','isJunkName','appQosOf',
    'clearDeviceActivity','identText','num','deviceScopeList'], {S,devIcon:()=>''});
  const mac = '02:01:01:01:01:01';
  for (const row of [{quota:{monthly_gb:1}}, {schedule:{windows:[{}]}}, {app_qos:true}, {app_time_limits:[{}]}, {category_blocks:[{}]}]) {
    S.devices = [h.mapDevice({mac, ...row})];
    assert(h.deviceScopeList('offline_rules').length===1, '仅有策略配置时仍出现在离线规则中 ' + JSON.stringify(row));
  }
  S.devices = [h.mapDevice({mac, app_qos:false, app_time_limits:[], category_blocks:[]})];
  assert(!h.deviceScopeList('offline_rules').length, '全部策略撤销后不再显示为有规则');
};

cases['usage-period-unavailable'] = async function () {
  const S = { devices: [{ mac: 'a' }], usage: { devices: { a: { rx: 100 } } } };
  const el = { style: {} };
  let result = null;
  const api = { get: async () => result, writeGen: 3 };
  const h = loadSafe(js('core'), ['statusReader', 'num', 'loadUsage', 'usageOf', 'paintUsage', 'quotaReading', 'counterNotice'], {
    S, api, statusReadSeq: 0, bytes: String, document: { getElementById: () => el }
  });
  const stats = loadSafe(js('stats'), ['hsMonthRankHtml'], { S });
  await h.loadUsage();
  assert(!S.usage && el.textContent.includes('不可用') && stats.hsMonthRankHtml().includes('暂不可用'), '结算日损坏不能把上次用量作为当前统计');
  result = { devices: {} };
  await h.loadUsage();
  assert(!S.usageUnavailable && stats.hsMonthRankHtml().includes('暂无'), '真实空周期应与读取失败区分');
  result = { devices: { a: { rx: 10, tx: 20 } } };
  await h.loadUsage();
  assert(el.textContent.includes('30'), '重读后恢复新周期数据');
};

cases['connection-reading'] = async function () {
  const S = { conn: {}, devices: [{ mac: 'm', ip: '1.2.3.4', online: true }], connCounts: {} };
  const requests = [];
  const api = { writeGen: 0, get: () => new Promise((resolve, reject) => requests.push({ resolve, reject })) };
  const h = loadSafe(js('devices'), ['loadConns', 'connNotes', 'connMiniHtml'], {
    S, api, connReads: Object.create(null), devBy: mac => S.devices.find(d => d.mac === mac), errText: e => e.message, esc: String
  });
  const a = h.loadConns('m'), b = h.loadConns('m');
  assert(requests.length === 1, '慢响应期间设备卡和详情页不得重复取连接');
  S.devices[0].ip = '5.6.7.8';
  const newAddress = h.loadConns('m');
  requests[1].resolve({ mac: 'm', readable: false, conns: [] });
  await newAddress;
  requests[0].resolve({ mac: 'm', readable: true, total: 1, conns: [{ dst: 'old' }] });
  await Promise.all([a, b]);
  assert(h.connMiniHtml('m').includes('读不到') && !h.connMiniHtml('m').includes('当前没有连接'), '读取不到连接表不可称为零连接，也不得采纳旧地址结果');
  const c = h.loadConns('m');
  requests[2].resolve({ mac: 'other', readable: true, conns: [] }); await c;
  assert(h.connMiniHtml('m').includes('未收到该设备'), '不同设备回包应拒收');
  const d = h.loadConns('m');
  requests[3].resolve({ mac: 'm', readable: true, total: 0, conns: [] }); await d;
  assert(h.connMiniHtml('m').includes('当前没有连接'), '可读且实际为空时才显示无连接');
  const e = h.loadConns('m');
  api.writeGen++;
  requests[4].reject(new Error('迟到请求')); await e;
  assert(!S.conn.m.err && Object.keys(h.connReads).length === 0, '旧请求不能覆盖写后状态，完成后应回收并发记录');
};

cases['connection-target'] = async function () {
  const mac = '02:00:00:00:00:41';
  const base = { origin: 'hotspot', mac, src_ip: '192.0.2.41', sport: 59111, dst_ip: '198.51.100.25', dport: 443, proto: 'tcp' };
  const S = { devices: [{ mac, ip: base.src_ip, online: true, name: 'A' }] };
  const candidates = [base, { ...base, sport: 59112 }, { ...base, sport: 59113, dport: 8080 }];
  let reads = 0, reply = { ok: true, conntrack_deleted: true };
  const messages = [], writes = [], sheets = [];
  const api = { get: async () => { reads++; return { flows: candidates }; }, post: async (_, params) => { writes.push(params); return reply; } };
  const h = loadSafe(js('vector_v6'), ['v6CutLeakEventConn', 'v6CutFlow', 'v6BuildScalpelCutPayload',
    'v6ValidIp', 'v6ValidMac', 'v6FmtHostPort', 'v6FlowAddress', 'v6FlowNumber', 'v6UniqueFlowById', 'v6FlowDevice',
    'v6NormLeakEvent', 'v6NormScalpelFlowList', 'v6CleanHostRealPkg', 'v6HostEventAppLabel'], {
    api, S, V6_API: {}, URL, V6: { scalpel: {}, host: { appSheet: {} }, lg: { hit_ledger: {}, blocked_set: {} } },
    devBy: m => S.devices.find(d => d.mac === m), v6RefreshScalpelDrawerList: () => {},
    v6NormInfraGuard: () => ({}), leakTypeBadgeCode: x => x, leakTypeZh: x => x, extractHttpMetaFromSnippet: () => ({}),
    leakHitKey: () => 'test', fmtClockTs: () => '--',
    num: (x, def) => isFinite(Number(x)) ? Number(x) : def, clamp: (x, a, b) => Math.min(b, Math.max(x, a)),
    sheet: body => sheets.push(body), escapeHtml: text => String(text).replace(/</g, '&lt;'),
    errText: e => e.message, toast: (text, type) => messages.push([text, type]), busyWhile: (_, promise) => promise
  });
  await h.v6CutLeakEventConn({ ...base, sport: 0, dst_host: '<test>' });
  await new Promise(resolve => setImmediate(resolve));
  assert(!writes.length && !reads && sheets.length === 1 && !sheets[0].includes('<test>'),
    '历史事件缺少源端口应只读，不能批量操作同地址其他连接，实际写入 ' + writes.length);
  const bad = [{ dport: undefined }, { src_ip: '' }, { dst_ip: '' }, { proto: '' }, { mac: '' }, { proto: 'icmp' },
    { dport: 0 }, { dport: 65536 }, { dport: 1.1 }, { sport: null }, { sport: '1.2' }, { sport: -1 }, { sport: true },
    { src_ip: '192.0.2.51' }, { dst_ip: '198.51.100.025' }, { origin: 'other' }, { mac: '02:00:00:00:00:00' }];
  for (const invalid of bad) {
    const raw = { ...base, ...invalid };
    const ev = h.v6NormLeakEvent(raw);
    await h.v6CutLeakEventConn(ev);
    const row = h.v6NormScalpelFlowList([{ ...raw, scope: raw.origin }])[0];
    assert(!h.v6BuildScalpelCutPayload(row, 'cut_once'), '无效列表记录应为只读 ' + JSON.stringify(invalid));
    if (!raw.mac) assert(!row.mac && !ev.mac, '缺少设备标识不能从地址推导操作目标');
    if (!raw.src_ip) assert(!ev.src_ip, '历史事件不能补入设备当前地址');
    if (invalid.mac && invalid.mac !== mac) assert(row.devName !== 'A' && ev.devName !== 'A', 'MAC 冲突不可借用其他设备名称');
  }
  assert(!writes.length && !reads && sheets.length === 1 + bad.length, '不完整记录仅打开说明，不读写连接');
  const duplicate = h.v6NormScalpelFlowList(candidates.map(f => ({ ...f, flow_key: 'same' })));
  assert(!h.v6UniqueFlowById(duplicate, 'same') && duplicate.every(r => !h.v6BuildScalpelCutPayload(r, 'cut_once')), '重复标识不得自动选择首项');
  assert(!h.v6UniqueFlowById(duplicate, 'absent'), '过期记录不得重定向到相邻记录');
  const event = h.v6NormLeakEvent(base);
  await h.v6CutLeakEventConn(event);
  assert(writes.length === 1 && writes[0].sport === base.sport && writes[0].mac === mac && writes[0].dport === base.dport && writes[0].mode === 'cut_once', '准确事件仅操作原始连接');
  const host = { ...base, origin: 'host', mac: '', uid: 12345, proto: 'quic', src_ip: '[2001:db8::1]', dst_ip: '2001:db8::7' };
  const payload = h.v6BuildScalpelCutPayload(host, 'cut_once');
  assert(payload.uid === host.uid && payload.proto === 'udp' && payload.src_ip === '2001:db8::1', '精确本机 IPv6 记录应保留归属与两端参数');
  for (const invalid of [{ uid: null }, { uid: -1 }, { uid: 100.4 }, { uid: 0, leak_type: 'test' }, { dst_ip: '1:::7' }, { dst_ip: base.dst_ip }]) {
    assert(!h.v6BuildScalpelCutPayload({ ...host, ...invalid }, 'cut_once'), '排除无效 UID、IPv6 或混用地址族');
  }
  const drawer = h.V6.scalpel;
  Object.assign(drawer, { open: true, paused: true, drawerFlows: [event] });
  for (reply of [{ ok: false }, {}, { ok: true, mode: 'other' }]) {
    await h.v6CutFlow(event, false);
    assert(messages.at(-1)[1] === 'err' && drawer.drawerFlows.length === 1, '未确认成功不可修改已暂停列表');
  }
  reply = { ok: true, conntrack_deleted: false };
  await h.v6CutFlow(event, true);
  assert(messages.at(-1)[1] === 'warn' && !event.frozen, '缺少回执不可推算冻结时间');
  reply = { ok: true, conntrack_deleted: true, frozen_until: Math.floor(Date.now() / 1000) + 420, sim: true };
  await h.v6CutFlow(event, true);
  assert(messages.at(-1)[0].includes('模拟') && event.frozen_until === reply.frozen_until, '模拟操作应使用回执的真实截止时间');
  await h.v6CutFlow(event, false);
  assert(!drawer.drawerFlows.length, '确认清理后移除准确记录');
};

cases['connection-visibility'] = async function () {
  const mac = '02:00:00:00:00:41', ip = '192.0.2.41';
  const raw = { scope: 'hotspot', mac, src_ip: ip, sport: 59111, dst_ip: '198.51.100.25', dport: 443, proto: 'tcp' };
  const S = { devices: [{ mac, ip, online: true }], conn: { [mac]: {
    ip, at: Date.now(), sim: false, r: { mac, readable: true, conns: [{ name: '<test>', dst: raw.dst_ip, bps: 1000 }] }
  } } };
  const sc = { open: true, scopeMac: mac, scopeIp: ip, scopeDomain: 'hotspot', drawerFlows: [{ id: 'previous' }] };
  const app = { open: true, uid: 110011, flows: [] };
  let response = { readable: false, flows: [] };
  const h = loadSafe(js('vector_v6'), ['v6FetchScalpelFlows', 'v6FetchHostAppFlows', 'v6ScalpelListHtml', 'v6FlowAddress',
    'v6CachedFlowNote', 'v6ValidateFlowReply', 'v6ApplyScalpelData', 'v6NormScalpelFlowList', 'v6FlowDevice',
    'v6HostAppFlowsInnerHtml', 'v6CleanHostRealPkg', 'v6HostEventAppLabel', 'v6BuildScalpelCutPayload',
    'v6ValidIp', 'v6ValidMac', 'v6FmtHostPort', 'v6FlowNumber', 'v6FilteredScalpelDrawerFlows'], {
    S, V6_API: {}, V6: { scalpel: sc, host: { appSheet: app } }, document: { hidden: false, getElementById: () => null },
    devBy: m => S.devices.find(d => d.mac === m), num: (x, def) => isFinite(Number(x)) ? Number(x) : def, URL,
    api: { get: async () => response }, errText: e => e.message, escapeHtml: text => String(text).replace(/</g, '&lt;'),
    v6RefreshScalpelDrawerList: () => {}, v6Svg: () => '', v6IsHotspotActive: () => true, bps: n => ({ v: n, u: 'B/s' })
  });
  const cached = S.conn[mac];
  for (response of [{ readable: false, flows: [] }, {}, { ok: false, flows: [] }, { flows: [{ ...raw, mac: '02:00:00:00:00:42' }] },
    { scope: 'host', flows: [] }, { flows: [null] }]) {
    await h.v6FetchScalpelFlows();
    const body = h.v6ScalpelListHtml();
    assert(body.includes('仅供参考') && body.includes('&lt;test>') && !body.includes('<test>') && !body.includes('scalpel-cut') &&
      !body.includes('没有活跃连接') && !body.includes('↓') && !sc.drawerFlows.length, '失效时仅允许只读摘要，不能推测方向或清空为正常');
  }
  for (const invalid of [{ ip: '192.0.2.9' }, { sim: true }, { at: Date.now() - 16000 }, { r: { ...cached.r, readable: false } },
    { r: { ...cached.r, mac: '02:00:00:00:00:42' } }]) {
    S.conn[mac] = { ...cached, ...invalid };
    assert(!h.v6CachedFlowNote(), '过期或错配缓存不可再展示');
  }
  response = { readable: true, scope: 'hotspot', flows: [] };
  await h.v6FetchScalpelFlows();
  assert(h.v6ScalpelListHtml().includes('没有活跃连接'), '真实空列表应可见');
  response.flows = [{ ...raw, proto: undefined }];
  await h.v6FetchScalpelFlows();
  const noProto = h.v6ScalpelListHtml();
  assert(noProto.includes('只读') && noProto.includes('协议未知') && !noProto.includes('scalpel-cut') && noProto.includes('↓ —') &&
    !sc.drawerFlows[0].state, '不可补成 TCP、已建立和零流量');
  response.flows = [{ ...raw, up_bps: 0 }];
  await h.v6FetchScalpelFlows();
  assert(h.v6ScalpelListHtml().includes('scalpel-cut') && h.v6ScalpelListHtml().includes('↑ 0 B/s'), '确认目标和实际采样零流量应正常展示');
  const host = { ...raw, scope: 'host', mac: '', uid: 110011 };
  for (const uid of [110011, 120011]) {
    response = { scope: 'host', flows: [{ ...host, uid }] };
    await h.v6FetchHostAppFlows();
    assert(h.v6HostAppFlowsInnerHtml().includes('host-sheet-cut'), '主应用与配对 SDK 沙盒应该可区分');
  }
  for (response of [{ readable: false, flows: [] }, {}, { flows: [{ ...host, uid: 10011 }] }, { flows: [raw] }]) {
    await h.v6FetchHostAppFlows();
    assert(!app.flows.length && app.err && !h.v6HostAppFlowsInnerHtml().includes('没有活跃'), '错误用户空间或数据缺失不可展示前一应用记录');
  }
};

cases['guard-mode-readback'] = async function () {
  const S = { cfg: { clsact_bpf_mode: 'auto' }, hotspot: { active: true } }, messages = [];
  const success = { ok: true, status: 'applied', steps: { config: 'verified', runtime: 'applied' },
    detail: JSON.stringify({ mode: 'on', offload_state: 'IDLE', clsact: 'installed', fallback_active: true }) };
  const pending = { ok: false, error: 'mode pending sync', status: 'pending_sync', steps: { config: 'verified', runtime: 'pending' } };
  const missing = { ok: false, error: 'write failed' };
  const partial = { ...success, status: 'partial', steps: { ...success.steps, runtime: 'partial' },
    detail: JSON.stringify({ mode: 'on', offload_state: 'ACTIVE', clsact: 'degraded' }) };
  let response, checks = 0, reports = 0;
  const replies = {
    clsact_check: { ok: true, detail: { check_available: true, clsact: true, bpf_filter: true, map: true,
      egress_filter: false, egress_degraded: true, watchdog: true, ok: false } },
    clsact_repair: { ok: false, status: 'partial', detail: '入口已核验，出口仍需恢复' }
  };
  const api = { action: async action => {
    const r = action === 'clsact_mode_set' ? response : replies[action];
    if (action === 'clsact_check') checks++;
    if (r instanceof Error) throw r;
    if (r.ok !== true) throw Object.assign(new Error(r.error || '失败'), { body: r, detail: r.detail });
    return r;
  } };
  const core = loadSafe(js('core'), ['detailJSON', 'applyOffloadStatus', 'errText'], { S });
  const h = loadSafe([js('settings'), js('settings_panel')], ['guardModeOutcome', 'changeGuardMode', 'clsactSummary', 'clsactCheck',
    'repairClsact', 'dpvSetOffloadGuardAlways'], {
    S, api, ...core, toast: (...args) => messages.push(args), DPV_STATE: { seq: 0 }, dpvRefreshRenderedViews: () => {},
    dpvRunVerifyAction: async () => { reports++; return { sampled_ok: true }; },
    dpvFetchVerifyStrict: async () => { reports++; return { sampled_ok: true }; },
    dpvReadFailure: e => ({ error: e.message }), dpvSummaryState: () => ({ cls: 'b-acc', sub: '下行可读' }),
    offloadPresentation: () => ({ warning: false, taken: true })
  });
  response = missing;
  let result = await h.changeGuardMode('on');
  assert(!result.saved && result.text.includes('未保存') && S.cfg.clsact_bpf_mode === 'auto', '失败不能更新已保存模式');
  response = new Error('响应超时');
  result = await h.changeGuardMode('on');
  assert(!result.saved && result.text.includes('保存未确认') && S.cfg.clsact_bpf_mode === 'auto', '超时不能宣称已保存或未保存');
  response = pending;
  result = await h.changeGuardMode('on');
  assert(result.saved && !result.ok && result.tone === 'warn' && S.cfg.clsact_bpf_mode === 'on' && S.offload.detail === 'PENDING', '外层失败但配置读回成功应提示待同步');
  response = partial;
  result = await h.changeGuardMode('on');
  assert(result.saved && !result.ok && result.text.includes('部分') && S.offload.guard.clsact === 'degraded', '配置读回与运行状态必须分开');
  response = success;
  result = await h.changeGuardMode('on');
  assert(result.ok && result.text.includes('已下发') && !result.text.includes('已核验'), '下发与核验必须区分');
  response = { ...success, status: 'verified' };
  result = await h.changeGuardMode('on');
  assert(result.ok && result.text.includes('已核验'), '明确已核验应展示');
  response = { ...success, detail: '{}' };
  result = await h.changeGuardMode('on');
  assert(!result.ok && result.saved && result.text.includes('待同步'), '缺少运行回执不得推定挂载成功');
  await h.repairClsact();
  assert(checks === 1 && h.clsactSummary(S.clsact).label.includes('出口分流降级') && h.clsactSummary(S.clsact).repair &&
    messages.at(-1)[1] === 'warn', '修复部分失败后仍应检查当前状态');
  replies.clsact_repair = { ok: true, status: 'verified' };
  Object.assign(replies.clsact_check.detail, { ok: true, egress_filter: true, egress_degraded: false });
  await h.repairClsact();
  assert(checks === 2 && h.clsactSummary(S.clsact).label.includes('双向挂载已核验') && !h.clsactSummary(S.clsact).repair, '真实双向核验后关闭修复入口');
  replies.clsact_check = { ok: false };
  await h.clsactCheck(true);
  assert(h.clsactSummary(S.clsact).label.includes('不可读'), '读取失败不沿用成功状态');
  for (response of [missing, pending, partial, success]) {
    const norm = await h.dpvSetOffloadGuardAlways();
    assert(norm.sampled_ok && h.DPV_STATE.loading === false, '设置故障不阻止查看诊断详情');
    assert((response === success) === !norm.guard_notice, '设置故障须保留单独提示');
    if (response !== success) assert(messages.at(-1)[1] !== 'ok' && messages.at(-1)[0].includes(norm.guard_notice), '弹窗和提示使用同一份结果');
  }
  assert(reports === 4, '所有结果均执行一次独立诊断');
};

cases['release-feedback'] = async function () {
  for (const health of [{}, { status: 'ok' }]) {
    const S = { connected: true }, messages = [];
    let check, booted = false;
    const page = loadSafe(js('devices'), ['doRelease'], {
      S, confirmSheet: async () => true, toast: text => messages.push(text),
      backgroundReadsAllowed: () => true, stopSSE: () => {}, stopSlowPolls: () => {}, invalidateDpiSession: () => { S.invalidated = true; },
      api: { action: async () => ({ ok: true }), get: async () => health },
      setTimeout: fn => { check = fn; }, boot: () => { booted = true; },
      errText: e => e.message, renderDevices: () => {}
    });
    page.doRelease();
    await new Promise(resolve => setImmediate(resolve));
    assert(messages.length === 1 && /已提交/.test(messages[0]) && !/已释放/.test(messages[0]),
      '异步调度成功不能确认资源已释放');
    check();
    await new Promise(resolve => setImmediate(resolve));
    assert(health.status === 'ok' ? booted && messages.length === 2 :
      !booted && !S.connected && S.bootErr && S.invalidated && messages.length === 1, '健康检查回包有效后才能提示后端可连接');
  }
};

cases['quick-health-feedback'] = async function () {
  const S = {}, calls = [], messages = [];
  let response = { ok: true }, health = { cards: [{ id: 'system' }], subline: '状态明细' }, shown;
  const api = {
    action: async name => { calls.push(name); if (name === 'self_attrib_purge') throw new Error('清理失败'); if(response instanceof Error) throw response; return response; },
    get: async () => { if (health instanceof Error) throw health; return health; }
  };
  const q = loadSafe(js('sheets'), ['execQuickHealthFix', 'qhParseActionSpec', 'qhPickCards', 'qhAppPending'], {
    S, api, ...load(js('core'), ['isDataplaneRepair']), QH_FIX_LABELS: { clsact_mode_set: '始终', cache_clear: '清理', self_attrib_purge: '清理归属',
      dataplane_verify_run: '下发', restart_service: '重启', json_doctor_repair:'修复配置' },
    $: () => ({ classList: { contains: () => true }, dataset: { kind: 'quick-health' } }),
    changeGuardMode: async mode => ({ ok: false, text: mode + ' 已保存 · 待同步', tone: 'warn' }),
    errText: e => e.message, setTimeout: fn => fn(), toast: (...args) => messages.push(args),
    renderQuickHealthSheet: hr => { shown = hr; }
  });
  assert(!await q.execQuickHealthFix('unknown') && !await q.execQuickHealthFix('cache_clear', '{broken') &&
    !calls.length, '未知动作或损坏参数不可触发命令');
  assert(!await q.execQuickHealthFix('cache_clear') && calls.join() === 'cache_clear,self_attrib_purge' &&
    shown.subline.includes('仅部分完成') && shown.subline.includes('清理失败'), '两步清理必须展示第二步失败');
  assert(!await q.execQuickHealthFix('clsact_mode_set always') && shown.subline.includes('on 已保存 · 待同步') &&
    shown.subline.includes(messages.at(-1)[0]), '体检设置与独立入口状态一致');
  response = { ok: true, status: 'partial', detail: '上行失败' };
  assert(!await q.execQuickHealthFix('dataplane_verify_run') && shown.subline.includes('上行失败'), '体检重下发不能忽略部分结果');
  response = { ok: true, status: 'verified' };
  health = new Error('后端暂不可达');
  assert(!await q.execQuickHealthFix('restart_service') && shown._err.includes('复测失败') &&
    S.quickHealth._err === shown._err && messages.at(-1)[1] === 'warn', '复测失败必须覆盖旧正常快照并允许重试');
  health = { items: [{id:'shaping_offload',status:'warn',reason_code:'app_limits_pending'}] };
  assert(!await q.execQuickHealthFix('dataplane_verify_run') && messages.at(-1)[1]==='warn' && /应用限速待同步/.test(messages.at(-1)[0]),
    '规则修复后仍有应用待同步不能报完成');
  health = { cards: [{ id: 'system' }] };
  assert(await q.execQuickHealthFix('dataplane_verify_run') && shown.subline.includes('已核验'), '有确认并复测时才报告完成');
  response = {ok:true,status:'verified',json_repair:{repaired_count:1,remaining_files:[]}};
  assert(await q.execQuickHealthFix('json_doctor_repair') && shown.subline.includes('已修复 1 项'), '配置修复成功展示实际修复数');
  for(const status of ['partial','failed','unsupported']) {
    const n=status==='partial'?1:0;
    response = Object.assign(new Error('请求失败'),{body:{ok:false,status,detail:'详情'.repeat(100),json_repair:{repaired_count:n,remaining_files:['devices.json']}}});
    assert(!await q.execQuickHealthFix('json_doctor_repair') && shown.subline.includes('已修复 '+n+' 项') &&
      shown.subline.includes('devices.json') && messages.at(-1)[1]!=='ok','体检修复必须展示剩余异常 '+status);
  }
};

cases['network-sample-truth'] = async function () {
  const S = { autorate: {} }, V6 = { blackbox: {} }, now = Math.floor(Date.now() / 1000);
  const events = [];
  let post = { ok: true }, refreshed = { incidents: [] };
  const api = { post: async () => post, get: async () => refreshed };
  const common = loadSafe(js('core'), ['autorateRttReading', 'freshNetworkSample', 'num'], { S });
  const settings = loadSafe(js('settings'), ['autorateStateLabel', 'autorateObservationHtml'], { S, ...common, esc: String });
  const v = loadSafe(js('vector_v6'), ['v6RenderLatencyCompareHtml', 'v6CurrentJitter', 'v6ApplyBlackboxData', 'v6BlackboxAction'], {
    S, V6, api, V6_API: {}, ...common, escapeHtml: String, v6IsHotspotActive: () => true,
    busyWhile: (_, promise) => promise, errText: e => e.message, v6RefreshActiveSubviewDom: () => {},
    toast: (text, tone) => events.push({ text, tone })
  });
  const base = { enabled: true, state: 'active', rtt_sample_ok: true, rtt_sampled_at: now, rtt_ms: 48.5,
    base_rtt_ms: 23, delta_rtt_ms: 9, updated_at: now };
  const valid = { incidents: [], rtt_probe_active: true, jitter_sample_ok: true, jitter_sampled_at: now, latest_jitter_ms: 0 };
  const blank = v.v6RenderLatencyCompareHtml();
  assert(blank.includes('尚无有效') && !blank.includes('通畅'), '空样本必须展示未知');
  for (const invalid of [{ rtt_sample_ok: false }, { rtt_sampled_at: now - 17 }, { state: 'apply_failed' },
    { rtt_sampled_at: now + 60 }, { rtt_ms: 0, last_rtt_ms: 45 }, { rtt_sample_ok: undefined, rtt_sampled_at: undefined }]) {
    S.autorate = { ...base, ...invalid };
    const reading = common.autorateRttReading(S.autorate);
    assert(!reading.current && reading.delta === null && reading.last > 0, '未确认读数不得参与排队诊断');
    for (const html of [settings.autorateObservationHtml(S.autorate), v.v6RenderLatencyCompareHtml()]) {
      assert(html.includes('上次读数') && !html.includes('平滑增量'), '上次读数必须有明确标识 ' + JSON.stringify(invalid));
    }
  }
  S.autorate = base;
  v.v6ApplyBlackboxData(valid);
  const body = v.v6RenderLatencyCompareHtml();
  assert(body.includes('上游 RTT 48.5 ms') && body.includes('平滑增量 +9 ms') && body.includes('抖动 0.0 ms'), '新鲜 RTT 应按后端平滑增量展示，真实零抖动可见');
  for (const invalid of [{ rtt_probe_active: false }, { jitter_sample_ok: false }, { jitter_sampled_at: now - 17 },
    { latest_jitter_ms: undefined }, { latest_jitter_ms: null }, { latest_jitter_ms: -1 }]) {
    v.v6ApplyBlackboxData({ ...valid, ...invalid });
    assert(v.v6CurrentJitter(V6.blackbox) === null && !v.v6RenderLatencyCompareHtml().includes('抖动'), '断样或无效值不得变成零抖动');
  }
  post = { ok: true, idle_skipped: true, frame: { seq: 3, rtt_ms: 55 } };
  await v.v6BlackboxAction(false);
  assert(events.at(-1).tone === 'warn' && events.at(-1).text.includes('未采样'), '手动采样被待机跳过不能报告成功');
  post = { ok: false };
  await v.v6BlackboxAction(true);
  assert(events.at(-1).tone === 'err', '清空响应无效不可宣称成功');
  post = { ok: true, frame: { seq: 4, rtt_ms: 55, jitter_sample_ok: true } };
  refreshed = valid;
  await v.v6BlackboxAction(false);
  assert(events.at(-1).text.includes('已读取最近'), '有效采样应正常展示');
  refreshed = { ...valid, incidents: [{ id: 2 }] };
  await v.v6BlackboxAction(true);
  assert(events.at(-1).tone === 'warn' && V6.blackbox.incidents.length === 1, '清空后又读到事件时必须保留');
};

cases['modal-history-write-failure'] = async function () {
  const _mh = {curDepth:0}, moves = [], timers = [];
  let target = 1, navigations = 0;
  const history = {state:null, pushState: () => { throw Error('不允许写入'); }, go: n => moves.push(n)};
  const h = loadSafe(js('sheets'), ['_mhFlush', 'afterModalHistory', '_mhClearFlight'], {
    _mh, window:{history}, _mhSyncRootClass: () => ({target}),
    setTimeout: fn => timers.push(fn), clearTimeout: () => {}
  });
  h._mhFlush();
  target = 0;
  h._mhFlush();
  assert(!moves.length && !_mh.inFlight && !_mh.curDepth, '写入历史失败，关闭弹窗不得退出页面');
  // 两层弹窗仅第一层成功时，只能回退一层。模拟 WebView 丢失 popstate。
  history.pushState = state => { if (state.hncModalDepth > 1) throw Error('拒绝第二层'); };
  target = 2;
  h._mhFlush();
  target = 0;
  h._mhFlush();
  h.afterModalHistory(() => navigations++);
  assert(moves.length === 1 && moves[0] === -1 && !navigations && timers.length === 1, '不得回退未写入的历史记录');
  timers[0]();
  await new Promise(resolve => setImmediate(resolve));
  assert(navigations === 1 && !_mh.inFlight && !_mh.settled, '丢失回退事件时应兜底放行并清理等待者');
};

cases['logout-revocation-feedback'] = async function () {
  const S = {}, location = { pathname: '/', href: '/' }, warnings = [], timers = [];
  let response = {}, onClose, stopped = 0;
  const req = loadSafe(js('core'), ['fetchReq', 'HttpError', 'parseJSON', 'errText'], {
    S, location, fetch: async () => ({ status: 401, text: async () => '{}' }),
    setTimeout: (fn, delay) => { if (delay === 600) timers.push(fn); }, clearTimeout: () => {}
  });
  const _mh = {}, dialog = {dataset:{}}, invalidations = [];
  const h = loadSafe([js('sheets'), js('main')], ['holdModalBack', 'leaveModalPage', 'afterModalHistory', '_mhClearFlight', 'logoutCurrentSession', 'hncControlBlocked'], {
    _mh, _mhModalFlags: () => ({target:0}), syncModalHistory: () => {}, invalidateDpiSession: x => invalidations.push(x),
    S, location, ...req, api: { post: async () => { if (response && response.message) throw response; return response; } },
    pollT: 0, clearTimeout: () => {}, stopSSE: () => stopped++, stopSlowPolls: () => stopped++, v6OnVisibility: () => stopped++,
    esc: msg => String(msg).replace(/</g, '&lt;'), controlBusy: false, controlPaused: false,
    $: () => dialog, closeSheet: () => { dialog.dataset.kind = ''; },
    sheet: (msg, opt) => { dialog.dataset.kind = opt.kind; warnings.push(msg); onClose = opt.onClose; }, toast: msg => warnings.push(msg)
  });
  for (response of [{}, { ok: false }, new Error('请求超时')]) {
    assert(!await h.logoutCurrentSession() && location.href === '/' && !S.logoutPending && !_mh.holdBack && !dialog.dataset.kind && warnings.at(-1).includes('退出未确认'), '失效回执和超时不应直接跳转');
  }
  response = req.HttpError('会话状态暂时无法核实', 503, { error: 'session_unavailable', detail: '会话状态暂时无法核实' });
  assert(!await h.logoutCurrentSession() && !h.hncControlBlocked() && !S.logoutPending && stopped === 0 &&
    location.href === '/' && warnings.at(-1).includes('退出未确认') && !onClose, '会话无法核实时应允许重试，不能提示已停用');
  await req.fetchReq('GET', '/api/live').catch(() => {});
  response = req.HttpError('未能写入', 503, { error: 'revoke_persist_failed', detail: '重启后可能恢复 <示例>' });
  assert(!await h.logoutCurrentSession() && h.hncControlBlocked() && stopped === 3 && invalidations.length === 1, '撤销写入失败应停止会话轮询');
  timers.forEach(fn => fn());
  assert(timers.length && location.href === '/' && warnings.at(-1).includes('重启后可能恢复 &lt;示例>'), '并发 401 不得掩盖撤销状态，详情须转义');
  onClose();
  assert(location.href === '/pair', '查看告警后前往配对');
  S.logoutPending = S.logoutNotice = false;
  location.href = '/';
  response = { ok: true };
  assert(await h.logoutCurrentSession() && location.href === '/pair' && invalidations.length === 2, '正常退出清除观测并前往配对');
  S.logoutPending = false;
  location.href = '/';
  _mh.inFlight = true;
  assert(await h.logoutCurrentSession() && location.href === '/', '回退还在进行时不可与配对页抢导航');
  h._mhClearFlight();
  await new Promise(resolve => setImmediate(resolve));
  assert(location.href === '/pair' && !_mh.settle && !_mh.settled, '回退结束后继续跳转并释放等待回调');
  S.logoutPending = false;
  location.href = '/';
  _mh.curDepth = 1;
  location.replace = url => { location.replaced = url; };
  assert(await h.logoutCurrentSession() && location.replaced === '/pair' && location.href === '/' && !_mh.curDepth, '离开时直接替换退出弹窗的历史条目');
};

cases['studio-write-and-privacy-sync'] = async function () {
  const { detailJSON } = load(js('core'), ['detailJSON']);
  const { studioWriteFeedback: feedback, studioDistillFeedback: distill } = loadSafe(js('observations'), ['studioWriteFeedback', 'studioDistillFeedback'], { detailJSON });
  const valid = { ok: true, status: 'ok', enabled: true, mode: 'smart_screen', dpid_synced: true, self_capture_enabled: false };
  const wait = Object.assign({}, valid, { dpid_synced: false, status: 'pending_sync' });
  for (const r of [null, {}, { ok: false }, { ok: true, enabled: false }, { ...valid, mode: 'off' }, { ...valid, status: 'partial' }]) {
    let rejected = false;
    try { feedback(r, true); } catch (_) { rejected = true; }
    assert(rejected, '无效或模式冲突的写回不能提示成功');
  }
  assert(!feedback(wait, true).ok && feedback(wait, true).text.includes('等待'), '仅保存配置需提示待同步');
  assert(feedback({ ok: true, detail: JSON.stringify(valid) }, 'smart_screen').ok, '亮屏策略通知确认，运行标志独立');
  assert(!feedback({ ok: true, status: 'pending_sync', detail: JSON.stringify(valid) }, 'smart_screen').ok, '外层待同步优先');
  assert(!feedback({ enabled: true, status: 'ok' }, true).ok, '旧版未确认通知不可显示同步');
  assert(feedback({ ...valid, enabled: false }, false, '自动晋级').ok, '学习开关与采集模式独立');
  const dist = { ok: true, detail: { exclusive_fps: 0, startup_usable: 0, dpi_synced: false } };
  assert(distill(dist).tone === 'warn' && distill(dist).text.includes('等待'), '蒸馏与模型同步分开显示');
  dist.detail.dpi_synced = true;
  assert(distill(dist).tone === 'ok' && distill({ ok: true }).tone === 'warn', '确实零特征与结果不可读分开');
  const pv = { self_capture_mode: 'off', self_capture_enabled: false };
  const V6 = { host: { privacy: pv }, mutUntil: {} };
  const out = [];
  let reply = wait, refreshes = 0, posts = 0;
  const h = loadSafe(js('vector_v6'), ['v6SelfCaptureSelected', 'v6ToggleSelfCapture'], {
    V6, V6_API: { selfToggle: '/api/self/toggle' }, studioWriteFeedback: feedback,
    api: { post: async () => { posts++; return reply; } }, busyWhile: (el, p) => p,
    toast: (s, t) => out.push([s, t]), errText: e => e.message, v6LoadHostPrivacy: () => { refreshes++; }
  });
  await Promise.all([h.v6ToggleSelfCapture(true), h.v6ToggleSelfCapture(false)]);
  assert(posts === 1 && out[0][1] === 'warn' && !pv.self_capture_enabled && h.v6SelfCaptureSelected(pv), '等待同步仍保留用户选择，运行标志不能冒充开关');
  reply = { ...valid, mode: 'lease_15m' };
  await h.v6ToggleSelfCapture(true);
  assert(pv.self_capture_mode === 'lease_15m' && out[1][1] === 'ok', '保留现有集中快训');
  reply = { ok: false, error: '未写入' };
  await h.v6ToggleSelfCapture(false);
  assert(h.v6SelfCaptureSelected(pv) && out[2][1] === 'err' && refreshes === 3 && !V6.host.selfSaving, '失败不覆盖选项且重新查询生效状态');
};

cases['billing-usage-recovery'] = async function () {
  const S = { pu: {}, puPeriod: 'cycle', puCfg: { billing_day: 12 } };
  const req = [];
  const h = loadSafe(js('stats'), ['phoneClockPending', 'phoneCycleEnded', 'loadPhoneUsage', 'puSetSummary'], {
    S, api: { get: () => new Promise((resolve, reject) => req.push({ resolve, reject })) },
    $: () => null, errText: e => e.message, puRead: null, num: x => Number(x) || 0
  });
  const a = h.loadPhoneUsage('cycle', true);
  req[0].reject({ status: 503, message: '套餐配置损坏' });
  await a;
  assert(!S.puCfg && S.pu.cycle.err.includes('套餐配置损坏'), '不能继续使用损坏前的套餐配置');
  const totals = {};
  for (const k of ['cellular', 'wifi', 'hotspot', 'local']) totals[k] = { total: 0 };
  const r = { period: 'cycle', totals, config: { billing_day: 12, warn_percent: 80 } };
  const b = h.loadPhoneUsage('cycle');
  req[1].resolve(r); await b;
  assert(S.puCfg.billing_day === 12 && !S.pu.cycle.err, '失败后不缓存错误，真实可见的零流量仍可使用');
  const c = h.loadPhoneUsage('cycle', true), d = h.loadPhoneUsage('cycle', true);
  assert(req.length === 3, '同周期读请求合并');
  S.pu = {};
  const next = h.loadPhoneUsage('cycle', true);
  req[3].resolve({ ...r, config: { ...r.config, billing_day: 17 } }); await next;
  req[2].resolve(r); await Promise.all([c, d]);
  assert(S.puCfg.billing_day === 17, '保存前的旧请求不能覆盖新配置');
  const bad = h.loadPhoneUsage('cycle', true);
  req[4].resolve({ ...r, totals: {} }); await bad;
  assert(S.pu.cycle.err, '空账单不应冒充零流量');
};

cases['billing-save-precision'] = function () {
  const S = { puCfg: { billing_day: 12, warn_percent: 85, plan_sim1_gb: 0.0037, plan_sim2_gb: 3.75, anchor_sim1_gb: 1.0125 } };
  const vals = { 'pu-bd': 12, 'pu-warn': 85, 'pu-p1': 0.0037, 'pu-p2': 3.75, 'pu-in-bd-1': 12, 'pu-in-plan-1': 0.0037, 'pu-in-anc-1': 1.0125 };
  const initial = { ...vals };
  const h = loadSafe(js('stats'), ['puFormParams', 'puSetHtml'], { S, $: selector => {
    const id = selector.slice(1);
    return { value: String(vals[id]), defaultValue: String(initial[id]), dataset: { dirty: initial[id] === vals[id] ? undefined : '1' } };
  } });
  vals['pu-p2'] = 0.001;
  assert(JSON.stringify(h.puFormParams()) === '{"plan_sim2_gb":"0.001"}', '改卡二套餐不覆盖其他字段及小数精度');
  vals['pu-in-bd-1'] = 14;
  assert(JSON.stringify(h.puFormParams(1)) === '{"billing_day":"14"}', '更改计费日不可重置运营商校准基点');
  S.puCfg.anchor_sim1_gb = null;
  assert(JSON.stringify(h.puFormParams(1)) === '{"billing_day":"14"}', '全局配置已换期时，不提交旧表单上未编辑的校准');
  vals['pu-in-anc-1'] = '1.012500';
  assert(!('anchor_sim1_gb' in h.puFormParams(1)), '仅改变小数位数不重设校准');
  S.puCfg.anchor_sim1_gb = 1.0125;
  vals['pu-in-anc-1'] = 0;
  assert(h.puFormParams(1).anchor_sim1_gb === '0', '显式输入零是校准而非清除');
  vals['pu-in-anc-1'] = '';
  assert(h.puFormParams(1).anchor_sim1_gb === '-1', '仅显式清空才取消已有校准');
  const rejects = function (slot) { try { h.puFormParams(slot); return false; } catch (_) { return true; } };
  for (const x of [-1, 100001, 'abc']) { vals['pu-p2'] = x; assert(rejects(), '非法套餐值要拒绝'); }
  vals['pu-in-bd-1'] = 13.5;
  assert(rejects(1) && rejects(3), '计费日不能隐式取整，未知卡槽不能操作卡二');
  S.puCfg = null;
  assert(rejects(1) && !h.puSetHtml().includes('pu-save'), '读不到配置时不展示伪默认值和写入口');
};

cases['online-hours-recovery'] = async function () {
  const mac = 'aa:bb:cc:dd:ee:ff', label = {}, S = { onlineMin: {}, devices: [{ mac }] }, pending = [];
  let day = '2026-10-07';
  const api = {
    writeGen: 0,
    get: (path, params) => new Promise((resolve, reject) => {
      assert(path === '/api/online_hours' && params.days === 7, '复用在线记录读取入口');
      pending.push({ resolve, reject });
    }),
    getSafe: (path, params, fallback) => api.get(path, params).catch(() => fallback)
  };
  const h = loadSafe(js('core'), ['num', 'trim0', 'onlineMinMap', 'onlineMinOf', 'onlineText', 'paintOnlineHours', 'loadOnlineHours'], {
    S, api, today: () => day, paintUsage() {}, document: { getElementById: k => k === 'oh-aabbccddeeff' && label }
  });
  const text = () => label.textContent || '';
  const good = { online_min: { [mac]: { '20261007': 37 } }, hours: { [mac]: { '20261007': 1 } } };
  let p = h.loadOnlineHours(); pending.shift().resolve(good); await p;
  assert(text().includes('37 分钟'), '首次成功显示当前分钟');
  p = h.loadOnlineHours(); pending.shift().reject(Object.assign(new Error('不可读'), { status: 503 })); await p;
  h.paintOnlineHours();
  assert(/不可用/.test(text()) && !/\d/.test(text()) && !S.onlineMin[mac], '503 后重绘不能沿用上次分钟或显示零');
  for (const bad of [{ ...good, ok: false }, { ...good, available: false }, { ...good, data_status: 'unavailable' },
    { online_min: [] }, { online_min: { [mac]: { '20261007': null } } }, {}]) {
    p = h.loadOnlineHours(); pending.shift().resolve(bad); await p;
    assert(/不可用/.test(text()) && !S.onlineMin[mac], '不可用和损坏响应应清空当前时长');
  }
  p = h.loadOnlineHours(); pending.shift().resolve({ ...good, available: true, data_status: 'empty' }); await p;
  assert(text().includes('暂无') && !/\d/.test(text()), '明确无记录不复用数值');
  p = h.loadOnlineHours(); pending.shift().resolve({ ...good, available: true, data_status: 'partial' }); await p;
  assert(/部分.*37 分钟/.test(text()), '收起卡片可能截断尾部，部分记录提示需先于数值');
  p = h.loadOnlineHours(); pending.shift().resolve({ online_min: {}, data_status: 'partial' }); await p;
  assert(/部分|不完整/.test(text()) && !/\d/.test(text()), '缺少当日设备对应部分记录不得推断零');
  p = h.loadOnlineHours();
  const duplicate = h.loadOnlineHours();
  assert(pending.length === 1 && /读取中|加载中/.test(text()), '并发刷新合并，等待时明确状态');
  const old = pending.shift();
  api.writeGen++;
  const fresh = h.loadOnlineHours();
  pending.shift().resolve({ hours: { [mac.toUpperCase()]: { '2026-10-07': 2 } } }); await fresh;
  old.reject(new Error('迟到的断连')); await Promise.all([p, duplicate]);
  assert(text() === ' · 今日在线 2 小时', '旧失败不得覆盖恢复后旧版小时响应');
  p = h.loadOnlineHours();
  assert(!text().includes('2 小时'), '刷新中不可沿用旧数值');
  day = '2026-10-08';
  const tomorrow = h.loadOnlineHours();
  pending.pop().resolve({ ok: false, available: false }); await tomorrow;
  pending.shift().resolve(good); await p;
  assert(/不可用/.test(text()) && !S.onlineMin[mac], '跨日迟到的旧成功不能覆盖当前失败');
  p = h.loadOnlineHours(); pending.shift().resolve({ data_status: 'ok', online_min: { [mac]: { '20261008': 5 } } }); await p;
  assert(text() === ' · 今日在线 5 分钟', '恢复时重新显示新记录');
};

cases['stats-availability'] = async function () {
  const S = { page: 'stats', aseg: 'stats', stats: {}, statsRange: 'today' }, elements = {}, req = [];
  const api = { writeGen: 0, get: (path, q) => new Promise((resolve, reject) => req.push({ resolve, reject, range: q.range, include: q.include })) };
  const rect = () => ({ left: 0, width: 250 }), col = { getAttribute: () => '0', getBoundingClientRect: rect, classList: { add() {} } };
  const h = loadSafe([js('observations'),js('stats')], ['loadStats', 'statsPreview', 'statsScale', 'paintDay', 'timeTicks', 'renderBars', 'niceTop', 'refreshStats', 'barTip'], {
    document: { createElement: () => ({ style: {} }) },
    S, statsReads: {}, statsErrors: {}, statsRefreshSeq: 0, api, today: () => '2026-10-07', errText: e => e.message,
    $: k => elements[k] || (elements[k] = { style: {} }), tween: (el, v) => { el.textContent = String(v); },
    sum: (a, f) => a.reduce((v, x) => v + (f ? f(x) : x), 0), gb: n => n, num: Number, trim0: String, parseYMD: () => null,
    bytes: String, esc: String, morph: (el, html) => { el.textContent = plain(html); }, RANGE_T: { today: '今日', week: '近 7 天' },
    RANGE_DAYS: { today: 1, week: 7 }, loadAppUsage: async () => {}, paintStatsApps() {}
  });
  const text = name => elements['#' + name].textContent || '';
  const good = { available: true, data_status: 'ok', buckets: [{ label: '08', rx: 5, tx: 2 }] };
  const zero = { ...good, buckets: [{ label: '09', sampled: true, rx: 0, tx: 0 }] };
  const missing = { label: '07', sampled: false, rx: 300, tx: 120 };
  const read = async r => {
    const p = h.loadStats('today');
    const q = req.shift(); if (r instanceof Error) q.reject(r); else q.resolve(r);
    await p; h.paintDay(); h.renderBars();
  };
  await read(good);
  assert(text('day-rx') === '5' && text('tbl').includes('08'), '当前采样可见');
  for (const invalid of [{ ...zero, available: false }, { ...zero, data_status: 'unavailable' }, new Error('断线')]) {
    await read(invalid);
    assert(text('day-rx') === '—' && text('day-rx-tr').includes('不可用') && !text('tbl').includes('08') &&
      !text('bars').includes('未记录到流量增量'), '不可用或断连时隐藏旧读数，不能把占位桶显示为零');
  }
  await read({ ...zero, data_status: 'empty' });
  assert(text('day-tx') === '—' && text('day-tx-tr').includes('暂无') && text('bars').includes('暂无'), '明确无样本不能显示为可观测零流量');
  await read(zero);
  assert(text('day-tx') === '0' && text('bars').includes('未记录到流量增量'), '真实可读零流量仍可显示');
  await read({ ...good, buckets: [missing] });
  assert(text('day-rx') === '—' && text('bars').includes('暂无采样'), '所有桶均未采样时不能显示数值');
  const week = h.loadStats('week'); req.shift().resolve({ ...good, buckets: [missing, ...good.buckets] }); await week;
  await read({ ...good, buckets: [missing, ...good.buckets] });
  assert(text('day-rx') === '5' && text('day-rx-tr').includes('昨日无数据') && !text('tbl').includes('300'), '未采样的占位桶不能参与汇总与对比');
  const zeroWeek = h.loadStats('week'); req.shift().resolve({ ...good, buckets: [zero.buckets[0], ...good.buckets] }); await zeroWeek;
  h.paintDay();
  assert(text('day-rx-tr').includes('昨日未记录增量'), '昨日可见零与缺失记录必须区分');
  let tip;
  Object.assign(elements['#bars'], { classList: col.classList, getBoundingClientRect: rect, appendChild: el => { tip = plain(el.innerHTML); } });
  h.barTip(col);
  assert(tip.includes('07') && tip.includes('暂无采样') && !tip.includes('下行'), '未采样时段保留横轴和提示，不显示流量');
  S.stats.week = [{ rx: 2, tx: 1 }, { rx: 5, tx: 2 }];
  await read({ ...good, data_status: 'partial' });
  assert(text('day-rx') === '5' && text('day-rx-tr').includes('部分') && text('chart-title').includes('部分') &&
    !text('day-rx-tr').includes('%'), '当日记录有缺失只展示已知部分且暂停昨日对比');
  const first = h.refreshStats(), again = h.refreshStats();
  assert(req.length === 1 && req[0].range === 'today' && req[0].include === 'week' &&
    text('day-rx') === '—' && /读取中|加载中/.test(text('bars')), '今日和周共用一次刷新，等待中隐藏旧数据');
  const old = req.splice(0);
  api.writeGen++; S.statsRange = 'week';
  const second = h.refreshStats();
  assert(req.length === 1 && req[0].include === 'week', '写入后的读取须使用新请求');
  const weekOK = { ...good, range: 'week', buckets: [{ rx: 2, tx: 1 }, ...good.buckets] };
  req.shift().resolve({ ...good, range: 'today', included: { week: { ...weekOK, data_status: 'partial' } } });
  await second;
  old[0].reject(new Error('过期')); await Promise.all([first, again]);
  h.paintDay(); h.renderBars();
  assert(text('day-rx') === '5' && text('day-rx-tr').includes('部分') && !text('day-rx-tr').includes('%') &&
    text('chart-title').includes('近 7 天') && text('chart-title').includes('部分'), '旧接口乱序不能污染新结果，昨日不完整也不比较');
  const final = h.refreshStats();
  req.shift().resolve({ ...good, range: 'today' });
  await new Promise(resolve => setImmediate(resolve));
  assert(req.length === 1 && req[0].range === 'week' && !req[0].include, '旧后端仅需补读缺少的窗口');
  req.shift().resolve(weekOK);
  await final;
  assert(text('day-rx-tr').includes('150%') && !text('chart-title').includes('部分'), '完整样本恢复后正常比较');
  S.statsRange = 'month';
  const month = h.refreshStats();
  assert(req.length === 1 && req[0].include === 'week,month', '月视图三个时间窗只查一次');
  req.shift().resolve({ ...good, range: 'today', included: {
    week: { available: false, data_status: 'unavailable' }, month: { ...good, range: 'month', data_status: 'empty' }
  } });
  await month;
  assert(S.stats.today[0].rx === 5 && S.stats.week === null && S.statsStatus.week === 'unavailable' &&
    !S.stats.month.length && S.statsStatus.month === 'empty', '一个窗口失败不应污染可用窗口和空样本');
  const invalid = h.refreshStats();
  req.shift().resolve({ ...good, range: 'today', included: { week: weekOK, month: weekOK } });
  await invalid;
  assert(S.statsStatus.week === 'ok' && S.statsStatus.month === 'unavailable' && !req.length, '错窗响应不可冒充当前读数');
  S.statsRange = 'week';
  const weekPending = h.refreshStats();
  S.statsRange = 'month';
  const extend = h.refreshStats();
  assert(req.length === 2 && req[0].include === 'week' && req[1].range === 'month' && !req[1].include,
    '周视图在途时切换近三十天只补月窗');
  req[1].resolve({ ...good, range: 'month', data_status: 'partial' });
  req[0].resolve({ ...good, range: 'today', included: { week: weekOK } });
  await Promise.all([weekPending, extend]);
  assert(S.statsStatus.week === 'ok' && S.statsStatus.month === 'partial' && req.length === 2, '切页时分别处理窗口回执');
  req.length = 0;
  S.statsRange = 'today';
  const bare = h.refreshStats();
  req.shift().resolve(good);
  await new Promise(resolve => setImmediate(resolve));
  assert(req.length === 1 && req[0].range === 'week', '只回桶的旧服务仍要补读周窗');
  req.shift().resolve(good);
  await bare;
  assert(S.statsStatus.today === 'ok' && S.statsStatus.week === 'ok', '旧服务没有窗口字段时分别按请求归类');
};

cases['day-stats-no-sample'] = async function () {
  const S = { stats: {} }, statsErrors = {}, elements = {};
  let reply = { range: 'today', buckets: [] }, reads = 0, writes = 0;
  const h = loadSafe(js('stats'), ['loadStats', 'statsPreview', 'statsScale', 'paintDay'], {
    S, statsReads: {}, statsErrors, today: () => '2026-10-07', api: { get: async () => { reads++; return reply; } },
    $: k => elements[k] || (elements[k] = { style: {} }), errText: e => e.message,
    tween: (el, v) => { writes++; el.textContent = String(v); }, sum: (a, f) => a.reduce((v, x) => v + f(x), 0), gb: n => n, num: Number
  });
  await Promise.all([h.loadStats('today'), h.loadStats('today')]); h.paintDay();
  assert(reads === 1 && !writes && elements['#day-rx'].textContent === '—', '空快照不填零，并发读合并');
  reply.buckets = [{ rx: 0, tx: 1 }];
  await h.loadStats('today'); h.paintDay();
  assert(writes === 2 && elements['#day-rx'].textContent === '0' && !statsErrors.today, '存在可见的真实零值');
  reply.buckets = [{ tx: 1 }];
  await h.loadStats('today'); h.paintDay();
  assert(elements['#day-tx'].textContent === '—' && statsErrors.today, '不完整的流量统计不可作为当前读数');
};

cases['host-read-generation'] = async function () {
  const V6 = { host: { privacy: {}, power: {}, traffic: {}, appSheet: {} }, mutUntil: { hostFw: 0, selfCap: 0 } };
  const req = [];
  const names = ['v6LoadHostTraffic', 'v6LoadHostPrivacy', 'v6LoadHostPower', 'v6LoadHostFirewall'];
  names.push('v6HostRead', 'v6HostRefreshFeedback', 'v6HostFirewallProblem');
  const h = loadSafe(js('vector_v6'), names, {
    V6, S: { page: 'stats' }, V6_API: {}, errText: e => e.message,
    HttpError: (m,status,body) => Object.assign(new Error(m),{status,body}), v6ApplyHostFirewallData: r => { V6.host.firewall = r; },
    api: { get: () => new Promise((resolve, reject) => req.push({ resolve, reject })) }
  });
  assert(h.v6HostRefreshFeedback([{}, null], ['流量', '耗电']).tone === 'warn', '部分读取失败不得提示全部已刷新');
  assert(h.v6HostRefreshFeedback([{ cached: true }], ['耗电']).text.includes('缓存'), '刷新时提示数据来自缓存');
  assert(h.v6HostRefreshFeedback([{ sync_dirty: true }], ['防火墙']).tone === 'warn', '未同步的防火墙须提示');
  for (const [kind, name, field] of [
    ['power', 'v6LoadHostPower', 'apps'], ['privacy', 'v6LoadHostPrivacy', 'findings'],
    ['traffic', 'v6LoadHostTraffic', 'apps'], ['fw', 'v6LoadHostFirewall', 'uid_rules']
  ]) {
    const reqOk = id => ({ ok: true, available: true, [field]: [{ id, uid: 14560, mode: 'block_cellular' }], blocked_domains: [], summary: {}, device_summary: {} });
    const state = () => V6.host[kind === 'fw' ? 'firewall' : kind];
    const older = h[name](false), newer = h[name](true);
    req.pop().resolve(reqOk(2)); await newer;
    req.pop().resolve(reqOk(1)); await older;
    assert(state()[field][0].id === 2, kind + ' 迟到快照不可覆盖手动刷新的结果');
    const bad = h[name](true);
    req.pop().resolve({});
    assert(await bad === null && V6.host[kind + 'Err'] && state()[field][0].id === 2, kind + ' 无效回包不能算刷新成功');
    if (kind === 'fw') {
      const invalid = h[name](true);
      req.pop().resolve({ ...reqOk(4), uid_rules: [{ uid: 14560, mode: 'broken' }] });
      assert(await invalid === null && state()[field][0].id === 2, '无效模式不可转换为放行');
      for (const patch of [{config_available:false}, {snapshot_stale:true}]) {
        const stale = h[name](true);
        req.pop().resolve({...reqOk(4),...patch,sync_dirty:true,last_sync_error:'授权文件不可读'});
        assert(await stale === null && state()[field][0].id === 2 && /配置不可读/.test(V6.host.fwErr),
          '不可用或陈旧的防火墙快照不能取代有效规则');
      }
      for (const status of [403,503]) {
        const denied=h[name](true);
        req.pop().reject(Object.assign(new Error('unknown'),{status,body:status===403 ? {} :
          {...reqOk(5),ok:false,config_available:false,snapshot_stale:true,last_sync_error:'原配置格式异常'}}));
        assert(await denied===null && state()[field][0].id===2 &&
          (status===403 ? /权限/.test(V6.host.fwErr) : /旧快照.*原配置格式异常/.test(V6.host.fwErr)), '防火墙访问错误原因不明');
      }
    }
    const deny = h[name](true);
    req.pop().resolve({ ...reqOk(4), available: false, reason_code: 'unavailable' });
    assert(await deny === null && V6.host[kind + 'Err'] && state()[field][0].id === 2, kind + ' 无权限时不丢失旧快照');
    const restored = h[name](false);
    req.pop().resolve(reqOk(3)); await restored;
    assert(!V6.host[kind + 'Err'] && state()[field][0].id === 3, kind + ' 重读成功后解除失败提示');
  }
  let reads=0;
  const ledger = loadSafe(js('vector_v6'), ['v6HostFirewallProblem','v6ApplyHostFirewallSummary'], {
    V6, num:Number, v6LoadHostFirewall:()=>{reads++;}, v6PaintHostAppSheetFwButtons:()=>{}
  });
  const fw=V6.host.firewall;
  Object.assign(fw,{updated_at:12,uid_rule_count:1,blocked_domain_count:0,sync_dirty:false});
  const summary={config_available:true,snapshot_stale:false,sync_dirty:false,uid_rule_count:1,blocked_domain_count:0,updated_at:12};
  const ingest=patch=>ledger.v6ApplyHostFirewallSummary({...summary,...patch});
  ingest({config_available:false,snapshot_stale:true,uid_rule_count:0});
  assert(fw.uid_rule_count===1 && V6.host.fwErr && !reads, '坏摘要不能把有效规则清成零');
  ingest({});ingest({});
  assert(V6.host.fwErr && reads===1,'恢复摘要只能触发一次只读核对，不能解除保护');
  V6.host.fwErr='';
  ingest({sync_dirty:true,last_sync_error:'应用失败'});
  assert(fw.sync_dirty && fw.last_sync_error==='应用失败' && reads===2, '同秒同步失败也须显示，不依赖更新时间变化');
  ingest({});ingest({});
  assert(fw.sync_dirty && reads===3,'同步完成须重读规则，不能直接套用聚合回包');
  V6.host.fwSaving=true;
  ingest({config_available:false,snapshot_stale:true,uid_rule_count:0});
  assert(!V6.host.fwErr && fw.uid_rule_count===1 && reads===3,'写入期间旧摘要不可改写本机规则');
};

cases['privacy-read-recovery'] = async function () {
  const lg = { events: [], whitelist: [] }, V6 = { lg, apiSupported: {}, mutUntil: { lg: 0 } };
  let reply = {}, updates = 0;
  const h = loadSafe(js('vector_v6'), ['v6LoadLeakGuard', 'v6LeakStreamHtml', 'v6LeakSummaryInnerHtml'], {
    V6, V6_API: {}, S: { page: 'stats' }, v6LeakRead: null, escapeHtml: String, num: n => Number(n) || 0,
    api: { get: async () => reply }, backgroundReadsAllowed: () => true, errText: e => e.message,
    v6RefreshDevicesBannerDom: () => {}, v6FilteredLeakEvents: () => [],
    v6ApplyLeakGuardData: r => { updates++; lg.loadedAt = Date.now(); lg.readErr = ''; lg.events = r.events; }
  });
  assert(h.v6LeakStreamHtml().includes('等待') && !h.v6LeakSummaryInnerHtml().includes('0'), '未加载不显示零告警');
  assert(await h.v6LoadLeakGuard(true) === null && !updates && lg.readErr, '缺少记录数组不能认作已刷新');
  assert(h.v6LeakSummaryInnerHtml().includes('失败') && h.v6LeakStreamHtml().includes('刷新'), '失败状态必须可见');
  reply = { ok: true, events: [] };
  assert(await h.v6LoadLeakGuard(true) === reply && updates === 1, '恢复后正常展示');
  assert(h.v6LeakStreamHtml().includes('当前可见') && !h.v6LeakStreamHtml().includes('隐私安全'), '零告警不等同安全结论');
  reply = { ok: false, events: [] };
  assert(await h.v6LoadLeakGuard(true) === null && h.v6LeakSummaryInnerHtml().includes('已保留'), '不可用时保留旧数据并标明确已过期');
};

cases['flow-source-freshness'] = function () {
  const sc = { readable: false, globalTotalFlows: 42 };
  const { freshNetworkSample } = load(js('core'), ['freshNetworkSample']);
  const h = loadSafe(js('vector_v6'), ['v6FlowNumber', 'v6HotspotFlowCount', 'v6HostFlowCount',
    'v6ValidateFlowReply', 'v6ApplyScalpelData'], {
    V6: { scalpel: sc }, S: { live: {}, devicesStale: true }, freshNetworkSample,
    num: Number, v6IsHotspotActive: () => true, v6OnlineClientCount: () => 0
  });
  assert(h.v6HotspotFlowCount() === '—' && h.v6HostFlowCount() === '—', '不可读时不能把总流量按本机填写，也不能认为热点没有连接');
  const time = Math.floor(Date.now() / 1000);
  const sample = { readable: true, hotspot_readable: false, host_readable: true, host_uid_readable: true, hotspot_flows: 0, host_flows: 3, sampled_at: time };
  h.v6ApplyScalpelData(sample, false);
  assert(h.v6HostFlowCount() === 3 && h.v6HotspotFlowCount() === '—', '只有本机来源不能推断热点为零');
  h.v6ApplyScalpelData({ ...sample, hotspot_readable: true, host_flows: 0 }, false);
  assert(h.v6HostFlowCount() === 0 && h.v6HotspotFlowCount() === 0, '两侧可见能呈现零');
  h.v6ApplyScalpelData({ ...sample, hotspot_readable: true, hotspot_flows: 2 }, false);
  assert(h.v6HotspotFlowCount() === 2, '设备快照缺失不能抹掉实际观测的热点数');
  for (const bad of [{ sampled_at: time - 30 }, { sampled_at: time + 50 }, { count_partial: true }, { readable: false }]) {
    h.v6ApplyScalpelData({ ...sample, ...bad }, false);
    assert(h.v6HostFlowCount() === '—', '过期、未来或读取中断的来源不作为当前连接总量');
  }
  for (const [scope, flags] of [['hotspot', {}], ['host', { host_uid_readable: false }], ['all', { count_partial: true }], ['host', { sampled_at: time-45 }]]) {
    let rejected = false;
    try { h.v6ValidateFlowReply({ ...sample, ...flags, flows: [] }, scope, true); } catch (_) { rejected = true; }
    assert(rejected, '不可见的来源不能展示空列表 ' + scope);
  }
  h.v6ValidateFlowReply({ ...sample, flows: [] }, 'host', true);
};

cases['host-firewall-rollback'] = async function () {
  const uid = 14561, ip = '198.51.100.16', app = 'example.test.app';
  const messages = [], posts = [], undo = [];
  let available = true, dirty = false, mode = 'block_all', targets = [ip], error = true, drift = false;
  const state = () => {
    const rule = { uid, mode, pkg: app, block_targets: targets.slice() };
    return { uid_map: { [uid]: rule }, uid_rules: [rule], uid_rule_count: 1, blocked_set: {}, blocked_domains: [], sync_dirty: dirty };
  };
  const V6 = { mutUntil: {}, host: { firewall: state(), fwLoadedAt: Date.now(), appSheet: {} } };
  const names = ['v6CommitHostFirewall', 'v6SetHostUidFirewall', 'v6NormFwMode', 'v6HostUidMode', 'v6LookupHostUidRule', 'v6FwModeZh'];
  const h = loadSafe(js('vector_v6'), names, {
    V6, S: { page: 'stats' }, v6IsHostAppProtected: () => false, v6CleanHostRealPkg: x => x, num: Number, errText: e => e.message,
    v6SyncHostLeakEventsBlocked: () => {}, v6PaintHostAppSheetFwButtons: () => {}, v6RefreshNavBadges: () => {},
    toast: (text, tone) => messages.push([text, tone]), undoToast: (text, fn) => undo.push(fn), busyWhile: (el, p) => p,
    v6LoadHostFirewall: async () => {
      if (!available) return null;
      V6.host.firewall = state();
      return { ok: true, sync_dirty: dirty };
    },
    api: { action: async (act, p) => {
      posts.push([act, p]);
      if (error) { available = false; throw new Error('模拟执行失败'); }
      if (!drift) mode = p.mode;
      return { ok: true };
    } }
  });
  const change = value => h.v6SetHostUidFirewall(uid, value, app, 'test', null, false);
  await change('allow');
  assert(V6.host.firewall.uid_map[uid].mode === 'block_all' && !undo.length, '操作失败并且重读失败，界面不可擅自改成放行');
  error = false; available = true; dirty = true;
  await change('allow');
  assert(messages.at(-1)[1] === 'warn' && messages.at(-1)[0].includes('同步') && !undo.length, '未同步规则不能报告生效');
  assert(posts[1][0] === 'self_firewall_set' && !('block_targets' in posts[1][1]), '切换模式不覆盖 IP 目标');
  dirty = false; drift = true;
  await change('block_all');
  assert(messages.at(-1)[1] === 'warn' && !undo.length, '读回结果不匹配不能提示已保存');
  drift = false;
  await change('block_all');
  assert(undo.length === 1 && V6.host.firewall.uid_map[uid].block_targets[0] === ip, '核验成功后允许撤销，保留旧地址');
  await undo[0]();
  assert(V6.host.firewall.uid_map[uid].mode === 'allow', '撤销须核验原始模式');
  await change('block_all');
  mode='block_cellular';
  const before=posts.length;
  await undo.at(-1)();
  assert(posts.length===before && mode==='block_cellular' && V6.host.firewall.uid_map[uid].mode===mode,
    '撤销不能覆盖其他终端的新规则');
  mode='block_cleartext';
  await change('allow');
  assert(posts.length===before && mode==='block_cleartext','配置在提交前已更改，不能覆盖其他模式');
  const count = posts.length;
  await change('missing');
  assert(posts.length === count, '非法模式不应降级为放行');
};

cases['host-firewall-owned-changes'] = async function () {
  const uid = 14560, pkg = 'example.test.app', ip = '198.51.100.7', ip2 = '198.51.100.8';
  let blocked = ['test.example'], targets = [ip, ip2], confirm = () => true, lock;
  const make = () => {
    const rule = { uid, mode: 'block_cellular', pkg, block_targets: targets.slice() };
    return { uid_map: { [uid]: rule }, uid_rules: [rule], blocked_set: Object.fromEntries(blocked.map(d => [d, 1])), blocked_domains: blocked.slice() };
  };
  const V6 = { host: { firewall: make(), fwLoadedAt: Date.now() }, mutUntil: {} };
  const messages = [], posts = [], undo = [];
  const h = loadSafe(js('vector_v6'), [
    'v6CommitHostFirewall', 'v6UnblockHostUidIp', 'v6ClearHostUidIps', 'v6BlockHostDomain', 'v6UnblockHostDomain', 'v6ClearHostFirewall'
  ], {
    V6, V6_API: {}, errText: e => e.message, busyWhile: (el, p) => p, document: { getElementById: () => null },
    v6HostEventAppLabel: s => s, v6CleanHostRealPkg: x => x, v6ValidIp: () => true,
    confirmSheet: async () => confirm(), toast: (m, t) => messages.push([m, t]), undoToast: (m, f) => undo.push(f),
    v6LoadHostFirewall: async () => { if (lock) await lock; V6.host.firewall = make(); return { ok: true }; },
    v6LoadLeakGuard: () => {},
    api: {
      post: async (url, p) => {
        posts.push(p);
        if (p.action === 'unblock') targets = targets.filter(x => x !== p.dst_host);
        if (p.action === 'block') targets.push(p.dst_host);
        return { ok: true };
      },
      action: async (act, p) => {
        posts.push({ act, ...p });
        if (act === 'self_dns_unblock') blocked = blocked.filter(x => x !== p.domain);
        if (act === 'self_dns_block') blocked.push(p.domain);
        if (act === 'self_firewall_set') targets = JSON.parse(p.block_targets);
        return { ok: true };
      }
    }
  });
  await h.v6BlockHostDomain('test.example');
  assert(!posts.length && !undo.length, '重复添加域名不生成可误删原规则的撤销');
  let release;
  lock = new Promise(resolve => { release = resolve; });
  const adding = h.v6BlockHostDomain('new.example');
  const duplicate = await h.v6BlockHostDomain('third.example');
  release(); lock = null; await adding;
  assert(!duplicate && posts.length === 1 && undo.length === 1 && blocked.length === 2, '并发提交不得相互覆盖');
  await undo.pop()();
  assert(blocked.join() === 'test.example', '域名撤销仅移除本次新增项');
  await h.v6UnblockHostUidIp(uid, ip, pkg, 'test');
  assert(targets.join() === ip2 && posts.at(-1).uid === uid && posts.at(-1).target_scope === 'host', '仅移除本机所选 UID 的一个 IP');
  await undo.pop()();
  assert(targets.includes(ip) && targets.includes(ip2) && posts.at(-1).force === false, '撤销应保留现有 IP 与安全确认');
  await h.v6ClearHostUidIps(uid, pkg, 'test');
  assert(!targets.length && posts.at(-1).mode === 'block_cellular', '清除 IP 不得更改应用模式');
  const n = posts.length;
  confirm = () => { blocked.push('late.example'); return true; };
  await h.v6ClearHostFirewall(null);
  assert(posts.length === n && messages.at(-1)[0].includes('已变化'), '清空确认后若规则已变，不得清空新增项');
};

cases['settings-read-recovery'] = async function () {
  const f = loadSafe(js('devices'), ['filterFeedback','connectionRules'], {errText:e=>e.message});
  const feedback=(result,error,match=true)=>f.filterFeedback('测试',result,error,match,false,false);
  const verified={ok:true,status:'verified',steps:{config:'verified',firewall:'verified'}};
  assert(feedback(verified).tone==='ok','已回读且两个步骤均核验');
  assert(feedback(verified,undefined,null).tone==='warn' && feedback(verified,undefined,false).tone==='warn','缺失或冲突不能提示核验成功');
  for (const detail of ['WHITELIST=pending','QUIC_BLOCK=pending','ENCDNS=on global=pending']) {
    const pending = feedback({ok:true,detail});
    assert(pending.saved && pending.tone==='warn' && /待同步/.test(pending.text),'旧脚本等待热点 '+detail);
  }
  assert(feedback({ok:true,detail:'WHITELIST=on count=1'}).tone==='warn','旧版本成功回执不证明规则已核验');
  assert(feedback(undefined,{message:'sync failed',body:{error:'whitelist sync failed'}}).tone==='warn','旧同步失败只确认读回配置');
  assert(!feedback(undefined,{message:'无法写入',body:{status:'failed',steps:{config:'failed'}}}).saved,'拒绝写入不能提供撤销');
  assert(f.connectionRules({blocks_available:false,blocks:[]})===null && f.connectionRules({blocks:null}).length===0,'不可用与明确的空集合分离');
  const timeReads=[], timeState={appTime:{}}, timeAPI={writeGen:0,get:()=>new Promise(resolve=>timeReads.push(resolve))};
  const time=loadSafe(js('devices'),['loadAppTime','appControlsMissing','appControlsWaiting'],{
    api:timeAPI,S:timeState,atBusy:{},paintAppTime:()=>{},errText:e=>e.message
  });
  const priorUsage=time.loadAppTime('m');
  timeAPI.writeGen+=2;
  const currentUsage=time.loadAppTime('m',true);
  assert(timeReads.length===2,'写入前的在途设备时长读取不能被新回读复用');
  timeReads[1]({mac:'m',app_controls_available:false,app_controls_sync_pending:true});
  await currentUsage;
  timeReads[0]({mac:'m',app_controls_available:true});
  await priorUsage;
  assert(time.appControlsMissing({},timeState.appTime.m) && time.appControlsWaiting({},timeState.appTime.m),'旧读回不能覆盖应用管控不可读与待同步');
  const guard = load(js('settings'), ['isConflict','canForceMerge']);
  guard.scBusy = load(js('settings_panel'), ['scBusy']).scBusy;
  for (const error of ['sync_busy','repair_busy','conflict','busy']) {
    const e = {status:409,body:{error},message:error};
    assert(guard.isConflict(e)===(error==='conflict'),'只有真正的设备合并冲突才允许覆盖确认');
    assert(!guard.canForceMerge(e),'绑定冲突和占用不能提示用户覆盖设置');
    const allowed={...e,body:{error,detail:'确认以旧设备的设置为准请带 force=true'}};
    assert(guard.canForceMerge(allowed)===(error==='conflict'),'只有明确可强制迁移的设置冲突能确认覆盖');
    assert(!guard.canForceMerge({...allowed,body:{...allowed.body,status:'partial'}}),'部分执行或回滚失败必须核对现状');
    assert(guard.scBusy(e)===(error==='busy'),'长操作占用不得触发额外自检轮询');
  }
  const S = { devices: [], hotspot: {}, spark: [], sparkTx: [], cfg: {} }, requests = [];
  const api = { writeGen: 0, writeInFlight: 0, get: path => new Promise((resolve, reject) => requests.push({ path, resolve, reject })) };
  const h = loadSafe(js('core'), [
    'statusReader', 'errText', 'configSnapshotValid', 'readSettingsSnapshot', 'loadConfig', 'loadAlertConfig', 'num', 'clearDeviceActivity', 'resetConnectionReads', 'hotspotChanged', 'applyLive', 'noteCoreSnap', 'applyVectorSyncPayload'
  ], { S, api, statusReadSeq: 0, cleanVer: x => x || '' });
  const c = { remote_enabled: true, hotspot_autostart: false, whitelist_mode: false, global_shaper_enabled: false };
  const a = { enabled:true, unknown_device:{enabled:false}, anomaly_traffic:{enabled:false}, monthly_quota:{enabled:true} };
  for (const [load, key, good, field] of [[h.loadConfig,'cfg',c,'remote_enabled'],[h.loadAlertConfig,'alertCfg',a,'enabled']]) {
    const old = { ...good, [field]:false };
    let first = load(), next = load();
    let [r1, r2] = requests.splice(0);
    r2.resolve(good); await next; r1.resolve(old); await first;
    assert(S[key][field] && !S[key+'Error'], '重叠刷新必须保留最新已接收值 ' + key);
    first = load(); api.writeGen+=2; next = load();
    [r1, r2] = requests.splice(0);
    r2.resolve(good); await next; r1.reject(new Error('旧错误')); await first;
    assert(S[key][field] && !S[key+'Error'], '跨写入的旧失败不能覆盖新状态 ' + key);
    first = load(); next = load();
    [r1, r2] = requests.splice(0);
    r2.reject(new Error('配置不可读')); await next.catch(()=>{}); r1.resolve(old); await first;
    assert(S[key][field] && S[key+'Error'].includes('配置不可读'), '读取不可用保留缓存和错误，旧成功不能消除提示 ' + key);
    first = load(); requests.shift().resolve({}); await first.catch(()=>{});
    assert(S[key][field] && S[key+'Error'].includes('不完整'), '空正文不代表全部关闭 ' + key);
    next = load(); requests.shift().resolve(old); await next;
    assert(S[key][field] === false && !S[key+'Error'], '有效复读恢复控制 ' + key);
  }
  const oldSync = h.statusReader(), fresh = h.loadConfig();
  requests.shift().resolve(c); await fresh;
  h.applyVectorSyncPayload({config:{ ...c, remote_enabled:false }},oldSync);
  assert(S.cfg.remote_enabled, '旧聚合请求不得覆盖设置页复读');
  const oldCfg = h.loadConfig();
  h.applyVectorSyncPayload({config:{ ...c, remote_enabled:false }},h.statusReader());
  requests.shift().resolve(c); await oldCfg;
  assert(!S.cfg.remote_enabled, '旧设置页请求不得覆盖新聚合响应');

  const values = {'#gs-down':1.001, '#gs-up':0, '#ar-dmin':1, '#ar-dmax':5, '#ar-umin':1, '#ar-umax':2, '#ar-delta':5.25};
  const events = [], writes = [], reads = [];
  let active, accepted = 0;
  const btn = { hasAttribute:()=>true, setAttribute:(_,v)=>{active=v;}, closest:()=>null };
  const ctl = load(js('core'), ['errText','trim0','controlOutcome','controlText','fieldNumber','fmtRate','rateIssue']);
  const bw = loadSafe([js('settings'), js('settings_panel')], ['bandwidthParams','applyBandwidth','bandwidthConfirmed','rateToMbps','readAfterSettingChange'], {
    S, api, ...ctl, bandwidthBusy:false, $:id=>({value:String(values[id])}), htbOk:()=>true, cap:()=>true,
    toast:(m,t)=>events.push([m,t]), busyWhile:(_,promise)=>promise, acknowledgeInputs:()=>()=>{accepted++;},
    repairConflict:()=>new Error('限速修复中'), loadConfig:async()=>{
      assert(reads.length,'不得无限重试带宽回读');
      const row = reads.shift();
      if (row) { S.cfg=row; S.cfgError=''; }
      return row;
    }
  });
  api.action = async (name,p)=>{ writes.push([name,p]); return {ok:true,status:'verified',steps:{down:'verified',up:'verified'}}; };
  const fixed = {global_shaper_enabled:true, global_shaper_down:'1001kbit', global_shaper_up:'0', autorate:{enabled:false}};
  const ar = {enabled:true,down_min_mbps:1,down_max_mbps:5,up_min_mbps:1,up_max_mbps:2,rtt_delta_ms:5.25};
  reads.push(null,null);
  await bw.applyBandwidth(btn,true,true);
  assert(active==='mixed' && S.cfgError && events.at(-1)[1]==='warn' && !events.at(-1)[0].includes('已核验') && !accepted && !reads.length && writes.length===1,
    '两次带宽复读均遭淘汰时不能显示旧开关或重发写请求');
  reads.push(null,{...fixed,autorate:ar});
  await bw.applyBandwidth(btn,true,true);
  assert(active==='true' && !S.cfgError && events.at(-1)[0].includes('已核验') && accepted===1 && writes.length===2 && !reads.length, '新代次完整回读后才确认带宽');
  reads.push({...fixed,autorate:ar},{...fixed,global_shaper_up:'64kbit'},fixed);
  for (const reason of ['自适应仍开启','上行未清空']) {
    await bw.applyBandwidth(btn,false,true);
    assert(events.at(-1)[1]==='warn' && events.at(-1)[0].includes('不一致') && accepted===1, reason+' 不可清空静态带宽草稿');
  }
  await bw.applyBandwidth(btn,false,true);
  assert(events.at(-1)[0].includes('已核验') && accepted===2 && !reads.length && writes.length===5, '完整静态读回接受 1001 kbit 和单向清除');
  api.repairBusy = true;
  S.shaper = {tier:'tier2_native_netlink',backend:'tc_shell',status:'applied'};
  await bw.applyBandwidth(btn,false,false);
  assert(active==='true' && writes.length===5 && S.shaper.backend==='tc_shell' && events.at(-1)[1]==='warn', '修复期间应立即拒绝并保留上次整形记录');

};

cases['dns-health-rates'] = function () {
  const body = {setAttribute() {}}, S = {};
  const page = loadSafe(js('settings'), ['dnsObservation', 'paintDNS'], {
    S, $: id => id === '#dns-body' ? body : null, DNS_ST: {}, esc: String, num: Number,
    seg: () => '', toggle: () => '', placeSegs: () => {}
  });
  function render(stats, state = 'active') {
    S.dns = {enabled: true, config_valid: true, rules_verified: true, cleanup_pending: false,
      active: state === 'active', healthy: state === 'active', state, stats};
    page.paintDNS();
    return plain(body.innerHTML);
  }
  for (const state of ['active', 'failopen']) {
    const text = render({upstream: 10, upstream_success_rate: 0, selftests: 21, selftest_success_rate: 1}, state);
    assert(/设备转发成功率 0\.0%（10 次）/.test(text) && /自检成功率 100\.0%（21 次）/.test(text),
      '设备转发与自检必须分开，回退后仍能查看两种成功率 ' + text);
  }
  const idle = render({upstream: 0, upstream_success_rate: null, selftests: 2, selftest_success_rate: 0.5});
  assert(idle.includes('设备转发成功率 暂无样本') && idle.includes('自检成功率 50.0%'), '无样本不应显示设备转发失败');
  assert(!render({}).includes('成功率'), '旧版未报告成功率时不能猜测');
};

cases['dns-read-status'] = async function () {
  const S = { hotspot: {active:false} }, requests = [];
  const api = { writeGen:0, writeInFlight:0, get:path=>new Promise((resolve,reject)=>requests.push({resolve,reject})) };
  const h = loadSafe(js('settings'), ['dnsObservation','dnsSumTxt','paintDNS','loadDNS'], {
    S, api, ...load(js('core'),['num','errText','statusReader'],{S,api,statusReadSeq:0}),
    $:()=>null, DNS_ST:{}, esc:String
  });
  const active = { enabled:true, active:true, healthy:true, state:'active', rules_verified:true };
  for (const [input, expect] of [
    [{...active, enabled:false, cleanup_pending:true},'撤销待核验'],
    [{...active, state:'error', last_error:'计数不可读'},'计数不可读'],
    [{...active, state:'failopen'},'异常'],
    [{...active, rules_verified:undefined},'规则待核验'],
    [{...active, rules_verified:false},'规则待核验'],
    [{enabled:true,state:'yield_tproxy'},'让位'],
    [{enabled:true,state:'waiting_hotspot'},'等待热点'],
    [{ok:false,err:'读失败'},'未确认'],
    [null,'未确认']
  ]) {
    S.dns = input;
    const text = h.dnsSumTxt();
    assert(text.includes(expect) && !/已自动放行|运行中|未开启|默认关闭/.test(text),'DNS 核验信息被错误状态覆盖 ' + JSON.stringify(input) + ' ' + text);
  }
  S.dns = active;
  assert(h.dnsSumTxt().includes('运行中') && !h.dnsSumTxt().includes('今天'), '查询计数未上报不能显示为今日零次');
  const previous=h.loadDNS(), next=h.loadDNS();
  requests[1].resolve(active); await next; requests[0].reject(new Error('旧失败')); await previous;
  assert(S.dns.active && S.dns.rules_verified, '迟到的读取错误不应覆盖新状态');
  const lost=h.loadDNS(); requests[2].resolve({}); await lost;
  assert(h.dnsSumTxt().includes('未确认'), '空正文不能当成停用');
};

cases['dns-config-readback'] = function () {
  const S = {}, body = {setAttribute:()=>{}}, sum = {}, slot = {};
  const elements = {'#dns-body':body, '#dns-sum':sum, '#dns-toggle':slot};
  const page = loadSafe([js('settings'), js('settings_panel')], ['dnsObservation','dnsSumTxt','dnsToggleHtml','dnsTakeoverFold','paintDNS','val'], {
    S, ...load(js('core'),['toggle','num']), $:id=>elements[id], DNS_ST:{}, esc:String,
    sFold:(_id,_gi,_title,summary,_body,toggle)=>summary + toggle, seg:()=>'', placeSegs:()=>{}
  });
  const active = {ok:true, config_valid:true, enabled:true, state:'active', active:true, healthy:true, rules_verified:true, cleanup_pending:false};
  S.dns = active;
  page.paintDNS();
  assert(/运行中/.test(sum.textContent) && /aria-checked="true"/.test(slot.innerHTML), '正常接管应显示已开启');
  for (const running of [true, false]) {
    S.dns = {...active, config_valid:false, enabled:false, state:'error', active:running, healthy:false};
    page.paintDNS();
    for (const view of [page.dnsTakeoverFold(), sum.textContent + slot.innerHTML]) {
      assert(/配置未确认/.test(view) && /重新读取/.test(view) && !/关闭|role="switch"/.test(view), '读错时不能把默认值显示为关闭 ' + view);
    }
    assert(body.innerHTML.includes('data-act="dns-read"') && !/data-set=/.test(body.innerHTML), '读错后保留重读入口，隐藏依赖配置的控制项');
  }
  S.dns = active;
  page.paintDNS();
  assert(/运行中/.test(sum.textContent) && /aria-checked="true"/.test(slot.innerHTML), '重读成功后恢复已开启的开关');
  S.dns = {...active, enabled:false, active:false, healthy:false, state:'off'};
  page.paintDNS();
  assert(/已关闭.*撤销已核验/.test(sum.textContent) && /aria-checked="false"/.test(slot.innerHTML), '明确停用应显示关闭和撤销核验结果');
};

cases['alert-readback-precision'] = function () {
  const S = { alertCfg: { enabled:true, monthly_quota:{enabled:false,limit_bytes:0},
    unknown_device:{enabled:true,min_interval_sec:1800}, anomaly_traffic:{enabled:false,min_bytes:0} } };
  const values = { 'aq-gb':'0.01', 'aq-pct':'99', 'ud-qs':'23', 'ud-qe':'7', 'ud-iv':'30', 'aa-ratio':'0.05', 'aa-mb':'0' };
  const h = loadSafe([js('settings'), js('settings_panel')], ['alertQuotaGB','alertParams','alertValuesConfirmed'], {
    ...load(js('core'), ['fieldNumber']), S, $:id=>({value:values[id.slice(1)]})
  });
  for (const [bytes,text] of [[10737418,'0.01'],[96636764,'0.09'],[1342177280,'1.25'],[10995116277760,'10240']]) {
    assert(h.alertQuotaGB(bytes) === text,'额度显示应恢复最短原值 ' + text);
  }
  // 固定种子检查以前后端一致的字节数回写旧额度，也覆盖十进制并不整除的值。
  let seed = 20261213;
  for (let i=0;i<2048;i++) {
    seed=(Math.imul(1664525,seed)+1013904223)>>>0;
    const bytes=1+seed*2559;
    assert(Math.floor(Number(h.alertQuotaGB(bytes))*1073741824) === bytes,'往返丢失字节 ' + bytes);
  }
  const initial = h.alertParams('aq',true,true);
  assert(initial.limit_gb === '0.01' && initial.warn_pct === '99','首次开启月度配额需显式限额');
  const saved = {monthly_quota:{limit_bytes:10737418,warn_at_pct:99}};
  assert(h.alertValuesConfirmed(saved,initial),'截断字节后应与读回值一致');
  saved.monthly_quota.limit_bytes++;
  assert(!h.alertValuesConfirmed(saved,initial),'多出一个字节也不能声称读回相符');
  const aa = h.alertParams('aa',true,false);
  assert(aa.min_mb === '0' && aa.ratio === '0.05' && h.alertValuesConfirmed({anomaly_traffic:{min_bytes:0,ratio_threshold:0.05}},aa),'异常阈值 0 MB 应保留');
  const ud = h.alertParams('ud',true,false);
  assert(ud.quiet_start === '23' && ud.quiet_end === '7' && ud.min_interval_sec === '1800', '默认 23 至 7 点、半小时间隔');
  for (const sec of [1,59,75,1801,86399]) {
    values['ud-iv']=String(sec/60);
    assert(h.alertParams('ud',true,false).min_interval_sec === String(sec),'分钟数往返不得取整 ' + sec);
  }
  S.alertCfg.monthly_quota.limit_bytes=5368709;
  for (const [kind,key,input] of [['aq','aq-gb','0.009'],['aq','aq-gb','10241'],['aq','aq-pct','1.5'],['aq','aq-pct','100'],
    ['aa','aa-ratio','0'],['aa','aa-mb',''],['aa','aa-mb','-1'],['aa','aa-mb','1.5'],['ud','ud-qe','24'],['ud','ud-iv','0.001']]) {
    const prev=values[key]; values[key]=input;
    let error; try { h.alertParams(kind,true,false); } catch (e) { error=e; }
    assert(error,'非法输入未拦截 ' + key + '=' + input);
    assert(Object.keys(h.alertParams(kind,false,true)).sort().join() === 'enabled,section', '阈值无效也应允许关闭');
    values[key]=prev;
  }
};

cases['module-update-version-source'] = async function () {
  const elements={}, calls=[], storage={};
  let close, health;
  function el(id) {
    return elements[id] || (elements[id]={setAttribute(k,v){this[k]=v;},appendChild(n){this.button=n;}});
  }
  const page=loadSafe([js('settings_panel'),js('core')],['showModuleUpdate','cleanVer','moduleUpdateBuild','moduleUpdateCaption'],{
    HNC_UI_VER:'v6.2.0-rc.1', S:{live:{}}, managerChannelWrite:null, $:el, esc:s=>s, localControlAvailable:()=>false,
    sheet:(html,opt)=>{close=opt.onClose;el('#upd-source').textContent=html;},
    LS:{get:(k,d)=>storage[k]||d,set:(k,v)=>{storage[k]=v;}},
    api:{get:(path,q)=>path==='/api/health' ? Promise.resolve(health) : new Promise(resolve=>calls.push({path,channel:q.channel,resolve}))},
    document:{createElement:()=>({})},errText:e=>e.message
  });
  const title=()=>el('#upd-source').textContent;
  const result=()=>el('#upd-result').textContent;
  const choose=k=>el('#upd-'+k).onclick();
  const check=()=>{el('#upd-result').button=null;el('#upd-check').onclick();return calls[calls.length-1];};
  const answer=async(req,response)=>{req.resolve(health ? response : {rollback:null,...response});await new Promise(resolve=>setImmediate(resolve));};
  const stable={channel:'stable',version:'v6.1.1',version_code:6010001,current:'v6.2.0-rc.1',current_code:6019301};
  const dev={channel:'dev',version:'v6.2.0-rc.1',version_code:6019301,current:'v6.1.1',current_code:6010001,preview:true};
  page.showModuleUpdate();
  assert(!calls.length && /页面版本/.test(title()) && /待确认/.test(title()),'缺失后端版本时只标页面，不自动请求');
  choose('dev');
  const late=check();
  choose('stable');
  const now=check();
  assert(late.channel==='dev'&&now.channel==='stable'&&now.path==='/api/module_update','仅请求所选通道');
  await answer(now,stable);
  assert(/当前版本 v6\.2\.0-rc\.1/.test(title())&&/当前版本较新/.test(result())&&!el('#upd-result').button,'当前 RC 检查稳定版不应引导降级');
  const latest=[title(),result()];
  await answer(late,dev);
  assert(title()===latest[0]&&result()===latest[1],'晚到的 Dev 回复不得更改稳定版标题或结果');
  choose('dev');
  await answer(check(),dev);
  assert(/当前版本 v6\.1\.1/.test(title())&&/发现新版本.*预发布/.test(result()),'核对当前后端与通道预发布版');
  await answer(check(),{...dev,current:undefined,preview:undefined});
  assert(/页面版本/.test(title())&&/发现新版本.*预发布/.test(result()),'旧接口只返回版本码时保留比较并按标签识别预发布');
  await answer(check(),{...dev,current_code:0});
  assert(/待确认/.test(title())&&/^通道版本/.test(result()),'只有当前版本文本不能比较');
  await answer(check(),{...dev,current:undefined,current_version:'v6.1.1',preview:undefined,prerelease:true});
  assert(/当前版本 v6\.1\.1/.test(title())&&/预发布/.test(result()),'兼容旧接口来源字段');
  const repo='https://github.com/lcx08091-source/hnc-v6/releases/';
  await answer(check(),{...dev,download_url:repo+'download/v6.1.1/HNC-v6_1_1-arm64.zip'});
  assert(!el('#upd-result').button,'其他版本的安装包链接不得展示');
  for(const abi of ['arm64','armv7']){
    await answer(check(),{...dev,download_url:repo+'download/v6.2.0-rc.1/HNC-v6_2_0-rc_1-'+abi+'.zip'});
    assert(/安装包/.test(el('#upd-result').button.textContent),'已确认版本的两个 ABI 链接均可复制');
  }
  await answer(check(),{...dev,release_url:repo+'tag/v6.2.0-rc.1'});
  assert(/发布页/.test(el('#upd-result').button.textContent),'无匹配安装包时保留该版本的发布页');
  const rc2={...dev,version:'v6.2.0-rc.2',version_code:6019302,current:'v6.2.0-rc.1',current_code:6019301};
  for(const abi of ['arm64','armv7']){
    await answer(check(),{...rc2,download_url:repo+'download/v6.2.0-rc.2/HNC-v6_2_0-rc_2-'+abi+'.zip'});
    assert(/发现新版本.*预发布/.test(result()) && /安装包/.test(el('#upd-result').button.textContent),'RC1 应识别 RC2 的对应安装包');
  }
  await answer(check(),{...rc2,current:rc2.version,current_code:rc2.version_code});
  assert(/已是最新版本/.test(result()) && !el('#upd-result').button,'已安装 RC2 时不可重复提示升级');
  await answer(check(),{...rc2,version_code:6019301});
  assert(!/发现新版本|已是最新/.test(result()),'版本码仍为 RC1 的 RC2 清单不能使用');
  const rc3={...dev,version:'v6.2.0-rc.3',version_code:6019303,current:rc2.version,current_code:rc2.version_code};
  for(const abi of ['arm64','armv7']){
    await answer(check(),{...rc3,download_url:repo+'download/v6.2.0-rc.3/HNC-v6_2_0-rc_3-'+abi+'.zip'});
    assert(/发现新版本.*预发布/.test(result()) && /安装包/.test(el('#upd-result').button.textContent),'RC2 应识别 RC3 对应的安装包');
  }
  await answer(check(),{...rc3,current:rc3.version,current_code:rc3.version_code});
  assert(/已是最新版本/.test(result()) && !el('#upd-result').button,'已安装 RC3 时不可重复提示升级');
  await answer(check(),{...rc3,version_code:6019302});
  assert(!/发现新版本|已是最新/.test(result()),'版本码仍为 RC2 的 RC3 清单不能使用');
  const rc4={...dev,version:'v6.2.0-rc.4',version_code:6019304,current:rc3.version,current_code:rc3.version_code};
  const rc5={...dev,version:'v6.2.0-rc.5',version_code:6019305,current:rc4.version,current_code:rc4.version_code};
  const candidates=[
    {release:rc4,filename:'HNC-v6_2_0-rc_4',older:[stable,dev,rc2,rc3]},
    {release:rc5,filename:'HNC-v6_2_0-rc_5',older:[stable,dev,rc2,rc3,rc4]}
  ];
  let copied;
  page.copyText=async link=>{copied=link;return true;};
  page.toast=()=>{};
  for(const {release,filename,older} of candidates){
    for(const from of older){
      for(const abi of ['arm64','armv7']){
        const url=repo+'download/'+release.version+'/'+filename+'-'+abi+'.zip';
        await answer(check(),{...release,current:from.version,current_code:from.version_code,download_url:url});
        assert(title().includes('当前版本 '+from.version) && result().includes('发现新版本 '+release.version+'（预发布）'),from.version+' 应提示升级 '+release.version);
        copied=null;
        el('#upd-result').button.onclick();
        assert(copied===url,release.version+' 安装包链接必须匹配 '+abi);
      }
    }
    await answer(check(),{...release,current:release.version,current_code:release.version_code});
    assert(/已是最新版本/.test(result()) && !el('#upd-result').button,'已安装 '+release.version+' 时不可重复提示升级');
    await answer(check(),{...release,version_code:release.current_code,release_url:repo+'tag/'+release.version});
    assert(/更新信息不完整或与通道不符/.test(result()) && !el('#upd-result').button,release.version+' 不得复用 '+release.current+' 的版本码');
  }
  await answer(check(),{...rc5,download_url:repo+'download/v6.2.0-rc.5/HNC-v6_2_0-rc_4-arm64.zip'});
  assert(!el('#upd-result').button,'RC5 不得展示 RC4 安装包');
  await answer(check(),{...rc4,current:rc5.version,current_code:rc5.version_code,release_url:repo+'tag/'+rc4.version});
  assert(/当前版本较新/.test(result()) && !el('#upd-result').button,'已安装 RC5 时旧 Dev 清单不得引导降级');
  await answer(check(),{...dev,preview:false});
  assert(!/发现新版本|已是最新/.test(result()),'标签与预发布标记冲突时不声称发现可用版本');
  await answer(check(),{...dev,version_code:6019101});
  assert(!/发现新版本|已是最新/.test(result()),'版本码与标签矛盾不应提示升级');
  choose('stable');
  await answer(check(),{...dev,channel:'stable'});
  assert(!/发现新版本|已是最新/.test(result()),'稳定通道不能显示候选版更新');
  for(const {release} of candidates){
    await answer(check(),{...release,channel:'stable',release_url:repo+'tag/'+release.version});
    assert(/更新信息不完整或与通道不符/.test(result()) && !el('#upd-result').button,'稳定通道必须拒绝 '+release.version);
    await answer(check(),{...stable,current:release.version,current_code:release.version_code,release_url:repo+'tag/'+stable.version});
    assert(/当前版本较新/.test(result()) && !el('#upd-result').button,release.version+' 检查稳定通道不得引导降级');
  }
  for(const channel of ['dev','stable']){
    choose(channel);
    const final={channel,version:'v6.2.0',version_code:6020000,preview:false};
    for(const from of [stable,dev,rc2,rc3,rc4,rc5]){
      for(const abi of ['arm64','armv7']){
        const url=repo+'download/v6.2.0/HNC-v6_2_0-'+abi+'.zip';
        await answer(check(),{...final,current:from.version,current_code:from.version_code,download_url:url});
        assert(result().includes('发现新版本 v6.2.0（正式版）'),from.version+' 应提示升级至正式版');
        copied=null;
        el('#upd-result').button.onclick();
        assert(copied===url,channel+' 正式包链接必须匹配 '+abi);
      }
    }
    await answer(check(),{...final,current:final.version,current_code:final.version_code});
    assert(/已是最新版本/.test(result())&&!el('#upd-result').button,'已安装正式版时不可重复提示升级');
  }
  choose('dev');
  const failed={...rc2,download_url:repo+'download/v6.2.0-rc.2/HNC-v6_2_0-rc_2-arm64.zip'};
  const rollback={record_id:'a',rolled:true,action:'rolled_back',pinned:true,from:'6019302',to:'6019301'};
  for(const acknowledged of [false,true]){
    const rb={...rollback,acknowledged};
    for(const abi of ['arm64','armv7']){
      const update={...failed,download_url:failed.download_url.replace('-arm64','-'+abi)};
      await answer(check(),{...update,rollback:rb});
      assert(/回退/.test(result()) && !/发现新版本/.test(result()) && !el('#upd-result').button,'确认前后均不推荐已触发回退的失败包');
      health={version_code:rc2.current_code,rollback:rb};
      await answer(check(),update);
      assert(/回退/.test(result()) && !el('#upd-result').button,'退回旧服务时从同一后端的探活核对钉住版本');
      health={version_code:rc3.current_code,rollback:rb};
      await answer(check(),update);
      assert(!el('#upd-result').button && /重新检查/.test(result()),'跨版本探活不得用于推荐');
      health=null;
    }
  }
  for(const rb of [{...rollback,pinned:false},{...rollback,to:'6010001'},{...rollback,action:'recorded_only'}]){
    await answer(check(),{...failed,rollback:rb});
    assert(/发现新版本/.test(result()) && el('#upd-result').button,'不完整的回退证据不阻止更新');
  }
  await answer(check(),{...rc3,current:rc2.current,current_code:rc2.current_code,rollback,release_url:repo+'tag/'+rc3.version});
  assert(/发现新版本/.test(result()) && el('#upd-result').button,'新的更高版本仍可安装');
  choose('stable');
  const closed=check();
  close(); page.showModuleUpdate();
  const reopened=title();
  await answer(closed,stable);
  assert(title()===reopened&&el('#upd-stable')['aria-pressed']==='true','保留检查偏好，已关弹层不能影响新页面');
};

cases['stale-cleanup-setting'] = async function () {
  const writes=[], input={value:'',isConnected:true,hasAttribute:()=>false};
  const S={page:'settings',cfg:{stale_rule_ttl_days:30}};
  let current=30, reads=0, note='', mode='save';
  const api={writeGen:0,action:async(action,params)=>{
    writes.push({action,params});
    if(mode==='offline')throw new Error('连接中断');
    current=mode==='compete'?18:Number(params.days);
    return {ok:true};
  }};
  const page=loadSafe([js('settings'), js('settings_panel')],['saveStaleTTL','saveHotspotConfig','readAfterSettingChange'],{
    S,api,hotspotSettingsBusy:false,$:id=>id==='#ttl-days'?input:null,backgroundReadsAllowed:()=>true,
    configSnapshotValid:()=>true,renderSettings:()=>{},toast:t=>{note=t;},clearDirtyInputs:()=>{},errText:e=>e.message,
    loadConfig:async()=>{ reads++;return S.cfg={stale_rule_ttl_days:current}; }
  });
  for(input.value of ['0.3','1.8','','-1','1e2','3651']) {
    await page.saveStaleTTL();
    assert(/整数/.test(note)&&!writes.length&&!reads,'非法天数不能通过舍入或默认值开启或关闭自动清理');
  }
  for(input.value of ['1','3650','0','30']){
    const n=writes.length;
    assert(await page.saveStaleTTL(),'合法天数应能保存');
    const w=writes[n];
    assert(writes.length===n+1&&w.action==='stale_ttl_set'&&Object.keys(w.params).join()==='days'&&w.params.days===input.value,'仅提交本次期限');
    assert(S.cfg.stale_rule_ttl_days===Number(input.value)&&/已保存/.test(note)&&!/已清理|已删除/.test(note),'回读证实保存后只确认配置');
  }
  input.value='19';
  current=17;
  assert(!await page.saveStaleTTL()&&writes.length===4&&/已有其他修改/.test(note),'提交前发现另一端更改期限应保留其修改');
  mode='compete';
  assert(!await page.saveStaleTTL()&&writes.length===5&&S.cfg.stale_rule_ttl_days===18&&/不一致/.test(note),'另一端写入覆盖请求时应提示核对');
  mode='offline';
  const before=reads;
  assert(!await page.saveStaleTTL()&&writes.length===6&&reads===before+2&&/未确认/.test(note),'断连后只回读，不自动重提');
};

cases['hotspot-autostart-isolation'] = async function () {
  // 旧版强制回填缓存的自启值。自启在另一端被修改后，应按 API 的“未传字段保留”约定处理。
  for (const active of [false,true]) {
    const live={hotspot_autostart:active,hotspot_ssid:'ap',hotspot_delay_sec:60};
    const S={page:'settings',cfg:{...live,hotspot_autostart:!active}};
    const input=(initial,value=initial)=>({value,isConnected:true,getAttribute:k=>k==='value'?initial:null,hasAttribute:()=>false});
    const data={'#hs-delay':input('60','0'),'#hs-ssid':input('ap'),'#hs-pass':input('')},writes=[];
    const api={writeGen:0,action:async(name,params)=>{
      writes.push({name,params});
      if('delay_sec' in params)live.hotspot_delay_sec=Number(params.delay_sec);
      if('autostart' in params)live.hotspot_autostart=params.autostart==='true';
      return {ok:true,status:'saved'};
    }};
    const config=loadSafe([js('settings'), js('settings_panel')],['hsSave','saveHotspotConfig','hotspotBytes','setToggleCfg','saveSetting','readAfterSettingChange'],{
      S,api,hotspotSettingsBusy:false,$:id=>data[id],backgroundReadsAllowed:()=>true,configSnapshotValid:()=>true,
      renderSettings:()=>{},toast:()=>{},clearDirtyInputs:()=>{},loadConfig:async()=>S.cfg={...live},busyWhile:(_,p)=>p
    });
    assert(await config.hsSave(),'保存延迟应能完成');
    assert(writes.length===1 && writes[0].name==='hotspot_save' && Object.keys(writes[0].params).join()==='delay_sec','未修改的自启与 SSID 不得提交');
    assert(live.hotspot_autostart===active && live.hotspot_delay_sec===0,'修改延迟不能恢复另一端已修改的自启值');
    const sw={getAttribute:()=>String(!active),hasAttribute:()=>true,setAttribute:()=>{},closest:()=>null};
    config.setToggleCfg('hs-auto',sw);
    await new Promise(resolve=>setImmediate(resolve));
    assert(writes.length===2 && writes[1].name==='hotspot_save' && Object.keys(writes[1].params).join()==='autostart','自启开关单独提交');
    assert(live.hotspot_autostart===!active && live.hotspot_delay_sec===0,'自启开启和关闭均不改变延迟');
    S.cfgError='读取失败';
    assert(!(await config.hsSave()) && writes.length===2,'来源缺失时不能以默认值覆盖已有设置');
  }
};

async function main() {
  const names = Object.keys(cases);
  if (which === '--list') { console.log(names.join(' ')); return; }
  const run = which === '__all__' ? names : [which];
  for (const n of run) {
    if (!cases[n]) fail('未知用例: ' + n);
    await cases[n]();
  }
}
let complete = false;
process.once('beforeExit', () => { if (!complete) fail('测试异步操作未完成'); });
main().then(() => { complete = true; }).catch((e) => { console.log('FAIL: ' + (e && e.stack || e)); process.exit(1); });
