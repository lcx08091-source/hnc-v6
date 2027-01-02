/* HNC WebUI · stats.js —— 分析页: 本月流量对账、流量统计、本机/热点流量(按 SIM)、DPI、未知应用发现 */
// 此视图与应用页一起加载，常驻状态和共享读数见 observations.js。
'use strict';

/* ═══ 本月流量 —— 与系统 NetworkStats 对账 ═══ */
var CAL_R = {
  disabled: '未对账（仅 HNC）', pending: '对账中', cycle_changed: '计费周期刚切换',
  local_ledger_unavailable: '本机账单不可读，已暂停对账',
  netstats_incomplete_cycle: '系统统计未覆盖本账期', netstats_parse_failed: '系统统计读取不完整'
};
function calHtml(r) {
  var c = r.calibration; if (!c || typeof c !== 'object') return '';
  var chip;
  if (c.stale) chip = '<span class="badge b-gray">' + (c.reason === 'cycle_changed' ? CAL_R.cycle_changed : '对账结果已过期') + '</span>';
  else if (c.low_volume) chip = '<span class="badge b-gray">对账样本不足</span>';
  else if (c.status === 'ok') chip = '<span class="badge b-ok">与系统统计一致' + (c.hnc_vs_netstats_pct != null ? ' · ' + calFmtPct(c.hnc_vs_netstats_pct) : '') + '</span>';
  else if (c.status === 'drift' && c.hnc_vs_netstats_pct != null) chip = '<span class="badge b-warn">与系统偏差 ' + calFmtPct(c.hnc_vs_netstats_pct) + '</span>';
  else chip = '<span class="badge b-gray"' + (c.reason ? ' title="' + esc(c.reason) + '"' : '') + '>' + (CAL_R[c.reason] || '系统统计不可用') + '</span>';
  var lines = !c.stale && Array.isArray(c.text_cn) ? c.text_cn : [];
  var hw = c.offload_kind === 'hw' && num(c.offload_gap_pct) >= 10;
  return '<div class="pu-cal">' + chip + '<span class="pu-ns">数据来源：' + (r.primary_source === 'netstats' ? '系统统计（按卡核对）' : 'HNC 自采') + (!c.stale && num(c.checked_at) ? ' · ' + ago(c.checked_at) + '对账' : '') + '</span></div>' +
    (lines.length ? '<div class="note warn">' + lines.map(esc).join('<br>') + (hw ? '<br>可在「设置 → 硬件加速兜底」核对转发状态。' : '') + '</div>' : '');
}
function calSimLine(r, sm) {
  var parts = [];
  if (sm.cycle_used_source === 'carrier_anchor') parts.push('已按掌厅账单校准');
  else if (sm.cycle_used_source === 'netstats_auto') parts.push('此卡已自动采用系统统计');
  if (sm.netstats_cycle_used != null) {
    var c = r.calibration || {}, ns = (c.netstats_cell_by_sim || []).filter(function (x) { return num(x.slot) === num(sm.slot); })[0];
    if (r.primary_source === 'netstats' && sm.hnc_cycle_used != null) parts.push('系统 NetworkStats ' + bytes(sm.netstats_cycle_used) + ' · HNC 网卡差分 ' + bytes(sm.hnc_cycle_used));
    else parts.push('系统统计 ' + bytes(sm.netstats_cycle_used) + (ns && ns.hnc_vs_netstats_pct != null ? ' · HNC ' + calFmtPct(ns.hnc_vs_netstats_pct) : ''));
  }
  return parts.length ? '<div class="pu-ns">' + parts.join(' · ') + '</div>' : '';
}

/* ═════════════════════ 分析页 · 流量统计(原版统计页) ═════════════════════ */
var RANGE_T = { today: '今日分时', week: '近 7 天', month: '近 30 天' };
function statsPreview(row) {
  return row.sim === true ? '模拟' : row.sim_included === true ? '含模拟' : '';
}
/* 统计基于可见的 iptables 计数器。应用用量读取 /api/app_usage 的连接表字节。 */
function loadStats(range, batch) {
  var current = statsReads[range], day = today();
  if (current && current.day === day && current.gen === api.writeGen) return current.promise;
  current = statsReads[range] = { day: day, gen: api.writeGen };
  var status = S.statsStatus || (S.statsStatus = {}), info = S.statsInfo || (S.statsInfo = {});
  status[range] = 'loading';
  info[range] = null;
  statsErrors[range] = '';
  S.stats[range] = null;
  function single() { return api.get('/api/stats', { source: 'legacy', range: range }, { timeout: 12000 }); }
  var read = batch ? batch.then(function (r) {
    if (statsReads[range] !== current || day !== today() || range === 'today') return r;
    if (r && r.included !== undefined) {
      var extra = r.included && r.included[range];
      if (extra && extra.available !== false && extra.range !== range) throw new Error('热点流量统计窗口不匹配');
      return extra;
    }
    // 旧后端忽略 include。只补读缺少的窗口，断连或切后台后不再追加请求。
    if (!r || (r.range && r.range !== 'today') || !Array.isArray(r.buckets) || document.hidden ||
        current.day !== today() || current.gen !== api.writeGen) return null;
    return single();
  }) : single();
  current.promise = read.then(function (r) {
    if (statsReads[range] !== current) return;
    if (day !== today() || current.gen !== api.writeGen) throw new Error('状态已变化，请重新读取统计');
    if (!r || r.ok === false || r.available === false ||
        (r.data_status != null && ['ok', 'empty', 'partial'].indexOf(r.data_status) < 0)) throw new Error('热点流量统计不可用');
    var total = 0;
    if ((r.range && r.range !== range) || !Array.isArray(r.buckets) || !r.buckets.every(function (b) {
      if (b && b.sampled === false) return true;
      if (!b || (b.sampled !== undefined && b.sampled !== true) || !Number.isSafeInteger(b.rx) || b.rx < 0 ||
          !Number.isSafeInteger(b.tx) || b.tx < 0) return false;
      total += b.rx + b.tx;
      return Number.isSafeInteger(total);
    })) throw new Error('热点流量统计不完整');
    info[range] = { pending: r.clock_pending === true, gap: r.counter_unverified === true, preview: statsPreview(r),
      end: typeof r.window_end === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(r.window_end) ? r.window_end : '' };
    if (info[range].preview && Number.isSafeInteger(r.sim_rx) && r.sim_rx >= 0 &&
        Number.isSafeInteger(r.sim_tx) && r.sim_tx >= 0 && r.sim_rx + r.sim_tx <= total) {
      info[range].previewBytes = '模拟流量 · 下行 ' + bytes(r.sim_rx) + ' · 上行 ' + bytes(r.sim_tx);
    }
    status[range] = r.data_status || 'ok';
    // 无采样的时段保留横轴位置，不能贡献总量或参与昨日比较。旧后端没有 sampled。
    S.stats[range] = r.data_status === 'empty' ? [] : r.buckets.map(function (b) {
      return b.sampled === false ? { label: b.label, sampled: false, rx: 0, tx: 0 } : b;
    });
  }).catch(function (e) {
    if (statsReads[range] !== current) return;
    status[range] = 'unavailable';
    statsErrors[range] = errText(e);
    S.stats[range] = null;
  }).then(function () {
    if (statsReads[range] === current) delete statsReads[range];
    return S.stats[range];
  });
  return current.promise;
}
// 套餐草稿可跨期保留，校准草稿只属于原账期。
function rememberPlanDraft(root) {
  var draft = [];
  $$('.pu-sim-editor input, #pu-set input', root).forEach(function (el) {
    var sent = puSaving && puSaving.fields.find(function (f) { return f.el === el; });
    if (!el.hasAttribute('data-dirty') && !(sent && el.value !== sent.draft)) return;
    // 未完成的数字和主动清空的 value 都是空串，保留原输入框才能区分。
    draft.push({ el: el, key: el.closest('label').dataset.mkey, submitted: sent && sent.submitted });
  });
  if (draft.length) root._planDraft = draft;
}
function restorePlanDraft(root) {
  var c = S.pu[S.puPeriod];
  if (!root._planDraft || !c || !c.r) return;
  root._planDraft.forEach(function (input) {
    var el = input.el, next = document.getElementById(el.id);
    if (!next || next === el || next.hasAttribute('data-dirty') || next.closest('label').dataset.mkey !== input.key) return;
    // 只接回基准未变或刚刚由本次提交更新的字段。
    if (next.defaultValue !== el.defaultValue) {
      if (next.defaultValue !== input.submitted || el.validity.badInput) return;
      el.defaultValue = next.defaultValue;
      el.dataset.dirtyBase = next.defaultValue;
    }
    markDirtyInput(el);
    next.replaceWith(el);
  });
  root._planDraft = null;
}
function renderStats(anim1) {
  var old = $('#aseg-body');
  var switching = old && old.classList.contains('focus-data') !== focusLayout();
  if (switching) rememberPlanDraft(old);
  // 诊断表单在三种版式中分属不同的父节点，保留手填时间、备注及正在加载的结果。
  var changingLayout = old && (switching || old.classList.contains('fd-stack') !== fusionLayout());
  var exportFold = changingLayout && S.aseg === 'dpi' && $('[data-foldkey="dpiexp"]', old);
  if (switching && S.puEditSlot && focusLayout()) S.open['fd-sims'] = true;
  var bodyClass = fusionLayout() ? 'focus-data fd-stack' : focusLayout() ? 'focus-surface focus-data' : 'subview';
  var h = '<div class="wrap">' + seg('aseg', [['stats', '流量账单'], ['dpi', 'DPI 与自训']], S.aseg) +
    '<div id="aseg-body" class="' + bodyClass + '">' + (S.aseg === 'stats' ? statsBody() : dpiBody()) + '</div></div>';
  var p = $('#p-stats'); if (!anim1 && p.firstElementChild) morph(p, h); else p.innerHTML = h;
  if (exportFold) {
    var slot = $('[data-foldkey="dpiexp"]', p);
    if (slot && slot !== exportFold) slot.replaceWith(exportFold);
  }
  placeSegs(p);
  if (switching) restorePlanDraft($('#aseg-body'));
  if (anim1) stagger($('.wrap', p));
  // 启动预绘、主题和屏幕尺寸变化都可能走到这里。只重画已有结果，
  // 数据读取由进入分析页或切换子页的入口负责。
  if (S.page !== 'stats' || !S.booted) return;
  if (S.aseg === 'stats') {
    if (S.statsStatus) { paintDay(); renderBars(); }
    paintStatsApps(); paintPU();
  } else paintDpi();
}
/* ═══ 本机 / 热点流量(按 SIM 卡、计费周期) ═══ */
var PU_C = { cell: 'var(--blue)', wifi: 'var(--cyan)', hotspot: 'var(--orange)', local: 'var(--green)' };
function phoneClockPending(c) {
  return !!(c && c.r && c.r.sources && c.r.sources.clock_pending);
}
function phoneCycleKey(r) {
  return r.cycle_start || r.cycle_start_date || r.cycle_end || '';
}
function phoneCycleEnded(c) {
  var end = c && c.r && num(c.r.cycle_end) * 1000;
  return !!(end && c.at < end && Date.now() >= end);
}
function loadPhoneUsage(period, force) {
  var cache = S.pu, c = cache[period], dk = new Date().toDateString();
  if (puRead && puRead.cache === cache && puRead.period === period && puRead.dk === dk) return puRead.promise;
  if (c && !c.err && !force && !phoneClockPending(c) && !phoneCycleEnded(c) && c.dk === dk && Date.now() >= c.at && Date.now() - c.at < 60000) {
    puRead = null;
    return Promise.resolve(c);
  }
  var slot = puRead = { cache: cache, period: period, dk: dk, at: Date.now() };
  slot.promise = api.get('/api/phone_usage', { period: period }, { timeout: 10000 }).then(function (r) {
    if (puRead !== slot || S.pu !== cache || dk !== new Date().toDateString()) return;
    var cfg = r && r.config;
    if (!cfg || r.ok === false || (r.period && r.period !== period) ||
        !Number.isInteger(cfg.billing_day) || cfg.billing_day < 1 || cfg.billing_day > 28 ||
        !Number.isInteger(cfg.warn_percent) || cfg.warn_percent < 1 || cfg.warn_percent > 100 ||
        !r.totals || !['cellular', 'wifi', 'hotspot', 'local'].every(function (k) {
          var t = r.totals[k]; return t && Number.isFinite(t.total) && t.total >= 0;
        })) throw new Error('套餐配置或流量统计不完整，请重新读取');
    var snapshot = JSON.stringify([r.cycle_start, r.cycle_start_date, r.cycle_end, cfg, r.sources && r.sources.clock_pending, r.sim_included]);
    Object.keys(cache).forEach(function (key) {
      if (cache[key].snapshot !== snapshot) delete cache[key];
    });
    S.puCfg = cfg;
    cache[period] = { at: slot.at, dk: dk, r: r, snapshot: snapshot };
  }).catch(function (e) {
    if (puRead !== slot || S.pu !== cache || dk !== new Date().toDateString()) return;
    S.puCfg = null;
    S.pu = {};
    S.pu[period] = { err: e && e.status === 404 ? '当前后端还没有本机流量统计（需要新版 hnc_httpd）' : errText(e) };
  }).then(function () {
    if (puRead === slot) {
      puRead = null;
      var st = $('#pu-set');
      if (st) st._filled = false;
    }
    return S.pu[period];
  });
  return slot.promise;
}
function parseYMD(s) {
  var m = /^(\d{4})-(\d{1,2})-(\d{1,2})$/.exec(String(s == null ? '' : s).trim());
  return m ? { y: +m[1], m: +m[2], d: +m[3] } : null;
}
function md(ts, minusOneDay) {
  var ymd = parseYMD(ts);
  if (ymd) {
    if (minusOneDay) {
      var prev = new Date(ymd.y, ymd.m - 1, ymd.d - 1, 12, 0, 0);
      return (prev.getMonth() + 1) + '/' + prev.getDate();
    }
    return ymd.m + '/' + ymd.d;
  }
  var sec = num(ts);
  if (!sec) return '';
  var d = new Date((minusOneDay ? sec - 86400 : sec) * 1000);
  return (d.getMonth() + 1) + '/' + d.getDate();
}
// Use one native range across the plot. It keeps horizontal tracking, touch
// cancellation, arrows, Home/End and screen-reader scrubbing on the same index.
// The description also points to visible readings because some Chromium
// WebViews expose only the numeric index as the accessible range value.
function focusTimeline(rows, clockPending) {
  if (!rows.length) return '<div class="note">这段时间还没有流量明细</div>';
  var peak = rows.reduce(function (best, x, i) { return x.t > rows[best].t ? i : best; }, 0);
  var n = rows.length, high = rows[peak].t;
  var selected = focusChartPick && focusChartPick.period === S.puPeriod ?
    rows.findIndex(function (x) { return x.l === focusChartPick.label; }) : -1;
  // Today can include zero-filled future hours. Start on a recorded interval,
  // but keep the user's selection even when its traffic really is zero.
  if (selected < 0) {
    selected = n - 1;
    while (selected > 0 && !(rows[selected].t > 0)) selected--;
  }
  var columns = [];
  if (!(high > 0)) return '<div class="note">这段时间没有记录到流量增量</div>';
  function series(v, tone) {
    return v > 0 ? '<i style="height:' + (100 * v / high).toFixed(2) + '%;background:' + tone + '"></i>' : '';
  }
  var hourly = S.puPeriod === 'today';
  var period = clockPending ? '上次可信日期对应的' : { today: '今天', cycle: '本计费周期', '7d': '近七天', '30d': '近三十天' }[S.puPeriod] || '';
  rows.forEach(function (x, i) {
    columns.push('<span class="fd-col' + (i === selected ? ' on' : '') + '" data-label="' + esc(x.l) +
      '" data-caption="' + esc(x.l + ' · ' + bytes(x.t)) + '" data-detail="' + esc(puIntervalText(x)) +
      '" data-cell="' + puCardBytes(x.cl) + '" data-wifi="' + puCardBytes(x.wl) + '" data-shared="' + bytes(x.hh) +
      '"' + (x.split ? '' : ' data-local="' + puCardBytes(x.local) + '"') + '>' +
      (x.split ? series(x.cl, 'var(--fd-cell)') + series(x.wl, 'var(--fd-wifi)') : series(x.local, PU_C.local)) +
      series(x.hh, 'var(--fd-hotspot)') + '</span>');
  });
  var x = rows[selected];
  return '<section class="fd-timeline" style="--samples:' + n + '" data-period="' + esc(S.puPeriod) + '">' +
    '<div class="fd-plot-title"><span class="fd-picked num" id="fd-selected">' + esc(rows[selected].l) + ' · ' + bytes(rows[selected].t) + '</span>' +
      '<span>峰值 ' + bytes(high) + '</span></div>' +
    '<div class="fd-plot">' + columns.join('') +
      '<input class="fd-scrub" type="range" min="0" max="' + (n - 1) + '" step="1" value="' + selected +
        '" aria-describedby="fd-selected fd-legend" aria-valuetext="' + esc(puIntervalText(x)) + '" aria-label="' + period + '流量，按' + (hourly ? '小时' : '日期') + '查看明细"></div>' +
    '<div class="fd-axis" aria-hidden="true">' + timeTicks(n, function (i) { return rows[i].l; }) + '</div>' +
    '<div class="fd-key" id="fd-legend"><span' + (x.split ? '' : ' hidden') + '>本机蜂窝 <b class="num">' + puCardBytes(x.cl) + '</b></span>' +
      '<span' + (x.split ? '' : ' hidden') + '>本机 Wi-Fi <b class="num">' + puCardBytes(x.wl) + '</b></span>' +
      '<span class="fd-local"' + (x.split ? ' hidden' : '') + '>本机合计 <b class="num">' + puCardBytes(x.local) + '</b></span>' +
      '<span>热点 <b class="num">' + bytes(x.hh) + '</b></span></div></section>';
}

function puIntervalText(x) {
  var date = S.puPeriod === 'today' ? x.l : x.l.replace(/^(\d+)-(\d+)$/, '$1 月 $2 日');
  var local = x.split ? '本机蜂窝约 ' + bytes(x.cl) + '，本机 Wi-Fi 约 ' + bytes(x.wl) : '本机合计 ' + puCardBytes(x.local);
  return date + '，合计 ' + bytes(x.t) + '，其中' + local + '，热点 ' + bytes(x.hh);
}

function puByteCount(n) { return Number.isSafeInteger(n) && n >= 0 ? n : null; }
function puCardBytes(n) { return puByteCount(n) == null ? '—' : bytes(n); }

// 卡片与编辑器使用同一配置精度。旧回包缺少配置或字节数不符时，以计费字节为准。
function puPlanLabel(plan, configured) {
  if (plan < 1073741824) return bytes(plan);
  var matches = Number.isFinite(configured) && Math.round(configured * 1073741824) === plan;
  return (matches ? configured : trim0(gb(plan).toFixed(2))) + ' GB';
}

// 与 puAlertDecision 对齐。used_pct 已舍入到一位小数，不能据此判定提醒或超额。
function puPlanProgress(sm, warn) {
  var plan = sm.plan_bytes, used = sm.cycle_used;
  var p = { slot: num(sm.slot), plan: puByteCount(plan), used: puByteCount(used) };
  if (!p.plan || p.used == null) return p;
  // 先拆商和余数，避免大套餐直接乘提醒比例时超出安全整数范围。
  var threshold = Math.floor(plan / 100) * warn + Math.ceil((plan % 100) * warn / 100);
  p.full = used >= plan;
  p.near = !p.full && used >= threshold;
  p.width = Math.min(100, used / plan * 100);
  var pct = Math.round(used * 1000 / plan) / 10;
  p.label = trim0(pct.toFixed(1)) + '%';
  if (pct === 0 && used > 0) p.label = '<0.1%';
  else if (!p.full && (pct === 100 || (!p.near && pct === warn))) p.label = '<' + p.label;
  else if (pct === 100 && used > plan) p.label = '>100%';
  return p;
}

function focusUsageOverview(totals, rows, plans, sections) {
  var up = totals('cellular') + totals('wifi');
  var selected = bytes(up).split(' '), phone = totals('local'), shared = totals('hotspot');
  var t = phone + shared;
  function pct(v) { return t > 0 ? ' · ' + Math.round(100 * v / t) + '%' : ''; }
  var plan = [], alarms = [];
  plans.forEach(function (p) {
    if (!p.label) return;
    var text = (sections.simulation ? '模拟预览 · ' : '') + '卡' + p.slot + ' ' + p.label;
    plan.push(text);
    if (p.near || p.full) alarms.push(esc(text) + (p.full ? ' 已达套餐上限' : ' 接近套餐上限'));
  });
  var summary = '<div class="fd-total fd-usage-total"><div class="num">' + selected[0] + ' <span>' + selected[1] + '</span></div>' +
    '<div class="fd-total-label">蜂窝与 Wi-Fi 合计</div></div>' +
    sections.simulation + focusTimeline(rows, sections.clockPending) +
    '<div class="fd-breakdown">' +
      '<button type="button" class="press" data-stats-host-jump="traffic" aria-label="本机约 ' + bytes(phone) + '，查看本机应用流量排行">' +
        '<span>本机估算' + pct(phone) + ico('right') + '</span><b class="num">' + bytes(phone) + '</b></button>' +
      '<div><span>热点' + pct(shared) + '</span><b class="num">' + bytes(shared) + '</b></div>' +
    '</div>' +
    (alarms.length ? '<div class="note warn">' + alarms.join('<br>') + '</div>' : '') +
    sections.warnings;
  var folds = focusDataFold('fd-sims', '套餐用量与校准', plan.join(' · '), sections.billing) +
    focusDataFold('fd-sources', '流量来源', '蜂窝 · Wi-Fi · 热点', sections.sources);
  return { summary: summary, folds: folds };
}

function puBodyParts() {
  var c = S.pu[S.puPeriod];
  if (!c) return { summary: '<div class="note">加载中…</div>' };
  if (c.err) return { summary: '<div class="note ' + (/新版/.test(c.err) ? '' : 'err') + '">' + esc(c.err) + '</div>' };
  var r = c.r || {}, cfg = r.config || {}, warn = num(cfg.warn_percent, 80), t = r.totals || {}, g = function (k) { return num(t[k] && t[k].total); };
  var cycStart = r.cycle_start_date ? md(r.cycle_start_date) : (r.cycle_start ? md(r.cycle_start) : '');
  var cycEnd = r.cycle_end_inclusive ? md(r.cycle_end_inclusive) : (r.cycle_end_date ? md(r.cycle_end_date, true) : (r.cycle_end ? md(num(r.cycle_end) - 1) : ''));
  var sinceRaw = r.since_date || (S.puPeriod !== 'today' && Array.isArray(r.by_day) && r.by_day[0] && r.by_day[0].date) || r.since;
  var focused = focusLayout();
  var simulation = r.sim_included === true ? '<div class="note">模拟预览 · 所选时段已计入模拟热点流量 ' +
    puCardBytes(r.sim_hotspot && r.sim_hotspot.total) + '。模拟量不计入真实账单和套餐告警。</div>' : '';
  var cycle = '<div class="pu-cyc">' + (cycStart ? '计费周期 ' + cycStart + ' – ' + cycEnd + ' · 每月 ' + num(r.billing_day || cfg.billing_day, 1) + ' 号起算' : '') + (r.billing_timezone ? ' · 计费时区 ' + esc(r.billing_timezone) : '') + (S.puPeriod !== 'cycle' && sinceRaw ? ' · 当前查看 ' + md(sinceRaw) + ' 起' : '') + '</div>';
  var calibration = calHtml(r);
  var rawMaxSlots = num(r.max_slots || r.modem_count || (r.sources && (r.sources.max_slots || r.sources.modem_count)));
  var maxSlots = rawMaxSlots > 0 ? rawMaxSlots : 2;
  var sims = (Array.isArray(r.by_sim) ? r.by_sim : []).filter(function (sm) {
    var slotN = num(sm && sm.slot);
    return slotN >= 1 && slotN <= (maxSlots || 2);
  });
  var cycleUnknown = puByteCount(r.unattributed_cycle_bytes), windowUnknown = puByteCount(r.unattributed_cell_bytes);
  var plans = sims.map(function (sm) { return puPlanProgress(sm, warn); });
  // 对账提示和校准说明会增减。按卡槽保留编辑器，只有校准输入随账期更换。
  var simCardsHtml = sims.length ? '<div data-mkey="pu-sims">' + sims.map(function (sm, i) {
    var slotN = num(sm.slot);
    var carrierStr = String(sm.carrier || '').trim();
    var customStr = String(sm.custom_name || '').trim();
    var lab = (simulation ? '模拟预览 · ' : '') + '卡' + slotN;
    if (carrierStr && customStr && customStr !== carrierStr) lab += ' · ' + carrierStr + '（' + customStr + '）';
    else if (carrierStr || customStr) lab += ' · ' + (carrierStr || customStr);
    var p = plans[i], plan = p.plan, used = p.used;
    var configured = cfg['plan_sim' + slotN + '_gb'];
    var planGB = plan != null && Math.round(configured * 1073741824) !== plan ? gb(plan) : num(configured);
    var canEdit = slotN === 1 || slotN === 2;
    var editing = canEdit && S.puEditSlot === slotN;
    var ancVal = slotN === 1 ? cfg.anchor_sim1_gb : cfg.anchor_sim2_gb;
    var editBtn = canEdit ? '<button type="button" class="pu-sim-act press" data-act="pu-sim-edit" data-slot="' + slotN + '">' + (editing ? '收起' : (plan ? '改套餐 · 校准' : '+ 设套餐')) + '</button>' : '';
    var editorHtml = editing ? (
      '<div class="pu-sim-editor" data-sim-box="' + slotN + '" data-mkey="pu-editor-' + slotN + '">' +
        '<div class="note" style="font-weight:600;color:var(--text-1)">快捷设定卡' + slotN + ' 月套餐容量（0 = 不设上限）</div>' +
        '<div class="pu-pre-chips">' + [0, 30, 50, 100, 200, 300].map(function (g0) {
          return '<button type="button" class="press" data-pu-pre="' + g0 + '" data-slot="' + slotN + '">' + (g0 ? g0 + ' GB' : '不设套餐') + '</button>';
        }).join('') + '</div>' +
        '<div class="grid2">' +
          '<label class="field">卡' + slotN + ' 套餐上限<span class="box"><input type="number" min="0" max="100000" step="any" inputmode="decimal" id="pu-in-plan-' + slotN + '" value="' + (planGB || '') + '" placeholder="填 0 为不限"><span class="u">GB</span></span></label>' +
          '<label class="field">每月计费日<span class="box"><input type="number" min="1" max="28" inputmode="numeric" id="pu-in-bd-' + slotN + '" value="' + num(cfg.billing_day, 1) + '"><span class="u">号</span></span></label>' +
        '</div>' +
        '<label class="field" data-mkey="anchor:' + esc(phoneCycleKey(r)) + '">运营商掌厅当前已用校准（可选，解决免流包或半途装机误差）<span class="box"><input type="number" min="0" max="100000" step="any" inputmode="decimal" id="pu-in-anc-' + slotN + '" value="' + (ancVal != null && isFinite(Number(ancVal)) && Number(ancVal) >= 0 ? String(num(ancVal)) : '') + '" placeholder="留空自动统计"><span class="u">GB</span></span></label>' +
        '<div class="btns"><button type="button" class="btn sec press" data-act="pu-sim-edit" data-slot="0">取消</button><button type="button" class="btn pri press" data-act="pu-inline-save" data-slot="' + slotN + '">保存卡' + slotN + ' 设置</button></div>' +
      '</div>'
    ) : '';
    var usage;
    if (used == null || plan == null) {
      usage = '<div class="note">' + (used == null ? '本期用量' : '套餐上限') + '暂不可用，请重新读取</div>';
    } else if (plan === 0) {
      usage = '<div class="note">本期已用 ' + bytes(used) + ' · 点上方「+ 设套餐」一键配置套餐容量与免流校准</div>';
    } else {
      var detail = used === plan ? '已达套餐上限' : p.full ? '已超出套餐 ' + bytes(used - plan) : (r.sources && r.sources.history_incomplete ? '按现有记录剩余 ' : '剩余 ') + bytes(plan - used);
      usage = '<div class="pbar' + (p.full ? ' over' : p.near ? ' warn' : '') + '"><i style="width:' + p.width + '%"></i></div>' +
        '<div class="note' + (p.full ? ' err' : p.near ? ' warn' : '') + '">本期已用 ' + esc(p.label) + ' · ' + detail + '</div>';
    }
    return '<div class="pu-sim"><div class="h"><span class="n">' + ico('sim') + ' ' + esc(lab) + (sm.is_default_data ? '<span class="badge b-acc">上网卡</span>' : '') + editBtn + '</span><span class="v num" style="min-width:0;white-space:normal;word-break:break-word">' + puCardBytes(used) +
      (plan ? '<span style="color:var(--text-3);font-weight:500"> / ' + puPlanLabel(plan, configured) + '</span>' : plan === 0 ? '<span style="color:var(--text-3);font-size:12px;font-weight:500"> · 未设套餐</span>' : '') + '</span></div>' +
      usage + calSimLine(r, sm) +
      '<div class="note">' + (S.puPeriod === 'cycle' ? '' : '所选时段 ' + puCardBytes(sm.total) + ' · ') + '其中热点分摊 ' + puCardBytes(sm.hotspot_total) + '</div>' + editorHtml + '</div>';
  }).join('') + '</div>' : '<div class="note">这段时间还没有蜂窝流量记录</div>';
  var unknown = [];
  if (windowUnknown > 0 && (S.puPeriod !== 'cycle' || cycleUnknown == null)) {
    unknown.push('所选时段原始记录中未归属卡槽的蜂窝流量 ' + bytes(windowUnknown) + '，对账后可能已分配到卡。');
  }
  if (cycleUnknown > 0 || (cycleUnknown === 0 && unknown.length)) {
    unknown.push('本账期未归属卡槽的蜂窝流量 ' + bytes(cycleUnknown) + '。');
  }
  var extra = unknown.length ? '<div class="note" style="margin-top:-4px">' + unknown.join('<br>') + '</div>' : '';
  var overview = '<div class="pu-tiles">' + [['蜂窝', g('cellular'), PU_C.cell], ['Wi-Fi', g('wifi'), PU_C.wifi], ['热点', g('hotspot'), PU_C.hotspot]].map(function (x) {
    return '<div class="pu-tile"><div class="l"><i style="background:' + x[2] + '"></i>' + x[0] + '</div><div class="v num">' + bytes(x[1]) + '</div></div>'; }).join('') + '</div>';
  var lo = g('local'), hs = g('hotspot'), tot = lo + hs;
  var via = r.hotspot_via || {}, vt = function (k) { return num(via[k] && via[k].total); };
  var route = (tot > 0 && (vt('cell') || vt('wifi')) ? '<div class="note" style="margin-top:6px">热点走的上游：蜂窝 ' + bytes(vt('cell')) + ' · Wi-Fi ' + bytes(vt('wifi')) + (vt('unknown') ? ' · 未知 ' + bytes(vt('unknown')) : '') + '</div>' : '');
  var split = focused ? '' : '<div>' +
    (tot > 0 ? '<div class="split" style="margin-bottom:8px"><i style="width:' + (lo / tot * 100).toFixed(1) + '%;background:' + PU_C.local + '"></i><i style="width:' + (hs / tot * 100).toFixed(1) + '%;background:' + PU_C.hotspot + '"></i></div>' : '') +
    '<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">' +
      '<button type="button" class="pu-tile press" data-stats-host-jump="traffic" title="点击查看本机应用前后台流量排行" style="text-align:left;cursor:pointer;width:100%">' +
        '<div class="l" style="justify-content:space-between"><span style="display:inline-flex;align-items:center;gap:5px"><i style="width:8px;height:8px;border-radius:2px;background:' + PU_C.local + '"></i>本机流量' + (tot > 0 ? ' · ' + Math.round(lo / tot * 100) + '%' : '') + '</span><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="opacity:.65;flex-shrink:0" aria-hidden="true"><path d="m9.5 6.5 5.5 5.5-5.5 5.5"/></svg></div>' +
        '<div class="v num">' + bytes(lo) + '</div>' +
        '<div style="font-size:11px;color:var(--text-3);margin-top:2px">查看应用后台耗流排行</div>' +
      '</button>' +
      '<div class="pu-tile">' +
        '<div class="l"><i style="background:' + PU_C.hotspot + '"></i>热点流量' + (tot > 0 ? ' · ' + Math.round(hs / tot * 100) + '%' : '') + '</div>' +
        '<div class="v num">' + bytes(hs) + '</div>' +
        '<div style="font-size:11px;color:var(--text-3);margin-top:2px">下挂设备共享合计</div>' +
      '</div>' +
    '</div>' +
    route +
  '</div>';
  // 只使用采样时逐方向扣除热点后记下的本机分量。旧小时保留合计，热点独立计量。
  var src = r.sources || {};
  var hourly = S.puPeriod === 'today' && Array.isArray(r.by_hour);
  var rows = (hourly ? r.by_hour : (r.by_day || [])).map(function (x) {
    var ymd = parseYMD(x.date);
    var label = hourly ? pad2(num(x.h)) + ':00' : ymd ? pad2(ymd.m) + '-' + pad2(ymd.d) : String(x.date || '').slice(5);
    var local = puByteCount(x.local), cell = puByteCount(x.local_cell), wifi = puByteCount(x.local_wifi);
    var split = cell != null && wifi != null && cell + wifi === local;
    var shared = num(x.hotspot);
    return { l: label, cl: split ? cell : null, wl: split ? wifi : null, local: local, split: split, hh: shared, t: num(local) + shared };
  });
  var chart = '';
  if (!focused && rows.length) {
    var mx = Math.max.apply(null, rows.map(function (x) { return x.t; }));
    var showSplit = rows.some(function (x) { return x.split && x.local > 0; });
    var showLocal = rows.some(function (x) { return !x.split && x.local > 0; });
    chart = '<div><div class="note" style="margin-bottom:6px">' + (hourly ? (src.clock_pending ? '按小时' : '今天每小时') : '每天') + ' · 峰值 ' + bytes(mx) + '</div><div class="stk">' + rows.map(function (x) {
      var f = function (v, col) { return v > 0 ? '<i style="height:' + (v / mx * 100).toFixed(2) + '%;background:' + col + '"></i>' : ''; };
      var title = esc(puIntervalText(x));
      return '<span class="c" role="img" aria-label="' + title + '" title="' + title + '">' +
        (x.split ? f(x.cl, PU_C.cell) + f(x.wl, PU_C.wifi) : f(x.local, PU_C.local)) + f(x.hh, PU_C.hotspot) + '</span>';
    }).join('') + '</div><div class="stk-ax">' + timeTicks(rows.length, function (i) { return rows[i].l; }) + '</div>' +
      '<div class="split-l" style="justify-content:flex-start;gap:12px;flex-wrap:wrap">' +
      (showSplit ? '<span><i style="background:' + PU_C.cell + '"></i>蜂窝（本机）</span><span><i style="background:' + PU_C.wifi + '"></i>Wi-Fi（本机）</span>' : '') +
      (showLocal ? '<span><i style="background:' + PU_C.local + '"></i>本机合计</span>' : '') +
      '<span><i style="background:' + PU_C.hotspot + '"></i>热点</span></div></div>';
  }
  var note = '<div class="note">本机 = 上游（蜂窝 + Wi-Fi）− 热点设备，是近似值；套餐百分比永远按计费周期算。' + (src.sim_detect && src.sim_detect !== 'ok' ? '当前暂未识别上网卡槽。' : '') + (src.error ? ' 采样出错：' + esc(src.error) : '') + '</div>';
  if (src.history_incomplete || src.history_note) note += '<div class="note warn">' + esc(src.history_note || '本机用量记录不完整，仅列已记录的部分。') + '</div>';
  if (src.date_note) note += '<div class="note warn">' + esc(src.date_note) + '</div>';
  if (src.clock_pending) note += '<div class="note warn">系统时间待确认，暂时显示上次可信日期的用量。</div>';
  if (focused) {
    var warnings = (src.sim_detect && src.sim_detect !== 'ok') || src.error || src.history_incomplete || src.history_note || src.date_note || src.clock_pending;
    var alert = r.calibration && (r.calibration.status !== 'ok' || r.calibration.stale || r.calibration.low_volume || (r.calibration.text_cn || []).length);
    return focusUsageOverview(g, rows, plans, {
      simulation: simulation, clockPending: src.clock_pending,
      warnings: (warnings ? note : '') + (alert ? calibration : '') + extra,
      sources: overview + route + (warnings ? '' : note),
      billing: cycle + (alert ? '' : calibration) + simCardsHtml
    });
  }
  return { summary: cycle + simulation + calibration + simCardsHtml + extra + overview + split + chart + note };
}
function puSetSummary() { var c = S.puCfg; if (!c) return ''; var a = ['每月 ' + num(c.billing_day, 1) + ' 号']; if (num(c.plan_sim1_gb)) a.push('卡1 ' + String(num(c.plan_sim1_gb)) + ' GB'); if (num(c.plan_sim2_gb)) a.push('卡2 ' + String(num(c.plan_sim2_gb)) + ' GB'); if (c.use_netstats === 'prefer') a.push('以系统为准'); else if (c.use_netstats === 'off') a.push('仅 HNC'); return a.join(' · '); }
function puSetHtml() {
  var c = S.puCfg;
  if (!c) return '<div class="note">套餐配置尚未读到，无法保存。若配置损坏，请在本机恢复原配置。</div>' +
    '<button class="btn sec press" data-act="pu-reload">重新读取</button>';
  return '<div class="grid2"><label class="field">计费日' + inp('pu-bd', c.billing_day || 1, '号', 'type="number" min="1" max="28" inputmode="numeric"') + '</label><label class="field">用到多少提醒' + inp('pu-warn', c.warn_percent || 80, '%', 'type="number" min="1" max="100" inputmode="numeric"') + '</label></div>' +
    '<div class="grid2"><label class="field">卡1 套餐' + inp('pu-p1', num(c.plan_sim1_gb) ? String(num(c.plan_sim1_gb)) : '', 'GB', 'type="number" min="0" max="100000" step="any" inputmode="decimal" placeholder="没有填 0"') + '</label><label class="field">卡2 套餐' + inp('pu-p2', num(c.plan_sim2_gb) ? String(num(c.plan_sim2_gb)) : '', 'GB', 'type="number" min="0" max="100000" step="any" inputmode="decimal" placeholder="没有填 0"') + '</label></div>' +
    '<div class="note">计费日填运营商每月重置流量的那天（1~28）。套餐填 0 = 不设，超过提醒比例会在告警里通知。</div><button class="btn pri press" data-act="pu-save">保存</button>' +
    (c.use_netstats != null ? '<div class="note" style="margin:6px 0 -2px;font-weight:600;color:var(--text-2)">数据来源</div>' + seg('pu-ns', [['auto', '自动'], ['prefer', '以系统为准'], ['off', '仅 HNC']], ['auto', 'prefer', 'off'].indexOf(c.use_netstats) >= 0 ? c.use_netstats : 'auto', 'small') +
      '<div class="note">自动模式优先用 HNC，必要时按卡切换到系统统计。选择「以系统为准」后，本期用量和提醒优先用系统统计，缺少有效数据时用 HNC。「仅 HNC」关闭系统对账。</div>' : '');
}
function paintPlanPreset() {
  var value = this.validity && this.validity.badInput ? NaN : Number(this.value), plan = Math.round(value * 1073741824);
  $$('[data-pu-pre]', this.closest('.pu-sim-editor')).forEach(function (button) {
    var preset = Number(button.dataset.puPre);
    button.classList.toggle('on', preset ? plan === preset * 1073741824 : value === 0);
  });
}
function paintPU() {
  // 切换时段可能先于保存回执读到新值，先更新已提交字段的基准，保留之后的输入。
  syncPuDrafts(puSaving, S.puCfg, false);
  // 切换时段时新数据还没回来 → 保留旧内容(变淡)而不是先换成「加载中…」再撑开, 避免整页上下跳; 回来后就地 morph
  var b = $('#pu-body'), folds = $('#pu-folds'), st = $('#pu-set');
  if (b) {
    var waiting = b._puCache === S.pu && !S.pu[S.puPeriod] && (folds || b).querySelector('.pu-tiles, .pu-sim-editor');
    b.style.opacity = waiting ? '.55' : '';
    if (folds) folds.style.opacity = b.style.opacity;
    if (!waiting) {
      if (b._puCache !== S.pu && (!S.pu[S.puPeriod] || S.pu[S.puPeriod].err)) rememberPlanDraft($('#aseg-body'));
      b._puCache = S.pu;
      var pending = phoneClockPending(S.pu[S.puPeriod]);
      setReading($('[data-seg="pu-period"] [data-v="today"]'), pending ? '1 天' : '今天');
      setReading($('[data-seg="pu-period"] [data-v="cycle"]'), pending ? '账期' : '本期');
      var parts = puBodyParts();
      morph(b, parts.summary);
      if (folds) morph(folds, parts.folds || '');
      if (st && !st._filled) {
        morph(st, puSetHtml()); st._filled = true; placeSegs(st);
      }
      restorePlanDraft($('#aseg-body'));
      var input = S.puEditSlot && $('#pu-in-plan-' + S.puEditSlot);
      if (input) {
        input.oninput = paintPlanPreset;
        paintPlanPreset.call(input);
      }
    }
  }
  var ss = $('#pu-set-s'); if (ss) ss.textContent = puSetSummary();
}
function refreshPU(force) { var seq = ++puRefreshSeq; paintPU(); return loadPhoneUsage(S.puPeriod, force).then(function () { if (seq === puRefreshSeq && S.page === 'stats' && S.aseg === 'stats') paintPU(); }); }
// 后端只修改请求中包含的字段。尤其不能在仅改套餐时重置运营商校准基点。
function puFormParams(slot, fields) {
  if (!S.puCfg) throw new Error('请先重新读取套餐配置');
  if (slot != null && slot !== 1 && slot !== 2) throw new Error('SIM 卡槽无效');
  var p = {};
  var field = function (id, key, label, max, blank) {
    var el = $('#' + id);
    if (!el || (el.validity && el.validity.badInput)) throw new Error(label + '输入无效');
    var raw = el.value.trim();
    var val = raw === '' && blank != null ? blank : Number(raw);
    if (blank == null && (!Number.isInteger(val) || val < 1 || val > max)) {
      throw new Error(label + '请输入 1 到 ' + max + ' 之间的整数');
    }
    if (blank != null && raw !== '' && (!Number.isFinite(val) || val < 0 || val > max)) {
      throw new Error(label + '请输入 0 到 ' + max + ' GB');
    }
    if (fields) fields.push({ key: key, el: el, draft: raw, blank: blank, submitted: val === blank ? '' : String(val) });
    var prev = el.defaultValue === '' ? blank : Number(el.defaultValue);
    if (el.dataset.dirty === '1' && prev !== val) p[key] = String(val);
  };
  if (slot == null) {
    field('pu-bd', 'billing_day', '计费日', 28);
    field('pu-warn', 'warn_percent', '提醒比例', 100);
    field('pu-p1', 'plan_sim1_gb', '卡1 套餐', 100000, 0);
    field('pu-p2', 'plan_sim2_gb', '卡2 套餐', 100000, 0);
  } else {
    field('pu-in-bd-' + slot, 'billing_day', '计费日', 28);
    field('pu-in-plan-' + slot, 'plan_sim' + slot + '_gb', '套餐', 100000, 0);
    field('pu-in-anc-' + slot, 'anchor_sim' + slot + '_gb', '校准值', 100000, -1);
  }
  return p;
}

// 数据来源、套餐和单卡编辑共享同一份配置。回读之前不改变选项或关闭编辑器。
var puSaving = null;
function syncPuDrafts(save, cfg, accepted) {
  if (!save || save.session !== S.dpiSession || !cfg) return;
  save.fields.forEach(function (f) {
    if (f.el.validity.badInput) return;
    var n = cfg[f.key];
    syncNumberDraft(f.el, f.draft, n === null ? f.blank : n, accepted, f.blank);
  });
}
function puSave(btn, slot, source) {
  var p, fields = [], session = S.dpiSession, failure;
  function active() {
    return session === S.dpiSession && S.page === 'stats' && S.aseg === 'stats' && backgroundReadsAllowed();
  }
  if (puSaving || puRead) { toast('正在核对套餐配置，请稍候', 'warn'); return; }
  if (!active() || !S.puCfg || !S.pu[S.puPeriod] || !S.pu[S.puPeriod].r) {
    toast('请先重新读取套餐配置', 'err'); return;
  }
  try { p = source ? { use_netstats: source } : puFormParams(slot, fields); }
  catch (e) { toast(errText(e), 'err'); return; }
  var keys = Object.keys(p);
  if (!keys.length) { toast('套餐设置没有变化'); return; }
  if (slot && p['anchor_sim' + slot + '_gb'] != null && phoneCycleEnded(S.pu[S.puPeriod])) {
    toast('计费周期已变化，请核对本期校准后再保存', 'warn');
    return refreshPU(true);
  }
  var cycle = phoneCycleKey(S.pu[S.puPeriod].r);
  var save = puSaving = { session: session, fields: fields.filter(function (f) { return f.key in p; }) };
  var task = api.action('phone_usage_set', p).catch(function (e) {
    failure = e;
  }).then(function () {
    if (session !== S.dpiSession) return;
    // 丢弃写入前各周期的快照和在途读取。离开账单后由下次进入负责重读。
    S.pu = {}; puRead = null; puRefreshSeq++;
    if (active()) return loadPhoneUsage(S.puPeriod, true).then(function () { return S.pu[S.puPeriod]; });
  });
  return busyWhile(btn, task).then(function (data) {
    if (session !== S.dpiSession) { puSaving = null; return; }
    var cfg = data && data.r && data.r.config;
    var accepted = !failure && cfg && keys.every(function (k) {
      if (k === 'use_netstats') return cfg[k] === p[k];
      if (k.indexOf('anchor_') === 0 && p[k] === '-1') return cfg[k] === null;
      return cfg[k] === Number(p[k]);
    });
    // 用户可能已继续输入，甚至切到另一张卡。只推进原表单中已提交字段的基准。
    var edits = fields.filter(function (f) { return !f.el.isConnected || f.el.value !== f.draft; });
    syncPuDrafts(save, cfg, accepted);
    if (accepted && slot && S.puEditSlot === slot && !edits.length) S.puEditSlot = 0;
    if (document.hidden && S.page === 'stats') S.pendingEntry = 'stats';
    // 后台不发起回读。先撤下未核对的表单，趁提交记录还在保存后续输入。
    if (active() || (!cfg && edits.length)) {
      if (!cfg && !puRead) S.puCfg = null;
      var st = $('#pu-set');
      if (st) st._filled = false;
      paintPU();
      if (!source && cfg) loadUsage().then(function () {
        var rk = $('#pu-dev-rank');
        if (rk && active()) morph(rk, hsMonthRankHtml());
      });
    }
    puSaving = null;
    if (failure) toast(errText(failure), 'err');
    else if (!cfg) toast('已提交，未能核对最新套餐配置，请重新读取', 'warn');
    else if (!accepted) toast('读回的套餐设置与提交值不一致，请核对', 'warn');
    else if (source) toast('流量数据来源：' + btn.textContent);
    else {
      var expired = false, pending = false;
      if (edits.length && (slot ? $('#pu-in-plan-' + slot) : btn.isConnected)) {
        // 同一编辑器内，跨期会换掉校准框。按重画后的表单判断还有哪些改动待保存。
        expired = cycle !== phoneCycleKey(data.r) && edits.some(function (f) {
          return f.key.indexOf('anchor_') === 0 && !f.el.isConnected && f.el.value !== f.draft;
        });
        try { pending = Object.keys(puFormParams(slot)).length > 0; }
        catch (_) { pending = true; } // 还没输入完整的草稿
      }
      toast((slot ? '已保存卡' + slot + ' 设置' : '已保存套餐设置') +
        (expired ? '，计费周期已变化，请重新核对校准' : '') + (pending ? '，后续修改待保存' : ''), expired ? 'warn' : '');
    }
  }).catch(function (e) { puSaving = null; toast(errText(e), 'err'); });
}
function billingPeriodChanged() {
  return S.billingDate !== today() || phoneCycleEnded(S.pu[S.puPeriod]);
}

function billingNeedsRead() {
  var now = Date.now(), c = S.pu[S.puPeriod], a = S.appUsage[RANGE_DAYS[S.statsRange]];
  function stale(at) { return !at || now < at || now - at >= 60000; }
  return billingPeriodChanged() || !!(S.statsInfo && S.statsInfo.today && S.statsInfo.today.pending) ||
    !!(S.usage && S.usage.clock_pending) || phoneClockPending(c) || !!(a && a.d && a.d.clock_pending) ||
    stale(S.usageAt) || stale(c && c.at) || stale(a && a.at);
}

function refreshBilling(force) {
  if (S.billingDate && billingPeriodChanged()) invalidateBillingReads();
  S.billingDate = today();
  updateStatsCounters(); refreshStats(); refreshPU(force); paintStatsApps();
  var updateRank = function () {
    if (S.page !== 'stats' || S.aseg !== 'stats') return;
    var rk = $('#pu-dev-rank'); if (rk) morph(rk, hsMonthRankHtml());
  };
  updateRank();
  loadUsage().then(function () { updateRank(); scheduleWpSceneSync(); });
}
function afterAseg() {
  if (S.aseg === 'stats') {
    refreshBilling(false);
  } else {
    S.dpiEntryTick = tickN; S.dpiEntryAt = performance.now();
    paintDpi(); loadDpi(true);
    if (S.open.deval) {
      if (S.eval && !S.eval.err && typeof paintEval === 'function') paintEval();
      else if (typeof loadEval === 'function') loadEval();
    }
    if (S.open.dpiexp && typeof loadExports === 'function') loadExports();
  }
}
function statsBody() {
  var focused = focusLayout(), fusion = fusionLayout();
  var counters = '<div class="' + (focused ? 'fd-counters' : 'counters') + '">' + counts().map(function (c) { return '<div class="' + (focused ? 'fd-count' : 'glass counter') + '" data-optic="digit"><div class="n num" data-cnt>' + c[0] + '</div><div class="l">' + c[1] + '</div></div>'; }).join('') + '</div>';
  var period = seg('pu-period', [['cycle', '本期'], ['today', '今天'], ['7d', '7天'], ['30d', '30天']], S.puPeriod, 'small');
  var periodHeader = '<header class="fd-title fd-period"><h2>总用量</h2>' + period + '</header>';
  // 计费编辑器保留相同的父节点和键，切换布局时只移动概览和图表。
  var parts = puBodyParts();
  var overview = '<div id="pu-body"' + (focused ? '' : ' style="display:grid;gap:12px"') + '>' + parts.summary + '</div>';
  var folds = focused ? '<div id="pu-folds">' + (parts.folds || '') + '</div>' : '';
  function planHtml(reports) {
    var cls = fusion ? 'focus-surface fd-reader fd-plan' : focused ? 'fd-plan' : 'glass pu';
    return '<div class="' + cls + '" data-mkey="phone-plan">' + (fusion ? '' : overview) + folds +
      '<div class="pu-set dfold' + (S.open.puset ? ' open' : '') + '" data-foldkey="puset">' +
        '<button class="ctrl-t dfold-h" data-act="fold" data-key="puset"><i style="background:var(--green)"></i>' +
          '<span class="dft">套餐与计费日</span><span class="dfs" id="pu-set-s">' + esc(puSetSummary()) + '</span>' + ico('chev', 'chev') + '</button>' +
        '<div class="fold"><div><div class="fold-in dfold-in" id="pu-set">' + puSetHtml() + '</div></div></div>' +
      '</div>' + (reports || '') + '</div>';
  }
  var source = '<div class="note" id="chart-source" style="margin:2px 4px 10px"></div>';
  var chart = '<div class="grid2"><div class="glass stat"><div class="l" id="day-rx-label">今日下行</div><div class="v num"><span id="day-rx">—</span><span class="u">GB</span></div><div class="tr" id="day-rx-tr">&nbsp;</div></div>' +
      '<div class="glass stat"><div class="l" id="day-tx-label">今日上行</div><div class="v num"><span id="day-tx">—</span><span class="u">GB</span></div><div class="tr" id="day-tx-tr">&nbsp;</div></div></div>' +
    '<div class="glass chart"><div class="chart-h"><h3 id="chart-title">' + RANGE_T[S.statsRange] + '</h3>' + seg('range', [['today', '分时'], ['week', '7d'], ['month', '30d']], S.statsRange, 'small') + '</div>' +
      '<div class="chart-plot"><div class="bars" id="bars"></div><div class="axis" id="axis"></div></div>' +
      '<div class="legend"><span><i style="background:var(--rx)"></i>下行</span><span><i style="background:var(--tx)"></i>上行</span><span style="margin-left:auto;color:var(--text-3)">点柱子看数值</span></div></div>';
  var breakdown = '<div class="sec"><span>按应用 <small id="st-apps-t">' + RANGE_T[S.statsRange] + ' · 可见流量</small></span></div><div class="glass" id="st-apps"' + (focused ? '' : ' style="padding:12px 14px"') + '><div class="note">加载中…</div></div>';
  var detail = '<div class="glass' + (S.open.detail ? ' open' : '') + '" id="detail"><button class="card-h" data-act="fold" data-key="detail"><span class="tx"><div class="t">流量明细</div><div class="s">只列有流量的时段 · 点开查看</div></span>' + ico('chev', 'chev') + '</button>' +
      '<div class="fold"><div><div class="fold-in tbl" id="tbl"></div></div></div></div>';
  var rank = '<div class="sec"><span>热点设备本期排行 <small>按计费周期</small></span><span class="r rk-legend"><i class="rk-dot on"></i>在线 <i class="rk-dot off"></i>离线</span></div>' +
    '<div class="glass" id="pu-dev-rank"' + (focused ? '' : ' style="padding:12px 14px"') + '>' + hsMonthRankHtml() + '</div>';
  if (focused) {
    var reports =
      '<section class="fd-history"><h2>热点趋势</h2>' + source + chart + detail + '</section>' +
      '<div class="fd-reports"><section class="fd-app-rank">' + breakdown + '</section>' +
      '<section class="fd-device-rank">' + counters + rank + '</section></div>';
    if (fusion) return '<div class="fd-hero">' + periodHeader + overview + '</div>' + planHtml(reports);
    return periodHeader + planHtml() + reports;
  }
  return counters + '<div class="sec"><span>流量用量 <small>本机 · 热点</small></span>' + period + '</div>' +
    planHtml() + source + chart + breakdown + detail + rank;
}
var RANGE_DAYS = { today: 1, week: 7, month: 30 };
/* 按应用的真实流量(横条): 未识别 / 局域网 / SDK·CDN 用灰色, 真应用彩色 */
function appUsageBars(r, max, view) {
  var history = appHistoryReading(r);
  var note = history.note ? '<div class="note' + (history.empty ? '' : ' warn') + '">' + esc(history.note) + '</div>' : '';
  if (r) note = appClockWarning(r) + note;
  if (history.coverage) note += '<div class="note">' + esc(history.coverage) + '</div>';
  if (r && num(r.pending_owner_flows) > 0) {
    note += '<div class="note warn">当前有 ' + num(r.pending_owner_flows) + ' 条连接来源未确认，可能包含本机连接，未计入设备用量。</div>';
  }
  if (history.unavailable || history.empty) return note;
  if (r.readable === false) {
    if (!r.history_status) return '<div class="note warn">读不到内核连接表，按应用统计不可用（总量统计不受影响）</div>';
    note += '<div class="note warn">当前连接表不可读，仅显示已保存的历史。</div>';
  }
  if (r.sim_included) {
    note += '<div class="note warn" data-mkey="aub-sim">' + (r.sim ? '全部为模拟流量' : '含模拟流量') +
      ' ↓ ' + bytes(r.sim_down) + ' · ↑ ' + bytes(r.sim_up) + '</div>';
  }
  var apps = (r.by_app || []).map(function (a) { return { id: a.id, preview: a.sim ? '模拟' : a.sim_included ? '含模拟 ' + bytes(num(a.sim_up) + num(a.sim_down)) : '', n: a.name || a.id, cat: a.category, v: num(a.up) + num(a.down), t: num(a.active_sec), inf: num(a.inferred_bytes), gray: a.id === '_unknown' || a.id === '_local' || a.sdk }; });
  var tot = num(r.total_up) + num(r.total_down);
  if (!tot) return note;
  if (view === 'hotspot' && focusLayout()) return note + focusHotspotRank(r, apps, history, tot, max);
  var top = apps.slice(0, max || 8), rest = sum(apps.slice(max || 8), function (a) { return a.v; }); if (rest > 0) top.push({ id: '_rest', n: '其他', v: rest, gray: true });
  var mx = Math.max.apply(null, top.map(function (a) { return a.v; }).concat([1])), unk = apps.filter(function (a) { return a.n === '未识别'; })[0], pal = activeHistColors();
  return note + '<div class="note" style="margin-bottom:6px;color:var(--text-2)" data-mkey="aub-sum">' + (history.partial ? '已记录' : '合计') + ' ↓ ' + bytes(r.total_down) + ' · ↑ ' + bytes(r.total_up) + (unk && !history.partial ? ' · 未识别占 ' + Math.round(unk.v / tot * 100) + '%' : '') + (num(r.inferred_bytes) > 0 ? ' · 其中 ' + bytes(r.inferred_bytes) + ' 为推测归属' : '') + '</div>' +
    top.map(function (a, i) { return '<div class="hbar" data-mkey="aub:' + esc(a.id || a.n || i) + '"><span class="n" style="color:var(--text-1);font-weight:600"' + (a.id === TUNNEL_ID ? ' title="VPN/代理隧道：隧道里的应用看不到，按协议特征归到这里"' : '') + '>' + appNmH(a.id, a.n) + (a.preview ? ' · ' + esc(a.preview) : '') + '</span><span><i class="b" style="display:block;width:' + Math.max(2, a.v / mx * 100).toFixed(1) + '%;background:' + (a.gray ? 'var(--text-3)' : pal[i % 8]) + ';animation-delay:' + i * 40 + 'ms"></i></span><span class="v" style="color:var(--text-2);min-width:0;white-space:normal">' + bytes(a.v) + (history.partial ? '' : ' · ' + (a.v / tot * 100).toFixed(0) + '%') + (a.t >= 60 && !a.gray && a.id !== TUNNEL_ID ? '<small style="color:var(--text-2)">使用 ' + fmtDur(a.t) + '</small>' : '') + (a.inf > 0 ? '<small style="color:var(--text-2)" title="目的地址没有域名，按同一时刻建连的应用推测">含推测 ' + bytes(a.inf) + '</small>' : '') + '</span></div>'; }).join('');
}
function paintStatsApps() {
  var el = $('#st-apps'); if (!el) return;
  var days = RANGE_DAYS[S.statsRange], c = S.appUsage[days];
  var range = c && c.d && c.d.clock_pending ? days + ' 天' : RANGE_T[S.statsRange];
  setReading($('#st-apps-t'), range + ' · 可见流量');
  if (!c) { morph(el, '<div class="note">加载中…</div>'); return; }
  var r = c.d;
  if (!r) { morph(el, '<div class="note err">' + esc(c.err || '加载失败') + '</div>'); return; }
  var h = appUsageBars(r, 8);
  morph(el, h || '<div class="note">' + (r.acct === false ? '内核连接字节计数还没打开，已尝试打开，新连接开始计入' : '这段时间还没有按应用统计的流量记录') + '</div>');
}
function refreshStats() {
  var seq = ++statsRefreshSeq, wantRange = S.statsRange;
  var ranges = wantRange === 'month' ? ['today', 'week', 'month'] : ['today', 'week'];
  var day = today(), missing = ranges.filter(function (range) {
    var slot = statsReads[range];
    return !slot || slot.day !== day || slot.gen !== api.writeGen;
  });
  // 同一个请求只读一次原始表和日表。各窗仍各自管理在途状态和错误。
  var batch = missing[0] === 'today' && missing.length > 1 ?
    api.get('/api/stats', { source: 'legacy', range: 'today', include: missing.slice(1).join(',') }, { timeout: 12000 }) : null;
  var reads = ranges.map(function (range) { return loadStats(range, batch); });
  paintDay(); renderBars();
  return Promise.all(reads)
    .then(function () {
      if (seq !== statsRefreshSeq || S.page !== 'stats' || S.aseg !== 'stats') return;
      if (document.hidden) { statsEntryPending = true; return; }
      paintDay(); renderBars();
      loadAppUsage(RANGE_DAYS[S.statsRange]).then(function () { if (seq === statsRefreshSeq) paintStatsApps(); });
    })
    .catch(function (e) { if (seq !== statsRefreshSeq) return; var b = $('#bars'); if (b) morph(b, '<div class="empty" style="position:absolute;inset:0;display:grid;place-items:center">' + esc(errText(e)) + '</div>'); });
}
function statsScale(n) {
  var units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'], i = 0, size = 1;
  while (n >= size * 1024 && i < units.length - 1) { size *= 1024; i++; }
  return { size: size, unit: units[i] };
}
function paintDay() {
  var t = S.stats.today || [], w = S.stats.week || [], status = S.statsStatus || {};
  var info = S.statsInfo || {}, day = info.today || {}, week = info.week || {};
  var remote = day.end && day.end !== today(), prior = remote ? '前一日' : '昨日';
  var label = day.end && (day.pending || remote) ? day.end.slice(5) : day.pending ? '上次记录' : '今日';
  var warning = day.pending ? '系统时间待确认' : day.gap ? '计数起点不完整' : '';
  var down = $('#day-rx-label'), up = $('#day-tx-label');
  var preview = day.preview ? ' · ' + day.preview : '';
  if (down) down.textContent = label + '下行' + preview;
  if (up) up.textContent = label + '上行' + preview;
  if (!t.some(function (b) { return b.sampled !== false; })) {
    ['rx', 'tx'].forEach(function (dir) {
      var value = $('#day-' + dir), trend = $('#day-' + dir + '-tr');
      var unit = $('#day-' + dir + ' + .u'); if (unit) unit.textContent = 'GB';
      if (value) {
        if (value._twRaf) { cancelAnimationFrame(value._twRaf); value._twRaf = 0; }
        value.textContent = '—';
      }
      if (trend) {
        trend.textContent = status.today === 'loading' ? '读取中…' : statsErrors.today ? '今日统计不可用' :
          (warning ? warning + '，' : '') + (status.today === 'partial' ? '记录不完整' : '暂无采样');
        trend.className = 'tr';
      }
    });
    return;
  }
  var rx = sum(t, function (b) { return num(b.rx); }), tx = sum(t, function (b) { return num(b.tx); });
  function amount(dir, n) {
    var value = gb(n), unit = 'GB', decimals = 2;
    var reference = n === 0 ? Math.max(rx, tx) : n;
    if (reference > 0 && gb(reference) < 0.01) {
      var scale = statsScale(reference);
      value = n / scale.size; unit = scale.unit; decimals = unit === 'MB' ? 1 : 0;
    }
    var u = $('#day-' + dir + ' + .u'); if (u) u.textContent = unit;
    tween($('#day-' + dir), value, decimals);
  }
  amount('rx', rx); amount('tx', tx);
  var y = w.length >= 2 && w[w.length - 2].sampled !== false ? w[w.length - 2] : null;
  var partial = warning || (status.today === 'partial' ? label + '仅含部分记录' :
    week.pending || (week.end && day.end && week.end !== day.end) ? '统计日期待核实' :
    week.gap ? '近 7 天计数起点不完整' : status.week === 'partial' ? '近 7 天仅含部分记录' :
    day.preview || (y && statsPreview(y)) ? '预览期间暂停比较' : '');
  [['#day-rx-tr', rx, y && num(y.rx)], ['#day-tx-tr', tx, y && num(y.tx)]].forEach(function (x) {
    var el = $(x[0]); if (!el) return;
    if (partial || !x[2]) {
      el.textContent = partial || prior + (statsErrors.week ? '统计不可用' : y ? '未记录增量' : '无数据');
      el.className = 'tr'; el.style.color = 'var(--text-3)'; return;
    }
    var pct = Math.round((x[1] - x[2]) / x[2] * 100); el.style.color = '';
    el.className = 'tr' + (pct < 0 ? ' dn' : ''); el.textContent = (pct >= 0 ? '↑ ' : '↓ ') + Math.abs(pct) + '% 较' + prior;
  });
}
function niceTop(v) { if (!(v > 0)) return 1; var p = Math.pow(10, Math.floor(Math.log10(v))), n = v / p, st = [1, 2, 2.5, 5, 10]; for (var i = 0; i < st.length; i++) if (n <= st[i]) return st[i] * p; return 10 * p; }
function renderBars() {
  var bars = $('#bars'); if (!bars) return;
  var data = S.stats[S.statsRange] || [], status = (S.statsStatus || {})[S.statsRange];
  var info = (S.statsInfo || {})[S.statsRange] || {};
  var partial = status === 'partial' || info.gap || info.pending;
  var title = S.statsRange === 'today' && info.end && info.end !== today() ? info.end.slice(5) + ' 分时' : RANGE_T[S.statsRange];
  if (info.pending) {
    var date = info.end ? (S.statsRange === 'today' ? '' : '截至 ') + info.end.slice(5) : '';
    title = (date ? date + ' · ' : '') + '系统时间待确认';
  } else title += info.gap ? ' · 起点不完整' : status === 'partial' ? ' · 部分记录' : '';
  $('#chart-title').textContent = title + (info.preview ? ' · ' + info.preview : '');
  var source = $('#chart-source');
  if (source) source.textContent = info.preview ?
    (info.previewBytes || '所选时段含模拟流量') + '。模拟部分不计入真实账单。' :
    '热点用量按可见的内核计数增量汇总，包含未识别应用。硬件分流或采样中断时可能漏计。';
  var tots = data.map(function (b) { return num(b.rx) + num(b.tx); }), mx = Math.max.apply(null, tots.concat([0]));
  if (!data.length || !mx) {
    var sampled = data.some(function (b) { return b.sampled !== false; });
    var note = esc(statsErrors[S.statsRange] || (status === 'loading' ? '读取中…' : sampled ? '该时段未记录到流量增量' : '暂无采样数据'));
    morph(bars, '<div class="empty" style="position:absolute;inset:0;display:grid;place-items:center">' + note + '</div>');
    morph($('#axis'), ''); var tb0 = $('#tbl'); if (tb0) morph(tb0, '<div class="empty">' + note + '</div>'); return;
  }
  var scale = statsScale(mx), top = niceTop(mx / scale.size), grid = '';
  [0, .5, 1].forEach(function (k) { grid += '<div class="gridl" style="bottom:' + (k * 100) + '%"></div><div class="gridt" style="bottom:calc(' + (k * 100) + '% - 6px)">' + trim0((top * k).toFixed(2)) + (k === 1 ? scale.unit[0] : '') + '</div>'; });
  morph(bars, grid + data.map(function (b, i) {
    var r = b.rx / scale.size / top * 100, t = b.tx / scale.size / top * 100;
    return '<div class="bcol" data-i="' + i + '" data-mkey="bc:' + i + '"><div class="bar tx" style="--i:' + i + ';height:' + (b.tx > 0 ? Math.max(t, .8) : 0).toFixed(2) + '%"></div><div class="bar rx" style="--i:' + i + ';height:' + (b.rx > 0 ? Math.max(r, .8) : 0).toFixed(2) + '%"></div></div>';
  }).join(''));
  morph($('#axis'), timeTicks(data.length, function (i) {
    var label = data[i].label, ymd = parseYMD(label);
    return ymd ? pad2(ymd.m) + '-' + pad2(ymd.d) : String(label).replace(/^\d{4}-/, '');
  }));
  var tot = sum(tots);
  morph($('#tbl'), '<table><thead><tr><th>' + (S.statsRange === 'today' ? '时段' : '日期') + '</th><th>下行</th><th>上行</th><th>合计</th>' +
    (partial ? '' : '<th>占比</th>') + '</tr></thead><tbody>' + data.map(function (b, i) {
      var s = tots[i]; if (!s) return '';
      var share = partial ? '' : '<td class="pct"><i style="width:' + (s / mx * 100).toFixed(0) + '%"></i><span>' + (s / tot * 100).toFixed(1) + '%</span></td>';
      var preview = statsPreview(b);
      return '<tr><td class="lb">' + esc(b.label) + (preview ? ' · ' + preview : '') + '</td><td>' + bytes(b.rx) + '</td><td>' + bytes(b.tx) + '</td><td>' + bytes(s) + '</td>' + share + '</tr>';
    }).join('') + '</tbody></table>');
}
function barTip(col) {
  var bars = $('#bars'), b = (S.stats[S.statsRange] || [])[+col.getAttribute('data-i')]; if (!b) return;
  bars.classList.add('picking'); col.classList.add('pk');
  var tip = document.createElement('div'); tip.className = 'btip';
  var preview = statsPreview(b);
  tip.innerHTML = b.sampled === false ? esc(b.label) + '<br>暂无采样' :
    esc(b.label) + (preview ? ' · ' + preview : '') + '<br><i style="background:var(--rx)"></i>下行 ' + bytes(b.rx) + '<br><i style="background:var(--tx)"></i>上行 ' + bytes(b.tx) + '<br>合计 ' + bytes(num(b.rx) + num(b.tx));
  var br = bars.getBoundingClientRect(), cr = col.getBoundingClientRect();
  tip.style.left = Math.min(Math.max(cr.left - br.left + cr.width / 2, 70), br.width - 70) + 'px';
  bars.appendChild(tip);
}

/* ═════════════════════ 分析页 · DPI ═════════════════════ */
var MODE_T = { ok: 'AF_PACKET 旁路抓包', af_packet: 'AF_PACKET 旁路抓包', conntrack: 'conntrack 连接表旁路', waiting: '等待热点拉起', rebinding: '重新绑定网卡中', unavailable: '抓包不可用', blind: '盲区（硬件旁路或受限）' };
function dpiProbeKey() {
  var hs = S.hotspot || {};
  return [api.writeGen, S.dpiSession, S.hotspotRev, hs.active, hs.iface, hs.ip].join('|');
}
function currentDpiProbe() {
  var key = dpiProbeKey();
  if (dpiProbeRead && (api.writeInFlight || dpiProbeRead.key !== key)) dpiProbeRead = null;
  if (api.writeInFlight || S.probeKey !== key) S.probe = null;
  return S.probe;
}
function loadDpiProbe(force) {
  var key = dpiProbeKey();
  if (!force && dpiProbeRead && dpiProbeRead.key === key) return dpiProbeRead.promise;
  var slot = dpiProbeRead = { key: key, start: Date.now() };
  function finish(r) {
    if (slot !== dpiProbeRead) return;
    dpiProbeRead = null;
    S.probe = null;
    if (key !== dpiProbeKey() || api.writeInFlight || !r || r.ok === false || r.available !== true) return;
    var p = r.probe;
    if (!p || typeof p !== 'object' || Array.isArray(p)) return;
    var fields = ['af_packet_available', 'conntrack_readable', 'netd_log_readable', 'tls_reassembly', 'ipv6_capture', 'offload_supported', 'offload_hint'];
    var known = fields.filter(function (k) { return Object.prototype.hasOwnProperty.call(p, k); });
    if (!known.length || known.some(function (k) { return typeof p[k] !== 'boolean'; })) return;
    if ('timestamp' in p && (!Number.isInteger(p.timestamp) || p.timestamp <= 0)) return;
    S.probe = p;
    S.probeKey = key;
    S.probeStart = slot.start;
  }
  slot.promise = api.getSafe('/api/dpi_probe', null, null).then(finish, function () { finish(null); });
  return slot.promise;
}
function loadDpi(full, force) {
  var ps = [loadDpiState()];
  if (full) {
    ps.push(loadDpiProbe(force));
    ps.push(loadDpiHist(S.dpiDays, force)); ps.push(loadAppUsage(S.dpiDays, force)); ps.push(loadDpiUnk(S.dpiDays, force));
    // /proc 扫描只跟完整刷新。临时失败退避，手动刷新和新连接可立即重试。
    if (KSU || S.procHealthOk !== false || (S.procRetryAt && (force || S.procSession !== S.dpiSession || Date.now() >= S.procRetryAt))) {
      ps.push(loadProcHealth());
    }
    ps.push(loadDisc());
    ps.push(loadSelfStudio());
  }
  return Promise.all(ps).then(function (results) { if (S.page === 'stats' && S.aseg === 'dpi') paintDpi(); paintAppsDot(); return results[0]; });
}
function loadDpiHist(days, force) {
  return loadUsageWindow('/api/dpi_history', S.dpiHist, days, force);
}
function dpiRebindFeedback(r, e) {
  r = r || {};
  var detail = typeof r.detail === 'string' ? r.detail : '', steps = r.steps || {};
  if (e && (e.status === 409 || e.status === 401 || e.status === 403)) return { text: detail || errText(e), tone: 'warn', skip: true };
  if (e && !e.status) return { text: '重绑结果未确认，请刷新核对 · ' + errText(e), tone: 'warn' };
  if (r.ok === true && r.status === 'verified' && steps.binding === 'verified') {
    return { text: detail || 'DPI 接口已核验，流量可见性请以新采样为准', tone: 'ok' };
  }
  if (r.ok === true && !r.status) return { text: '已提交 DPI 重绑，旧版未报告绑定结果', tone: 'warn' };
  var saved = steps.config === 'verified' && detail.indexOf('已保存') < 0 ? '接口偏好已保存 · ' : '';
  var pending = r.status === 'pending_sync', unsupported = r.status === 'unsupported' || steps.binding === 'unsupported';
  var title = pending ? 'DPI 重绑待同步' : unsupported ? '暂不支持重绑' : 'DPI 重绑未确认';
  return { text: saved + title + (detail ? ' · ' + detail : e ? ' · ' + errText(e) : ''),
    tone: pending || unsupported || saved || r.status === 'partial' || r.ok === true ? 'warn' : 'err' };
}
function rebindDpi(btn) {
  var action = api.action('dpi_rebind').then(function (r) { return dpiRebindFeedback(r); },
    function (e) { return dpiRebindFeedback(e.body, e); });
  return busyWhile(btn, action.then(function (result) {
    toast(result.text, result.tone);
    // 只读本次状态。重绑确认的是句柄，不代表已有新包，断连后也不重发写操作。
    if (!result.skip && backgroundReadsAllowed()) return loadDpi(false);
  })).catch(function (e) { toast('DPI 状态读取失败 · ' + errText(e), 'warn'); });
}
function loadProcHealth() {
  var session = S.dpiSession;
  if (S.procRead && S.procRead.session === session) return S.procRead.promise;
  var slot = S.procRead = { session: session };
  function finish(r) {
    if (slot !== S.procRead) return;
    S.procRead = null;
    if (session !== S.dpiSession) return;
    S.procSession = session;
    S.procHealthOk = !!r && r.ok !== false && typeof r.status === 'string' && !!r.status.trim();
    S.proc = S.procHealthOk ? r : null;
    S.procRetryAt = S.procHealthOk ? 0 : Date.now() + 30000;
  }
  slot.promise = api.get('/api/proc_health', null, { timeout: 9000 }).then(finish, function () { finish(null); });
  return slot.promise;
}
var HIST_COLORS_CYBER = ['#38BDF8', '#F59E0B', '#34D399', '#A78BFA', '#FB7185', '#2DD4BF', '#60A5FA', '#FBBF24'];
function activeHistColors() {
  var palette = S && S.style === 'cyber' ? HIST_COLORS_CYBER : HIST_COLORS;
  return palette.map(function (color, i) { return 'var(--chart-' + i + ',' + color + ')'; });
}
function hsMonthRankHtml() {
  if (S.usageUnavailable) return '<div class="note warn">本计费周期用量暂不可用，' +
    (S.usageNotice || '请检查结算日配置或稍后刷新') + '。</div>';
  var um = S.usage && S.usage.devices;
  if (!um) return '<div class="note">加载设备月度用量中…</div>';
  var partial = S.usage.data_status === 'partial' || !!S.usageNotice, keys = Object.keys(um);
  var note = S.usageNotice ? '<div class="note warn">' + S.usageNotice + '，仅列已核实用量。</div>' :
    partial ? '<div class="note warn">本期仅显示已读取的部分用量，暂不计算占比。</div>' : '';
  if (!S.devicesStale && (S.devices || []).some(function (d) { return d.counterGap && !d.sim; })) {
    partial = true;
    note += '<div class="note warn">仅见 IPv6 的设备暂未计量，合计用量可能偏低。</div>';
  }
  var real = [], simulated = [], realSeen = false;
  keys.forEach(function (mac) {
    var u = um[mac] || {}, sim = u.sim === true, v = num(u.rx) + num(u.tx);
    if (!sim) realSeen = true;
    if (v <= 0) return;
    // 模拟标记以本期账单为准。名单可能尚未到达，不能据此推断离线。
    var d = devBy(mac);
    if (d && (d.sim === true) !== sim) d = null;
    var known = d && !S.devicesStale && typeof d.online === 'boolean' &&
      (sim || !S.live || S.live.hotspot_state_available !== false);
    (sim ? simulated : real).push({ mac: mac, name: d && d.name || mac, online: known ? d.online : null, v: v });
  });
  function bars(list) {
    list.sort(function (a, b) { return b.v - a.v; });
    var mx = list[0].v, tot = sum(list, function (x) { return x.v; }), pal = activeHistColors();
    return list.slice(0, 8).map(function (x, i) {
      var known = x.online !== null;
      var tag = known ? 'button' : 'div';
      var link = known ? ' type="button" data-jump-mac="' + esc(x.mac) + '" title="' + (x.online ? '当前在线 · 点击定位到该设备' : '当前离线 · 点击定位到历史记录') + '"' : ' style="cursor:default"';
      return '<' + tag + link + ' class="hbar hbar-btn' + (known ? ' press' : '') + (x.online === false ? ' is-offline' : '') + '" data-mkey="hmr:' + esc(x.mac) + '">' +
        '<span class="n"><em class="rk-idx">0' + (i + 1) + '</em>' +
          (known ? '<i class="rk-dot ' + (x.online ? 'on' : 'off') + '" aria-hidden="true"></i>' : '') +
          '<span class="rk-nm">' + esc(x.name) + '</span></span>' +
        '<span><i class="b" style="display:block;width:' + Math.max(2, x.v / mx * 100).toFixed(1) + '%;background:' + pal[i % pal.length] + '"></i></span>' +
        '<span class="v">' + bytes(x.v) + (partial ? '' : ' · ' + Math.round(x.v / tot * 100) + '%') +
          (known ? '' : '<small>在线状态未知</small>') + '</span>' +
      '</' + tag + '>';
    }).join('');
  }
  if (!real.length) {
    if (partial && !simulated.length) return note + '<div class="note">暂无可列出的设备用量。</div>';
    note += partial ? '<div class="note">暂无可列出的真实设备用量。</div>' :
      '<div class="note">' + (realSeen && S.usage.data_status === 'ok' ? '本计费周期已记录真实设备用量合计 0 B' : '本计费周期暂无真实热点设备流量记录') + '</div>';
  } else {
    if (simulated.length) note += '<div class="note">真实热点设备</div>';
    note += bars(real);
  }
  if (simulated.length) note += '<div class="note">模拟设备 · 估算预览' + (partial ? '' : '（独立计算占比）') + '</div>' + bars(simulated);
  return note;
}

function dpiMethodsHtml() {
  return '<div class="dpi-algo-bar">' +
      '<span class="dpi-algo-pill"><b>域名线索</b> CNAME 回溯</span>' +
      '<span class="dpi-algo-pill"><b>时间线索</b> 突发关联</span>' +
      '<span class="dpi-algo-pill"><b>握手线索</b> TLSFP + QUIC 几何特征</span>' +
      '<span class="dpi-algo-pill"><b>实验训练</b> 原型未用于在线识别</span>' +
    '</div>';
}

function dpiBody() {
  var hero = '<div id="dpi-hero"' + (fusionLayout() ? ' class="fd-hero"' : '') + '></div>';
  var studio = '<div id="dpi-studio-slot"' + (fusionLayout() ? '' : ' style="margin-top:12px"') + '>' + (typeof selfStudioCardHtml === 'function' ? selfStudioCardHtml() : '') + '</div>';
  var evaluation = (typeof evalFold === 'function' ? '<div class="glass rows" style="margin-bottom:12px">' + evalFold() + '</div>' : '');
  var hist = seg('hist', [[1, '今日'], [3, '3 天'], [7, '7 天']], S.dpiDays, 'small');
  var clients = seg('dflt', [['all', '全部'], ['active', '活跃'], ['high', '高置信']], S.dpiFilter, 'small');
  var exports = typeof exportDiagBoxHtml === 'function' ? exportDiagBoxHtml() : '';
  if (focusLayout()) {
    var details = studio +
      '<button type="button" class="fd-link press" data-act="go-rules-hub">应用规则中心' + ico('right') + '</button>' +
      '<section class="fd-insights">' +
        focusDataFold('fd-history', '热点应用流量历史', '今天 · 3 天 · 7 天', hist + '<div id="dpi-hist"></div>') +
        focusDataFold('fd-clients', '客户端画像', '', clients + '<div id="dpi-clients"></div>') +
        focusDataFold('fd-ident', '终端型号识别', 'DHCP · mDNS · 指纹', '<div id="dpi-ident"></div>') +
        focusDataFold('fd-unmatched', '未识别流量', '', '<div id="dpi-unk2"></div>') +
        focusDataFold('fd-health', '引擎状态与识别自评', '',
          '<button type="button" class="linkish press" data-act="dpi-refresh">刷新状态</button>' + evaluation +
          '<div class="rows" id="dpi-status"></div><h3 class="fd-subtitle">五层被动感知 <small>只读</small></h3><div class="rows" id="dpi-probe"></div>' + dpiMethodsHtml()) +
        exports +
      '</section>';
    return hero + (fusionLayout() ? '<div class="focus-surface fd-reader">' + details + '</div>' : details);
  }
  return hero + studio +
    '<button type="button" class="glass rules-hub-callout press" data-act="go-rules-hub">' +
      '<span class="rhc-main">' +
        '<span class="rhc-t">应用规则中心</span>' +
        '<span class="rhc-s">新发现应用确认、候选域名晋级与规则库编辑已统一收口至此</span>' +
      '</span>' +
      '<span class="rhc-cta">前往管理 ›</span>' +
    '</button>' +
    '<div class="cols" style="margin-top:12px"><div>' +
      '<div class="sec"><span>热点按应用流量历史</span>' + hist + '</div><div class="glass" style="padding:12px 14px" id="dpi-hist"></div>' +
      '<div class="sec"><span>客户端画像</span>' + clients + '</div><div class="glass" id="dpi-clients"></div>' +
      '<div class="sec"><span>终端型号被动识别 <small>DHCP / mDNS / 指纹</small></span></div><div class="glass" id="dpi-ident"></div>' +
    '</div><div>' +
      '<div class="sec"><span>识别准确率自评与引擎健康</span><button class="linkish" data-act="dpi-refresh">刷新</button></div>' +
      evaluation +
      '<div class="glass rows" id="dpi-status"></div>' +
      '<div class="sec"><span>五层抓包与流量感知矩阵</span><small>只读零改包</small></div><div class="glass rows" id="dpi-probe"></div>' +
      '<div class="sec"><span>未识别去向流量监测</span></div><div class="glass" id="dpi-unk2"></div>' +
      '<div class="sec"><span>诊断样本导出</span></div>' + exports +
    '</div></div>';
}
function sparkSvg(a, color) {
  if (!a || a.length < 2) return '<svg class="spark-mini" width="100" height="26"></svg>';
  var d = a.map(function (v, i) { return i ? Math.max(0, v - a[i - 1]) : 0; }).slice(1), mx = Math.max.apply(null, d) || 1, W = 100, H = 26, st = W / Math.max(1, d.length - 1);
  return '<svg class="spark-mini" width="100" height="26" viewBox="0 0 100 26" preserveAspectRatio="none"><path d="' + d.map(function (v, i) { return (i ? 'L' : 'M') + (i * st).toFixed(1) + ' ' + (H - 2 - v / mx * (H - 5)).toFixed(1); }).join(' ') + '" fill="none" stroke="' + color + '" stroke-width="1.6" vector-effect="non-scaling-stroke"/></svg>';
}
function stRow(t, v, cls, s) { return '<div class="row"><span class="tx"><div class="t" style="font-weight:600">' + t + '</div>' + (s ? '<div class="s">' + s + '</div>' : '') + '</span><span class="v ' + (cls || '') + '">' + v + '</span></div>'; }
function fmtDpiRuleVersionHtml(rawVer, dfpEnabled) {
  var raw = String(rawVer == null ? '' : rawVer).trim();
  var tail = dfpEnabled ? ' · DFP' : '';
  if (!raw) return '—' + esc(tail);
  if (raw.indexOf('external-d:') === 0) {
    var body = raw.slice('external-d:'.length);
    var parts = body ? body.split(',').map(function (p) { return p.trim(); }).filter(Boolean) : [];
    var cnt = parts.length;
    var verCounts = {}, bestVer = '', bestCnt = 0;
    parts.forEach(function (p) {
      var head = p.split('#')[0] || '';
      var m = /^hnc-curated-(v\d+\.\d+(?:\.\d+)?(?:-(?:alpha|beta|rc)\.\d+)?)/i.exec(head) || /(v\d+\.\d+\.\d+(?:-(?:alpha|beta|rc)\.\d+)?)/i.exec(head);
      if (m && m[1]) {
        var v = m[1];
        verCounts[v] = (verCounts[v] || 0) + 1;
        if (verCounts[v] > bestCnt) { bestCnt = verCounts[v]; bestVer = v; }
      }
    });
    if (!bestVer && S && S.live && S.live.backend_version && !/^(dev|unknown)$/i.test(String(S.live.backend_version))) {
      bestVer = String(S.live.backend_version);
    }
    var summary = cnt > 0 ? ((bestVer || '模块化规则集') + ' · ' + cnt + ' 个规则分包') : (bestVer || '模块化规则目录');
    return '<span title="' + esc(raw) + '">' + esc(summary + tail) + '</span>';
  }
  if (/^builtin(?:[-_+]|$)/i.test(raw)) {
    var bLabel = /\+invalid/i.test(raw) ? '内置兜底规则（外置规则异常）' : '内置规则库（随模块版本）';
    return '<span title="' + esc(raw) + '">' + esc(bLabel + tail) + '</span>';
  }
  if (raw.length > 42) {
    return '<span title="' + esc(raw) + '">' + esc(raw.slice(0, 36) + '…' + tail) + '</span>';
  }
  return '<span title="' + esc(raw) + '">' + esc(raw + tail) + '</span>';
}
function isNonApProbeIface(s) {
  var v = String(s || '').trim();
  return !v || /^(vgate\d*|veth\w*|tun\d*|Meta|lo|dummy\d*|sit\d*|ip6tnl\d*|rmnet\w*|ccmni\w*)$/i.test(v);
}
function dpiL2ProbeRow(pr, state) {
  var read = pr && pr.conntrack_readable, title = 'L2 · 内核连接表';
  var boot = typeof read !== 'boolean' ? '启动探测未上报' : read ? '启动时可读' : '启动时不可读';
  var hs = S.hotspot || {};
  // 连接表随独立的状态快照更新。不能把启动时探测当成当前可读，也不能把缺样当成空表。
  if (state && hs.active === true && (!S.live || S.live.hotspot_state_available !== false) &&
      S.dpiHotspotRev === S.hotspotRev && state.hotspot_evidence_ready === true &&
      (!hs.iface || !state.interface || hs.iface === state.interface) && typeof state.conntrack_readable === 'boolean') {
    var n = state.conntrack_flows;
    if (state.conntrack_available === true && state.conntrack_readable && Number.isSafeInteger(n) && n >= 0) {
      return stRow(title, '近期可读 · 热点 ' + n + ' 条', 'ok', boot);
    }
    return stRow(title, '近期未确认可读', 'warn', boot);
  }
  return stRow(title, boot, read === false ? 'warn' : '', '暂缺当前热点的有效连接表样本');
}
function dpiL3ProbeRow(pr, hsStandby) {
  var status = offloadPresentation(), title = 'L3 · 热点转发路径观测';
  if (hsStandby || status.idle) return stRow(title, '热点待机', '', '热点开启后检查转发路径');
  var diagnostic = typeof DPV_STATE === 'object' && DPV_STATE && DPV_STATE.lastData;
  var now = Date.now(), hs = S.hotspot || {};
  var checked = diagnostic && diagnostic.checked_at * 1000;
  var recent = diagnostic && diagnostic.sampled_ok === true && !diagnostic.is_unavailable && hs.active === true &&
    hs.iface && hs.iface === diagnostic.iface && checked > 0 && checked <= now && now - checked < 90000;
  if (recent && diagnostic.is_bypass === true) {
    return stRow(title, '上次核验提示旁路风险', 'warn', '请在设置中复测');
  }
  // 有效期从发起请求算起，扣除网络和 WebView 等待时间。旧端的启动提示不等同于动态采样。
  var ttl = pr && pr.offload_sample_ttl_ms, elapsed = now - S.probeStart;
  var sampled = pr && pr.offload_sample_available === true && pr.offload_hint === true &&
    hs.active === true && hs.iface && pr.offload_sample_iface === hs.iface &&
    Number.isInteger(ttl) && ttl > 0 && ttl <= 90000 && elapsed >= 0 && elapsed < ttl;
  // guard 的原始采样窗口为 90 秒。按剩余有效期估计最早采样时刻，同秒或更新的核验优先。
  var guard = S.offload && S.offload.guard;
  var quiet = guard && guard.iface === hs.iface && guard.sample_available === true && !guard.stale &&
    /^(IDLE|CAPABLE)$/.test(guard.offload_state) && Number.isInteger(guard.last_check) && guard.last_check * 1000 <= now;
  var verifiedAt = Math.max(recent && diagnostic.verdict === 'ok' ? checked : 0, quiet ? guard.last_check * 1000 : 0);
  if (sampled && !status.warning && verifiedAt + 999 < S.probeStart - (90000 - ttl)) {
    return stRow(title, '采样曾发现硬件转发', 'warn', '请核验当前转发路径');
  }
  var hint = status.hint || '';
  return stRow(title, esc(status.label), status.warning || hint ? 'warn' : '', esc(hint));
}
// 仅传入当前仍在采集的热点快照。等待新事件时即使包数仍有效，也不沿用握手数。
function dpiQuicHtml(st) {
  var stats = st && st.stats || {}, n = stats.quic_handshakes;
  var available = st && st.quic_available === true && st.udp_443_visibility === 'partial' &&
    Number.isSafeInteger(n) && n >= 0 && Number.isSafeInteger(stats.tls_events) && n <= stats.tls_events &&
    Number.isSafeInteger(stats.packets) && n <= stats.packets;
  return '<div id="dpi-quic" class="note" style="margin-top:6px">' +
    (available ? '本次热点会话的 TLS 事件中，识别到 QUIC 握手 <b class="num">' + n + '</b> 次。' : 'QUIC 握手计数暂不可用。') +
    'UDP 443 仅支持部分观测，无法据此推算总连接数或总流量。</div>';
}
function paintDpi(observationOnly) {
  var hero = $('#dpi-hero'); if (!hero) return;
  var r = S.dpi, obs = dpiObservation(), dpiAlive = obs.active, st = dpiAlive ? r.state : null, s = obs.stats;
  var health = st && st.health || '未上报', ok = dpiAlive && health === 'ok';
  var badge = [obs.label, dpiAlive ? 'b-ok' : /blind|stale|unknown/.test(obs.status) ? 'b-warn' : 'b-gray'];
  var hsStandby = S.hotspot.active === false || obs.status === 'idle';
  var pr = currentDpiProbe(), ur = st && st.unidentified_ratio;
  if (ur && (!Number.isFinite(ur.ratio) || ur.ratio < 0 || ur.ratio > 1 || !(ur.total_bytes > 0))) ur = null;
  var apIf = !hsStandby ? ([st && st.interface, S.hotspot && S.hotspot.iface].filter(function (x) { return !isNonApProbeIface(x); })[0] || '待绑定') : '';
  var ringHtml = '';
  if (dpiAlive && ur && ur.total_bytes) {
    var cov = clamp(1 - num(ur.ratio), 0, 1), rr = 18, cc = 2 * Math.PI * rr;
    var strokeCol = cov < 0.5 ? 'var(--orange)' : 'var(--green)';
    ringHtml = '<div class="dpi-ring-wrap" id="dpi-cov-ring" data-animated="1">' +
      '<svg class="dpi-ring-svg" viewBox="0 0 44 44">' +
        '<circle cx="22" cy="22" r="' + rr + '" fill="none" stroke="var(--stroke-2)" stroke-width="4.2"/>' +
        '<circle cx="22" cy="22" r="' + rr + '" fill="none" stroke="' + strokeCol + '" stroke-width="4.2" stroke-dasharray="' + cc.toFixed(1) + '" stroke-dashoffset="' + ((1 - cov) * cc).toFixed(1) + '" stroke-linecap="round"/>' +
      '</svg>' +
      '<div class="dpi-ring-txt"><div class="num dpi-ring-pct">' + Math.round(cov * 100) + '%</div><div class="dpi-ring-lbl">识别覆盖率</div></div>' +
    '</div>';
  }
  var oldHeroCard = $('#dpihero-card', hero) || $('.dpihero', hero);
  var savedOptics = {};
  if (oldHeroCard && oldHeroCard.style) {
    ['--hyalite', '--hyalite-edge', '--prism-hi', '--prism-lo', '--spot-x', '--spot-y'].forEach(function (vp) {
      var vv = oldHeroCard.style.getPropertyValue(vp);
      if (vv) savedOptics[vp] = vv;
    });
  }
  var focused = focusLayout();
  var status = '<span class="badge ' + badge[1] + ' dpihero-badge">' +
    (badge[1] === 'b-ok' ? '<span class="breathe"></span>&nbsp;' : '') + esc(badge[0]) + '</span>';
  var info = focused ? '<header class="fd-title"><h2>流量识别</h2>' + status + '</header>' :
    '<div class="dpihero-eyebrow"><span class="l">主力识别通道 · 五层被动感知</span>' + status + '</div>';
  var source = [];
  if (!focused || obs.reason !== badge[0]) source.push(esc(obs.reason));
  if (st) {
    source.push(esc(apIf));
    if (Number.isFinite(st.uptime_s)) source.push('运行 ' + hms(st.uptime_s));
    if (Number.isFinite(st.client_count)) source.push('累计画像 ' + st.client_count);
  }
  morph(hero, '<div class="glass dpihero" id="dpihero-card" data-mkey="dpihero">' +
    info + '<div class="top"><div class="dpihero-mode-wrap">' +
      (focused && st ? '<div class="l">主力识别通道</div>' : '') +
      '<div class="mode">' + esc(st ? MODE_T[st.mode] || st.mode || '热点 DPI' : '热点流量观测') + '</div></div>' +
      '<div id="dpi-ring-slot" class="dpi-ring-slot">' + ringHtml + '</div></div>' +
    (source.length ? '<div class="note" style="margin-top:6px">' + source.join(' · ') + '</div>' : '') +
    '<div class="grid">' + [['packets', '已抓包', 'var(--blue)'], ['dns_events', 'DNS 事件', 'var(--cyan)'], ['tls_events', 'TLS 事件', 'var(--purple)'], ['kernel_drops', '内核丢包', 'var(--red)']].map(function (x) {
      var sampled = obs.hasStats && Number.isFinite(s[x[0]]) && s[x[0]] >= 0;
      return '<div data-mkey="dpim:' + x[0] + '"><div class="n num">' + (sampled ? fmtN(s[x[0]]) : '—') + '</div><div class="l">' + x[1] + '</div>' + (sampled ? sparkSvg(S.dpiSpark[x[0]], x[2]) : '<svg class="spark-mini" width="100" height="26"></svg>') + '</div>'; }).join('') + '</div>' +
    dpiQuicHtml(st) + (focused ? '' : dpiMethodsHtml()) + '</div>');
  var curHeroCard = $('#dpihero-card', hero);
  if (curHeroCard && curHeroCard.style) {
    Object.keys(savedOptics).forEach(function (vp) {
      if (!curHeroCard.style.getPropertyValue(vp)) curHeroCard.style.setProperty(vp, savedOptics[vp]);
    });
  }
  // 与覆盖率环一起初始化，按需加载时无需再从 main.js 包装渲染函数。
  var ringProg = $('#dpi-cov-ring circle:nth-child(2)', hero);
  if (ringProg && !ringProg.dataset.animated && typeof motionOn === 'function' && motionOn()) {
    ringProg.dataset.animated = '1';
    var targetOff = ringProg.getAttribute('stroke-dashoffset');
    var dash = ringProg.getAttribute('stroke-dasharray');
    ringProg.style.strokeDashoffset = dash;
    ringProg.classList.add('dpi-ring-anim');
    requestAnimationFrame(function () {
      requestAnimationFrame(function () {
        ringProg.style.strokeDashoffset = targetOff;
      });
    });
  }
  var stSlot = $('#dpi-studio-slot');
  if (stSlot && typeof selfStudioCardHtml === 'function') { morph(stSlot, selfStudioCardHtml()); placeSegs(stSlot); }
  // 状态
  var p = S.proc, counts = p && p.counts;
  var summary = counts ? [['dpid', 'hnc_dpid'], ['httpd', 'hnc_httpd'], ['hotspotd', 'hotspotd'],
    ['watchdog', 'watchdog_main'], ['launcher', 'dpid_guard_main']].map(function (entry) {
      var n = counts[entry[1]];
      return entry[0] + ' ' + (Number.isSafeInteger(n) && n >= 0 ? n : '—');
    }).join(' · ') : '';
  var procRow = p ? stRow('进程健康', esc(p.status || '—'), /^(ok|healthy)$/i.test(p.status) ? 'ok' : 'warn',
    [esc(p.detail || ''), summary].filter(Boolean).join(' · ')) :
    S.procHealthOk === false && S.procSession === S.dpiSession ? stRow('进程健康', '暂不可读', 'warn', '可点刷新重试') : '';
  var rebindRow = !hsStandby && obs.status !== 'disabled' && (dpiAlive || S.hotspot.active === true) ?
    stRow('重新绑定', st && Number.isFinite(st.rebind_count) ? st.rebind_count + ' 次' : '未上报', '',
      '<button class="linkish" data-act="dpi-rebind">立即重新绑定</button>') : '';
  morph($('#dpi-status'), !dpiAlive ? stRow('热点 DPI 采集', esc(obs.label), badge[1] === 'b-warn' ? 'warn' : '', esc(obs.reason)) + rebindRow +
    procRow :
    stRow('健康度', esc(health), ok ? 'ok' : 'warn') + stRow('规则库', fmtDpiRuleVersionHtml(st.l3_rule_version, st.dfp_enabled), '') +
    stRow('识别覆盖', ur && ur.total_bytes ? Math.round((1 - num(ur.ratio)) * 100) + '%' : '—', '', ur && ur.total_bytes ? '已识别 ' + bytes(ur.identified_bytes) + ' / ' + bytes(ur.total_bytes) : '按字节') +
    stRow('去重域名', num(st.unique_sni) + ' SNI · ' + num(st.unique_hostnames) + ' 主机名 · ' + num(st.unique_ja4) + ' 种指纹', '') +
    (st.evidence_summary && st.evidence_summary.total ? stRow('识别依据统计', num(st.evidence_summary.total) + ' 条', '', Object.keys(st.evidence_summary.by_source || {}).map(function (k) { var zh = { sni: 'TLS域名', dns: 'DNS解析', cname: 'CNAME链', quic: 'QUIC 线索', ja4: '协议指纹', fp: '学习指纹', burst: '并发关联', proto: '流量形态', ip: '已知IP' }[k] || k; return esc(zh) + ' ' + esc(st.evidence_summary.by_source[k]); }).join(' · ')) : '') +
    rebindRow +
    procRow);
  // 五层抓包与流量感知矩阵探测
  var l4St = selfAttribution();
  morph($('#dpi-probe'),
    stRow('L1 · AF_PACKET 采集', esc(obs.label), dpiAlive ? 'ok' : badge[1] === 'b-warn' ? 'warn' : '', esc(obs.reason)) +
    dpiL2ProbeRow(pr, obs.usable ? r.state : null) +
    dpiL3ProbeRow(pr, hsStandby) +
    stRow('L4 · 本机 UID 归因', l4St.label, l4St.complete ? 'ok' : l4St.status === 'disabled' ? '' : 'warn', esc(l4St.note)) +
    stRow('L5 · 被动终端画像', !dpiAlive ? esc(obs.label) : st.dfp_enabled === true ? '已配置' : '基础模式', '',
      dpiAlive ? '从可见的握手与协议特征推断' : '暂不展示历史画像为实时状态'));
  paintClients();
  S.dpiPainted = observationKey();
  if (observationOnly === true) return;
  paintDpiHist(); paintUnknown(); paintUnkTraffic(); paintIdent(); paintDiscEntry();
  if (S.open.deval && S.eval && typeof paintEval === 'function') {
    var evEl0 = $('#eval-body');
    if (evEl0 && !evEl0.hasAttribute('data-keep')) paintEval();
  }
}
/* 未识别流量(按字节) —— 连接表里没被规则库认出来的域名 / IP */
function loadDpiUnk(days, force) {
  return loadUsageWindow('/api/dpi_unknown', S.dpiUnk, days, force);
}
function paintUnkTraffic() {
  var el = $('#dpi-unk2'); if (!el) return;
  var c = S.dpiUnk[S.dpiDays];
  if (!c) { morph(el, '<div class="empty">加载中…</div>'); return; }
  if (c.err) { morph(el, '<div class="note" style="padding:12px 14px">' + esc(c.err) + '</div>'); return; }
  var r = c.d || c.r, history = appHistoryReading(r);
  var note = history.note ? '<div class="note' + (history.empty ? '' : ' warn') + '" style="padding:10px 14px">' + esc(history.note) + '</div>' : '';
  if (r && r.clock_pending) note = '<div style="padding:10px 14px 0">' + appClockWarning(r) + '</div>' + note;
  if (history.unavailable || history.empty) { morph(el, note); return; }
  if (r.sim_included) note += '<div class="note warn" style="padding:10px 14px 0">未识别流量包含模拟预览</div>';
  var items = (r.items || []).slice(0, 20), tot = num(r.total_unknown_bytes), tb = num(r.tunnel_bytes), ib = num(r.inferred_bytes);
  // 已从「未识别」里分出去的两块 —— VPN/代理隧道、共现推断
  var split = tb > 0 || ib > 0 ? '<div class="note" style="padding:10px 14px 0">另有 ' + [tb > 0 ? '<b>' + bytes(tb) + '</b> 已归为 ' + ico('tunnel', 'tun-i') + 'VPN 隧道' : '', ib > 0 ? '<b>' + bytes(ib) + '</b> 为推测归属（按同一时刻建连的应用）' : ''].filter(Boolean).join('、') + '，不算在未识别里</div>' : '';
  split = note + split;
  if (history.partial && !items.length && !tot) { morph(el, split); return; }
  if (!items.length) { morph(el, split + '<div class="empty">' + (tot ? '有 ' + bytes(tot) + ' 未识别流量，但没记下去向' : '这段时间暂无未识别流量记录') + '</div>'); return; }
  var range = r.clock_pending ? S.dpiDays + ' 天 · ' : ({ 1: '今日', 3: '近 3 天', 7: '近 7 天' }[S.dpiDays] || '');
  morph(el, split + '<div class="note" style="padding:10px 14px 0">' + range + (history.partial ? '已记录未识别 ' : '未识别共 ') + bytes(tot) + ' · 下面是最多的 ' + items.length + ' 个去向</div>' +
    items.map(function (u) {
      var ds = devNames(u.macs || []);
      return '<div class="client unk2" data-mkey="unk2:' + esc(u.name_or_ip) + '"><div class="top"><span class="nm">' + esc(u.name_or_ip) + (u.sim ? ' · 模拟' : '') + '</span><span class="pill-count">' + bytes(u.bytes) + '</span></div>' +
        '<div class="sub">' + (u.kind === 'ip' ? 'IP（没抓到域名）' : '域名') + (u.sample && u.sample !== u.name_or_ip ? ' · 例 <span class="mono">' + esc(u.sample) + '</span>' : '') + ' · ' + num(u.devices, ds.length) + ' 台设备' + (ds.length ? '：' + esc(ds.slice(0, 3).join('、')) + (ds.length > 3 ? ' 等' : '') : '') + '</div></div>';
    }).join('') +
    '<div class="note" style="padding:8px 14px 12px">可在 <button class="linkish" data-act="disc-open" style="font-size:inherit">新发现的应用</button> 里把它们加进规则库</div>');
}
function paintDpiHist() {
  var el = $('#dpi-hist'); if (!el) return;
  // 优先用连接表的真实按应用流量; 还没有累计数据时才退回 DPI 历史(只含握手包, 偏小)
  var au = S.appUsage[S.dpiDays], ar = au && au.d;
  var c = S.dpiHist[S.dpiDays], r = c && c.d, view = dpiHistoryReading(r);
  var history = appHistoryReading(ar), pending = ar && ar.clock_pending || r && r.clock_pending;
  setReading($('[data-seg="hist"] [data-v="1"]'), pending ? '1 天' : '今日');
  setReading($('[data-foldkey="fd-history"] .fd-summary'), pending ? '1 天 · 3 天 · 7 天' : '今天 · 3 天 · 7 天');
  if (ar && !history.unavailable && !history.empty && (ar.readable !== false || ar.history_status) && num(ar.total_up) + num(ar.total_down) > 0) {
    var hrs0 = history.partial ? [] : ar.by_hour || [];
    morph(el, appUsageBars(ar, 7) + (S.dpiDays === 1 && hrs0.length ?
      '<div class="note" style="margin-top:10px" data-mkey="dh-hr-lbl">按小时分布</div>' + miniHourChart(hrs0, 'app') : '') +
      '<div class="note" style="margin-top:8px" data-mkey="dh-src-note">内核连接表可见流量</div>' +
      (c && (view.warn || c.err) ? '<div class="note warn">' + esc(c.err ? 'DPI 历史读取失败 · ' + c.err : view.note) + '</div>' : ''));
    return;
  }
  // 切换到 DPI 握手样本时保留连接表历史的缺失原因。
  var reason = au && (au.err || history.note || history.coverage);
  var prior = reason ? '<div class="note' + (history.empty || history.coverage ? '' : ' warn') + '">按应用流量 · ' + esc(reason) + '</div>' : '';
  if (pending) prior = appClockWarning(ar && ar.clock_pending ? ar : r) + prior;
  if (!c) { morph(el, prior + '<div class="note">加载中…</div>'); return; }
  if (!r) { morph(el, prior + '<div class="note err">' + esc(c.err || '加载失败') + '</div>'); return; }
  var note = prior + '<div class="note' + (view.warn ? ' warn' : '') + '">' + esc(view.note) + '</div>';
  if (!view.total) { morph(el, note); return; }
  var apps = view.apps.map(function (a) { return { id: a.app_id || a.id, n: a.name || a.app_id || '未知', v: a.rx + a.tx }; }).sort(function (a, b) { return b.v - a.v; });
  var tot = view.total;
  var top = apps.slice(0, 7), rest = sum(apps.slice(7), function (a) { return a.v; }); if (rest > 0) top.push({ id: '_rest', n: '其他', v: rest, gray: true });
  var mx = Math.max.apply(null, top.map(function (a) { return a.v; }).concat([1])), pal = activeHistColors();
  var hrs = view.hours;
  morph(el, note + '<div class="note" style="margin-bottom:6px;color:var(--text-2)" data-mkey="dh-sum">样本合计 ↓ ' + bytes(r.total_rx) + ' · ↑ ' + bytes(r.total_tx) + (r.sample_count > 0 ? ' · ' + num(r.sample_count) + ' 个采样' : '') + '</div>' +
    top.map(function (a, i) { return '<div class="hbar" data-mkey="dhb:' + esc(a.id || a.n || i) + '"><span class="n" style="color:var(--text-1);font-weight:600">' + appNmH(a.id, a.n) + '</span><span><i class="b" style="display:block;width:' + Math.max(2, a.v / mx * 100).toFixed(1) + '%;background:' + (a.gray ? 'var(--text-3)' : pal[i % 8]) + ';animation-delay:' + i * 40 + 'ms"></i></span><span class="v" style="color:var(--text-2)">' + bytes(a.v) + (view.warn || pending ? '' : ' · ' + (a.v / tot * 100).toFixed(0) + '%') + '</span></div>'; }).join('') +
    (hrs.length ? '<div class="note" style="margin-top:10px" data-mkey="dh-hr-lbl">按小时分布</div>' + miniHourChart(hrs, 'dpi') : ''));
}
// dpid 在接口重绑或 IP 换主时保留按 MAC 累计的画像，清空失效的地址。
// 仅用本条记录中的合法地址判断活跃度，不能用设备列表或历史域名补回旧绑定。
function dpiClientAddress(raw) {
  if (typeof raw !== 'string') return '';
  var ip = raw.trim();
  if (!ip || ip.length > 45) return '';
  if (ip.indexOf(':') >= 0) {
    if (!/^[\da-f:.]{2,45}$/i.test(ip)) return '';
    // 使用本机 URL 解析器校验 IPv6，拒绝回环、未指定和多播。映射地址按 IPv4 检查。
    try { ip = new URL('http://[' + ip + ']/').hostname.slice(1, -1); } catch (_) { return ''; }
    if (ip === '::' || ip === '::1' || /^ff[\da-f]{2}:/.test(ip)) return '';
    var mapped = /^::ffff:([\da-f]+):([\da-f]+)$/.exec(ip);
    if (!mapped) return ip;
    var hi = parseInt(mapped[1], 16), lo = parseInt(mapped[2], 16);
    ip = [hi >> 8, hi & 255, lo >> 8, lo & 255].join('.');
  }
  var parts = ip.split('.');
  if (parts.length !== 4 || !parts.every(function (v) { return /^(0|[1-9]\d{0,2})$/.test(v) && +v <= 255; })) return '';
  var first = +parts[0];
  return first === 127 || (first >= 224 && first <= 239) || ip === '0.0.0.0' || ip === '255.255.255.255' ? '' : ip;
}
function dpiClientAddresses(c) {
  var ips = [];
  (Array.isArray(c.client_ips) ? c.client_ips : []).concat([c.client_ip]).forEach(function (x) {
    var ip = dpiClientAddress(x);
    if (ip && ips.indexOf(ip) < 0) ips.push(ip);
  });
  return ips;
}
function dpiClientAge(c, now) {
  if (!c || !Number.isFinite(now) || now <= 0 || !Number.isFinite(c.last_seen) || c.last_seen <= 0 || c.last_seen > now + 5) return null;
  return Math.max(0, now - c.last_seen);
}
function dpiClientRecent(c, now, ips) {
  var age = dpiClientAge(c, now);
  return age !== null && age < 120 && (ips || dpiClientAddresses(c)).length > 0;
}
function paintClients() {
  S.dpiClientExpiry = 0;
  var el = $('#dpi-clients'); if (!el) return;
  var obs = dpiObservation();
  if (!obs.active) { el.innerHTML = '<div class="empty">' + esc(obs.reason) + '</div>'; return; }
  var clients = S.dpi.state.clients || {}, now = dpiServerNow();
  var cl = Object.keys(clients).map(function (key) { return clients[key]; }).filter(function (c) {
    if (!c || typeof c !== 'object') return false;
    if (S.dpiFilter === 'active') return dpiClientRecent(c, now);
    if (S.dpiFilter === 'high') return (c.top_apps || []).some(function (a) { return a.confidence === 'high'; });
    return true;
  }).sort(function (a, b) { return num(b.last_seen) - num(a.last_seen); });
  if (!cl.length) { el.innerHTML = '<div class="empty">没有符合条件的设备</div>'; return; }
  el.innerHTML = cl.slice(0, 30).map(function (c) {
    var d = c.client_mac ? devBy(c.client_mac) : null, ips = dpiClientAddresses(c);
    var seen = dpiClientAge(c, now) === null ? '时间未知' : ago(c.last_seen, now);
    var history = !dpiClientRecent(c, now, ips);
    if (!history && (!S.dpiClientExpiry || c.last_seen + 120 < S.dpiClientExpiry)) S.dpiClientExpiry = c.last_seen + 120;
    return '<div class="dpi-client-card">' +
      '<span class="dpi-dev-av">' + (d ? d.icon : ico('dev')) + '</span>' +
      '<div class="dpi-dev-main">' +
        '<div class="dpi-dev-head">' +
          '<span class="dpi-dev-nm">' + esc(d ? d.name : (c.last_hostname || c.client_mac || ips[0] || '未命名设备')) +
            (c.sim || (d && d.sim) ? ' <span class="badge b-sim">模拟</span>' : '') +
          '</span>' +
          '<span class="pill-count">' + seen + '</span>' +
        '</div>' +
        (d && d.idText ? '<div class="dpi-dev-id">' + esc(d.idText) + '</div>' : '') +
        '<div class="dpi-meta-pills">' +
          (history ? '<span class="dpi-mpill">历史画像</span>' : '') +
          '<span class="dpi-mpill">' + esc(ips[0] || '无当前地址') + (ips.length > 1 ? ' +' + (ips.length - 1) : '') + '</span>' +
          '<span class="dpi-mpill">累计 DNS ' + num(c.dns_events) + ' · TLS ' + num(c.tls_events) + '</span>' +
          (c.rx_bytes || c.tx_bytes ? '<span class="dpi-mpill">↓' + bytes(c.rx_bytes) + ' ↑' + bytes(c.tx_bytes) + '</span>' : '') +
          (c.last_sni ? '<span class="dpi-mpill sni">' + esc(c.last_sni) + '</span>' : '') +
        '</div>' +
        ((c.top_apps || []).length ? '<div class="apps" style="display:flex;gap:4px;flex-wrap:wrap;margin-top:2px"><span class="badge b-gray">累计应用</span>' +
          c.top_apps.slice(0, 6).map(function (a) {
            return '<span class="badge ' + (a.id === TUNNEL_ID ? 'b-gray' : a.confidence === 'high' ? 'b-acc' : a.confidence === 'low' ? 'b-gray' : 'b-pur') + '">' +
              appNmH(a.id, a.name) + (a.confidence === 'low' ? '?' : '') + '</span>';
          }).join('') + '</div>' : '') +
      '</div></div>';
  }).join('');
}
function domainHints() {
  var st = S.dpi && S.dpi.available && S.dpi.state, map = {}, list = [];
  if (!st) return null;
  Object.keys(st.clients || {}).forEach(function (k) {
    var c = st.clients[k] || {};
    [['DNS', c.top_hostnames], ['SNI', c.top_sni]].forEach(function (g) {
      (g[1] || []).forEach(function (x) {
        var h = String(x.name || '').trim().toLowerCase();
        if (!h || /^\d+\.\d+\.\d+\.\d+$/.test(h)) return;
        if (!map[h]) { map[h] = { n: h, c: 0, k: {} }; list.push(map[h]); }
        map[h].c += num(x.count, 1); map[h].k[g[0]] = 1;
      });
    });
  });
  return list.sort(function (a, b) { return b.c - a.c; }).slice(0, 12);
}
/* dpid 新导出的 top_unknown(规则没命中的域名)优先; 旧 dpid 没有该字段时回落到"访问最多的域名" */
function unknownHints() {
  var st = S.dpi && S.dpi.available && S.dpi.state;
  if (!st || !Array.isArray(st.top_unknown) || !st.top_unknown.length) return null;
  return st.top_unknown.slice(0, 15).map(function (x) { return { n: String(x.name || '').toLowerCase(), c: num(x.count, 1), k: { '未识别': 1 } }; }).filter(function (x) { return x.n; });
}
/* ═══ 未知应用发现 ═══
   二级: 新发现的应用列表(弹层) → 三级: 某一组的判断依据 + 确认/忽略 */
var DCAT = [['video', '视频'], ['social', '社交'], ['game', '游戏'], ['shopping', '购物'], ['music', '音乐'], ['office', '办公'], ['ai', 'AI'], ['reading', '阅读'], ['news', '资讯'], ['travel', '出行'], ['navigation', '地图'], ['life_service', '生活'], ['finance', '金融'], ['education', '教育'], ['photo', '图片'], ['tool', '工具'], ['browser', '浏览器'], ['download', '下载'], ['unknown', '其他']];
var GCONF = { high: '把握大', medium: '把握中', low: '待确认' };
function discEntryHtml() {
  var r = S.disc, n = r && r.groups ? r.groups.length : 0;
  var named = r && r.groups ? r.groups.filter(function (g) { return g.guess && g.guess.src !== 'domain'; }).length : 0;
  return '<button class="disc-entry press" data-act="disc-open" data-mkey="disc-entry-btn"><span class="studio-orb disc-orb">' + studioSvg('discover') + '</span><span class="tx"><div class="t">新发现的应用</div><div class="s">' +
    (!r ? '加载中…' : r.available === false ? '等 DPI 运行一段时间后，规则库认不出的应用会出现在这里' : n ? '规则库里没有的 ' + n + ' 个应用' + (named ? '，已认出 ' + named + ' 个是谁' : '') + ' · 点开确认' : '暂时没有 · 规则库都认得') +
    '</div></span>' + (n ? '<span class="n">' + n + '</span>' : '') + ico('right', 'chev') + '</button>';
}
function paintDiscEntry() { var el = $('#disc-entry'); if (el) morph(el, discEntryHtml()); }
function discTags(g) {
  var t = '', gs = g.guess || {}, sg = g.suggest || {};
  if (sg.conflict) t += '<span class="dtag">建议有分歧</span>'; // v5.28 B2: 两个中等以上来源名字不同
  if (g.apk && g.apk.length) t += '<span class="dtag apk">本机 App · ' + esc(g.apk[0].label || g.apk[0].pkg) + '</span>';
  if (sg.sources && sg.sources.some(function (x) { return x.src === 'startup'; })) t += '<span class="dtag ja4">启动指纹</span>';
  if (g.company) t += '<span class="dtag cert">证书 · ' + esc(g.company) + '</span>';
  else if (g.cert && g.cert.org) t += '<span class="dtag cert">证书 · ' + esc(g.cert.org.slice(0, 18)) + '</span>';
  if (g.family_name) t += '<span class="dtag ja4">指纹 · ' + esc(g.family_name) + '</span>';
  if (!t) t = '<span class="dtag">仅域名</span>';
  return t + '<span class="dtag">' + (GCONF[sg.conf || gs.conf] || '待确认') + '</span>';
}
var SGSRC = { apk: '本机 App', startup: '启动指纹', cert: '证书', ja4: '网络指纹', domain: '组内域名' };
function devNames(macs) { return (macs || []).map(function (m) { var d = devBy(m); return d ? d.name : m; }); }
function discListHtml() {
  var r = S.disc;
  if (!r) return '<div class="note">加载中…</div>';
  var sc = r.apk_scan || {}, gs = r.groups || [];
  var scanText = sc.generated_at ? '已扫描 ' + sc.app_count + ' 个 App · ' + ago(sc.generated_at) : '还没扫描';
  if (sc.stale) scanText = (sc.generated_at ? '上次' + scanText + ' · ' : '') + '安装目录暂不可读，将重试';
  var head = '<div class="dbox" style="margin-bottom:6px"><div class="row2"><span class="k">本机安装包</span><span class="v">' + scanText + (sc.requested ? ' · 排队中' : '') + '</span></div>' +
    '<div class="row2"><span class="k">服务器证书</span><span class="v">' + (r.cert_probe ? '自动获取中' : '已关闭') + '</span></div>' +
    '<div class="btns" style="margin:2px 0 0"><button class="btn sec press" data-act="disc-scan">' + ico('refresh') + '立即扫描本机 App</button></div></div>';
  if (!gs.length) head += '<div class="note" style="text-align:center;padding:20px 0">' + (r.available === false ? 'dpid 还没产出发现结果（需要 DPI 运行一段时间）' : uiSvg('check') + ' 暂时没有规则库认不出的应用') + '</div>';
  return head + gs.map(function (g) {
    var gs2 = g.guess || {}, sg2 = g.suggest || {};
    return '<button class="dg press" data-disc="' + esc(g.id) + '"><span class="h"><span class="nm">' + esc(sg2.name || gs2.name || (g.suffixes || [])[0] || g.id) + '</span><span class="pill-count">' + num(g.hits) + ' 次</span>' + ico('right', 'chev') + '</span>' +
      '<span class="d">' + esc((g.suffixes || []).slice(0, 4).join(' · ')) + ((g.suffixes || []).length > 4 ? ' +' + (g.suffixes.length - 4) : '') + '</span>' +
      '<span class="tags">' + discTags(g) + '<span class="dtag">' + (g.devices || []).length + ' 台设备</span></span></button>';
  }).join('') + discManageBtn(r);
}
function discManageBtn(r) {
  var ni = (r.ignored || []).length, nu = (r.user_rules || []).length;
  return ni || nu ? '<button class="btn sec wide press" data-act="disc-manage" style="margin-top:10px">管理 · 已加入规则库 ' + nu + ' 条 · 已忽略 ' + ni + ' 组</button>' : '';
}
/* 管理页 —— 撤销忽略 / 删除自己加的规则 */
function discManageHtml() {
  var r = S.disc || {}, ur = r.user_rules || [], ig = r.ignored || [], cat = {};
  DCAT.forEach(function (x) { cat[x[0]] = x[1]; });
  return '<button class="dback" data-act="disc-back">‹ 返回列表</button>' +
    '<div class="dsec">已加入规则库 · ' + ur.length + ' 条</div>' + (ur.length ? '<div class="dbox">' + ur.map(function (u) {
      return '<div class="row2"><span class="k" style="color:var(--text-1);font-weight:700">' + esc(u.app || u.id) + '<div class="note mono" style="font-weight:500">' + esc(cat[u.category] || u.category || '') + ' · ' + esc((u.suffixes || []).slice(0, 4).join(', ')) + ((u.suffixes || []).length > 4 ? ' …' : '') + '</div></span><button class="linkish danger" data-urdel="' + esc(u.id) + '" data-name="' + esc(u.app || u.id) + '">删除</button></div>'; }).join('') + '</div>' : '<div class="note">还没有</div>') +
    '<div class="dsec">已忽略 · ' + ig.length + ' 组</div>' + (ig.length ? '<div class="dbox">' + ig.map(function (g) {
      return '<div class="row2"><span class="k mono" style="color:var(--text-1)">' + esc((g.suffixes || []).join(' · ') || g.id) + (g.gone ? '<div class="note">已不再出现</div>' : '') + '</span><button class="linkish" data-unign="' + esc(g.id) + '">撤销</button></div>'; }).join('') + '</div>' : '<div class="note">还没有</div>');
}
function discSheet() {
  S.discSel = null; S.discManage = false;
  sheet('<h3>新发现的应用</h3><div class="sub">规则库认不出的域名会自动聚成"同一个 App"，再从本机安装包、服务器证书、网络指纹里找出它是谁</div><div id="disc-body">' + discListHtml() + '</div>' +
    '<button class="btn sec wide press" data-close style="margin-top:12px">关闭</button>', { tall: true, kind: 'disc', onClose: function () { S.discOpen = false; S.discSel = null; } });
  S.discOpen = true;
  loadDisc();
}
function discGroup(id) { var gs = (S.disc && S.disc.groups) || []; for (var i = 0; i < gs.length; i++) if (gs[i].id === id) return gs[i]; return null; }
function paintDiscSheet() {
  var el = $('#disc-body'); if (!el) return;
  if (S.discManage) { el.innerHTML = discManageHtml(); return; }
  if (S.discSel) { var ni = $('#dc-name'); if (ni && document.activeElement === ni) return; if (ni && S.discForm) S.discForm.name = ni.value; var g = discGroup(S.discSel) || (S.discForm && S.discForm.completed); if (g) { var sb = $('#sheet-body') || $('#sheet'), st = sb ? sb.scrollTop : 0; el.innerHTML = discDetailHtml(g); if (sb) sb.scrollTop = st; return; } S.discSel = null; }
  el.innerHTML = discListHtml();
}
function discOpenDetail(id) {
  var g = discGroup(id); if (!g) return;
  S.discSel = id;
  var gs = g.guess || {}, sg = g.suggest || {};
  // v5.28 B2: 预填建议名(建议置信度非 low 时优先; 仍是建议, 用户可改)
  var pre = sg.name && sg.conf !== 'low' ? sg.name : (gs.src === 'domain' ? '' : gs.name || '');
  S.discForm = { name: pre, cat: 'unknown', sufs: {} };
  (g.suffixes || []).forEach(function (x) { S.discForm.sufs[x] = true; });
  (g.cert_siblings || []).forEach(function (x) { if (!(x in S.discForm.sufs)) S.discForm.sufs[x] = false; });
  $('#disc-body').innerHTML = discDetailHtml(g); var sb0 = $('#sheet-body') || $('#sheet'); if (sb0) sb0.scrollTop = 0;
}
function kv(k, v) { return '<div class="row2"><span class="k">' + k + '</span><span class="v">' + v + '</span></div>'; }
/* v5.30 T1c: 与这个组一起出现的公共 DNS / CDN / 对象存储 / 支付 SDK —— 很多应用共用, 只作附属证据 */
function discSharedHtml(g) {
  var sh = Array.isArray(g.shared) ? g.shared : [];
  if (!sh.length) return '';
  return '<div class="dsec">一起出现的公共服务 · 不算这个应用的域名</div><div class="dbox">' + sh.slice(0, 8).map(function (x) {
    return kv('<span class="mono" style="color:var(--text-1);font-size:12px">' + esc(x.suffix) + '</span>', '<span class="note">' + esc(x.label || '公共服务') + (x.reason === 'freq' ? ' · 多台设备、多个应用都在用' : '') + '</span>');
  }).join('') + '<div class="note">公共 DNS / CDN / 云存储 / 支付 SDK 被很多应用共用，不作为起名依据，也不会加入规则库</div></div>';
}
function discDetailHtml(g) {
  var gs = g.guess || {}, sg = g.suggest || {}, f = S.discForm || { name: '', cat: 'unknown', sufs: {} }, h = '<button class="dback" data-act="disc-back">‹ 返回列表</button>';
  h += '<div style="text-align:center;margin-bottom:6px"><div style="font-size:19px;font-weight:800">' + esc(sg.name || gs.name || g.id) + '</div><div class="tags" style="display:flex;gap:4px;justify-content:center;flex-wrap:wrap;margin-top:6px">' + discTags(g) + '</div></div>';
  // v5.28 B2: 综合建议(每个来源一条人话依据; 分歧时提醒人工确认)
  if (sg.sources && sg.sources.length) {
    h += '<div class="dsec">综合建议 · ' + esc(GCONF[sg.conf] || '建议') + '</div><div class="dbox">' + sg.sources.map(function (x) { return kv(esc(SGSRC[x.src] || x.src), esc(x.name) + (x.basis ? '<div class="note" style="font-weight:500">' + esc(x.basis) + '</div>' : '')); }).join('') + (sg.conflict ? '<div class="note warn">两个来源给出的名字不一样，已取更可信的那个，请人工确认</div>' : '') + '</div>';
  }
  h += '<div class="dsec">判断依据</div>';
  // 本机安装包
  h += '<div class="dbox">' + (g.apk && g.apk.length ? g.apk.map(function (a, i) { return kv(i ? '也可能' : '本机 App', esc(a.label || a.pkg) + '<div class="note mono" style="font-weight:500">' + esc(a.pkg) + ' · 命中 ' + esc((a.suffixes || []).join(', ')) + '</div>'); }).join('') : kv('本机 App', '<span class="note">本机安装包里没找到这些域名</span>')) + '</div>';
  // 证书
  var c = g.cert;
  h += '<div class="dbox" style="margin-top:8px">' + (!c ? kv('服务器证书', '<span class="note">还没获取</span>') : c.err ? kv('服务器证书', '<span class="note">' + esc(c.err) + '</span>') :
    kv('证书主体', esc(c.org || '（证书没写组织名）') + (g.company ? '<div class="note">→ ' + esc(g.company) + '</div>' : '') + (g.cert_unused ? '<div class="note warn">' + esc(g.cert_unused) + '</div>' : '')) + kv('签发', esc(c.issuer || '—')) + (c.sans && c.sans.length ? kv('同证书域名', '<span class="mono" style="font-size:11.5px;font-weight:500">' + esc(c.sans.slice(0, 8).join(' ')) + (c.sans.length > 8 ? ' …' : '') + '</span>') : '')) +
    '<div class="btns" style="margin:2px 0 0"><button class="btn sec press" data-act="disc-probe">' + ico('refresh') + (c ? '重新获取证书' : '立即获取证书') + '</button></div></div>';
  // 指纹
  h += '<div class="dbox" style="margin-top:8px">' + kv('网络指纹', g.family_name ? esc(g.family_name) + ' 系网络库' + (g.family_conf ? '<span class="note"> · ' + Math.round(num(g.family_conf) * 100) + '%</span>' : '') : '<span class="note">没有匹配到已知家族</span>') +
    ((g.ja4 || []).length ? kv('JA4', '<span class="mono" style="font-size:11px;font-weight:500">' + esc(g.ja4.slice(0, 2).map(function (x) { return typeof x === 'string' ? x : x.ja4 + ' ×' + num(x.count); }).join(' ')) + '</span>') : '') + '</div>';
  // 观测
  h += '<div class="dsec">看到的域名 · ' + num(g.hits) + ' 次</div><div class="dbox">' + (g.domains || []).slice(0, 10).map(function (d) { return kv('<span class="mono" style="color:var(--text-1);font-size:12px">' + esc(d.name) + '</span>', '<span class="note">' + num(d.count) + ' 次</span>'); }).join('') +
    kv('出现在', esc(devNames(g.devices).join('、') || '—')) + (g.last_seen ? kv('最近', ago(g.last_seen)) : '') + '</div>' + discSharedHtml(g);
  // 表单
  h += '<div class="dsec">确认后加入规则库</div>' +
    '<label class="field">应用名称<span class="box"><input id="dc-name" maxlength="40" placeholder="比如：小红书" value="' + esc(f.name) + '"></span></label>' +
    '<div class="note" style="margin:10px 0 6px">分类</div><div class="dchips">' + DCAT.map(function (x) { return '<button class="dchip cat' + (f.cat === x[0] ? ' on' : '') + '" data-dcat="' + x[0] + '">' + x[1] + '</button>'; }).join('') + '</div>' +
    '<div class="note" style="margin:10px 0 6px">要加入的域名（点选取消）' + ((g.cert_siblings || []).length ? ' · 虚线的是同证书里的兄弟域名' : '') + '</div><div class="dchips">' + Object.keys(f.sufs).map(function (x) { return '<button class="dchip' + (f.sufs[x] ? ' on' : '') + '" data-dsuf="' + esc(x) + '"' + ((g.suffixes || []).indexOf(x) < 0 ? ' style="border-style:dashed"' : '') + '>' + esc(x) + '</button>'; }).join('') + '</div>' +
    '<div class="btns" style="margin-top:14px"><button class="btn sec press" data-act="disc-ignore">忽略</button><button class="btn pri press" data-act="disc-confirm">确认加入规则库</button></div>';
  return h;
}
function discAct(act) {
  var id = S.discSel, g = id && discGroup(id), form = S.discForm;
  function finishGroup(message) {
    toast(message);
    if (S.discSel === id) {
      // 每次打开都会创建新表单。旧回执不能关掉同一候选的新草稿。
      if (S.discForm === form) S.discSel = null;
      else if (S.discForm) S.discForm.completed = g;
    }
    if (S.disc && S.disc.groups) S.disc.groups = S.disc.groups.filter(function (x) { return x.id !== id; });
    if (!S.discSel) paintDiscSheet();
    paintDiscEntry();
    loadDisc();
  }
  if (act === 'disc-open') return discSheet();
  if (act === 'disc-back') { S.discSel = null; S.discManage = false; $('#disc-body').innerHTML = discListHtml(); return; }
  if (act === 'disc-manage') { S.discSel = null; S.discManage = true; $('#disc-body').innerHTML = discManageHtml(); return; }
  if (act === 'disc-scan') return api.action('apk_scan').then(function (r) { toast(r.detail || '已请求扫描'); loadDisc(); }).catch(function (e) { toast(errText(e), 'err'); });
  if (id && form && form.completed) { toast('此候选已处理，保留了当前草稿，请返回列表', 'warn'); return; }
  if (!g) return;
  if (act === 'disc-probe') { toast('正在连接 ' + ((g.domains || [])[0] || {}).name + ' 读取证书…'); return api.action('discover_probe', { id: id }, { timeout: 20000, maxTime: 18 }).then(function () { toast('已获取证书'); }).catch(function (e) { toast(errText(e), 'warn'); }).then(loadDisc); }
  if (act === 'disc-ignore') return api.action('discover_ignore', { id: id }).then(function () { finishGroup('已忽略'); }).catch(function (e) { toast(errText(e), 'err'); });
  if (act === 'disc-confirm') {
    var name = ($('#dc-name').value || '').trim(), f = S.discForm, sufs = Object.keys(f.sufs).filter(function (x) { return f.sufs[x]; });
    if (!name) { toast('先填应用名称', 'warn'); $('#dc-name').focus(); return; }
    if (!sufs.length) { toast('至少保留一个域名', 'warn'); return; }
    return api.action('discover_confirm', { id: id, name: name, category: f.cat, suffixes: sufs.join(',') }).then(function (r) {
      rulesChangedElsewhere();
      finishGroup(r.detail || ('「' + name + '」已加入规则库'));
    }).catch(function (e) { toast(errText(e), 'err'); });
  }
}
function paintIdent() {
  var el = $('#dpi-ident');
  if (!el) return;
  var ds = S.devices.filter(function (d) { return d.ident; })
    .sort(function (a, b) { return (b.online - a.online) || num(b.ident.confidence) - num(a.ident.confidence); });
  if (!ds.length) {
    el.innerHTML = '<div class="empty">还没有识别结果 · 设备重新连接热点后会通过 DHCP / mDNS 自动识别</div>';
    return;
  }
  var tot = S.devices.filter(function (d) { return d.online; }).length;
  var got = ds.filter(function (d) { return d.online; }).length;
  el.innerHTML = '<div class="note" style="padding:11px 15px 4px">在线 ' + tot + ' 台，已识别 ' + got + ' 台</div>' +
    ds.slice(0, 30).map(function (d) {
      var conf = clamp(num(d.ident.confidence), 0, 100);
      return '<div class="dpi-client-card">' +
        '<span class="dpi-dev-av">' + d.icon + '</span>' +
        '<div class="dpi-dev-main">' +
          '<div class="dpi-dev-head">' +
            '<span class="dpi-dev-nm">' + esc(d.name) + (d.sim ? ' <span class="badge b-sim">模拟</span>' : '') + '</span>' +
            '<span class="dpi-conf-wrap"><span class="dpi-conf-track"><i style="width:' + conf + '%"></i></span><span class="pill-count">' + conf + '%</span></span>' +
          '</div>' +
          '<div class="dpi-dev-id">' + esc(d.idText || '—') + (d.online ? '' : ' · 离线') + '</div>' +
          (d.ident.evidence && d.ident.evidence.length ? '<div class="dpi-meta-pills">' +
            d.ident.evidence.slice(0, 3).map(function (ev) {
              return '<span class="dpi-mpill">' + esc((EV_SRC[ev.src] || ev.src) + ': ' + ev.detail) + '</span>';
            }).join('') + '</div>' : '') +
        '</div></div>';
    }).join('');
}
function paintUnknown() {
  var el = $('#dpi-unknown'); if (!el) return;
  var obs = dpiObservation();
  if (!obs.active) { morph(el, '<div class="empty">' + esc(obs.reason) + '</div>'); return; }
  var unk = unknownHints(), list = unk || domainHints();
  var tt = $('#dpi-unknown-t'); if (tt) tt.textContent = unk ? '自动标注公共 CDN / SDK · 避免误绑单应用' : '高频域名观察 · 自动识别公共基础设施';
  if (!list) { morph(el, '<div class="empty">等待 dpid 数据…</div>'); return; }
  if (!list.length) { morph(el, '<div class="empty">还没有抓到未识别域名</div>'); return; }
  var sharedCnt = 0;
  var enriched = list.map(function (u) {
    var inf = typeof classifyInfraHost === 'function' ? classifyInfraHost(u.n) : null;
    if (inf && inf.shared) sharedCnt++;
    return { u: u, inf: inf };
  });
  var shown = S.hideSharedUnk ? enriched.filter(function (x) { return !(x.inf && x.inf.shared); }) : enriched;
  var bar = '<div class="sni-row" data-mkey="unk-bar" style="justify-content:space-between;background:var(--input)">' +
    '<span style="font-size:12px;color:var(--text-2)">共 ' + enriched.length + ' 个域名，已自动豁免 <b>' + sharedCnt + '</b> 个公共 CDN/SDK</span>' +
    '<button type="button" class="wp-mpill press' + (S.hideSharedUnk ? ' on' : '') + '" data-act="toggle-hide-shared">' +
      (S.hideSharedUnk ? '已隐藏公共 CDN (' + sharedCnt + ')' : '隐藏公共 CDN/SDK') +
    '</button></div>';
  morph(el, bar + (shown.length ? shown.map(function (x) {
    var u = x.u, inf = x.inf, isSh = inf && inf.shared;
    return '<div class="sni-row' + (isSh ? ' is-shared-infra' : '') + '" data-mkey="sni:' + esc(u.n) + '"><span class="dw"><span class="d" style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">' + esc(u.n) + ' ' + (inf ? infraBadgeHtml(inf) : '') + '</span><span class="c">' + Object.keys(u.k).join('/') + ' · ' + u.c + ' 次 · 后缀 ' + esc(guessSuffix(u.n)) + (isSh ? ' · 多应用共用基础设施' : '') + '</span></span>' +
      (isSh ? '<span class="badge b-gray">已豁免</span>' : '<button class="btn sec press" data-rule-tpl="' + esc(u.n) + '">生成规则</button>') + '</div>';
  }).join('') : '<div class="empty">过滤公共 CDN/SDK 后暂无剩余未知专属域名</div>'));
}
// 生成模板时跳过已有域名。重提草稿时需同时匹配完整首域和上次确认的 ID。
function dpiTemplateID(rules, suffix, template) {
  var base = ('user_' + suffix.replace(/[^a-z0-9]+/g, '_')).replace(/_+$/, '').slice(0, 48);
  var used = new Set();
  for (var i = 0; i < rules.length; i++) {
    var r = rules[i]; if (!r) continue;
    used.add(String(r.id || '').trim().toLowerCase());
    if (!Array.isArray(r.suffixes)) continue;
    var match = r.suffixes.findIndex(function (v) {
      return String(v).trim().toLowerCase().replace(/^\*?\.|\.$/g, '') === suffix;
    });
    if (match < 0) continue;
    if (!template) return '';
    if (match === 0 && r.id && template.savedID === r.id) return r.id;
    throw new Error('域名「' + suffix + '」已有其他规则，请先核对当前规则库');
  }
  var id = base;
  for (var n = 2; used.has(id); n++) id = base + '_' + n;
  return id;
}
function mergeCustomDpiRules(existingRaw, incomingObj, templates, assigned) {
  var exObj = existingRaw;
  if (typeof exObj === 'string') {
    try { exObj = exObj.trim() ? JSON.parse(exObj) : null; } catch (_) { exObj = null; }
  }
  var exRules = Array.isArray(exObj) ? exObj : (exObj && Array.isArray(exObj.rules) ? exObj.rules : null);
  if (!exRules) return null;
  var inRules = incomingObj && Array.isArray(incomingObj.rules) ? incomingObj.rules : [];
  if (!exRules.length && !templates) return incomingObj;
  var byId = {}, merged = [];
  exRules.forEach(function (r) {
    if (!r || typeof r !== 'object') return;
    var rid = String(r.id || '');
    if (rid) byId[rid] = merged.length;
    merged.push(r);
  });
  inRules.forEach(function (r) {
    if (!r || typeof r !== 'object') return;
    var rid = String(r.id || '');
    var template = templates && templates.get(rid);
    if (template && r.suffixes && template.suffix === r.suffixes[0]) {
      rid = dpiTemplateID(merged, template.suffix, assigned && template);
      if (!rid) return;
      if (assigned) assigned.set(template, rid);
      var old = merged[byId[rid]];
      if (old) {
        r = Object.assign({}, old, r);
        r.suffixes = Array.from(new Set(r.suffixes.concat(old.suffixes.slice(1))));
      }
      r.id = rid;
    }
    if (rid && Object.prototype.hasOwnProperty.call(byId, rid)) merged[byId[rid]] = r;
    else { if (rid) byId[rid] = merged.length; merged.push(r); }
  });
  return {
    schema_version: (incomingObj && incomingObj.schema_version) || (exObj && exObj.schema_version) || '1.0',
    rules_version: (incomingObj && incomingObj.rules_version && incomingObj.rules_version !== 'empty') ? incomingObj.rules_version : ('user-' + today()),
    rules: merged
  };
}
function findInvalidOrSharedRuleDomain(rulesArr) {
  var list = Array.isArray(rulesArr) ? rulesArr : [];
  for (var i = 0; i < list.length; i++) {
    var r = list[i];
    if (!r || typeof r !== 'object') continue;
    var doms = [].concat(Array.isArray(r.suffixes) ? r.suffixes : [], Array.isArray(r.domains) ? r.domains : []);
    for (var j = 0; j < doms.length; j++) {
      var d = String(doms[j] || '').trim().toLowerCase().replace(/^\*\.?/, '').replace(/^\.+|\.+$/g, '');
      if (!d) continue;
      if (d.indexOf('.') < 0 || /^(com|net|org|gov|edu)\.cn$|^co\.(uk|jp)$|^com\.(au|br|hk|tw)$/.test(d)) {
        return { host: d, reason: '禁止将公共顶级后缀写入单应用规则' };
      }
      var inf = typeof classifyInfraHost === 'function' ? classifyInfraHost(d) : null;
      if (inf && inf.shared) {
        return { host: d, reason: '属于多应用共用的公共基础设施（' + (inf.label || 'CDN/SDK') + '），请移除后再保存以免误伤其他应用' };
      }
    }
  }
  return null;
}
// 请求只属于发起时的编辑器和草稿。用户即使改动后又改回原文，旧导出也已失效。
function invalidateRulesRead(ta) {
  if (!ta || !ta._rulesRead) return;
  if (ta._rulesRead.exporting && $('#rules-text') === ta) rulesOut('已保留当前草稿');
  ta._rulesRead = null;
}
function beginRulesRead(ta, exporting) {
  var slot = ta._rulesRead = { draft: ta.value, exporting: exporting };
  return function () {
    if (ta._rulesRead !== slot || $('#rules-text') !== ta || !ta.isConnected || ta._rulesEdit) return false;
    ta._rulesRead = null;
    return ta.value === slot.draft;
  };
}
function ruleTemplate(host) {
  var suf = guessSuffix(host), ta = $('#rules-text'); if (!ta || !suf) return;
  var inf0 = typeof classifyInfraHost === 'function' ? classifyInfraHost(suf) : null;
  if (inf0 && inf0.shared) {
    toast('「' + suf + '」属于公共共享基础设施（' + (inf0.label || 'CDN/SDK') + '），不可绑定单一应用', 'warn');
    return;
  }
  invalidateRulesRead(ta);
  var wasEmpty = !ta.value.trim();
  var obj = null; try { obj = !wasEmpty ? JSON.parse(ta.value) : null; } catch (_) { obj = null; }
  if (Array.isArray(obj)) obj = { rules: obj };
  if (!obj || !Array.isArray(obj.rules)) {
    obj = { schema_version: '1.0', rules_version: 'user-' + today(), rules: [] };
    ta.dataset.needsMerge = '1';
    ta._ruleTemplates = new Map();
  }
  var id = dpiTemplateID(obj.rules, suf);
  if (id) {
    obj.rules.push({ id: id, app: '待确认应用', category: 'unknown', confidence: 'user', suffixes: [suf] });
    if (ta._ruleTemplates) ta._ruleTemplates.set(id, { suffix: suf });
  }
  ta.value = JSON.stringify(obj, null, 2);
  S.open.rules = true; var rb = $('#rules'); if (rb) rb.classList.add('open');
  if (wasEmpty && !ta._rulesEdit) {
    var accept = beginRulesRead(ta, false);
    api.getSafe('/api/dpi_rules', null, null).then(function (r) {
      if (!accept() || !r || !r.rules) return;
      if (document.activeElement === ta) return;
      var cur = null; try { cur = ta.value.trim() ? JSON.parse(ta.value) : null; } catch (_) { cur = null; }
      if (!cur || !Array.isArray(cur.rules)) return;
      var merged = mergeCustomDpiRules(r.rules, cur, ta._ruleTemplates);
      if (!merged) return;
      ta.value = JSON.stringify(merged, null, 2);
      ta.dataset.exported = '1';
      delete ta.dataset.needsMerge; delete ta._ruleTemplates;
    });
  }
  toast('已加入规则模板（' + suf + '），改好 app / category 后点「保存并请求重载」');
}
function rulesOut(t, cls) { var o = $('#rules-out'); if (!o) return; o.hidden = false; o.textContent = t; o.style.color = cls === 'err' ? 'var(--badge-red)' : ''; }
function setRulesDocument(ta, raw) {
  if (ta.value !== raw) ta.value = raw;
  ta._rulesSaved = ta.value;
  if (raw) ta.dataset.exported = '1';
  else delete ta.dataset.exported;
  delete ta.dataset.needsMerge; delete ta._ruleTemplates;
  delete ta.dataset.mergeImport; delete ta._rulesChange;
}
// 切页会保留编辑器。其他入口写入成功后，同步干净副本，保留未提交的编辑。
function rulesChangedElsewhere(raw) {
  var ta = $('#rules-text'); if (!ta) return;
  invalidateRulesRead(ta);
  var change = raw ? '设置页已恢复自定义域名' : '发现页已更新自定义规则';
  if (ta._rulesEdit || ta.value !== (ta._rulesSaved || '')) {
    delete ta._rulesEdit;
    ta._rulesSaved = raw || '';
    ta._rulesChange = change;
    rulesOut(change + ' · 已保留当前草稿，请核对后再保存', 'err');
    return;
  }
  var refresh = !raw && ta.value;
  setRulesDocument(ta, raw || '');
  if (refresh) rulesAct('rules-export');
  else rulesOut(change + ' · 生效待确认');
}
// 导入脚本只确认文件与通知。旧脚本缺少通知状态，不能从导出内容或规则版本推断已生效。
function rulesWriteResult(ta, edit, r, error) {
  if (!ta.isConnected || ta._rulesEdit !== edit) return;
  delete ta._rulesEdit;
  var detail = String((r && r.detail) || (error && error.detail) || '').trim();
  var marker = /; reload_notification=(sent|skipped|failed); activation=pending$/.exec(detail);
  var state = marker ? marker[1] : detail === 'ERR: rules saved but reload notification failed' ? 'failed' : '';
  if (state !== 'failed' && (error || !r || r.ok !== true)) {
    var missing = edit.reset ? '未确认自定义规则删除结果' : '未确认本次规则保存结果';
    rulesOut(error ? errText(error) : detail || (r && r.error) || missing, 'err');
    toast(missing, 'warn');
    return;
  }
  // 回执只对应提交时的草稿，不能清掉等待期间新输入的内容。
  var changed = ta.value !== edit.draft;
  var saved = edit.reset ? '' : edit.merged || edit.draft;
  if (changed) {
    ta._rulesSaved = saved;
    if (edit.assigned) edit.assigned.forEach(function (id, template) { template.savedID = id; });
  } else setRulesDocument(ta, saved);
  var notice = state === 'sent' ? '重载通知已发出' : state === 'failed' ? '重载通知失败' :
    state === 'skipped' ? '未发送重载通知' : '重载通知待确认';
  var msg = (edit.reset ? '自定义规则已删除' : '自定义规则已保存') + ' · ' + notice + ' · 生效待确认';
  if (changed) msg += ' · 当前草稿未提交';
  rulesOut(msg, state === 'failed' ? 'err' : '');
  toast(msg, state === 'sent' ? '' : 'warn');
}
function rulesAct(act) {
  var ta = $('#rules-text');
  if (!ta) return;
  if (act === 'rules-export') {
    if (ta._rulesEdit) { toast('规则变更尚未确认，请稍后重读', 'warn'); return; }
    var accept = beginRulesRead(ta, true);
    rulesOut('读取中…');
    return api.get('/api/dpi_rules', null, { timeout: 15000, maxTime: 13 }).then(function (r) {
      if (!accept()) return;
      var raw = typeof r.rules === 'string' ? r.rules : JSON.stringify(r.rules || r, null, 2);
      setRulesDocument(ta, /^\s*\[/.test(raw) ? '{"rules":' + raw + '}' : raw);
      rulesOut('已读取 · 来源 ' + (r.source || '—') + ' · ' + (ta.value.length / 1024).toFixed(1) + ' KB');
    }, function (e) { if (accept()) rulesOut(errText(e), 'err'); });
  }
  invalidateRulesRead(ta);
  if (act === 'rules-import' || act === 'rules-append') {
    var draft = ta.value, txt = draft.trim(); if (!txt) { toast('先粘贴规则 JSON', 'warn'); return; }
    var parsed;
    try { parsed = JSON.parse(txt); } catch (e) { rulesOut('JSON 格式错误：' + e.message, 'err'); return; }
    if (!parsed || !Array.isArray(parsed.rules)) { rulesOut('JSON 缺少顶层 rules 数组', 'err'); return; }
    if (txt.length > 512 * 1024) { rulesOut('超过 512 KB', 'err'); return; }
    var badDom = findInvalidOrSharedRuleDomain(parsed.rules);
    if (badDom) {
      rulesOut('拒绝保存域名「' + badDom.host + '」：' + badDom.reason, 'err');
      toast('请先移除共享或非法域名：' + badDom.host, 'warn');
      return;
    }
    var explicitAppend = act === 'rules-append' || ta.dataset.mergeImport === '1';
    var pendingTplMerge = !explicitAppend && ta.dataset.needsMerge === '1';
    var templates = pendingTplMerge && ta._ruleTemplates && new Map(ta._ruleTemplates);
    var desc = explicitAppend || pendingTplMerge
      ? '按 id 合并自定义规则，保留已有的其他条目。保存后将请求识别服务重载。'
      : '用编辑器内容替换自定义规则，内置规则不受影响。保存后将请求识别服务重载。';
    if (ta._rulesChange) desc = ta._rulesChange + '，当前草稿较早，保存可能覆盖最新内容。' + desc;
    var savePrompt = ta._rulesRead = {};
    return confirmSheet('保存自定义规则库？', desc, '保存', { safe: true }).then(function (ok) {
      if (ta._rulesRead !== savePrompt) return;
      invalidateRulesRead(ta);
      if (!ok) return;
      var edit = ta._rulesEdit = { draft: draft };
      rulesOut('保存中…');
      var prep = pendingTplMerge
        ? api.getSafe('/api/dpi_rules', null, null).then(function (r0) {
            edit.assigned = new Map();
            var finObj = r0 && mergeCustomDpiRules(r0.rules, parsed, templates, edit.assigned);
            if (finObj) {
              var finTxt = JSON.stringify(finObj, null, 2);
              if (finTxt.length > 512 * 1024) throw new Error('合并后超过 512 KB');
              edit.merged = finTxt;
              return { txt: finTxt, merge: false };
            }
            if (templates) throw new Error('无法核对已有规则的域名和 ID，请稍后重试');
            return { txt: txt, merge: true };
          })
        : Promise.resolve({ txt: txt, merge: explicitAppend });
      return prep.then(function (payload) {
        if (ta._rulesEdit !== edit) return;
        return api.post('/api/dpi_rules', { rules: payload.txt, merge: payload.merge }, { timeout: 30000, maxTime: 28 });
      }).then(function (r) { rulesWriteResult(ta, edit, r); },
        function (e) { rulesWriteResult(ta, edit, e && e.body, e); });
    });
  }
  if (act === 'rules-reset') {
    var resetPrompt = ta._rulesRead = {};
    return confirmSheet('恢复内置规则库？', '删除自定义规则后，将请求识别服务重载。', '恢复').then(function (ok) {
      if (ta._rulesRead !== resetPrompt) return;
      invalidateRulesRead(ta);
      if (!ok) return;
      var edit = ta._rulesEdit = { draft: ta.value, reset: true };
      rulesOut('删除中…');
      return api.action('dpi_rules_reset', {}, { timeout: 30000, maxTime: 28 })
        .then(function (r) { rulesWriteResult(ta, edit, r); },
          function (e) { rulesWriteResult(ta, edit, e && e.body, e); });
    });
  }
  if (act === 'rules-update') {
    rulesOut('正在检查…');
    return api.action('dpi_rules_update', { mode: 'check' }, { timeout: 40000, maxTime: 38 }).then(function (r) {
      var d = detailJSON(r);
      var curVer = d.current ? (/^builtin(?:[-_+]|$)/i.test(String(d.current).trim()) ? '内置规则库（随模块版本）' : String(d.current)) : '—';
      if (String(d.update_available) !== 'yes') { rulesOut('已是最新 · 当前 ' + curVer + (d.remote ? ' · 远端 ' + d.remote : '')); return; }
      rulesOut('有新版本：' + curVer + ' → ' + d.remote);
      return confirmSheet('更新规则库？', '当前 ' + esc(curVer) + '，远端 ' + esc(d.remote) + '。', '更新', { safe: true }).then(function (ok) {
        if (!ok) return;
        rulesOut('正在下载安装…');
        return api.action('dpi_rules_update', { mode: 'install' }, { timeout: 90000, maxTime: 88 }).then(function (r2) { rulesOut(r2.detail || '已更新'); toast('规则库已更新'); });
      });
    }).catch(function (e) { rulesOut(errText(e), 'err'); });
  }
}
