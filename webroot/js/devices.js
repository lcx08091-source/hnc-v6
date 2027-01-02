/* HNC WebUI · devices.js —— 设备页: 列表/卡片/筛选、配额·分时段·应用时长、设备识别与实时连接、设备操作、限速模板、全局操作 */
'use strict';

/* ═════════════════════ 设备页 ═════════════════════ */
var FILTERS = [['recent', '近 7 天活跃', '在线或 7 天内出现过'], ['online_only', '只看在线', '只显示当前连着热点的设备'], ['all', '显示全部', '包括很久没出现的历史设备'], ['offline_rules', '只看离线规则', '已离线但还留着限速/延迟/封锁规则的设备']];
function deviceScopeList(filter) {
  var q = S.q.trim().toLowerCase(), wk = Date.now() / 1000 - 7 * 86400;
  return S.devices.filter(function (d) {
    if (S.hiddenOffline && S.hiddenOffline[d.mac]) return false;
    if (filter === 'online_only' && !d.online) return false;
    if (filter === 'recent' && !d.online && !(d.lastSeen > wk) && !d.hasRule) return false;
    if (filter === 'offline_rules' && !(!d.online && d.hasRule)) return false;
    return !q || (d.name + ' ' + d.ip + ' ' + d.mac + ' ' + d.vendor + ' ' + d.idText).toLowerCase().indexOf(q) >= 0;
  });
}
// One predicate for each quick filter. Counts, queued batch operations and
// the two roster presenters must agree, even when a search is also active.
var DEVICE_VIEWS = [
  ['all', '全部', null],
  ['online', '在线', function (d) { return d.online; }],
  ['shaped', '限速', function (d) { return d.limitOn || d.down > 0 || d.up > 0; }],
  ['sqm', '优先/分流', function (d) { return d.sqm || d.appQos; }],
  ['blocked', '封锁', function (d) { return d.blocked; }],
  ['rmac', '随机 MAC', function (d) { return d.rmac; }]
];
function deviceViewCounts(filter) {
  var list = deviceScopeList(filter);
  return DEVICE_VIEWS.map(function (choice) {
    return [choice[0], choice[1], choice[2] ? list.filter(choice[2]).length : list.length];
  });
}
function visibleDevs() {
  var list = deviceScopeList(S.filter);
  var view = DEVICE_VIEWS.find(function (v) { return v[0] === S.qpill; });
  return view && view[2] ? list.filter(view[2]) : list;
}
function modeSuffix(kind, d) {
  var limit = kind === 'limit', m = limit ? d.limitMode : d.delayMode;
  var pending = limit ? d.limitPending : d.delayPending;
  var degraded = limit ? m === 'down_only' || d.targetUp > 0 : m === 'egress_only';
  if (d.sim) return ' · 预览';
  if (m === 'failed') return ' · 失败';
  if (pending || m === 'pending' || m === 'pending_sync') return ' · 待同步' + (degraded ? ' · 上行暂不可用' : '');
  if (d.online === false) return ' · 已保存';
  if (degraded) return ' · 仅下行';
  if (m === 'none') return ' · 未下发';
  if (m === 'full') return ' · 双向';
  return ' · 目标';
}
function manualDeviceBlock(d) {
  if (!d) return null;
  if (d.sim) return d.blocked;
  var e = d.eff;
  return e && e.observation_available !== false && typeof e.manual_blocked === 'boolean' ? e.manual_blocked : null;
}
function policyBlocksDevice(e) {
  return !!e && (e.schedule_blocked === true || e.quota_blocked === true);
}
function deviceBlockSources(d) {
  var e = d.eff || {}, sources = [];
  if (d.sim) return '模拟封锁';
  if (manualDeviceBlock(d) === true) sources.push('手动黑名单');
  if (e.schedule_blocked === true || e.blocked && e.reason === 'schedule') sources.push('时段断网');
  if (e.quota_blocked === true || e.blocked && e.reason === 'quota') sources.push('配额断网');
  return sources.join(' · ') || '封锁来源待核对';
}
function badges(d) {
  var b = '';
  if (d.sim) b += '<span class="badge b-sim" title="模拟环境里的虚构设备，操作不会碰 tc / iptables">模拟</span>';
  // 缓存只遮蔽可能过期的状态，始终保留模拟身份。
  if (S.devicesStale || S.rulesStale) return b + '<span class="badge b-warn">缓存</span>';
  if (d.blocked) b += '<span class="badge b-red">' + deviceBlockSources(d) + '</span>';
  else if (!d.online) b += '<span class="badge b-gray">离线</span>';
  if (typeof isUsbTetherIface === 'function' && isUsbTetherIface(d.iface)) {
    b += '<span class="badge b-acc" title="通过 USB 数据线共享网络（' + esc(d.iface) + '）">USB 有线共享</span>';
  }
  if (d.limitOn) b += '<span class="badge ' + (d.limitMode === 'failed' ? 'b-red' : d.limitPending ? 'b-warn' : 'b-acc') + '">限速 ' + (mbpsToMBs(d.down) || '∞') + '/' + (mbpsToMBs(upTarget(d)) || '∞') + ' MB/s' + modeSuffix('limit', d) + '</span>';
  else if (d.limitPending) b += '<span class="badge b-warn">清除限速待同步</span>';
  if (d.hasDelay) b += '<span class="badge ' + (d.delayMode === 'failed' ? 'b-red' : d.delayPending ? 'b-warn' : 'b-pur') + '">延迟 ' + d.delay + 'ms' + (d.jitter ? ' · 抖动 ' + d.jitter + 'ms' : '') + (d.loss ? ' · 丢包 ' + d.loss + '%' : '') + modeSuffix('delay', d) + '</span>';
  else if (d.delayPending) b += '<span class="badge b-warn">清除弱网待同步</span>';
  if (d.sqm) b += '<span class="badge ' + (d.hasDelay || d.delayPending ? 'b-warn' : 'b-acc') + '">' + (d.hasDelay || d.delayPending ? '弱网优先 · SQM 暂停' : '低延迟配置') + '</span>';
  if (d.wl) b += '<span class="badge b-ok">白名单</span>';
  b += policyBadges(d);
  if (d.applyError) b += '<span class="badge b-red" title="' + esc(d.applyError) + '">应用出错</span>';
  if (d.vpn) b += vpnBadge(d.vpn);
  if (d.autoInhFrom) b += '<span class="badge b-ok" title="自动合并自 ' + esc(d.autoInhName || d.autoInhFrom) + (d.autoInhScore ? '（匹配度 ' + num(d.autoInhScore) + '）' : '') + '">无感继承</span>';
  else if (d.rmac) b += '<span class="badge b-gray" title="Android/iOS 隐私 Wi-Fi 的随机 MAC；高置信度换地址时自动继承规则">随机 MAC</span>';
  if (d.mergedInto) b += '<span class="badge b-gray" title="这个旧 MAC 已合并到 ' + esc(d.mergedInto) + '">已合并</span>';
  if (typeof v6DeviceBadgesHtml === 'function') b += v6DeviceBadgesHtml(d, true);
  return b;
}

/* ═══ 配额 / 分时段 / 实际生效 / 应用时长 / 类别封锁 ═══ */
var GB = 1073741824;
function fmtDur(sec) {
  sec = Math.max(0, Math.round(num(sec))); if (sec < 60) return sec ? '不到 1 分' : '0 分';
  var h = Math.floor(sec / 3600), m = Math.floor(sec % 3600 / 60);
  return h ? h + ' 小时' + (m ? ' ' + m + ' 分' : '') : m + ' 分';
}
var EFF_SRC = { manual: '手动设置', schedule: '分时段', quota: '流量配额', block: '黑名单' };
function effWhat(e) {
  if (!e) return '';
  if (e.blocked) return '断网';
  var dn = num(e.down_mbps), up = num(e.up_mbps);
  return dn > 0 || up > 0 ? '限速 ↓' + (mbpsToMBs(dn) || '∞') + ' / ↑' + (mbpsToMBs(up) || '∞') + ' MB/s' : '不限速';
}
// 命中策略、配置落盘、指令下发、规则读回核验是不同阶段。卡片与配额/时段共用同一判定。
function policyState(d, quota) {
  var e = d.eff || {}, q = d.quota || {};
  var st = e.apply_state || q.apply_state, steps = e.steps || {};
  var states = Object.keys(steps).map(function (k) { return steps[k]; });
  if (d.sim || e.sim || q.sim) return '模拟预览';
  if (e.policy_pending) return st === 'unavailable' || e.observation_available === false ? '无法读取规则' : '等待重算';
  if (quota && (q.triggered === false || (e.reason && e.reason !== 'quota'))) return '未接管';
  if (st === 'failed' || st === 'unsupported' || (quota && q.apply_state === 'failed')) return '执行失败';
  if (st === 'partial' || states.some(function (v) { return v === 'failed' || v === 'partial'; })) return '仅部分完成';
  if (st === 'unavailable' || e.observation_available === false) return '无法读取规则';
  if (e.apply_error || q.apply_error) return '执行失败';
  if (st === 'pending_sync' || e.pending_sync || q.pending_sync || d.limitPending || states.indexOf('pending') >= 0) return '待同步';
  if (st === 'saved' || d.online === false) return '已保存';
  if (e.blocked_pending_release || (e.observed && (e.observed.blocked !== e.blocked ||
      (!e.blocked && (num(e.observed.down_mbps) !== num(e.down_mbps) || num(e.observed.up_mbps) !== num(e.up_mbps)))))) return '规则未同步';
  if (e.applied !== true || (quota && q.applied !== true)) return '待核验';
  if (states.some(function (v) { return v === 'unsupported' || v === 'compensated'; })) return '仅部分完成';
  if (states.indexOf('unknown') >= 0) return '待核验';
  if (st === 'verified' && e.verified === true && (!quota || q.verified === true)) return '规则已核验';
  if (st === 'applied' && e.applied === true) return '指令已下发';
  return '待核验';
}
function effLine(d) {
  var e = d.eff; if (!e) return '';
  var w = effWhat(e), src = e.blocked && !d.sim ? deviceBlockSources(d) : EFF_SRC[e.reason] || e.reason || '';
  var srcHtml = src && !(e.reason === 'manual' && w === '不限速') ? '<span class="src">· 来自' + esc(src) + '</span>' : '';
  var status = policyState(d);
  var note = '';
  if (e.reason === 'quota' && d.quota && d.quota.preserved === true && d.quota.state === 'unknown') {
    note += '<div class="note warn">上次执行的配额规则暂保留，当前用量待核实。</div>';
  }
  if (e.blocked_pending_release === true) note += '<div class="note warn">后续规则尚未完整下发，仍保持断网</div>';
  if (e.apply_error) note += '<div class="note err">' + esc(e.apply_error) + '</div>';
  if (e.observation_available !== false && !d.sim && e.observed) {
    var observed = effWhat(e.observed);
    if (observed !== w) note += '<div class="note warn">规则读回 · ' + esc(observed) + '</div>';
  }
  if (e.policy_pending) return '<div class="eff">策略已保存 · ' + esc(status) + '</div>' + note;
  return '<div class="eff">' + esc(status) + ' · 目标 <b>' + esc(w) + '</b>' + srcHtml + '</div>' + note;
}
// 设备页按需读取原始核验报告。设置页可延迟加载，且展示用的归一化会给缺失字段填默认值。
function limitCheckIssue(d) {
  var hs = S.hotspot || {}, e = d.eff || {};
  if (d.sim || e.sim) return '模拟设备不读取实际队列。';
  if (!S.connected || S.devicesStale || S.rulesStale || e.observation_available === false) return '设备或规则暂不可读，请刷新后重试。';
  if (d.blocked || e.blocked_pending_release) return '设备已封锁，无法用流量核验限速。';
  if (d.limitPending || d.delayPending || e.pending_sync || /^(pending|pending_sync|failed)$/.test(d.limitMode)) return '规则尚未同步，暂时无法核验。';
  if (!d.limitOn) return '当前未配置设备限速。';
  if (d.limitMode === 'none') return '限速尚未下发。';
  if (!d.online || hs.active !== true) return '请在热点和设备都在线时核验。';
  if (typeof d.iface !== 'string' || !d.iface || d.iface !== hs.iface) return '未能确认设备所在的热点接口，请刷新后重试。';
  if (!isMac(d.mac) || typeof d.ip !== 'string' || !d.ip || d.ip === '-' || !/^[1-9]\d?$/.test(String(d.mark)) || d.mergedInto) {
    return '设备地址或队列标记不完整，请刷新后重试。';
  }
  if (rateIssue(d.down, d.up) || rateIssue(d.down, upTarget(d))) return '限速配置无法读取。';
  return '';
}
function limitDirectionHtml(d, row, dir) {
  var up = dir === 'up', target = up ? upTarget(d) : d.down, code = row.reason_code;
  var h = '<div class="eff" data-limit-direction="' + dir + '"><b>' + (up ? '↑ 上行' : '↓ 下行') + '</b>';
  if (!target) return h + '<span>未设限</span></div>';
  h += '<span>配置 ' + mbpsToMBs(target) + ' MB/s</span>';
  if (up && (d.targetUp > 0 || d.limitMode === 'down_only' || code === 'uplink_pending')) return h + '<span>待同步</span></div>';
  if (up && code === 'police_counter_unavailable') return h + '<span>规则已核对，增量不可读</span></div>';
  if (up && code === 'tc_up_redirect_missing') return h + '<span>上行重定向缺失</span></div>';
  if (up && code === 'tc_up_read_failed') return h + '<span>队列不可读</span></div>';
  if (code === 'tc_' + dir + '_filter_missing') return h + '<span>分类规则缺失</span></div>';
  if (code === 'htb_' + dir + '_class_missing') return h + '<span>队列缺失</span></div>';
  var ceil = row[dir + '_kernel_ceil_kbps'], want = Math.round(target * 1000);
  if (!Number.isSafeInteger(ceil) || ceil <= 0) return h + '<span>队列上限未知</span></div>';
  // 对齐后端 scaledDownBps 的整数千比特舍入和 limitRateMatch 的 2% 读回容差。
  if (!up && (row.down_scale_percent != null || row.down_calibrated_kbps != null)) {
    var scale = row.down_scale_percent;
    if (!Number.isInteger(scale) || scale < 50 || scale > 120 || row.down_calibrated_kbps !== Math.round(want * scale / 100)) {
      return h + '<span>校准值待核实</span></div>';
    }
    want = row.down_calibrated_kbps;
    h += '<span>校准 ' + scale + '%</span>';
  }
  h += '<span>队列上限 ' + mbpsToMBs(ceil / 1000) + ' MB/s';
  if (Math.abs(ceil - want) > Math.floor(want / 50) || code === 'htb_' + dir + '_rate_mismatch') return h + '（不符）</span></div>';
  h += '（相符）</span>';
  // 整机裁决可能来自对向或某个应用，必须有本方向的有效窗口和真实字节增长。
  var rate = row[dir + '_observed_kbps'], delta = row[dir + '_delta_bytes'], sent = row[dir + '_sent_bytes'];
  var measured = !code && row[dir + '_observed_kbps_ready'] === true && Number.isFinite(rate) && rate >= 0 &&
    Number.isSafeInteger(delta) && delta >= 0 && Number.isSafeInteger(sent) && sent >= delta;
  if (measured && row.verdict === 'hit' && delta > 0) h += '<b>命中 · 增量 +' + bytes(delta) + '</b>';
  else if (measured && (row.verdict === 'idle' || row.verdict === 'hit') && delta === 0 && rate === 0) h += '<span>增量 0 B</span>';
  else h += '<span>增量待确认</span>';
  return h + '</div>';
}
function limitEvidenceHtml(d, report) {
  var issue = limitCheckIssue(d);
  if (issue) return esc(issue);
  if (!report || report.ok !== true || report.sampled_ok === false || !Array.isArray(report.devices) ||
      !report.summary || !/^(ok|idle|warn|fail|unavailable)$/.test(report.summary.overall_status)) return '核验结果不完整，请重试。';
  if (report.stale || !Number.isSafeInteger(report.checked_at) || !freshNetworkSample(report.checked_at)) return '采样时间无效或已过期，请再次核验。';
  if (report.hotspot_active !== true || report.iface !== d.iface) return '热点接口不一致，请刷新后重试。';
  var summary = report.summary;
  var incomplete = /^(diagnostic_incomplete|interface_changed|devices_unavailable|rules_unavailable)$/;
  if (incomplete.test(report.reason_code) || incomplete.test(summary.reason_code)) return '本次采样不完整，请再次核验。';
  var matches = report.devices.filter(function (v) { return v && typeof v.mac === 'string' && v.mac.toLowerCase() === d.mac; });
  var row = matches[0], mark = Number(d.mark);
  if (matches.length !== 1 || row.online !== true || row.ip !== d.ip || (row.iface != null && row.iface !== d.iface) || row.mark_id !== mark ||
      row.class_id !== '1:' + (mark === 1 ? 100 : mark) || report.devices.some(function (v) {
        return v && v !== row && (v.mark_id === mark || v.class_id === row.class_id || (v.online && v.ip === d.ip));
      })) return '未找到唯一匹配的设备和队列，请刷新后重试。';
  if (row.blacklisted || row.evidence === 'rule_ready') return '核验涉及阻断规则，无法确认限速。';
  if (row.limit_pending_sync || row.reason_code === 'pending_sync' || row.down_limit_mbps !== d.down || row.up_limit_mbps !== d.up) {
    return '核验时的规则与当前配置未同步，请刷新后重试。';
  }
  if (row.stale || row.evidence || (summary.overall_status === 'unavailable' && row.verdict !== 'unavailable') ||
      (summary.overall_status === 'idle' && row.verdict === 'hit')) return '核验结果不可用，请稍后重试。';
  var at = new Date(report.checked_at * 1000);
  var note = '增量只反映经过队列的流量，网速需另测。';
  if (row.reason_code === 'baseline') note = '尚无对照样本，请保持传输后再次核验。';
  else if (row.verdict === 'bypass') note = (/^(下行|上行)$/.test(row.coverage_direction) ? row.coverage_direction : '') + '队列计数偏低，请保持传输后再次核验。';
  else if ((row.verdict === 'hit' || row.verdict === 'idle') && row.coverage_pending === true) note = '设备与队列的同窗口覆盖率待定。队列增量仍可查看，请保持传输后再次核验。';
  else if (row.verdict === 'missing_class' || row.verdict === 'missing_rule') note = '队列或分类规则与目标不符，请检查限速配置。';
  else if (row.verdict !== 'hit' && row.verdict !== 'idle') note = '核验信息不完整，请稍后重试。';
  return '<div>' + esc(report.iface) + ' · ' + pad2(at.getHours()) + ':' + pad2(at.getMinutes()) + ':' + pad2(at.getSeconds()) + '</div>' +
    limitDirectionHtml(d, row, 'down') + limitDirectionHtml(d, row, 'up') + '<div>' + note + '</div>';
}
// 只保留用户查过的设备摘要。完整报告只在同一次只读请求内共享，不写入设置页缓存。
function limitCheckKey(d) {
  var e = d.eff || {};
  return JSON.stringify([S.dpiSession, S.hotspotRev, S.connRev, api.writeGen, S.hotspot.active, S.hotspot.iface,
    S.hotspot.ip, S.devicesStale, S.rulesStale, S.connected, deviceEditorKey(d), d.iface, d.ip, d.mark, d.online,
    d.blocked, d.limitOn, d.down, d.up, d.targetUp, d.limitMode, d.limitPending, d.delayPending, d.sqm, d.appQos,
    e.sim, e.pending_sync, e.blocked_pending_release, e.observation_available]);
}
function limitCheckHtml(d) {
  var slot = S.limitChecks && S.limitChecks.get(d.mac);
  if (slot && slot.key !== limitCheckKey(d)) slot = null;
  var pending = slot && slot.pending;
  var action = pending ? '核验中…' : slot ? '再次核验' : '立即核验';
  var html = slot && slot.at && !freshNetworkSample(slot.at) ? '采样已过期，请再次核验。' : slot && slot.html;
  return '<div class="ctrl-t" style="justify-content:space-between"><span>限速实效</span>' +
    '<button type="button" class="linkish" data-act="verify-limit" aria-label="' + action + ' · 设备限速"' +
    (pending ? ' aria-disabled="true" aria-busy="true"' : '') + '>' + action + '</button></div>' +
    '<div class="note" role="status" aria-atomic="true" data-limit-evidence' +
    (html ? ' style="display:grid;gap:5px;overflow-wrap:anywhere"' : ' hidden') + '>' + (html || '') + '</div>';
}
function paintLimitCheck(d) {
  var sel = cssEscMac(d.mac);
  $$('[data-dev="' + sel + '"] [data-limit-check], [data-side="' + sel + '"] [data-limit-check]').forEach(function (el) {
    morph(el, limitCheckHtml(d));
  });
}
// 复用设备页已有的时效刷新。换网、写入、断连和离开设备页都会废弃在途结果。
function refreshLimitChecks(clear) {
  if (clear) S.limitRead = null;
  S.limitChecks.forEach(function (slot, mac) {
    var d = devBy(mac);
    if (clear || !d || slot.key !== limitCheckKey(d) || !(wide() ? S.sel === mac : S.open[mac])) {
      S.limitChecks.delete(mac);
    } else if (slot.at && !freshNetworkSample(slot.at)) {
      slot.at = 0;
      slot.html = '采样已过期，请再次核验。';
    } else return;
    if (d) paintLimitCheck(d);
  });
}
function verifyDeviceLimit(d) {
  if (!backgroundReadsAllowed() || S.page !== 'devices') return;
  if (api.writeInFlight || api.queuedActions || S.busy[d.mac]) { toast('正在保存规则，请稍后核验', 'warn'); return; }
  var checks = S.limitChecks || (S.limitChecks = new Map()), key = limitCheckKey(d);
  var prev = checks.get(d.mac);
  if (prev && prev.pending && prev.key === key) return;
  var issue = limitCheckIssue(d);
  var slot = { key: key, pending: !issue, html: esc(issue) };
  checks.set(d.mac, slot);
  paintLimitCheck(d);
  if (issue) return;
  var generation = JSON.stringify([S.dpiSession, S.hotspotRev, S.connRev, api.writeGen]);
  var read = S.limitRead;
  if (!read || read.generation !== generation) {
    // 不传 iface。后端的接口覆盖参数会跳过当前热点状态检查。
    read = S.limitRead = { generation: generation,
      promise: api.get('/api/dataplane_verify', null, { timeout: 16000, maxTime: 14 }) };
  }
  function finish(report, error) {
    if (S.limitRead === read) S.limitRead = null;
    if (checks.get(d.mac) !== slot) return;
    var cur = devBy(d.mac);
    if (!cur || !backgroundReadsAllowed() || S.page !== 'devices' || key !== limitCheckKey(cur) ||
        api.writeInFlight || !(wide() ? S.sel === d.mac : S.open[d.mac])) {
      checks.delete(d.mac);
    } else {
      slot.pending = false;
      slot.at = report && Number.isSafeInteger(report.checked_at) && freshNetworkSample(report.checked_at) ? report.checked_at : 0;
      slot.html = error ? (error.status === 429 ? '已有核验正在进行，请稍后重试。' : '读取队列失败，请再次核验。') : limitEvidenceHtml(cur, report);
    }
    if (cur) paintLimitCheck(cur);
  }
  return read.promise.then(function (report) { finish(report); }, function (error) { finish(null, error); });
}
function quotaPct(q) {
  var daily = num(q.daily_gb) > 0, monthly = num(q.monthly_gb) > 0;
  var day = daily && quotaReading(q.used_today, Math.floor(q.daily_gb * GB), 80);
  var month = monthly && quotaReading(q.used_month, Math.floor(q.monthly_gb * GB), 80);
  if ((daily && !day) || (monthly && !month) || (!day && !month)) return '待核实';
  return (!month || day && day.pct > month.pct ? day : month).label;
}
function policyBadges(d) {
  var b = '', q = d.quota, e = d.eff;
  if (q && q.state === 'exceeded') b += '<span class="badge b-red">已达配额 · ' + policyState(d, true) + '</span>';
  else if (q && q.state === 'unknown' && q.preserved === true) b += '<span class="badge b-warn">配额规则暂保留 · 待核实</span>';
  else if (q && q.history_status === 'partial') b += '<span class="badge b-warn">配额 · 部分记录</span>';
  else if (q && q.history_status === 'unavailable') b += '<span class="badge b-warn">配额 · 历史不可用</span>';
  else if (q && !d.counterGap && q.state === 'warn') b += '<span class="badge b-warn" data-quota-pct>配额 ' + esc(quotaPct(q)) + '</span>';
  if (d.counterGap) b += '<span class="badge b-warn">IPv6 暂未计量</span>';
  if (e && e.reason === 'schedule') b += '<span class="badge b-acc">时段 · ' + policyState(d) + '</span>';
  if (e && e.blocked_pending_release) b += '<span class="badge b-warn">仍保持断网</span>';
  var ex = d.atl.filter(function (x) { return x.exhausted && appUsageKnown(x, S.appTime[d.mac], true); }).length;
  if (d.atl.some(function (x) { return !appUsageKnown(x, S.appTime[d.mac]); })) b += '<span class="badge b-warn">应用时长待核实</span>';
  if (ex) b += '<span class="badge b-warn">' + ex + ' 个应用时长用完</span>';
  if (d.appControlsUnknown) b += '<span class="badge b-warn">应用配置不可读</span>';
  else if (d.appControlsPending) b += '<span class="badge b-warn">应用规则待同步</span>';
  else if (d.cblocks.length) b += '<span class="badge b-red">已设 ' + d.cblocks.length + ' 类封锁</span>';
  return b;
}
/* 设备卡内的折叠小节(复用全局 fold 机制: data-foldkey + data-act="fold") */
function dFold(key, color, title, summary, body, fixed) {
  var open = fixed || !!S.open[key], marker = '<i style="background:' + color + '"></i>';
  var heading = fixed ? '<div class="ctrl-t">' + marker + title + '</div>' :
    '<button class="ctrl-t dfold-h" data-act="fold" data-key="' + esc(key) + '" aria-expanded="' + open + '">' + marker +
    '<span class="dft">' + title + '</span><span class="dfs">' + summary + '</span>' + ico('chev', 'chev') + '</button>';
  // 切换布局只替换标题。独立的内容键避免 morph 把固定标题的 div 与编辑区互换，丢失草稿。
  return '<div class="ctrl' + (fixed ? '' : ' dfold') + (open ? ' open' : '') + '" data-foldkey="' + esc(key) + '">' + heading +
    '<div class="fold" data-mkey="body"><div><div class="fold-in' + (fixed ? '' : ' dfold-in') + '">' + body + '</div></div></div></div>';
}
function qBar(label, used, limGB, incomplete) {
  var reading = quotaReading(used, Math.floor(limGB * GB), 80);
  var known = reading && (!incomplete || incomplete === 'partial' && used > 0);
  var value = known ? (incomplete ? '已记录 ' : '') + bytes(used) : '待核实';
  var progress = reading && !incomplete, bar = '';
  if (progress) {
    bar = '<div class="pbar' + (reading.full ? ' over' : reading.near ? ' warn' : '') + '"><i style="width:' +
      Math.min(reading.pct, reading.full ? 100 : 99.9).toFixed(1) + '%"></i></div>';
  }
  return '<div class="qrow"><div class="h"><span class="k">' + label + '</span><span class="v">' +
    value + ' / ' + String(num(limGB)) + ' GB' + (progress ? ' · ' + esc(reading.label) : '') + '</span></div>' + bar + '</div>';
}
// 旧后端没有版本字段。新后端始终返回版本，包括尚未设置的配额和时段。
function policyParams(params, revision) {
  if (revision) params.revision = revision;
  return params;
}
function changeQuota(d, box, button, params) {
  var scope = button.closest('[data-foldkey]') || box, before = inputSnapshot(scope);
  var marker = $('[data-q-revision]', scope);
  var revision = marker ? marker.getAttribute('data-q-revision') : d.quotaRevision;
  var choice = $('[data-seg="q-act"] button.on', scope);
  if (params) params.action = choice ? choice.getAttribute('data-v') : 'throttle';
  return devAct(d.mac, function () {
    return api.action(params ? 'quota_set' : 'quota_clear', policyParams(params || { mac: d.mac }, revision)).then(function (res) {
      if (res.status === 'partial') return res;
      before.forEach(function (it) {
        syncNumberDraft(it.el, it.value, params ? Number(it.value) : 0, true, 0);
      });
      // 设备列表可能已包含另一端的修改。新草稿只接续本次保存或删除的回执版本。
      if (marker && res.quota_revision) {
        marker.setAttribute('data-q-revision', res.quota_revision);
        // 删除后恢复默认超额动作，除非用户在等待回执时重新选择了动作。
        if (params) marker.setAttribute('data-q-saved', params.action);
        else if (choice && !choice.classList.contains('on')) marker.setAttribute('data-q-saved', 'unset');
      }
      return res;
    });
  }, params ? '已保存 ' + d.name + ' 的流量配额' : '已删除流量配额', button);
}
function quotaFold(d, progressOnly, discardDraft) {
  var q = d.quota, key = 'q-' + d.mac, act = q && q.action === 'block' ? 'block' : 'throttle';
  var sum2 = '未设置', body = '';
  if (q) {
    var preserved = q.state === 'unknown' && q.preserved === true;
    var incomplete = q.history_status && q.history_status !== 'ok' ? q.history_status : d.counterGap ? 'partial' : '';
    var history = incomplete === 'partial' ? '部分记录' : incomplete ? '历史不可用' : '';
    if (!incomplete && q.state === 'unknown') incomplete = 'unknown';
    var status = q.state === 'exceeded' ? '已达配额' : preserved ? '规则暂保留' : history || (q.state === 'warn' ? '快用完' : '');
    sum2 = [num(q.daily_gb) ? '每日 ' + String(num(q.daily_gb)) + ' GB' : '',
      num(q.monthly_gb) ? '每月 ' + String(num(q.monthly_gb)) + ' GB' : '', status].filter(Boolean).join(' · ');
    if (history || preserved) {
      var detail = preserved ? '上次执行的配额规则暂保留，当前用量待核实。' :
        history === '部分记录' ? '仅列出已记录的用量，暂不计算占比。' : '当前用量待核实。';
      var reason = counterNotice(d.counterGap ? 'ipv6_without_ipv4' : q.history_reason);
      body += '<div class="note warn">' + (history ? history + ' · ' : '') + (reason ? reason + ' · ' : '') + detail + '</div>';
    }
    if (num(q.daily_gb)) body += qBar('今日', q.used_today, q.daily_gb, incomplete);
    if (num(q.monthly_gb)) body += qBar('本月' + (num(q.billing_day) > 1 ? '（' + num(q.billing_day) + ' 号起）' : ''), q.used_month, q.monthly_gb, incomplete);
    if (q.state === 'exceeded') {
      var state = policyState(d, true);
      var what = act === 'block' ? '断网' : '限速 ↓' + (mbpsToMBs(q.throttle_mbps) || '默认') + ' / ↑' + (mbpsToMBs(q.throttle_up_mbps) || '默认') + ' MB/s';
      var per = q.exceeded_period === 'monthly' ? '本月' : q.exceeded_period === 'daily' ? '今日' : '';
      body += '<div class="note ' + (state === '执行失败' ? 'err' : 'warn') + '">' + per + '已达配额 · 目标' + what + ' · ' + state + '</div>';
    }
  }
  if (progressOnly) return body;
  // 把会增减的状态行放在同一节点内。依次复用同级 div 会把编辑中的表单误认成提示行。
  var id = 'quota-progress-' + d.mac, saved = q ? act : 'unset', selected = act;
  // 仅刷新用量时保留这个设备的超额动作草稿。已保存的动作改变或配额被删除时按读回值重置。
  var previous = typeof document !== 'undefined' && document.getElementById(id);
  var editor = previous && previous.closest('.dev-body');
  var revision = d.quotaRevision || '';
  if (!discardDraft && editor && editor.getAttribute('data-mkey') === deviceEditorKey(d)) {
    var form = previous.parentElement;
    var choice = form.querySelector('[data-seg="q-act"] button.on');
    if (choice && previous.getAttribute('data-q-saved') === saved) selected = choice.getAttribute('data-v') === 'block' ? 'block' : 'throttle';
    // 轮询可能只刷新未编辑的字段。保留草稿打开时的版本，不能把它当作新定义提交。
    if (selected !== act || form.querySelector('input[data-dirty="1"], input:focus')) {
      revision = previous.getAttribute('data-q-revision') || revision;
    }
  }
  body = '<div id="' + esc(id) + '" data-q-saved="' + saved + '" data-q-revision="' + esc(revision) + '" style="display:contents">' + body + '</div>';
  body += '<div class="grid2"><label class="field">每日上限<span class="box"><input type="number" inputmode="decimal" min="0" max="1000000" step="any" placeholder="不限" data-f="q-daily" value="' + (q && num(q.daily_gb) ? String(num(q.daily_gb)) : '') + '"><span class="u">GB</span></span></label>' +
    '<label class="field">每月上限<span class="box"><input type="number" inputmode="decimal" min="0" max="10000000" step="any" placeholder="不限" data-f="q-month" value="' + (q && num(q.monthly_gb) ? String(num(q.monthly_gb)) : '') + '"><span class="u">GB</span></span></label></div>' +
    seg('q-act', [['throttle', '超额后限速'], ['block', '超额后断网']], selected, 'small') +
    '<div class="grid2"><label class="field">超额后下行<span class="box"><input type="number" inputmode="decimal" min="0" step="0.000125" placeholder="默认" data-f="q-thr" value="' + (q ? mbpsToMBs(q.throttle_mbps) : '') + '"><span class="u">MB/s</span></span></label>' +
    '<label class="field">超额后上行<span class="box"><input type="number" inputmode="decimal" min="0" step="0.000125" placeholder="默认" data-f="q-thr-up" value="' + (q ? mbpsToMBs(q.throttle_up_mbps) : '') + '"><span class="u">MB/s</span></span></label></div>' +
    '<div class="note">每日 0 点与每月计费日重算配额。上行留空默认取下行的一半，最低 0.008 MB/s。' + (d.sim ? '模拟设备只改模拟状态。' : '') + '</div>' +
    (d.quotaRevision && revision !== d.quotaRevision ? '<div class="note warn" role="status" data-mkey="quota-conflict">配额已更新。<button class="linkish" data-act="quota-reload">放弃配额草稿并使用最新配置</button></div>' : '') +
    '<div class="btns">' + (q ? '<button class="btn sec press" data-act="quota-clear">删除配额</button>' : '') + '<button class="btn pri press" data-act="quota-save">保存配额</button></div>';
  return dFold(key, 'var(--orange)', '流量配额', esc(sum2), body);
}
var WD = [[1, '一'], [2, '二'], [3, '三'], [4, '四'], [5, '五'], [6, '六'], [0, '日']];
function daysText(days) {
  days = (days || []).map(Number);
  if (!days.length || days.length === 7) return '每天';
  var s = days.slice().sort().join(',');
  if (s === '1,2,3,4,5') return '工作日'; if (s === '0,6') return '周末';
  return '周' + WD.filter(function (w) { return days.indexOf(w[0]) >= 0; }).map(function (w) { return w[1]; }).join('');
}
function winDesc(w) { return w.block ? '断网' : (num(w.down_mbps) > 0 || num(w.up_mbps) > 0 ? '限速 ↓' + (mbpsToMBs(w.down_mbps) || '∞') + ' / ↑' + (mbpsToMBs(w.up_mbps) || '∞') + ' MB/s' : '不限速'); }
function schedFold(d) {
  var sc = d.sched, ws = sc ? sc.windows : [], ai = sc ? num(sc.active_window_index, -1) : -1, key = 's-' + d.mac;
  if (sc && sc.active_window_index == null) ai = -1;
  var body = ws.length ? '<div class="wlist">' + ws.map(function (w, i) {
    return '<div class="wline"><span class="w"><b>' + esc(daysText(w.days)) + ' ' + (w.start === w.end ? '全天' : esc(w.start) + '–' + esc(w.end)) + '</b> <span>' + esc(winDesc(w)) + '</span></span>' + (i === ai ? '<span class="badge b-acc">时段内</span>' : '') + '</div>';
  }).join('') + '</div>' : '<div class="note">按星期和时间段自动限速或断网，比如「工作日 22:00–07:00 断网」。时段内临时覆盖手动限速，结束后自动恢复。</div>';
  body += '<div class="btns">' + (ws.length ? '<button class="btn sec press" data-act="sched-clear">清除时段</button>' : '') + '<button class="btn pri press" data-act="sched-edit">' + (ws.length ? '编辑时段' : '添加时段') + '</button></div>';
  return dFold(key, 'var(--blue)', '分时段限速', ws.length ? ws.length + ' 个时段' + (ai >= 0 ? ' · 时段内' : '') : '未设置', body);
}
function schedSheet(d) {
  var revision = d.scheduleRevision;
  // 已存的全天和不限速窗口都是有效策略。新建窗口仍防止误将空输入保存为解除限速。
  var ws = (d.sched && d.sched.windows || []).map(function (w) {
    return { days: (w.days || []).slice(), start: w.start, end: w.end, block: !!w.block,
      down: mbpsToMBs(w.down_mbps), up: mbpsToMBs(w.up_mbps),
      wasAllDay: w.start === w.end, wasFree: !w.block && w.down_mbps === 0 && w.up_mbps === 0 };
  });
  if (!ws.length) ws.push({ days: [1, 2, 3, 4, 5], start: '22:00', end: '07:00', down: '', up: '', block: true });
  sheet('<h3>分时段限速</h3><div class="sub">' + esc(d.name) + ' · 最多 16 个时段</div><div id="sw-list" style="display:grid;gap:10px"></div>' +
    '<button class="btn sec wide press" id="sw-add" style="margin-top:10px">＋ 添加时段</button>' +
    '<div class="note" style="margin-top:8px">不选星期表示每天。已有的全天时段起止时间相同。跨午夜的时段（如 22:00–07:00）按开始那天算。限速单位 MB/s，留空 = 该方向不限。</div>' +
    '<div class="btns" style="margin-top:12px"><button class="btn sec press" data-close>取消</button><button class="btn pri press" id="sw-save">保存</button></div>', { tall: true });
  function read() {
    $$('#sw-list .win').forEach(function (el, i) {
      var w = ws[i]; if (!w) return;
      w.days = $$('[data-wd].on', el).map(function (b) { return +b.getAttribute('data-wd'); });
      w.start = $('[data-k="start"]', el).value; w.end = $('[data-k="end"]', el).value;
      w.down = fieldNumber($('[data-k="down"]', el)); w.up = fieldNumber($('[data-k="up"]', el)); w.block = $('[data-k="block"]', el).checked;
    });
  }
  function paint() {
    $('#sw-list').innerHTML = ws.map(function (w, i) {
      return '<div class="win"><div class="top"><span>时段 ' + (i + 1) + '</span><button class="linkish danger" data-wdel="' + i + '">删除</button></div>' +
        '<div class="dchips">' + WD.map(function (x) { return '<button class="dchip cat' + (w.days.indexOf(x[0]) >= 0 ? ' on' : '') + '" data-wd="' + x[0] + '">' + x[1] + '</button>'; }).join('') + '</div>' +
        '<div class="grid2"><label class="field">开始<span class="box"><input type="time" data-k="start" value="' + esc(w.start) + '"></span></label><label class="field">结束<span class="box"><input type="time" data-k="end" value="' + esc(w.end) + '"></span></label></div>' +
        '<div class="grid2"><label class="field">下行<span class="box"><input type="number" inputmode="decimal" min="0" step="0.000125" placeholder="不限" data-k="down" value="' + esc(w.down) + '"><span class="u">MB/s</span></span></label><label class="field">上行<span class="box"><input type="number" inputmode="decimal" min="0" step="0.000125" placeholder="不限" data-k="up" value="' + esc(w.up) + '"><span class="u">MB/s</span></span></label></div>' +
        '<label class="cb"><input type="checkbox" data-k="block"' + (w.block ? ' checked' : '') + '> 这个时段直接断网</label></div>';
    }).join('');
  }
  paint();
  $('#sw-list').onclick = function (e) {
    var t0 = evEl(e); if (!t0 || !t0.closest) return;
    var b = t0.closest('[data-wd]'); if (b) { b.classList.toggle('on'); return; }
    var x = t0.closest('[data-wdel]'); if (x) { read(); ws.splice(+x.getAttribute('data-wdel'), 1); paint(); }
  };
  $('#sw-add').onclick = function () { read(); if (ws.length >= 16) { toast('最多 16 个时段', 'warn'); return; } ws.push({ days: [], start: '08:00', end: '12:00', down: '', up: '', block: false }); paint(); };
  $('#sw-save').onclick = function () {
    read();
    var out = [], bad = '';
    ws.forEach(function (w, i) {
      if (bad) return;
      if (!/^\d\d:\d\d$/.test(w.start) || !/^\d\d:\d\d$/.test(w.end)) { bad = '时段 ' + (i + 1) + '：请填好开始和结束时间'; return; }
      if (w.start === w.end && !w.wasAllDay) { bad = '时段 ' + (i + 1) + ' · 开始和结束不能相同'; return; }
      var dn = mbsToMbps(w.down), up = mbsToMbps(w.up);
      var issue = !w.block && rateIssue(dn, up, 'policy');
      if (issue) { bad = '时段 ' + (i + 1) + ' · ' + issue; return; }
      if (!w.block && !w.wasFree && !(dn > 0) && !(up > 0)) { bad = '时段 ' + (i + 1) + '：填一个限速，或勾选断网'; return; }
      out.push({ days: w.days, start: w.start, end: w.end, down_mbps: w.block ? 0 : +trim0(dn.toFixed(3)), up_mbps: w.block ? 0 : +trim0(up.toFixed(3)), block: w.block });
    });
    if (bad) { toast(bad, 'err'); return; }
    closeSheet();
    if (!out.length) { devAct(d.mac, function () { return api.action('schedule_clear', policyParams({ mac: d.mac }, revision)); }, '已清除分时段'); return; }
    devAct(d.mac, function () { return api.action('schedule_set', policyParams({ mac: d.mac, windows: JSON.stringify(out) }, revision)); }, '已保存 ' + out.length + ' 个时段');
  };
}
/* 应用使用时长(活跃秒数, 后端按「有流量的分钟」累计) + 限时 + 按类别封锁 */
var CATB_T = { video: '视频', short_video: '短视频', game: '游戏', social: '社交', music: '音乐', shopping: '购物', news: '资讯', live: '直播', reading: '阅读' };
function catLabel(c) { return CATB_T[c] || CAT_T[c] || c || '其他'; }
S.appTime = {};
var atBusy = {};
function loadAppTime(mac, force) {
  var c = S.appTime[mac], gen = api.writeGen, prev = atBusy[mac], today = new Date().toDateString();
  if (prev && prev.gen === gen && prev.day === today) return prev.promise;
  if (c && !force && !(c.r && c.r.clock_pending) && c.day === today && Date.now() >= c.at && Date.now() - c.at < 60000) return Promise.resolve();
  var slot = atBusy[mac] = { gen: gen, day: today };
  var valid = function () { return slot === atBusy[mac] && gen === api.writeGen && !api.writeInFlight && today === new Date().toDateString(); };
  slot.promise = api.get('/api/app_time', { mac: mac, days: 1 }, { timeout: 10000 }).then(function (r) {
    if (!valid()) return;
    if (!r || r.ok === false || (r.mac && String(r.mac).toLowerCase() !== mac)) throw new Error('未返回当前设备的应用时长');
    S.appTime[mac] = { at: Date.now(), day: today, r: r };
  }).catch(function (e) {
    if (valid()) S.appTime[mac] = { at: Date.now(), day: today, err: e && e.status === 404 ? '需要新版后端（/api/app_time）' : errText(e) };
  }).then(function () {
    if (slot !== atBusy[mac]) return;
    var current = valid(); delete atBusy[mac];
    if (current) paintAppTime(mac);
  });
  return slot.promise;
}
function appControlsMissing(d, c) {
  return d.appControlsUnknown || !!(c && c.r && c.r.app_controls_available === false);
}
function appControlsWaiting(d, c) {
  return d.appControlsPending || !!(c && c.r && c.r.app_controls_sync_pending === true);
}
function paintAppTime(mac) {
  // 读回会改变限时徽标、折叠标题和内容，必须与同一份历史状态同步刷新。
  refreshCard(mac);
}
function atNeed(d) {
  var c = S.appTime[d.mac], age = c ? Date.now() - c.at : 0;
  if ((!c || c.day !== new Date().toDateString() || age < 0 || age >= 60000) && (S.open['at-' + d.mac] || S.open['cb-' + d.mac])) {
    setTimeout(function () { loadAppTime(d.mac); }, 0);
  }
}
function appUsageKnown(x, c, allowMinimum) {
  // 详情与列表任一处报告不可用时，不让另一处的旧值恢复“已用完”。
  var r = c && c.r;
  if ((c && c.day && c.day !== new Date().toDateString()) ||
      (r && (r.clock_pending || r.ok === false || (r.history_status && !/^(available|partial|empty)$/.test(r.history_status))))) return false;
  function minimum(l) { return l.usage_lower_bound === true && num(l.used_sec) > 0; }
  var partial = allowMinimum && x.usage_available === false && minimum(x);
  if (x.usage_available === false && !partial) return false;
  return !(r && Array.isArray(r.app_time_limits) && r.app_time_limits.some(function (l) {
    return l.app_id === x.app_id && l.usage_available === false && !(partial && minimum(l));
  }));
}
function appUsageLabel(x, c) {
  if (appUsageKnown(x, c)) return fmtDur(x.used_sec);
  if (!appUsageKnown(x, c, true)) return '时长待核实';
  var sec = num(x.used_sec);
  return '至少 ' + (sec < 60 ? sec + ' 秒' : fmtDur(sec)) + ' · 时长待核实';
}
function appClockWarning(r) {
  return r.clock_pending ? '<div class="note warn">系统时间待确认，按上次可信日期显示记录。</div>' : '';
}
function appTimeInner(d) {
  if (appControlsMissing(d, S.appTime[d.mac])) return '<div class="note warn">应用限时配置不可读，请稍后刷新</div>';
  var c = S.appTime[d.mac], lim = {}, h = appControlsWaiting(d, c) ? '<div class="note warn">配置已保存，防火墙待同步</div>' : '';
  d.atl.forEach(function (x) { lim[x.app_id] = x; });
  d.atl.forEach(function (x) {
    var known = appUsageKnown(x, c);
    var p = known && num(x.minutes) ? num(x.used_sec) / (num(x.minutes) * 60) * 100 : 0;
    h += '<div class="atr"><span class="n">' + esc(x.name || x.app_id) + '<small>' + appUsageLabel(x, c) + ' / ' + fmtDur(num(x.minutes) * 60) + '</small></span><button class="linkish" data-atl="' + esc(x.app_id) + '" data-name="' + esc(x.name || x.app_id) + '">修改</button>' +
      (known ? '<div class="pbar' + (x.exhausted ? ' over' : p >= 80 ? ' warn' : '') + '"><i style="width:' + clamp(p, 0, 100).toFixed(1) + '%"></i></div>' : '') +
      (x.exhausted && appUsageKnown(x, c, true) ? '<div class="note err">已用完 · 次日 0 点重新计时' + (x.enforced === false ? (d.sim ? '（模拟设备未实际拦截）' : '（拦截待核验）') : '') + '</div>' : '') + '</div>';
  });
  if (!c || (c.day && c.day !== new Date().toDateString())) h += '<div class="note">加载中…</div>';
  else if (c.err) h += '<div class="note err">' + esc(c.err) + '</div>';
  else {
    var history = appHistoryReading(c.r);
    h += appClockWarning(c.r);
    if (history.note) h += '<div class="note' + (history.empty ? '' : ' warn') + '">' + esc(history.note) + '</div>';
    if (history.coverage) h += '<div class="note">' + esc(history.coverage) + '</div>';
    if (history.unavailable || history.empty) return h;
    var apps = (c.r.apps || []).filter(function (a) { return a.id && a.id.charAt(0) !== '_' && !lim[a.id]; });
    h += apps.slice(0, 12).map(function (a) {
      return '<div class="atr"><span class="n">' + esc(a.name || a.id) + '<small>' + (a.category ? esc(catLabel(a.category)) + ' · ' : '') + fmtDur(a.active_sec) + '</small></span><button class="linkish" data-atl="' + esc(a.id) + '" data-name="' + esc(a.name || a.id) + '">限时</button></div>';
    }).join('');
    if (!num(c.r.total_active_sec) && (history.partial || d.atl.some(function (x) { return !appUsageKnown(x, c); }))) return h;
    if (!history.partial && !c.r.clock_pending && !apps.length && !d.atl.length) h += '<div class="note">今天还没有这台设备的应用使用记录（需要 DPI 在运行）</div>';
    h += '<div class="note">' + (history.partial || c.r.clock_pending ? '已记录 ' : '今天共 ') + fmtDur(c.r.total_active_sec) + ' · 按「有流量的分钟」累计，后台挂着的应用也可能计入</div>';
  }
  return h;
}
function appTimeFold(d) {
  var c = S.appTime[d.mac], history = c && (!c.day || c.day === new Date().toDateString()) && c.r && appHistoryReading(c.r);
  var ex = d.atl.filter(function (x) { return x.exhausted && appUsageKnown(x, c, true); }).length;
  var sum2 = appControlsMissing(d, c) ? '配置未确认' : appControlsWaiting(d, c) ? '防火墙待同步' :
    history && c.r.clock_pending ? '系统时间待确认' :
    d.atl.some(function (x) { return !appUsageKnown(x, c); }) ? '时长待核实' :
    d.atl.length ? d.atl.length + ' 个限时' + (ex ? ' · ' + ex + ' 个已用完' : '') :
    history ? (history.partial ? '部分记录' : history.note || '今天 ' + fmtDur(c.r.total_active_sec)) : '今日时长 · 限时';
  atNeed(d);
  return dFold('at-' + d.mac, 'var(--pink,#FF2D55)', '应用使用时长', esc(sum2), '<div data-fg-now>' + fgNowHtml(d) + '</div><div data-at>' + appTimeInner(d) + '</div>');
}
/* DPI v2 前台模型: 「正在用 / 后台」+ 前台时间线入口 */
var FG_ST = { active: '正在用', paused: '缓冲保持', idle: '空闲待机', stale: '数据过期', unknown: '未知' };
var FG_SCR = { active: '亮屏交互', idle_audio: '息屏伴随', doze: '锁屏休眠' };
function fgNowHtml(d) {
  var f = d.online && !S.devicesStale && !S.rulesStale ? d.fg : null;
  var link = '<button class="linkish" data-act="fg-tl" style="margin-left:auto">前台时间线</button>';
  if (!f || f.stale || f.state === 'unknown' || f.state === 'stale') {
    var note = S.devicesStale || S.rulesStale ? '设备状态待刷新' : d.online ? '暂无实时判断' : '设备离线，可查看历史';
    return '<div class="fg-intent-box"><div class="fg-intent-top"><span class="note" style="margin:0">' + note + '</span>' + link + '</div></div>';
  }
  var scr = Object.prototype.hasOwnProperty.call(FG_SCR, f.screen_state) ? f.screen_state : '';
  var main = f.state === 'active' && f.name ? esc(f.label || '正在用：' + f.name) + ' <small class="num">' + pct100(f.confidence) + '%</small>' : esc(FG_ST[f.state] || f.state);
  var tags = Array.isArray(f.evidence_tags) ? f.evidence_tags.slice(0, 3).map(function (t) {
    return '<span class="fg-ev-tag' + (/逃逸|告警/.test(t) ? ' warn' : '') + '">' + esc(t) + '</span>';
  }).join('') : '';
  var comp = f.companion && f.companion.name ? '<span class="fg-comp-pill">' + (f.companion.mode === 'call' ? uiSvg('mic') + ' ' : uiSvg('music') + ' ') + esc(f.companion.name + ' · ' + (f.companion.label || '伴随流')) + '</span>' : '';
  var ds = f.dual_stack && typeof f.dual_stack.v6_pct === 'number' ? f.dual_stack : null;
  var dsHtml = '';
  if (ds && d.online) {
    var v6 = clamp(Math.round(ds.v6_pct), 0, 100), v4 = 100 - v6;
    dsHtml = '<div class="fg-ds-wrap"><div class="fg-ds-meta"><span>双栈协议占比 · IPv4 ' + v4 + '% / IPv6 ' + v6 + '%</span><span>' +
      (ds.escape_alert ? '<b style="color:var(--badge-red)">' + uiSvg('warn') + ' IPv6 流量超限告警 (' + ds.actual_mbps + 'M > ' + ds.limit_mbps + 'M)</b>' : '双栈策略已同步') +
      '</span></div><div class="fg-ds-bar' + (ds.escape_alert ? ' is-escape' : '') + '"><i style="width:' + v6 + '%"></i></div></div>';
  }
  return '<div class="fg-intent-box"><div class="fg-intent-top">' +
    (scr ? '<span class="fg-scr-dot ' + scr + '" title="' + FG_SCR[scr] + '"></span>' : '') +
    '<b>' + main + '</b>' + (scr ? '<span class="note" style="margin:0">· ' + FG_SCR[scr] + '</span>' : '') +
    tags + comp + ttTag(d) + link + '</div>' +
    (f.bg_label ? '<div class="note" style="margin:0">' + esc(f.bg_label) + '</div>' : '') + dsHtml + '</div>';
}
var FG_COL = ['#007AFF', '#FF2D55', '#34C759', '#FF9500', '#AF52DE', '#5AC8FA', '#FFCC00', '#8E8E93'];
function fgTimelineSheet(d, days) {
  days = days || 1;
  sheet('<h3>前台时间线 · ' + esc(d.name) + '</h3><div class="sub">根据流量形态推断「屏幕上正在用哪个应用」，后台下载 / 播放不算前台</div>' +
    '<div style="margin:10px 0 6px">' + seg('fgdays', [[1, '1 天'], [3, '3 天'], [7, '7 天']], days, 'small') + '</div><div id="fgtl-body"><div class="note">加载中…</div></div>' +
    '<button class="btn sec wide press" data-close style="margin-top:12px">关闭</button>', { tall: true, onClose: function () { fgTlSeq++; S.fgMac = ''; } });
  S.fgMac = d.mac; loadFgTl(d, days);
}
var fgTlSeq = 0;
function fgCurrentKey(mac, current) {
  var d = devBy(mac), f = d && d.fg;
  if (!d || !d.online || !f || f.stale || f.state === 'unknown' || f.state === 'stale' ||
      S.devicesStale || S.rulesStale || S.connected === false) return '';
  if (current && (current.stale || current.app_id !== f.app_id || current.state !== f.state)) return '';
  return JSON.stringify([S.hotspot.iface, S.hotspot.ip, d.ip, f.app_id, f.state]);
}
function refreshFgReason() {
  var note = $('#fgtl-body [data-fg-why]');
  if (note && note.getAttribute('data-fg-why') !== fgCurrentKey(S.fgMac)) note.remove();
}
function loadFgTl(d, days) {
  var seq = ++fgTlSeq, session = S.dpiSession || 0, key = fgCurrentKey(d.mac);
  function current(el) {
    return el && el === el0 && S.fgMac === d.mac && seq === fgTlSeq && session === (S.dpiSession || 0);
  }
  var el0 = $('#fgtl-body'); if (el0 && el0.firstElementChild) el0.style.opacity = '.5';
  api.get('/api/fg_timeline', { mac: d.mac, days: days }, { timeout: 10000 }).then(function (r) {
    var el = $('#fgtl-body'); if (!current(el)) return;
    if (!r || r.ok === false || !Array.isArray(r.sessions) || !Array.isArray(r.by_app)) throw new Error('前台时间线暂不可用');
    var ss = r.sessions, ba = r.by_app, col = {};
    ba.forEach(function (x, i) { col[x.app_id] = FG_COL[i % FG_COL.length]; });
    // 手机按自然日读表。旧接口没有日首时，按浏览器时区回推日期，跨夏令时也保留当地日首。
    setReading($('#sheet [data-seg="fgdays"] [data-v="1"]'), r.clock_pending ? '1 天' : '今天');
    var t1 = num(r.now) || (r.clock_pending ? 0 : Date.now() / 1000), t0 = num(r.window_start);
    var hasWindow = t0 > 0 && t0 <= t1;
    if (!hasWindow && !r.clock_pending) {
      var first = new Date(t1 * 1000);
      t0 = new Date(first.getFullYear(), first.getMonth(), first.getDate() + 1 - days).getTime() / 1000;
    }
    var span = Math.max(1, t1 - t0), startLabel = r.clock_pending ? '时段开始' : days === 1 ? '0:00' : (days - 1) + ' 天前';
    var bar = r.clock_pending && !hasWindow ? '' : '<div class="fgtl"><div class="bar">' + ss.map(function (x) {
      var a = Math.max(num(x.start), t0), b = Math.min(num(x.end) || t1, t1); if (b <= a) return '';
      return '<i title="' + esc((x.name || x.app_id) + ' · ' + fmtDur(b - a)) + '" style="left:' + ((a - t0) / span * 100).toFixed(2) + '%;width:' + Math.max(0.4, (b - a) / span * 100).toFixed(2) + '%;background:' + (col[x.app_id] || '#8E8E93') + '"></i>';
    }).join('') + '</div><div class="ax"><span>' + startLabel + '</span><span>' + (r.clock_pending ? '上次可信时间' : '现在') + '</span></div></div>';
    var fg = appHistoryReading(r), active = r.active_history && appHistoryReading(r.active_history);
    var notes = fg.note && !fg.empty ? '<div class="note warn">前台 · ' + esc(fg.note) + '</div>' : '';
    if (active && active.note && !(fg.empty && active.empty)) {
      notes += '<div class="note' + (active.empty ? '' : ' warn') + '">有流量 · ' + esc(active.note) + '</div>';
    }
    var list = ba.map(function (x) {
      var duration = x.sessions === 0 && (fg.empty || fg.unavailable || fg.partial) ? '前台无记录' : '前台 ' + fmtDur(num(x.fg_sec));
      if (num(x.active_sec) > 0 || (x.active_sec === 0 && x.active_recorded === true)) duration += ' · 有流量 ' + fmtDur(x.active_sec);
      return '<div class="row2"><span class="k" style="color:var(--text-1)"><i style="display:inline-block;width:8px;height:8px;border-radius:2px;margin-right:6px;background:' + col[x.app_id] + '"></i>' + appNmH(x.app_id, x.name) + '</span><span class="v">' + duration + '</span></div>';
    }).join('');
    if (!list && !fg.unavailable) list = '<div class="note">这段时间还没有前台记录（设备需要在线并产生流量）</div>';
    var cur = r.current;
    var why = cur && key && key === fgCurrentKey(d.mac, cur) &&
      Array.isArray(cur.reasons) && cur.reasons.length ? '<div class="note" data-fg-why="' + esc(key) + '">判断依据：' + esc(cur.reasons.slice(0, 4).join('；')) + '</div>' : '';
    var pending = Array.isArray(r.save_pending_dates) && r.save_pending_dates.length ?
      '<div class="note warn">有 ' + r.save_pending_dates.length + ' 天的时间线尚未保存，服务会自动重试。保存前重启可能丢失记录。</div>' : '';
    el.style.opacity = '';
    el.innerHTML = appClockWarning(r) + pending + notes + (fg.unavailable ? '' : bar) + (list ? '<div class="dbox" style="margin-top:10px">' + list + '</div>' : '') + why +
      '<div class="note">「有流量」是按字节阈值算的使用时长（应用限时用这个口径）；「前台」会排除后台下载、后台播放等。</div>';
  }).catch(function (e) {
    var el = $('#fgtl-body'); if (!current(el)) return;
    el.style.opacity = '';
    el.innerHTML = '<div class="note err">' + esc(errText(e)) + '</div>';
  });
}
function catBlockInner(d) {
  if (appControlsMissing(d, S.appTime[d.mac])) return '<div class="note warn">类别封锁配置不可读，请稍后刷新</div>';
  var c = S.appTime[d.mac], on = {}, cats = [];
  d.cblocks.forEach(function (b) { on[b.category] = b; });
  if (c && c.r && Array.isArray(c.r.categories)) cats = c.r.categories.map(function (x) { return { id: x.id, n: (x.apps || []).length, names: (x.apps || []).map(function (a) { return a.name || a.id; }) }; });
  d.cblocks.forEach(function (b) { if (!cats.some(function (x) { return x.id === b.category; })) cats.push({ id: b.category, n: num(b.app_count), names: [] }); });
  if (!cats.length) return c && c.err ? '<div class="note err">' + esc(c.err) + '</div>' : '<div class="note">' + (c ? '规则库里还没有可封锁的类别' : '加载中…') + '</div>';
  var blocked = cats.filter(function (x) { return on[x.id]; });
  return (appControlsWaiting(d, c) ? '<div class="note warn">配置已保存，防火墙待同步</div>' : '') + '<div class="dchips">' + cats.map(function (x) { return '<button class="dchip cat cblk' + (on[x.id] ? ' on' : '') + '" data-cblk="' + esc(x.id) + '" title="' + esc(x.names.slice(0, 12).join('、')) + '">' + esc(catLabel(x.id)) + (x.n ? '<small>' + x.n + '</small>' : '') + '</button>'; }).join('') + '</div>' +
    (blocked.length ? '<div class="note">已设封锁 · ' + blocked.map(function (x) { return esc(catLabel(x.id)) + (x.names.length ? '（' + esc(x.names.slice(0, 6).join('、')) + (x.names.length > 6 ? ' 等' : '') + '）' : ''); }).join('；') +
      (d.cblocks.some(function (b) { return b.enforced === false; }) ? ' · ' + (d.sim ? '模拟设备' : '当前') + '尚未核验拦截规则' : '') + '</div>' : '') +
    '<div class="note">点一下封锁 / 解除这一类的全部应用（按域名拦截，只对这台设备生效）。注意「社交」包含字节系服务，封锁后同公司的其他应用也可能受影响。</div>';
}
function catBlockFold(d) {
  atNeed(d);
  return dFold('cb-' + d.mac, 'var(--red)', '按类别封锁', appControlsMissing(d, S.appTime[d.mac]) ? '配置未确认' : appControlsWaiting(d, S.appTime[d.mac]) ? '防火墙待同步' : d.cblocks.length ? esc(d.cblocks.map(function (b) { return catLabel(b.category); }).join('、')) : '未封锁', '<div data-cb>' + catBlockInner(d) + '</div>');
}
function appTimeSheet(d, id, name) {
  var cur = d.atl.filter(function (x) { return x.app_id === id; })[0];
  sheet('<h3>限时 · ' + esc(name) + '</h3><div class="sub">' + esc(d.name) + ' · 每天可用多久，用完当天封锁，次日 0 点自动恢复</div>' +
    '<div class="dchips" id="atm-pre">' + [15, 30, 60, 90, 120, 180].map(function (m) { return '<button class="dchip cat' + (cur && num(cur.minutes) === m ? ' on' : '') + '" data-atm="' + m + '">' + fmtDur(m * 60) + '</button>'; }).join('') + '</div>' +
    '<label class="field" style="margin-top:12px">每天可用<span class="box"><input id="atm" type="number" inputmode="numeric" min="1" max="1440" placeholder="分钟" value="' + (cur ? num(cur.minutes) : '') + '"><span class="u">分钟</span></span></label>' +
    (cur ? '<div class="note" style="margin-top:8px">' + (appUsageKnown(cur, S.appTime[d.mac]) ? '今天已用 ' : '今日') + appUsageLabel(cur, S.appTime[d.mac]) + (cur.exhausted && appUsageKnown(cur, S.appTime[d.mac], true) ? ' · 已用完' : '') + '</div>' : '') +
    '<div class="btns" style="margin-top:12px">' + (cur ? '<button class="btn dan press" id="atm-del">取消限时</button>' : '<button class="btn sec press" data-close>取消</button>') + '<button class="btn pri press" id="atm-ok">保存</button></div>');
  $('#atm-pre').onclick = function (e) { var t0 = evEl(e); var b = t0 && t0.closest ? t0.closest('[data-atm]') : null; if (!b) return; $('#atm').value = b.getAttribute('data-atm'); $$('#atm-pre [data-atm]').forEach(function (x) { x.classList.toggle('on', x === b); }); };
  $('#atm-ok').onclick = function () {
    var m = Number($('#atm').value); if (!Number.isInteger(m) || m < 1 || m > 1440) { toast('填 1~1440 分钟', 'err'); return; }
    closeSheet(); deviceFilterChange(d, 'app_time_limit_set', { app_id: id, minutes: m }, '「' + name + '」每天限 ' + fmtDur(m * 60));
  };
  var del = $('#atm-del'); if (del) del.onclick = function () { closeSheet(); deviceFilterChange(d, 'app_time_limit_del', { app_id: id }, '取消「' + name + '」限时'); };
}
function upTarget(d) { return d.targetUp > 0 ? d.targetUp : d.up; }
// 编辑器和撤销只使用手动值。保留卡片徽标和策略行上的实际规则与临时目标。
function editableLimit(d) {
  var e = d.eff || {}, m = e.manual_limit;
  var temporary = !d.sim && (e.reason === 'quota' || e.reason === 'schedule');
  if (!d.sim && e.observation_available !== false && m && !rateIssue(m.down_mbps, m.up_mbps)) {
    return { down: m.down_mbps, up: m.up_mbps, temporary: temporary, known: true };
  }
  // 旧接口只返回临时值时，撤销会把临时值永久存为手动限速。
  return { down: d.down, up: upTarget(d), temporary: temporary, known: !temporary };
}
function presetUp(down) { return down > 0 ? Math.max(0.2, +(down * 0.5).toFixed(1)) : 0; }
function samePreset(v, down, up, canUp) {
  return down === v && (v && !canUp ? !up : up === presetUp(v));
}
function delayPreset(delay, jitter, loss) {
  return !jitter && !loss && [0, 50, 100, 200].indexOf(delay) >= 0 ? delay : -1;
}
function bwEq(v) {
  if (!isFinite(v) || v < 0) return '请检查数值';
  return v > 0 ? '≈ ' + trim0((v * 8).toFixed(3)) + ' Mbps' : '不限速';
}
// 弱网可临时覆盖原有 SQM。单设备 SQM、应用子队列不能同时占用同一叶子。
// 只在开启时拦截冲突，允许从历史上不一致的配置中逐项退出。
function queueConflict(d, kind) {
  if (kind !== 'sqm' && (d.hasDelay || d.delayPending)) return '请先清除该设备的弱网设置';
  if (kind !== 'sqm') return d.sqm ? '请先关闭该设备的低延迟模式' : '';
  if (d.appQos) return '请先关闭该设备的应用分流';
  if (!S.appLimitsStale && (S.appLimits || []).some(function (x) {
    return String(x.mac || '').toLowerCase() === d.mac && x.down_mbps > 0;
  })) return '请先清除该设备的单应用限速';
  return '';
}
function toggleQueue(d, button, kind, enable, undo) {
  var name = kind === 'sqm' ? '低延迟模式' : '应用分流';
  var send = function () {
    var current = devBy(d.mac);
    if (!current || !!d.sim !== !!current.sim) throw new Error('设备列表已变化，请重新选择');
    var issue = enable && queueConflict(current, kind);
    if (issue) throw new Error(issue);
    return api.action(kind === 'sqm' ? 'rule_sqm' : 'app_qos_set', {
      mac: d.mac, enabled: String(enable)
    }).then(function (r) {
      if (kind === 'appqos' && !r.status) return { text: name + (enable ? '配置已保存' : '配置已关闭') + '，待同步', tone: 'warn' };
      var result = controlOutcome(r, enable, enable, true, d.sim);
      result.text = controlText(result, name, d.name);
      return result;
    }, function (e) { throw queueWriteError(e, name); });
  };
  return devAct(d.mac, send, function (res) { return res.text; }, button, undo ? null : {
    undo: function () { return toggleQueue(d, null, kind, !enable, true); }
  });
}
function devBody(d) {
  var busy = S.busy[d.mac] ? ' disabled' : '';
  var focus = focusLayout();
  var canHtb = d.sim || htbOk(), canUp = d.sim || upOk(), canNetem = d.sim || netemOk();
  var police = !d.sim && canUp && (cap('uplink_mode') === 'police' ||
    (cap('uplink_supported') === false && cap('uplink_police_supported') === true));
  var unknownLimit = d.sim ? '' : cap('probe_complete') === false || typeof cap('tc_htb') !== 'boolean' ?
    '内核能力尚未确认' : canUp && !police && typeof cap('uplink_supported') !== 'boolean' ? '上行能力待确认' : '';
  var dis = canHtb ? '' : ' disabled', upDis = canUp ? '' : ' disabled', dlDis = canNetem ? '' : ' disabled';
  var noSqm = !d.sqm && queueConflict(d, 'sqm'), noAppQos = !d.appQos && queueConflict(d, 'appqos');
  var curTab = (S.devTab && S.devTab[d.mac]) || 'limit';
  if (curTab === 'quota') atNeed(d);
  var h = '<div class="dev-body" data-mkey="' + esc(deviceEditorKey(d)) + '" data-editor-address="' + esc(d.ip || '') + '"><div style="display:contents">';
  if (S.devicesStale || S.rulesStale) h += '<div class="note warn">当前为上次读取的设备和规则，状态可能已变化，请刷新后核对。</div>';
  if (d.sim) h += '<div class="note warn" style="padding:0 2px">这是模拟设备，操作只改变模拟状态。</div>';
  h += vpnNote(d);
  if (d.mergedInto) { var mt = devBy(d.mergedInto); h += '<div class="note" style="padding:0 2px">旧随机 MAC 已合并到「' + esc(mt ? mt.name : d.mergedInto) + '」</div>'; }
  if (d.autoInhFrom) { h += '<div class="note" style="padding:0 2px;color:var(--badge-ok)">已自动合并旧地址「' + esc(d.autoInhName || d.autoInhFrom) + '」' + (d.autoInhScore ? '（匹配 ' + num(d.autoInhScore) + ' 分）' : '') + '，请核对继承的规则</div>'; }
  else if (d.mergedFrom) { h += '<div class="note" style="padding:0 2px">已合并旧地址「' + esc(d.mergedFromName || d.mergedFrom) + '」，请核对迁移的规则</div>'; }
  if (d.mergedFrom || d.mergedInto) {
    h += '<button type="button" class="btn pri wide press" data-act="device-unmerge"' + busy + '>' + ico('isolate') + '<span>拆分恢复独立设备</span></button>';
  }
  if (focus && d.merge) {
    h += dFold('merge-' + d.mac, 'var(--orange)', '核对设备合并建议', esc(mergeScoreTxt(d.merge)), mergeRowHtml(d));
  }

  h += '</div>' + seg('dev-tab', [['limit', '网络控制'], ['quota', '应用与配额'], ['conn', '连接详情']], curTab, 'small');

  // 让会增减的提示始终占据同一个 DOM 位置。否则就地刷新可能把输入区复用为提示，
  // 或在撤下提示时移动仍有焦点的输入框，中断编辑。草稿仍由各设备自己的表单管理。
  var editor = editableLimit(d);
  var dnStr = mbpsToMBs(editor.down), upStr = mbpsToMBs(editor.up);
  var dnVal = parseFloat(dnStr) || 0, upVal = parseFloat(upStr) || 0;
  var dnEq = bwEq(dnVal);
  var upEq = !canUp ? (upVal > 0 ? '保留目标' : '当前不可用') : bwEq(upVal);
  var maxDelay = d.sim ? 5000 : 10000;
  // 概要只展示实际设置的项目。清除待同步、失败和能力缺失都不能报成已关闭。
  var weak = [];
  if (d.delay) weak.push('延迟 ' + d.delay + ' ms');
  if (d.jitter) weak.push('抖动 ' + d.jitter + ' ms');
  if (d.loss) weak.push('丢包 ' + d.loss + '%');
  var weakState = S.rulesStale || S.devicesStale ? '待刷新' :
    d.hasDelay ? weak.join(' · ') + modeSuffix('delay', d) :
    d.delayMode === 'failed' ? '上次操作失败' : d.delayPending ? '清除待同步' : !canNetem ? '不可用' :
    !d.sim && typeof cap('tc_netem') !== 'boolean' ? '能力待确认' : '未设置';
  h += '<div class="dev-pane" data-dev-pane="limit"' + (curTab === 'limit' ? '' : ' hidden') + '>' +
    '<div class="ctrl lcc-ctrl bw-ctrl"><div class="ctrl-t" style="justify-content:space-between"><span>带宽上限</span><button type="button" class="linkish" data-act="tpl">限速模板</button></div>' +
      '<div style="display:contents">' + effLine(d) +
      (editor.temporary ? '<div class="note">' + (editor.known ? '下方编辑手动限速，临时策略结束后恢复。' : '手动限速暂时无法读取。下方是当前规则，保存会替换手动设置。') + '</div>' : '') +
      (d.applyError ? '<div class="note err">' + esc(d.applyError) + '</div>' : '') +
      (unknownLimit ? '<div class="note warn">' + unknownLimit + '，可尝试设置并核对结果。</div>' : '') +
      (police ? '<div class="note">上行使用 police 兜底限速，超出上限的流量可能丢包。</div>' : '') +
      (canHtb ? '' : '<div class="note err">当前内核 / tc 不支持 HTB，限速不可用</div>') + '</div>' +
      '<div class="bw-cards">' +
        '<label class="bw-card dn' + (dnVal > 0 ? ' has-val' : '') + '">' +
          '<span class="bw-card-top"><span class="bw-dir">↓ 下行</span><span class="bw-eq num" data-bw-eq="down">' + dnEq + '</span></span>' +
          '<span class="box bw-box"><input type="number" inputmode="decimal" min="0" max="1310.72" step="0.000125" placeholder="不限速" value="' + dnStr + '" data-f="down"' + dis + '>' +
            '<button type="button" class="bw-clr" data-bw-clr="down" aria-label="清空下行"' + (dnStr ? '' : ' hidden') + '>×</button>' +
            '<span class="u">MB/s</span></span>' +
        '</label>' +
        '<label class="bw-card up' + (upVal > 0 ? ' has-val' : '') + (canUp ? '' : ' is-dis') + '">' +
          '<span class="bw-card-top"><span class="bw-dir">↑ 上行</span><span class="bw-eq num" data-bw-eq="up">' + upEq + '</span></span>' +
          '<span class="box bw-box"><input type="number" inputmode="decimal" min="0" max="1310.72" step="0.000125" placeholder="' + (canUp ? '不限速' : '不支持') + '" value="' + upStr + '" data-f="up"' + upDis + '>' +
            '<button type="button" class="bw-clr" data-bw-clr="up" aria-label="清空上行"' + (canUp && upStr ? '' : ' hidden') + '>×</button>' +
            '<span class="u">MB/s</span></span>' +
        '</label>' +
      '</div>' +
      '<div class="bw-presets" aria-label="快捷限速档位">' +
        '<span class="bw-pre-lbl">' + (canUp ? '↓ / ↑' : '下行') + ' MB/s</span>' +
        [['0', '不限'], ['1', '1'], ['2', '2'], ['5', '5'], ['10', '10']].map(function (p) {
          var isCur = samePreset(Number(p[0]), dnVal, upVal, canUp);
          return '<button type="button" class="bw-pre-pill press' + (isCur ? ' on' : '') + '" data-lcc-preset="' + p[0] + '" aria-label="' + (p[0] === '0' ? '填入不限速' : '填入下行 ' + p[0] + (canUp ? '、上行 ' + presetUp(Number(p[0])) : '') + ' MB/s') + '"' + dis + '>' + p[1] + (canUp && p[0] !== '0' ? '/' + presetUp(Number(p[0])) : '') + '</button>';
        }).join('') +
      '</div>' +
      (!canUp && upVal > 0 ? '<div class="note warn">上行暂不可用，原目标已保留。要删除双向限制请点「清除」。</div>' : '') +
      (!d.sim && offloadRisk() ? '<div class="note warn">' + esc(offloadPresentation().hint || '请核对实际限速') + '</div>' : '') +
      '<div class="btns"><button class="btn sec press" data-act="clear-limit"' + busy + '>清除</button><button class="btn pri press" data-act="apply-limit"' + busy + dis + '>应用限速</button></div>' +
    '</div>' +
    (d.sim ? '' : '<div class="ctrl" data-mkey="limit-check" data-limit-check>' + limitCheckHtml(d) + '</div>') +
    dFold('dly-' + d.mac, 'var(--ink-brand)', '延迟、抖动与丢包', weakState,
      '<div class="note">' + (d.sim || window.__HNC_MOCK_PREVIEW__ ? '当前仅预览参数，不影响实际网络。' :
        '应用后会影响此设备联网。延迟为往返总量，双向平分，余下 1 ms 计入下行。抖动和丢包率按方向设置，降级时仅作用于下行。') + '</div>' +
      '<div style="display:contents">' + (canNetem ? '' : '<div class="note err">当前内核不支持 netem</div>') +
      (d.appQos ? '<div class="note warn">请先关闭应用分流</div>' :
        d.sqm ? '<div class="note warn">弱网优先于低延迟模式，清除弱网后尝试恢复 SQM</div>' : '') + '</div>' +
      seg('delay-pre', [[0, '关闭'], [50, '50ms'], [100, '100ms'], [200, '200ms']], delayPreset(d.delay, d.jitter, d.loss), 'small') +
      '<div class="grid2" style="grid-template-columns:1fr 1fr 1fr;margin-top:8px"><label class="field">延迟<span class="box"><input type="number" min="0" max="' + maxDelay + '" placeholder="0" value="' + (d.delay || '') + '" data-f="delay"' + dlDis + '><span class="u">ms</span></span></label>' +
      '<label class="field">抖动<span class="box"><input type="number" min="0" max="5000" placeholder="0" value="' + (d.jitter || '') + '" data-f="jitter"' + dlDis + '><span class="u">ms</span></span></label>' +
      '<label class="field">丢包<span class="box"><input type="number" min="0" max="100" step="0.01" placeholder="0" value="' + (d.loss || '') + '" data-f="loss"' + dlDis + '><span class="u">%</span></span></label></div>' +
      '<div class="btns" style="margin-top:8px"><button class="btn sec press" data-act="clear-delay"' + busy + '>清除</button><button class="btn pri press" data-act="apply-delay"' + busy + (d.appQos ? ' disabled' : dlDis) + '>应用设置</button></div>');

  // 队列与名单控件跟随限速表单。固定顺序，避免刷新时移走正在填写的输入框。
  h += '<div class="cc-bento-row">' +
    '<button type="button" class="cc-tile sqm-tile press' + (d.sqm ? ' on sqm-on' : '') + '" data-cc-tog="sqm" aria-pressed="' + !!d.sqm + '"' + (!d.sqm && (noSqm || !canHtb) ? ' disabled' : '') + '>' +
      '<span class="cc-orb">' + bentoSvg('sqm') + '</span>' +
      '<span class="cc-txt"><b>低延迟</b><small>' + (d.sqm ? d.hasDelay || d.delayPending ? '弱网优先' : '已配置 SQM' : noSqm ? '队列占用' : d.hasDelay || d.delayPending ? '可保存待同步' : canHtb ? '未开启' : '不可用') + '</small></span>' +
    '</button>' +
    '<button type="button" class="cc-tile qos-tile press' + (d.appQos ? ' on qos-on' : '') + '" data-cc-tog="appqos" aria-pressed="' + !!d.appQos + '"' + (!d.appQos && (noAppQos || !canHtb) ? ' disabled' : '') + '>' +
      '<span class="cc-orb">' + bentoSvg('appqos') + '</span>' +
      '<span class="cc-txt"><b>应用分流</b><small>' + (d.appQos ? '已配置' : noAppQos ? '队列占用' : canHtb ? '未开启' : '不可用') + '</small></span>' +
    '</button>' +
    '<button type="button" class="cc-tile wl-tile press' + (d.wl ? ' on wl-on' : '') + '" data-cc-tog="wl" aria-pressed="' + !!d.wl + '">' +
      '<span class="cc-orb">' + bentoSvg('wl') + '</span>' +
      '<span class="cc-txt"><b>白名单</b><small>' + (d.wl ? '已加入' : '未加入') + '</small></span>' +
    '</button>' +
  '</div>';

  h += '<div style="display:contents">';
  if (noSqm || noAppQos) h += '<div class="note warn">' + esc(noSqm || noAppQos) + '，再开启' +
    (noSqm && noAppQos ? '低延迟模式或应用分流' : noSqm ? '低延迟模式' : '应用分流') + '</div>';
  if (typeof v6DeviceEscortStripHtml === 'function') h += v6DeviceEscortStripHtml(d);
  h += '</div></div>';

  // ── Pane 2: 应用与配额 (按应用限速 + 流量配额 + 分时段 + 应用时长/类别封锁) ──
  h += '<div class="dev-pane" data-dev-pane="quota"' + (curTab === 'quota' ? '' : ' hidden') + '>' + appLimitSection(d) +
    ((S.polSupport || d.eff) ? quotaFold(d) + schedFold(d) : '') +
    appTimeFold(d) + catBlockFold(d) +
  '</div>';

  // ── Pane 3: 连接详情 (设备指纹 + 加密 DNS + 7天趋势 + 改名/封锁/详情) ──
  h += '<div class="dev-pane" data-dev-pane="conn"' + (curTab === 'conn' ? '' : ' hidden') + '>';
  if (d.online) {
    h += '<div class="conn-strip"><div data-conn-mini role="group" aria-label="连接摘要" tabindex="-1">' + connMiniHtml(d.mac) + '</div>' +
      '<span style="display:inline-flex;align-items:center;gap:8px;flex-shrink:0">' +
        '<button type="button" class="v6-scalpel-entry press" data-v6-act="open-scalpel" data-mac="' + esc(d.mac) + '" data-ip="' + esc(d.ip || '') + '" data-name="' + esc(d.name) + '">' + ico('scalpel') + '<span>清理连接</span></button>' +
        '<button type="button" class="linkish" data-act="conns">全部连接</button>' +
      '</span></div>';
  } else {
    h += '<div class="conn-strip"><span style="color:var(--text-3)">设备当前离线 · 暂无活跃连接</span>' +
      '<button type="button" class="linkish" data-act="conns">封锁记录</button></div>';
  }

  if (focus) {
    var activity = appsLine(d);
    h += '<div class="dev-apps focus-evidence" data-device-evidence' + (activity ? '' : ' hidden') + '>' + activity + '</div>';
  }
  h += identBlock(d) +
    encdnsDevBlock(d) +
    '<div class="ctrl"><div class="ctrl-t" style="justify-content:space-between"><span style="display:flex;gap:6px;align-items:center"><i style="background:var(--cyan)"></i>近 7 天每小时流量</span><button class="linkish" data-act="trend">加载</button></div><div data-trend class="note"></div></div>' +
    '<div class="btns"><button class="btn sec press" data-act="rename">' + ico('edit') + '重命名</button><button class="btn sec press" data-act="copy-mac">' + ico('copy') + '复制 MAC</button>' +
      '<button class="btn sec press" data-act="fg-tl">前台时间线</button></div>' +
    (d.blocked ? '<div class="note">' + deviceBlockSources(d) + (manualDeviceBlock(d) === false || !d.sim && policyBlocksDevice(d.eff) ? '，解除后仍会按策略重新判定' : '') + '</div>' +
      '<button class="btn ok wide press" data-act="unblock"' + busy + '>' + uiSvg('check') + (manualDeviceBlock(d) === false ? ' 暂时解除封锁' : ' 解除封锁') + '</button>'
      : '<button class="btn dan wide hold" data-act="hold"' + busy + '><i class="fill"></i><span>长按 0.8s 封锁此设备</span></button>') +
    '<dl class="kv" style="padding:0 4px"><dt>IP / MAC</dt><dd class="mono">' + esc(d.ip || '—') + ' · ' + esc(d.mac) + '</dd>' +
      (d.vendor ? '<dt>厂商</dt><dd>' + esc(d.vendor) + '</dd>' : '') +
      (d.mark != null && d.mark !== '' ? '<dt>流控标记</dt><dd class="mono">0x' + (0x800000 + num(d.mark)).toString(16) + '</dd>' : '') +
      (d.applyError ? '<dt>错误</dt><dd style="color:var(--red)">' + esc(d.applyError) + '</dd>' : '') + '</dl>' +
  '</div>';

  return h + '</div>';
}
var HN_SRC = { dhcp: 'DHCP', dhcpv6: 'DHCPv6', mdns: 'mDNS', nbns: 'NetBIOS', manual: '手动命名', mac: 'MAC' };
var EV_SRC = { dhcp: 'DHCP', dhcpv6: 'DHCP6', mdns: 'mDNS', ssdp: 'SSDP', nbns: 'NBNS', dns: 'DNS', sni: 'TLS', ja4: 'JA4', oui: 'OUI', hostname: '主机名' };
function identBlock(d) {
  var id = d.ident;
  var rows = '';
  if (id) {
    var c = Math.max(0, Math.min(100, num(id.confidence)));
    if (TYPE_T[id.type]) rows += '<dt>类型</dt><dd>' + TYPE_I[id.type] + ' ' + TYPE_T[id.type] + '</dd>';
    if (id.os) rows += '<dt>系统</dt><dd>' + esc(id.os + (id.os_ver ? ' ' + id.os_ver : '')) + '</dd>';
    if (id.brand || id.model) rows += '<dt>品牌型号</dt><dd>' + esc([id.brand, id.model].filter(Boolean).join(' · ')) + '</dd>';
    if (id.hostname) rows += '<dt>上报名称</dt><dd class="mono">' + esc(id.hostname) + (id.hostname_src ? ' <span class="note">(' + esc(HN_SRC[id.hostname_src] || id.hostname_src) + ')</span>' : '') + '</dd>';
    if (id.services && id.services.length) rows += '<dt>服务</dt><dd class="mono" style="font-size:11.5px;font-weight:500">' + esc(id.services.slice(0, 6).join(' ')) + '</dd>';
    rows += '<dt>把握</dt><dd><span class="confbar"><i><b style="width:' + c + '%"></b></i><span class="num">' + c + '%</span></span></dd>';
  }
  if (!rows && !d.vendor) rows = '';
  var ev = id && Array.isArray(id.evidence) ? id.evidence : [];
  var body = rows ? '<dl class="idg">' + rows + '</dl>' : '<div class="note">' + (isRandomMac(d.mac) ? '这台设备用的是随机 MAC，厂商查不到。' : '') + '还没收集到识别信号 —— 设备重新连接热点（DHCP）或产生网络请求后会自动识别' + (S.dpi && S.dpi.available === false ? '（需要 DPI 在运行）' : '') + '</div>';
  if (ev.length) body += '<div class="evi">' + ev.slice(0, 6).map(function (e) { return '<span><em>' + esc(EV_SRC[e.src] || e.src || '?') + '</em><span style="min-width:0;overflow-wrap:anywhere">' + esc(e.detail || '') + '</span></span>'; }).join('') + '</div>';
  if (focusLayout()) {
    var summary = id && id.manual ? '已手动纠正' : d.idShort || (d.vendor ? 'OUI ' + d.vendor : '待识别');
    return dFold('identity-' + d.mac, 'var(--indigo)', '设备识别', esc(summary),
      body + '<button type="button" class="linkish" data-act="ident-edit">纠正识别结果</button>');
  }
  return '<div class="ctrl"><div class="ctrl-t" style="justify-content:space-between"><span style="display:flex;gap:6px;align-items:center"><i style="background:var(--indigo,#5856D6)"></i>设备识别' + (id && id.manual ? '<span class="note" style="font-weight:500;letter-spacing:0">· 已手动纠正</span>' : d.vendor ? '<span class="note" style="font-weight:500;letter-spacing:0">· OUI ' + esc(d.vendor) + '</span>' : '') + '</span><button class="linkish" data-act="ident-edit">纠正</button></div>' + body + '</div>';
}
/* 识别纠正 —— 自动识别错了可以手动改类型/系统/品牌型号 */
function identSheet(d) {
  var id = d.ident || {}, ty = id.type || '';
  sheet('<h3>纠正识别结果</h3><div class="sub">' + esc(d.name) + ' · 保存后优先使用你的纠正记录</div>' +
    '<div class="note" style="margin-bottom:6px">类型</div><div class="dchips" id="idt">' + Object.keys(TYPE_T).map(function (k) { return '<button class="dchip cat' + (ty === k ? ' on' : '') + '" data-idt="' + k + '">' + TYPE_I[k] + ' ' + TYPE_T[k] + '</button>'; }).join('') + '</div>' +
    '<div class="grid2" style="margin-top:12px"><label class="field">系统' + inp('idf-os', id.os || '', '', 'maxlength="40" placeholder="Android / iOS / Windows"') + '</label><label class="field">版本' + inp('idf-ver', id.os_ver || '', '', 'maxlength="40" placeholder="14"') + '</label></div>' +
    '<div class="grid2"><label class="field">品牌' + inp('idf-brand', id.brand || '', '', 'maxlength="40" placeholder="小米"') + '</label><label class="field">型号' + inp('idf-model', id.model || '', '', 'maxlength="40" placeholder="Xiaomi 14"') + '</label></div>' +
    '<div class="btns" style="margin-top:12px">' + (id.manual ? '<button class="btn sec press" id="idf-clear">恢复自动识别</button>' : '<button class="btn sec press" data-close>取消</button>') + '<button class="btn pri press" id="idf-save">保存</button></div>');
  var pick = ty;
  $('#idt').onclick = function (e) { var t0 = evEl(e); var b = t0 && t0.closest ? t0.closest('[data-idt]') : null; if (!b) return; pick = pick === b.getAttribute('data-idt') ? '' : b.getAttribute('data-idt'); $$('#idt [data-idt]').forEach(function (x) { x.classList.toggle('on', x.getAttribute('data-idt') === pick); }); };
  var send = function (p, msg) { api.action('device_ident_set', p).then(function () { closeSheet(); toast(msg); return loadDevices(); }).then(function () { refreshCard(d.mac); }).catch(function (e) { toast(errText(e), 'err'); }); };
  $('#idf-save').onclick = function () { send({ mac: d.mac, type: pick, os: $('#idf-os').value.trim(), os_ver: $('#idf-ver').value.trim(), brand: $('#idf-brand').value.trim(), model: $('#idf-model').value.trim() }, '已保存识别结果'); };
  var cl = $('#idf-clear'); if (cl) cl.onclick = function () { send({ mac: d.mac, clear: 'true' }, '已恢复自动识别'); };
}
/* ── 实时连接 ── */
S.conn = {}; S.connCounts = {};
var connReads = Object.create(null);
function connCountText(d) {
  var c = !S.devicesStale && !S.rulesStale && d.online && freshNetworkSample(S.connCountsSampleAt) && S.connCounts[d.mac];
  return c && num(c.n) ? ' · ' + num(c.n) + ' 条连接' : '';
}
function paintConnCounts() {
  S.connCountsDirty = false;
  S.devices.forEach(function (d) { var el = document.getElementById('ct-' + d.mac.replace(/:/g, '')); if (el) el.textContent = connCountText(d); });
  var lf = document.getElementById('list-hs-flows'); if (lf) lf.textContent = devHotspotFlows();
}
function loadConnCounts() {
  var accept = statusReader(), rev = S.connRev || 0;
  return api.getSafe('/api/connections', null, null).then(function (r) {
    if (rev !== (S.connRev || 0) || S.devicesStale || S.rulesStale || !accept('countsReadSeq')) return;
    // 旧版只有 ts 或 counts，缺采样时刻时最多保留一个本地读取窗口。
    var at = r && (r.sampled_at == null ? r.ts : r.sampled_at);
    if (at == null) at = Math.floor(Date.now() / 1000);
    S.connCountsUnavailable = !r || r.ok === false || r.readable === false || r.hotspot_readable === false || r.count_partial ||
      !freshNetworkSample(at) || !r.counts || typeof r.counts !== 'object' || Array.isArray(r.counts);
    S.connCounts = S.connCountsUnavailable ? {} : r.counts;
    S.connCountsSampleAt = S.connCountsUnavailable ? 0 : at;
    S.connCountsTotal = S.connCountsUnavailable ? null : r.hotspot_flows;
    paintConnCounts();
  });
}
function loadConns(mac) {
  var d = devBy(mac);
  if (!d || S.devicesStale || S.rulesStale) return Promise.resolve();
  var ip = d.ip, sim = !!d.sim, gen = api.writeGen;
  var prev = connReads[mac];
  if (prev && prev.gen === gen && prev.ip === ip && prev.sim === sim) return prev.promise;
  var slot = connReads[mac] = { gen: gen, ip: ip, sim: sim };
  var valid = function () {
    var cur = devBy(mac);
    return slot === connReads[mac] && gen === api.writeGen && !api.writeInFlight && !S.devicesStale && !S.rulesStale && cur &&
      cur.ip === ip && !!cur.sim === sim && !(typeof hncControlBlocked === 'function' && hncControlBlocked());
  };
  var finish = function () { if (connReads[mac] === slot) delete connReads[mac]; };
  slot.promise = api.get('/api/connections', { mac: mac }, { timeout: 8000 }).then(function (r) {
    if (!valid()) return;
    if (!r || r.ok === false || (r.mac && String(r.mac).toLowerCase() !== mac) ||
        (r.readable !== false && (!Array.isArray(r.conns) || (!r.count_partial && r.total > 0 && !r.conns.length)))) {
      throw new Error('未收到该设备的完整连接列表');
    }
    if (r.readable !== false && (r.hotspot_readable === false || (r.sampled_at != null && !freshNetworkSample(r.sampled_at)))) {
      throw new Error('热点连接快照不可用，请刷新');
    }
    S.conn[mac] = { at: Date.now(), ip: ip, sim: sim, r: r };
    return r;
  }).catch(function (e) {
    if (valid()) S.conn[mac] = { at: Date.now(), ip: ip, sim: sim, err: errText(e) };
  }).then(function (v) { finish(); return v; }, function (e) { finish(); throw e; });
  return slot.promise;
}
function connLabel(c) { return c.name || c.svc || c.dst; }
function connKey(c) { return c.proto + '|' + c.dst + '|' + c.dport + '|' + c.sport; }
/* 识别来源: user = 你纠正过 / fp = TLS 指纹学习推断(带置信度); 规则库 / 域名命中不标 */
function srcTag(c) {
  if (!c.app) return '';
  if (c.app_src === 'user') return '<span class="ap src">已纠正</span>';
  if (c.app_src === 'fp' || c.app_src === 'seed' || c.app_src === 'imported') return '<span class="ap src">指纹识别' + (c.app_conf ? ' ' + pct100(c.app_conf) + '%' : '') + '</span>';
  return '';
}
function connRow(c, accounting) {
  var act = num(c.down_bps) + num(c.up_bps) > 0, pc = c.local ? 'l' : c.proto === 'udp' ? 'u' : '';
  var sub = (c.v6 ? '[' + c.dst + ']' : c.dst) + ':' + c.dport + (c.svc && c.name ? ' · ' + c.svc : '') + (c.state && c.state !== 'ESTABLISHED' ? ' · ' + c.state : '') + (c.unreplied ? ' · 无应答' : '');
  return '<button type="button" class="cn press' + (act ? '' : ' idle') + '" data-cnk="' + esc(connKey(c)) + '"><span class="p ' + pc + '">' + esc(String(c.proto || '').toUpperCase().slice(0, 4)) + '</span>' +
    '<span class="m"><span class="n">' + esc(connLabel(c)) + '</span><span class="s">' + (c.app ? '<span class="ap">' + esc(c.app) + '</span>' : '') + srcTag(c) + (!c.app && c.owner && c.owner.name ? '<span class="ap own">' + esc(c.owner.name) + '</span>' : '') + (c.local ? '<span class="ap lan">局域网</span>' : '') + (c.block_pending ? '<span class="ap">封锁待同步</span>' : c.blocked ? '<span class="ap" style="background:rgba(255,59,48,.14);color:var(--red)">匹配封锁规则</span>' : '') + esc(sub) + '</span></span>' +
    '<span class="r">' + (accounting === false ? '<small>速率未知</small>' : act ? '↓ ' + bpsTxt(c.down_bps) + '<br>↑ ' + bpsTxt(c.up_bps) : '<small>空闲</small>') + (num(c.down_bytes) + num(c.up_bytes) ? '<small>' + bytes(num(c.down_bytes) + num(c.up_bytes)) + '</small>' : '') + '</span></button>';
}
/* 点一条连接 → 封锁域名 / 封锁 IP / 给应用限速 / 复制 */
// 手动条目与应用时长、分类派生的封锁分开。缺少名单时不能把它当作一个空名单。
function connectionRules(r) {
  if (!r || r.blocks_available === false) return null;
  if (Array.isArray(r.blocks)) return r.blocks;
  return r.blocks === null ? [] : null;
}
function changeConnectionRule(mac, kind, value, label, add, btn, reverting) {
  var d = devBy(mac), c = S.conn[mac], before = connectionRules(c && c.r);
  if (!d || S.devicesStale || S.rulesStale || !before || c.ip !== d.ip || !!c.sim !== !!d.sim) {
    toast('设备或封锁规则状态未确认，请刷新', 'warn'); return Promise.resolve(false);
  }
  var same = function (entry) { return entry && entry.kind === kind && entry.value === value; };
  var custom = function (entry) { return same(entry) && (!entry.source || entry.source === 'manual'); };
  var previous = before.find(custom), restore = reverting && !d.sim, derived = false;
  // 应用策略可以和单独保存的规则指向同一目标。凭据只恢复被删的那条规则。
  if (add ? before.some(restore ? custom : same) : !previous) {
    toast('规则已变化或由应用策略管理，请刷新核对', 'warn'); return Promise.resolve(false);
  }
  var params = { mac: mac, kind: kind, value: value };
  if (restore) {
    if (!reverting.token) return Promise.resolve(false);
    params.undo_token = reverting.token;
  } else if (add) {
    params.label = label || '';
    if (!d.sim) params.expected_absent = 'true';
  } else if (!d.sim) {
    params.expected_owner = previous.owner || '';
    if (previous.owner_id) params.expected_owner_id = previous.owner_id;
  }
  var task = runFilterChange(add ? 'conn_block_add' : 'conn_block_del', params, (add ? '封锁 ' : '解除封锁 ') + value,
    function () { return loadConns(mac); }, function (r) {
      var entries = connectionRules(r);
      var found = entries && entries.find(custom);
      var matches = entries && !!found === add;
      if (matches && !add) derived = entries.some(same);
      if (matches && add && !d.sim) {
        var expected = reverting && reverting.previous || {};
        matches = (found.owner || '') === (expected.owner || '') && (found.owner_id || '') === (expected.owner_id || '');
      }
      return { matches: matches, pending: r.blocks_sync_pending, sim: d.sim };
    });
  return busyWhile(btn, task).then(function (f) {
    if (S.connMac === mac) paintConnSheet();
    paintConnMini(mac);
    if (f.saved && derived) { f.text += '，仍有应用策略匹配此目标'; f.tone = 'warn'; }
    return presentFilterChange(f, !reverting && (d.sim || f.undoToken) && function () {
      return changeConnectionRule(mac, kind, value, label, !add, null, { token: f.undoToken, previous: previous });
    });
  });
}
function connActSheet(mac, key) {
  var c0 = S.conn[mac], d = devBy(mac); if (!c0 || !c0.r || !d) return;
  var c = (c0.r.conns || []).filter(function (x) { return connKey(x) === key; })[0]; if (!c) return;
  var dom = c.name ? guessSuffix(c.name) : '', h = '';
  if (c.local) h += '<div class="note" style="text-align:center">这是局域网连接，不能封锁</div>';
  else {
    if (connectionRules(c0.r) === null) h += '<div class="note warn">封锁配置不可读，暂不能变更</div>';
    else {
      if (dom) h += '<button class="btn dan wide press" id="ca-dom" style="margin-bottom:8px">封锁 ' + esc(dom) + '（含子域名）</button>';
      h += '<button class="btn sec wide press" id="ca-ip" style="margin-bottom:8px">只封锁这个 IP · <span class="mono">' + esc(c.dst) + '</span></button>';
    }
    if (c.app_id && !c.sdk) h += '<div class="dbox" style="margin-bottom:8px"><div class="row2"><span class="k">给「' + esc(c.app) + '」限速</span><span class="v"><span class="box" style="display:inline-flex;width:130px"><input id="ca-lim" type="number" min="0" step="0.1" placeholder="例如 1"><span class="u">MB/s</span></span></span></div><button class="btn pri wide press" id="ca-limit">保存限速</button></div>';
  }
  if (!c.local && !d.sim) h += '<button class="btn sec wide press" id="ca-fix" style="margin-bottom:8px">' + (c.app ? '识别不对？纠正为其他应用' : '这是哪个应用？告诉 HNC') + '</button>';
  h += '<button class="btn sec wide press" id="ca-copy">复制' + (c.name ? '域名' : ' IP') + '</button>';
  sheet('<h3>' + esc(c.name || c.dst) + '</h3><div class="sub">' + esc(d.name) + ' · ' + esc(String(c.proto).toUpperCase()) + ' ' + esc(c.dst) + ':' + c.dport + (c.app ? ' · ' + esc(c.app) : '') + '</div>' + h +
    '<div class="note" style="margin-top:10px">封锁只对这台设备生效，其他设备不受影响。域名按 DPI 看到的 DNS / TLS 自动跟踪 IP 变化。</div>' +
    '<button class="btn sec wide press" id="ca-back" style="margin-top:10px">返回</button>', { onClose: function () {} });
  var back = function () {
    connSheet(d);
    paintConnSheet();
    var row = $$('#cn-body [data-cnk]').find(function (el) { return el.getAttribute('data-cnk') === key; });
    if (row) row.focus();
  };
  var blk = function (kind, value, label, btn) {
    changeConnectionRule(mac, kind, value, label, true, btn).then(function (saved) {
      if (saved && document.body.contains(btn)) back();
    });
  };
  var bd = $('#ca-dom'); if (bd) bd.onclick = function () { blk('domain', dom, c.app || '', bd); };
  var bi = $('#ca-ip'); if (bi) bi.onclick = function () { blk('ip', c.dst, c.name || '', bi); };
  var bl = $('#ca-limit'); if (bl) bl.onclick = function () {
    var v = mbsToMbps(fieldNumber($('#ca-lim'))), issue = rateIssue(v, 0, 'app') || queueConflict(devBy(mac) || d, 'app');
    if (issue) { toast(issue, 'err'); return; }
    if (!(v > 0)) { toast('填一个大于 0 的速度', 'warn'); return; }
    if (bl.disabled) return;
    saveAppLimit(mac, c.app_id, v, bl, null, c.app).then(function (saved) {
      // 弹层复用同一个外壳。同一连接重开后，按钮也已是另一个实例。
      if (saved && $('#sheet.show #ca-limit') === bl) back();
    });
  };
  $('#ca-copy').onclick = function () { copyText(c.name || c.dst).then(function (ok) { toast(ok ? '已复制' : '复制失败', ok ? 'ok' : 'err'); }); };
  $('#ca-back').onclick = back;
  var fx = $('#ca-fix'); if (fx) fx.onclick = function () { dpiFixSheet(d, c, back); };
}
/* 纠正识别：后端逐项判定可保存的特征，部分跳过也可能返回成功。 */
function dpiFixSheet(d, c, back) {
  var cand = [], seen = {};
  var add = function (id, name) { if (!id || !name || id.charAt(0) === '_' || seen[id]) return; seen[id] = 1; cand.push([id, name]); };
  d.live.concat(d.apps).forEach(function (a) { add(a.id || a.app_id, a.name); });
  S.devices.forEach(function (x) { x.live.concat(x.apps).forEach(function (a) { add(a.id || a.app_id, a.name); }); });
  Object.keys(S.appUsage || {}).forEach(function (k) {
    var u = S.appUsage[k] && S.appUsage[k].d;
    if (u && !appHistoryReading(u).unavailable && u.history_status !== 'empty' && Array.isArray(u.by_app)) u.by_app.forEach(function (a) { add(a.id || a.app_id, a.name); });
  });
  cand = cand.slice(0, 30);
  var address = String(c.dst || ''), scoped = d.mac && address && !c.local && c.dport > 0;
  var endpoint = (address.indexOf(':') >= 0 ? '[' + address + ']' : address) + ':' + c.dport;
  sheet('<h3>纠正识别</h3><div class="sub">' + esc(c.name || c.dst) + (c.app ? ' · 现在识别为「' + esc(c.app) + '」' : ' · 还没识别出来') + '</div>' +
    (cand.length ? '<div class="note" style="margin-bottom:6px">这条连接其实属于</div><div class="dchips" id="fix-pick">' + cand.map(function (x) { return '<button class="dchip cat" data-fix="' + esc(x[0]) + '">' + esc(x[1]) + '</button>'; }).join('') + '</div>' : '') +
    '<label class="field" style="margin-top:12px">或者填应用名' + inp('fix-name', '', '', 'maxlength="40" placeholder="例如 抖音"') + '</label>' +
    '<div class="note" style="margin-top:8px">默认将可用域名和 TLS 指纹用于所有设备。可在设置中查看或撤销。</div>' +
    (scoped ? '<div class="note" id="fix-scope" style="overflow-wrap:anywhere">共享域名会跳过，仍会保存 ' + esc(endpoint) + '，有效期 7 天，默认适用于所有设备。</div>' +
      '<label class="row"><input type="checkbox" id="fix-device">仅当前设备（只保存这个 IP 和端口）</label>' : '') +
    '<div class="btns" style="margin-top:12px"><button class="btn sec press" id="fix-back">返回</button><button class="btn pri press" id="fix-ok">保存</button></div>');
  var pick = '';
  var pk = $('#fix-pick'); if (pk) pk.onclick = function (e) { var b = e.target.closest('[data-fix]'); if (!b) return; pick = pick === b.getAttribute('data-fix') ? '' : b.getAttribute('data-fix'); $$('#fix-pick [data-fix]').forEach(function (x) { x.classList.toggle('on', x.getAttribute('data-fix') === pick); }); };
  $('#fix-back').onclick = back;
  $('#fix-ok').onclick = function () {
    var nm = $('#fix-name').value.trim(), id = pick;
    if (!id && !nm) { toast('选一个应用或填应用名', 'warn'); return; }
    var p = { mac: d.mac, dst_ip: c.dst, dst_port: String(c.dport || '') };
    if (id) {
      p.app_id = id;
      var hit = cand.filter(function (x) { return x[0] === id; })[0];
      if (hit) p.app_name = hit[1];
    } else p.app_name = nm;
    var selected = c.src && c.sport && (c.proto === 'tcp' || c.proto === 'udp') && c.dport;
    if (selected) {
      p.proto = c.proto; p.src_ip = c.src; p.src_port = String(c.sport);
      p.hotspot_session_ns = String(c.hotspot_session_ns || '');
    }
    if (scoped && $('#fix-device').checked) {
      p.scope = 'device'; p.kinds = 'ip';
    } else {
      if (c.name) p.name = c.name;
      if (!selected) p.kinds = 'domain,ip';
      else if (c.ja4) p.ja4 = c.ja4;
    }
    var submit = this;
    busyWhile(submit, api.action('dpi_correct', p)).then(function (r) {
      // 用户已离开时不重开弹窗。保留完整回执，避免短提示截掉后端跳过的项目。
      if (submit === $('#fix-ok') && $('#sheet').classList.contains('show')) {
        var detail = typeof r.detail === 'string' && r.detail.trim() || '未返回保存明细，请在设置中核对识别纠正记录。';
        sheet('<h3>识别纠正结果</h3><div class="sub">' + esc(p.app_name || id) + '</div>' +
          '<div id="fix-detail" class="note" role="status" style="overflow-wrap:anywhere">' + esc(detail) + '</div>' +
          '<button type="button" class="btn pri wide press" id="fix-done">返回连接</button>');
        $('#fix-done').onclick = back;
      }
      return loadConns(d.mac);
    }).catch(function (e) { toast(errText(e), 'err'); });
  };
}
function bpsTxt(v) { var b = bps(num(v)); return b.v + ' ' + b.u; }
function connNotes(r) {
  if (!r) return '';
  var blockNote = r.blocks_available === false ? '<div class="note warn">封锁配置不可读</div>' :
    r.blocks_sync_pending ? '<div class="note warn">封锁配置已保存，防火墙待同步</div>' : '';
  if (r.readable === false) return blockNote + '<div class="note err">读不到内核连接表（' + esc(r.error || 'nf_conntrack') + '）</div>';
  if (r.count_partial) return blockNote + '<div class="note warn">读取中断，仅显示可见的部分连接</div>';
  if (r.acct === false && r.total) return blockNote + '<div class="note warn">内核没开连接字节计数，已尝试打开（只对新连接生效），暂时看不到速率</div>';
  return blockNote;
}
function connMiniHtml(mac) {
  if (S.connected === false || S.devicesStale || S.rulesStale) return '<div class="note warn" role="status">设备暂不可核验，等待刷新</div>';
  var c = S.conn[mac];
  if (!c) return '<div class="note" role="status">加载中…</div>';
  var r = c.r || {}, list = r.conns || [];
  var notes = c.err ? '<div class="note err">' + esc(c.err) + '</div>' : connNotes(r);
  if (c.err || r.readable === false || r.count_partial) {
    // 用现有的读取槽判断忙碌，换地址时与旧的请求一起失效。保留按钮以维持键盘焦点。
    var pending = !!connReads[mac];
    notes = '<div role="status" style="overflow-wrap:anywhere">' + notes + '</div>' +
      '<button type="button" class="linkish" data-act="conn-retry" data-mkey="conn-retry"' +
      (pending ? ' aria-busy="true" aria-disabled="true">正在重试…' : '>重试') + '</button>';
    if (c.err || r.readable === false || !list.length) return notes;
  }
  if (!list.length) return notes + '<div class="note" role="status">当前没有连接</div>';
  var d0 = devBy(mac), cs = d0 ? catShare(d0) : '';
  return '<div class="cn-sum"><span>共 <b>' + num(r.total) + '</b> 条</span><span>↓↑ <b>' + (r.acct === false ? '—' : bpsTxt(r.bps)) + '</b></span>' + (r.groups && r.groups[0] ? '<span>最多 <b>' + esc(r.groups[0].label) + '</b></span>' : '') + '</div>' + (cs ? '<div class="note" style="margin:-4px 0 6px">' + esc(cs) + '</div>' : '') + notes + list.slice(0, 4).map(function (item) { return connRow(item, r.acct); }).join('');
}
function cssEscMac(m) {
  var s = String(m == null ? '' : m);
  return (window.CSS && typeof CSS.escape === 'function') ? CSS.escape(s) : s.replace(/["\\]/g, '\\$&');
}
function paintConnMini(mac) {
  var sel = cssEscMac(mac);
  $$('[data-dev="' + sel + '"] [data-conn-mini], [data-side="' + sel + '"] [data-conn-mini]').forEach(function (el) {
    var focused = el.contains(document.activeElement) && document.activeElement.dataset.act === 'conn-retry';
    morph(el, connMiniHtml(mac));
    if (focused && !el.contains(document.activeElement)) {
      ($('[data-act="conn-retry"]', el) || el).focus({ preventScroll: true });
    }
  });
}
function refreshConnMini(mac, retry) {
  var read = loadConns(mac);
  if (retry) paintConnMini(mac);
  return read.then(function () { paintConnMini(mac); });
}
var connT = null, connVisFn = null;
function stopConnTimer() {
  if (connT) { clearInterval(connT); connT = null; }
}
function connSheet(d) {
  S.connView = S.connView || 'all';
  if (connVisFn) { document.removeEventListener('visibilitychange', connVisFn); connVisFn = null; }
  stopConnTimer();
  sheet('<h3>实时连接 · ' + esc(d.name) + '</h3><div class="sub mono">' + (d.sim ? '<span class="badge b-sim" style="font-family:var(--font)">模拟</span> ' : '') + esc(d.ip || '') + ' · ' + esc(d.mac) + '</div>' +
    '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin:10px 0 6px;flex-wrap:wrap">' + seg('connv', [['all', '全部'], ['active', '活跃'], ['group', '按应用']], S.connView, 'small') + '<button type="button" class="v6-scalpel-entry press" data-v6-act="open-scalpel" data-mac="' + esc(d.mac) + '" data-ip="' + esc(d.ip || '') + '" data-name="' + esc(d.name) + '">' + ico('scalpel') + '<span>清理异常连接</span></button></div>' +
    '<div id="cn-body"><div class="note">加载中…</div></div><div class="note" style="margin-top:8px">数据来自内核连接表（conntrack），域名来自 DPI 抓到的 DNS / TLS，每 2 秒刷新</div>' +
    '<button class="btn sec wide press" data-close style="margin-top:12px">关闭</button>', { tall: true, kind: 'conns', onClose: function () { stopConnTimer(); if (connVisFn) { document.removeEventListener('visibilitychange', connVisFn); connVisFn = null; } S.connMac = null; } });
  S.connMac = d.mac;
  var tick = function () {
    if (!backgroundReadsAllowed() || S.connMac !== d.mac) return;
    loadConns(d.mac).then(function () {
      if (backgroundReadsAllowed() && S.connMac === d.mac) { paintConnSheet(); paintConnMini(d.mac); }
    });
  };
  var startConnTimer = function () {
    stopConnTimer();
    if (!backgroundReadsAllowed() || S.connMac !== d.mac) return;
    connT = setInterval(tick, 2000);
  };
  connVisFn = function () {
    if (document.hidden) { stopConnTimer(); }
    else if (S.connMac === d.mac) { tick(); startConnTimer(); }
  };
  document.addEventListener('visibilitychange', connVisFn);
  if (!document.hidden) { startConnTimer(); tick(); }
}
function paintConnSheet() {
  var sh = $('#sheet'), el = $('#cn-body'); if (!el || !S.connMac) return;
  if (sh && sh.classList.contains('is-dragging')) return;
  if (S.devicesStale || S.rulesStale || !devBy(S.connMac)) {
    morph(el, '<div class="note warn">设备暂不可核验，等待刷新</div>'); return;
  }
  var c = S.conn[S.connMac]; if (!c) { morph(el, '<div class="note">正在重新读取连接…</div>'); return; }
  if (c.err) { morph(el, '<div class="note err">' + esc(c.err) + '</div>'); return; }
  var r = c.r || {}, list = r.conns || [];
  var bl = connectionRules(r) || [];
  // 应用时长用完 / 类别封锁 自动生成的封锁(source=app_time|category)不能在这里单独解除
  var blocks = bl.length ? '<div class="dbox" style="margin-bottom:8px" data-mkey="cn-blocks">' + bl.map(function (b) {
    var auto = { app_time: '应用限时', category: '类别封锁' }[b.source];
    var right = auto ? '<span class="badge ' + (b.source === 'category' ? 'b-red' : 'b-warn') + '" title="' + esc(b.source === 'category' ? '在设备卡「按类别封锁」里解除' : '在「应用使用时长」里核对用量或修改限时') + '">' + auto + (b.source === 'category' && b.ref ? ' · ' + esc(catLabel(b.ref)) : '') + (num(b.until) ? ' · 至 ' + pad2(new Date(num(b.until) * 1000).getHours()) + ':' + pad2(new Date(num(b.until) * 1000).getMinutes()) : '') + '</span>'
      : (b.owner === 'update_leash' ? '<span class="badge b-warn">更新暂停</span>' : b.owner === 'leakguard' ? '<span class="badge b-warn">泄漏防护</span>' : '') +
        '<button class="linkish" data-cbdel="' + esc(b.kind + '|' + b.value) + '">解除</button>';
    return '<div class="row2" data-mkey="cb:' + esc(b.kind + '|' + b.value) + '"><span class="k" style="color:var(--text-1)">' + uiSvg('ban') + ' ' + esc(b.label ? b.label + ' · ' : '') + '<span class="mono">' + esc(b.value) + '</span>' + (b.kind === 'domain' ? '<span class="note"> 及子域名</span>' : '') + '</span>' + right + '</div>'; }).join('') + '</div>' : '';
  if (r.readable === false || (r.count_partial && !list.length)) { morph(el, blocks + connNotes(r)); return; }
  var head = blocks + '<div class="cn-sum" data-mkey="cn-sum"><span>共 <b>' + num(r.total) + '</b> 条' + (num(r.total) > list.length ? '（显示前 ' + list.length + '）' : '') + '</span><span>↓↑ <b>' + (r.acct === false ? '—' : bpsTxt(r.bps)) + '</b></span><span>累计 <b>' + (r.acct === false ? '—' : bytes(num(r.down_bytes) + num(r.up_bytes))) + '</b></span></div>' + connNotes(r);
  if (r.acct === false && S.connView !== 'all') { morph(el, head + '<div class="note">缺少字节计数，请切到全部连接。</div>'); return; }
  if (S.connView === 'group') {
    var gs = r.groups || [], mx = Math.max.apply(null, gs.map(function (g) { return num(g.bps) || num(g.bytes) / 1e6; }).concat([1]));
    morph(el, head + (gs.length ? gs.map(function (g, i) { var v = num(g.bps) || num(g.bytes) / 1e6; return '<div class="hbar" data-mkey="cg:' + esc(g.label || i) + '"><span class="n">' + esc(g.label) + '</span><span><i class="b" style="display:block;width:' + Math.max(2, v / mx * 100).toFixed(1) + '%;background:' + HIST_COLORS[i % 8] + ';animation:none"></i></span><span class="v">' + num(g.n) + ' 条 · ' + (num(g.bps) ? bpsTxt(g.bps) : bytes(g.bytes)) + '</span></div>'; }).join('') : '<div class="note">当前没有连接</div>'));
    return;
  }
  if (S.connView === 'active') list = list.filter(function (x) { return num(x.down_bps) + num(x.up_bps) > 0; });
  morph(el, head + (list.length ? list.map(function (item) { return connRow(item, r.acct); }).join('') : '<div class="note">' + (S.connView === 'active' ? '这 2 秒内没有收发数据的连接' : '当前没有连接') + '</div>'));
}
function appLimitRate(mac, app) {
  var it = (S.appLimits || []).find(function (x) { return String(x.mac || '').toLowerCase() === mac && x.app_id === app; });
  return it ? num(it.down_mbps) : 0;
}
// 两个入口只提交新值。旧值和对应版本来自写锁内的快照，不从页面缓存推断或舍入。
function saveAppLimit(mac, app, rate, button, row, name) {
  var opt = {}, acknowledge = row && acknowledgeInputs(row);
  var label = '「' + (name || (row && $('.n', row).textContent) || app) + '」限速';
  function submit(action, params) {
    function reread(r) {
      return loadAppLimits().then(function () {
        if (!r || r.status !== 'pending_sync') return r;
        return Object.assign({}, r, { detail: params.undo_token ? '已撤销' + label + '修改' : label + (rate > 0 ? '已更新' : '已删除') });
      });
    }
    return api.action(action, params).then(reread, function (e) {
      return reread().then(function () { throw e; });
    });
  }
  return devAct(mac, function () {
    var params = { mac: mac, app_id: app };
    if (rate > 0) params.down_mbps = trim0(rate.toFixed(3));
    return submit(rate > 0 ? 'app_limit_set' : 'app_limit_clear', params).then(function (r) {
      if (r.status !== 'partial') {
        if (acknowledge) acknowledge({ complete: true });
        if (r.undo_token) opt.undo = function () {
          return devAct(mac, function () {
            return submit('app_limit_set', { mac: mac, app_id: app, undo_token: r.undo_token });
          }, '已撤销' + label + '修改');
        };
      }
      return r;
    });
  }, (rate > 0 ? '已保存' : '已删除') + label + '配置', button, opt);
}
function appLimitSection(d) {
  var items = S.appLimits.filter(function (x) { return String(x.mac || '').toLowerCase() === d.mac; });
  var editor = '<div data-applim>' + appLimitRows(d, items) + '</div>';
  var count = items.filter(function (item) { return num(item.down_mbps) > 0; }).length;
  return dFold('app-limits-' + d.mac, 'var(--green)', '按应用限速',
    S.appLimitsStale ? '读取失败' : count ? count + ' 条配置' : '未设置', editor, !focusLayout());
}
function appLimitRows(d, items) {
  var map = Object.create(null), rows = [];
  items.forEach(function (x) { map[x.app_id] = x; rows.push({ id: x.app_id, name: x.app_id, lim: num(x.down_mbps), it: x }); });
  d.live.concat(d.apps).slice(0, 8).forEach(function (a) {
    var id = a.id || a.app_id || a.name; if (!id || id.charAt(0) === '_') return;   // _tunnel 等伪应用不能按应用限速
    if (map[id]) { rows.forEach(function (r) { if (r.id === id) r.name = a.name || id; }); return; }
    map[id] = 1; rows.push({ id: id, name: a.name || id, lim: 0 });
  });
  // 另一窗口删除已不在实时列表里的规则，仍须保留本页尚未提交的草稿供核对。
  var draft = parkedDeviceEdits.get(d.mac);
  if (draft && deviceDraftValid(d, draft)) draft.groups.forEach(function (group, key) {
    var id = key.slice(4);
    if (key.indexOf('app:') === 0 && !map[id]) rows.push({ id: id, name: id, lim: 0 });
  });
  var warning = S.appLimitsStale ? '<div class="note warn">应用限速读取失败，已有记录可能过期，请刷新核对。</div>' : '';
  if (!rows.length) return warning || '<div class="note">尚未识别到这台设备在用的应用，请检查 DPI 采集状态。</div>';
  return warning + rows.map(function (r) {
    return '<div class="appq" data-app="' + esc(r.id) + '" data-limit-current="' + r.lim + '"><span class="n">' + esc(r.name) + '</span><span class="box"><input type="number" data-limit-mbps="' + r.lim + '" min="0" step="0.000125" aria-label="' + esc(r.name) + ' 下行上限，MB/s" placeholder="不限" value="' + mbpsToMBs(r.lim) + '"><span class="u">MB/s</span></span>' +
      '<span style="display:flex;gap:10px"><button class="linkish" data-act="applim-save">保存</button>' + (r.lim ? '<button class="linkish danger" data-act="applim-clear">清除</button>' : '') + '</span>' + appLimNote(r.it) + '</div>';
  }).join('');
}
/* 应用限速按目的 IP 生效; 与其他应用共用的 CDN 地址默认跳过(否则会误伤) */
function appLimNote(x) {
  if (!x || !(num(x.down_mbps) > 0) || x.ip_stats_source === 'sim' || typeof x.ips_total !== 'number') return '';
  var t = num(x.ips_total), sk = num(x.ips_shared_skipped), l = num(x.ips_candidates, num(x.ips_limited));
  if (!l && x.ips_unscoped > 0) return '<div class="note warn appq-n">旧缓存缺少设备归属，等待新流量</div>';
  if (!t) return '<div class="note appq-n">暂未观测到可用地址</div>';
  if (!l) return '<div class="note warn appq-n">暂无可用于限速的候选地址' + (sk ? '（跳过 ' + sk + ' 个共享 CDN 地址）' : '') + '</div>';
  return '<div class="note appq-n">' + l + ' 个候选地址 · 下发结果待核验' + (sk ? ' · 跳过 ' + sk + ' 个共享 CDN 地址' : '') + (S.appLimitShared ? ' · 含共享地址' : '') + '</div>';
}
function offlineDeviceText(d) {
  if (d.blocked) return deviceBlockSources(d);
  if (!d.lastSeen || d.lastSeen > Date.now() / 1000) return '上次在线时间未知';
  return (d.lastSeenSource === 'rule' ? '规则记录 ' : '最后出现 ') + ago(d.lastSeen);
}
function deviceTint(d) {
  return d.blocked ? 'blocked' : d.online ? ((d.limitOn || d.hasDelay) ? 'shaped' : (num(d.rx) + num(d.tx) > 524288 ? 'active' : 'online')) : 'offline';
}
/* 聚焦列表只给第二行一个上下文。控制状态用「配置」，不把保存的目标当成规则已核验。
   警告、模拟和封锁在本行常驻。展开设备可读完整状态，连接详情保留完整应用证据。 */
function focusDeviceCaption(d) {
  if (S.devicesStale || S.rulesStale) return '';
  if (d.merge) return '待核对设备';
  if (d.blocked) return '';
  if (!d.online) return d.lastSeen && d.lastSeen <= Date.now() / 1000 && d.lastSeenSource !== 'rule' ? ago(d.lastSeen) : '';
  if (d.vpn) return d.vpn.level === 'certain' ? 'VPN/代理' : '';
  if (d.hasDelay) return '弱网配置';
  if (d.limitOn) return '限速配置';
  if (d.appQos) return '应用分流';
  if (d.sqm) return '低延迟配置';
  if (d.wl) return '白名单';
  if (d.call && d.call.label) return d.call.label;
  var active = fgActive(d);
  if (active) return active.name;
  return d.live.length ? d.live[0].name || '' : '';
}
function deviceRowInfo(d, macId, macEsc, meta, focus) {
  var name = '<span class="nm">' + esc(d.name) + '</span>';
  var counts = meta + '<span id="ct-' + macId + '">' + connCountText(d) + '</span><span id="oh-' + macId + '"></span><span id="mu-' + macId + '"></span>';
  var ip = esc(d.ip || '—');
  if (focus) {
    var caption = focusDeviceCaption(d);
    return '<span class="dev-info focus-info"><span class="focus-primary">' +
      '<span class="dev-name">' + name + '</span>' +
      '<span class="focus-caption"><span class="focus-address">' + ip + '</span>' +
        '<span class="focus-context" data-apps="compact">' + esc(caption) + '</span></span>' +
      '<span class="focus-flags">' + badges(d) + '</span></span>' +
      '<span class="dev-meta extra">' + counts + '</span></span>';
  }
  var apps = appsLine(d);
  return '<span class="dev-info"><span class="dev-name">' + name + badges(d) + '</span>' +
    '<span class="dev-meta mono">' + ip + '<span class="dev-address"> · ' + macEsc + '</span></span>' +
    '<span class="dev-meta' + (d.online ? ' extra' : '') + '">' + counts + '</span>' +
    '<span class="dev-apps" data-apps' + (apps ? '' : ' hidden') + '>' + apps + '</span>' +
    '</span>';
}
// 卡片取设备快照的读数。单向缺测不能被 bps 转成 0 B/s。
function deviceRate(value) {
  return S.connected !== false && Number.isFinite(value) && value >= 0 ? bps(value) : { v: '—', u: '' };
}
function devCard(d) {
  var r = deviceRate(d.rx), t = deviceRate(d.tx), open = !wide() && S.open[d.mac], closing = !open && !wide() && S.closingUntil && S.closingUntil[d.mac] > Date.now();
  var meta = d.online ? esc(d.idShort || d.vendor || '在线') :
    (d.idShort ? esc(d.idShort) + ' · ' : '') + '<span data-offline-seen>' + esc(offlineDeviceText(d)) + '</span>';
  var tintState = deviceTint(d), focus = focusLayout();
  var macEsc = esc(d.mac), macId = esc(String(d.mac || '').replace(/:/g, ''));
  var type = focus && d.ident && num(d.ident.confidence) >= 40 ? ' data-device-kind="' + esc(d.ident.type) + '"' : '';
  var state = S.batch ? ' aria-pressed="' + !!S.picked[d.mac] + '"' :
    wide() ? ' aria-current="' + (S.sel === d.mac) + '"' : ' aria-expanded="' + !!open + '"';
  return '<article class="glass dev' + (open ? ' open' : '') + (wide() && S.sel === d.mac ? ' sel' : '') + (S.picked[d.mac] ? ' picked' : '') + '" data-dev="' + macEsc + '" data-tint="' + tintState + '">' +
    '<button class="dev-h" data-act="toggle-dev"' + state + '><span class="check">' + ico('check') + '</span>' +
      '<span class="av"' + type + '>' + d.icon + '<span class="dot ' + (d.blocked ? 'blocked' : d.online ? 'online' : 'offline') + '"></span></span>' +
      deviceRowInfo(d, macId, macEsc, meta, focus) +
      (S.devicesStale || S.rulesStale ? '<span class="dev-rate"><span class="off">待刷新</span></span>' : d.online ? '<span class="dev-rate num"><span class="d">↓ <b data-rx>' + r.v + '</b> ' + r.u + '</span><span class="u">↑ <b data-tx>' + t.v + '</b> ' + t.u + '</span>' + ico(wide() ? 'right' : 'chev', 'chev') + '</span>'
        : '<span class="dev-rate"><span class="off">' + (d.blocked ? '已阻止' : '离线') + '</span>' + ico(wide() ? 'right' : 'chev', 'chev') + '</span>') +
    '</button>' + ((!focus && mergeRowHtml(d)) || '<div hidden></div>') +
    (wide() ? '' : '<div class="fold"' + (open ? '' : ' inert') + '><div><div class="fold-in">' +
      (open || closing ? devBody(d) : '') + '</div></div></div>') +
  '</article>';
}
/* 「在用」= 此刻按实时速率排出来的应用(后端 conntrack 平滑); 没有实时数据时退回 DPI 的"最近识别" */
function callBadge(d) {
  if (!d.online || !d.call) return '';
  var m = Math.max(0, Math.floor((Date.now() / 1000 - num(d.call.since)) / 60));
  return '<span class="a call">' + uiSvg('phone') + ' ' + esc(d.call.label) + (m ? ' ' + m + ' 分钟' : '') + '</span>';
}
var CAT_T = { video: '视频', social: '社交', social_voip: '通话', game: '游戏', shopping: '购物', music: '音乐', office: '办公', ai: 'AI', reading: '阅读', news: '资讯', travel: '出行', navigation: '地图', life_service: '生活', download: '下载', browser: '浏览', photo: '图片', finance: '金融', education: '教育', cloud: '云服务', system: '系统' };
/* 此刻流量按分类的占比(来自「在用」的实时速率) */
function catShare(d) {
  if (!d.online || !d.live || !d.live.length) return '';
  var m = {}, tot = 0;
  d.live.forEach(function (a) { var c = CAT_T[a.category] || (String(a.category || '').indexOf('system') === 0 ? '系统' : '其他'); m[c] = (m[c] || 0) + num(a.bps); tot += num(a.bps); });
  if (!tot) return '';
  return '此刻：' + Object.keys(m).sort(function (a, b) { return m[b] - m[a]; }).slice(0, 3).map(function (k) { return k + ' ' + Math.round(m[k] / tot * 100) + '%'; }).join(' · ');
}
/* DPI v2: 前台应用推断(fg) + 此刻的流量形态(traffic_type) */
function pct100(v) { v = num(v); return Math.round(v <= 1 ? v * 100 : v); }
function fgActive(d) { var f = d.fg; return d.online && f && !f.stale && f.state === 'active' && f.name ? f : null; }
function ttTag(d) { var t = d.ttype; return d.online && t && t.label && t.type !== 'unknown' && t.type !== 'background' ? '<span class="tt">此刻在：' + esc(t.label) + '</span>' : ''; }
function appsLine(d) {
  if (S.devicesStale || S.rulesStale) return '';
  var cb = callBadge(d), f = fgActive(d);
  if (f) {
    var ev0 = Array.isArray(f.evidence_tags) && f.evidence_tags[0] ? '<span class="fg-mini-tag">' + esc(f.evidence_tags[0]) + '</span>' : '';
    var cp0 = f.companion && f.companion.name && !cb ? '<span class="a call">' + (f.companion.mode === 'call' ? uiSvg('mic') + ' ' : uiSvg('music') + ' ') + esc(f.companion.name) + '</span>' : '';
    var v6Tag = f.dual_stack && f.dual_stack.v6_pct >= 50 ? '<span class="a dim">IPv6 ' + Math.round(f.dual_stack.v6_pct) + '%</span>' : '';
    return '<span class="lb">' + (f.screen_state === 'idle_audio' ? '息屏伴随' : '正在用') + '</span><span class="a fg">' + appNmH(f.app_id, f.name) + ' <small class="num">' + pct100(f.confidence) + '%</small>' + ev0 + '</span>' + cp0 + ttTag(d) + cb + v6Tag +
      d.live.filter(function (a) { var aid = a.id || a.app_id; return aid !== f.app_id && !(f.companion && aid === f.companion.app_id); }).slice(0, 1).map(function (a) { return '<span class="a dim' + (a.system ? ' sys' : '') + '">' + appNmH(a.id, a.name) + '</span>'; }).join('');
  }
  if (d.online && d.fg && !d.fg.stale && d.fg.state !== 'unknown' && d.fg.state !== 'stale' && d.fg.screen_state === 'doze' && !cb && !d.live.length) {
    return '<span class="lb">待机</span><span class="a dim">锁屏休眠保护中（抑制后台同步抢前台）</span>';
  }
  if (cb && !d.live.length) return '<span class="lb">正在</span>' + cb;
  if (d.online && d.live.length) return '<span class="lb">在用</span>' + cb + d.live.slice(0, 3).map(function (a) { return '<span class="a' + (a.system ? ' sys' : '') + '">' + appNmH(a.id, a.name) + ' <small class="num">' + bpsTxt(a.bps) + '</small></span>'; }).join('');
  if (d.apps.length) return '<span class="lb">最近</span>' + d.apps.slice(0, 4).map(function (a) { return '<span class="a dim">' + appNmH(a.id, a.name) + (a.confidence === 'low' ? '?' : '') + '</span>'; }).join('');
  return '';
}
function devSide() {
  var d = devBy(S.sel);
  if (!d) return '<div class="glass empty">点左侧的设备查看和调整规则</div>';
  var macEsc = esc(d.mac);
  var outside = focusLayout() && !visibleDevs().some(function (row) { return row.mac === d.mac; });
  return '<div class="glass swap" data-side="' + macEsc + '"><div class="side-head"><span class="av">' + d.icon + '<span class="dot ' + (d.blocked ? 'blocked' : d.online ? 'online' : 'offline') + '"></span></span>' +
    '<div class="side-identity" style="min-width:0"><div class="t">' + esc(d.name) + '</div>' +
    '<div class="s mono">' + esc(d.ip || '—') + ' · ' + macEsc + '</div>' +
    (outside ? '<div id="outside-filter" role="status">当前设备不在筛选结果中</div>' : '') + '</div></div>' +
    '<div style="padding:10px 14px 12px" class="dev-name">' + (badges(d) || '<span class="badge b-ok">无规则</span>') + '</div>' + ((!focusLayout() && mergeRowHtml(d)) || '<div hidden></div>') + devBody(d) + '</div>';
}
/* 列表顺序冻结: 有卡片展开着 / 刚在列表里点过 / 刚做完操作的几秒内, 已在屏幕上的卡片保持原来的先后,
 * 新出现的排到后面。此前封锁一台设备、改个名字, 下一次轮询它就按「在线 / 封锁 / 名字」重排跳到别处,
 * 手指下面换成了另一张卡。解冻后再按自然顺序重排, 由 renderDevList 做 FLIP 平滑移动。 */
var listFreezeUntil = 0, resortT = 0;
function freezeList(ms) {
  listFreezeUntil = Math.max(listFreezeUntil, Date.now() + (ms || 4000));
  clearTimeout(resortT); resortT = setTimeout(resortIfNeeded, listFreezeUntil - Date.now() + 80);
}
function listFrozen() { return Date.now() < listFreezeUntil || (!wide() && S.devices.some(function (d) { return S.open[d.mac]; })); }
function screenOrder() { return $$('#dev-list > .dev').map(function (e) { return e.getAttribute('data-dev'); }); }
function displayOrder(list) {
  if (!listFrozen()) return list;
  var cur = screenOrder(); if (!cur.length) return list;
  var pos = {}; cur.forEach(function (m, i) { pos[m] = i; });
  var idx = {}; list.forEach(function (d, i) { idx[d.mac] = i; });
  return list.slice().sort(function (a, b) { return (a.mac in pos ? pos[a.mac] : 1e6 + idx[a.mac]) - (b.mac in pos ? pos[b.mac] : 1e6 + idx[b.mac]); });
}
/* 解冻后屏幕上的顺序和自然顺序不一样 → 重排一次(FLIP 动画) */
function resortIfNeeded() {
  if (S.page !== 'devices' || listFrozen() || !$('#dev-list')) return;
  var want = visibleDevs().map(function (d) { return d.mac; }).join('|');
  if (want !== screenOrder().join('|')) renderDevList(false);
}
function devHotspotFlows() {
  if (S.devicesStale || S.rulesStale || !S.devLoaded) return '—';
  var onCnt = S.devices.filter(function (d) { return d.online; }).length;
  if (S.hotspot.active === false && !simOn()) return S.live && S.live.hotspot_state_available === false ? '—' : 0;
  if (onCnt <= 0) return 0;
  if (S.connCountsUnavailable) return '—';
  if (!S.connCountsSampleAt) return liveFlowCount('hotspot');
  if (!freshNetworkSample(S.connCountsSampleAt)) return '—';
  // 与卡片使用同一响应。总数可能包含尚未归属到设备的连接，仅在旧版缺总数时按设备合计。
  var total = S.connCountsTotal;
  if (total != null) return Number.isSafeInteger(total) && total >= 0 ? total : '—';
  var sumN = 0;
  Object.keys(S.connCounts || {}).forEach(function (m) {
    var d = devBy(m);
    if (d && d.online) sumN += Math.max(0, Math.round(num(S.connCounts[m] && S.connCounts[m].n, 0)));
  });
  return sumN;
}
function devStandbyHostBtnHtml(asCardRow) {
  if (asCardRow) {
    return '<button type="button" class="glass row press" data-dev-host-jump="live" data-mkey="dev-host-standby" style="width:100%;text-align:left;padding:10px 14px;margin-bottom:2px;display:flex;align-items:center;gap:10px">' +
      gi('green', 'screen') +
      '<span class="tx"><div class="t" style="font-size:13px;font-weight:650">本机守护运行中 · 查看手机应用实时联网与后台耗电</div>' +
      '<div class="s">当前热点 0 台在线（热点连接 0 条） · 点击直达本机管控中心</div></span>' +
      ico('right', 'chev') + '</button>';
  }
  return '<div style="margin-top:12px;display:flex;justify-content:center">' +
    '<button type="button" class="btn sec press" data-dev-host-jump="live" style="border-radius:999px;padding:7px 14px;font-size:12.5px;display:inline-flex;align-items:center;gap:6px">' +
      '<span class="breathe" style="width:6px;height:6px;flex-shrink:0"></span>' +
      '<span>本机守护运行中 · 查看手机应用实时联网与后台耗电</span>' +
      ico('right', 'chev') +
    '</button></div>';
}
function deviceHotspotPending() {
  if (S.hotspot.active === true) return false;
  return !simOn() && (typeof hotspotStatusUnknown === 'function' ? hotspotStatusUnknown() :
    S.hotspot.active === false && S.live && S.live.hotspot_state_available === false);
}
function devListHtml() {
  if ((S.devicesStale || S.rulesStale) && (!S.devLoaded || !S.devices.length)) {
    return '<div class="glass empty">设备或规则暂不可读，等待刷新。<button class="linkish" data-act="refresh">重新读取</button></div>';
  }
  if (!S.devLoaded) return '<div class="skel"></div><div class="skel"></div><div class="skel"></div>';
  var all = displayOrder(visibleDevs());
  // Only seed a split preview once it has a real, visible first row.
  if (window.__HNC_MOCK_PREVIEW__ && wide() && all.length && !S.sel) S.sel = all[0].mac;
  var onCnt = S.devices.filter(function (d) { return d.online; }).length;
  var pending = deviceHotspotPending(), noOnline = !pending && ((S.hotspot.active === false && !simOn()) || onCnt === 0);
  if (all.length) return (noOnline && !S.q ? devStandbyHostBtnHtml(true) : '') + all.map(devCard).join('');
  if (focusLayout()) {
    if (S.q.trim()) return focusRosterEmpty('没有匹配的设备', '清除搜索', 'cancel-search');
    if (S.devices.length && (S.filter !== 'all' || (S.qpill && S.qpill !== 'all'))) {
      return focusRosterEmpty('没有符合筛选条件的设备', '显示全部设备', 'show-all');
    }
  }
  if (pending && !S.q) return '<div class="glass empty">热点状态待确认。<button class="linkish" data-act="refresh">重新读取</button></div>';
  var msg = S.q ? '没有匹配的设备，换个关键词试试' : S.hotspot.active === false && !simOn() ? '热点未开启 · 在线设备会显示在这里' : S.filter === 'offline_rules' ? '没有留着规则的离线设备' : '暂无设备 · 连接热点后会出现在这里';
  return '<div class="glass empty">' + msg + (noOnline && !S.q ? devStandbyHostBtnHtml(false) : '') + '</div>';
}
function freshText() {
  if (!S.connected) return { t: S.bootErr ? '未连接后端' : '正在连接 HNC 后端…', c: S.bootErr ? 'err' : '' };
  if (S.devicesStale || S.rulesStale) {
    var source = S.devicesStale && S.rulesStale ? '设备和规则' : S.devicesStale ? '设备' : '规则';
    return { t: source + '暂不可读 · ' + (S.devLoaded && S.devices.length ? '显示缓存，正在重试' : '正在重试'), c: 'stale' };
  }
  var age = Math.round((Date.now() - S.lastOk) / 1000);
  var mode = { realtime: '实时模式', balanced: '均衡模式', powersave: '省电模式' }[S.refreshMode];
  if (age > Math.max(8, typeof pollDelay === 'function' ? pollDelay() / 1000 + 3 : 8)) return { t: '数据可能已过期 · ' + age + ' 秒前 · 正在重试', c: 'stale' };
  return { t: (age <= 1 ? '刚刚' : age + ' 秒前') + '更新 · ' + mode, c: '' };
}
function paintFresh() {
  if (S.limitChecks && S.limitChecks.size) refreshLimitChecks(false);
  if (S.connCountsSampleAt && !freshNetworkSample(S.connCountsSampleAt)) {
    S.connCountsUnavailable = true;
    S.connCountsSampleAt = 0;
    S.connCountsTotal = null;
    S.connCounts = {};
    S.connCountsDirty = true;
  }
  if (S.connCountsDirty) paintConnCounts();
  var el = $('#fresh'); if (!el) return;
  var f = freshText(), cls = 'fresh ' + f.c;
  setReading(el, f.t);
  if (el.className !== cls) el.className = cls;
}
function bridgeBanner() {
  if (S.connected) return '';
  if (!S.bootErr) return '<div class="banner info" id="bridge-card"><span class="bi"><b>…</b></span><div><div class="bt">正在连接 HNC 后端</div><div class="bm">' + (KSU ? '通过 KernelSU 桥接调用本机 hnc_httpd' : '正在请求本机服务') + '</div></div></div>';
  return '<div class="banner err" id="bridge-card"><span class="bi"><b>!</b></span><div style="min-width:0"><div class="bt">连不上 HNC 后端</div><div class="bm">' + esc(S.bootErr) + '</div>' +
    '<div class="btns"><button class="btn sec press" data-act="bridge-retry">重试连接</button>' + (KSU ? '<button class="btn sec press" data-act="bridge-start">重新拉起服务</button>' : '') + '</div></div></div>';
}
/* 模拟环境开着时的细横幅(数据里混有虚构设备) */
function simOn() { return S.cfg.sim_enabled === true || S.devices.some(function (d) { return d.sim; }); }
function simBannerHtml() {
  if (!simOn()) return '';
  return '<div class="banner info thin" id="sim-banner"><span class="bi"><b>模</b></span><div style="min-width:0"><div class="bt">模拟环境已开启 · 数据含模拟设备</div></div><button class="btn sec press" data-act="sim-off">关闭模拟</button></div>';
}
function paintSimBanner() { var el = $('#sim-bn'); if (el) { var h = simBannerHtml(); if (el._h !== h) { el._h = h; el.innerHTML = h; } } }
function pruneSimPicked(simOnly) {
  if (!S.picked) return;
  if (simOnly) {
    S.devices.forEach(function (d) { if (d.sim) delete S.picked[d.mac]; });
  } else {
    Object.keys(S.picked).forEach(function (m) { var d = devBy(m); if (!d) delete S.picked[m]; });
  }
  var pn = $('#picked-n');
  if (pn) pn.textContent = Object.keys(S.picked).length;
}
function simSet(on) {
  if (!on) pruneSimPicked(true);
  if (typeof clearSignalClientHistory === 'function') clearSignalClientHistory();
  return api.action('sim_set', { enabled: String(on) }).then(function (r) {
    if (typeof clearSignalClientHistory === 'function') clearSignalClientHistory();
    S.cfg.sim_enabled = on; toast(r && r.detail ? String(r.detail).slice(0, 60) : on ? '模拟环境已开启' : '模拟环境已关闭');
    return Promise.all([loadSim(), globalRefresh()]);
  }).then(function () {
    if (!on) pruneSimPicked(false);
    paintSimBanner();
    if (S.page === 'devices' && S.batch) renderDevices(false);
    if (S.page === 'settings') renderSettings(false);
  });
}
function activeLimiterBarHtml() {
  if (!S.connected || S.ratesStale || S.hotspot.active === false) return '';
  var l = S.live || {};
  var r = String(l.active_limiter_reason || (l.arbiter && l.arbiter.active ? (l.arbiter.active_limiter_reason || l.arbiter.active_reason || '') : '') || '').trim();
  if (!r) return '';
  var msg = r.replace(/^自动控速生效中[：:]?/, '');
  return '<div id="hero-limiter-bar">' +
    '<span class="v6-dot warn" style="flex-shrink:0"></span>' +
    '<span style="min-width:0;flex:1;font-weight:550">' + esc(msg) + '</span>' +
  '</div>';
}
function paintLimiterBar() {
  var slot = $('#hero-limiter-slot');
  if (!slot) return;
  var html = activeLimiterBarHtml();
  if (slot._lastHtml !== html) {
    slot._lastHtml = html;
    slot.innerHTML = html;
  }
}
function renderOffloadBanner() {
  var el = $('#offload-banner'); if (!el) return;
  var status = offloadPresentation();
  el.hidden = !(status.warning && hasActiveControlPolicy() && SS.get('hnc.hw-dismiss') !== status.key);
  if (!el.hidden) {
    $('.bt', el).textContent = status.label;
    $('.bm', el).textContent = status.hint || '请核对实际限速状态';
  }
}
function deviceToolRows() {
  return {
    tpl: '<button type="button" class="row folded-tool" data-act="tpl">' + gi('blue', 'copy') + '<span class="tx"><span class="t">规则模板</span></span>' + ico('right') + '</button>',
    health: '<button type="button" class="row folded-tool" data-act="quick-health">' + gi('green', 'check') + '<span class="tx"><span class="t">省电体检</span></span>' + ico('right') + '</button>',
    whitelist: '<div class="row">' + gi('green', 'home') + '<span class="tx"><div class="t">白名单模式</div><div class="s">仅允许白名单内的设备联网（在设备卡里把设备加入白名单）</div></span>' + (S.cfgError || typeof S.cfg.whitelist_mode !== 'boolean' ? '<button class="linkish" data-act="cfg-retry">状态未确认 · 重读</button>' : toggle(S.cfg.whitelist_mode === true, 'data-act="wl-mode" aria-label="白名单模式"')) + '</div>',
    hotspot: '<button type="button" class="row" data-tool="hotspot">' + gi('blue', 'wifi') + '<span class="tx"><span class="t">USB 共享与热点性能</span></span>' + ico('right') + '</button>',
    refresh: '<button class="row" data-act="refresh">' + gi('blue', 'refresh') + '<span class="tx"><div class="t">刷新设备列表</div><div class="s">重新扫描热点连接设备</div></span><span class="hint-a">刷新</span></button>',
    rules: '<button class="row" data-act="clear-all">' + gi('orange', 'trash') + '<span class="tx"><div class="t">暂时撤销运行中的规则</div><div class="s">保留配置，10 分钟后可自动恢复</div></span><span class="hint-a warn">撤销</span></button>',
    offline: '<button class="row" data-act="clean-offline">' + gi('orange', 'trash') + '<span class="tx"><div class="t">清理离线设备</div><div class="s">只处理当前筛选的非模拟离线设备，默认仅本页隐藏</div></span><span class="hint-a warn">清理</span></button>',
    release: '<button class="row" data-act="release">' + gi('red', 'power') + '<span class="tx"><div class="t">释放并重启资源</div><div class="s">停止服务，清理规则成功后才重启</div></span><span class="hint-a danger">重启</span></button>'
  };
}
function standardDeviceControls(on) {
  var fl = FILTERS.filter(function (f) { return f[0] === S.filter; })[0] || FILTERS[0];
  var tools = deviceToolRows();
  return '<section class="device-console glass" data-optic="off" aria-label="设备列表与筛选"><div class="device-heading"><h2>设备列表</h2>' +
      '<div class="device-actions"><button type="button" class="press' + (S.batch ? ' on' : '') + '" data-act="batch">' + (S.batch ? '退出' : '批量') + '</button>' +
      '<button type="button" class="press direct-tool" data-act="tpl">模板</button>' +
      '<button type="button" class="press direct-tool" data-act="quick-health" aria-label="省电体检">体检</button>' +
      '<button type="button" class="press" data-act="fold" data-key="gops" aria-label="全局操作" aria-controls="gops" aria-expanded="' + !!S.open.gops + '">操作' + ico('chev') + '</button></div></div>' +
    '<div class="device-query"><label class="search">' + ico('search') + '<input id="q" type="search" aria-label="搜索设备、IP、MAC" placeholder="名称 / IP / MAC" value="' + esc(S.q) + '" autocomplete="off"></label>' +
      '<div class="dd"><button class="dd-btn press" data-act="dd" aria-controls="device-filter" aria-expanded="false" aria-label="设备过滤：' + esc(fl[2]) + '"><span>' + fl[1] + '</span>' + ico('chev') + '</button><div id="device-filter" class="dd-menu">' +
      FILTERS.map(function (f) { return '<button data-filter="' + f[0] + '" class="' + (f[0] === S.filter ? 'on' : '') + '">' + f[1] + ico('check') + '</button>'; }).join('') + '</div></div></div>' +
    '<div class="quick-pills" data-optic="track" id="qpill-bar" role="group" aria-label="筛选设备"></div>' +
    '<div class="device-tally" aria-live="polite"><span id="list-on">' + on + '</span> 在线 · <span id="list-count">' + devListCount() + '</span></div></section>' +
    '<div class="glass gops' + (S.open.gops ? ' open' : '') + '" id="gops">' +
      '<div class="fold"><div><div class="fold-in rows">' +
      tools.tpl + tools.health + tools.whitelist + tools.hotspot + tools.refresh + tools.rules + tools.offline + tools.release +
      '</div></div></div></div>';
}
// 跨分屏、切换右栏、暂时被搜索隐藏时，原来的控件会离开 DOM。
// 仅暂存已编辑的数字框和手选的配额动作。权限、按钮、提示和未编辑值始终用新表单。
var parkedDeviceEdits = new Map();
function deviceEditorKey(d) {
  // The live editor belongs to this MAC. A busy response can refresh
  // devices without an IP and must preserve the unsent fields for retry.
  // A parked editor additionally needs an exact address match on return.
  return JSON.stringify(['editor', d.mac, !!d.sim, !!S.cfg.sim_enabled, d.mergedInto || '', d.mergedFrom || '']);
}
function deviceDraftValid(d, edit) {
  return d && edit.origin === deviceEditorKey(d) && edit.address === (d.ip || '') && edit.gen === api.writeGen &&
    !api.writeInFlight && !S.busy[d.mac] && S.connected !== false && !S.logoutNotice &&
    !S.devicesStale && !S.rulesStale;
}
function deviceDraftGroups(body, readEdits) {
  var groups = new Map();
  $$('.bw-ctrl, [data-foldkey^="dly-"], [data-foldkey^="q-"], [data-applim] .appq', body).forEach(function (section) {
    var app = section.getAttribute('data-app');
    if (app && S.appLimitsStale) return;
    var key = app ? 'app:' + app : section.getAttribute('data-foldkey') || 'bandwidth';
    var inputs = $$('input[type=number]', section);
    var quota = $('[data-q-saved]', section), saved = quota && quota.getAttribute('data-q-saved');
    var action = quota && $('[data-seg="q-act"] button.on', section);
    var choice = action && action.getAttribute('data-v');
    if (choice === (saved === 'block' ? 'block' : 'throttle')) choice = null;
    var fields = inputs.filter(function (input) {
      return !input.disabled && (!readEdits || (input.getAttribute('data-dirty') === '1' &&
        input.getAttribute('data-dirty-base') === input.defaultValue && input.value !== input.defaultValue));
    });
    if (readEdits && !fields.length && !choice) return;
    // 下行和上行会一起提交。即便只编辑了下行，若上行的规则已更新也不能沿用旧草稿。
    var baseline = JSON.stringify([saved, quota && quota.getAttribute('data-q-revision'), inputs.map(function (input) {
      return [input.getAttribute('data-f'), input.defaultValue, input.disabled];
    })]);
    groups.set(key, { baseline: baseline, fields: fields, choice: choice });
  });
  return groups;
}
function retainDeviceDrafts(root) {
  var changing = root.id === 'p-devices' && root.firstElementChild && !!$('#dev-side', root) !== wide();
  var preferred = '';
  $$('.dev-body', root).forEach(function (body) {
    var owner = body.closest('[data-dev], [data-side]');
    if (!owner) return;
    var mac = owner.getAttribute('data-side') || owner.getAttribute('data-dev');
    if (!owner.hasAttribute('data-side') && !S.open[mac]) return;
    var edit = { origin: body.getAttribute('data-mkey'), address: body.getAttribute('data-editor-address'),
      gen: api.writeGen, source: body };
    if (!deviceDraftValid(devBy(mac), edit)) return;
    edit.groups = deviceDraftGroups(body, true);
    if (!edit.groups.size) return;
    parkedDeviceEdits.set(mac, edit);
    if (!preferred || body.contains(document.activeElement)) preferred = mac;
  });
  if (changing && preferred && wide()) S.sel = preferred;
  parkedDeviceEdits.forEach(function (edit, mac) {
    if (!deviceDraftValid(devBy(mac), edit)) parkedDeviceEdits.delete(mac);
    else if (changing && !wide()) S.open[mac] = true;
  });
}
function restoreDeviceDrafts(root) {
  parkedDeviceEdits.forEach(function (edit, mac) {
    if (!deviceDraftValid(devBy(mac), edit)) { parkedDeviceEdits.delete(mac); return; }
    var selector = wide() ? '[data-side="' : '[data-dev="';
    var body = $(selector + cssEscMac(mac) + '"] .dev-body', root);
    if (body) parkedDeviceEdits.delete(mac);
    if (body === edit.source) return;
    if (!body) {
      // 不保留已移除的整张卡片（以及其中的其他设备信息）。
      edit.source = null;
      edit.groups.forEach(function (group) {
        group.fields.forEach(function (input) { if (!input.isConnected) input.remove(); });
      });
      return;
    }
    if (body.getAttribute('data-mkey') !== edit.origin) return;
    var current = deviceDraftGroups(body, false);
    edit.groups.forEach(function (old, key) {
      var fresh = current.get(key);
      if (!fresh || (fresh.baseline !== old.baseline && key.indexOf('app:') !== 0)) return;
      old.fields.forEach(function (input) {
        if (input.isConnected || input.getAttribute('data-dirty') !== '1') return;
        var target = fresh.fields.find(function (item) { return item.getAttribute('data-f') === input.getAttribute('data-f'); });
        if (!target || target.hasAttribute('data-dirty')) return;
        morphAttrs(input, target);
        target.replaceWith(input);
      });
      if (old.choice) $$('[data-seg="q-act"] button', body).forEach(function (button) {
        button.classList.toggle('on', button.getAttribute('data-v') === old.choice);
      });
    });
  });
}
function renderDevices(anim1) {
  retainDeviceDrafts($('#p-devices'));
  // 与局部刷新共用 paintHero，首次显示也不把缺测当作零。
  var focus = focusLayout();
  var h = '<div class="wrap' + (wide() ? ' dev-split' : '') + '"><div class="wrap" style="margin:0;max-width:none">' + bridgeBanner() + '<div id="sim-bn" style="display:contents">' + simBannerHtml() + '</div>' +
    '<div class="banner warn" id="offload-banner" hidden><span class="bi"><b>!</b></span><div style="min-width:0"><div class="bt">检测到硬件 offload 正在转发流量</div><div class="bm">系统的 BPF tether offload 可能绕过 tc，导致限速偏松。若限速失灵，可在系统设置里关闭热点硬件加速，或重开一次热点。</div></div><button class="bx" data-act="offload-dismiss" aria-label="忽略">×</button></div>' +
    '<section class="' + (liquidLayout() === 'focus' ? 'focus-monitor' : 'net-overview glass') + '" aria-label="热点概览">' +
    '<div class="net-head"><span class="net-online"><i id="h-dot" class="breathe off"></i><span id="h-state">待确认</span> <b id="h-on">—</b><span>/ <span id="h-total">—</span> 台 · <span id="list-hs-flows">—</span> 连接</span></span>' +
    '<span class="fresh" id="fresh"></span></div>' +
    '<div class="net-rates">' + ['dn', 'up'].map(function (key) {
      return '<div><span class="net-label"><svg width="17" height="17" viewBox="0 0 20 20" aria-hidden="true"><path d="M10 3v14M4 11l6 6 6-6" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>' + (key === 'dn' ? '下行' : '上行') + '</span>' +
        '<div class="net-readout"><b class="num" id="h-' + key + '">—</b> <small>MB/s</small></div></div>';
    }).join('') + '</div>' +
    '<svg class="net-chart" id="spark" role="img" aria-label="近期上下行速率曲线"' + (motionTheme() === 'liquid' ? ' tabindex="0" aria-describedby="hero-spark-hud" aria-keyshortcuts="ArrowLeft ArrowRight Home End"' : '') + '></svg>' +
    '<div id="hero-spark-hud"></div>' +
    '<div class="net-feedback"><div id="hero-limiter-slot">' + activeLimiterBarHtml() + '</div>' +
    // HTTP 预热期间沿用护航条的实际高度，避免脚本到达时把下方的触控目标推走。
    '<div id="v6-dev-strip-mount">' + (typeof v6DevicesStripHtml === 'function' ? v6DevicesStripHtml() :
      '<div class="v6-dev-banner" data-mkey="v6-dev-banner"><button type="button" class="v6-dev-banner-l press" data-act="open-vector">' +
      '<span class="txt">查看智能护航状态</span>' + ico('right') + '</button></div>') + '</div></div></section>' +
    // Keep #dev-list in a stable keyed parent. A layout change must not
    // replace the device editors or lose their pending values.
    '<div class="roster-frame"><div id="roster" class="' + (focus ? 'focus-surface focus-roster' : 'standard-roster') + '">' +
    (focus ? focusDeviceControls('—') : standardDeviceControls('—')) +
    (S.batch ? '<div class="glass batchbar swap"><div class="top"><span>已选 <b class="num" id="picked-n">' + Object.keys(S.picked).length + '</b> 台' + (focus ? '<small id="picked-hidden"></small>' : '') + '</span>' +
      '<button class="hint-a" data-act="b-all">全选</button><button class="hint-a" data-act="b-none">清空</button>' +
      (fusionLayout() ? '' : '<button class="hint-a" data-act="batch">退出</button>') + '</div>' +
      '<div class="btns"><button class="btn sec press" data-act="b-tpl">应用模板</button><button class="btn sec press" data-act="b-clear">清除限速</button><button class="btn sec press" data-act="b-cdelay">清除延迟</button><button class="btn dan press" data-act="b-block">加黑</button><button class="btn ok press" data-act="b-unblock">解黑</button></div></div>' : '') +
    '<div class="dev-list' + (S.batch ? ' batch' : '') + '" id="dev-list">' + devListHtml() + '</div></div></div></div>' +
    (wide() ? '<div class="dev-side" id="dev-side">' + devSide() + '</div>' : '') + '</div>';
  var p = $('#p-devices');
  // 已有内容时就地更新(批量模式切换 / 过滤 / 重连): 不丢滚动位置和展开状态, 不重放入场动画
  stopDeviceRates(p);
  stopDeviceMoves();
  if (!anim1 && p.firstElementChild) morph(p, h); else p.innerHTML = h;
  restoreDeviceDrafts(p);
  watchDeviceRows(); syncDirtyBwControls(p);
  if (plotSizeObserver) {
    plotSizeObserver.disconnect();
    if (motionTheme() === 'liquid') plotSizeObserver.observe($('#spark',p));
  }
  placeSegs(p); paintHero(false); drawSpark(); paintFresh(); renderOffloadBanner(); paintOnlineHours();
  S.renderedDeviceShape = shapeOf(true);
  if (anim1) stagger($('.wrap .wrap', p));
}
// 重新渲染与用户输入使用同一套换算和高亮规则，避免轮询时把仅上行重新标作不限速。
function syncDirtyBwControls(root) {
  if (!root) return;
  var boxes = root.matches && root.matches('[data-dev], [data-side]') ? [root] : $$('[data-dev], [data-side]', root);
  boxes.forEach(function (box) {
    $$('[data-applim] [data-limit-current]', box).forEach(function (row) {
      var input = $('input', row), latest = Number(row.dataset.limitCurrent);
      if (!input.hasAttribute('data-dirty')) {
        if (input.value !== input.defaultValue) input.value = input.defaultValue;
      } else if (Number(input.dataset.limitMbps) !== latest && !$('[data-act=applim-reload]', row)) {
        var message = latest ? '已改为 ' + latest + ' Mbps' : '已删除';
        row.insertAdjacentHTML('beforeend', '<div class="note warn appq-n" role="status">限速' + message + '，草稿未提交。<button class="linkish" data-act="applim-reload">使用最新配置</button></div>');
      }
    });
    if ($('[data-f="delay"][data-dirty], [data-f="jitter"][data-dirty], [data-f="loss"][data-dirty]', box)) {
      var cur = delayPreset(readNum(box, 'delay'), readNum(box, 'jitter'), readNum(box, 'loss'));
      $$('[data-seg="delay-pre"] button', box).forEach(function (b) { b.classList.toggle('on', Number(b.getAttribute('data-v')) === cur); });
    }
    var dnInp = $('[data-f="down"]', box), upInp = $('[data-f="up"]', box);
    if (!dnInp || !upInp || ![dnInp, upInp].some(function (i) { return i.hasAttribute('data-dirty') || i === document.activeElement; })) return;
    [dnInp, upInp].forEach(function (inp) {
      if (inp.disabled) return;
      var f = inp.getAttribute('data-f'), v = fieldNumber(inp);
      var card = inp.closest('.bw-card'), clr = $('[data-bw-clr="' + f + '"]', box), eq = $('[data-bw-eq="' + f + '"]', box);
      if (card) card.classList.toggle('has-val', v > 0);
      if (clr) clr.hidden = !inp.value;
      if (eq) eq.textContent = bwEq(v);
    });
    var down = fieldNumber(dnInp), up = fieldNumber(upInp);
    $$('[data-lcc-preset]', box).forEach(function (b) {
      b.classList.toggle('on', samePreset(Number(b.getAttribute('data-lcc-preset')), down, up, !upInp.disabled));
    });
    var ap = $('[data-act="apply-limit"]', box);
    if (ap) ap.textContent = down === 0 && up === 0 ? '应用（恢复不限速）' : '应用限速';
  });
}
function clearDevDirty(mac, subset) {
  if (mac) parkedDeviceEdits.delete(mac); else parkedDeviceEdits.clear();
  var sel = mac ? cssEscMac(mac) : '';
  var els = sel ? $$('.dev[data-dev="' + sel + '"], [data-side="' + sel + '"]') : [];
  if (els.length) {
    els.forEach(function (cardEl) {
      if (subset) $$(subset, cardEl).forEach(function (scope) { clearDirtyInputs(scope); });
      else clearDirtyInputs(cardEl);
    });
  } else if (!mac) {
    var root = $('#p-devices') || document;
    if (typeof clearDirtyInputs === 'function') clearDirtyInputs(root);
    else $$('[data-dirty]', root).forEach(function (inp) { inp.removeAttribute('data-dirty'); });
  }
}
function resetCleanDevInputs(mac) {
  var sel = mac ? cssEscMac(mac) : '';
  var els = sel ? $$('.dev[data-dev="' + sel + '"], [data-side="' + sel + '"]') : $$('#p-devices [data-dev], #p-devices [data-side]');
  els.forEach(function (cardEl) {
    $$('input[data-f]', cardEl).forEach(function (inp) {
      if (inp.getAttribute('data-dirty') === '1' || inp === document.activeElement) return;
      var attrV = inp.getAttribute('value') || '';
      if (inp.value !== attrV) inp.value = attrV;
    });
  });
}
/* 列表刷新: 就地 morph(卡片按 data-dev 复用) + FLIP —— 位置变了的卡片从旧位置平滑移过去, 新卡片淡入 */
function devListCount() {
  var count = visibleDevs().length;
  return (count < S.devices.length ? '显示 ' + count + ' / ' : '') + '共 ' + S.devices.length;
}
function stopDeviceMoves(rows) {
  (rows || $$('#dev-list > .dev')).forEach(function (c) {
    if (c._moveRow) { c._moveRow.cancel(); c._moveRow = null; }
  });
}
function renderDevList(animate, options) {
  if (S.fgMac) refreshFgReason();
  var list = $('#dev-list'); if (!list) return;
  var count = $('#list-count'); if (count) count.textContent = devListCount();
  var before = {}, flip = !animate && !(options && options.entering) && !lowFx() && fxOn('list') &&
    !(S.scrollBusyUntil > performance.now()) && list.firstElementChild;
  var previous = $$('#dev-list > .dev');
  if (flip) previous.forEach(function (c) { before[c.getAttribute('data-dev')] = c.getBoundingClientRect().top; });
  stopDeviceMoves(previous);
  // 卡片元素复用 → 正在输入的框、焦点、光标位置天然保留(此前整表 innerHTML 要先快照再还原)
  var sd = wide() && $('#dev-side');
  retainDeviceDrafts(sd || list);
  stopDeviceRates(list);
  morph(list, devListHtml());
  if (sd) morph(sd, devSide());
  restoreDeviceDrafts(sd || list);
  watchDeviceRows(); syncDirtyBwControls(list); placeSegs(list); paintOnlineHours(); paintSimBanner();
  var pending = S.devicesStale || S.rulesStale || !S.devLoaded || deviceHotspotPending();
  var lo = $('#list-on'); if (lo) lo.textContent = pending ? '—' : (S.hotspot.active === false && !simOn()) ? 0 : S.devices.filter(function (d) { return d.online; }).length;
  var lf = $('#list-hs-flows'); if (lf) lf.textContent = pending ? '—' : devHotspotFlows();
  if (sd) { syncDirtyBwControls(sd); placeSegs(sd); }
  S.renderedDeviceShape = shapeOf(true);
  if (animate) { stagger(list); return; }
  if (flip) {
    var rows = $$('#dev-list > .dev'), changed = rows.length !== previous.length ||
      rows.some(function (c) { return before[c.getAttribute('data-dev')] == null; });
    var positions = rows.map(function (c) { return c.getBoundingClientRect(); });
    rows.forEach(function (c, i) {
      var y0 = before[c.getAttribute('data-dev')], r = positions[i];
      if (r.bottom < 0 || r.top > innerHeight) return;
      if (c._entrance && c._entrance.playState === 'running') return;
      var dy = y0 == null ? 6 : y0 - r.top;
      if (Math.abs(dy) < 2) return;
      // 筛选后原位置可能已在收起的面板外。只在行内接续，保留整块底材和边缘。
      if (changed || Math.abs(dy) > Math.min(148, r.height * 1.3)) {
        c._moveRow = anim($('.dev-h', c), [
          { translate: '0 ' + clamp(dy, -6, 6) + 'px', opacity: .38 }, { translate: '0 0', opacity: 1 }
        ], { duration: 240, easing: EASE.soft });
      } else {
        c._moveRow = anim(c, [{ translate: '0 ' + dy.toFixed(1) + 'px' }, { translate: '0 0' }], { duration: 320, easing: EASE.soft });
      }
    });
  }
}
function paintHero(tw) {
  var isSim = simOn(), heroOff = S.hotspot.active === false && !isSim;
  var devOn = S.devices.filter(function (d) { return d.online; }).length;
  var l = S.live || {}, unconfirmed = S.hotspot.active !== true && deviceHotspotPending();
  var unknown = unconfirmed || !S.connected || S.ratesStale || S.devicesStale || l.devices_available === false;
  // Keep both columns on the same type scale. Reserve the longer endpoint
  // while tweening down through a power of ten. No per-frame text metrics.
  var places = 2;
  var speed = function (sel, value) {
    var el = $(sel);
    if (!el) return;
    var known = !unknown && Number.isFinite(value) && value >= 0;
    var animate = tw && known && el.textContent !== '—';
    if (!animate && el._twRaf) { cancelAnimationFrame(el._twRaf); el._twRaf = 0; }
    if (!known) { setReading(el, '—'); return; }
    var rate = liveRateMBs(value);
    places = Math.max(places, rate.toFixed(2).length - 3, animate && el.textContent ? el.textContent.length - 3 : 0);
    if (animate) tween(el, rate, 2);
    else setReading(el, rate.toFixed(2));
  };
  speed('#h-dn', l.rx_bps); speed('#h-up', l.tx_bps);
  var pair = $('#p-devices .net-rates');
  if (pair && pair._places !== places) {
    pair._places = places;
    // Inter's tabular figures, two decimals and a decimal point.
    if (places > 2) pair.style.setProperty('--rate-em', (.64 * (places + 2) + .25).toFixed(2));
    else pair.style.removeProperty('--rate-em');
  }
  var pending = unknown || S.rulesStale || !S.devLoaded;
  if ($('#h-on')) {
    setReading($('#h-on'), pending ? '—' : heroOff ? 0 : Math.max(devOn, S.hotspot.active === false ? 0 : num(l.online, 0)));
    setReading($('#h-total'), pending ? '—' : Math.max(S.devices.length, num(l.total, S.devices.length)));
  }
  setReading($('#list-on'), pending ? '—' : heroOff ? 0 : devOn);
  var lf = $('#list-hs-flows'); if (lf) setReading(lf, pending ? '—' : devHotspotFlows());
  var dot = $('#h-dot'); if (dot) {
    dot.classList.toggle('off', heroOff || pending);
    setReading($('#h-state'), unconfirmed ? '待确认' : pending ? '待刷新' : S.hotspot.active === false ? (isSim ? '模拟在线' : '热点关') : '在线');
  }
  paintLimiterBar();
}
// The wide detail column and the chart can settle at different times.
// Respond to the actual drawing area, including a previously hidden pane,
// without waiting for a network sample or redrawing on every scroll.
var plotSizeObserver = typeof ResizeObserver === 'function' && new ResizeObserver(function (entries) {
  var el = entries[0] && entries[0].target;
  if (!el || !el.isConnected || !el.firstElementChild || motionTheme() !== 'liquid') return;
  var box = el.viewBox.baseVal, w = el.clientWidth, h = el.clientHeight;
  if (w >= 60 && h >= 32 && (box.width !== w || box.height !== h)) drawSpark();
});
// 上行缺样时只画仍连续的部分，空窗不可当作零速率。不同刷新间隔下只标样本数。
function drawSpark() {
  var el = $('#spark'), hud = $('#hero-spark-hud');
  if (!el || !hud) return;
  var rx = S.spark, tx = S.sparkTx || [];
  if (!S.connected || S.ratesStale || S.devicesStale || (S.live && S.live.devices_available === false) || rx.length < 2) {
    el.textContent = '';
    el.setAttribute('data-unavailable','');
    el.removeAttribute('data-scrub');
    el.setAttribute('role','img');
    ['aria-valuenow','aria-valuemin','aria-valuemax','aria-valuetext'].forEach(function (key) { el.removeAttribute(key); });
    hud.textContent = rx.length < 2 && S.connected && !S.ratesStale && !S.devicesStale && S.live && S.live.devices_available !== false ? '等待连续采样' : '速率曲线暂不可用';
    return;
  }
  // An empty SVG must be measurable before the first path is inserted.
  el.removeAttribute('data-unavailable');
  // Themes receive the same ordered samples. Missing readings stay unavailable.
  var view = { default: window.HNCPrecision, cyber: window.HNCCyber,
    frosted: window.HNCFrosted, liquid: window.HNCLiquid }[motionTheme()];
  if (view && view.spark && view.spark(el, hud, rx, tx)) return;
  var w = Math.max(40, Math.round(el.clientWidth)), h = 60, dx = (w - 10) / (rx.length - 1);
  var peak = Math.max.apply(null, rx), max = Math.max(peak, Math.max.apply(null, tx)) || 1;
  function series(values, key) {
    if (values.length < 2) return '';
    var x, y, d = '', x0 = 5 + dx * (rx.length - values.length);
    values.forEach(function (v, i) {
      var x1 = +(x0 + i * dx).toFixed(1), y1 = +(h - 6 - v / max * (h - 14)).toFixed(1);
      var mid = i ? ((x1 + x) / 2).toFixed(1) : 0;
      d += i ? ' C' + mid + ' ' + y + ',' + mid + ' ' + y1 + ',' + x1 + ' ' + y1 : 'M' + x1 + ' ' + y1;
      x = x1; y = y1;
    });
    return '<g class="line-' + key + '"><defs><linearGradient id="shade-' + key + '" x1="0" x2="0" y1="0" y2="1">' +
      '<stop stop-color="currentColor" stop-opacity=".32"/><stop offset="1" stop-color="currentColor" stop-opacity="0"/></linearGradient></defs>' +
      '<path d="' + d + 'V60H' + x0 + 'Z" fill="url(#shade-' + key + ')"/>' +
      '<path d="' + d + '" fill="none" stroke="currentColor" stroke-width="2"/>' +
      '<circle cx="' + x + '" cy="' + y + '" r="4" stroke-width="1.5" stroke="currentColor" fill="white"/></g>';
  }
  el.setAttribute('viewBox', '0 0 ' + w + ' ' + h);
  el.innerHTML = series(rx,'rx') + series(tx,'tx');
  var b = bps(peak);
  hud.innerHTML = '<span>最近 ' + rx.length + ' 次采样</span><span>下行峰值 <b>' + b.v + ' ' + b.u + '</b></span>';
}
// 只在卡片重排时登记一次。旧列表退出观察，隐藏和屏外行直接更新到最终值。
var deviceRateObserver;
function watchDeviceRows() {
  if (typeof IntersectionObserver !== 'function') return;
  if (!deviceRateObserver) deviceRateObserver = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (!entry.isIntersecting && entry.target._rateVisible) stopDeviceRates(entry.target, true);
      entry.target._rateVisible = entry.isIntersecting;
    });
  });
  deviceRateObserver.disconnect();
  $$('#dev-list > .dev[data-dev]').forEach(function (c) {
    deviceRateObserver.observe(c);
  });
}
function stopRateTween(el) {
  if (el._twRaf) { cancelAnimationFrame(el._twRaf); el._twRaf = 0; }
}
// 重绘前同步撤掉旧帧，避免复用节点后又写回上次读数。移出视口时保留本次目标。
function stopDeviceRates(root, finish) {
  $$('[data-rx],[data-tx],#h-dn,#h-up', root).forEach(function (el) {
    if (!el._twRaf) return;
    stopRateTween(el);
    if (finish) setReading(el, el._twTarget);
  });
}
function rollNum(el, reading, visible) {
  if (!el) return;
  if (!el.parentNode || el.isConnected === false) { stopRateTween(el); return; }
  var unit = el.nextSibling, label = ' ' + reading.u;
  if (!unit) unit = el.parentNode.appendChild(document.createTextNode(''));
  if (!visible || !reading.u || unit.textContent !== label || el.textContent === '—') {
    stopRateTween(el);
    if (unit.textContent !== label) unit.textContent = label;
    setReading(el, reading.v);
  } else if (el._twRaf || el.textContent !== reading.v) {
    // 新目标即使碰巧和当前中间帧相同，也要交给 tween 撤下旧目标。
    tween(el, Number(reading.v), (reading.v.split('.')[1] || '').length);
  }
}
/* 轮询仅刷读数。移动端卡片和双栏详情的折叠面板均常驻 DOM，需要一起保持最新。 */
function patchRates() {
  if (S.fgMac) refreshFgReason();
  if (S.devicesStale || S.rulesStale) {
    $$('#dev-list [data-rx],#dev-list [data-tx]').forEach(function (el) { rollNum(el, deviceRate(null), false); });
    return;
  }
  function patchMarkup(el, html) {
    // 其他操作也可能已就地改过内容，不能只检查上次的输入字符串。
    if (el._h === html && el._painted === el.innerHTML) return;
    morph(el, html);
    el._h = html; el._painted = el.innerHTML;
  }
  function patchBadge(box, d) {
    if (d.quota && d.quota.state === 'warn') {
      setReading($('[data-quota-pct]', box), '配额 ' + quotaPct(d.quota));
    }
  }
  function patchActivity(line, d) {
    if (!line) return;
    if (line.getAttribute('data-apps') === 'compact') {
      setReading(line, focusDeviceCaption(d));
      return;
    }
    var html = appsLine(d);
    patchMarkup(line, html);
    if (line.hidden !== !html) line.hidden = !html;
  }
  function patchDetail(box, d) {
    patchActivity($('[data-device-evidence]', box), d);
    var el = $('[data-fg-now]', box);
    if (el) patchMarkup(el, fgNowHtml(d));
    var q = d.quota && document.getElementById('quota-progress-' + d.mac);
    if (q && box.contains(q)) patchMarkup(q, quotaFold(d, true));
    var at = $('[data-at]', box);
    if (at) {
      atNeed(d);
      if (d.atl.length) patchMarkup(at, appTimeInner(d));
    }
  }
  if (S.sel && wide()) {
    var picked = devBy(S.sel), side = $('#dev-side');
    if (picked && side) { patchBadge(side, picked); patchDetail(side, picked); }
  }
  var byMac = Object.create(null);
  S.devices.forEach(function (d) { byMac[d.mac] = d; });
  $$('#dev-list > .dev[data-dev]').forEach(function (c) {
    var d = byMac[c.getAttribute('data-dev')]; if (!d) return;
    var tint = deviceTint(d);
    if (c.getAttribute('data-tint') !== tint) c.setAttribute('data-tint', tint);
    if (!d.online) setReading($('[data-offline-seen]', c), offlineDeviceText(d));
    else {
      rollNum($('[data-rx]', c), deviceRate(d.rx), c._rateVisible);
      rollNum($('[data-tx]', c), deviceRate(d.tx), c._rateVisible);
    }
    patchActivity($('[data-apps]', c), d);
    patchBadge(c, d);
    if (S.open && S.open[d.mac]) patchDetail(c, d);
  });
}
// 完整签名仍含计数器。轮询只比较布局和策略状态，递增用量由 patchRates 局部更新。
function shapeOf(layoutOnly) {
  // 只比较当前接口的有效结果。探测时间戳改变但能力未变时不重排。
  var hs = S.hotspot || {};
  var caps = typeof cap === 'function' ? [cap('probe_complete'), cap('tc_htb'), cap('tc_netem'), cap('uplink_supported'),
    cap('uplink_police_supported'), cap('uplink_mode'), cap('ifb_supported'), typeof qdChosen === 'function' && qdChosen()].join('/') : '';
  var limits = Object.create(null);
  (S.appLimits || []).forEach(function (item) {
    var mac = String(item.mac || '').toLowerCase();
    (limits[mac] || (limits[mac] = [])).push([item.app_id, item.down_mbps]);
  });
  return [S.devLoaded, S.devicesStale, S.rulesStale, S.appLimitsStale, hs.active, hs.iface,
    S.live && S.live.hotspot_state_available, S.capsLoaded, caps].join(':') + '|' + S.devices.map(function (d) { return [d.mac, S.hiddenOffline && S.hiddenOffline[d.mac] ? 1 : 0, d.ip, d.counterGap, d.merge ? d.merge.old_mac + '/' + d.merge.score : '', d.vpn ? d.vpn.level : '', d.rmac ? 1 : 0, d.mergedInto, d.mergedFrom || '', d.mergedFromName || '', d.autoInhFrom || '', d.iface || '', d.online ? 1 : 0, d.blocked ? 1 : 0, d.down, d.up, d.targetUp, d.delay, d.jitter, d.loss, d.sqm ? 1 : 0, d.wl ? 1 : 0, d.appQos ? 1 : 0, d.name, d.limitMode, d.delayMode, d.limitPending, d.delayPending, d.applyError, d.sim ? 1 : 0,
  /* HNC-04: 新增的下发/核验状态也要进签名, 否则设备卡不会随状态变化重绘 */
  d.eff ? [d.eff.policy_pending, d.eff.reason, d.eff.manual_blocked, d.eff.quota_blocked, d.eff.schedule_blocked, d.eff.blocked ? 1 : 0, d.eff.down_mbps, d.eff.up_mbps, d.eff.apply_error || '', d.eff.apply_state || '', d.eff.applied ? 1 : 0, d.eff.verified ? 1 : 0, d.eff.pending_sync ? 1 : 0, d.eff.blocked_pending_release, d.eff.observation_available, JSON.stringify(d.eff.observed), JSON.stringify(d.eff.manual_limit), JSON.stringify(d.eff.steps)].join(',') : '', d.quota ? [d.quota.state, d.quota.applied ? 1 : 0, d.quota.daily_gb, d.quota.monthly_gb, d.quota.action, d.quota.throttle_mbps, d.quota.throttle_up_mbps, d.quota.triggered, d.quota.apply_state || '', d.quota.verified ? 1 : 0, d.quota.pending_sync ? 1 : 0,
    layoutOnly ? '' : d.quota.used_today, layoutOnly ? '' : d.quota.used_month, d.quota.billing_day, d.quota.month_start, d.quota.exceeded_period, d.quota.apply_error,
    d.quota.history_status, d.quota.history_reason, d.quota.preserved].join(',') : '',
  d.quotaRevision, limits[d.mac] ? JSON.stringify(limits[d.mac]) : '', d.sched ? JSON.stringify(d.sched.windows) + ',' + d.sched.active_window_index : '', d.appControlsUnknown, d.appControlsPending,
  d.atl.map(function (x) { return [x.app_id, x.minutes, x.usage_available, x.usage_lower_bound, layoutOnly ? '' : x.used_sec, layoutOnly ? '' : x.used_min, x.exhausted, x.enforced].join('/'); }).join(','), d.cblocks.map(function (x) { return x.category; }).join(','), typeof v6DeviceShapeSig === 'function' ? v6DeviceShapeSig(d) : ''].join(':'); }).join('|'); }
function refreshCard(mac) {
  var d = devBy(mac); if (!d) return;
  var root = $('#p-devices'), hasDraft = root && $('[data-applim] input[data-dirty]', root);
  if (hasDraft) retainDeviceDrafts(root);
  var el = document.querySelector('.dev[data-dev="' + cssEscMac(mac) + '"]');
  if (el) { stopDeviceRates(el); el = morphOuter(el, devCard(d)); syncDirtyBwControls(el); placeSegs(el); paintOnlineHours(); }
  if (wide() && S.sel === mac) { var sd = $('#dev-side'); if (sd) { morph(sd, devSide()); syncDirtyBwControls(sd); placeSegs(sd); } }
  if (hasDraft) restoreDeviceDrafts(root);
}

/* ═════════════════════ 设备操作 ═════════════════════ */
function setBusy(mac, on) {
  if (on) S.busy[mac] = 1; else delete S.busy[mac];
  var sel = cssEscMac(mac);
  $$('[data-dev="' + sel + '"] .btn, [data-side="' + sel + '"] .btn').forEach(function (b) {
    if (!b.dataset.act || b.dataset.act === 'copy-mac' || b.dataset.act === 'rename') return;
    if (on) { b._hncWasDisabled = b.disabled; b.disabled = true; }
    else if (b._hncWasDisabled === false) b.disabled = false;
  });
  $$('.dev[data-dev="' + sel + '"], [data-side="' + sel + '"]').forEach(function (c) { if (on) c.setAttribute('aria-busy', 'true'); else c.removeAttribute('aria-busy'); });
}
/* 请求进行中的视觉状态: 按钮 → .busy(禁用 + 稍后出转圈, 防重复提交); 开关 / 分段 → .pending(保持乐观状态, 不被后台刷新改回) */
function pend(el, on) {
  if (!el || !el.classList) return;
  var t = el.matches('.seg button') ? el.parentNode : el, cls = t.classList.contains('toggle') || t.classList.contains('seg') ? 'pending' : 'busy';
  t.classList.toggle(cls, !!on);
  if (on) t.setAttribute('aria-busy', 'true'); else t.removeAttribute('aria-busy');
  if (cls === 'busy' && t.tagName === 'BUTTON') { if (on) { t._wasDis = t.disabled; t.disabled = true; } else if (!t._wasDis) t.disabled = false; }
}
/* 通用: 按钮在 promise 结束前保持忙碌状态 */
function busyWhile(el, p) { pend(el, true); return Promise.resolve(p).then(function (r) { pend(el, false); return r; }, function (e) { pend(el, false); throw e; }); }
/* 卡片级动作: 加锁 → 执行 → 拉一次设备 → (弹层收起后)就地更新这张卡 → 成功提示
 * 成功提示和界面变化同时出现; 失败立即提示并按后端真实状态回滚(开关只回滚一次, 不会来回闪)。
 * 期间列表顺序冻结, 卡片不会因为状态变化被重排到别处。 */
function devAct(mac, fn, okMsg, src, undoOpt) {
  if (S.busy[mac]) { toast('这台设备还有操作在进行', 'warn'); return Promise.resolve(false); }
  setBusy(mac, true); pend(src, true); freezeList(5600);
  var ok = false, msg = '', tone = '';
  return Promise.resolve().then(fn).then(function (r) {
    ok = true; msg = okMsg ? (typeof okMsg === 'function' ? okMsg(r) : okMsg) : '';
    tone = (r && r.tone) || '';
    if (r && !r.mode && (r.status === 'partial' || r.status === 'pending_sync')) {
      tone = 'warn';
      msg = (r.status === 'partial' ? '操作仅部分完成' : '已保存，待同步') + (r.detail ? ' · ' + String(r.detail).slice(0, 80) : '');
    }
  }).catch(function (e) {
    ok = false;
    toast(e.limitNote ? '限速请求异常 · ' + e.limitNote :
      (e.body && e.body.status === 'partial' ? '操作未完整执行，请核验 · ' : '') + errText(e), 'err');
  }).then(function () {
    return loadDevices().then(function () {
      if (ok && (S.devicesStale || S.rulesStale)) { tone = 'warn'; msg = '刷新失败，请核对设备状态 · ' + msg; }
    }).catch(function () {
      if (ok) { tone = 'warn'; msg = '刷新失败，请核对设备状态 · ' + msg; }
    });
  }).then(sheetSettled).then(function () {
    setBusy(mac, false); pend(src, false);
    if (ok && !S.devicesStale && !S.rulesStale && undoOpt && undoOpt.clearAllDirty) clearDevDirty(mac);
    refreshCard(mac);
    if (ok && !S.devicesStale && !S.rulesStale) resetCleanDevInputs(mac);
    updateStatsCounters(); freezeList(5600);
    if (ok && msg) {
      if (undoOpt && typeof undoOpt.undo === 'function' && typeof undoToast === 'function') {
        undoToast(msg, undoOpt.undo, tone ? Object.assign({}, undoOpt, { kind: tone }) : undoOpt);
      } else {
        toast(msg, tone || undefined);
      }
    }
    return ok;
  }, function (e) {
    setBusy(mac, false); pend(src, false);
    toast('刷新设备失败 · ' + errText(e), 'err');
    return false;
  });
}
function readNum(ctx, f) { return fieldNumber($('[data-f="' + f + '"]', ctx)); }
function limitParams(d, downMbps, upMbps) {
  var p = { mac: d.mac };
  if (downMbps > 0) p.rate_down = fmtRate(downMbps);
  if (upMbps > 0) p.rate_up = fmtRate(upMbps);
  return p;
}
// 双向请求把上行原值一起交给后端保存。仅上行且已知不可用时不动旧规则。
function limitIssue(d, down, up) {
  var issue = rateIssue(down, up);
  if (issue || (!down && !up) || d.sim) return issue;
  if (!down && up && !upOk()) return '当前设备不支持上行限速';
  if (!htbOk()) return '当前内核或 tc 不支持 HTB';
  return '';
}
function delayControlIssue(d, delay, jitter, loss) {
  var issue = delayIssue(delay, jitter, loss, d.sim);
  if (issue || (!delay && !jitter && !loss)) return issue;
  if (!d.sim && !netemOk()) return '当前内核或 tc 不支持弱网模拟';
  if (d.appQos) return '请先关闭该设备的应用分流';
  if (!S.appLimitsStale && (S.appLimits || []).some(function (x) {
    return String(x.mac || '').toLowerCase() === d.mac && x.down_mbps > 0;
  })) return '请先清除该设备的单应用限速';
  return '';
}
function queueWriteError(e, label) {
  // 超时可能发生在队列已变更以后。保留回执的状态与步骤，交给原操作的刷新路径核对。
  if (e.status === 0 || (e.status === 200 && !e.body)) {
    e.message = label + '操作回执未确认，请核对刷新后的设备状态 · ' + errText(e);
  }
  return e;
}
function doLimit(d, down, up) {
  var issue = limitIssue(d, down, up);
  if (issue) return Promise.reject(new Error(issue));
  var canUp = d.sim || upOk();
  var req = down || up ? api.action('rule_set', limitParams(d, down, up)) : api.action('rule_clear', { mac: d.mac });
  return req.then(function (r) { return controlOutcome(r, down > 0, up > 0, canUp, d.sim); }).catch(function (e) {
    // 只认服务端核验后的结构化步骤。脚本输出可能含过期或矛盾的恢复标记。
    var steps = e.body && e.body.steps || {};
    if (steps.repair === 'failed') e.limitNote = '限速修复未确认，请检查规则';
    else if (steps.repair === 'pending') e.limitNote = (steps.rollback === 'failed' ? '旧限速恢复未确认，' : '限速规则') + '待修复';
    else if (steps.rollback === 'failed') e.limitNote = '旧限速恢复未确认，请检查规则';
    else if (steps.reconcile === 'verified') e.limitNote = '已按最新配置核验，请核对当前限速';
    else if (steps.rollback === 'compensated') e.limitNote = '旧限速已恢复并核验';
    else if (e.status === 0 || (e.status === 200 && !e.body)) e.limitNote = '限速结果未确认，请核对刷新后的设备状态';
    if (steps.app_limits === 'failed' || steps.app_limits === 'pending') {
      var prior = e.limitNote || (steps.readback === 'verified' ? '设备限速已核验' : '设备限速未核验');
      e.limitNote = prior + ' · ' + (steps.app_limits === 'failed' ? '应用限速同步失败' : '应用限速待同步');
    }
    throw e;
  });
}
function limitDoneText(res, name) { return controlText(res, '限速', name); }
function doDelay(d, delay, jitter, loss) {
  var issue = delayControlIssue(d, delay, jitter, loss);
  if (issue) return Promise.reject(new Error(issue));
  var on = !!(delay || jitter || loss);
  var req = on ? api.action('delay_set', {
    mac: d.mac, delay_ms: delay, jitter_ms: jitter, loss_pct: trim0(loss.toFixed(2))
  }) : api.action('delay_clear', { mac: d.mac });
  return req.then(function (r) {
    return controlOutcome(r, on, on, d.sim || cap('uplink_supported') !== false, d.sim);
  }, function (e) { throw queueWriteError(e, '弱网'); });
}
function inputSnapshot(scope) {
  return $$('input', scope).map(function (el) { return { el: el, value: el.value }; });
}
// 提交期间允许继续输入。只清掉后端接受的、提交后没有再次编辑的字段。
function acknowledgeInputs(scope) {
  var before = inputSnapshot(scope);
  return function (r) {
    if (r.complete || r.mode === 'pending') before.forEach(function (it) {
      if (it.el.value === it.value) clearDirtyInputs(it.el);
    });
    return r;
  };
}
function templateDraft(mac) {
  var sel = cssEscMac(mac), pending = [];
  $$('.dev[data-dev="' + sel + '"], [data-side="' + sel + '"]').forEach(function (card) {
    $$('.bw-ctrl, [data-foldkey^="dly-"]', card).forEach(function (scope) { pending.push(acknowledgeInputs(scope)); });
  });
  return function () { pending.forEach(function (ack) { ack({ complete: true }); }); };
}
function deviceControl(d, box, button, delay, clear) {
  var target = d.mac, name = d.name, label = delay ? '弱网' : '限速';
  var scope = button.closest(delay ? '[data-foldkey]' : '.bw-ctrl') || box;
  var editor = delay ? null : editableLimit(d);
  var original = delay ? [d.delay, d.jitter, d.loss] : [editor.down, editor.up];
  var enabled = delay ? d.hasDelay : !!(editor.down || editor.up);
  var values = delay ? ['delay', 'jitter', 'loss'] : ['down', 'up'];
  var input = values.map(function (f) {
    var v = clear ? 0 : readNum(box, f);
    return delay ? v : mbsToMbps(v);
  });
  var send = function (device, vals) {
    return delay ? doDelay(device, vals[0], vals[1], vals[2]) : doLimit(device, vals[0], vals[1]);
  };
  var feedback = function (res) { return controlText(res, label, name); };
  var acknowledge = acknowledgeInputs(scope);
  var undo = function () {
    var current = devBy(target);
    if (!current || !!current.sim !== !!d.sim) return Promise.reject(new Error('设备列表已变化，请重新选择设备'));
    return devAct(target, function () {
      return send(current, enabled ? original : [0, 0, 0]);
    }, feedback);
  };
  return devAct(target, function () { return send(d, input).then(acknowledge); },
    feedback, button, (delay || editor.known) && (!clear || enabled) ? { undo: undo } : null);
}
/* 网关保护: 看起来像路由器/网关的设备, 封锁前多问一句(旧版告警面板里的「拉黑」绕过了这一步) */
function looksLikeGateway(d) {
  if (!d || d.sim) return false;
  if (d.iface && d.iface === 'wlan0') return true;
  var ip = String(d.ip || '').trim();
  if (!ip) return false;
  var defGw = String((S.ifaceInfo && (S.ifaceInfo.gateway || S.ifaceInfo.default_gateway || S.ifaceInfo.upstream_gw)) || (S.live && (S.live.gateway_ip || S.live.upstream_gw)) || '').trim();
  var selfIp = String((S.hotspot && S.hotspot.ip) || (S.ifaceInfo && S.ifaceInfo.ip) || '').trim();
  if ((defGw && ip === defGw) || (selfIp && ip === selfIp)) return true;
  if (selfIp && /\.1$/.test(selfIp)) {
    var sp = selfIp.split('.').slice(0, 3).join('.'), ipP = ip.split('.').slice(0, 3).join('.');
    if (sp && sp === ipP && ip !== defGw) return false;
  }
  return /\.(1|254)$/.test(ip);
}
function confirmBlock(d) {
  if (!looksLikeGateway(d)) return Promise.resolve(true);
  return confirmSheet('确认封锁 ' + d.name + '？', '这台设备的 IP（' + esc(d.ip || '—') + '）看起来像网关或上游路由器。封锁它可能让整个热点断网。', '仍然封锁');
}
// 封锁脚本可能在保存配置后丢失回执。只提交一次，保留结果，单卡和批量都在读回名单后判断。
function submitDeviceBlock(d, block, undo) {
  var item = { mac: d.mac.toLowerCase(), sim: !!d.sim, block: block, before: manualDeviceBlock(d) };
  var params = { mac: d.mac };
  if (undo && !d.sim) params.undo_token = undo.token;
  return api.action(block ? 'bl_add' : 'bl_del', params).then(function (r) {
    item.result = r; return item;
  }, function (e) { item.error = e; return item; });
}
function readDeviceBlocks(withLive) {
  var gen = api.writeGen;
  var read = withLive ? loadLiveAndDevices(gen, null, { snapshot: true }) : loadDevices(gen, true);
  return read.then(function (raw) {
    if (!raw || raw.devices_available !== true || raw.rules_available !== true || !Array.isArray(raw.devices)) return null;
    var rows = Object.create(null);
    raw.devices.forEach(function (row) {
      var mac = String(row.mac).toLowerCase();
      rows[mac] = rows[mac] === undefined ? row : null;
    });
    return { gen: gen, seq: S.devicesReadSeq, rows: rows };
  });
}
function deviceBlockFeedback(item, snapshot) {
  var e = item.error, r = item.result || e && e.body || {}, steps = r.steps || {};
  var row = snapshot && snapshot.gen === api.writeGen && snapshot.seq === S.devicesReadSeq &&
    !api.writeInFlight && !S.devicesStale && !S.rulesStale && snapshot.rows[item.mac];
  var known = row && !!row.sim === item.sim && (row.status === 'blocked' || row.status === 'allowed');
  var eff = known && row.effective || {};
  var manual = item.sim && known ? row.status === 'blocked' : manualDeviceBlock({ eff: eff });
  var held = known && !item.block && row.status === 'blocked' && manual === false && policyBlocksDevice(eff);
  var matches = known && (manual == null || manual === item.block) && ((row.status === 'blocked') === item.block || held);
  function answer(mode, text) {
    var f = { mode: mode, text: text, tone: mode === 'complete' ? 'ok' : mode === 'failed' ? 'err' : 'warn', saved: mode === 'complete' };
    if (f.saved && item.before === !item.block && manual === item.block && (item.sim || typeof r.undo_token === 'string' && r.undo_token)) {
      f.undo = { token: r.undo_token };
    }
    return f;
  }
  if (e && /^(sync_busy|repair_busy|action busy)$/.test(r.error)) return answer('skipped', errText(e));
  // 中断后的复核只说明复核时的状态，不等于用户发起的操作成功。
  var detail = typeof r.detail === 'string' ? r.detail.slice(0, 100) : '';
  if (r.status === 'partial') return answer('partial', '操作未完整执行 · ' + (detail || '请核对设备规则'));
  if (e && (steps.reconciliation === 'verified' || (e.status >= 400 && e.status < 500))) {
    return answer('failed', '操作失败 · ' + (detail || errText(e)));
  }
  if (!known) return answer('unknown', '当前名单未确认，请刷新设备状态');
  if (e || r.ok !== true || r.error || steps.reconciliation) {
    return answer('unknown', '操作结果未确认，请核对设备规则' + (detail ? ' · ' + detail : ''));
  }
  if (!matches) return answer('unknown', '名单回读与请求不一致，请核对设备状态');
  if (item.sim && (!r.status || r.status === 'verified')) return answer('complete', '已更新模拟设备');
  if (r.status !== 'verified' || steps.rules !== 'verified' || steps.v4_block !== 'verified' ||
      (steps.v6_block !== 'verified' && steps.v6_block !== 'not_applicable') ||
      (steps.script !== undefined && steps.script !== 'verified')) {
    return answer('unknown', '已读回名单，封锁规则未核验');
  }
  if (!item.block && manual === false && policyBlocksDevice(eff)) {
    var source = deviceBlockSources({ eff: eff });
    if (item.before === true) return answer('complete', '已移出手动黑名单，' + source + (held ? '仍生效' : '将重新判定'));
    if (held) return answer('skipped', source + '仍生效');
  }
  if (!item.block && item.before === false) return answer('complete', '已暂时解除封锁，仍会按策略重新判定');
  return answer('complete', item.block ? '已封锁' : '已解除封锁');
}
function changeDeviceBlock(d, block, el, reverting) {
  var mac = d.mac, current = devBy(mac);
  if (S.busy[mac] || S.devicesStale || S.rulesStale || (current && !!current.sim !== !!d.sim) ||
      (reverting && (manualDeviceBlock(current) !== !block || !d.sim && !reverting.token))) {
    toast('请先核对设备状态', 'warn'); return Promise.resolve(false);
  }
  setBusy(mac, true); freezeList(5600);
  var task = submitDeviceBlock(current || d, block, reverting).then(function (item) {
    return readDeviceBlocks().catch(function () { return null; }).then(sheetSettled).then(function (snapshot) {
      return deviceBlockFeedback(item, snapshot);
    });
  });
  function release() {
    setBusy(mac, false); refreshCard(mac); updateStatsCounters(); freezeList(5600);
  }
  return busyWhile(el, task).then(function (f) {
    release();
    f.text = d.name + ' · ' + f.text;
    return presentFilterChange(f, !reverting && f.undo && function () { return changeDeviceBlock(d, !block, null, f.undo); });
  }, function (e) { release(); toast(errText(e), 'err'); return false; });
}
function blockDevice(d) {
  return confirmBlock(d).then(function (ok) { return ok ? changeDeviceBlock(d, true) : false; });
}
function renameSheet(mac, name, after) {
  var open = true, focusTimer, session = S.dpiSession;
  sheet('<h3>重命名设备</h3><div class="sub mono">' + esc(mac) + '</div>' +
    (after ? '<div class="note">保存非空备注后，同时标记为认识的设备。</div>' : '') +
    '<label class="field"><span class="box"><input id="rn" aria-label="设备备注" value="' + esc(name) + '" maxlength="32" placeholder="留空 = 恢复自动识别的名字" style="font-family:var(--font)"></span></label>' +
    '<div class="btns" style="margin-top:12px"><button type="button" class="btn sec press" data-close>取消</button><button type="button" class="btn pri press" id="rn-ok">保存</button></div>',
    { onClose: function () { open = false; clearTimeout(focusTimer); } });
  var inp = $('#rn');
  focusTimer = setTimeout(function () {
    if (document.activeElement === $('#sheet')) { inp.focus(); inp.select(); }
  }, 350);
  function save() {
    if (!open) return;
    if (!S.connected || session !== S.dpiSession) {
      toast('连接已变化，请重新核对设备', 'warn');
      return;
    }
    // 与后端一致，仅去除首尾空白。请求序列化及桥接引用由传输层完成。
    var params = { mac: mac, name: inp.value.trim().slice(0, 32) };
    closeSheet();
    devAct(mac, function () { return api.action('device_rename', params); },
      params.name ? '已重命名为 ' + params.name : '已恢复自动名称').then(function (ok) {
        if (ok && params.name && after) return after();
      });
  }
  $('#rn-ok').onclick = save;
  inp.addEventListener('keydown', function (e) {
    if (e.key !== 'Enter' || e.isComposing || e.keyCode === 229 || e.repeat) return;
    e.preventDefault();
    save();
  });
}
function loadTrend(d, box) {
  var el = $('[data-trend]', box); if (!el) return;
  var slot = el._trendRead = {};
  el.className = ''; el.setAttribute('data-keep', ''); el.innerHTML = '<div class="note">加载中…</div>';
  return api.get('/api/dpi_history', { days: 7, mac: d.mac }, { timeout: 12000 }).then(function (r) {
    if (el._trendRead !== slot) return;
    var view = dpiHistoryReading(r), hrs = view.hours || [];
    var note = (r && appClockWarning(r) || '') + '<div class="note' + (view.warn ? ' warn' : '') + '">' + esc(view.note) + '</div>';
    if (!view.total || !hrs.length) { el.innerHTML = note; return; }
    el.innerHTML = note + miniHourChart(hrs, 'device') +
      '<div class="note" style="margin-top:6px">7 天样本合计 ↓ ' + bytes(r.total_rx) + ' · ↑ ' + bytes(r.total_tx) + '</div>';
  }).catch(function (e) { if (el._trendRead === slot) el.innerHTML = '<div class="note err">' + esc(errText(e)) + '</div>'; });
}

/* ═════════════════════ 模板(限速 + 延迟一起生效) ═════════════════════ */
function tplDesc(t) {
  if (rateIssue(t.down, t.up, 'template') || delayIssue(t.delay, t.jitter, t.loss)) return '模板参数有误，请先编辑';
  var a = [];
  if (t.down || t.up) a.push('↓ ' + (mbpsToMBs(t.down) || '∞') + ' / ↑ ' + (mbpsToMBs(t.up) || '∞') + ' MB/s'); else a.push('不限速');
  if (t.delay || t.jitter || t.loss) a.push('延迟 ' + t.delay + 'ms' + (t.jitter ? ' ±' + t.jitter : '') + (t.loss ? ' · 丢包 ' + t.loss + '%' : '')); else a.push('无延迟');
  return a.join(' · ');
}
var _tplApplying = false;
function applyTemplate(targets, t) {
  if (_tplApplying) { toast('正在应用限速模板，请稍候', 'warn'); return Promise.resolve(false); }
  if (!targets || !targets.length || !t) return Promise.resolve(false);
  _tplApplying = true;
  freezeList(1500);
  var completed = [], pending = 0, partial = 0, downOnly = 0, unknown = 0, failed = 0, rejected = 0;
  var rejectWhy = '', errorText = '', simulated = 0, wantDelay = !!(t.delay || t.jitter || t.loss);
  var notes = [];
  // 批量操作排队时可能收到新名单。别用旧设备或旧弱网配置覆盖刚刚看到的新状态。
  function sameDevice(d) {
    var current = devBy(d.mac);
    return !S.devicesStale && !S.rulesStale && current && !!current.sim === !!d.sim &&
      current.delay === d.delay && current.jitter === d.jitter && current.loss === d.loss &&
      current.delayPending === d.delayPending;
  }
  function matches(value, target) {
    return value === target || (typeof value === 'string' && /^\d+(?:\.\d+)?$/.test(value) && Number(value) === target);
  }
  function matchesTemplate(row) {
    if (!row.sim && (row.limit_pending_sync !== false || row.delay_pending_sync !== false ||
        row.delay_apply_mode !== (wantDelay ? 'full' : 'none'))) return false;
    if (row.delay_enabled !== wantDelay || Number(row.limit_target_up_mbps) > 0) return false;
    if (t.down || t.up) {
      if (row.limit_enabled !== true || !matches(row.down_mbps, t.down) || !matches(row.up_mbps, t.up)) return false;
    } else if (row.limit_enabled !== false) {
      // 无规则时幂等清除不会新建条目。旧规则若省略开关且仍有速率，不能视作已清除。
      if (row.limit_enabled !== undefined || (row.down_mbps !== undefined && !matches(row.down_mbps, 0)) ||
          (row.up_mbps !== undefined && !matches(row.up_mbps, 0))) return false;
    }
    return !wantDelay || (matches(row.delay_ms, t.delay) && matches(row.jitter_ms, t.jitter) && matches(row.loss_pct, t.loss));
  }
  var noteFailure = function (e) { return String(e && (e.limitNote || e.detail || e.message) || '操作失败').slice(0, 80); };
  var chain = Promise.resolve();
  targets.forEach(function (d) {
    var acknowledge = templateDraft(d.mac);
    chain = chain.then(function () {
      // 预检两个步骤，避免明知弱网不支持时先清除旧限速。
      var issue = (S.busy && S.busy[d.mac] && '设备还有操作在进行') ||
        rateIssue(t.down, t.up, 'template') || limitIssue(d, t.down, t.up) || delayControlIssue(d, t.delay, t.jitter, t.loss);
      if (!issue && !sameDevice(d)) issue = '设备或弱网状态已变化，请刷新后重试';
      if (issue) { rejected++; rejectWhy = issue; return; }
      setBusy(d.mac, true); freezeList(1500);
      var steps = [], current = '';
      var limit = function () {
        current = '限速';
        return doLimit(d, t.down, t.up).then(function (res) { steps.push(res); });
      };
      var delay = function () {
        if (!wantDelay && !d.hasDelay && !d.delayPending) return;
        current = '弱网';
        if (!sameDevice(d)) throw new Error('设备或弱网状态已变化，请刷新后重试');
        return doDelay(d, t.delay, t.jitter, t.loss).then(function (res) { steps.push(res); });
      };
      // 纯弱网先建立队列，失败时保留原限速。其他模板先设置限速，失败时不改原弱网。
      var delayFirst = wantDelay && !t.down && !t.up;
      var writes = delayFirst ? Promise.resolve().then(delay).then(limit) : Promise.resolve().then(limit).then(delay);
      return writes.then(function () {
        steps.forEach(function (r) {
          [r.appNote, r.sqmNote].forEach(function (note) { if (note && notes.indexOf(note) < 0) notes.push(note); });
        });
        if (steps.some(function (r) { return r.mode === 'pending'; })) pending++;
        else if (steps.some(function (r) { return r.mode === 'partial'; })) {
          partial++;
          if (steps.some(function (r) { return !r.clearing && r.down && !r.up && r.primaryMode === 'partial'; })) downOnly++;
        } else if (steps.some(function (r) { return !r.complete; })) unknown++;
        else completed.push({ mac: d.mac, sim: !!d.sim, acknowledge: acknowledge });
      }, function (e) {
        if (!steps.length && e.body && e.body.status === 'unsupported') { rejected++; rejectWhy = noteFailure(e); return; }
        failed++;
        errorText = (steps.length ? controlText(steps[0], delayFirst ? '弱网' : '限速') + '，' : '') +
          current + '失败 · ' + noteFailure(e);
      }).then(function () { setBusy(d.mac, false); });
    });
  });
  return chain.then(function () {
    // rule_clear 会保留共享弱网。逐条回执正确仍不能证明整份模板成立。
    // 只读回，不补写，避免清掉另一端刚刚设下的规则。
    var gen = api.writeGen;
    return loadDevices(gen, true).catch(function () { return null; }).then(function (raw) {
      var fresh = raw && raw.devices_available === true && raw.rules_available === true &&
        Array.isArray(raw.devices) && !S.devicesStale && !S.rulesStale && gen === api.writeGen && !api.writeInFlight;
      var rows = Object.create(null), changed = 0;
      if (fresh) raw.devices.forEach(function (row) {
        var mac = String(row.mac).toLowerCase();
        rows[mac] = rows[mac] === undefined ? row : null;
      });
      completed = completed.filter(function (it) {
        var row = rows[it.mac];
        if (!row || !!row.sim !== it.sim) { unknown++; return false; }
        if (!matchesTemplate(row)) { changed++; return false; }
        if (it.sim) simulated++;
        it.acknowledge();
        return true;
      });
      if (changed) notes.push(changed + ' 台状态已变化，请核对限速和弱网');
      if (!fresh) notes.push('设备刷新未核实');
    });
  }).then(function () {
    var msg = '「' + t.name + '」已应用 ' + completed.length + '/' + targets.length + ' 台';
    if (simulated) msg += '（含 ' + simulated + ' 台模拟设备）';
    if (pending) msg += ' · ' + pending + ' 台待同步';
    if (downOnly) msg += ' · ' + downOnly + ' 台仅下行';
    if (partial > downOnly) msg += ' · ' + (partial - downOnly) + ' 台部分完成';
    if (notes.length) msg += ' · ' + notes.join(' · ');
    if (unknown) msg += ' · ' + unknown + ' 台未核验';
    if (rejected) msg += ' · ' + rejected + ' 台未改动（' + rejectWhy + '）';
    if (failed) msg += ' · ' + failed + ' 台未完成（' + errorText + '）';
    toast(msg, completed.length === targets.length ? 'ok' : 'warn');
  }).then(function () {
    freezeList(1500);
    if (S.page === 'devices') renderDevList(false);
    if (!S.devicesStale && !S.rulesStale) completed.forEach(function (it) { resetCleanDevInputs(it.mac); });
  }).then(function () { _tplApplying = false; }, function (e) { _tplApplying = false; throw e; });
}
function tplSheet(targets, manage) {
  var summary = targets.length
    ? '应用到 ' + targets.length + ' 台 · ' + targets.slice(0, 3).map(function (d) { return esc(d.name || d.mac); }).join('、') + (targets.length > 3 ? ' 等' : '') + '。模板会替换限速和弱网设置。'
    : '请从设备卡打开模板，或在批量模式勾选目标设备。';
  var templates = S.templates.slice();
  var rows = templates.map(function (t, i) {
    return '<div class="row" style="padding:10px 2px">' + gi(['green', 'blue', 'orange', 'purple', 'red', 'cyan'][i % 6], 'star') +
      '<button class="tx" data-tpl-i="' + i + '" style="text-align:left"><div class="t">' + esc(t.name) + '</div><div class="s">' + esc(tplDesc(t)) + '</div></button>' +
      '<button class="linkish" data-tpl-edit="' + i + '">编辑</button></div>';
  }).join('');
  sheet('<h3>' + (manage ? '限速模板' : '应用模板') + '</h3><div class="sub">' + summary + '</div>' +
    '<div class="rows">' + rows + '</div><div class="btns" style="margin-top:12px"><button class="btn sec press" data-close>关闭</button><button class="btn pri press" id="tpl-new">' + ico('edit') + '新建模板</button></div>', { tall: true });
  $$('#sheet [data-tpl-i]').forEach(function (b) {
    b.onclick = function () {
      var t = templates[+b.getAttribute('data-tpl-i')];
      if (!targets.length) { toast('没有可应用的设备', 'warn'); return; }
      var current = targets.map(function (d) { return devBy(d.mac); });
      if (current.some(function (d, i) { return !d || !!d.sim !== !!targets[i].sim; })) {
        toast('设备列表已变化，请重新选择设备', 'warn'); return;
      }
      closeSheet(); applyTemplate(current, t);
    };
  });
  $$('#sheet [data-tpl-edit]').forEach(function (b) { b.onclick = function () { tplEditor(templates[+b.getAttribute('data-tpl-edit')], targets); }; });
  $('#tpl-new').onclick = function () { tplEditor(null, targets); };
}
function tplEditor(t, targets) {
  var n = t || { name: '', down: 0, up: 0, delay: 0, jitter: 0, loss: 0 };
  function fld(lb, id, v, u, step) { return '<label class="field">' + lb + '<span class="box"><input id="' + id + '" type="number" min="0" step="' + (step || 1) + '" placeholder="0" value="' + (v || '') + '"><span class="u">' + u + '</span></span></label>'; }
  sheet('<h3>' + (t ? '编辑模板' : '新建模板') + '</h3><div class="sub">限速单位 MB/s，0 或留空 = 不限</div>' +
    '<div style="display:grid;gap:10px"><label class="field">名称<span class="box"><input id="te-name" maxlength="24" value="' + esc(n.name) + '" style="font-family:var(--font)"' + (t ? ' readonly' : '') + '></span></label>' +
    '<div class="grid2">' + fld('下行', 'te-down', mbpsToMBs(n.down), 'MB/s', 0.000125) + fld('上行', 'te-up', mbpsToMBs(n.up), 'MB/s', 0.000125) + '</div>' +
    '<div class="grid2" style="grid-template-columns:1fr 1fr 1fr">' + fld('延迟', 'te-delay', n.delay, 'ms') + fld('抖动', 'te-jitter', n.jitter, 'ms') + fld('丢包', 'te-loss', n.loss, '%', 0.01) + '</div></div>' +
    '<div class="btns" style="margin-top:14px">' + (t ? '<button class="btn dan press" id="te-del">删除</button>' : '<button class="btn sec press" id="te-back">返回</button>') + '<button class="btn pri press" id="te-save">保存</button></div>');
  if ($('#te-back')) $('#te-back').onclick = function () { tplSheet(targets); };
  $('#te-save').onclick = function () {
    var nt = { name: $('#te-name').value.trim(), down: mbsToMbps(fieldNumber($('#te-down'))), up: mbsToMbps(fieldNumber($('#te-up'))),
      delay: fieldNumber($('#te-delay')), jitter: fieldNumber($('#te-jitter')), loss: fieldNumber($('#te-loss')) };
    var issue = rateIssue(nt.down, nt.up, 'template') || delayIssue(nt.delay, nt.jitter, nt.loss);
    if (issue) { toast(issue, 'err'); return; }
    if (!nt.name || /[\\"\n\r\t]/.test(nt.name)) { toast('模板名不能为空，也不能含引号/反斜杠', 'err'); return; }
    saveTemplate(nt).then(function () { tplSheet(targets); });
  };
  if ($('#te-del')) $('#te-del').onclick = function () { deleteTemplate(n.name).then(function () { tplSheet(targets); }); };
}
function persistLocalTemplates() { LS.set('hnc.templates', JSON.stringify(S.templates)); }
function saveTemplate(nt) {
  var i = S.templates.findIndex(function (x) { return x.name === nt.name; });
  if (i >= 0) S.templates[i] = nt; else S.templates.push(nt);
  persistLocalTemplates();
  return api.action('template_set', { name: nt.name, down_mbps: trim0(nt.down.toFixed(3)), up_mbps: trim0(nt.up.toFixed(3)), delay_ms: nt.delay, jitter_ms: nt.jitter, loss_pct: trim0(nt.loss.toFixed(2)) })
    .then(function () { toast('模板「' + nt.name + '」已保存'); }, function (e) { toast('已存到本机，但后端保存失败：' + errText(e), 'warn'); });
}
function deleteTemplate(name) {
  S.templates = S.templates.filter(function (x) { return x.name !== name; });
  if (!S.templates.length) S.templates = DEFAULT_TEMPLATES.slice();
  persistLocalTemplates();
  return api.action('template_del', { name: name }).then(function () { toast('模板已删除'); }, function (e) { toast('本机已删除，后端删除失败：' + errText(e), 'warn'); });
}

/* ═════════════════════ 全局操作 ═════════════════════ */
function globalRefresh(msg, tone, blockSummary) {
  var read = blockSummary ? readDeviceBlocks(true) : loadLiveAndDevices(undefined, null, { snapshot: true });
  return Promise.all([read.catch(function () { return null; }), loadAppLimits().catch(function () { return null; })]).then(function (results) {
    var snapshot = results[0], stale = !snapshot || !results[1];
    if (blockSummary) {
      var report = blockSummary(snapshot);
      msg = report.text; tone = report.tone;
    }
    stale = stale || !!(S.devicesStale || S.rulesStale || S.appLimitsStale);
    if (S.page === 'devices') { renderDevList(false); if (!stale) resetCleanDevInputs(); paintHero(true); paintFresh(); }
    if (stale) toast((typeof msg === 'string' ? msg + ' · ' : '') + (blockSummary ? '状态读取失败，请刷新设备列表' : '状态刷新失败，请重试'), tone === 'err' ? 'err' : 'warn');
    else if (msg) toast(typeof msg === 'function' ? msg() : msg, tone);
    return !stale;
  });
}
// 离线清理的范围与设备列表相同。折叠不改变筛选范围，模拟设备不参与。
var cleaningOffline = false;
function offlineTargets() {
  return visibleDevs().filter(function (d) { return !d.online && !d.sim; }).map(function (d) { return d.mac; }).sort();
}
function cleanupSnapshot(raw) {
  if (!raw || raw.ok === false || typeof raw.cleanup_revision !== 'string' || !/^[0-9a-f]{64}$/.test(raw.cleanup_revision)) return null;
  var rows = Object.create(null);
  if (raw.devices.some(function (d) {
    var mac = String(d.mac).toLowerCase();
    if (rows[mac] || typeof d.online !== 'boolean' || typeof d.cleanup_has_entry !== 'boolean' ||
        (d.sim != null && typeof d.sim !== 'boolean')) return true;
    rows[mac] = d;
    return false;
  })) return null;
  return { revision: raw.cleanup_revision, rows: rows,
    allowRules: raw.hotspot_active === true && !raw.sim && !raw.sim_active && !simOn() };
}
// 回执中的目标、计数与规则删除数均须能和确认时的快照一一对应。
function offlineReceipt(r, before, ids, rules) {
  if (!r || r.ok !== true || r.status !== 'verified' || !r.steps || r.steps.cleanup !== 'verified' || typeof r.detail !== 'string') return null;
  var dt = detailJSON(r);
  if (!dt || dt.ok !== true || !Array.isArray(dt.hidden) ||
      [dt.removed, dt.rules_removed, dt.kept_with_rules, dt.skipped_online, dt.protected].some(function (n) {
        return !Number.isInteger(n) || n < 0 || n > ids.length;
      }) || dt.removed !== dt.hidden.length || dt.removed + dt.kept_with_rules + dt.skipped_online + dt.protected !== ids.length) return null;
  var seen = Object.create(null), deleted = 0;
  if (dt.hidden.some(function (mac) {
    if (typeof mac !== 'string' || seen[mac] || ids.indexOf(mac) < 0) return true;
    seen[mac] = true;
    if (before.rows[mac].cleanup_has_entry) deleted++;
    return false;
  }) || dt.rules_removed !== deleted || deleted > (rules ? 4 : 0)) return null;
  return dt;
}
function doCleanOffline() {
  if (cleaningOffline) { toast('正在核对离线设备，请稍候', 'warn'); return; }
  if (S.devicesStale || S.rulesStale || !backgroundReadsAllowed()) { toast('设备或规则暂不可读，请刷新后再清理', 'warn'); return; }
  var ids = offlineTargets(), targets = ids.join(','), gen = api.writeGen, view = S.cleanupView;
  var query = S.q, filter = S.filter, pill = S.qpill;
  if (!ids.length) { toast('当前筛选中没有可清理的离线设备'); return; }
  if (ids.length > 128) { toast('每次最多清理 128 台，请用搜索或筛选缩小范围', 'warn'); return; }
  function current(version) {
    return S.page === 'devices' && S.cleanupView === view && S.q === query && S.filter === filter && S.qpill === pill &&
      backgroundReadsAllowed() && !api.writeInFlight && api.writeGen === version;
  }
  var before, rules, submitted = false;
  function check(raw) {
    var snap = cleanupSnapshot(raw);
    if (!snap) throw new Error('当前后端不支持安全清理或设备快照不完整，请刷新核对');
    if (!current(gen) || targets !== offlineTargets().join(',') || (before && snap.revision !== before.revision) ||
        ids.some(function (mac) {
          var row = snap.rows[mac];
          return !row || row.online || row.sim || (before && row.cleanup_has_entry !== before.rows[mac].cleanup_has_entry);
        })) throw new Error('筛选、设备或规则已变化，请重新确认');
    return snap;
  }
  function ask(raw) {
    before = check(raw);
    var count = ids.filter(function (mac) { return before.rows[mac].cleanup_has_entry; }).length;
    var names = ids.map(function (mac) { return esc(devBy(mac).name) + ' · ' + esc(mac); });
    var extra = count ? '<label class="cb"><input type="checkbox" id="co-rules"' + (before.allowRules ? '' : ' disabled') +
      '> 永久删除可安全撤销的离线限速规则和无控制的设备规则行</label>' +
      '<div class="note warn">' + (before.allowRules ? '每次最多删除 4 台的规则。' : '删除规则需开启热点并退出模拟。') +
      '弱网、SQM、黑白名单、配额和应用控制等保留。</div>' : '';
    return confirmSheet('清理离线设备', '当前筛选有 ' + ids.length + ' 台非模拟离线设备，其中 ' + count +
      ' 台有规则记录。默认仅在本页隐藏无规则的设备，保留配置和备注。设备重连、添加规则或重开页面后恢复显示。' +
      '<details><summary>核对设备名单</summary><div style="max-height:20vh;overflow:auto;overflow-wrap:anywhere">' + names.join('<br>') + '</div></details>', '确认清理', {
      extra: extra, read: function () { var c = $('#co-rules'); return { rules: !!(c && !c.disabled && c.checked) }; }
    });
  }
  function verify(r, e) {
    var version = api.writeGen, dt = !e && offlineReceipt(r, before, ids, rules);
    // 失败、超时或部分执行也只回读，不自动重放删除。
    return loadDevices(version, true).catch(function () { return null; }).then(function (raw) {
      var after = cleanupSnapshot(raw);
      if (!dt || !after || !current(version) || (dt.rules_removed > 0) !== (after.revision !== before.revision)) {
        var part = r && r.status === 'partial';
        var why = r && (part || !r.ok) && typeof r.detail === 'string' && !/^\s*[\[{]/.test(r.detail) && r.detail ||
          r && r.error || (e && e.message);
        if (r && r.error === 'unknown action') why = '当前后端不支持安全清理，请更新并刷新页面';
        toast((part ? '部分操作未完成' : '清理结果未核实') + '，本页未隐藏' + (!after ? '，读回失败' : '') +
          (why ? ' · ' + String(why).slice(0, 120) : '，请刷新核对'), 'warn');
        return;
      }
      var candidates = Object.create(null);
      dt.hidden.forEach(function (mac) {
        if (after.rows[mac]) candidates[mac] = { seen: num(before.rows[mac].last_seen) };
      });
      var kept = activeOfflineMarks(candidates);
      if (Object.keys(kept || {}).length !== Object.keys(candidates).length) {
        toast('设备或控制状态已变化，本页未隐藏，请核对最新规则', 'warn');
        return;
      }
      if (kept) S.hiddenOffline = Object.assign(S.hiddenOffline || Object.create(null), kept);
      dt.hidden.forEach(function (mac) {
        delete S.picked[mac]; delete S.open[mac]; if (S.sel === mac) S.sel = '';
      });
      toast('本页隐藏 ' + Object.keys(candidates).length + ' 台' +
        (dt.rules_removed ? ' · 删除 ' + dt.rules_removed + ' 台的规则' : '') +
        (dt.kept_with_rules + dt.protected ? ' · 保留 ' + (dt.kept_with_rules + dt.protected) + ' 台' : '') +
        (dt.skipped_online ? ' · 跳过已上线 ' + dt.skipped_online + ' 台' : ''));
    });
  }
  function finish(e) {
    cleaningOffline = false;
    if (S.page === 'devices') renderDevices(false);
    if (e) toast(submitted ? '清理结果未核实，请刷新核对' : '未提交 · ' + errText(e), 'warn');
  }
  cleaningOffline = true;
  return loadDevices(gen, true).then(ask).then(function (choice) {
    if (!choice) return;
    rules = choice.rules;
    return loadDevices(gen, true).then(function (raw) {
      var latest = check(raw);
      if (rules && (!before.allowRules || !latest.allowRules)) throw new Error('当前不能删除规则，请开启热点并退出模拟');
      submitted = true;
      // 即便回读后服务回退，旧版也只会拒绝新动作。不能回退到会忽略名单的旧清理入口。
      return api.action('cleanup_offline_confirmed', { targets: targets, revision: before.revision, include_rules: rules ? '1' : '0' })
        .then(function (r) { return verify(r); }, function (e) { return verify(e.body, e); });
    });
  }).then(finish, finish);
}
function doRelease() {
  confirmSheet('释放并重启资源', '将停止服务并清理限速和防火墙规则，热点可能断流。清理失败时不会自动重启，请在本机查看服务日志。', '释放并重启').then(function (ok) {
    if (!ok) return;
    var session = S.dpiSession;
    api.action('cleanup_all', {}, { timeout: 30000, maxTime: 28 }).then(function () {
      if (session !== S.dpiSession) return;
      toast('已提交释放请求，10 秒后检查后端…');
      // 避免上次连接的延时检查覆盖新一轮重连或写操作。
      function current() { return session === S.dpiSession && backgroundReadsAllowed() && !api.writeInFlight; }
      setTimeout(function () {
        if (!current()) return;
        api.get('/api/health').then(function (health) {
          if (!current()) return;
          if (!health || health.status !== 'ok') throw new Error('未能确认后端状态');
          toast('后端可连接');
          boot(true);
        }).catch(function (e) {
          if (!current()) return;
          S.connected = false; S.bootErr = errText(e); stopSSE(); stopSlowPolls();
          invalidateDpiSession('已断开连接，等待重新读取');
          if (S.page === 'devices') renderDevices(false);
        });
      }, 10000);
    }).catch(function (e) { if (session === S.dpiSession) toast(errText(e), 'err'); });
  });
}
// 安全设置分开核对配置文件和防火墙。旧版可能仅返回脚本末行，不能据此推断实际转发效果。
function filterFeedback(label, result, error, matches, pending, sim) {
  var r = result || error && error.body || {}, steps = r.steps || {};
  var detail = String(r.detail || ''), status = r.status || '', fw = steps.firewall;
  var answer = function (text, tone, saved) { return { text: label + ' · ' + text, tone: tone, saved: !!saved }; };
  var fault = error ? errText(error) : detail;
  if (error && (r.error === 'sync_busy' || r.error === 'repair_busy')) return answer(fault, 'warn');
  if (steps.config === 'failed' || status === 'failed') return answer('配置未保存 · ' + fault, 'err');
  if (matches === false) return answer('配置回读与请求不一致，请核对当前设置' + (fault ? ' · ' + fault : ''), 'warn');
  if (matches !== true) return answer((steps.config === 'verified' ? '配置已保存，' : '') + '当前状态未确认，请重新读取' + (fault ? ' · ' + fault : ''), 'warn');
  if (sim && !error) return answer('已更新模拟配置', 'ok', true);
  if (steps.config === 'unknown') return answer('配置已变化，执行结果未确认', 'warn');
  if (status === 'partial' || fw === 'failed' || fw === 'partial' || fw === 'unknown' || /=partial\b/.test(detail)) {
    var why = fw === 'partial' || /=partial\b/.test(detail) ? '防火墙仅部分生效' :
      fw === 'failed' ? '防火墙同步失败' : '防火墙同步未核验';
    if (steps.global === 'pending') why += '，全局规则待同步';
    return answer((steps.config === 'verified' ? '配置已保存，' : '已读回配置，') + why, 'warn', steps.config === 'verified');
  }
  if (error) return answer('已读回配置，提交结果未确认 · ' + fault, 'warn');
  if (status === 'pending_sync' || fw === 'pending' || pending || /=pending\b/.test(detail)) {
    return answer('配置已保存，防火墙待同步', 'warn', true);
  }
  if (status === 'verified' && steps.config === 'verified' && fw === 'verified') return answer('配置与防火墙规则已核验', 'ok', true);
  if (fw === 'skipped' || /no change/.test(detail)) return answer('配置未变化，本次未重放规则', 'warn', true);
  return answer('已读回配置，防火墙未核验', 'warn', true);
}
function runFilterChange(action, params, label, read, inspect) {
  var result, error;
  var load = function () {
    var gen = api.writeGen;
    return read().then(function (r) { return gen === api.writeGen && !api.writeInFlight ? r : null; });
  };
  return api.action(action, params).then(function (r) { result = r; }, function (e) { error = e; })
    .then(function () {
      if (error && error.body && /^(sync|repair)_busy$/.test(error.body.error)) return null;
      return readAfterSettingChange(load);
    }).then(function (r) {
      var state = r && inspect(r) || {};
      var f = filterFeedback(label, result, error, state.matches, state.pending, state.sim);
      if (result && result.ok === true && typeof result.undo_token === 'string') f.undoToken = result.undo_token;
      return f;
    }, function (e) { return filterFeedback(label, result, error || e, null); });
}
function presentFilterChange(f, undo) {
  if (f.saved && undo) undoToast(f.text, undo, { kind: f.tone });
  else toast(f.text, f.tone);
  return f.saved;
}
function deviceFilterChange(d, action, params, label, el, undo) {
  var mac = d.mac;
  if (S.busy[mac] || S.devicesStale || S.rulesStale || !devBy(mac) || !!devBy(mac).sim !== !!d.sim ||
      (action !== 'device_whitelist_set' && appControlsMissing(devBy(mac), S.appTime[mac]))) {
    toast('请先刷新设备和规则状态', 'warn'); refreshCard(mac); return Promise.resolve(false);
  }
  var wl = action === 'device_whitelist_set', on = params.enabled === 'true';
  var check = function () {
    var now = devBy(mac);
    if (S.devicesStale || S.rulesStale || !now || !!now.sim !== !!d.sim || (!wl && now.appControlsUnknown)) return {};
    var matches;
    if (wl) matches = now.wl === on;
    else if (action === 'category_block_set') matches = now.cblocks.some(function (b) { return b.category === params.category; }) === on;
    else {
      var limit = now.atl.filter(function (l) { return l.app_id === params.app_id; })[0];
      matches = action === 'app_time_limit_del' ? !limit : !!limit && num(limit.minutes) === num(params.minutes);
    }
    return { matches: matches, pending: !wl && now.appControlsPending, sim: now.sim };
  };
  setBusy(mac, true); freezeList(5600);
  var task = runFilterChange(action, Object.assign({ mac: mac }, params), label, loadDevices, check);
  var release = function () {
    setBusy(mac, false); refreshCard(mac); updateStatsCounters(); freezeList(5600);
  };
  return busyWhile(el, task).then(function (f) {
    release();
    if (!wl) loadAppTime(mac, true);
    return presentFilterChange(f, undo && function () {
      if (!check().matches) { toast('规则已变化，请重新核对', 'warn'); return false; }
      return undo();
    });
  }, function (e) { release(); toast(errText(e), 'err'); return false; });
}
function deviceWhitelist(d, on, el, reverting) {
  return deviceFilterChange(d, 'device_whitelist_set', { enabled: String(on) },
    d.name + (on ? ' · 加入白名单' : ' · 移出白名单'), el,
    reverting ? null : function () { return deviceWhitelist(d, !on, null, true); });
}
function categoryBlock(d, category, on, el, reverting) {
  return deviceFilterChange(d, 'category_block_set', { category: category, enabled: String(on) },
    (on ? '设置' : '清除') + '「' + catLabel(category) + '」类别封锁', el,
    reverting ? null : function () { return categoryBlock(d, category, !on, null, true); });
}
function applyWhitelistMode(on, el, reverting) {
  if (S.cfgError || !S.cfg || typeof S.cfg.whitelist_mode !== 'boolean' || S.cfg.whitelist_mode === on) {
    toast('白名单模式已变化，请重新核对', 'warn');
    if (S.page === 'devices') renderDevices(false);
    return Promise.resolve(false);
  }
  var task = runFilterChange('whitelist_set', { enabled: String(on) }, '全局白名单' + (on ? '开启' : '关闭'),
    loadConfig, function (c) { return { matches: c.whitelist_mode === on }; });
  return busyWhile(el, task).then(function (f) {
    var sw = $('[data-act="wl-mode"]');
    if (sw) sw.setAttribute('aria-checked', S.cfgError ? 'mixed' : String(S.cfg.whitelist_mode));
    if (S.page === 'devices' && S.cfgError) renderDevices(false);
    return presentFilterChange(f, reverting ? null : function () {
      return applyWhitelistMode(!on, $('[data-act="wl-mode"]'), true);
    });
  });
}
function setWhitelistMode(on, el) {
  var commit = function () { return applyWhitelistMode(on, el, false); };
  if (!on) { commit(); return; }
  var wlCnt = S.devices.filter(function (d) { return d.wl && !d.sim; }).length;
  var simWlCnt = S.devices.filter(function (d) { return d.wl && d.sim; }).length;
  if (el) el.setAttribute('aria-checked', 'false');
  if (wlCnt <= 0) {
    toast(simWlCnt > 0 ? '模拟设备不计入真实白名单，请先将至少 1 台真实设备加入白名单' : '请先将至少 1 台真实设备加入白名单', 'warn');
    return;
  }
  confirmSheet('开启白名单模式？', '当前白名单共 ' + wlCnt + ' 台真实设备。开启后，未在白名单的设备将立即断网，确定要开启吗？', '确认开启').then(function (ok) {
    if (!ok) {
      if (el) el.setAttribute('aria-checked', 'false');
      return;
    }
    commit();
  });
}

(function bindDevHostEntryDelegate() {
  if (typeof document === 'undefined' || document.__devHostEntryBound) return;
  document.__devHostEntryBound = true;
  document.addEventListener('click', function (ev) {
    var t = typeof evEl === 'function' ? evEl(ev) : (ev && ev.target);
    if (!t || typeof t.closest !== 'function') return;
    var btn = t.closest('[data-dev-host-jump]');
    if (!btn) return;
    ev.preventDefault();
    var md = btn.getAttribute('data-dev-host-jump') || 'live';
    if (typeof haptic === 'function') haptic(8);
    if (typeof window.openV6Subtab === 'function') {
      window.openV6Subtab('host', { mode: md });
    } else if (typeof go === 'function') {
      go('vector');
    }
  });
})();
