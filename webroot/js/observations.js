/* HNC WebUI · observations.js
 * 设备、护航和设置共用应用与分析的读数、反馈和状态。
 * HTTP 下两页的视图脚本按需加载。请求序号和缓存只在这里初始化，
 * 避免重试时迟到的脚本覆盖进行中的请求或重复注册监听器。 */
'use strict';

S.studio = null; S.studioRecipeOpen = false;
if (S.appsSub !== 'active' && S.appsSub !== 'rules') S.appsSub = 'active';
var studioRead;
var selfConnSeq = 0;
var exportListSeq = 0;
S.disc = null; S.discSel = null; S.discForm = null;

S.stats = { today: null, week: null, month: null };
var statsReads = {}, statsErrors = {};
S.puPeriod = 'cycle'; S.pu = {};
var puRead;
var focusChartPick = null;
S.appUsage = {};
var usageWindowReads = {};
var statsRefreshSeq = 0, puRefreshSeq = 0;
var dpiProbeRead = null;
S.dpiUnk = {};

// 重连不会改变写入代次或日期。释放旧请求槽，避免新连接复用旧响应或短时缓存。
// 套餐编辑框的基准保留至新配置读回，避免重连中途抹掉正在编辑的值。
function invalidateReportReads() {
  appsRead = null;
  usageWindowReads = {};
  S.dpiHist = {}; S.dpiUnk = {};
  S.onlineRead = null; S.onlineMin = {}; S.onlineDate = ''; S.onlinePending = false; S.onlineStatus = '';
  invalidateBillingReads();
}

// 日期、账期和模拟环境都决定账单内容。缓存与正在读取的请求必须同时失效。
function invalidateBillingReads() {
  puRead = S.usageRequest = null;
  atBusy = {}; S.appTime = {};
  statsRefreshSeq++; puRefreshSeq++;
  statsReads = {}; statsErrors = {};
  S.stats = { today: null, week: null, month: null };
  S.statsStatus = S.statsInfo = null;
  S.pu = {}; S.appUsage = {};
  S.usage = null; S.usageUnavailable = false; S.usageNotice = '';
  S.billingDate = ''; S.usageAt = 0;
  Object.keys(usageWindowReads).forEach(function (key) {
    if (key.indexOf('/api/app_usage/') === 0) delete usageWindowReads[key];
  });
}

function simulationUsageChanged() {
  invalidateReportReads();
  if (reportsReady && $('#pu-body')) {
    paintPU(); paintStatsApps();
    var rank = $('#pu-dev-rank');
    if (rank) morph(rank, hsMonthRankHtml());
  }
  // 关闭回执可能在切入 DPI 历史后到达。先撤下上一模式的内容，
  // 若已退到后台，就由回到前台的进入回调读取新历史。
  if (reportsReady && S.page === 'stats' && S.aseg === 'dpi') {
    paintDpiHist(); paintUnkTraffic();
    if (document.hidden) statsEntryPending = true;
    else if (!enterT && backgroundReadsAllowed()) loadDpi(true);
    return;
  }
  if (!backgroundReadsAllowed()) return;
  if (S.page === 'devices') { loadOnlineHours(); loadUsage(); }
  if (reportsReady && S.page === 'stats' && S.aseg === 'stats') refreshBilling(true);
}

// 设备详情与分析页共用的历史数据展示规则。
var HIST_COLORS = ['#007AFF', '#AF52DE', '#34C759', '#FF9500', '#FF2D55', '#32ADE6', '#5856D6', '#8E8E93'];
function fmtN(n) { n = num(n); return n >= 1e6 ? (n / 1e6).toFixed(2) + 'M' : n >= 1e4 ? (n / 1e3).toFixed(1) + 'K' : String(Math.round(n)); }
function guessSuffix(host) {
  host = String(host || '').toLowerCase().replace(/^\*\.?/, '').replace(/:\d+$/, '').replace(/\.$/, '');
  var parts = host.split('.').filter(Boolean); if (parts.length <= 2) return host;
  var two = parts.slice(-2).join('.');
  return /^(com|net|org|gov|edu)\.cn$|^co\.(uk|jp)$|^com\.(au|br|hk|tw)$|^(ne|or)\.jp$/.test(two) ? parts.slice(-3).join('.') : two;
}

function counts() {
  var known = S.connected && S.devLoaded && !S.devicesStale && !S.rulesStale;
  return [['online', '在线设备'], ['limitOn', '限速配置'], ['hasDelay', '弱网配置'], ['blocked', '封锁配置']].map(function (item) {
    return [known ? S.devices.filter(function (d) { return d[item[0]]; }).length : '—', item[1]];
  });
}
function updateStatsCounters() {
  var values = counts();
  $$('#p-stats [data-cnt]').forEach(function (el, i) {
    var c = values[i]; if (!c) return;
    if (typeof c[0] === 'number') tween(el, c[0], 0);
    else {
      if (el._twRaf) { cancelAnimationFrame(el._twRaf); el._twRaf = 0; }
      el.textContent = c[0];
    }
  });
}

function loadUsageWindow(path, cache, days, force) {
  var key = path + '/' + days, stamp = new Date().toDateString(), c = cache[days], gen = api.writeGen;
  var old = usageWindowReads[key], dpi = path === '/api/dpi_history';
  if (!force && old && old.gen === gen && old.stamp === stamp) return old.promise;
  var ttl = dpi ? 300000 : path === '/api/dpi_unknown' ? 120000 : 60000;
  if (!dpi && c && c.d && /^(partial|unavailable)$/.test(c.d.history_status)) ttl = 15000;
  if (dpi && c && c.d && (c.d.history_status !== 'available' || !(c.d.sample_count > 0))) ttl = 15000;
  if (c && !force && !(c.d && c.d.clock_pending) && c.dk === stamp && Date.now() >= c.at && Date.now() - c.at < ttl) return Promise.resolve(c.d);
  var slot = usageWindowReads[key] = { gen: gen, stamp: stamp };
  var save = function (r, err) {
    // 同一时间窗只接受最近的刷新。较早的成功不应覆盖断线或服务重启后的错误。
    if (usageWindowReads[key] !== slot) return null;
    delete usageWindowReads[key];
    if (gen !== api.writeGen || api.writeInFlight || stamp !== new Date().toDateString()) err = '状态已变化，请刷新历史数据';
    if (err || !r || r.ok === false || typeof r !== 'object') {
      cache[days] = { at: 0, dk: '', d: null, err: err || '历史数据不可读' };
      return null;
    }
    cache[days] = { at: Date.now(), dk: stamp, d: r };
    return r;
  };
  slot.promise = api.get(path, { days: days }, { timeout: path === '/api/dpi_unknown' ? 10000 : 12000 }).then(function (r) { return save(r); },
    function (e) { return save(null, path === '/api/dpi_unknown' && e && e.status === 404 ? '当前后端还不支持（需要新版 hnc_httpd）' : errText(e)); });
  return slot.promise;
}
function loadAppUsage(days, force) {
  return loadUsageWindow('/api/app_usage', S.appUsage, days, force);
}

// 三个接口使用同一历史来源。readable 只说明此刻能否读连接表，不抹去已保存的历史。
function appHistoryReading(r) {
  var status = r && r.history_status;
  var reasons = { events_lost: '曾丢失连接事件，流量和时长可能少计', aliases_unavailable: '设备归属不可用', invalid_day: '日期记录异常', read_failed: '历史读取失败',
    writer_failed: '日表写入失败，流量和时长可能少计', unknown_destinations_incomplete: '旧记录中部分去向无法区分模拟流量，已从列表省略' };
  if (r && r.history_reason === 'events_lost' && Array.isArray(r.event_loss) && r.event_loss.length &&
      r.event_loss.every(function (gap) { return gap && typeof gap.time_mac === 'string' && gap.time_mac; })) {
    reasons.events_lost = '部分连接的活跃时长无法核实，时长可能少计';
  }
  var reason = r && Object.prototype.hasOwnProperty.call(reasons, r.history_reason) ? ' · ' + reasons[r.history_reason] : '';
  var commits = r && r.history_last_commit;
  var dates = commits && typeof commits === 'object' ? Object.keys(commits).filter(function (d) { return /^\d{8}$/.test(d); }).sort() : [];
  if (dates.length) {
    if (r.history_reason !== 'writer_failed') reason += ' · ' + reasons.writer_failed;
    var last = commits[dates[dates.length - 1]];
    if (Number.isSafeInteger(last) && last > 0) {
      var saved = new Date(last * 1000);
      if (Number.isFinite(saved.getTime())) reason += ' · 上次保存于 ' + saved.toLocaleString();
    }
  }
  var c = r && r.coverage, coverage = '';
  if (c && Number.isInteger(c.total_days) && c.total_days > 0 && c.total_days <= 31 &&
      Number.isInteger(c.covered_days) && c.covered_days >= 0 && c.covered_days <= c.total_days &&
      (r.days == null || r.days === c.total_days)) {
    coverage = '样本覆盖 ' + c.covered_days + '/' + c.total_days + ' 天';
    if (Array.isArray(c.zero_dates) && c.zero_dates.length) coverage += ' · 零值 ' + c.zero_dates.length + ' 天';
    if (Array.isArray(c.missing_dates) && c.missing_dates.length) coverage += ' · 无样本 ' + c.missing_dates.length + ' 天';
    if (Array.isArray(c.error_dates) && c.error_dates.length) {
      var writes = dates.filter(function (date) { return c.error_dates.indexOf(date) >= 0; }).length;
      if (writes && r.history_reason !== 'writer_failed') {
        coverage += ' · 异常 ' + c.error_dates.length + ' 天，其中写入异常 ' + writes + ' 天';
      } else {
        coverage += (r.history_reason === 'writer_failed' ? ' · 写入异常 ' : ' · 读取异常 ') + c.error_dates.length + ' 天';
      }
    }
  }
  var suffix = coverage ? ' · ' + coverage : '';
  if (!r || r.ok === false || (status && !/^(available|partial|empty)$/.test(status))) {
    return { unavailable: true, note: '应用历史不可用' + reason + suffix };
  }
  if (status === 'partial') return { partial: true, note: '部分记录 · 仅汇总已读取的样本' + reason + suffix };
  if (status === 'empty' || (coverage && !c.covered_days)) return { empty: true, note: '暂无应用历史样本' + suffix };
  return { coverage: coverage };
}

// DPI 历史只含可见的握手样本。完整性、样本数与实际业务流量分别判断。
function dpiHistoryReading(r) {
  var status = r && r.history_status;
  var reasons = { aliases_unavailable: '设备归属不可用', writer_failed: '采集器写入异常', read_failed: '历史读取失败', invalid_row: '部分记录异常', truncated: '数据被截断' };
  var reason = r && Object.prototype.hasOwnProperty.call(reasons, r.history_reason) ? ' · ' + reasons[r.history_reason] : '';
  var missing = { warn: true, note: 'DPI 历史暂不可用' + reason };
  if (!r || r.ok === false || (status && !/^(available|partial|empty)$/.test(status))) return missing;
  if (status === 'empty') return { note: '暂无可用的 DPI 历史样本' };
  var valid = function (n) { return Number.isFinite(n) && n >= 0; };
  if (!valid(r.total_rx) || !valid(r.total_tx)) return missing;
  var total = r.total_rx + r.total_tx, count = r.sample_count;
  if (!status && !total) return { note: '旧版未报告 DPI 历史样本是否可用' };
  if (!Number.isFinite(total) || (status && !(Number.isInteger(count) && count > 0))) return missing;
  var rowsOK = function (rows) {
    return Array.isArray(rows) && rows.every(function (row) { return row && valid(row.rx) && valid(row.tx); });
  };
  var apps = rowsOK(r.by_app) ? r.by_app : null;
  var hours = rowsOK(r.by_hour) && r.by_hour.length <= 24 ? r.by_hour : null;
  var partial = status === 'partial' || !!reason || !hours || !apps;
  var note = partial ? '仅汇总已读取的 DPI 历史样本' + reason : 'DPI 历史样本';
  if (!status) note += ' · 旧版未报告完整性';
  if (!total) note += ' · 样本合计 0 B';
  return { total: total, apps: apps || [], hours: hours || [], warn: partial || !status, note: note };
}

// 文字和柱共用时间桶的列号。首尾始终保留，24 小时的中点是 12:00。
function timeTicks(n, label) {
  var count = n >= 16 ? 5 : Math.min(n, 3), ticks = '';
  for (var k = 0; k < count; k++) {
    var i = k === count - 1 ? n - 1 : Math.floor(k * n / (count - 1));
    ticks += '<span' + (count === 5 && k % 2 ? ' class="axis-extra"' : '') +
      ' style="grid-column:' + (i + 1) + '">' + esc(label(i)) + '</span>';
  }
  return ticks;
}

function miniHourChart(hours, view) {
  var values = hours.map(function (h) { return view === 'app' ? num(h.up) + num(h.down) : h.rx + h.tx; });
  var max = Math.max.apply(null, values) || 1;
  return '<div class="mini-bars" data-mkey="dh-hr-bars">' + hours.map(function (h, i) {
    var value = values[i], missing = h.sampled === false;
    var title = i + ':00 · ' + (missing ? '暂无采样' : bytes(value));
    var height = !missing && value > 0 ? Math.max(1.5, value / max * 100) : 0;
    return '<i data-mkey="mb:' + i + '" role="img" aria-label="' + title + '" title="' + title +
      '" style="height:' + height.toFixed(1) + '%;animation-delay:' + i * 15 + 'ms"></i>';
  }).join('') + '</div><div class="mini-axis" data-mkey="dh-hr-ax">' +
    timeTicks(hours.length, function (i) { return view === 'device' && !i ? '0 时' : String(i); }) + '</div>';
}

function loadDisc() {
  var accept = statusReader();
  return api.getSafe('/api/discover', null, null).then(function (r) {
    if (!accept('discReadSeq') || !r || !r.ok) return;
    S.disc = r;
    // 数据可能先于分析视图返回，初次渲染会直接读取 S.disc。
    if (typeof paintDiscEntry === 'function') paintDiscEntry();
    if (S.discOpen && typeof paintDiscSheet === 'function') paintDiscSheet();
  });
}

function studioCurMode() {
  var st = S.studio || {}, cap = st.capture || {}, self = S.self || {};
  if (cap.mode === 'smart_screen' || cap.mode === 'lease_15m' || cap.mode === 'off') return cap.mode;
  if (num(cap.lease_rem_sec) > 0) return 'lease_15m';
  if (cap.enabled === true || self.enabled === true) return 'smart_screen';
  return cap.enabled === false ? 'off' : '';
}

// 工作台有独立的状态读取。复读同一份报告不能延长接口状态的有效期。
function studioExpired() {
  var st = S.studio;
  if (!st) return false;
  var elapsed = S.studioReadAt ? (Date.now() - S.studioReadAt) / 1000 : 0;
  var checked = dpiServerNow(), stamp = st.generated_at, cap = st.capture || {};
  if (elapsed < -5 || elapsed > 90) return true;
  if (stamp != null && (!Number.isSafeInteger(stamp) || stamp <= 0 || checked - stamp > 90)) return true;
  var now = Math.max(checked, (stamp || 0) + Math.max(0, Math.floor(elapsed)));
  if (cap.mode === 'lease_15m' && cap.lease_rem_sec > 0 && (stamp ? now - stamp : elapsed) >= cap.lease_rem_sec) return true;
  var seen = S.self && S.self.observed_at;
  return !!(cap.capturing_now && seen && now && (now - seen > 90 || seen > now + 5));
}
// 自训的亮屏策略只表示允许采集，需等采集端也报告开启才能显示运行状态。
function studioStatus() {
  var cap = S.studio && S.studio.capture || {}, mode = studioCurMode();
  if (cap.sync_error) return { v: '同步异常', cls: 'warn', s: '采集策略和运行标记未同步' };
  if (studioExpired()) return { v: '接口状态已过期', cls: 'warn', s: '等待本机采集接口重新确认' };
  if (mode === 'off' && cap.capturing_now) return { v: '等待停止', cls: 'warn', s: '已选择关闭，采集端尚未停止' };
  if (mode === 'off' && cap.capture_state_known === false) return { v: '已设为关闭', cls: '', s: '尚未收到采集端确认' };
  if (mode === 'off') return { v: '已关闭', cls: '', s: '可在上方自训工作台开启本机采样' };
  if (cap.capture_requested === false && cap.capturing_now) {
    return { v: '等待暂停', cls: 'warn', s: '采集端与当前策略不一致' };
  }
  if (cap.capture_state_known === false && cap.capture_requested !== false) {
    return { v: '待确认', cls: 'warn', s: '等待本机采集接口回报' };
  }
  if (cap.capturing_now === true && cap.capture_state_known === true && mode) {
    return { v: '接口已打开', cls: 'ok', s: '样本量以实际可解析事件为准' };
  }
  if (cap.capturing_now === false) {
    if (cap.capture_requested === true) return { v: '暂未采集', cls: 'warn', s: '策略已允许，未发现已打开的采集接口' };
    if (cap.screen_known === false) return { v: '暂停采集', cls: '', s: '未能确认亮屏，已暂停自动采样' };
    if (cap.screen_on === false) return { v: '熄屏暂停', cls: '', s: '确认亮屏后自动恢复' };
    return { v: '暂停采集', cls: '', s: '当前采集策略已暂停' };
  }
  if (mode && cap.capturing_now === true && dpiObservation().usable && S.self && S.self.enabled === true) {
    return { v: mode === 'lease_15m' ? '集中快训中' : '采集中', cls: 'ok', s: '按可见套接字与 UID 归属记录本机应用' };
  }
  return { v: '待确认', cls: 'warn', s: mode ? '等待本机采样状态回报' : '未读取到本机自训配置' };
}

function loadSelfStudio() {
  if (S.connected === false || S.logoutNotice) return Promise.resolve();
  var gen = api.writeGen;
  if (studioRead && studioRead.gen === gen) return studioRead.promise;
  var slot = studioRead = { gen: gen, startedAt: Date.now() };
  var finish = function () { if (slot === studioRead) studioRead = null; };
  slot.promise = api.getSafe('/api/self/studio', null, null).then(function (r) {
    if (studioRead !== slot || S.connected === false || S.logoutNotice || gen !== api.writeGen || api.writeInFlight) return;
    if (!r || !r.generated_at || !S.studio || S.studio.generated_at !== r.generated_at) S.studioReadAt = slot.startedAt;
    S.studio = r && r.capture && r.ok !== false ? r : null;
    S.selfIfaces = null;
    if (!S.studio) { S.selfCfg = null; return; }
    var cap = r.capture;
    S.selfCfg = {
      enabled: cap.enabled === true,
      auto_expand_enabled: cap.auto_expand_enabled === true,
      auto_promote_enabled: cap.auto_promote_enabled === true
    };
    if (Array.isArray(cap.active_ifaces) && cap.active_ifaces.length) {
      var hsAct = S.hotspot && S.hotspot.active === true && S.hotspot.iface && !/^(vgate|veth|tun|ppp|dummy|lo)/i.test(S.hotspot.iface);
      S.selfIfaces = {
        enabled: cap.enabled === true,
        ap_iface: hsAct ? S.hotspot.iface : '',
        ifaces: cap.active_ifaces.map(function (x) { return { name: x.name, rx_bytes: num(x.rx_bytes), eligible: true, capture_open: x.capture_open === true }; })
      };
    }
  }).then(finish, function (e) { finish(); throw e; });
  return slot.promise;
}

var appsRead;
function loadApps() {
  var session = S.dpiSession, gen = api.writeGen, page = S.page;
  function valid() {
    return session === S.dpiSession && S.connected !== false && !S.logoutNotice && gen === api.writeGen && !api.writeInFlight;
  }
  if (!valid() || document.hidden) return Promise.resolve();
  // 首次进入和周期刷新共享整次读取，避免慢响应引出多组兼容查询。
  if (appsRead && appsRead.session === session && appsRead.gen === gen && appsRead.page === page) return appsRead.promise;
  var slot = appsRead = { session: session, gen: gen, page: page };
  function finish() { if (slot === appsRead) appsRead = null; }
  slot.promise = Promise.all([
    loadDpiState(),
    loadSelfStudio(),
    typeof loadAppUsage === 'function' ? loadAppUsage(1) : Promise.resolve(),
    typeof loadDisc === 'function' ? loadDisc() : Promise.resolve()
  ]).then(function () {
    if (slot !== appsRead || !valid() || page !== S.page) return;
    if (document.hidden) {
      if (page === 'apps') S.pendingEntry = page;
      return;
    }
    if (!S.studio) {
      return Promise.all([
        api.getSafe('/api/self', null, {}).then(function (r) { if (slot === appsRead && valid() && !S.studio) S.selfCfg = r || {}; }),
        api.getSafe('/api/self/ifaces', null, null).then(function (r) { if (slot === appsRead && valid() && !S.studio) S.selfIfaces = r; })
      ]);
    }
  }).then(function () {
    if (slot === appsRead && valid() && !document.hidden) paintAppsDot();
  }).then(finish, function (e) { finish(); throw e; });
  return slot.promise;
}

function rulesPendingCount() {
  var discN = S.disc && Array.isArray(S.disc.groups) ? S.disc.groups.length : 0;
  var candN = 0;
  if (S.self) {
    if (Array.isArray(S.self.candidate_samples) && S.self.candidate_samples.length > 0) {
      var unprom = S.self.candidate_samples.filter(function (c) { return c && !c.promoted && c.tier !== 'shared'; }).length;
      candN = unprom > 0 ? Math.max(unprom, num(S.self.candidate_high)) : 0;
    } else {
      candN = num(S.self.candidate_high);
    }
  }
  return discN + candN;
}

function appsPendingSig() {
  var cnt = rulesPendingCount();
  if (cnt <= 0) return '';
  var g = S.disc && Array.isArray(S.disc.groups) ? S.disc.groups[0] : null;
  var g0 = g ? ((g.id || g.key || '') + '|' + (Array.isArray(g.suffixes) ? g.suffixes.join(',') : (g.suffix || ''))) : '';
  var c0 = '';
  if (S.self && Array.isArray(S.self.candidate_samples)) {
    var firstUnp = S.self.candidate_samples.filter(function (c) { return c && !c.promoted && c.tier !== 'shared'; })[0];
    if (firstUnp) c0 = firstUnp.apex || '';
  }
  return cnt + ':' + g0 + ':' + c0;
}
function paintAppsDot() {
  var sig = appsPendingSig();
  if (S.page === 'apps' && !document.hidden && sig) LS.set('hnc6.apps_seen_sig', sig);
  var seen = LS.get('hnc6.apps_seen_sig', '');
  var on = !!sig && sig !== seen;
  $$('.tab[data-tab="apps"] .dot').forEach(function (d) { d.hidden = !on; });
}

// 接口已打开不等于可识别应用。UID 表的失效窗口与采集端两个 5 秒周期一致。
function selfAttribution() {
  var self = S.self || {}, status = self.attribution_status || '', legacy = !status;
  var usable = dpiObservation().usable && self.enabled === true;
  var now = dpiServerNow(), observed = self.observed_at, tick = self.last_attrib_tick;
  if (!usable) status = self.enabled === false ? 'disabled' : 'unknown';
  else if (!now || (observed != null && (!Number.isSafeInteger(observed) || observed <= 0 || now - observed > 90 || observed > now + 5))) status = 'stale';
  else if (legacy) status = self.apps_by_uid ? 'legacy' : 'waiting';
  else if (status === 'active' || status === 'partial') {
    if (self.attribution_sources === 0) status = 'unavailable';
    else if (!Number.isSafeInteger(tick) || tick <= 0 || tick > now + 1 || now - tick > 10) status = 'stale';
    else if (self.package_map_available === false || self.attribution_sources < self.attribution_expected) status = 'partial';
  }
  var labels = { disabled: '已暂停', waiting: '待采样', unavailable: '不可用', partial: '部分可见', active: '归属可用', stale: '已过期', legacy: '旧版快照' };
  var text = {
    unavailable: '无法读取本机套接字表，暂不能按 UID 统计',
    partial: '仅能读取部分应用归属', waiting: '等待本机应用归属采样',
    stale: '本机应用归属样本已过期，等待刷新', disabled: '本机应用归属已暂停',
    legacy: '旧版采集端未报告应用归属的可见范围'
  };
  var note = Object.prototype.hasOwnProperty.call(text, status) ? text[status] : status === 'active' ? '' : '应用归属状态待确认';
  if (status === 'partial' && self.attribution_expected > 0) note += ' · 连接表 ' + num(self.attribution_sources) + '/' + num(self.attribution_expected);
  if (status === 'partial' && self.package_map_available === false) note += ' · 无包名映射，仅按 UID 显示';
  return {
    status: status, label: Object.prototype.hasOwnProperty.call(labels, status) ? labels[status] : '待确认',
    note: note, visible: usable && (status === 'active' || status === 'partial' || status === 'legacy'),
    complete: usable && status === 'active'
  };
}

function downloadExport(name, url) {
  if (!/^[A-Za-z0-9._-]+$/.test(name)) { toast('文件名不合法', 'err'); return; }
  if (!KSU) {
    var href = url || '/api/exports/' + encodeURIComponent(name);
    var a = document.createElement('a'); a.href = href; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    if (/^blob:/i.test(href) && typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
      setTimeout(function () { try { URL.revokeObjectURL(href); } catch (_) {} }, 3000);
    }
    return;
  }
  shell('mkdir -p /sdcard/Download && cp ' + sq(HNC_DIR + '/exports/' + name) + ' /sdcard/Download/ && echo ok').then(function () { toast('已存到 /sdcard/Download/' + name); }, function (e) { toast(errText(e), 'err'); });
}

// 已保存的策略、通知确认和接口是否已打开是三个独立状态。
function studioWriteFeedback(r, target, label) {
  var toggle = typeof target === 'boolean';
  var d = toggle ? r : r && detailJSON(r);
  var status = d && d.status || r && r.status;
  var valid = r && !r.error && (r.ok === true || (toggle && r.ok == null && status === 'ok'));
  var normalize = function (v) { return v === 'stop' ? 'off' : v === 'full' || v === 'observe' ? 'lease_15m' : v; };
  var mode = d && normalize(d.mode);
  if (!valid || !d || (toggle ? d.enabled !== target : mode !== normalize(target)) ||
      (toggle && !label && mode && (mode !== 'off') !== target) ||
      (status && status !== 'ok' && status !== 'pending_sync' && status !== 'applied')) {
    throw new Error(r && r.error || '采集策略写入未确认，请刷新后核对');
  }
  var name = label ? label + (target ? '开启' : '关闭') :
    ({ smart_screen: '亮屏采集', lease_15m: '集中快训', off: '关闭采集' }[mode] || (target ? '启用采集' : '关闭采集'));
  var synced = status !== 'pending_sync' && r.status !== 'pending_sync' && d.dpid_synced === true;
  return { ok: synced, tone: synced ? 'ok' : 'warn', mode: mode,
    text: name + '已保存 · ' + (synced ? '已通知采集端' : '等待采集端同步') };
}
// 期限和长期偏好由服务端一起恢复；撤销时原快训可能已到期，以本次回执为准。
function presentStudioChange(r, feedback, label) {
  if (!r.undo_token) { toast(feedback.text, feedback.tone); return; }
  undoToast(feedback.text, function () {
    function refresh() {
      return loadApps().then(function () {
        if (reportsReady && S.page === 'apps') renderApps(false);
        if (reportsReady && S.page === 'stats' && S.aseg === 'dpi') paintDpi();
      });
    }
    return api.action('self_studio_start', { mode: 'undo', undo_token: r.undo_token }, { timeout: 22000, maxTime: 20 }).then(function (restored) {
      var mode = detailJSON(restored).mode;
      if (['off', 'lease_15m', 'smart_screen'].indexOf(mode) < 0) throw new Error('撤销采集策略未确认，请刷新核对');
      var result = studioWriteFeedback(restored, mode);
      toast('已撤销' + (label || '') + ' · ' + result.text, result.tone);
    }).then(refresh, function (err) { return refresh().then(function () { throw err; }); });
  }, { kind: feedback.tone });
}
function studioDistillFeedback(r) {
  var raw = r && detailJSON(r), d = raw && (raw.distill || raw);
  if (!r || r.ok !== true || !d || !Number.isFinite(d.exclusive_fps) || !Number.isFinite(d.startup_usable)) {
    return { text: '蒸馏结果未确认', tone: 'warn' };
  }
  var synced = d.dpi_synced === true && r.status !== 'partial' && r.status !== 'pending_sync';
  return { text: '蒸馏完成 · 专属特征 ' + d.exclusive_fps + ' 个 · 启动特征 ' + d.startup_usable + ' 个' +
    (synced ? ' · 已同步' : ' · 等待同步'), tone: synced ? 'ok' : 'warn' };
}

(function bindUsageTimeline() {
  if (typeof document === 'undefined' || document.__hncUsageTimelineBound) return;
  document.__hncUsageTimelineBound = true;
  document.addEventListener('input', function (e) {
    var field = e.target;
    if (!field || !field.classList || !field.classList.contains('fd-scrub')) return;
    var panel = field.closest('.fd-timeline');
    var sample = field.parentNode.children[Number(field.value)];
    if (!panel || !sample || !sample.classList.contains('fd-col')) return;
    var last = $('.fd-col.on', panel);
    if (last) last.classList.remove('on');
    sample.classList.add('on');
    focusChartPick = { period: panel.dataset.period, label: sample.dataset.label };
    setReading($('.fd-picked', panel), sample.dataset.caption);
    var legend = $$('.fd-key .num', panel);
    var combined = sample.hasAttribute('data-local');
    legend[0].parentNode.hidden = legend[1].parentNode.hidden = combined;
    legend[2].parentNode.hidden = !combined;
    setReading(legend[0], sample.dataset.cell);
    setReading(legend[1], sample.dataset.wifi);
    setReading(legend[2], sample.dataset.local || '—');
    setReading(legend[3], sample.dataset.shared);
    field.setAttribute('aria-valuetext', sample.dataset.detail);
  });
})();

(function bindAppsHostEntryDelegate() {
  if (typeof document === 'undefined' || document.__appsHostEntryBound) return;
  document.__appsHostEntryBound = true;
  document.addEventListener('keydown', function (ev) {
    if (ev.defaultPrevented || ev.altKey || ev.ctrlKey || ev.metaKey || (ev.key !== 'Enter' && ev.key !== ' ')) return;
    var el = ev.target;
    if (!el || !el.matches || !el.matches('[data-apps-host-jump][role=button]') || el.tagName === 'BUTTON') return;
    ev.preventDefault();
    if (!ev.repeat) el.click();
  });
  document.addEventListener('click', function (ev) {
    var t = typeof evEl === 'function' ? evEl(ev) : (ev && ev.target);
    if (!t || typeof t.closest !== 'function') return;
    var btn = t.closest('[data-apps-host-jump]');
    if (!btn) return;
    ev.preventDefault();
    S.hostTileFocus = ev.detail === 0 ? $$('.ahero [data-apps-host-jump]').indexOf(btn) : -1;
    var md = btn.getAttribute('data-apps-host-jump') || 'live';
    if (typeof haptic === 'function') haptic(8);
    if (typeof window.openV6Subtab === 'function') {
      window.openV6Subtab('host', { mode: md });
    } else if (typeof go === 'function') {
      go('vector');
    }
  });
})();

(function bindStatsHostEntryDelegate() {
  if (typeof document === 'undefined' || document.__statsHostEntryBound) return;
  document.__statsHostEntryBound = true;
  document.addEventListener('click', function (ev) {
    var t = typeof evEl === 'function' ? evEl(ev) : (ev && ev.target);
    if (!t || typeof t.closest !== 'function') return;
    var btn = t.closest('[data-stats-host-jump]');
    if (!btn) return;
    ev.preventDefault();
    var md = btn.getAttribute('data-stats-host-jump') || 'traffic';
    if (typeof haptic === 'function') haptic(8);
    if (typeof window.openV6Subtab === 'function') {
      window.openV6Subtab('host', { mode: md });
    } else if (typeof go === 'function') {
      go('vector');
    }
  });
})();
