/* HNC WebUI · apps.js —— v5.38.0 应用区重构: 「活跃应用」(热点+本机) + 「应用规则中心」(五合一规则收口)
 * 注: selfStudioCardHtml 保留在此文件供「分析 → DPI 与自训」直接调用(经典全局脚本同作用域)。 */
'use strict';

var APP_COLORS = ['#007AFF', '#FF2D55', '#34C759', '#FF9500', '#AF52DE', '#5856D6', '#00C7BE', '#FF3B30', '#32ADE6', '#A2845E'];
function appColor(s) { var h = 0; s = String(s || ''); for (var i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return APP_COLORS[Math.abs(h) % APP_COLORS.length]; }
function appName(a, uid) { return (a.display_name && a.display_name.trim()) || (a.pkg ? a.pkg.split('.').slice(-1)[0] : 'uid ' + uid); }
S.studio = null; S.studioRecipeOpen = false;
if (S.appsSub !== 'active' && S.appsSub !== 'rules') S.appsSub = 'active';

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

var studioRead;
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

function loadApps() {
  var session = S.dpiSession, gen = api.writeGen;
  function valid() {
    return session === S.dpiSession && S.connected !== false && !S.logoutNotice && gen === api.writeGen && !api.writeInFlight;
  }
  if (!valid()) return Promise.resolve();
  return Promise.all([
    loadDpiState(),
    loadSelfStudio(),
    typeof loadAppUsage === 'function' ? loadAppUsage(1) : Promise.resolve(),
    typeof loadDisc === 'function' ? loadDisc() : Promise.resolve()
  ]).then(function () {
    if (valid() && !S.studio) {
      return Promise.all([
        api.getSafe('/api/self', null, {}).then(function (r) { if (valid() && !S.studio) S.selfCfg = r || {}; }),
        api.getSafe('/api/self/ifaces', null, null).then(function (r) { if (valid() && !S.studio) S.selfIfaces = r; })
      ]);
    }
  }).then(paintAppsDot);
}

/* 本机真值常驻自训工作台 —— 已迁入「分析 → DPI 与自训」统一承载 */
function selfStudioCardHtml() {
  var st = S.studio || {}, self = S.self || {}, cap = st.capture || {}, cnt = st.counters || {}, lease = st.lease || {};
  var mode = studioCurMode();
  var remSec = num(cap.lease_rem_sec, lease.remaining_sec);
  var leaseOn = mode === 'lease_15m' && remSec > 0;
  var remMin = leaseOn ? Math.max(1, Math.ceil(remSec / 60)) : 0;
  var report = studioStatus(), capNow = report.cls === 'ok';
  var attr = selfAttribution();
  var smp = num(cnt.samples_written, st.samples_today);
  var appCnt = num(cnt.user_apps, st.samples_apps);
  var fpUse = num(cnt.usable_fps, st.usable_fp);
  var distObj = st.distill || st.last_distill || null;
  var protoApps = cnt.prototype_apps != null ? cnt.prototype_apps : st.prototype_apps;
  if (!Number.isFinite(protoApps)) protoApps = '—';
  var domCnt = num(cnt.expanded_rules, st.auto_expanded_rules) + num(cnt.promoted_rules, st.auto_promoted_rules) + num(cnt.candidate_high, self.candidate_high);
  var suCnt = num(cnt.usable_startups, st.usable_startup);
  var ifList = Array.isArray(cap.active_ifaces) ? cap.active_ifaces.map(function (x) { return x.name; }) : [];
  var known = cap.capture_state_known === true && !studioExpired() && !cap.sync_error;
  if (!known && !ifList.length && S.selfIfaces && Array.isArray(S.selfIfaces.ifaces)) {
    ifList = S.selfIfaces.ifaces.filter(function (x) { return x.eligible; }).map(function (x) { return x.name; });
  }
  var ifTxt = ifList.length ? ifList.slice(0, 3).join(' + ') : known ? '暂无打开的接口' : '等待接口信息';
  var ifNote = known ? '已打开的接口，样本量以实际事件为准' : '候选接口，等待采集端确认';
  var ifErr = Array.isArray(cap.interface_status) && cap.interface_status.find(function (x) { return x.last_error; });
  if (ifErr) ifNote = (ifErr.name || '接口') + ' · ' + String(ifErr.last_error).slice(0, 100);
  var badge = capNow
    ? '<span class="badge b-ok studio-live-pill"><span class="breathe" style="width:6px;height:6px;margin-right:4px"></span>' + report.v + (leaseOn ? ' · 剩 ' + remMin + ' 分钟' : '') + '</span>'
    : '<span class="badge ' + (report.cls === 'warn' ? 'b-warn' : 'b-gray') + '">' + report.v + (report.cls === 'warn' ? ' · ' + report.s : '') + '</span>';
  var recipe = S.studioRecipeOpen ? (
    '<div class="studio-recipe">' +
      '<div class="studio-step"><b>1</b><span><b>应用归属</b> · 利用可见的 DNS、握手特征与连接时间推断应用。加密或多应用共用地址会影响结果。</span></div>' +
      '<div class="studio-step"><b>2</b><span><b>实验训练数据</b> · 自训可保存 IDF-Jaccard 和 SPLT 原型，当前未用于在线识别。数量仅代表已训练的应用。</span></div>' +
      '<div class="studio-step"><b>3</b><span><b>亮屏采集</b> · 依照可见的本机连接与 UID 生成样本。熄屏后暂停并按需蒸馏，结果以采集接口和同步状态为准。</span></div>' +
    '</div>'
  ) : '';
  var c = S.selfCfg || {};
  var metrics = (st.counters ? '<div class="studio-metrics">' +
      '<div class="studio-m"><span class="l">累计真值样本</span><b class="num">' + smp + '</b><small>' + (appCnt ? appCnt + ' 个本机应用' : '按可见 UID 归属') + '</small></div>' +
      '<div class="studio-m"><span class="l">实验训练原型</span><b class="num">' + protoApps + '</b><small>未用于在线识别 · 可用指纹 ' + fpUse + ' 个</small></div>' +
      '<div class="studio-m"><span class="l">冷启动与扩展规则</span><b class="num">' + (suCnt + domCnt) + '</b><small>启动 ' + suCnt + ' · 域名 ' + domCnt + '</small></div>' +
      '<div class="studio-m"><span class="l">自训网卡</span><b class="mono" style="font-size:12.5px">' + esc(ifTxt) + '</b><small>' + esc(ifNote) + '</small></div>' +
    '</div>' : '<div class="note">自训统计暂不可用</div>') +
    (distObj && distObj.ts ? '<div class="note" style="margin-top:4px">最近蒸馏：' + esc(ago(distObj.ts)) + ' · 扫描 ' + num(distObj.samples_read) + ' 条样本 · 专属指纹 ' + num(distObj.exclusive_fps) + ' 个 · 实验原型 ' + (Number.isFinite(distObj.prototype_apps) ? distObj.prototype_apps : '—') + ' 个</div>' : '');
  var actions = '<div class="studio-actions studio-actions-2col">' +
      '<button type="button" class="btn pri press" data-act="studio-distill">立即蒸馏并同步热点</button>' +
      '<button type="button" class="btn sec press" data-act="studio-export">导出规则包</button>' +
    '</div>';
  var automation = (typeof c.auto_expand_enabled === 'boolean' && typeof c.auto_promote_enabled === 'boolean' ? '<div style="border-top:1px solid var(--divider);margin-top:8px;padding-top:8px;display:grid;gap:6px">' +
      '<div class="row" style="padding:4px 0;min-height:0"><span class="tx"><div class="t" style="font-size:13px">已知应用新子域自动扩展</div><div class="s">同一应用命中 ≥10 次的新子域自动扩进本机规则</div></span>' + toggle(c.auto_expand_enabled !== false, 'data-selftog="auto_expand/toggle" aria-label="自动扩展规则"') + '</div>' +
      '<div class="row" style="padding:4px 0;min-height:0"><span class="tx"><div class="t" style="font-size:13px">高置信独占主域名自动晋级</div><div class="s">关闭时仅在「应用 → 应用规则中心」待你一键审核</div></span>' + toggle(c.auto_promote_enabled !== false, 'data-selftog="auto_promote/toggle" aria-label="HIGH 自动晋级"') + '</div>' +
    '</div>' : '<div class="note">自动扩展与晋级配置待读取</div>');
  if (focusLayout()) {
    return '<section id="studio-card" class="fd-studio" data-mkey="studio-card">' +
      '<header class="fd-title"><h2>本机自训</h2>' + badge + '</header>' +
      '<div class="studio-mode-bar">' +
        seg('studio-mode', [['smart_screen', '亮屏常驻'], ['lease_15m', '快训 15 分'], ['off', '关闭']], mode, 'small') +
      '</div>' +
      (mode && mode !== 'off' && attr.note ? '<div class="note">' + esc(attr.note) + '</div>' : '') +
      (ifErr ? '<div class="note warn">' + esc(ifNote) + '</div>' : '') +
      '<div class="fd-meta">按策略记录样本，蒸馏后尝试同步热点' +
        '<button type="button" class="linkish press" data-act="studio-recipe">' + (S.studioRecipeOpen ? '收起原理' : '查看原理') + '</button></div>' +
      recipe + actions +
      focusDataFold('fd-training', '样本与自动规则', st.counters ? smp + ' 条样本' : '', metrics + automation) +
    '</section>';
  }
  return '<div class="glass studio-card' + (capNow ? ' is-recording' : '') + '" id="studio-card" data-mkey="studio-card">' +
    '<div class="studio-head">' +
      '<span class="studio-orb">' + studioSvg('prism') + '</span>' +
      '<div class="studio-title-wrap">' +
        '<div class="studio-title-top">' +
          '<b>本机真值常驻自训工作台</b>' +
          '<button type="button" class="studio-guide-pill press" data-act="studio-recipe">' + (S.studioRecipeOpen ? '收起原理' : '引擎原理') + '</button>' +
        '</div>' +
        '<div class="studio-badge-line">' + badge + '</div>' +
        '<div class="studio-sub">按采集策略记录本机样本，蒸馏后尝试同步指纹与启动特征</div>' +
      '</div>' +
    '</div>' +
    '<div class="studio-mode-bar">' +
      seg('studio-mode', [['smart_screen', '亮屏智能常驻'], ['lease_15m', '15m 集中快训'], ['off', '关闭']], mode, 'small') +
    '</div>' +
    (mode && mode !== 'off' && attr.note ? '<div class="note">' + esc(attr.note) + '</div>' : '') +
    metrics + actions + recipe + automation +
  '</div>';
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
  if (S.page === 'apps' && sig) LS.set('hnc6.apps_seen_sig', sig);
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

function appRows() {
  var m = (selfAttribution().visible && S.self && S.self.apps_by_uid) || {};
  return Object.keys(m).filter(function (u) { return m[u] && typeof m[u] === 'object'; }).map(function (u) {
    var a = m[u];
    if (S.self.package_map_available === false) a = Object.assign({}, a, { pkg: '', display_name: '' });
    return { uid: u, a: a, name: appName(a, u), bytes: num(a.rx_bytes) + num(a.tx_bytes) };
  }).sort(function (x, y) { return (num(y.a.active_conns) - num(x.a.active_conns)) || (y.bytes - x.bytes) || (num(y.a.last_seen) - num(x.a.last_seen)); });
}

// Keep the two observation feeds under 'active'. Leaving Focus rejoins them
// without changing the rule view, the phone query or any sampling state.
function selectAppsView(view) {
  S.appsSub = view === 'rules' ? 'rules' : 'active';
  if (focusLayout() && S.appsSub === 'active') S.appsScope = view === 'local' ? 'local' : 'active';
}

function appTrafficHtml(all) {
  // The graph ranks a copy. Filtering or sorting the app list cannot
  // reorder the selected data in place or change any traffic counters.
  var rows = all.filter(function (r) { return !r.a.is_system && r.bytes > 0; })
    .sort(function (a, b) { return b.bytes - a.bytes; }).slice(0, 6);
  var tot = rows.reduce(function(s, r){ return s + r.bytes; }, 0);
  if (tot > 0) {
    var palette = ['#1474dc', '#0e9389', '#ed8a38', '#865ad5', '#d95171', '#44647e'];
    var swatch = function (i) { return 'var(--chart-' + i + ',' + palette[i] + ')'; };
    var barHtml = '<div class="' + (focusLayout() ? 'fd-app-mix' : 'glass app-cat-card') + '" data-mkey="apps-traffic">' +
      '<div class="app-cat-head"><span>本机主力应用流量占比</span><span class="num">前 ' + rows.length + ' 款 · ' + bytes(tot) + '</span></div>' +
      '<div class="app-cat-bar">' + rows.map(function(r, i){
        return '<i style="width:' + (r.bytes / tot * 100).toFixed(1) + '%;background:' + swatch(i) + '"></i>';
      }).join('') + '</div>' +
      '<div class="app-cat-leg">' + rows.map(function(r, i){
        return '<span><i style="background:' + swatch(i) + '"></i>' + esc(r.name) + ' ' + Math.round(r.bytes / tot * 100) + '%</span>';
      }).join('') + '</div></div>';
    return barHtml;
  }
  // Keep the same slot across sample expiry to preserve keyboard focus.
  return '<div data-mkey="apps-traffic" hidden></div>';
}

// Collapsible reading sections reuse the existing reversible fold motion.
// All keys and titles are static; summaries can come from a device report.
function focusDataFold(key, title, summary, body) {
  var open = !!S.open[key];
  return '<section class="fd-fold' + (open ? ' open' : '') + '" data-foldkey="' + key + '">' +
    '<button type="button" class="row-h press" data-act="fold" data-key="' + key + '" aria-expanded="' + open + '">' +
      '<span class="tx">' + title + '</span>' + (summary ? '<span class="fd-summary">' + esc(summary) + '</span>' : '') + ico('chev', 'chev') +
    '</button><div class="fold"><div><div class="fold-in fd-section">' + body + '</div></div></div></section>';
}

// This view shares the history reader with Analytics. The overview and every
// percentage keep the full connection-table denominator, including unknowns.
function focusHotspotRank(r, apps, history, total, max) {
  var count = apps.filter(function (a) { return typeof a.id === 'string' && a.id && a.id.charAt(0) !== '_'; }).length;
  var top = apps.slice(0, max), more = apps.slice(max);
  var totalText = bytes(total).split(' ');
  var n = history.partial ? '已记录流量' : count + ' 款应用 · 连接表可见流量';
  var note = num(r.inferred_bytes) > 0 ? ' · 含推测 ' + bytes(r.inferred_bytes) : '';
  function item(a) {
    var name = a.id === TUNNEL_ID ? 'VPN / 代理隧道' : a.n || '未知应用';
    var sub = [];
    if (a.id === TUNNEL_ID) sub.push('隧道内应用不可见');
    else if (a.gray) {
      if (a.id === '_unknown') sub.push('未匹配到应用');
      else if (a.id === '_local') sub.push('局域网内传输');
      else sub.push('共享服务');
    } else {
      if (a.cat && a.cat !== 'unknown') {
        var label = a.cat === 'system-update' ? '系统更新' : a.cat === 'iot' ? '智能家居' : catLabel(a.cat);
        if (label !== a.cat || /[一-鿿]/.test(label)) sub.push(esc(label));
      }
      if (a.t >= 60) sub.push('使用 ' + fmtDur(a.t));
    }
    if (a.inf > 0) sub.push('含推测 ' + bytes(a.inf));
    var pct = a.v / total * 100;
    return '<li data-mkey="aub:' + esc(a.id || name) + '">' + appGlyph(name, '') +
      '<span class="fd-name">' + esc(name) + (sub.length ? '<small>' + sub.join(' · ') + '</small>' : '') + '</span>' +
      '<span class="fd-bytes num">' + bytes(a.v) +
        (history.partial ? '' : '<small>' + (pct > 0 && pct < 1 ? '小于 1' : pct.toFixed(0)) + '%</small>') + '</span></li>';
  }
  var summary = '<div class="fd-total" data-mkey="aub-sum"><div class="num">' + totalText[0] + ' <span>' + totalText[1] + '</span></div>' +
    '<div class="fd-flow num"><span>↓ ' + bytes(r.total_down) + '</span><span>↑ ' + bytes(r.total_up) + '</span></div></div>';
  var meter = history.partial ? '' : '<div class="fd-meter" aria-hidden="true">' +
    '<i style="flex:' + Math.max(0, num(r.total_down)) + '"></i>' +
    '<i style="flex:' + Math.max(0, num(r.total_up)) + '"></i></div>';
  return summary + meter + '<p class="fd-stat-note">' + n + note + '</p>' +
    '<ol class="fd-rank">' + top.map(item).join('') + '</ol>' +
    (more.length ? focusDataFold('fd-others', '其余用量', more.length + ' 项 · ' + bytes(sum(more, function (a) { return a.v; })),
      '<ol class="fd-rank">' + more.map(item).join('') + '</ol>') : '');
}

function focusHotspotApps(usage) {
  var entry = S.appUsage && S.appUsage[1];
  var status = dpiObservation();
  var head = '<header class="fd-title"><h2>今日热点用量</h2>' +
    '<span class="fd-status"><span class="fd-led' + (status.usable ? ' ok' : '') + '"></span>DPI ' + esc(status.label) + '</span></header>';
  var list = usage ? appUsageBars(usage, 6, 'hotspot') : '';
  if (!list) list = '<div class="empty">' +
    (!entry ? '读取今日应用用量…' : entry.err ? esc(entry.err) : '今天还没有可见的应用流量') + '</div>';
  var interfaces = ifaceChips(true);
  return head + '<div data-mkey="apps-hs-bars">' + list + '</div>' +
    (interfaces ? focusDataFold('fd-ifaces', '采样接口', '', interfaces) : '') +
    '<button type="button" class="fd-link press" data-act="go-dpi-studio">识别覆盖率与自训' + ico('right') + '</button>';
}

function focusLocalApps(rows, attr) {
  var n = rows.filter(function (r) { return num(r.a.active_conns) > 0; }).length;
  return '<header class="fd-title"><h2>本机活跃应用 <em class="num">' + (attr.complete ? n + ' / ' + rows.length : '—') + '</em></h2>' +
      '<button class="linkish press" type="button" data-apps-host-jump="live">本机守护' + ico('right') + '</button></header>' +
    '<div class="fd-meta"><span class="fd-led' + (attr.complete ? ' ok' : '') + '"></span>' + esc(attr.label) +
      '<button type="button" class="linkish press" data-act="self-conns">连接明细' + ico('right') + '</button></div>' +
    appTrafficHtml(rows) +
    '<label class="fd-search" data-mkey="phone-search">' + ico('search') +
      '<input id="app-q" type="search" aria-label="搜索本机应用、包名或 UID" placeholder="应用名称、包名或 UID" value="' + esc(S.appQ || '') + '" autocomplete="off"></label>';
}

function appsOverview() {
  var rows = appRows(), active = rows.filter(function (r) { return num(r.a.active_conns) > 0; }).length;
  var au = S.appUsage && S.appUsage[1] && S.appUsage[1].d;
  var hsAppCnt = au && au.ok !== false && (au.history_status ? au.history_status === 'available' : au.readable !== false) && Array.isArray(au.by_app) ? au.by_app.filter(function (a) { return a && typeof a.id === 'string' && a.id && a.id.charAt(0) !== '_'; }).length : '—';
  var pend = rulesPendingCount();
  var attr = selfAttribution();
  if (!attr.complete) active = '—';
  return { active: active, total: rows.length, hsAppCnt: hsAppCnt, pend: pend, attr: attr };
}

// 融合布局中，概览数值同时是分段控件的标题。刷新只写数值，保留拖动中的透镜。
function appSwitchValues() {
  var summary = appsOverview();
  return { active: summary.hsAppCnt, local: summary.active, rules: summary.pend };
}
function appOverviewSwitch(current) {
  var values = appSwitchValues();
  var tabs = [['active', '热点今日应用'], ['local', '本机活跃应用'], ['rules', '待确认规则']].map(function (tab) {
    return [tab[0], '<span class="num">' + values[tab[0]] + '</span><span>' + tab[1] + '</span>'];
  });
  return '<div class="fd-hero fd-tabs">' + seg('apps-sub', tabs, current, 'small') + '</div>';
}

function appsHeroHtml() {
  var summary = appsOverview(), active = summary.active, hsAppCnt = summary.hsAppCnt, pend = summary.pend;
  var attr = summary.attr, capNow = attr.complete;
  var st = [attr.label, capNow ? 'var(--badge-ok)' : 'var(--text-3)'];
  var foot = '热点 DPI · ' + dpiObservation().label + ' · 自训工作台位于「分析 → DPI 与自训」';

  return '<div class="glass ahero"><div class="stats">' +
      '<div><div class="l">热点今日应用</div><div class="v num">' + hsAppCnt + '</div></div><div class="hero-div"></div>' +
      '<div class="press" data-apps-host-jump="live" role="button" tabindex="0" title="点击打开本机守护实时管控" style="cursor:pointer"><div class="l">本机活跃应用</div><div class="v num">' + active + (summary.total > active ? '<small style="font-size:12px;color:var(--text-3)"> / ' + summary.total + '</small>' : '') + '</div></div><div class="hero-div"></div>' +
      '<div><div class="l">待确认新规则</div><div class="v num" style="color:' + (pend ? 'var(--orange)' : 'var(--text-1)') + '">' + pend + '</div></div><div class="hero-div"></div>' +
      '<div class="press" data-apps-host-jump="live" role="button" tabindex="0" title="实时网速 · 后台耗电耗流 · 本机防火墙" style="cursor:pointer"><div class="l">本机归因</div><div class="v" style="color:' + st[1] + '">' + st[0] + '</div></div></div>' +
      '<div class="foot2"><span class="breathe' + (capNow ? '' : ' off') + '"></span><span>' + foot + '</span></div></div>';
}

// 轮询和本地到期只刷新观测数据，避免重新进入规则页、覆盖草稿或触发额外加载。
function paintAppsObservation() {
  var page = $('#p-apps'), hero = $('#p-apps .ahero'), sub = $('#apps-sub');
  if (!sub) return;
  var top = page.scrollTop;
  if (hero) morphOuter(hero, appsHeroHtml());
  if (fusionLayout()) {
    var values = appSwitchValues();
    $$('.fd-tabs button[data-v]', page).forEach(function (button) {
      setReading($('.num', button), String(values[button.dataset.v]));
    });
  } else if (focusLayout()) {
    var label = $('#p-apps [data-seg="apps-sub"] [data-v="rules"]');
    var pend = rulesPendingCount();
    if (label) setReading(label, '规则' + (pend ? ' · ' + pend : ''));
  }
  if (S.appsSub === 'active') {
    morph(sub, appsSub());
    placeSegs(sub);
  } else if (S.appsSub === 'rules' && !sub.contains(document.activeElement) &&
      !sub.querySelector('[data-dirty="1"]:not(#fw-pkg-apps), .row-wrap.open, #rules.open')) {
    morph(sub, appsSub());
    placeSegs(sub);
    paintUnknown();
  }
  if (page.scrollTop !== top) page.scrollTop = top;
  S.appsPainted = observationKey();
}

function renderApps(anim1) {
  if (S.appsSub !== 'active' && S.appsSub !== 'rules') S.appsSub = 'active';
  var pend = rulesPendingCount();
  var focused = focusLayout(), badge = pend ? ' · ' + pend : '';
  var draft = focused && $('#apps-sub.subview [data-foldkey="fwexcl"]:not([hidden]) #fw-pkg-apps');
  if (draft && (draft.value || S.appQ || document.activeElement === draft)) S.appsScope = 'local';
  var tabs = focused ? [['active', '热点'], ['local', '本机'], ['rules', '规则' + badge]] :
    [['active', '活跃应用'], ['rules', '应用规则中心' + badge]];
  var current = focused && S.appsSub === 'active' && S.appsScope === 'local' ? 'local' : S.appsSub;
  // 用 section 分隔内容与 div[data-seg=apps-sub] 的 morph 键，保住表单草稿及合并状态。
  var header = fusionLayout() ? appOverviewSwitch(current) : (focused ? '' : appsHeroHtml()) + seg('apps-sub', tabs, current);
  var h = '<div class="wrap">' + header +
    '<section class="' + (focused ? 'focus-surface focus-data' : 'subview') + '" id="apps-sub">' + appsSub() + '</section></div>';

  var p = $('#p-apps');
  if (p.firstElementChild) morph(p, h); else p.innerHTML = h;
  placeSegs(p);
  if (anim1) stagger($('.wrap', p));
  S.appsPainted = observationKey();
  paintAppsDot();
  if (S.appsSub === 'rules') {
    if (typeof paintUnknown === 'function') paintUnknown();
    if (S.open.fpl && typeof loadFP === 'function') loadFP();
    if (S.open.rpack && typeof loadRulepack === 'function') loadRulepack();
  }
}

function ifaceChips(omitEmpty) {
  // 空状态保留位置，避免接口变化时移动有焦点的搜索框。
  var empty = omitEmpty ? '' : '<div data-mkey="app-ifaces" hidden></div>';
  var d = S.selfIfaces; if (!d || !Array.isArray(d.ifaces)) return empty;
  var verified = studioStatus().cls === 'ok';
  var out = [];
  var hsAct = S.hotspot && S.hotspot.active === true;
  if (hsAct && d.ap_iface && !/^(vgate|veth|tun|ppp|dummy|lo)/i.test(d.ap_iface)) {
    out.push('<span class="chip" data-optic="off" title="当前热点接口">' + esc(d.ap_iface) + ' · 热点</span>');
  }
  d.ifaces.filter(function (x) { return x.eligible; }).slice(0, 6).forEach(function (x) {
    var k = /^(rmnet|ccmni)/.test(x.name) ? ' · 移动网络' : /^wlan/.test(x.name) ? ' · WiFi' : /^eth/.test(x.name) ? ' · 以太网' : '';
    out.push('<span class="chip' + (verified && x.capture_open === true ? ' on' : '') + '" data-optic="off" title="' +
      (verified && x.capture_open === true ? '接口已打开' : '候选接口') + ' · 接收计数 ' + bytes(x.rx_bytes) + '">' + esc(x.name) + k + '</span>');
  });
  return out.length ? '<div class="chips" data-mkey="app-ifaces">' + out.join('') + '</div>' : empty;
}

var selfConnSeq = 0;
function selfConnSheet() {
  var seq = ++selfConnSeq;
  sheet('<h3>本机连接明细</h3><div class="sub">最近一次保存的本机连接样本 · 按应用或 UID 分组</div><div id="sc-body"><div class="note">加载中…</div></div><button class="btn sec wide press" data-close style="margin-top:12px">关闭</button>', { tall: true });
  api.get('/api/self/attrib', { latest: 1, limit: 1 }, { timeout: 9000 }).then(function (r) {
    var el = $('#sc-body'); if (!el || seq !== selfConnSeq) return;
    if (!r || r.error || r.ok === false || (!r.note && !Array.isArray(r.conns))) {
      throw new Error(r && r.error || '本机连接样本暂不可读');
    }
    var conns = r.conns || [], names = Object.create(null), by = Object.create(null);
    var au = (selfAttribution().visible && S.self && S.self.package_map_available !== false && S.self.apps_by_uid) || {};
    Object.keys(au).forEach(function (k) { var a = au[k]; if (a && a.pkg) names[a.pkg] = a.display_name || a.pkg; });
    conns.forEach(function (c) { var k = c.pkg || ('uid ' + c.uid); (by[k] = by[k] || []).push(c); });
    var keys = Object.keys(by).sort(function (a, b) { return by[b].length - by[a].length; });
    if (!keys.length) { el.innerHTML = '<div class="note">暂无可见的本机连接样本</div>'; return; }
    el.innerHTML = '<div class="note" style="margin-bottom:6px">' + conns.length + ' 条连接 · ' + keys.length + ' 个分组' + (r.t ? ' · ' + ago(r.t) : ' · 采样时间未知') + '</div>' + keys.map(function (k) {
      var list = by[k];
      return '<div class="dsec">' + esc(names[k] || k) + ' · ' + list.length + '</div><div class="dbox">' + list.slice(0, 12).map(function (c) {
        return '<div class="row2"><span class="k" style="color:var(--text-1);min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(c.name || c.remote) + (c.app ? ' <span class="note">' + esc(c.app) + '</span>' : '') + '</span><span class="v mono" style="font-size:11px;font-weight:500">' + esc(String(c.proto || '').toUpperCase()) + (c.state ? ' ' + esc(c.state) : '') + '</span></div>';
      }).join('') + (list.length > 12 ? '<div class="note">还有 ' + (list.length - 12) + ' 条</div>' : '') + '</div>';
    }).join('');
  }).catch(function (e) { var el = $('#sc-body'); if (el && seq === selfConnSeq) el.innerHTML = '<div class="note err">' + esc(errText(e)) + '</div>'; });
}

function appMatchQuery(text) {
  var q = String(S.appQ || '').trim().toLowerCase();
  if (!q) return true;
  return String(text || '').toLowerCase().indexOf(q) >= 0;
}
function appsSearchBarHtml(ph) {
  return '<label class="glass search app-search-bar">' + ico('search') +
    '<input id="app-q" type="search" placeholder="' + esc(ph || '搜索活跃应用名称 · 包名 · UID') + '" value="' + esc(S.appQ || '') + '" autocomplete="off"></label>';
}
// Keep each visited editor keyed under #apps-sub. Hidden editors remain
// connected so an in-flight add, import or reset finishes on the same
// field. No draft copies are replayed after a successful operation.
function appsSub() {
  var focused = focusLayout(), rules = S.appsSub === 'rules';
  var local = !rules && (!focused || S.appsScope === 'local');
  return appsContent(focused) + appsProxyEditor(local) + appsRulesEditor(rules);
}

function appsProxyEditor(shown) {
  if (!shown && !$('#fw-pkg-apps')) return '';
  var fx = (S.cfg && S.cfg.flywheel_exclude_user) || [];
  return '<div class="glass' + (S.open.fwexcl ? ' open' : '') + '" data-foldkey="fwexcl"' + (shown ? '' : ' hidden') + '><button class="card-h" data-act="fold" data-key="fwexcl">' + gi('cyan', 'shield') + '<span class="tx"><div class="t">VPN / 代理导管排除名单</div><div class="s">不参与自动规则与原型学习的包名 · 已自定义 ' + fx.length + ' 个</div></span>' + ico('chev', 'chev') + '</button>' +
    '<div class="fold"><div><div class="fold-in set-body">' +
      '<div class="chips" data-mkey="fw-excl-chips">' + (fx.length ? fx.map(function (p) { return '<span class="chip" data-mkey="fwc:' + esc(p) + '">' + esc(p) + '<button type="button" class="linkish danger" data-fw-del="' + esc(p) + '" aria-label="移除">×</button></span>'; }).join('') : '<span class="note">内置已自动排除 Clash / Sing-box / V2Ray / WireGuard 等 30 款常见代理工具</span>') + '</div>' +
      '<div style="display:flex;gap:8px"><span class="box" style="flex:1"><input id="fw-pkg-apps" data-fw-inp="1" maxlength="128" placeholder="输入代理包名，如 com.github.metacubex.clash.meta" style="font-family:var(--mono)"></span><button type="button" class="btn pri press" data-act="fw-add">添加</button></div>' +
    '</div></div></div></div>';
}

function appsRulesEditor(shown) {
  if (!shown && !$('#rules-text')) return '';
  return '<div class="glass' + (S.open.rules ? ' open' : '') + '" id="rules" data-foldkey="rules"' + (shown ? '' : ' hidden') + '><button class="card-h" data-act="fold" data-key="rules">' + gi('blue', 'doc') + '<span class="tx"><div class="t">自定义规则 JSON 编辑器</div><div class="s">导出 / 粘贴导入 / 检查在线规则库更新</div></span>' + ico('chev', 'chev') + '</button>' +
    '<div class="fold"><div><div class="fold-in set-body"><textarea class="textarea" id="rules-text" data-keep spellcheck="false" placeholder="点「导出」读取当前自定义规则 JSON，或由上方「生成规则」自动填入"></textarea>' +
    '<div class="btns" style="flex-wrap:wrap"><button class="btn sec press" data-act="rules-export">导出当前规则</button><button class="btn pri press" data-act="rules-import">保存并重载</button></div>' +
    '<div class="btns" style="flex-wrap:wrap"><button class="btn sec press" data-act="rules-update">检查在线更新</button><button class="btn dan press" data-act="rules-reset">恢复内置</button></div><div class="out" id="rules-out" data-keep hidden></div></div></div></div></div>';
}

function appsContent(focused) {
  var self = dpiObservation().usable ? S.self : null;
  // ── 子页 1: 活跃应用 (热点客户端今日应用排行 + 本机运行应用归因 + 代理排除) ──
  if (S.appsSub !== 'rules') {
    var au = S.appUsage && S.appUsage[1] && S.appUsage[1].d;
    if (focused && S.appsScope !== 'local') return focusHotspotApps(au);
    var hsHtml = (!focused && au && typeof appUsageBars === 'function' && (num(au.total_up) + num(au.total_down) > 0 || (au.history_status && au.history_status !== 'available')))
      ? '<div class="sec" data-mkey="apps-hs-sec"><span>热点客户端活跃应用 <small>今日连接表可见字节</small></span><button class="linkish" data-act="go-dpi-studio">自训与覆盖率 ›</button></div>' +
        '<div class="glass" data-mkey="apps-hs-bars" style="padding:12px 14px">' + appUsageBars(au, 6) + '</div>'
      : '';

    var allRows = appRows();
    var qStr = String(S.appQ || '').trim();
    var rows = allRows.filter(function (r) {
      var a = r.a || {};
      return appMatchQuery((r.name + ' ' + (a.pkg || '') + ' ' + r.uid).toLowerCase());
    });
    var usr = rows.filter(function (r) { return !r.a.is_system; }), sys = rows.filter(function (r) { return r.a.is_system; });
    var mx = Math.max.apply(null, rows.map(function (r) { return r.bytes; }).concat([1]));

    var hostGuardEntryHtml = focused ? '' : '<button type="button" class="glass row press" data-apps-host-jump="live" data-mkey="apps-host-guard-entry" style="width:100%;text-align:left;padding:10px 14px;display:flex;align-items:center;gap:10px">' +
      gi('green', 'screen') +
      '<span class="tx"><div class="t" style="font-size:13.5px;font-weight:650">本机守护中心</div><div class="s">实时网速 · 后台耗电耗流 · 本机防火墙</div></span>' +
      '<span class="hint-a" style="display:inline-flex;align-items:center;gap:2px">前往' + ico('right', 'chev') + '</span></button>';

    var dpiAlive2 = dpiObservation().usable;
    var studio = studioStatus(), attr = selfAttribution();
    var emptyMsg = qStr && allRows.length
      ? '未找到匹配「' + esc(qStr) + '」的本机应用'
      : !dpiAlive2
        ? (S.hotspot && S.hotspot.active === false ? '热点未开启 · DPI 引擎待机，可前往 <button class="linkish" data-act="go-dpi-studio">DPI 与自训</button> 开启本机采样' : '本机采样状态暂不可用 · 可前往 <button class="linkish" data-act="go-dpi-studio">DPI 与自训</button> 查看状态')
        : studioCurMode() === 'off'
          ? '本机自训采样已关闭 · 可前往 <button class="linkish" data-act="go-dpi-studio">DPI 与自训</button> 开启'
          : attr.note ? esc(attr.note) : studio.cls === 'ok' ? '当前样本中未观测到可归属连接' : studio.v + ' · ' + studio.s;
    var hostHtml = (focused ? focusLocalApps(allRows, attr) : '<div class="sec"><span>热点手机本机应用 <small>按可见套接字归属 · 点开可排除代理</small></span><button class="linkish" data-act="self-conns">此刻连接明细</button></div>' +
      hostGuardEntryHtml) +
      (rows.length && attr.note ? '<div class="note">' + esc(attr.note) + '</div>' : '') +
      (!rows.length
        ? '<div class="glass empty">' + emptyMsg + '</div>'
        : '<div class="glass rows">' + usr.slice(0, 50).map(function (r) { return appRow(r, mx); }).join('') + '</div>' +
          (sys.length ? '<div class="glass' + (S.open.sysapps ? ' open' : '') + '" data-foldkey="sysapps"><button class="card-h" data-act="fold" data-key="sysapps">' + gi('gray', 'cpu') + '<span class="tx"><div class="t">本机系统与组件应用</div><div class="s">' + sys.length + ' 个 · 默认收起不污染规则库</div></span>' + ico('chev', 'chev') + '</button>' +
            '<div class="fold"><div><div class="fold-in rows" style="border-top:1px solid var(--divider)">' + sys.slice(0, 80).map(function (r) { return appRow(r, mx); }).join('') + '</div></div></div></div>' : ''));

    if (focused) return hostHtml;
    return appTrafficHtml(allRows) + ifaceChips() + appsSearchBarHtml('搜索活跃应用名称 · 包名 · UID') + hsHtml + hostHtml;
  }

  // ── 子页 2: 应用规则中心 (合并原散落在 3 处的新发现应用 + 本机独占候选 + 未识别域名补库 + 人工纠正 + 规则包/JSON 库) ──
  var cs = (self && self.candidate_samples) || [];
  var unm = (self && self.unmatched_sni_samples) || [];
  var candGrp = function (title, list, acts, fold) {
    if (!list.length) return '';
    var body = '<div class="glass sni"><h3 class="sni-title">' + esc(title) + ' · ' + list.length + '</h3>' + list.map(function (c) {
      var inf = typeof classifyInfraHost === 'function' ? classifyInfraHost(c.apex) : null;
      return '<div class="sni-row" data-apex="' + esc(c.apex) + '"><span class="dw"><span class="d" style="display:flex;align-items:center;gap:6px;flex-wrap:wrap"><span class="mono">' + esc(c.apex) + '</span>' + (inf ? infraBadgeHtml(inf) : '') + '</span><span class="c">' + esc(c.app || (c.uid ? 'uid ' + c.uid : '未知应用')) + ' · 命中 ' + num(c.hits) + ' 次 · ' + num(c.windows) + ' 窗口 · 置信' + ({ high: '高', med: '中', low: '低', shared: '共享' }[c.tier] || esc(c.tier)) + '</span></span>' + acts(c) + '</div>';
    }).join('') + '</div>';
    if (!focused || !fold) return body;
    return focusDataFold(fold, title, list.length + ' 条', body);
  };

  var disc = '<div class="glass" id="disc-entry">' + (typeof discEntryHtml === 'function' ? discEntryHtml() : '') + '</div>';
  var candidates = cs.length
      ? candGrp('待确认晋级', cs.filter(function (c) { return !c.promoted && c.tier !== 'shared'; }), function () { return '<span style="display:flex;gap:6px"><button class="btn sec press" data-cand="reject">共享豁免</button><button class="btn pri press" data-cand="promote">晋级规则</button></span>'; }) +
        candGrp('已晋级记录', cs.filter(function (c) { return c.promoted; }), function () { return '<button class="btn sec press" data-cand="reject">撤销</button>'; }, 'fd-approved') +
        candGrp('已识别公共基础设施（自动隔离）', cs.filter(function (c) { return !c.promoted && c.tier === 'shared'; }), function () { return '<span class="badge b-gray">不绑单应用</span>'; }, 'fd-shared')
      : '<div class="glass empty">' + (self ? '暂无待审本机候选域名' : '本机候选域名暂不可用') + '</div>';
  var unmatched = unm.length ? '<div class="glass sni">' +
      unm.slice(0, 6).map(function (s) {
        var inf = typeof classifyInfraHost === 'function' ? classifyInfraHost(s) : null;
        return '<div class="sni-row' + (inf && inf.shared ? ' is-shared-infra' : '') + '"><span class="dw" style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;width:100%"><span class="d mono">' + esc(s) + '</span>' + (inf ? infraBadgeHtml(inf) : '') + '</span></div>';
      }).join('') + '</div>' : '';
  var unknown = '<div class="glass sni" id="dpi-unknown"></div>';
  var tools = '<div class="glass rows">' +
      (typeof fpFold === 'function' ? fpFold() : '') +
      (typeof rulepackFold === 'function' ? rulepackFold() : '') +
    '</div>';

  if (focused) {
    return '<header class="fd-title"><h2>规则中心</h2><button type="button" class="linkish press" data-act="disc-scan">扫描安装包</button></header>' +
      disc + '<h3 class="fd-subtitle">本机候选规则 <small>' + cs.length + '</small></h3>' + candidates +
      (unmatched ? focusDataFold('fd-sni', '本机未匹配域名', num(self.unmatched_snis_pending, unm.length) + ' 条', unmatched) : '') +
      focusDataFold('fd-unknown', '热点未识别域名', '生成规则',
        '<div class="note" id="dpi-unknown-t">自动识别公共 CDN / SDK</div>' + unknown) +
      '<h3 class="fd-subtitle">管理规则库</h3>' + tools;
  }

  return (
    '<div class="sec"><span>1. 新发现的应用 <small>共现域名 + 本机 APK + 证书主体自动聚类</small></span><button class="linkish" data-act="disc-scan">扫描安装包</button></div>' + disc +
    '<div class="sec"><span>2. 本机应用转换候选规则 <small>单应用独占主域名飞轮</small></span><span class="r">' + cs.length + '</span></div>' + candidates +
    (unmatched ? '<div class="sec"><span>本机未匹配 SNI 实时观察 <small>自动标注公共 CDN / SDK</small></span><span class="r">' + num(self.unmatched_snis_pending, unm.length) + '</span></div>' + unmatched : '') +
    '<div class="sec"><span>3. 热点未识别域名补库 <small id="dpi-unknown-t">自动过滤公共 CDN / SDK · 一键生成规则</small></span></div>' + unknown +
    '<div class="sec"><span>4. 人工纠正、群智规则包与自定义 JSON 库</span></div>' + tools);
}


// Prefer an application-family pictogram over an ambiguous first letter. The
// label remains the authoritative identity, including unknown/system UIDs.
var focusAppGlyphs = [
  [/teams/i, '#5753ac', 'M5 6h8q2 0 2 2v8q0 2-2 2H5q-2 0-2-2V8q0-2 2-2Zm10 4 6-3v10l-6-3'],
  [/Windows 更新/i, '#226aba', 'M19 11a7 7 0 0 0-12.8-3M5 13a7 7 0 0 0 12.8 3M5 4v5h5m4 6h5v5'],
  [/iCloud|云盘|云备份/i, '#1884cb', 'M8 18h9a4.8 4.8 0 1 0-.1-9.6A6 6 0 0 0 5.6 10 4.1 4.1 0 0 0 8 18Z'],
  [/VPN|代理隧道|代理客户端/i, '#555779', 'M4 6l8-3 8 3v5q0 6-8 10-8-4-8-10V6Zm8 5v3m1.5-4a1.5 1.5 0 1 1-3 0 1.5 1.5 0 0 1 3 0Z'],
  [/局域网/i, '#45617b', 'M9 3h6v5H9zM3 16h6v5H3zm12 0h6v5h-6zM12 8v4m-6 4v-4h12v4'],
  [/快手|kuaishou|gifmaker/i, '#c15123', 'M4 11h11v9H4zm11 3 5-3v9l-5-3M9 6.5a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0ZM16 6.5a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0Z'],
  [/天气|weather/i, '#267dae', 'M7 20h10a4 4 0 1 0-.4-8A6 6 0 0 0 5 13a3.6 3.6 0 0 0 2 7ZM17 2v1m4 4h1m-2-3 .7-.7M14 7a3 3 0 0 1 6 1'],
  [/高德|地图|导航|maps?/i, '#178579', 'M3 11 21 3l-8 18-2-8Z'],
  [/淘宝|购物|商店|商城|eshop/i, '#bb5b1d', 'M5 8h14l2 13H3Zm4 3V6a3 3 0 1 1 6 0v5'],
  [/爱奇艺|iqiyi/i, '#14805b', 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0Zm-11-4 6 4-6 4Z'],
  [/小红书|redbook/i, '#c13950', 'M12 7Q8 4 3 5v13q5-1 9 2 4-3 9-2V5q-5-1-9 2Zm0 0v13'],
  [/飞书|feishu/i, '#196db5', 'M3 10 21 4l-6 16-4-6-4 3v-5ZM7 12 21 4l-10 10'],
  [/米家|smarthome/i, '#177e84', 'M3 11 12 3l9 8m-16-1v10h14V10m-9 5a2 2 0 1 1 4 0 2 2 0 0 1-4 0Z'],
  [/playstation|nintendo/i, '#355780', 'M5 6h14q3 0 3 3v6q0 3-3 3H5q-3 0-3-3V9q0-3 3-3Zm3 0v12m8-12v12M5 10h.1M19 14h.1'],
  [/未识别|未知/i, '#69717d', 'M21 12a9 9 0 1 0-18 0 9 9 0 1 0 18 0ZM9 9.5a3 3 0 1 1 4 2.7 1.5 1.5 0 0 0-1 1.6M12 17h.1'],
];
var appGlyphs = [
  [/微信|wechat|tencent\.mm/i, '#09845e', 'M16 13a7 7 0 1 0-10 3l-1 3 4-2m12-1a5 5 0 1 0-3 4.6L21 22l-.7-3.5Z M7 9h.1M11.4 9h.1'],
  [/telegram|电报/i, '#0980ae', 'M3 10.5 21 3l-4 18-6-5-3 3v-5Zm5 3.5L17 7l-6 9'],
  [/哔哩|bilibili/i, '#ce4876', 'm8 3 4 4 4-4M6 7h12q3 0 3 3v7q0 3-3 3H6q-3 0-3-3v-7q0-3 3-3ZM8 12v3m8-3v3'],
  [/抖音|douyin|aweme|音乐|music/i, '#5a48bb', 'M10 17V6l10-2v11m-10 2a3 3 0 1 1-3-3h3m10 1a3 3 0 1 1-3-3h3M10 10l10-2'],
  [/youtube|netflix|视频|video/i, '#ca3949', 'M5 5h14q3 0 3 3v8q0 3-3 3H5q-3 0-3-3V8q0-3 3-3Zm5 4 5 3-5 3Z'],
  [/浏览器|chrome|browser|firefox/i, '#1766c7', 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM3 12h18m-9-9q-8 9 0 18 8-9 0-18Z'],
  [/原神|steam|王者|和平精英|game/i, '#285882', 'M5 18q-3 2-3-1l2-9q.5-3 4-2l4 1 4-1q3-1 4 2l2 9q0 3-3 1l-3-3H8ZM6 11h4m-2-2v4m7-1h.2m2-2h.2'],
  [/会议|zoom|meet/i, '#106cbf', 'M5 6h8q2 0 2 2v8q0 2-2 2H5q-2 0-2-2V8q0-2 2-2Zm10 4 6-3v10l-6-3'],
  [/QQ|消息|chat/i, '#177caf', 'M21 11a9 8 0 0 1-10 8l-6 2 .8-4a9 8 0 1 1 15.2-6ZM8 10h8m-8 4h4']
];
function appGlyph(name, pkg) {
  var label = name + ' ' + (pkg || '');
  var matches = function (row) { return row[0].test(label); };
  var hit = (focusLayout() && focusAppGlyphs.find(matches)) || appGlyphs.find(matches);
  var color = hit ? hit[1] : appColor(pkg || name);
  var mark = hit ? '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"><path d="' + hit[2] + '"/></svg>' : esc(Array.from(name)[0] || '?');
  return '<span class="appi" aria-hidden="true" style="--app-color:' + color + '">' + mark + '</span>';
}
function appRow(r, mx) {
  var a = r.a, key = 'app' + r.uid, nm = r.name;
  var isExcl = !!(a.flywheel_excluded || (a.pkg && S.cfg && Array.isArray(S.cfg.flywheel_exclude_user) && S.cfg.flywheel_exclude_user.indexOf(a.pkg) >= 0));
  var snis = (a.top_snis || []).slice(0, 6), rules = (a.top_rules || []).slice(0, 4), hits = a.rule_hit_counts || {};
  var val = r.bytes ? bytes(r.bytes) : num(a.total_conns) + ' 次';
  return '<div class="row-wrap' + (S.open[key] ? ' open' : '') + '" data-foldkey="' + esc(key) + '"><button class="row-h" data-act="fold" data-key="' + esc(key) + '">' +
    appGlyph(nm,a.pkg) +
    '<span class="tx"><div class="dev-name" style="font-size:14.5px"><span class="nm">' + esc(nm) + '</span>' + (isExcl ? '<span class="badge b-gray">已排除代理</span>' : '') + '</div>' +
      (r.bytes ? '<div class="bar1"><i style="width:' + Math.max(2, r.bytes / mx * 100).toFixed(1) + '%"></i></div>' : '<div class="s">' + (a.last_seen ? '最近 ' + ago(a.last_seen) : '') + '</div>') + '</span>' +
    '<span style="text-align:right"><div class="num" style="font-size:13px;font-weight:700">' + val + '</div><div style="font-size:11px;color:var(--text-3)">' + num(a.active_conns) + ' 连接</div></span>' + ico('chev', 'chev') + '</button>' +
    '<div class="fold"><div><div class="fold-in set-body">' +
      '<div class="note mono">' + esc(a.pkg || '(包名未解析)') + ' · uid ' + esc(r.uid) + '</div>' +
      (snis.length ? '<div class="dev-apps">' + snis.map(function (s) { return '<span class="a mono">' + esc(s) + '</span>'; }).join('') + '</div>' : '') +
      (rules.length ? '<div class="dev-apps"><span class="lb">命中规则</span>' + rules.map(function (x) { var n = num(hits[x]); return '<span class="badge ' + (n >= 10 ? 'b-ok' : 'b-gray') + '">' + esc(x) + (n ? ' · ' + n : '') + '</span>'; }).join('') + '</div>' : '') +
      (isExcl ? '<div class="note">VPN / 代理导管类应用：已自动隔离，不参与本机域名与指纹蒸馏</div>'
        : a.pkg ? '<button class="btn sec press" data-excl="' + esc(a.pkg) + '" data-name="' + esc(nm) + '">排除 · 标记为代理不学习规则</button>' : '') +
    '</div></div></div></div>';
}

function dtLocal(ms) { var d = new Date(ms); return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + 'T' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()); }
function exportDiagBoxHtml() {
  return '<div class="glass' + (S.open.dpiexp ? ' open' : '') + '" data-foldkey="dpiexp"><button class="card-h" data-act="fold" data-key="dpiexp">' + gi('blue', 'down') + '<span class="tx"><div class="t">抓包样本与时间段诊断导出</div><div class="s">按时间窗打包 DPI 明细与规则快照，存至下载目录</div></span>' + ico('chev', 'chev') + '</button>' +
    '<div class="fold"><div><div class="fold-in set-body">' +
      '<div class="field">快速选择时间范围<div class="chips">' + [[15, '最近 15 分'], [60, '最近 1 小时'], [180, '最近 3 小时'], [360, '最近 6 小时']].map(function (x) {
        return '<button class="chip press' + (x[0] === (S.expMin || 60) ? ' on' : '') + '" data-exp-min="' + x[0] + '">' + x[1] + '</button>'; }).join('') + '</div></div>' +
      '<div class="grid2"><label class="field">起始<span class="box"><input type="datetime-local" id="exp-from" value="' + dtLocal(Date.now() - (S.expMin || 60) * 60000) + '"></span></label><label class="field">结束<span class="box"><input type="datetime-local" id="exp-to" value="' + dtLocal(Date.now()) + '"></span></label></div>' +
      '<label class="field">备注（可选）<span class="box ta"><textarea id="exp-notes" maxlength="2000" placeholder="例如：某游戏 UDP 未命中，附上时间段分析"></textarea></span></label>' +
      '<button class="btn pri wide press" data-act="export-build"' + (S.exporting ? ' disabled' : '') + '>' + ico('down') + (S.exporting ? '正在打包…' : '打包导出样本') + '</button><div id="exp-result" data-keep></div>' +
      '<div class="sec" style="margin-top:6px"><span>最近的导出</span><button class="linkish" data-act="export-list">刷新</button></div><div class="rows" id="exp-list" data-keep><div class="note">点「刷新」加载列表</div></div>' +
    '</div></div></div></div>';
}
var exportListSeq = 0;
function loadExports() {
  var seq = ++exportListSeq, el = $('#exp-list');
  return api.get('/api/exports').then(function (r) {
    if (seq !== exportListSeq || !el || el !== $('#exp-list')) return;
    var l = r.exports || [];
    el.innerHTML = l.length ? l.slice(0, 20).map(function (x) {
      return '<button class="row" data-dl="' + esc(x.name) + '" data-url="' + esc(x.download_url || '') + '">' + gi('blue', 'down') + '<span class="tx"><div class="t mono" style="font-size:12.5px;word-break:break-all">' + esc(x.name) + '</div><div class="s">' + esc(x.modified || '') + ' · ' + bytes(x.size) + '</div></span><span class="hint-a">' + (KSU ? '存到下载' : '下载') + '</span></button>';
    }).join('') : '<div class="empty">还没有导出过</div>';
  }).catch(function (e) { if (seq === exportListSeq && el && el === $('#exp-list')) el.innerHTML = '<div class="empty">' + esc(errText(e)) + '</div>'; });
}
function buildExport(btn) {
  if (S.exporting) return;
  var f = Date.parse($('#exp-from').value), t = Date.parse($('#exp-to').value), notes = $('#exp-notes').value.trim();
  if (!(f > 0) || !(t > 0) || t <= f) { toast('时间范围不对', 'err'); return; }
  S.exporting = true; btn.disabled = true; btn.lastChild.textContent = '正在打包…';
  api.post('/api/export', { from: Math.floor(f / 1000), to: Math.floor(t / 1000), notes: notes ? [notes] : [] }, { timeout: 90000, maxTime: 85 }).then(function (r) {
    if (r.status !== 'ok') throw new Error(r.error || '打包失败');
    var tr = (r.manifest && r.manifest.tracks) || {};
    var result = $('#exp-result');
    if (result) result.innerHTML = '<div class="note" style="margin-top:4px">' + uiSvg('check') + ' ' + esc(r.name) + ' · ' + bytes(r.size_bytes) + '<br>' + Object.keys(tr).map(function (k) { return esc(k) + (tr[k].included ? ' ' + tr[k].file_count + ' 个文件' : ' 无'); }).join(' · ') + '</div>';
    toast('导出完成 · ' + bytes(r.size_bytes));
    if (result && !document.hidden && S.page === 'stats' && S.aseg === 'dpi') loadExports();
  }).catch(function (e) { toast(errText(e), 'err'); }).then(function () {
    S.exporting = false;
    var current = $('[data-act="export-build"]');
    if (current) { current.disabled = false; current.lastChild.textContent = '打包导出样本'; }
  });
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
function studioDistillFeedback(r) {
  var raw = r && detailJSON(r), d = raw && (raw.distill || raw);
  if (!r || r.ok !== true || !d || !Number.isFinite(d.exclusive_fps) || !Number.isFinite(d.startup_usable)) {
    return { text: '蒸馏结果未确认', tone: 'warn' };
  }
  var synced = d.dpi_synced === true && r.status !== 'partial' && r.status !== 'pending_sync';
  return { text: '蒸馏完成 · 专属特征 ' + d.exclusive_fps + ' 个 · 启动特征 ' + d.startup_usable + ' 个' +
    (synced ? ' · 已同步' : ' · 等待同步'), tone: synced ? 'ok' : 'warn' };
}
function selfToggle(el, path) {
  var on = el.getAttribute('aria-checked') === 'true';
  var lbl = el.getAttribute('aria-label') || '自训设置';
  pend(el, true);
  api.post('/api/self/' + path, { enabled: on }).then(function (r) {
    var feedback = studioWriteFeedback(r, on, lbl);
    if (S.selfCfg && path !== 'toggle') S.selfCfg[path.split('/')[0] + '_enabled'] = on;
    undoToast(feedback.text, function () {
      var rev = !on;
      return api.post('/api/self/' + path, { enabled: rev }).then(function (r2) {
        var undo = studioWriteFeedback(r2, rev, lbl);
        if (S.selfCfg && path !== 'toggle') S.selfCfg[path.split('/')[0] + '_enabled'] = rev;
        if (el && el.isConnected) el.setAttribute('aria-checked', String(rev));
        toast('已撤销 · ' + undo.text, undo.tone);
        return loadApps();
      }).then(function () {
        if (S.page === 'apps') renderApps(false);
        if (S.page === 'stats' && S.aseg === 'dpi') paintDpi();
      });
    }, { kind: feedback.tone });
    setTimeout(function () { loadApps().then(function () { if (S.page === 'apps') renderApps(false); if (S.page === 'stats' && S.aseg === 'dpi') paintDpi(); }); }, 800);
  }).catch(function (e) { el.setAttribute('aria-checked', String(!on)); toast(errText(e), 'err'); }).then(function () { pend(el, false); });
}
function candAct(kind, apex) {
  api.action(kind === 'promote' ? 'candidate_promote' : 'candidate_reject', { apex: apex }).then(function () {
    toast(kind === 'promote' ? apex + ' 已批准，等待识别服务确认' : apex + ' 已标记为共享基础设施');
    return loadApps();
  }).then(function () { if (S.page === 'apps') renderApps(false); }).catch(function (e) { toast(errText(e), 'err'); });
}
function excludeApp(pkg, name) {
  confirmSheet('不学习「' + name + '」的规则？', 'VPN / 代理类应用会代发其他应用的流量，排除后它的域名不会被学成单应用规则。', '排除', { safe: true }).then(function (ok) {
    if (!ok) return;
    api.action('flywheel_exclude_set', { op: 'add', pkg: pkg }).then(function () {
      undoToast('已排除 ' + name, function () {
        return api.action('flywheel_exclude_set', { op: 'remove', pkg: pkg }).then(function () {
          toast('已撤销排除 ' + name);
          return loadConfig();
        }).then(function () {
          if (S.page === 'apps') renderApps(false);
          if (S.page === 'settings') renderSettings(false);
        });
      });
      return loadConfig();
    }).then(function () { if (S.page === 'apps') renderApps(false); if (S.page === 'settings') renderSettings(false); }).catch(function (e) { toast(errText(e), 'err'); });
  });
}

(function bindAppsHostEntryDelegate() {
  if (typeof document === 'undefined' || document.__appsHostEntryBound) return;
  document.__appsHostEntryBound = true;
  document.addEventListener('click', function (ev) {
    var t = typeof evEl === 'function' ? evEl(ev) : (ev && ev.target);
    if (!t || typeof t.closest !== 'function') return;
    var btn = t.closest('[data-apps-host-jump]');
    if (!btn) return;
    ev.preventDefault();
    var md = btn.getAttribute('data-apps-host-jump') || 'live';
    if (typeof haptic === 'function') haptic(8);
    if (typeof window.openV6Subtab === 'function') {
      window.openV6Subtab('host', { mode: md });
    } else if (typeof go === 'function') {
      go('vector');
    }
  });
})();

