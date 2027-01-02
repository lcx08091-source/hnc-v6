/* HNC WebUI · vector_v6.js —— HNC v6.5.0-rc.4 · 智能护航、本机守护、隐私安检与连接排障中心
 * 设计准则:
 *   1. 全站原语彻底收口: 统一复用 .hero.v6-hero、.cc-bento-row/.cc-tile、seg() 弹簧胶囊与 .sgrp.scard.glass.open 标准卡片，零孤岛私有大卡。
 *   2. 诚实三态与正交双连接: 严格区分热点待机/热点就绪无设备/热点活跃三态；热点连接数与本机连接数正交独立展示与检索。
 *   3. 本机守护全功能工作台: 完整对接 /api/local_apps/traffic、power、privacy_audit、firewall 与 self_firewall_* / self_dns_* 动作，严守零唤醒租约纪律。
 *   4. 永久红线严守: 零表情字符 · 零拖动滑块（纯直接数字输入） · 全量 SVG 宽高硬锁 · LeakGuard 100% 原始未打码 raw_value 转义展示 · 四大主题自适应。
 */
'use strict';

var V6_API = {
  sync: '/api/vector_sync',
  lgEvents: '/api/leakguard/events',
  lgStream: '/api/leakguard/stream',
  lgClear: '/api/leakguard/clear',
  lgConfig: '/api/leakguard/config',
  lgBlockDomain: '/api/leakguard/block-domain',
  lgWhitelist: '/api/leakguard/whitelist',
  lgUndoBlock: '/api/leakguard/undo-block',
  express: '/api/v6/express',
  updateLeash: '/api/v6/update_leash',
  thermo: '/api/v6/thermo',
  scalpelFlows: '/api/v6/scalpel/flows',
  scalpelCut: '/api/v6/scalpel/cut',
  blackbox: '/api/v6/blackbox',
  multiIface: '/api/v6/multi_iface',
  nativeSubtrees: '/api/v6/native_subtrees',
  localTraffic: '/api/local_apps/traffic',
  localPower: '/api/local_apps/power',
  localPrivacy: '/api/local_apps/privacy_audit',
  localFirewall: '/api/local_apps/firewall',
  selfToggle: '/api/self/toggle'
};

/* 严格 HTML 转义，防止恶意 HTTP Path / User-Agent / 原始报文切片触发 XSS */
function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}

/* 在已安全转义的原始 HTTP 报文中精确高亮命中的完整明文值 raw_value（零正则注入风险、严禁星号打码） */
function highlightRawSnippet(snippet, rawVal) {
  var src = String(snippet == null ? '' : snippet);
  var needle = String(rawVal == null ? '' : rawVal);
  if (!src) return '<span class="note">（当前记录未附带原始 HTTP 报文片段）</span>';
  if (!needle) return escapeHtml(src);
  var out = '', idx = 0, hit = -1;
  while ((hit = src.indexOf(needle, idx)) !== -1) {
    out += escapeHtml(src.slice(idx, hit)) + '<mark class="lgd-hl">' + escapeHtml(needle) + '</mark>';
    idx = hit + needle.length;
  }
  out += escapeHtml(src.slice(idx));
  return out;
}

/* 从原始 HTTP 报文切片中提取请求行 Path 与 User-Agent */
function extractHttpMetaFromSnippet(snippet) {
  var res = { method: '', path: '', ua: '' };
  var s = String(snippet || '');
  if (!s) return res;
  var lines = s.split(/\r?\n/);
  if (lines.length > 0) {
    var m0 = /^\s*(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)/i.exec(lines[0]);
    if (m0) {
      res.method = m0[1].toUpperCase();
      res.path = m0[2];
    }
  }
  for (var i = 1; i < lines.length; i++) {
    var um = /^\s*user-agent\s*:\s*(.+?)\s*$/i.exec(lines[i]);
    if (um) {
      res.ua = um[1];
      break;
    }
  }
  return res;
}

function v6ValidIp(ip) {
  var s = String(ip || '').trim();
  if (s.charAt(0) === '[' && s.charAt(s.length - 1) === ']') s = s.slice(1, -1);
  if (!s || s === '-' || s === '—') return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    return s.split('.').every(function (p) { var n = parseInt(p, 10); return n >= 0 && n <= 255; });
  }
  return s.indexOf(':') >= 0 && /^[0-9a-fA-F:.]+$/.test(s);
}

/* 提取纯 IPv4/IPv6 字面量（支持 [ipv6]:port / ipv4:port），若是域名或空则返回 '' */
function v6ExtractPureIp(hostRaw) {
  var s = String(hostRaw || '').trim();
  if (!s || s === '-' || s === '—') return '';
  if (s.charAt(0) === '[') {
    var rb = s.indexOf(']');
    if (rb > 1) {
      var inner6 = s.slice(1, rb);
      var rest6 = s.slice(rb + 1);
      if ((!rest6 || /^:\d{1,5}$/.test(rest6)) && v6ValidIp(inner6)) return inner6;
    }
    return '';
  }
  if (v6ValidIp(s)) return s;
  var m4 = /^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/.exec(s);
  if (m4 && v6ValidIp(m4[1])) return m4[1];
  return '';
}

/* 识别回环、私网、链路本地、CGNAT 及代理 Fake-IP (198.18.0.0/15, fc00::/7) */
function v6IsFakeOrPrivateIp(ipRaw) {
  var s = v6ExtractPureIp(ipRaw) || String(ipRaw || '').trim().replace(/^\[|\]$/g, '');
  s = s.toLowerCase();
  if (!v6ValidIp(s)) return false;
  if (s.indexOf('::ffff:') === 0) s = s.slice(7);
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    var p = s.split('.').map(function (x) { return parseInt(x, 10); });
    if (p[0] === 0 || p[0] === 10 || p[0] === 127 || p[0] >= 224) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 198 && (p[1] === 18 || p[1] === 19)) return true;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
    return false;
  }
  if (s === '::' || s === '::1') return true;
  if (/^(fc|fd)[0-9a-f]{0,2}:/.test(s)) return true;
  if (/^fe[89ab][0-9a-f]:/.test(s)) return true;
  if (/^ff[0-9a-f]{0,2}:/.test(s)) return true;
  return false;
}

/* 统一格式化 host/IP 与端口，IPv6 自动包裹方括号为 [ipv6]:port */
function v6FmtHostPort(hostOrIp, port) {
  var h = String(hostOrIp == null ? '' : hostOrIp).trim();
  if (!h || h === '—') return port ? ('—:' + port) : '—';
  var hasBracket = h.charAt(0) === '[' && h.indexOf(']') > 0;
  var isV6 = !hasBracket && h.indexOf(':') >= 0;
  if (port != null && port !== '' && Number(port) > 0) {
    return (isV6 ? ('[' + h + ']') : h) + ':' + port;
  }
  return h;
}

/* 过滤后端占位的 uid: / isolated: 伪包名，防止传给防火墙校验报错或重复展示 */
function v6CleanHostRealPkg(pkg) {
  var s = String(pkg || '').trim();
  if (!s || /^(uid|isolated):/i.test(s)) return '';
  return s;
}

/* 本机事件应用名兜底：uid <= 0 统一展示为「本机未知连接」，杜绝刺眼的 UID 0 */
function v6HostEventAppLabel(appName, pkg, uid) {
  var nm = String(appName || '').trim();
  if (nm && !/^uid\s*[:#-]?\s*0$/i.test(nm) && !/^(uid|isolated):/i.test(nm)) return nm;
  var cp = v6CleanHostRealPkg(pkg);
  if (cp) return cp;
  var u = Math.round(num(uid, 0));
  return u > 0 ? ('UID ' + u) : '本机未知连接';
}

function v6ValidMac(m) {
  return /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(String(m || '').trim());
}

/* 纯内联矢量线条图标库（自带 .v6-ic 与 width/height 双重硬锁，杜绝任何 Flex 容器下无约束放大） */
var V6_SVGS = {
  shieldAlert: '<path d="M12 21.5s7.5-3.6 7.5-9.8V5.4L12 2.6 4.5 5.4v6.3c0 6.2 7.5 9.8 7.5 9.8Z" fill="currentColor" fill-opacity=".15"/><path d="M12 21.5s7.5-3.6 7.5-9.8V5.4L12 2.6 4.5 5.4v6.3c0 6.2 7.5 9.8 7.5 9.8Z"/><path d="M12 8.2v4.4M12 16h.01"/>',
  shieldOk: '<path d="M12 21.5s7.5-3.6 7.5-9.8V5.4L12 2.6 4.5 5.4v6.3c0 6.2 7.5 9.8 7.5 9.8Z" fill="currentColor" fill-opacity=".15"/><path d="M12 21.5s7.5-3.6 7.5-9.8V5.4L12 2.6 4.5 5.4v6.3c0 6.2 7.5 9.8 7.5 9.8Z"/><path d="m8.8 12.2 2.2 2.2 4.4-4.6"/>',
  express: '<polygon points="13.2 2.4 4.4 13.4 11.6 13.4 10.6 21.6 19.6 10.6 12.4 10.6 13.2 2.4" fill="currentColor" fill-opacity=".18"/><polygon points="13.2 2.4 4.4 13.4 11.6 13.4 10.6 21.6 19.6 10.6 12.4 10.6 13.2 2.4"/>',
  leash: '<rect x="2.8" y="6.8" width="7.6" height="10.4" rx="3.5" fill="currentColor" fill-opacity=".15"/><rect x="13.6" y="6.8" width="7.6" height="10.4" rx="3.5" fill="currentColor" fill-opacity=".15"/><rect x="2.8" y="6.8" width="7.6" height="10.4" rx="3.5"/><rect x="13.6" y="6.8" width="7.6" height="10.4" rx="3.5"/><path d="M8.2 12h7.6"/>',
  thermo: '<path d="M14 14.76V5.5a2 2 0 1 0-4 0v9.26a4 4 0 1 0 4 0Z" fill="currentColor" fill-opacity=".16"/><path d="M14 14.76V5.5a2 2 0 1 0-4 0v9.26a4 4 0 1 0 4 0Z"/><circle cx="12" cy="17.5" r="1.5" fill="currentColor" stroke="none"/><path d="M16.8 6h2.2M16.8 9.5h1.6"/>',
  scalpel: '<path d="m19.6 4.4-9.8 9.8-4.6 1.2 1.2-4.6 9.8-9.8a2.4 2.4 0 0 1 3.4 3.4Z" fill="currentColor" fill-opacity=".16"/><path d="m19.6 4.4-9.8 9.8-4.6 1.2 1.2-4.6 9.8-9.8a2.4 2.4 0 0 1 3.4 3.4Z"/><path d="M3.5 20.5h11"/><path d="m14.5 6.5 3 3"/>',
  cut: '<circle cx="6" cy="6" r="2.6"/><circle cx="6" cy="18" r="2.6"/><path d="M20 4 8.2 15.8M14.5 14.5 20 20M8.2 8.2 12 12"/>',
  freeze: '<path d="M12 2.5v19M4.8 6.8l14.4 10.4M19.2 6.8 4.8 17.2"/><circle cx="12" cy="12" r="2.2" fill="currentColor" fill-opacity=".2"/>',
  blackbox: '<rect x="3" y="4.5" width="18" height="15" rx="3" fill="currentColor" fill-opacity=".14"/><rect x="3" y="4.5" width="18" height="15" rx="3"/><path d="M6.5 13h2.4l1.6-3.8 2.6 6.2 1.8-3.4h2.6"/>',
  vault: '<path d="M4 7.5A2.5 2.5 0 0 1 6.5 5h11A2.5 2.5 0 0 1 20 7.5v9a2.5 2.5 0 0 1-2.5 2.5h-11A2.5 2.5 0 0 1 4 16.5v-9Z" fill="currentColor" fill-opacity=".14"/><path d="M4 7.5A2.5 2.5 0 0 1 6.5 5h11A2.5 2.5 0 0 1 20 7.5v9a2.5 2.5 0 0 1-2.5 2.5h-11A2.5 2.5 0 0 1 4 16.5v-9Z"/><circle cx="12" cy="12" r="2.6"/><path d="M12 9.4V7.8M12 16.2v-1.6M9.4 12H7.8M16.2 12h-1.6"/>',
  chev: '<polyline points="6 9 12 15 18 9"/>'
};
function v6Svg(name, cls) {
  return '<svg class="v6-ic' + (cls ? ' ' + cls : '') + '" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (V6_SVGS[name] || V6_SVGS.express) + '</svg>';
}

/* 全局 v6 状态仓 */
// HTTP 脚本超时后浏览器仍可能执行原请求。相同资源再次执行时保留已打开的面板、任务和计时器。
var V6 = (typeof window !== 'undefined' && window.HNCVectorV6 && window.HNCVectorV6.V6) || {
  subtab: LS.get('hnc6.v6_subtab', 'escort'), // 'escort' | 'host' | 'privacy' | 'troubleshoot'
  healthOpen: false,
  dismissedHealth: '',
  advOpen: { exp: false, leash: false, thermo: false, lgCfg: false, lgGuard: false, bbNet: false },
  mutUntil: { lg: 0, express: 0, leash: 0, thermo: 0, hostFw: 0, selfCap: 0 },
  loaded: false,
  apiSupported: { lg: true, v6: true },
  lg: {
    total_hits: 0,
    window_hits: 0,
    raw_total_hits: 0,
    hit_offset: Math.max(0, Math.round(num(LS.get('hnc6.lg_hit_offset', 0), 0))),
    host_hits: 0,
    hotspot_hits: 0,
    hotspot_affected_devices: 0,
    affected_apps: 0,
    affected_devices: 0,
    hotspot_blocked_domains: 0,
    self_blocked_domains: 0,
    blocked_domains: 0,
    blocked_set: {},
    epoch: '', revision: 0, detailRevision: null, clearSeq: 0,
    pushSeq: 0, retryCount: 0, retryT: 0,
    notify_enabled: true,
    lockscreen_mask: true,
    capacity: 300,
    cooldown_sec: 300,
    whitelist: [],
    whitelist_count: 0,
    undo_stack: [],
    undo_count: 0,
    events: [],
    openIds: {},
    inspectedId: '',
    visibleLimit: 30,
    originFilter: 'ALL', // 'ALL' | 'host' | 'hotspot'
    typeFilter: 'ALL',
    q: '',
    sseActive: false,
    sseFailed: false
  },
  express: {
    configKnown: false, macsKnown: false, macsAt: 0, readAt: 0, directAt: 0, saving: false, watching: null,
    enabled: false, auto_detect: false, state: '', active: null,
    forced_macs: [], escorted_macs: [], escort_reasons: {},
    bg_ceil_pct: null, configured_bg_ceil_pct: null, cooldown_remaining_sec: 0, transitions: null,
    dataplane_status: 'unknown', dataplane_mode: '', dataplane_detail: '', qdisc: '',
    tier: ''
  },
  leash: {
    configKnown: false, repairSHA: '', hasConfig: false, sessionsKnown: false, readAt: 0, directAt: 0, saving: false,
    enabled: false, grace_mb: 0, leash_kbps: 0, sessions: [], leashed_count: 0, applied_count: null,
    evidence: false, dataplane_status: 'unknown', dataplane_error: ''
  },
  thermo: {
    enabled: true,
    stage2_shaper_enabled: true,
    stage1_temp_c: 42,
    stage2_temp_c: 45,
    low_bat_pct: 20,
    temp_c: 0,
    battery_temp_c: 0,
    shell_temp_c: 0,
    shell_temp_available: false,
    shell_zone: '',
    battery_spoof_suspected: false,
    capacity_pct: 0,
    bat_available: null,
    sensor_checked: false,
    reason_code: '',
    reason_zh: '',
    bat_status: '',
    is_charging: false,
    vector_express_active: false,
    stage2_exempt: false,
    exempt_reason: '',
    low_battery_cruise: false,
    cool_hold_remaining_sec: 0,
    raw_stage: 0,
    stage: 0,
    stage_label: '待读取'
  },
  scalpel: {
    open: false,
    scopeDomain: 'all', // 'all' | 'hotspot' | 'host'
    scopeMac: '',
    scopeIp: '',
    devName: '',
    protoFilter: 'ALL',
    q: '',
    paused: false,
    loading: false,
    readable: true,
    hotspotFlows: 0,
    hostFlows: 0,
    hasSplitCounts: false,
    globalFlows: [],
    globalTotalFlows: 0,
    drawerFlows: [],
    drawerTotal: 0,
    active_rules: [],
    activeRulesCount: 0,
    cutTotal: 0,
    timer: 0,
    err: ''
  },
  host: {
    mode: LS.get('hnc6.v6_host_mode', 'live'), // 'live' | 'traffic' | 'power' | 'firewall'
    includeSystem: LS.get('hnc6.v6_host_sys', '0') === '1',
    q: '',
    period: LS.get('hnc6.v6_host_period', 'today'), // 'boot' | 'today' | '7d' | '30d'
    net: LS.get('hnc6.v6_host_net', 'all'), // 'all' | 'mobile' | 'wifi'
    powerSort: LS.get('hnc6.v6_host_psort', 'bg_mah'), // 'bg_mah' | 'screen_off_mah' | 'wakelock_ms' | 'radio_ms' | 'cpu_bg_ms'
    pollTimer: 0,
    trafficLoading: false,
    powerLoading: false,
    privacyLoading: false,
    fwLoading: false,
    trafficLoadedAt: 0,
    powerLoadedAt: 0,
    privacyLoadedAt: 0,
    fwLoadedAt: 0,
    trafficErr: '',
    powerErr: '',
    privacyErr: '',
    fwErr: '',
    traffic: {
      available: true,
      reason: '',
      rate_source: 'unavailable',
      rate_warming_up: false,
      history_limited: false,
      bg_split_available: true,
      summary: {
        total_rx_bps: 0,
        total_tx_bps: 0,
        total_bps: 0,
        total_bytes: 0,
        bg_total_bytes: 0,
        fg_total_bytes: 0,
        bg_ratio_pct: 0,
        app_count: 0,
        active_conn_apps: 0
      },
      apps: []
    },
    power: {
      available: true,
      reason: '',
      cached: false,
      refresh_throttled: false,
      bg_mah_available: false,
      bg_mah_reason: '',
      screen_off_mah_available: false,
      device_summary: {
        battery_capacity_mah: 0,
        computed_drain_mah: 0,
        actual_discharge_mah: 0,
        screen_off_discharge_mah: 0,
        time_on_battery_ms: 0,
        screen_off_on_battery_ms: 0
      },
      apps: []
    },
    privacy: {
      available: true,
      reason: '',
      self_capture_enabled: false,
      self_capture_mode: '',
      summary: {
        cleartext_http_conns: 0,
        direct_dns_conns: 0,
        tracker_sdk_conns: 0,
        bg_active_conns: 0,
        risky_apps_count: 0
      },
      findings: []
    },
    firewall: {
      updated_at: 0,
      uid_rules: [],
      uid_map: {},
      blocked_domains: [],
      blocked_set: {},
      protected_packages: [
        'com.agy',
        'com.android.webview',
        'com.google.android.webview',
        'com.rifsxd.ksunext',
        'com.sukisu.ultra',
        'com.topjohnwu.magisk',
        'io.github.vvb2060.magisk',
        'me.bmax.apatch',
        'me.weishu.kernelsu'
      ],
      uid_rule_count: 0,
      blocked_domain_count: 0
    },
    appSheet: {
      open: false,
      uid: -1,
      pkg: '',
      appName: '',
      isSystem: false,
      flows: [],
      loading: false,
      err: '',
      timer: 0
    }
  },
  blackbox: {
    granularity_ms: 200,
    total_ticks: 0,
    incident_count: 0,
    latest_jitter_ms: 0,
    latest_rtt_ms: 0,
    rtt_probe_active: null,
    incidents: []
  },
  arbiter: {
    active: false,
    source: '',
    reason: '',
    down_mbps: 0,
    up_mbps: 0,
    sources: []
  },
  multiIface: { shape_targets: null, primary_downstream: '', updated_at: 0, probed: false },
  subtrees: {
    qos_mode: 'balanced_50_35_15',
    tier1_pct: 50,
    tier2_pct: 35,
    tier3_pct: 15,
    full_restores: 0
  },
  vault: {
    last_sha256: '',
    last_file_count: 0,
    last_restored: 0
  },
  _committed: {
    express: null,
    leash: null,
    thermo: { enabled: true, stage2_shaper_enabled: true, stage1_temp_c: 42, stage2_temp_c: 45, low_bat_pct: 20 }
  },
  sse: null,
  sseRetryT: 0
};
V6.appSheet = V6.host.appSheet;
if (['escort', 'host', 'privacy', 'troubleshoot'].indexOf(V6.subtab) < 0) V6.subtab = 'escort';
if (['live', 'traffic', 'power', 'firewall'].indexOf(V6.host.mode) < 0) V6.host.mode = 'live';
if (['boot', 'today', '7d', '30d'].indexOf(V6.host.period) < 0) V6.host.period = 'today';
if (['all', 'mobile', 'wifi'].indexOf(V6.host.net) < 0) V6.host.net = 'all';
if (['bg_mah', 'screen_off_mah', 'wakelock_ms', 'radio_ms', 'cpu_bg_ms'].indexOf(V6.host.powerSort) < 0) V6.host.powerSort = 'bg_mah';

function fmtClockTs(ts) {
  if (!ts) return '--:--:--';
  var ms = ts > 1e12 ? ts : ts * 1000;
  var dt = new Date(ms);
  if (isNaN(dt.getTime())) return '--:--:--';
  return pad2(dt.getHours()) + ':' + pad2(dt.getMinutes()) + ':' + pad2(dt.getSeconds());
}

function leakTypeBadgeCode(tp) {
  var u = String(tp || 'PLAINTEXT').toUpperCase().replace(/[^A-Z0-9_-]/g, '_');
  if (u === 'COOKIE_TOKEN' || u === 'BEARER_TOKEN') return 'TOKEN';
  if (u === 'MAC') return 'MAC_ADDR';
  if (u === 'LATLNG' || u === 'LOCATION') return 'GPS';
  return u || 'PLAINTEXT';
}

/* 将机器枚举翻译为人一眼看懂的中文隐私类别 */
function leakTypeZh(tp) {
  var u = leakTypeBadgeCode(tp);
  if (/PHONE/.test(u)) return '手机号';
  if (/EMAIL/.test(u)) return '邮箱地址';
  if (/ID_CARD|IDCARD/.test(u)) return '身份证号';
  if (/CREDENTIAL/.test(u)) return '账号凭据';
  if (/GPS|LOC|LAT|LON/.test(u)) return '精准定位';
  if (/WIFI_BSSID|BSSID/.test(u)) return '周边Wi-Fi定位';
  if (/MAC/.test(u)) return '网卡地址';
  if (/TOKEN|BEARER|COOKIE|AUTH|PASS|KEY/.test(u)) return '登录凭据';
  if (/IMEI|IMSI|OAID|IDFA|ANDROID_ID|DEVICE|SERIAL/.test(u)) return '设备指纹';
  return '敏感明文';
}

function leakTypeBadgeCls(tp) {
  var u = leakTypeBadgeCode(tp);
  if (/PHONE|ID_CARD|IDCARD|CREDENTIAL|AUTH|TOKEN|COOKIE|PASS|GPS|LOC|IMEI|IMSI/.test(u)) return 'b-bad';
  if (/DEVICE_ID|OAID|ANDROID_ID|IDFA|MAC|BSSID|SERIAL/.test(u)) return 'b-warn';
  return 'b-acc';
}

function leakTypeGroup(tp) {
  var u = leakTypeBadgeCode(tp);
  if (/PHONE|EMAIL|ID_CARD|IDCARD/.test(u)) return 'PHONE';
  if (/GPS|LOC|LAT|LON|WIFI_BSSID|BSSID/.test(u)) return 'GPS';
  if (/MAC/.test(u)) return 'MAC_ADDR';
  if (/CREDENTIAL|TOKEN|AUTH|COOKIE|KEY|PASS/.test(u)) return 'TOKEN';
  if (/IMEI|IMSI|OAID|IDFA|ANDROID_ID|DEVICE/.test(u)) return 'DEVICE_ID';
  return 'OTHER';
}

/* ── 三级公共基础设施域名守卫识别与归一化 ── */
var V6_HARD_PROTECTED_HOSTS = [
  'connectivitycheck.gstatic.com', 'clients3.google.com', 'captive.apple.com',
  'www.msftconnecttest.com', 'msftconnecttest.com', 'dns.msftncsi.com',
  'connect.rom.miui.com', 'connectivitycheck.platform.hicloud.com',
  'wifi.vivo.com.cn', 'conn1.oppomobile.com', 'time.android.com', 'time.apple.com'
];

function v6NormInfraGuard(rawGuard, fallbackLevel, fallbackLabel, dstHost) {
  var lvl = '', lbl = '';
  if (rawGuard && typeof rawGuard === 'object') {
    lvl = String(rawGuard.level || rawGuard.guard_level || '').toLowerCase().trim();
    lbl = String(rawGuard.label || rawGuard.provider || rawGuard.reason_zh || rawGuard.reason || '').trim();
  } else if (typeof rawGuard === 'string' && rawGuard.trim()) {
    lvl = rawGuard.toLowerCase().trim();
  }
  if (!lvl && fallbackLevel) lvl = String(fallbackLevel).toLowerCase().trim();
  if (!lbl && fallbackLabel) lbl = String(fallbackLabel).trim();

  var h = String(dstHost || '').toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!lvl && h && !v6ValidIp(h)) {
    for (var i = 0; i < V6_HARD_PROTECTED_HOSTS.length; i++) {
      var ph = V6_HARD_PROTECTED_HOSTS[i];
      if (h === ph || h.slice(-(ph.length + 1)) === '.' + ph) {
        lvl = 'hard_block';
        lbl = lbl || '系统联网探测核心域';
        break;
      }
    }
    if (!lvl && typeof classifyInfraHost === 'function') {
      var inf = classifyInfraHost(h);
      if (inf && inf.shared && (inf.kind === 'cdn' || inf.kind === 'cloud')) {
        lvl = 'warn_confirm';
        lbl = lbl || inf.label || '共享云底座 CDN';
      }
    }
  }
  if (lvl === 'hard' || lvl === 'forbid' || lvl === 'protected') lvl = 'hard_block';
  else if (lvl === 'warn' || lvl === 'confirm' || lvl === 'shared_cdn') lvl = 'warn_confirm';
  if (lvl !== 'hard_block' && lvl !== 'warn_confirm') return null;
  return {
    level: lvl,
    label: lbl || (lvl === 'hard_block' ? '系统核心公共域' : '共享公共底座')
  };
}

function v6NormWhitelistItem(it, idx) {
  if (typeof it === 'string') {
    var sh = it.trim().toLowerCase();
    return sh ? { id: sh, scope: 'host', dst_host: sh, leak_type: '', mac: '', uid: 0, pkg: '', app_name: '', device_name: '', note: '', label: '' } : null;
  }
  if (!it || typeof it !== 'object') return null;
  var host = String(it.dst_host || it.domain || it.host || it.value || '').trim().toLowerCase();
  var lTypeRaw = String(it.leak_type || it.type || '').trim();
  var lType = (!lTypeRaw || lTypeRaw === '*' || lTypeRaw.toUpperCase() === 'ALL') ? '' : leakTypeBadgeCode(lTypeRaw);
  var mac = String(it.mac || it.client_mac || '').trim().toLowerCase();
  var uid = it.uid != null ? Math.round(num(it.uid, 0)) : 0;
  var pkg = v6CleanHostRealPkg(it.pkg || it.package || '').toLowerCase();
  var appName = String(it.app_name || '').trim();
  var defaultScope = mac && host ? 'device_host_type' : ((uid > 0 || pkg) && host ? 'app_host_type' : (lType ? 'host_type' : 'host'));
  var scope = String(it.scope || it.kind || defaultScope).toLowerCase();
  if (scope === 'device_host') scope = 'device_host_type';
  if (scope === 'app_host') scope = 'app_host_type';
  var d = mac ? devBy(mac) : null;
  var noteTxt = String(it.note != null ? it.note : (it.label || ''));
  var comboKey = scope + '|' + host + '|' + lType + '|' + mac + '|' + (uid > 0 ? uid : '') + '|' + pkg;
  var id = String(it.id || it.rule_id || it.key || (comboKey + '|' + (idx || 0)));
  return {
    id: id,
    comboKey: comboKey,
    hasServerId: !!(it.id || it.rule_id || it.key),
    scope: scope,
    dst_host: host,
    leak_type: lType,
    mac: mac,
    uid: uid > 0 ? uid : 0,
    pkg: pkg,
    app_name: appName,
    device_name: String(it.device_name || (d && d.name) || ''),
    note: noteTxt,
    label: noteTxt
  };
}

function v6IsEventWhitelisted(ev, wlList) {
  if (!ev || !Array.isArray(wlList) || !wlList.length) return false;
  var evOrigin = ev.origin || 'hotspot';
  var evHost = String(ev.dst_host || '').toLowerCase();
  var evType = leakTypeBadgeCode(ev.leak_type);
  var evMac = String(ev.mac || '').toLowerCase();
  var evUid = Math.round(num(ev.uid, 0));
  var evPkg = v6CleanHostRealPkg(ev.pkg).toLowerCase();
  for (var i = 0; i < wlList.length; i++) {
    var w = wlList[i];
    if (!w) continue;
    var wScope = String(w.scope || '').toLowerCase();
    if (wScope === 'device_host') wScope = 'device_host_type';
    if (wScope === 'app_host') wScope = 'app_host_type';
    if (w.dst_host) {
      if (evHost !== w.dst_host && evHost.slice(-(w.dst_host.length + 1)) !== '.' + w.dst_host && ev.dst_ip !== w.dst_host) continue;
    }
    if (wScope === 'app_host_type' || (w.uid > 0) || w.pkg) {
      if (evOrigin !== 'host') continue;
      var wPkg = v6CleanHostRealPkg(w.pkg).toLowerCase();
      var wUid = Math.round(num(w.uid, 0));
      var pkgMatch = !!(wPkg && evPkg && wPkg === evPkg);
      var uidMatch = !!(wUid > 0 && evUid > 0 && wUid === evUid);
      if (!pkgMatch && !uidMatch) continue;
    } else if (wScope === 'device_host_type' || w.mac) {
      if (evOrigin === 'host' || !w.mac || w.mac !== evMac) continue;
    }
    if ((wScope === 'host_type' || wScope === 'device_host_type' || wScope === 'app_host_type' || w.leak_type) && w.leak_type && leakTypeBadgeCode(w.leak_type) !== evType) continue;
    return true;
  }
  return false;
}

function v6NormUndoBlockItem(it, idx) {
  if (!it || typeof it !== 'object') return null;
  var host = String(it.dst_host || it.host || it.domain || it.value || '').trim();
  if (!host) return null;
  var alsoIp = String(it.also_ip || it.dst_ip || it.ip || '').trim();
  var targetScope = String(it.target_scope || it.scope || '').toLowerCase();
  var uid = it.uid != null ? Math.round(num(it.uid, 0)) : 0;
  var macs = Array.isArray(it.macs) ? it.macs.map(function (m) { return String(m || '').trim().toLowerCase(); }).filter(Boolean) : [];
  var mac = String(it.mac || (macs.length === 1 ? macs[0] : '') || '').trim().toLowerCase();
  if (!macs.length && mac) macs = [mac];
  var devLabel = String(it.device_name || it.app_name || '');
  if (!devLabel && targetScope === 'host') {
    devLabel = uid > 0 ? ('本机应用 UID ' + uid) : '本机应用';
  } else if (!devLabel && targetScope === 'both') {
    devLabel = '本机与热点双端';
  } else if (!devLabel && macs.length) {
    var names = macs.map(function (m) {
      var d0 = devBy(m);
      return (d0 && d0.name) ? d0.name : m;
    });
    devLabel = names.length <= 2 ? names.join('、') : (names[0] + ' 等 ' + names.length + ' 台设备');
  }
  var ts = num(it.ts != null ? it.ts : it.created_at, 0);
  return {
    id: String(it.id || it.undo_id || (host + '|' + uid + '|' + ts + '|' + (idx || 0))),
    hasServerId: !!(it.id || it.undo_id),
    kind: String(it.kind || (v6ExtractPureIp(host) ? 'ip' : 'domain')),
    target_scope: targetScope,
    uid: uid > 0 ? uid : 0,
    dst_host: host,
    also_ip: (alsoIp && alsoIp.toLowerCase() !== host.toLowerCase()) ? alsoIp : '',
    mac: mac,
    macs: macs,
    device_name: devLabel,
    ts: ts,
    timeStr: ts ? fmtClockTs(ts) : ''
  };
}

// 清空代次内按稳定 ID 保存已展示次数。旧的窗口总数无法区分等量换入，不能据此确认新行。
var V6_LEAK_RECEIPTS = 'hnc6.lg_seen_events';

function v6LeakReceipts() {
  var lg = V6.lg, text = LS.get(V6_LEAK_RECEIPTS, '');
  if (text !== lg.receiptText) {
    lg.receiptText = text;
    lg.receipts = null;
    if (text) {
      try {
        var saved = JSON.parse(text);
        if (saved && saved.hits && typeof saved.hits === 'object') lg.receipts = saved;
      } catch (_) {}
    }
  }
  return lg.receipts;
}

function v6UnreadLeakHits() {
  var lg = V6.lg, saved = v6LeakReceipts();
  if (!saved || saved.clear_seq < lg.clearSeq) return lg.total_hits;
  if (saved.clear_seq > lg.clearSeq) return 0;
  var seen = 0;
  if (!lg.loadedAt && lg.epoch && saved.epoch === lg.epoch && saved.revision === lg.revision) {
    seen = num(saved.confirmed, 0);
  } else {
    lg.events.forEach(function (ev) {
      seen += Math.min(ev.hit_count, Math.max(0, num(saved.hits['@' + ev.id], 0)));
    });
  }
  return Math.max(0, lg.total_hits - seen);
}

function v6RefreshLeakBadges() {
  v6PaintHeaderBadges();
  if (S.page === 'vector') v6RefreshNavBadges();
}

// 只有当前页实际插入列表的行才算已展示。被筛选或尚未展开的行保留角标。
function v6MarkLeakGuardSeen() {
  var lg = V6.lg;
  if (S.page !== 'vector' || V6.subtab !== 'privacy' || !backgroundReadsAllowed() ||
      !lg.loadedAt || lg.readErr || lg.detailDirty || (v6LeakRead && !v6LeakRead.complete)) return;
  var list = document.getElementById('lgd-stream-list');
  if (!list || !list.closest('#p-vector.on')) return;
  var saved = v6LeakReceipts();
  if (saved && (saved.clear_seq > lg.clearSeq ||
      (saved.epoch === lg.epoch && saved.revision > lg.revision))) return;
  var hits = saved && saved.clear_seq === lg.clearSeq ? saved.hits : {};
  var shown = Object.create(null), next = Object.create(null), changed = false, confirmed = 0;
  $$('[data-lgd-id]', list).forEach(function (row) { shown[row.getAttribute('data-lgd-id')] = true; });
  lg.events.forEach(function (ev) {
    var key = '@' + ev.id, count = Math.max(0, num(hits[key], 0));
    if (shown[ev.id] && count < ev.hit_count) {
      count = ev.hit_count;
      changed = true;
    }
    if (count) next[key] = count;
    confirmed += Math.min(ev.hit_count, count);
  });
  if (!changed) return;
  // 兼容旧版无版本号的回包。保留其他窗口刚确认的 ID，总量不超过服务端最大容量。
  var room = 2000 - Object.keys(next).length;
  Object.keys(hits).forEach(function (key) {
    if (room > 0 && !next[key]) { next[key] = hits[key]; room--; }
  });
  LS.set(V6_LEAK_RECEIPTS, JSON.stringify({ clear_seq: lg.clearSeq, epoch: lg.epoch,
    revision: lg.revision, hits: next, confirmed: confirmed }));
  v6RefreshLeakBadges();
  v6RefreshHeroDom();
}

function v6RecalcLeakWatermark(data) {
  var sumHits = 0, hostHits = 0, hsHits = 0, devSeen = {}, appSeen = {};
  V6.lg.events.forEach(function (e) {
    var h = Math.max(1, num(e.hit_count, 1));
    sumHits += h;
    if (e.origin === 'host') {
      hostHits += h;
      var cp0 = v6CleanHostRealPkg(e.pkg);
      var ak = cp0 ? ('pkg:' + cp0.toLowerCase()) : (e.uid > 0 ? ('uid:' + e.uid) : (e.app_name ? ('app:' + String(e.app_name).toLowerCase()) : 'host'));
      appSeen[ak] = 1;
    } else {
      hsHits += h;
      var dk = e.mac || e.src_ip;
      if (dk) devSeen[dk] = 1;
    }
  });
  var rawWin = (data && typeof data.window_hits === 'number')
    ? data.window_hits
    : (data && data.stats && typeof data.stats.window_hits === 'number' ? data.stats.window_hits : null);
  var effHits = typeof rawWin === 'number' ? Math.max(0, Math.round(rawWin)) : sumHits;
  V6.lg.window_hits = effHits;
  V6.lg.total_hits = effHits;
  if (V6.lg.raw_total_hits > 0) {
    V6.lg.hit_offset = Math.max(0, V6.lg.raw_total_hits - effHits);
    LS.set('hnc6.lg_hit_offset', String(V6.lg.hit_offset));
  }
  V6.lg.host_hits = hostHits;
  V6.lg.hotspot_hits = hsHits;
  V6.lg.hotspot_affected_devices = Object.keys(devSeen).length;
  V6.lg.affected_apps = Object.keys(appSeen).length;
  V6.lg.affected_devices = V6.lg.hotspot_affected_devices + V6.lg.affected_apps;
  v6RefreshLeakBadges();
}

/* ── LeakGuard 数据归一化（对齐 v6_leakguard_api.go LeakEvent: 支持本机 host 与热点 hotspot 双来源） ── */
// 连接记录的端口和身份必须来自原始快照，不能按常见值补全或四舍五入。
function v6FlowNumber(value, max, fallback) {
  if (typeof value === 'string' && /^\d+$/.test(value)) value = Number(value);
  return typeof value === 'number' && value >= 0 && value <= max && Math.floor(value) === value ? value : fallback;
}

function v6FlowDevice(mac, ip) {
  if (S.devicesStale || !Array.isArray(S.devices)) return null;
  if (mac) return devBy(mac);
  if (!ip) return null;
  var candidates = S.devices.filter(function (d) { return d.online && d.ip === ip; });
  return candidates.length === 1 ? candidates[0] : null;
}

function v6NormLeakEvent(raw, idx) {
  raw = raw || {};
  var ts = num(raw.ts != null ? raw.ts : (raw.timestamp != null ? raw.timestamp : raw.created_at), 0);
  var mac = String(raw.mac || raw.client_mac || raw.src_mac || '').toLowerCase();
  var srcIp = String(raw.src_ip || raw.client_ip || raw.ip || '');
  var uid = v6FlowNumber(raw.uid, 2147483647, 0);
  var rawPkgStr = String(raw.pkg || raw.package || '').trim();
  var pkg = v6CleanHostRealPkg(rawPkgStr);
  var appName = String(raw.app_name || '').trim();
  var originRaw = String(raw.origin || '').toLowerCase().trim();
  var origin = (originRaw === 'host' || (!originRaw && !mac && (uid > 0 || rawPkgStr))) ? 'host' : 'hotspot';

  var d = origin === 'hotspot' ? v6FlowDevice(mac, srcIp) : null;
  var dstHost = String(raw.dst_host || raw.host || raw.domain || raw.dst_ip || '—');
  var dstIp = String(raw.dst_ip || raw.server_ip || '');
  var lType = leakTypeBadgeCode(raw.leak_type || raw.type || raw.kind || 'PLAINTEXT');
  /* 严禁对 raw_value 做任何前端星号打码或截断，100% 保留原始明文值 */
  var rawVal = raw.raw_value != null ? String(raw.raw_value) : (raw.value != null ? String(raw.value) : (raw.plaintext != null ? String(raw.plaintext) : ''));
  var snippet = String(raw.raw_snippet != null ? raw.raw_snippet : (raw.snippet || raw.raw_http || ''));
  var meta = extractHttpMetaFromSnippet(snippet);
  var method = String(raw.method || meta.method || 'GET').toUpperCase();
  var urlPath = String(raw.path || raw.url_path || raw.uri || meta.path || '/');
  var ua = String(raw.user_agent || raw.ua || meta.ua || '（未携带客户端标识）');
  var id = String(raw.id || raw.event_id || (ts + '_' + origin + '_' + (uid || srcIp) + '_' + lType + '_' + dstHost + '_' + (idx || 0)));
  var hostLower = dstHost.toLowerCase();
  var dstPortNum = v6FlowNumber(raw.dst_port != null ? raw.dst_port : raw.dport, 65535, 0);
  var protoStr = String(raw.proto || '').toLowerCase();
  var isBlocked = raw.is_blocked === true || raw.blocked === true ||
    (origin !== 'host' && !!V6.lg.blocked_set[hostLower]) ||
    (origin === 'host' && (
      v6IsHostDomainBlocked(dstHost) ||
      v6IsHostIpTargetBlocked(uid, dstHost) ||
      (dstIp ? v6IsHostIpTargetBlocked(uid, dstIp) : false) ||
      !!v6HostAppBlockingModeForEvent(uid, dstPortNum, protoStr)
    ));
  var infraGuard = v6NormInfraGuard(raw.infra_guard, raw.guard_level, raw.guard_label || raw.infra_label, dstHost);
  var computedHits = Math.max(1, Math.round(num(raw.hit_count != null ? raw.hit_count : raw.hits, 1)));
  var devLabel = origin === 'host'
    ? v6HostEventAppLabel(appName, pkg, uid)
    : (raw.device_name || (d ? d.name : '') || (srcIp || mac || '未知设备'));
  var srcPort = v6FlowNumber(raw.src_port != null ? raw.src_port : (raw.sport != null ? raw.sport : raw.client_port), 65535, 0);

  return {
    id: id,
    ts: ts,
    timeStr: raw.time_str || fmtClockTs(ts),
    origin: origin,
    scope: origin,
    readOnly: !!originRaw && originRaw !== origin,
    uid: uid,
    pkg: pkg,
    app_name: appName,
    mac: mac,
    devName: devLabel,
    src_ip: srcIp,
    src_port: srcPort,
    sport: srcPort,
    dst_ip: dstIp,
    dst_port: dstPortNum,
    proto: protoStr,
    leak_type: lType,
    leak_label: String(raw.leak_label || leakTypeZh(lType)),
    raw_value: rawVal,
    dst_host: dstHost,
    hit_count: computedHits,
    method: method,
    url_path: urlPath,
    user_agent: ua,
    raw_snippet: snippet,
    is_blocked: isBlocked,
    infra_guard: infraGuard
  };
}

// 明细、聚合摘要和 SSE 共用同一版本。后台重启允许版本重新计数，旧连接的迟到响应不得接管。
function v6AdvanceLeakVersion(d) {
  var lg = V6.lg;
  if (d.events_epoch && Number.isSafeInteger(d.events_revision)) {
    if (lg.epoch !== d.events_epoch) {
      if (lg.previousEpoch === d.events_epoch) return false;
      lg.previousEpoch = lg.epoch;
      lg.epoch = d.events_epoch;
      lg.detailRevision = null;
    } else if (d.events_revision < lg.revision) return false;
    lg.revision = d.events_revision;
    lg.detailDirty = lg.detailRevision !== lg.revision;
  }
  if (Number.isSafeInteger(d.clear_seq) && d.clear_seq !== lg.clearSeq) {
    lg.clearSeq = d.clear_seq;
    lg.events = [];
    lg.openIds = {};
    lg.inspectedId = '';
    lg.loadedAt = 0;
    lg.detailDirty = true;
    var saved = v6LeakReceipts();
    if (saved && saved.clear_seq < lg.clearSeq) {
      LS.set(V6_LEAK_RECEIPTS, JSON.stringify({ clear_seq: lg.clearSeq, hits: {} }));
    }
  }
  return true;
}

function v6ApplyLeakGuardData(d, forceAccept) {
  if (!d || typeof d !== 'object' || d.ok === false) return;
  var cfgLocked = !forceAccept && Date.now() < V6.mutUntil.lg;
  if (cfgLocked || !v6AdvanceLeakVersion(d)) return false;

  var cfg = (d.config && typeof d.config === 'object') ? d.config : d;
  var stats = (d.stats && typeof d.stats === 'object') ? d.stats : d;

  if (typeof cfg.notify_enabled === 'boolean') V6.lg.notify_enabled = cfg.notify_enabled;
  if (typeof cfg.lockscreen_mask === 'boolean') V6.lg.lockscreen_mask = cfg.lockscreen_mask;
  if (cfg.capacity != null || cfg.ring_capacity != null) {
    V6.lg.capacity = clamp(Math.round(num(cfg.capacity != null ? cfg.capacity : cfg.ring_capacity, 300)), 10, 2000);
  }
  if (cfg.cooldown_sec != null || cfg.dedup_cooldown_sec != null) {
    V6.lg.cooldown_sec = clamp(Math.round(num(cfg.cooldown_sec != null ? cfg.cooldown_sec : cfg.dedup_cooldown_sec, 300)), 0, 86400);
  }

  var wlSrc = Array.isArray(d.ignore_rules) ? d.ignore_rules
    : (Array.isArray(d.whitelist) ? d.whitelist
    : (Array.isArray(d.ignored_rules) ? d.ignored_rules
    : (d.config && Array.isArray(d.config.ignore_rules) ? d.config.ignore_rules
    : (d.config && Array.isArray(d.config.whitelist) ? d.config.whitelist : null))));
  if (wlSrc) {
    V6.lg.whitelist = wlSrc.map(v6NormWhitelistItem).filter(Boolean);
    V6.lg.whitelist_count = V6.lg.whitelist.length;
  } else if (d.ignore_rules_cnt != null || stats.ignore_rules_cnt != null || d.whitelist_count != null || stats.whitelist_count != null) {
    var rawWlCnt = d.ignore_rules_cnt != null ? d.ignore_rules_cnt
      : (stats.ignore_rules_cnt != null ? stats.ignore_rules_cnt
      : (d.whitelist_count != null ? d.whitelist_count : stats.whitelist_count));
    V6.lg.whitelist_count = Math.max(0, Math.round(num(rawWlCnt, V6.lg.whitelist.length)));
  }

  var usSrc = Array.isArray(d.undo_stack) ? d.undo_stack : (Array.isArray(d.recent_blocks) ? d.recent_blocks : (d.config && Array.isArray(d.config.undo_stack) ? d.config.undo_stack : null));
  if (usSrc) {
    var normUs = usSrc.map(v6NormUndoBlockItem).filter(Boolean);
    if (normUs.length >= 2 && !(normUs[0].ts > normUs[normUs.length - 1].ts)) {
      normUs.reverse();
    }
    V6.lg.undo_stack = normUs.slice(0, 10);
    V6.lg.undo_stack.forEach(function (u) {
      if (u && (u.target_scope === 'host' || u.target_scope === 'both') && u.uid > 0 && u.kind === 'ip' && u.dst_host) {
        var uIp = v6ExtractPureIp(u.dst_host) || u.dst_host;
        V6.lg.blocked_set['uid:' + u.uid + '|' + String(uIp).toLowerCase()] = 1;
      }
    });
  }
  if (d.undo_count != null || stats.undo_count != null) {
    V6.lg.undo_count = Math.max(0, Math.round(num(d.undo_count != null ? d.undo_count : stats.undo_count, V6.lg.undo_stack.length)));
  } else if (usSrc) {
    V6.lg.undo_count = V6.lg.undo_stack.length;
  }

  var hasEventsArr = Array.isArray(d.events) || Array.isArray(d.items);
  if (hasEventsArr) {
    var rawArr = d.events || d.items || [];
    var list = rawArr.map(function (it, idx) {
      var ev = v6NormLeakEvent(it, idx);
      if (ev.is_blocked && ev.dst_host) {
        if (ev.origin !== 'host') {
          V6.lg.blocked_set[ev.dst_host.toLowerCase()] = 1;
        } else if (ev.uid > 0) {
          var evPureIp = v6ExtractPureIp(ev.dst_host);
          if (evPureIp && !v6HostAppBlockingModeForEvent(ev.uid, ev.dst_port, ev.proto)) {
            V6.lg.blocked_set['uid:' + ev.uid + '|' + evPureIp.toLowerCase()] = 1;
          }
        }
      }
      return ev;
    }).filter(function (ev) {
      return !v6IsEventWhitelisted(ev, V6.lg.whitelist);
    });
    if (!d.events_epoch) list.sort(function (a, b) { return b.ts - a.ts; });
    V6.lg.detailRevision = V6.lg.revision;
    V6.lg.detailDirty = false;
    V6.lg.events = list.slice(0, V6.lg.capacity || 300);
    V6.lg.loadedAt = Date.now();
    V6.lg.readErr = '';
  }

  var rawTotalHits = d.total_hits != null ? d.total_hits : stats.total_hits;
  if (rawTotalHits != null) {
    var cumHits = Math.max(0, Math.round(num(rawTotalHits, 0)));
    if (cumHits < num(V6.lg.hit_offset, 0)) {
      V6.lg.hit_offset = 0;
      LS.set('hnc6.lg_hit_offset', '0');
    }
    V6.lg.raw_total_hits = cumHits;
  }
  var rawWinHits = typeof d.window_hits === 'number'
    ? d.window_hits
    : (typeof stats.window_hits === 'number' ? stats.window_hits : null);
  var rawBufCnt = typeof d.buffered_events === 'number'
    ? d.buffered_events
    : (typeof stats.buffered_events === 'number' ? stats.buffered_events : null);

  if (typeof rawWinHits === 'number') {
    var winHits = Math.max(0, Math.round(rawWinHits));
    V6.lg.window_hits = winHits;
    V6.lg.total_hits = winHits;
    if (rawTotalHits != null) {
      V6.lg.hit_offset = Math.max(0, V6.lg.raw_total_hits - winHits);
      LS.set('hnc6.lg_hit_offset', String(V6.lg.hit_offset));
    }
  } else if (hasEventsArr) {
    var evSumHits = 0;
    V6.lg.events.forEach(function (e) {
      evSumHits += Math.max(1, num(e.hit_count, 1));
    });
    V6.lg.window_hits = evSumHits;
    V6.lg.total_hits = evSumHits;
    if (rawTotalHits != null) {
      V6.lg.hit_offset = Math.max(0, V6.lg.raw_total_hits - evSumHits);
      LS.set('hnc6.lg_hit_offset', String(V6.lg.hit_offset));
    }
  } else if (rawTotalHits != null) {
    if (rawBufCnt === 0) {
      V6.lg.hit_offset = V6.lg.raw_total_hits;
      LS.set('hnc6.lg_hit_offset', String(V6.lg.hit_offset));
      V6.lg.window_hits = 0;
      V6.lg.total_hits = 0;
    } else {
      var adjHits = Math.max(0, V6.lg.raw_total_hits - num(V6.lg.hit_offset, 0));
      V6.lg.window_hits = adjHits;
      V6.lg.total_hits = adjHits;
    }
  }
  var rawHostHits = d.host_hits != null ? d.host_hits : stats.host_hits;
  if (rawHostHits != null) {
    V6.lg.host_hits = Math.max(0, Math.round(num(rawHostHits)));
  }
  var rawHotspotHits = d.hotspot_hits != null ? d.hotspot_hits : stats.hotspot_hits;
  if (rawHotspotHits != null) {
    V6.lg.hotspot_hits = Math.max(0, Math.round(num(rawHotspotHits)));
  }

  var rawAffectedDevs = d.affected_devices != null ? d.affected_devices : stats.affected_devices;
  var rawAffectedApps = d.affected_apps != null ? d.affected_apps : stats.affected_apps;
  if (rawAffectedDevs != null) {
    V6.lg.hotspot_affected_devices = Math.max(0, Math.round(num(rawAffectedDevs)));
  }
  if (rawAffectedApps != null) {
    V6.lg.affected_apps = Math.max(0, Math.round(num(rawAffectedApps)));
  }
  if (V6.lg.events.length && (rawAffectedDevs == null || rawAffectedApps == null)) {
    var devSeen = {}, appSeen = {};
    V6.lg.events.forEach(function (e) {
      if (e.origin === 'host') {
        var ak = e.pkg ? ('pkg:' + String(e.pkg).toLowerCase()) : (e.uid > 0 ? ('uid:' + e.uid) : (e.app_name ? ('app:' + String(e.app_name).toLowerCase()) : 'host'));
        appSeen[ak] = 1;
      } else {
        var dk = e.mac || e.src_ip;
        if (dk) devSeen[dk] = 1;
      }
    });
    if (rawAffectedDevs == null) V6.lg.hotspot_affected_devices = Math.max(V6.lg.hotspot_affected_devices, Object.keys(devSeen).length);
    if (rawAffectedApps == null) V6.lg.affected_apps = Math.max(V6.lg.affected_apps, Object.keys(appSeen).length);
  }
  if (rawAffectedDevs != null || rawAffectedApps != null || V6.lg.events.length) {
    V6.lg.affected_devices = V6.lg.hotspot_affected_devices + V6.lg.affected_apps;
  }

  var rawBlkDom = typeof d.blocked_domains === 'number' ? d.blocked_domains : stats.blocked_domains;
  var rawSelfBlkDom = typeof d.self_blocked_domains === 'number' ? d.self_blocked_domains : stats.self_blocked_domains;
  if (typeof rawBlkDom === 'number') {
    V6.lg.hotspot_blocked_domains = Math.max(0, Math.round(rawBlkDom));
  }
  if (typeof rawSelfBlkDom === 'number') {
    V6.lg.self_blocked_domains = Math.max(0, Math.round(rawSelfBlkDom));
  }
  if (typeof rawBlkDom === 'number' || typeof rawSelfBlkDom === 'number') {
    V6.lg.blocked_domains = V6.lg.hotspot_blocked_domains + V6.lg.self_blocked_domains;
  }

  v6RefreshLeakBadges();
  return true;
}

// 旧后端没有版本号时，窗口次数、累计次数或条数变化也需要核对完整记录。
function v6IngestLeakSummary(d) {
  var lg = V6.lg, previous = lg.raw_total_hits;
  if (!v6ApplyLeakGuardData(d, false)) return;
  if (!d.events_epoch && (lg.loadedAt || lg.readErr) && !Array.isArray(d.events) &&
      ((d.total_hits != null && d.total_hits !== previous) ||
       (d.buffered_events != null && d.buffered_events !== lg.events.length) ||
       (d.window_hits != null && d.window_hits !== sum(lg.events, function (ev) { return ev.hit_count; })))) {
    lg.detailDirty = true;
  }
  // 同一版本失败后有限重试。新版本到达时仍须补读，包括流未断开、自动重试已耗尽的情况。
  if (!lg.detailDirty || lg.retryT || !V6.apiSupported.lg || !backgroundReadsAllowed() ||
      api.writeInFlight || !(S.page === 'vector' || lg.loadedAt || v6LeakReceipts())) return;
  if (lg.readErr) {
    if (lg.failedEpoch === lg.epoch && lg.failedRevision === lg.revision &&
        (lg.epoch || lg.failedTotal === lg.raw_total_hits)) return;
    lg.retryCount = 0;
  }
  v6LoadLeakGuard();
}

function v6PushStreamEvent(evObj) {
  if (!evObj || typeof evObj !== 'object') return;
  if (Array.isArray(evObj.events) || evObj.stats || evObj.config) {
    v6IngestLeakSummary(evObj);
    v6RefreshActiveSubviewDom();
    return;
  }
  if (!evObj.leak_type && evObj.raw_value === undefined && !evObj.raw_snippet) return;

  v6MergeLeakRows([evObj]);
}

// 一次合并一批，按 ID 替换或新增。相同 ID 的重放不增加次数，窗口淘汰后按保留行重算。
function v6MergeLeakRows(batch, version) {
  var lg = V6.lg, byId = Object.create(null), added = [], delta = 0;
  lg.events.forEach(function (ev) { byId[ev.id] = ev; });
  batch.forEach(function (raw, i) {
    var ev = v6NormLeakEvent(raw, i);
    if (v6IsEventWhitelisted(ev, lg.whitelist)) return;
    var old = byId[ev.id];
    if (old && ev.hit_count < old.hit_count) return;
    if (!old) added.push(ev.id);
    delta += ev.hit_count - (old ? old.hit_count : 0);
    byId[ev.id] = ev;
  });
  var ids = added.reverse().concat(lg.events.map(function (ev) { return ev.id; }));
  var rows = ids.slice(0, lg.capacity).map(function (id) { return byId[id]; });
  if (version && (rows.length !== version.buffered_events ||
      sum(rows, function (ev) { return ev.hit_count; }) !== version.window_hits)) return false;
  lg.events = rows;
  lg.pushSeq++;
  lg.raw_total_hits = version ? version.total_hits : lg.raw_total_hits + delta;
  if (version) {
    lg.detailRevision = version.events_revision;
    lg.detailDirty = false;
  }
  // 首次完整读取未成功时，摘要中还可能有未收到明细的事件。
  v6RecalcLeakWatermark(lg.loadedAt ? version : { window_hits: lg.total_hits + delta });
  if (S.page === 'devices') v6RefreshDevicesBannerDom();
  v6RefreshHeroDom();
  v6RefreshActiveSubviewDom();
  return true;
}

// 每次只采纳同一来源的层级与核验证据，旧版字符串不得继承上一帧就绪标志。
function v6RecordTier(sources) {
  for (var i = 0; i < sources.length; i++) {
    var source = sources[i];
    if (!source) continue;
    var tier = typeof source === 'string' ? source : source.active_tier || source.tier;
    if (!tier && source.probe_stale !== true) continue;
    V6.express.tier = String(tier || '');
    V6.express.tierProbe = typeof source === 'object' ? source : null;
    return;
  }
}
function v6DataplaneTierZh(tier, probe) {
  var s = String(tier || '').trim(), p = probe || {};
  if (!s && p.probe_stale !== true) return '';
  var hs = typeof S !== 'undefined' && S.hotspot || {};
  var now = Math.floor(Date.now() / 1000);
  if (hs.active === false || p.probe_stale === true ||
      (hs.iface && p.probed_iface && hs.iface !== p.probed_iface) ||
      (p.probed_at > 0 && (now < p.probed_at || now - p.probed_at >= 90)) ||
      (p.valid_until > 0 && now >= p.valid_until)) return '待核验';
  var prefix = p.probe_stale === false ? '' : '此前探测 · ';
  if (s === 'tier1_ebpf_edt') return !prefix && p.edt_ready === true ? 'eBPF / EDT' : '待核验';
  if (s === 'tier2_native_netlink') return prefix + '原生 Netlink';
  if (s === 'tier3_atomic_batch') return prefix + 'tc 批处理';
  if (/tier[_-]?a|ebpf/i.test(s)) return prefix + 'Tier-A eBPF';
  if (/tier[_-]?b|native|netlink/i.test(s)) return prefix + 'Tier-B 原生队列';
  if (/tier[_-]?c|compat|shell/i.test(s)) return prefix + 'Tier-C 兼容队列';
  return '待核验';
}

/* ── Vector Express 数据归一化 ── */
function v6ExpressSnapshot(r) {
  if (!r || typeof r !== 'object' || r.ok === false) return null;
  var src = Object.prototype.hasOwnProperty.call(r, 'snapshot') ? r.snapshot : r;
  return src && typeof src === 'object' && src.ok !== false ? src : null;
}
function v6ExpressConfig(src) {
  if (!src) return null;
  var cfg = src.config && typeof src.config === 'object' ? src.config : src;
  var value = function (k) { return Object.prototype.hasOwnProperty.call(src, k) ? src[k] : cfg[k]; };
  var enabled = value('enabled'), auto = value('auto_detect'), list = value('forced_macs');
  if (typeof enabled !== 'boolean' || typeof auto !== 'boolean') return null;
  var macs = null;
  if (Array.isArray(list) && list.every(v6ValidMac)) macs = list.map(function (m) { return m.trim().toLowerCase(); }).sort();
  return { enabled: enabled, auto_detect: auto, forced_macs: macs };
}
function v6ApplyExpressData(response, forceAccept, aggregate) {
  var ex = V6.express, now = Date.now();
  if (!forceAccept && (ex.saving || ex.watching || now < V6.mutUntil.express)) return false;
  var r = v6ExpressSnapshot(response), cfg = v6ExpressConfig(r);
  if (r) v6RecordTier([r.dataplane, r.dataplane_tier]);
  if (aggregate && !cfg) return false;
  // 普通摘要省略常驻名单，不更新名单时间或抹去确认结果。明细失败、无效名单与空名单分开处理。
  var omitted = aggregate && !Object.prototype.hasOwnProperty.call(r, 'forced_macs') &&
    !Object.prototype.hasOwnProperty.call(r.config || {}, 'forced_macs');
  if (omitted) {
    if (ex.macsKnown) cfg.forced_macs = ex.forced_macs.slice();
  } else {
    ex.macsKnown = !!(cfg && cfg.forced_macs);
    if (ex.macsKnown) {
      ex.forced_macs = cfg.forced_macs.slice();
      ex.macsAt = now;
    }
  }
  // 执行回执仍优先用刚取得的明细。显式名单（包括 []）也用于提交前的变更核对。
  if (aggregate && now - ex.directAt < 10000) {
    if (!omitted && V6._committed.express) {
      V6._committed.express = Object.assign({}, V6._committed.express, { forced_macs: cfg.forced_macs });
    }
    return false;
  }
  if (!aggregate) ex.directAt = now;
  ex.readAt = now;
  ex.configKnown = !!cfg;
  if (cfg) {
    ex.enabled = cfg.enabled;
    ex.auto_detect = cfg.auto_detect;
    V6._committed.express = cfg;
  }
  r = r || {};
  ex.state = typeof r.state === 'string' ? r.state : '';
  ex.active = cfg && typeof r.active === 'boolean' ? r.active : null;
  ex.escorted_macs = ex.active && ex.enabled && Array.isArray(r.escorted_macs) ?
    r.escorted_macs.filter(v6ValidMac).map(function (m) { return m.trim().toLowerCase(); }) : [];
  ex.escort_reasons = ex.escorted_macs.length && r.escort_reasons || {};
  ex.dataplane_status = r.dataplane_status || 'unknown';
  ex.dataplane_detail = typeof r.dataplane_detail === 'string' ? r.dataplane_detail : '';
  ex.dataplane_mode = r.dataplane_mode || '';
  ex.bg_ceil_pct = Number.isFinite(r.bg_ceil_pct) ? r.bg_ceil_pct : null;
  var bg = r.configured_bg_ceil_pct != null ? r.configured_bg_ceil_pct : r.config && r.config.bg_ceil_pct;
  ex.configured_bg_ceil_pct = Number.isFinite(bg) ? bg : null;
  ex.cooldown_remaining_sec = Number.isFinite(r.cooldown_remaining_sec) ? Math.max(0, Math.round(r.cooldown_remaining_sec)) : 0;
  ex.transitions = Number.isFinite(r.transitions) && r.transitions >= 0 ? Math.round(r.transitions) : null;
  ex.qdisc = r.dataplane && typeof r.dataplane.qdisc === 'string' ? r.dataplane.qdisc : '';
  return !!cfg;
}
function v6ExpressReading(ex) {
  var status = ex.dataplane_status, mode = ex.dataplane_mode;
  var downOnly = mode === 'down_only';
  var view = { text: '执行未核验', tone: 'warn', verified: false, detail: ex.dataplane_detail || '' };
  if (!ex.configKnown || !(ex.readAt > 0) || Date.now() - ex.readAt > 30000 || Date.now() < ex.readAt ||
      (typeof S !== 'undefined' && S.connected === false) || (ex.active && !v6IsHotspotActive())) {
    view.stale = true;
    view.text = ex.readAt && !ex.configKnown ? '配置未读到' : '状态待刷新';
    view.detail = '请刷新后核对优先策略和规则状态';
  } else if (status === 'failed') {
    view.text = '规则执行失败'; view.tone = 'err';
  } else if (status === 'partial') {
    view.text = downOnly ? '仅下行 · 部分执行' : '规则部分执行';
  } else if (status === 'pending_sync') {
    view.text = '规则待同步';
  } else if (status === 'verified' && ex.active === true && ex.enabled && (mode === 'full' || downOnly)) {
    view.text = downOnly ? '仅下行已核验' : '双向规则已核验';
    view.verified = true;
    view.tone = downOnly ? 'warn' : 'ok';
    if (!view.detail) view.detail = '核验结果仅反映规则状态，实际延迟请查看网络样本';
  } else if (status === 'verified' && ex.active === false && mode === 'off') {
    view.text = '已核验撤销'; view.tone = 'ok';
  } else if (status === 'idle' && ex.active === false) {
    view.text = ex.enabled ? '策略待命' : '配置已关闭'; view.tone = 'ok';
  }
  return view;
}

/* ── UpdateLeash 数据归一化 ── */
function v6LeashConfig(r) {
  if (!r || r.ok === false || r.config_available === false) return null;
  var cfg = r.config && typeof r.config === 'object' ? r.config : r;
  if (typeof cfg.enabled !== 'boolean' || !Number.isInteger(cfg.grace_mb) || cfg.grace_mb < 10 || cfg.grace_mb > 10240 ||
      !Number.isInteger(cfg.leash_kbps) || cfg.leash_kbps < 128 || cfg.leash_kbps > 1000000) return null;
  if (['enabled', 'grace_mb', 'leash_kbps'].some(function (k) { return k in r && r[k] !== cfg[k]; })) return null;
  return { enabled: cfg.enabled, grace_mb: cfg.grace_mb, leash_kbps: cfg.leash_kbps };
}
function v6LeashCoverage(rules) {
  if (!Array.isArray(rules)) return '';
  return rules.map(function (r) {
    if (!r || !r.value) return '其他封锁规则';
    var source = r.owner === 'update_leash' ? '更新暂停' : r.owner === 'leakguard' ? '防泄露' :
      r.source === 'app_time' ? '应用时长' : r.source === 'category' ? '应用类别' : '连接封锁';
    return (r.mac === '00:00:00:00:00:00' ? '全热点' : '') + source + ' ' + r.value;
  }).join('、');
}
function v6ApplyLeashData(r, forceAccept, aggregate) {
  var ul = V6.leash, now = Date.now(), cfg = v6LeashConfig(r);
  if (!forceAccept && (ul.saving || now < V6.mutUntil.leash)) return false;
  if (aggregate && (now - ul.directAt < 10000 || !cfg || ul.directAt && !ul.configKnown)) return false;
  if (!aggregate) ul.directAt = now;
  ul.readAt = now;
  ul.configKnown = !!cfg;
  // 重建只接受明细接口确认的损坏常规文件，聚合缓存、上次值和旧版响应都不能授权覆盖。
  ul.repairSHA = !aggregate && r && r.ok === true && r.config_available === false && r.config_repairable === true &&
    typeof r.repair_sha256 === 'string' && /^[a-f0-9]{64}$/.test(r.repair_sha256) ? r.repair_sha256 : '';
  ul.configError = String(r && r.config_error || (r && r.config_available === false ? '本地配置不可读，自动限速已停用' : ''));
  if (cfg) {
    ul.hasConfig = true;
    Object.assign(ul, cfg);
    V6._committed.leash = cfg;
  }
  r = cfg ? r : {};
  ul.dataplane_status = r.dataplane_status || 'unknown';
  ul.dataplane_error = typeof r.dataplane_error === 'string' ? r.dataplane_error : '';
  ul.iface = S.hotspot && S.hotspot.iface || '';
  ul.hotspotAtRead = S.hotspot && S.hotspot.active === true;
  var rows = Array.isArray(r.sessions) ? r.sessions : (Array.isArray(r.leashed_flows) ? r.leashed_flows : null);
  ul.sessionsKnown = !!rows;
  ul.pauseKnown = r.pause_available !== false;
  ul.pauseError = ul.pauseKnown ? '' : String(r.pause_error || '暂停状态未知，请重新读取');
  ul.sampleError = String(r.sample_error || '');
  var counts = Object.create(null);
  ul.sessions = (rows || []).filter(function (s) { return s && typeof s === 'object'; }).map(function (s) {
    var mac = v6ValidMac(s.mac) ? String(s.mac).trim().toLowerCase() : '';
    var d = mac && !S.devicesStale ? devBy(mac) : null;
    var key = String(s.session_key || s.id || ''), host = String(s.dst_host || s.dst_ip || '');
    var accounting = s.accounting == null ? 'available' : s.accounting;
    var download = accounting === 'available' || accounting === 'partial' ? v6FlowNumber(s.down_bytes, Number.MAX_SAFE_INTEGER, null) : null;
    var remaining = accounting === 'available' ? v6FlowNumber(s.grace_remaining_bytes, Number.MAX_SAFE_INTEGER, null) : null;
    var bps = s.rate_available === false || download == null ? null : v6FlowNumber(s.down_bps, Number.MAX_SAFE_INTEGER, null);
    var state = String(s.state || '');
    var paused = s.paused === true || state === 'paused', bypass = s.bypass_once === true || state === 'bypassed';
    var target = state === 'leashed' && !paused && !bypass;
    // 新接口逐行核对所有地址。旧版只提供展示地址时仍按原方式保守比对。
    var owner = s.owner_verified == null ? !(d && d.ip && s.src_ip && d.ip !== s.src_ip) : s.owner_verified === true;
    var identity = !!(mac && host && key === mac + '|' + host && !/^(00:00:00:00:00:00|ff:ff:ff:ff:ff:ff|02:5e:00:)/.test(mac) && !(paused && bypass));
    counts[key] = (counts[key] || 0) + 1;
    return {
      session_key: key, mac: mac, src_ip: String(s.src_ip || ''), dst_host: host,
      accounting: accounting, coverage: v6LeashCoverage(s.covering_rules), identity: identity,
      owner_verified: s.owner_verified, applied_verified: s.applied_verified, owner: owner,
      devName: s.device_name || (d && d.name) || mac || s.src_ip || '归属未知',
      vendor_label: String(s.vendor_label || ''), state: state, paused: paused, bypass_once: bypass, target: target,
      down_mb: download == null ? null : download / 1048576,
      rem_mb: remaining == null ? null : remaining / 1048576,
      cur_kbps: bps == null ? null : bps * 8 / 1000,
      applied_kbps: target ? v6FlowNumber(s.applied_kbps, 1000000, 0) : 0,
      // 服务端一次放行支持省略选择器。页面只允许操作当前这一台设备和这一组域名。
      selectable: identity && ul.pauseKnown && (owner || paused && r.pause_available === true)
    };
  });
  var targets = 0, verified = 0;
  ul.verifiedCount = 0;
  ul.sessions.forEach(function (s) {
    if (counts[s.session_key] !== 1) s.selectable = s.identity = false;
    if (s.target) targets++;
    // 批次核对以执行回执为准。操作权限只影响本行，不能抹掉另一设备的有效回执。
    var applied = s.target && s.applied_kbps > 0 && s.applied_kbps === ul.leash_kbps &&
      (s.applied_verified === true || s.applied_verified == null && s.owner_verified == null);
    if (applied) verified++;
    s.verified = !!(applied && s.identity && s.owner);
    if (s.verified) ul.verifiedCount++;
  });
  ul.leashed_count = v6FlowNumber(r.leashed_count, Number.MAX_SAFE_INTEGER, targets);
  ul.applied_count = v6FlowNumber(r.applied_count, Number.MAX_SAFE_INTEGER, null);
  ul.evidence = !!(cfg && ul.enabled && rows && rows.length === ul.sessions.length && ul.leashed_count === targets &&
    ul.applied_count === verified && (r.unapplied_count == null || r.unapplied_count === targets - verified) &&
    (ul.dataplane_status === 'partial' || ul.dataplane_status === 'applied' && targets === verified));
  return !!cfg;
}
function v6LeashReading(ul) {
  var age = Date.now() - ul.readAt, active = S.hotspot && S.hotspot.active === true;
  var status = ul.dataplane_status;
  var view = { text: '规则未核验', detail: ul.dataplane_error || '', tone: 'warn', applied: 0, fresh: false };
  if (!ul.configKnown || !ul.readAt || age > 30000 || age < 0 || S.connected === false ||
      active && (!ul.hotspotAtRead || ul.iface && S.hotspot.iface !== ul.iface)) {
    view.text = !ul.configKnown ? '配置未读到' : '状态待刷新';
    view.detail = ul.configError || '请重新读取共享下载上限和规则状态';
    return view;
  }
  view.fresh = true;
  if (active && ul.evidence) view.applied = ul.verifiedCount;
  if (status === 'partial' || status === 'failed') {
    view.text = status === 'failed' ? '规则执行失败' : '规则部分执行';
    if (view.applied > 0) view.text += ' · 已核验 ' + view.applied + '/' + ul.leashed_count;
  } else if (status === 'pending_sync') view.text = (active ? '' : ul.enabled ? '待热点开启 · ' : '配置已关闭 · ') + '规则待同步';
  else if (!active) view.text = ul.enabled ? '待热点开启' : '配置已关闭';
  else if (view.applied > 0) {
    view.text = '共享上限已核验 ' + view.applied + ' 项'; view.tone = 'ok';
  } else if (status === 'idle' && !ul.leashed_count) {
    view.text = ul.enabled ? '策略待命' : '配置已关闭'; view.tone = 'ok';
  }
  var issue = [ul.pauseError, ul.sampleError].filter(Boolean).join(' · ');
  if (active && ul.enabled && ul.sessions.some(function (s) { return !s.paused && s.accounting !== 'available'; })) {
    if (status === 'idle') view.text = '更新计量不完整';
    issue = [issue, '部分下载缺少计数，剩余额度未知'].filter(Boolean).join(' · ');
  }
  if (issue) {
    view.detail = [view.detail, issue].filter(Boolean).join(' · ');
    view.tone = 'warn';
  }
  return view;
}

/* ── ThermoCruise 数据归一化（支持机身壳温 shell_temp_c + 电池温度双轨及温度锁定提示） ── */
function v6IsThermoSensorUnreadable(th) {
  th = th || V6.thermo || {};
  var rc = String(th.reason_code || '').toLowerCase();
  if (rc && /unreadable|unavailable|sensor|out_of_range|out_of_bounds|invalid_temp|fuse|trip|missing|nan/.test(rc)) return true;
  if (th.bat_available === false && !th.shell_temp_available) return true;
  return false;
}

function v6EffectiveTempC(th) {
  th = th || V6.thermo || {};
  if (th.shell_temp_available && th.shell_temp_c > 0 && th.shell_temp_c < 95) {
    return Math.max(th.shell_temp_c, th.temp_c || 0);
  }
  return num(th.temp_c, 0);
}

function v6ThermoStageZh(stage) {
  if (V6.thermo.release_pending) return '解除限速未完成，将自动重试';
  if (V6.thermo.apply_pending) return '温控限速未同步，将自动重试';
  if (!V6.thermo.enabled) return '已关闭';
  if (v6IsThermoSensorUnreadable(V6.thermo)) return '温度传感器不可读（已安全跳过控温）';
  if (V6.thermo.bat_available === null && !(v6EffectiveTempC(V6.thermo) > 0)) return '待读取';
  if (stage >= 2) return '高温降温中';
  if (stage === 1) return '一级省电中';
  return '温度正常';
}

function v6ApplyThermoData(r, forceAccept) {
  if (!r || typeof r !== 'object') return;
  if (!forceAccept && Date.now() < V6.mutUntil.thermo) return;
  var cfg = (r.config && typeof r.config === 'object') ? r.config : r;
  var bat = (r.battery && typeof r.battery === 'object') ? r.battery : null;

  if (typeof r.enabled === 'boolean') V6.thermo.enabled = r.enabled;
  else if (typeof cfg.enabled === 'boolean') V6.thermo.enabled = cfg.enabled;

  if (typeof r.stage2_shaper_enabled === 'boolean') V6.thermo.stage2_shaper_enabled = r.stage2_shaper_enabled;
  else if (typeof cfg.stage2_shaper_enabled === 'boolean') V6.thermo.stage2_shaper_enabled = cfg.stage2_shaper_enabled;

  if (r.stage1_temp_c != null || cfg.stage1_temp_c != null) {
    V6.thermo.stage1_temp_c = clamp(num(r.stage1_temp_c != null ? r.stage1_temp_c : cfg.stage1_temp_c, 42), 30, 70);
  }
  if (r.stage2_temp_c != null || cfg.stage2_temp_c != null) {
    V6.thermo.stage2_temp_c = clamp(num(r.stage2_temp_c != null ? r.stage2_temp_c : cfg.stage2_temp_c, 45), 32, 75);
  }
  if (r.low_bat_pct != null || cfg.low_bat_pct != null) {
    V6.thermo.low_bat_pct = clamp(Math.round(num(r.low_bat_pct != null ? r.low_bat_pct : cfg.low_bat_pct, 20)), 1, 80);
  }

  V6.thermo.sensor_checked = true;
  var hasThermoSnap = !forceAccept || (bat != null || r.temp_c != null || r.stage != null || r.effective_stage != null || r.raw_thermal_stage != null || typeof r.bat_available === 'boolean' || 'reason_code' in r || 'reason_zh' in r || 'reason' in r);
  if (hasThermoSnap) {
    V6.thermo.is_charging = V6.thermo.vector_express_active = false;
    V6.thermo.release_pending = r.thermo_release_pending === true;
    V6.thermo.apply_pending = V6.thermo.release_pending || r.thermo_apply_pending === true;
    V6.thermo.suppressed = r.thermo_suppressed === true;
    V6.thermo.raw_stage = 0;
  }
  if (r.reason_code != null || (bat && bat.reason_code != null)) {
    V6.thermo.reason_code = String(r.reason_code != null ? r.reason_code : bat.reason_code).trim();
  } else if (hasThermoSnap) {
    V6.thermo.reason_code = '';
  }
  if (r.reason_zh != null || r.reason != null || (bat && (bat.reason_zh != null || bat.reason != null))) {
    V6.thermo.reason_zh = String(r.reason_zh || r.reason || (bat && (bat.reason_zh || bat.reason)) || '').trim();
  } else if (hasThermoSnap) {
    V6.thermo.reason_zh = '';
  }

  if (typeof r.bat_available === 'boolean') {
    V6.thermo.bat_available = r.bat_available;
  } else if (bat && typeof bat.available === 'boolean') {
    V6.thermo.bat_available = bat.available;
  } else if (r.temp_c != null && isFinite(Number(r.temp_c)) && Number(r.temp_c) > 0 && Number(r.temp_c) < 95) {
    V6.thermo.bat_available = true;
  }

  var inferCharging = function (stStr) {
    var s = String(stStr || '').trim();
    return /charging|full/i.test(s) && !/discharging|not[\s_-]*charging/i.test(s);
  };
  if (bat) {
    if (bat.temp_c != null) V6.thermo.temp_c = num(bat.temp_c);
    if (bat.battery_temp_c != null) V6.thermo.battery_temp_c = num(bat.battery_temp_c);
    if (bat.shell_temp_c != null) V6.thermo.shell_temp_c = num(bat.shell_temp_c);
    if (typeof bat.shell_temp_available === 'boolean') V6.thermo.shell_temp_available = bat.shell_temp_available;
    if (bat.shell_zone != null) V6.thermo.shell_zone = String(bat.shell_zone || '');
    if (typeof bat.battery_spoof_suspected === 'boolean') V6.thermo.battery_spoof_suspected = bat.battery_spoof_suspected;
    if (bat.capacity_pct != null) V6.thermo.capacity_pct = clamp(Math.round(num(bat.capacity_pct)), 0, 100);
    if (bat.status != null) V6.thermo.bat_status = String(bat.status);
    if (typeof bat.is_charging === 'boolean') V6.thermo.is_charging = bat.is_charging;
    else if (bat.status != null) V6.thermo.is_charging = inferCharging(V6.thermo.bat_status);
  }
  if (r.temp_c != null) V6.thermo.temp_c = num(r.temp_c);
  if (r.battery_temp_c != null) V6.thermo.battery_temp_c = num(r.battery_temp_c);
  if (r.shell_temp_c != null) V6.thermo.shell_temp_c = num(r.shell_temp_c);
  if (typeof r.shell_temp_available === 'boolean') V6.thermo.shell_temp_available = r.shell_temp_available;
  else if (V6.thermo.shell_temp_c > 0 && V6.thermo.shell_temp_c < 95) V6.thermo.shell_temp_available = true;
  if (r.shell_zone != null) V6.thermo.shell_zone = String(r.shell_zone || '');
  if (typeof r.battery_spoof_suspected === 'boolean') V6.thermo.battery_spoof_suspected = r.battery_spoof_suspected;
  if (!bat) {
    if (r.capacity_pct != null) V6.thermo.capacity_pct = clamp(Math.round(num(r.capacity_pct)), 0, 100);
    if (r.status != null || r.bat_status != null) {
      V6.thermo.bat_status = String(r.status != null ? r.status : r.bat_status);
    }
    if (typeof r.is_charging === 'boolean') {
      V6.thermo.is_charging = r.is_charging;
    } else if (r.status != null || r.bat_status != null) {
      V6.thermo.is_charging = inferCharging(V6.thermo.bat_status);
    }
  } else if (typeof r.is_charging === 'boolean' && typeof bat.is_charging !== 'boolean') {
    V6.thermo.is_charging = r.is_charging;
  }

  if (typeof r.vector_express_active === 'boolean') V6.thermo.vector_express_active = r.vector_express_active;
  if (typeof r.stage2_exempt === 'boolean') V6.thermo.stage2_exempt = r.stage2_exempt;
  else if (hasThermoSnap) V6.thermo.stage2_exempt = false;
  if (r.exempt_reason != null) V6.thermo.exempt_reason = String(r.exempt_reason || '');
  else if (hasThermoSnap) V6.thermo.exempt_reason = '';
  if (typeof r.low_battery_cruise === 'boolean') V6.thermo.low_battery_cruise = r.low_battery_cruise;
  if (r.cool_hold_remaining_sec != null) V6.thermo.cool_hold_remaining_sec = Math.max(0, Math.round(num(r.cool_hold_remaining_sec)));

  if (v6IsThermoSensorUnreadable(V6.thermo)) {
    V6.thermo.temp_c = 0;
    V6.thermo.raw_stage = 0;
    V6.thermo.stage = 0;
  } else {
    var effStg = r.effective_stage != null ? Math.round(num(r.effective_stage)) : (r.stage != null ? Math.round(num(r.stage)) : (r.raw_thermal_stage != null ? Math.round(num(r.raw_thermal_stage)) : null));
    if (r.raw_thermal_stage != null) V6.thermo.raw_stage = Math.round(num(r.raw_thermal_stage));
    if (effStg != null) {
      V6.thermo.stage = clamp(effStg, 0, 2);
    } else {
      var tc = v6EffectiveTempC(V6.thermo);
      V6.thermo.stage = !V6.thermo.enabled || !(tc > 0) ? 0 : (tc >= V6.thermo.stage2_temp_c ? 2 : (tc >= V6.thermo.stage1_temp_c ? 1 : 0));
    }
  }
  V6.thermo.stage_label = v6ThermoStageZh(V6.thermo.stage);
  V6._committed.thermo = {
    enabled: V6.thermo.enabled,
    stage2_shaper_enabled: V6.thermo.stage2_shaper_enabled,
    stage1_temp_c: V6.thermo.stage1_temp_c,
    stage2_temp_c: V6.thermo.stage2_temp_c,
    low_bat_pct: V6.thermo.low_bat_pct
  };
}

/* ── FlowScalpel 数据归一化（正交隔离热点连接与本机应用连接，严格隔离全局与单机抽屉） ── */
function v6IsHotspotActive() {
  return !(typeof S !== 'undefined' && S.hotspot && S.hotspot.active === false);
}

// 设备或规则读取失败时主页面会保留上次列表供核对，不能用它判断此刻谁在线。
// null 表示名册未知，[] 才表示已知没有设备。连接计数和规则回执由各自来源判断。
function v6DeviceRoster() {
  if (typeof S === 'undefined' || !S.devLoaded || S.connected === false ||
      S.devicesStale || S.rulesStale || !Array.isArray(S.devices)) return null;
  return S.devices;
}

function v6OnlineClientCount() {
  var devs = v6DeviceRoster();
  if (!devs) return null;
  if (!v6IsHotspotActive()) return 0;
  return devs.filter(function (d) { return d && d.online; }).length;
}

function v6HotspotFlowCount() {
  if (!v6IsHotspotActive()) return S.live && S.live.hotspot_state_available === false ? '—' : 0;
  var sc = V6.scalpel;
  if (sc.readable === false || sc.hotspotReadable === false || sc.countPartial ||
      (sc.sampledAt != null && !freshNetworkSample(sc.sampledAt))) return '—';
  if (!sc.hasSplitCounts) return liveFlowCount('hotspot');
  if (sc.hotspotRev !== S.hotspotRev) return '—';
  var value = v6FlowNumber(sc.hotspotFlows, Number.MAX_SAFE_INTEGER, '—');
  return value === 0 && sc.hotspotReadable !== true ? '—' : value;
}

function v6HostFlowCount() {
  var sc = V6.scalpel;
  if (sc.readable === false || sc.hostReadable === false || sc.countPartial ||
      (sc.sampledAt != null && !freshNetworkSample(sc.sampledAt))) return '—';
  if (!sc.hasSplitCounts) return liveFlowCount('host');
  var value = v6FlowNumber(sc.hostFlows, Number.MAX_SAFE_INTEGER, '—');
  return value === 0 && sc.hostReadable !== true ? '—' : value;
}

function v6TotalFlowCount(hotspot, host) {
  return Number.isFinite(hotspot) && Number.isFinite(host) ? hotspot + host : '—';
}

function v6NormScalpelFlowList(fl) {
  if (!Array.isArray(fl)) return [];
  var nowSec = Date.now() / 1000;
  var ids = Object.create(null);
  var rows = fl.map(function (f, idx) {
    if (!f || typeof f !== 'object') throw new Error('实时连接记录不完整');
    var mac = String(f.mac || '').toLowerCase();
    var srcIp = String(f.src_ip || '');
    var uid = v6FlowNumber(f.uid, 2147483647, -1);
    var rawPkg = String(f.package || f.pkg || '');
    var pkg = v6CleanHostRealPkg(rawPkg);
    var hostAppName = String(f.host_app_name || '');
    var scopeRaw = String(f.scope || '').toLowerCase();
    var flowScope = (scopeRaw === 'host' || (!scopeRaw && !mac && (uid >= 0 || rawPkg || hostAppName))) ? 'host' : 'hotspot';

    var d = flowScope === 'hotspot' ? v6FlowDevice(mac, srcIp) : null;
    var rawProto = String(f.proto || '').toLowerCase();
    var sport = v6FlowNumber(f.sport != null ? f.sport : f.src_port, 65535, 0);
    var dport = v6FlowNumber(f.dport != null ? f.dport : f.dst_port, 65535, 0);
    var isQuic = rawProto === 'quic' || (rawProto === 'udp' && dport === 443);
    var frozenUntil = num(f.frozen_until, 0);
    var ownerLabel = flowScope === 'host'
      ? (uid === 0 && !hostAppName && !pkg ? 'Root / 内核系统' : v6HostEventAppLabel(hostAppName, pkg, uid))
      : (f.device_name || (d ? d.name : '') || srcIp || '未知设备');

    var id = String(f.flow_key || f.id || (flowScope + '|' + rawProto + '|' + srcIp + ':' + sport + '|' + f.dst_ip + ':' + dport + '|' + idx));
    ids[id] = (ids[id] || 0) + 1;
    return {
      id: id,
      scope: flowScope,
      readOnly: !!scopeRaw && scopeRaw !== flowScope,
      uid: uid,
      pkg: pkg,
      host_app_name: hostAppName,
      is_system: f.is_system === true,
      cleartext_risk: String(f.cleartext_risk || ''),
      proto: rawProto === 'quic' ? 'udp' : rawProto,
      protoBadge: isQuic ? 'QUIC' : (rawProto || '协议未知').toUpperCase(),
      state: String(f.state || '').toUpperCase(),
      frozen: frozenUntil > nowSec,
      frozen_until: frozenUntil,
      mac: mac,
      devName: ownerLabel,
      src_ip: srcIp,
      sport: sport,
      dst_ip: String(f.dst_ip || ''),
      dport: dport,
      dst_host: String(f.domain || f.dst_host || ''),
      app_name: String(f.app_name || hostAppName || ''),
      traffic_type: String(f.traffic_type || ''),
      rx_bps: v6FlowNumber(f.down_bps != null ? f.down_bps : f.rx_bps, Number.MAX_SAFE_INTEGER, null),
      tx_bps: v6FlowNumber(f.up_bps != null ? f.up_bps : f.tx_bps, Number.MAX_SAFE_INTEGER, null),
      bytes: num(f.down_bytes, 0) + num(f.up_bytes, 0)
    };
  });
  rows.forEach(function (f) { if (ids[f.id] > 1) f.readOnly = true; });
  return rows;
}

function v6ValidateFlowReply(r, scope, needsUid) {
  if (!r || r.ok === false || r.readable === false || !Array.isArray(r.flows)) throw new Error('实时连接表暂不可读');
  if (r.scope && r.scope !== scope) throw new Error('读取的连接范围不匹配，请刷新');
  if (r.sampled_at != null && !freshNetworkSample(r.sampled_at)) throw new Error('连接快照已过期，请刷新');
  if (scope === 'hotspot' && r.hotspot_readable === false) throw new Error('热点连接表暂不可读');
  if (scope === 'host' && r.host_readable === false) throw new Error('本机连接表暂不可读');
  if (scope === 'host' && needsUid && r.host_uid_readable === false) throw new Error('无法读取应用 UID 归属，连接状态待确认');
  if (r.count_partial && !r.flows.length) throw new Error('连接表未读完，当前范围的连接数量暂不可用');
}

function v6ApplyScalpelData(r, isDrawerScoped, fromDrawerFetch) {
  if (!r || typeof r !== 'object') return;
  if (r.readable === false || r.ok === false) { V6.scalpel.readable = false; return; }
  if (typeof r.readable === 'boolean') V6.scalpel.readable = r.readable;
  if (fromDrawerFetch) {
    V6.scalpel.drawerPartial = !!r.count_partial || (r.scope === 'all' && (r.host_readable === false || r.hotspot_readable === false));
  }
  if (!isDrawerScoped) {
    var rawHsCut = r.cut_total != null ? r.cut_total : r.total_cut_count;
    if (rawHsCut != null || r.host_cut_total != null || r.total_cuts != null) {
      var hsCut = Math.max(0, Math.round(num(rawHsCut, 0)));
      var hoCut = Math.max(0, Math.round(num(r.host_cut_total, 0)));
      V6.scalpel.cutTotal = r.total_cuts != null
        ? Math.max(0, Math.round(num(r.total_cuts, 0)))
        : (hsCut + hoCut);
    }
    if (Array.isArray(r.active_rules)) {
      var extraHostArr = Array.isArray(r.host_active_rules) ? r.host_active_rules : [];
      V6.scalpel.active_rules = extraHostArr.length ? r.active_rules.concat(extraHostArr) : r.active_rules;
      var hostRuleNum = typeof r.host_active_rules === 'number' ? Math.max(0, Math.round(r.host_active_rules)) : 0;
      var hasHostInArr = r.active_rules.some(function (x) { return x && x.scope === 'host'; });
      V6.scalpel.activeRulesCount = V6.scalpel.active_rules.length + (hasHostInArr ? 0 : hostRuleNum);
    } else if (typeof r.active_rules === 'number' || typeof r.host_active_rules === 'number') {
      V6.scalpel.activeRulesCount = Math.max(0, Math.round(num(r.active_rules, 0) + num(r.host_active_rules, 0)));
    }
  }
  if ((!isDrawerScoped || r.count_source) && (r.hotspot_flows != null || r.host_flows != null)) {
    V6.scalpel.hasSplitCounts = true;
    V6.scalpel.hotspotRev = S.hotspotRev;
    V6.scalpel.sampledAt = r.sampled_at == null ? Math.floor(Date.now() / 1000) : r.sampled_at;
    V6.scalpel.countPartial = r.count_partial === true;
    V6.scalpel.hotspotReadable = r.hotspot_readable;
    V6.scalpel.hostReadable = r.host_readable;
    V6.scalpel.hotspotFlows = r.hotspot_flows;
    V6.scalpel.hostFlows = r.host_flows;
  }

  var parsed = Array.isArray(r.flows) ? v6NormScalpelFlowList(r.flows) : null;
  if (!parsed) return;
  var tot = Math.max(0, Math.round(num(r.total, parsed.length)));
  if (!isDrawerScoped) {
    V6.scalpel.globalFlows = parsed;
    V6.scalpel.globalTotalFlows = tot;
  }
  // 独立抽屉有自己的刷新代次，后台汇总不可替换当前选择所在列表。
  if (fromDrawerFetch && (!V6.scalpel.paused || !Array.isArray(V6.scalpel.drawerFlows))) {
    V6.scalpel.drawerFlows = parsed;
    V6.scalpel.drawerTotal = tot;
  }
}

function v6ApplyBlackboxData(r) {
  if (!r || typeof r !== 'object') return;
  var sumObj = (r.summary && typeof r.summary === 'object') ? r.summary : r;
  if (typeof r.rtt_probe_active === 'boolean') V6.blackbox.rtt_probe_active = r.rtt_probe_active;
  else if (typeof sumObj.rtt_probe_active === 'boolean') V6.blackbox.rtt_probe_active = sumObj.rtt_probe_active;
  if (r.granularity_ms != null) V6.blackbox.granularity_ms = Math.max(50, Math.round(num(r.granularity_ms, 200)));
  if (r.total_ticks != null) V6.blackbox.total_ticks = Math.max(0, Math.round(num(r.total_ticks, 0)));
  V6.blackbox.jitter_sample_ok = r.jitter_sample_ok === true;
  V6.blackbox.jitter_sampled_at = r.jitter_sampled_at;
  V6.blackbox.latest_jitter_ms = Number.isFinite(r.latest_jitter_ms) && r.latest_jitter_ms >= 0 ? r.latest_jitter_ms : null;
  if (r.latest_rtt_ms != null) V6.blackbox.latest_rtt_ms = Math.max(0, num(r.latest_rtt_ms, 0));
  if (Array.isArray(r.incidents)) {
    V6.blackbox.incidents = r.incidents.slice(0, 12);
    V6.blackbox.incident_count = r.incident_count != null ? Math.round(num(r.incident_count)) : r.incidents.length;
  } else if (r.incident_count != null) {
    V6.blackbox.incident_count = Math.max(0, Math.round(num(r.incident_count)));
  }
}

var V6_ARBITER_SRC_ZH = {
  thermo_stage2: '温控二阶保护',
  thermo_recovery: '温控平滑恢复',
  thermo: '发热温控巡航',
  thermo_cruise: '发热温控巡航',
  thermal: '发热温控巡航',
  static_shaper: '全局静态限速',
  global_shaper: '全局静态限速',
  autorate: '5G 自适应总带宽',
  '5g_autorate': '5G 自适应总带宽',
  manual: '手动总带宽上限'
};

function v6ArbiterSrcZh(s) {
  var k = String(s || '').trim();
  if (!k) return '';
  var low = k.toLowerCase();
  return V6_ARBITER_SRC_ZH[low] || k;
}

function v6ApplyArbiterData(arb, liveObj) {
  var lv = liveObj || (typeof S !== 'undefined' && S.live) || {};
  // 单独刷新的实时读回可能晚于上次聚合包。来源、说明和速率须取同一帧。
  if (lv.effective_down_kbps != null && lv.effective_up_kbps != null) arb = lv;
  var srcArr = [];
  var rawList = (arb && Array.isArray(arb.sources) ? arb.sources : null) ||
    (arb && Array.isArray(arb.throttle_sources) ? arb.throttle_sources : null) ||
    (Array.isArray(lv.throttle_sources) ? lv.throttle_sources : []);

  rawList.forEach(function (it) {
    if (!it) return;
    if (typeof it === 'string') {
      var st = it.trim();
      if (st) srcArr.push({ source: st, label: v6ArbiterSrcZh(st), reason: '', down_mbps: 0, active: true });
      return;
    }
    if (typeof it === 'object') {
      if (it.active === false) return;
      var sKey = String(it.source || it.id || it.name || '').trim();
      var dMbps = it.down_mbps != null ? num(it.down_mbps, 0) : (it.down_kbps != null ? num(it.down_kbps, 0) / 1000 : (it.ceil_kbps != null ? num(it.ceil_kbps, 0) / 1000 : 0));
      srcArr.push({
        source: sKey,
        label: String(it.label || v6ArbiterSrcZh(sKey) || '自动控速'),
        reason: String(it.reason_zh || it.reason || it.detail || '').trim(),
        down_mbps: dMbps > 0 ? dMbps : 0,
        active: true
      });
    }
  });

  var winSrc = String((arb && (arb.winning_source || arb.active_source || arb.winner || arb.source)) || (lv.winning_source || lv.active_limiter_source || '')).trim();
  var reasonStr = String(
    (arb && (arb.active_limiter_reason || arb.active_reason || arb.reason_zh || arb.reason || arb.summary)) ||
    lv.active_limiter_reason ||
    ''
  ).trim();
  var downMbps = 0, upMbps = 0;
  if (arb) {
    if (arb.effective_down_mbps != null || arb.ceil_mbps != null || arb.down_mbps != null) {
      downMbps = num(arb.effective_down_mbps != null ? arb.effective_down_mbps : (arb.ceil_mbps != null ? arb.ceil_mbps : arb.down_mbps), 0);
    } else if (arb.effective_down_kbps != null || arb.ceil_kbps != null || arb.down_kbps != null) {
      downMbps = num(arb.effective_down_kbps != null ? arb.effective_down_kbps : (arb.ceil_kbps != null ? arb.ceil_kbps : arb.down_kbps), 0) / 1000;
    }
    if (arb.effective_up_mbps != null || arb.up_mbps != null) {
      upMbps = num(arb.effective_up_mbps != null ? arb.effective_up_mbps : arb.up_mbps, 0);
    } else if (arb.effective_up_kbps != null || arb.up_kbps != null) {
      upMbps = num(arb.effective_up_kbps != null ? arb.effective_up_kbps : arb.up_kbps, 0) / 1000;
    }
  }

  var isAct = false;
  if (arb && typeof arb.active === 'boolean') isAct = arb.active;
  else if (arb && typeof arb.limiting === 'boolean') isAct = arb.limiting;
  else isAct = Boolean(reasonStr || srcArr.length > 0 || (winSrc && winSrc.toLowerCase() !== 'none' && winSrc.toLowerCase() !== 'idle'));

  if (!isAct && !reasonStr && !srcArr.length) {
    V6.arbiter = { active: false, source: '', reason: '', down_mbps: 0, up_mbps: 0, sources: [] };
    return;
  }

  if (!winSrc && srcArr.length) winSrc = srcArr[0].source || srcArr[0].label;
  if (!reasonStr && srcArr.length) {
    reasonStr = srcArr.map(function (x) {
      var seg = x.reason || x.label;
      if (x.down_mbps > 0 && seg.indexOf('Mbps') < 0) seg += '（上限 ' + trim0(x.down_mbps.toFixed(1)) + ' Mbps）';
      return seg;
    }).filter(Boolean).join('；');
  }

  V6.arbiter = {
    active: isAct,
    source: winSrc,
    reason: reasonStr,
    down_mbps: downMbps > 0 ? downMbps : 0,
    up_mbps: upMbps > 0 ? upMbps : 0,
    sources: srcArr
  };
}

function v6ActiveLimiterInfo() {
  if (typeof S !== 'undefined' && (S.connected === false || S.ratesStale)) return null;
  var lv = (typeof S !== 'undefined' && S.live) || {};
  if (!V6._rawSyncArbiter || lv.active_limiter_reason != null || Array.isArray(lv.throttle_sources) || lv.arbiter) {
    v6ApplyArbiterData(V6._rawSyncArbiter || lv.arbiter || null, lv);
    if (V6._rawSyncArbiter && V6.arbiter.active) V6.arbiter._fromSync = true;
  }
  var ab = V6.arbiter || {};
  if (!ab.active && !ab.reason && !(ab.sources && ab.sources.length)) return null;
  return {
    active: true,
    sourceLabel: v6ArbiterSrcZh(ab.source) || (ab.sources && ab.sources[0] && ab.sources[0].label) || '自动总带宽仲裁',
    reason: ab.reason || v6ArbiterSrcZh(ab.source) || '总带宽自动压速保护生效中',
    down_mbps: ab.down_mbps || 0,
    up_mbps: ab.up_mbps || 0,
    sources: ab.sources || []
  };
}
window.v6ActiveLimiterInfo = v6ActiveLimiterInfo;

function v6ApplyMultiIfaceData(r, historical) {
  var prev = V6.multiIface || {};
  var src = r && r.ok !== false && typeof r === 'object' ? (r.snapshot || r) : {};
  var at = Number.isFinite(src.updated_at) && src.updated_at > 0 ? src.updated_at : 0;
  // 聚合状态使用缓存，只有进页首次直接探测前才可用作上次记录。
  if (historical && (prev.probed || (prev.updated_at && at && at < prev.updated_at))) return;
  var targets = Array.isArray(src.shape_targets) && src.managed_downstreams !== null &&
    src.shape_targets.every(function (n) { return typeof n === 'string' && !!n; }) ? src.shape_targets.slice() : null;
  var tg = src.tun0_guard || (r && r.tun0_guard) || {};
  var flag = function (a, b) { return typeof a === 'boolean' ? a : typeof b === 'boolean' ? b : null; };
  V6.multiIface = {
    probed: !historical, updated_at: at,
    shape_targets: targets,
    primary_downstream: targets && targets[0] || '',
    dual_band_or_mlo: !!(targets && targets.length && src.dual_band_or_mlo),
    usb_tether_active: !!(targets && targets.length && src.usb_tether_active),
    lan_fastlane_gbps: Number.isFinite(src.lan_fastlane_gbps) && src.lan_fastlane_gbps > 0 ? src.lan_fastlane_gbps : null,
    tun0_vpn_active: flag(tg.vpn_active, src.tun0_vpn_active),
    tun0_loop_risk: flag(tg.loop_risk_detected, src.tun0_loop_risk),
    low16_mark_safe: flag(tg.low16_mark_safe, src.low16_mark_safe),
    ip_rules_known: tg.ip_rules_known === true
  };
}
function v6MultiIfaceReading(mi) {
  var targets = mi.shape_targets;
  var view = { current: false, targets: '整形接口未核验', summary: '接口待核验', vpn: '未核验', cls: 'b-warn' };
  if (!Array.isArray(targets)) return view;
  var text = targets.length ? '整形目标 · ' + targets.join(' + ') : '暂无整形目标';
  if (!mi.probed || !freshNetworkSample(mi.updated_at)) {
    view.targets = '上次探测' + (mi.updated_at ? ' ' + fmtClockTs(mi.updated_at) : '') + ' · ' + text;
    return view;
  }
  view.current = true;
  view.targets = text;
  if (mi.tun0_loop_risk === true || mi.low16_mark_safe === false) {
    view.summary = '存在环路风险'; view.vpn = '检测到风险'; view.cls = 'b-bad';
  } else if (!targets.length) {
    view.summary = '暂无整形目标'; view.vpn = '待接入下游';
  } else if (mi.tun0_vpn_active === false) {
    view.summary = '接口已探测'; view.vpn = '未检测到 VPN'; view.cls = 'b-acc';
  } else if (mi.tun0_vpn_active === true && mi.ip_rules_known && mi.low16_mark_safe === true && mi.tun0_loop_risk === false) {
    view.summary = '接口已探测'; view.vpn = '本次未发现环路风险'; view.cls = 'b-ok';
  } else {
    view.summary = '防环待核验';
  }
  return view;
}

function v6ApplyScreenshotPackSummary(pk) {
  if (!pk || typeof pk !== 'object') return;
  if (pk.blackbox) v6ApplyBlackboxData(pk.blackbox);
  if (Object.prototype.hasOwnProperty.call(pk, 'multi_iface')) v6ApplyMultiIfaceData(pk.multi_iface, true);
  if (pk.native_subtrees && typeof pk.native_subtrees === 'object') {
    var ns = pk.native_subtrees;
    if (ns.full_restores != null) V6.subtrees.full_restores = Math.max(0, Math.round(num(ns.full_restores)));
    if (ns.dynamic_qos && typeof ns.dynamic_qos === 'object') {
      V6.subtrees.qos_mode = String(ns.dynamic_qos.mode || 'balanced_50_35_15');
      V6.subtrees.tier1_pct = Math.round(num(ns.dynamic_qos.tier1_pct, 50));
      V6.subtrees.tier2_pct = Math.round(num(ns.dynamic_qos.tier2_pct, 35));
      V6.subtrees.tier3_pct = Math.round(num(ns.dynamic_qos.tier3_pct, 15));
    }
  }
}

/* 消费 /api/vector_sync 聚合快照（含零副作用 host_guardian 摘要） */
function v6ApplyHostSyncSummary(hg) {
  if (!hg || typeof hg !== 'object') return;
  if (!V6.host.fwLoadedAt && !V6.host.fwErr && Date.now() >= V6.mutUntil.hostFw) {
    if (hg.uid_rule_count != null) V6.host.firewall.uid_rule_count = Math.max(0, Math.round(num(hg.uid_rule_count, 0)));
    if (hg.blocked_domain_count != null) V6.host.firewall.blocked_domain_count = Math.max(0, Math.round(num(hg.blocked_domain_count, 0)));
  }
  if (Date.now() >= V6.mutUntil.selfCap) {
    if (typeof hg.self_capture_enabled === 'boolean') V6.host.privacy.self_capture_enabled = hg.self_capture_enabled;
    if (hg.self_capture_mode != null) V6.host.privacy.self_capture_mode = String(hg.self_capture_mode || '');
  }
}

function v6HostFirewallProblem(r) {
  if (!r || (r.config_available !== false && r.snapshot_stale !== true && r.error !== 'configuration unavailable')) return '';
  return '本机防火墙配置不可读' + (r.snapshot_stale ? '，仅保留旧快照' : '') +
    '。请检查文件权限或恢复有效备份' + (r.last_sync_error ? ' · ' + String(r.last_sync_error).slice(0, 180) : '');
}

// 计数只能作为首次读取前的提示。配置失效或补偿完成时，不能用汇总包覆盖明细或解除写入保护。
function v6ApplyHostFirewallSummary(r) {
  var host = V6.host, fw = host.firewall;
  if (!r || typeof r !== 'object' || host.fwSaving || host.fwLoading || Date.now() < V6.mutUntil.hostFw) return;
  var problem = v6HostFirewallProblem(r);
  if (problem) {
    host.fwErr = problem;
    host.fwNeedsRecovery = true;
    host.fwRequestedSummary = '';
    if (host.appSheet.open) v6PaintHostAppSheetFwButtons();
    return;
  }
  // 汇总可能在切后台后到达。保留核对机会，回前台的同一摘要仍须能触发读取。
  if (typeof document !== 'undefined' && document.hidden) return;
  var count = function (n) { return Array.isArray(n) ? n.length : n == null ? null : Math.max(0, Math.round(num(n, 0))); };
  var apps = count(r.uid_rule_count != null ? r.uid_rule_count : r.enabled_apps);
  var domains = count(r.blocked_domain_count != null ? r.blocked_domain_count : r.blocked_domains);
  var updated = num(r.updated_at, 0);
  if (!host.fwLoadedAt && !host.fwErr) {
    if (apps != null) fw.uid_rule_count = apps;
    if (domains != null) fw.blocked_domain_count = domains;
  }
  var refresh = !host.fwLoadedAt ? r.active === true || apps > 0 || domains > 0 || r.sync_dirty === true :
    (updated > 0 && updated !== fw.updated_at) || (apps != null && apps !== fw.uid_rule_count) ||
    (domains != null && domains !== fw.blocked_domain_count) || (typeof r.sync_dirty === 'boolean' && r.sync_dirty !== fw.sync_dirty);
  if (r.sync_dirty === true) {
    fw.sync_dirty = true;
    fw.last_sync_error = String(r.last_sync_error || '').slice(0, 180);
    if (host.appSheet.open) v6PaintHostAppSheetFwButtons();
  }
  var recovered = host.fwNeedsRecovery && r.config_available === true;
  var key = [updated, apps, domains, r.sync_dirty].join(':');
  if ((recovered || refresh) && key !== host.fwRequestedSummary) {
    host.fwNeedsRecovery = false;
    host.fwRequestedSummary = key;
    v6LoadHostFirewall(false);
  } else if (!refresh && !recovered) host.fwRequestedSummary = '';
}

function v6IngestVectorSync(r, hotspotRev) {
  if (!r || typeof r !== 'object') return;
  var ext = (r.extensions && typeof r.extensions === 'object') ? r.extensions : ((r.modules && typeof r.modules === 'object') ? r.modules : {});
  var v = (ext.v6 && typeof ext.v6 === 'object') ? ext.v6 : ((r.v6 && typeof r.v6 === 'object') ? r.v6 : ext);

  var lgSrc = r.leakguard || ext.leakguard || v.leakguard;
  var exSrc = r.express || ext.express || v.express;
  var ulSrc = r.update_leash || r.leash || ext.update_leash || ext.leash || v.update_leash || v.leash;
  var thSrc = r.thermo || ext.thermo || v.thermo || v.thermo_cruise;
  var scSrc = r.scalpel || ext.scalpel || v.scalpel;
  var bbSrc = r.blackbox || ext.blackbox || v.blackbox;
  var arbSrc = ext.arbiter || r.arbiter || v.arbiter || null;
  var hgSrc = ext.host_guardian || r.host_guardian || v.host_guardian || null;
  var sfSrc = r.self_firewall || ext.self_firewall || v.self_firewall || null;

  if (lgSrc) v6IngestLeakSummary(lgSrc);
  var currentHotspot = hotspotRev == null || hotspotRev === (S.hotspotRev || 0);
  if (exSrc && currentHotspot) v6ApplyExpressData(exSrc, false, true);
  if (ulSrc && currentHotspot) v6ApplyLeashData(ulSrc, false, true);
  if (thSrc) v6ApplyThermoData(thSrc, false);
  if (scSrc && currentHotspot) v6ApplyScalpelData(scSrc, false);
  if (bbSrc) v6ApplyBlackboxData(bbSrc);
  if (hgSrc) v6ApplyHostSyncSummary(hgSrc);
  v6ApplyHostFirewallSummary(sfSrc);

  if (currentHotspot) {
    V6._rawSyncArbiter = arbSrc;
    v6ApplyArbiterData(arbSrc, r.live || S.live);
    if (arbSrc) V6.arbiter._fromSync = true;
  }

  var pk = (ext.v6_pack && typeof ext.v6_pack === 'object') ? ext.v6_pack : ((r.v6_pack && typeof r.v6_pack === 'object') ? r.v6_pack : null);
  if (pk) v6ApplyScreenshotPackSummary(pk);
  if (currentHotspot) v6RecordTier([r.extensions && r.extensions.dataplane_tier, ext && ext.dataplane_tier,
    r.dataplane, r.dataplane_tier, r.bulkheads && r.bulkheads.dataplane]);

  V6.loaded = true;
  S.v6 = V6;
  v6PaintHeaderBadges();
  v6RefreshDevicesBannerDom();
  v6RefreshNavBadges();
  if (S.page === 'vector') {
    v6RefreshHeroDom();
    v6RefreshActiveSubviewDom();
  }
}

/* ── 独立 REST 拉取与 SSE 实时通道管理 ── */
var v6LeakRead, v6CockpitRead;
// 同名热点重开也须撤下上一代执行状态。本机流量、耗电与安检各自保留读取槽。
function v6ResetHotspotReadings() {
  v6StopExpressWatch();
  V6.express.directAt = V6.express.readAt = V6.leash.directAt = V6.leash.readAt = 0;
  V6.leash.repairSHA = '';
  if (S.connected && !document.hidden && S.page === 'vector') v6RefreshExpress();
}
// 写入代次可能跨连接保持不变。撤回旧读取槽，迟到的成功或失败都不能接管新会话。
function v6InvalidateReads() {
  v6LeakRead = v6CockpitRead = null;
  var host = V6.host;
  ['traffic', 'power', 'privacy', 'fw'].forEach(function (kind) {
    host[kind + 'Read'] = null;
    host[kind + 'Loading'] = false;
    host[kind + 'LoadedAt'] = 0;
  });
  host.fwRequestedSummary = '';
  if (S.page === 'vector') v6RefreshActiveSubviewDom();
}

function v6RetryLeakRead() {
  var lg = V6.lg, waits = [1000, 4000, 12000];
  if (lg.retryT || lg.retryCount >= waits.length || !V6.apiSupported.lg || !backgroundReadsAllowed()) return;
  lg.retryT = setTimeout(function () {
    lg.retryT = 0;
    if (!backgroundReadsAllowed()) return;
    if (api.writeInFlight || Date.now() < V6.mutUntil.lg) v6RetryLeakRead();
    else v6LoadLeakGuard();
  }, waits[lg.retryCount++]);
}

function v6LoadLeakGuard(forceAccept, following) {
  var guardGen = (typeof api === 'object' && api) ? (api.writeGen || 0) : 0;
  if (v6LeakRead && v6LeakRead.gen === guardGen && (!forceAccept || v6LeakRead.force)) return v6LeakRead.promise;
  var lg = V6.lg;
  if (lg.retryT) clearTimeout(lg.retryT);
  lg.retryT = 0;
  if (forceAccept) lg.retryCount = 0;
  var slot = v6LeakRead = { gen: guardGen, force: !!forceAccept, pushSeq: lg.pushSeq };
  var accept = function () {
    return v6LeakRead === slot && backgroundReadsAllowed() && guardGen === (api.writeGen || 0) && !api.writeInFlight;
  };
  slot.promise = api.get(V6_API.lgEvents, null, { timeout: 8000 }).then(function (r) {
    if (!accept() || (!forceAccept && Date.now() < V6.mutUntil.lg)) return null;
    if (!r || r.ok === false || (!Array.isArray(r.events) && !Array.isArray(r.items))) throw new Error('安检记录读取不完整');
    // 旧后端的帧不带版本号。读取期间收到推送时只补读一次，避免旧快照抹掉已展示的行。
    if (slot.pushSeq !== lg.pushSeq || v6ApplyLeakGuardData(r, !!forceAccept) === false) {
      slot.follow = true;
      return null;
    }
    slot.complete = true;
    lg.retryCount = 0;
    V6.apiSupported.lg = true;
    V6.loaded = true;
    if (S.page === 'vector') {
      v6RefreshHeroDom();
      v6RefreshNavBadges();
      if (V6.subtab === 'privacy') v6RefreshActiveSubviewDom();
    }
    v6RefreshDevicesBannerDom();
    return r;
  }).catch(function (e) {
    if (accept()) {
      if (slot.pushSeq !== lg.pushSeq) {
        slot.follow = true;
        return null;
      }
      if (e && e.status === 404) V6.apiSupported.lg = false;
      lg.readErr = errText(e);
      lg.failedEpoch = lg.epoch;
      lg.failedRevision = lg.revision;
      lg.failedTotal = lg.raw_total_hits;
      if (S.page === 'vector') {
        v6RetryLeakRead();
        if (V6.subtab === 'privacy') v6RefreshActiveSubviewDom();
      }
    }
    return null;
  }).then(function (r) {
    if (v6LeakRead === slot) {
      v6LeakRead = null;
      if (slot.follow && backgroundReadsAllowed()) {
        if (!following) return v6LoadLeakGuard(false, true);
        v6RetryLeakRead();
      }
    }
    return r;
  });
  return slot.promise;
}

/* 全局轮询绝不携带单机抽屉的 scopeMac/scopeIp，彻底杜绝全局连接数被单机覆盖 */
function v6LoadCockpitAll() {
  var guardGen = (typeof api === 'object' && api) ? (api.writeGen || 0) : 0;
  if (v6CockpitRead && v6CockpitRead.gen === guardGen && v6CockpitRead.hotspotRev === S.hotspotRev) return v6CockpitRead.promise;
  var slot = v6CockpitRead = { gen: guardGen, hotspotRev: S.hotspotRev };
  var finish = function () { if (slot === v6CockpitRead) v6CockpitRead = null; };
  var isStale = function () {
    if (slot !== v6CockpitRead || !backgroundReadsAllowed()) return true;
    return typeof api === 'object' && api && (guardGen !== api.writeGen || api.writeInFlight > 0);
  };
  function currentHotspot() { return slot.hotspotRev === S.hotspotRev && !isStale(); }
  slot.promise = Promise.all([
    V6.express && (V6.express.saving || V6.express.watching) ? null :
      api.get(V6_API.express, null, { timeout: 7000 }).then(function (r) {
        if (currentHotspot()) { V6.apiSupported.v6 = true; v6ApplyExpressData(r, false); }
      }, function () { if (currentHotspot()) v6ApplyExpressData(null, false); }),
    V6.leash && V6.leash.saving ? null :
      api.get(V6_API.updateLeash, null, { timeout: 7000 }).then(function (r) {
        if (currentHotspot()) { V6.apiSupported.v6 = true; v6ApplyLeashData(r, false); }
      }, function () { if (currentHotspot()) v6ApplyLeashData(null, false); }),
    api.get(V6_API.thermo, null, { timeout: 7000 }).then(function (r) { if (isStale()) return; V6.apiSupported.v6 = true; v6ApplyThermoData(r, false); }).catch(function () {}),
    api.get(V6_API.scalpelFlows, { scope: 'all', limit: 120 }, { timeout: 7000 }).then(function (r) {
      if (currentHotspot()) v6ApplyScalpelData(r, false);
    }).catch(function () { if (currentHotspot() && V6.scalpel) V6.scalpel.readable = false; }),
    api.get(V6_API.blackbox, { limit: 12, incidents_only: '1' }, { timeout: 7000 }).then(function (r) { if (isStale()) return; v6ApplyBlackboxData(r); }).catch(function () {}),
    api.get(V6_API.multiIface, null, { timeout: 7000 }).then(function (r) { if (isStale()) return; v6ApplyMultiIfaceData(r); }, function () { if (!isStale()) v6ApplyMultiIfaceData(null); })
  ]).then(function () {
    if (isStale()) return;
    V6.loaded = true;
    S.v6 = V6;
    v6PaintHeaderBadges();
    v6RefreshDevicesBannerDom();
    if (S.page === 'vector') {
      v6RefreshHeroDom();
      v6RefreshNavBadges();
      v6RefreshActiveSubviewDom();
    }
  }).then(finish, function (e) { finish(); throw e; });
  return slot.promise;
}

function v6StartLeakGuardSSE() {
  if (KSU || typeof EventSource === 'undefined' || V6.sse || V6.lg.sseFailed || !backgroundReadsAllowed() || !V6.apiSupported.lg) return;
  try {
    var stream = new EventSource(V6_API.lgStream);
    V6.sse = stream;
    stream.onopen = function () {
      if (V6.sse !== stream) return;
      V6.lg.sseActive = true;
      v6UpdateStreamBadgeDom();
    };
    var batch = [];
    stream.addEventListener('ready', function (ev) {
      if (V6.sse !== stream || !backgroundReadsAllowed()) return;
      var lg = V6.lg, ready = {};
      try { ready = JSON.parse(ev.data); } catch (_) {}
      lg.sseActive = true;
      v6UpdateStreamBadgeDom();
      if (ready) v6AdvanceLeakVersion(ready);
      if ((lg.streamLost || !lg.loadedAt || lg.detailDirty) && !api.writeInFlight &&
          (S.page === 'vector' || lg.loadedAt || v6LeakReceipts())) v6LoadLeakGuard();
      lg.streamLost = false;
    });
    var onPayload = function (ev) {
      if (V6.sse !== stream || !backgroundReadsAllowed() || !ev || !ev.data) return;
      var data;
      try { data = JSON.parse(ev.data); } catch (_) { return; }
      if (ev.type === 'leak' && data && data.events_epoch) {
        // 以 revision 帧提交整批；未收到完整批次时不更改已读进度。
        if (batch.length < 2000) batch.push(data);
      } else v6PushStreamEvent(data);
    };
    stream.addEventListener('revision', function (ev) {
      if (V6.sse !== stream || !backgroundReadsAllowed()) return;
      var rows = batch, lg = V6.lg, end;
      batch = [];
      try { end = JSON.parse(ev.data); } catch (_) { return; }
      if (!end || !end.events_epoch || !Number.isSafeInteger(end.events_revision)) return;
      if (end.events_epoch === lg.epoch && end.events_revision <= lg.detailRevision && lg.loadedAt) return;
      var matches = !end.reset && lg.loadedAt && !lg.readErr && end.events_epoch === lg.epoch &&
        end.clear_seq === lg.clearSeq && end.previous_revision === lg.detailRevision &&
        rows.length === end.updates && rows.every(function (row) {
          return row.events_epoch === end.events_epoch && row.events_revision === end.events_revision;
        });
      if (!v6AdvanceLeakVersion(end)) return;
      if (!matches || !v6MergeLeakRows(rows, end)) v6IngestLeakSummary(end);
    });
    stream.onmessage = onPayload;
    stream.addEventListener('leak', onPayload);
    stream.addEventListener('snapshot', onPayload);
    stream.onerror = function () {
      if (V6.sse !== stream) return;
      V6.lg.sseActive = false;
      V6.lg.streamLost = true;
      try { stream.close(); } catch (_) {}
      V6.sse = null;
      V6.lg.sseFailed = true;
      v6UpdateStreamBadgeDom();
      clearTimeout(V6.sseRetryT);
      V6.sseRetryT = setTimeout(function () {
        V6.lg.sseFailed = false;
        v6EnsureLeakStream();
      }, 20000);
    };
  } catch (_) {
    V6.sse = null;
    V6.lg.sseActive = false;
    V6.lg.sseFailed = true;
  }
}

function v6EnsureLeakStream() {
  if (!document.hidden && V6.apiSupported.lg) v6StartLeakGuardSSE();
}

function v6StopLeakGuardSSE() {
  // 隐藏时作废明细读取槽，回到前台不复用旧请求（包括没有 SSE 的 WebView）。
  v6LeakRead = null;
  clearTimeout(V6.lg.retryT);
  V6.lg.retryT = V6.lg.retryCount = 0;
  clearTimeout(V6.sseRetryT);
  V6.sseRetryT = 0;
  if (V6.sse) {
    var closing = V6.sse;
    V6.sse = null;
    try { closing.close(); } catch (_) {}
  }
  V6.lg.sseActive = false;
  V6.lg.sseFailed = false;
  if (!document.hidden && S.page === 'vector') {
    v6RefreshHeroDom();
    v6UpdateStreamBadgeDom();
  }
}

/* ── 顶栏、底栏与跨页面徽章渲染（含已读水位消点逻辑） ── */
function v6PaintHeaderBadges() {
  var unread = v6UnreadLeakHits();
  var b = $('#lgd-badge');
  if (b) {
    b.hidden = !(unread > 0);
    b.textContent = unread > 99 ? '99+' : String(unread);
    b.classList.remove('is-read');
  }
  $$('.v6-tab-dot').forEach(function (d) {
    d.hidden = !(unread > 0 || V6.thermo.stage >= 2);
  });
}

// 当前选中名单受两个来源约束。护航配置、常驻名单与执行回执仍可分别读取。
function v6ExpressTargets(ex, view) {
  if (!v6DeviceRoster() || ex.active == null || (view || v6ExpressReading(ex)).stale) return null;
  return ex.enabled && ex.active && v6IsHotspotActive() ? ex.escorted_macs : [];
}

function v6IsDeviceEscorted(mac) {
  var view = v6ExpressReading(V6.express), targets = v6ExpressTargets(V6.express, view);
  if (!mac || !view.verified || !targets) return false;
  var m = String(mac).toLowerCase(), d = devBy(m);
  return !!(d && d.online && targets.indexOf(m) >= 0);
}

function v6IsDeviceLeashed(d) {
  if (!d || !d.online || S.devicesStale || !v6LeashReading(V6.leash).applied) return false;
  return V6.leash.sessions.some(function (s) {
    return s.verified && s.mac === d.mac && (s.owner_verified === true || !(d.ip && s.src_ip && d.ip !== s.src_ip));
  });
}

/* 供 devices.js shapeOf() 计算结构签名，确保后台自动护航/限速变化时设备卡片徽章实时刷新 */
function v6DeviceShapeSig(d) {
  if (!d) return '';
  var m = String(d.mac || '').toLowerCase();
  var pin = V6.express.macsKnown && V6.express.forced_macs.indexOf(m) >= 0 ? 'P' : '';
  var esc = d.online && V6.express.escorted_macs.indexOf(m) >= 0 && v6ExpressTargets(V6.express) ? 'E' : '';
  var lsh = v6IsDeviceLeashed(d) ? 'L' : '';
  var usb = (typeof isUsbTetherIface === 'function' ? isUsbTetherIface(d.iface) : /(^|_)(rndis|ncm|usb)\d*$/i.test(String(d.iface || '').trim())) ? 'U' : '';
  return pin + esc + lsh + usb + (V6.express.macsKnown ? 'M' : '') + (pin || esc ? v6ExpressReading(V6.express).text : '');
}

/* 设备列表卡片上的直白中文状态标签 */
function v6DeviceBadgesHtml(d, skipUsb) {
  if (!d) return '';
  var out = '';
  var m = String(d.mac || '').toLowerCase();
  var isUsb = typeof isUsbTetherIface === 'function' ? isUsbTetherIface(d.iface) : /(^|_)(rndis|ncm|usb)\d*$/i.test(String(d.iface || '').trim());
  if (!skipUsb && isUsb) {
    out += '<span class="v6-mono-badge b-acc" title="通过 USB 数据线共享网络（' + escapeHtml(d.iface) + '）">USB 有线共享</span>';
  }
  var ex = V6.express, view = v6ExpressReading(ex);
  if (ex.configKnown && ex.enabled) {
    var isPin = ex.macsKnown && ex.forced_macs.indexOf(m) >= 0;
    var targets = v6ExpressTargets(ex, view);
    var selected = targets && d.online === true && targets.indexOf(m) >= 0;
    if (selected) {
      var tone = view.tone === 'err' ? 'bad' : view.tone;
      out += '<span class="v6-mono-badge b-' + tone + '" title="' + escapeHtml(view.detail || view.text) + '"><span class="v6-dot ' + tone + '"></span>优先 · ' + escapeHtml(view.text) + '</span>';
    } else if (isPin) {
      out += '<span class="v6-mono-badge" title="已保存常驻优先配置，未确认当前执行"><span class="v6-dot idle"></span>常驻配置</span>';
    }
  }
  if (v6IsDeviceLeashed(d)) {
    out += '<span class="v6-mono-badge b-warn" title="已核验更新共享下载上限的规则"><span class="v6-dot warn"></span>更新上限</span>';
  }
  return out;
}

function v6ActiveLeashedCount() { return v6LeashReading(V6.leash).applied; }

/* 设备页顶部紧凑单行人话状态条（诚实反映热点开关与本机守护状态） */
function v6DevicesStripHtml() {
  var hsActive = v6IsHotspotActive();
  var onlineCnt = v6OnlineClientCount();
  var escortCnt = (hsActive && onlineCnt > 0 && V6.express.enabled) ? v6UniqueEscortCount(V6.express) : 0;
  var leashCnt = v6ActiveLeashedCount();
  var unreadLg = v6UnreadLeakHits();
  var sensorUnreadable = v6IsThermoSensorUnreadable(V6.thermo);
  var effTemp = v6EffectiveTempC(V6.thermo);
  var tempTxt = (!sensorUnreadable && effTemp > 0) ? (effTemp.toFixed(1) + '°C') : '';
  var arbInfo = hsActive ? v6ActiveLimiterInfo() : null;

  var parts = [], shownLimit = false;
  var dotCls = 'ok';
  var hv = v6BulkheadHumanHtml(true);
  if (hv.overall.state === 'bad') {
    parts.push('部分后台组件降级运行');
    dotCls = 'bad';
  } else if (!hv.overall.ok) {
    parts.push(hv.overall.text);
    dotCls = 'warn';
  } else if (hsActive && V6.thermo.apply_pending) {
    parts.push(v6ThermoStageZh(V6.thermo.stage));
    dotCls = 'warn';
  } else if (V6.thermo.enabled && !sensorUnreadable && V6.thermo.stage >= 2) {
    parts.push('机身偏热已启动降温保护' + (tempTxt ? '（' + tempTxt + '）' : ''));
    dotCls = 'bad';
  } else if (!hsActive) {
    parts.push('热点待机中');
    dotCls = 'acc';
  } else if (onlineCnt == null) {
    parts.push('设备列表待刷新');
    dotCls = 'warn';
  } else if (onlineCnt <= 0) {
    parts.push('热点已就绪 · 暂无接入设备');
  } else if (arbInfo && arbInfo.active) {
    shownLimit = true;
    var limits = [];
    if (arbInfo.down_mbps > 0) limits.push('↓' + arbInfo.down_mbps);
    if (arbInfo.up_mbps > 0) limits.push('↑' + arbInfo.up_mbps);
    parts.push(arbInfo.sourceLabel + (limits.length ? '  ' + limits.join('  ') + '\u00a0Mbps' : ''));
    dotCls = 'warn';
  } else if (escortCnt > 0) {
    var view = v6ExpressReading(V6.express);
    parts.push('优先目标 ' + escortCnt + ' 台 · ' + view.text);
    dotCls = view.tone === 'err' ? 'bad' : view.tone;
  } else {
    parts.push('智能护航值守中');
  }

  // 首屏给出当前策略和异常提醒，详情入口各自到达对应页面。
  if (leashCnt > 0 && !arbInfo) {
    parts.push('已核验 ' + leashCnt + ' 项更新限幅');
    if (dotCls === 'ok') dotCls = 'acc';
  } else if (tempTxt && V6.thermo.stage < 2 && !arbInfo) {
    parts.push('机身 ' + tempTxt);
  }
  var privacy = V6.lg.readErr ? '安检待刷新' : unreadLg > 0 ? '明文外发 ' + unreadLg : '';
  var primary = hsActive ? 'go-vector' : 'go-host';
  return '<div class="v6-dev-banner' + (shownLimit ? ' shows-limit' : '') + '" data-mkey="v6-dev-banner">' +
    '<button type="button" class="v6-dev-banner-l press" data-v6-act="' + primary + '">' +
      '<span class="v6-dot ' + dotCls + '"></span>' +
      '<span class="txt">' + escapeHtml(parts.join(' · ')) + '</span>' + ico('right') + '</button>' +
    (privacy ? '<button type="button" class="v6-dev-banner-r press" data-v6-act="go-privacy">' +
      escapeHtml(privacy) + ico('right') + '</button>' : '') +
  '</div>';
}

function v6RefreshDevicesBannerDom() {
  var m = document.getElementById('v6-dev-strip-mount');
  if (!m || S.page !== 'devices') return;
  var nextHtml = v6DevicesStripHtml();
  if (m.firstElementChild && m._v6LastHtml === nextHtml) return;
  m._v6LastHtml = nextHtml;
  if (m.firstElementChild && typeof morph === 'function') morph(m, nextHtml);
  else m.innerHTML = nextHtml;
}

/* 设置页折叠行内部简洁面板（嵌入标准 scard('scard-v6')） */
function v6SettingsPrivacyLabel() {
  var lg = V6.lg;
  if (lg.readErr) return '读取失败';
  return !lg.loadedAt && !lg.events.length ? '待确认' : lg.events.length + ' 条';
}
function v6SettingsBodyHtml() {
  var hsConn = v6HotspotFlowCount();
  var hostConn = v6HostFlowCount();
  return '<div class="row">' +
      '<span class="tx"><div class="t">智能护航与本机守护中心</div>' +
      '<div class="s">集中管理网速护航、本机应用联网防火墙与隐私安检记录（当前 ' + v6SettingsPrivacyLabel() + '）</div></span>' +
      '<button type="button" class="v6-mini-btn pri press" data-v6-act="go-vector">打开护航页</button>' +
    '</div>' +
    '<div class="row">' +
      '<span class="tx"><div class="t">正交双域活跃连接清理</div>' +
      '<div class="s">热点连接 ' + hsConn + ' 条 · 本机连接 ' + hostConn + ' 条，支持不断网单独掐断或冻结 15 分钟</div></span>' +
      '<button type="button" class="v6-mini-btn press" data-v6-act="open-scalpel" data-scope="all" data-mac="" data-ip="" data-name="">管理连接</button>' +
    '</div>' +
    '<div class="row">' +
      '<span class="tx"><div class="t">配置快照备份与恢复</div>' +
      '<div class="s">配置快照不含自定义域名规则（含发现页确认项）和已导入的规则包，请单独迁移</div></span>' +
      '<span style="display:inline-flex;gap:6px;flex-wrap:wrap">' +
        '<button type="button" class="v6-mini-btn press" data-v6-act="backup-export">导出备份</button>' +
        '<button type="button" class="v6-mini-btn press" data-v6-act="backup-import-pick">恢复备份</button>' +
        '<button type="button" class="v6-mini-btn press" data-set-vault="domains-export">导出自定义域名</button>' +
        '<button type="button" class="v6-mini-btn press" data-set-vault="domains-import">恢复自定义域名</button>' +
      '</span>' +
    '</div>';
}
/* 兼容旧调用点兜底 */
function v6SettingsSlotHtml() { return ''; }

/* ═════════════════════ Layer 0: 顶部诚实三态总览 + 正交双连接胶囊 + 3格磁贴 + 4分区弹簧胶囊 ═════════════════════ */
function v6UniqueEscortCount(ex) {
  ex = ex || V6.express || {};
  var targets = v6ExpressTargets(ex);
  if (!targets) return null;
  if (!targets.length) return 0;
  var wanted = Object.create(null), count = 0;
  targets.forEach(function (mac) { wanted[mac] = true; });
  S.devices.forEach(function (d) {
    if (d && d.online && wanted[d.mac]) {
      wanted[d.mac] = false;
      count++;
    }
  });
  return count;
}

window.v6DeviceEscortStripHtml = function (d) {
  if (!d || !d.mac) return '';
  var ex = V6.express || {};
  var macL = String(d.mac).toLowerCase();
  var isForced = ex.macsKnown && ex.forced_macs.indexOf(macL) >= 0;
  var view = v6ExpressReading(ex), targets = v6ExpressTargets(ex, view);
  var selected = targets && d.online === true && targets.indexOf(macL) >= 0;
  var ul = V6.leash || {};
  var leashHit = Array.isArray(ul.sessions) && ul.sessions.some(function (s) { return String(s.mac || '').toLowerCase() === macL; });
  var stTxt = selected ? (isForced ? '常驻目标' : '策略选中') + ' · ' + view.text :
    !v6DeviceRoster() ? (isForced ? '已保存常驻优先 · ' : '') + '设备状态待刷新' :
    view.stale ? (isForced ? '已保存常驻优先 · ' : '') + view.text :
    !ex.macsKnown ? '优先名单待核对' : isForced ?
      '已保存常驻优先 · ' + (!ex.enabled ? '策略已关闭' : d.online === false ? '设备离线' : '未选为当前目标') :
      (leashHit ? '后台更新策略有记录' : '可将此设备加入常驻优先名单');
  return '<div class="dev-v6-strip' + (selected && view.verified && view.tone === 'ok' ? ' is-on' : '') + '">' +
    '<span class="dev-v6-l"><i class="dev-v6-dot"></i><span>' + escapeHtml(stTxt) + '</span></span>' +
    '<button type="button" class="dev-v6-btn press' + (isForced ? ' on' : '') + '" data-v6-act="express-dev" data-mac="' + escapeHtml(d.mac) + '">' + (!ex.macsKnown ? '读取优先设置' : isForced ? '已设常驻' : '设为常驻优先') + '</button>' +
  '</div>';
};

function v6BlackboxAction(clear, button) {
  var request = api.post(V6_API.blackbox, { action: clear ? 'clear' : 'sample_now' }, { timeout: 6000 }).then(function (res) {
    if (!res || res.ok !== true) throw new Error(res && res.error || '未收到有效操作确认');
    return api.get(V6_API.blackbox, { limit: 12, incidents_only: '1' }, { timeout: 6000 }).then(function (r) {
      if (!r || !Array.isArray(r.incidents)) throw new Error('未能读取最新卡顿记录');
      v6ApplyBlackboxData(r);
      v6RefreshActiveSubviewDom();
      if (clear) {
        if (r.incidents.length) toast('重新读取后仍有卡顿记录，请核对发生时间', 'warn');
        else toast('卡顿事件列表已清空');
      } else if (res.idle_skipped) toast('热点待机，本次未采样，保留之前的记录', 'warn');
      else if (!res.frame || !(res.frame.seq > 0)) toast('尚未取得本次采样结果', 'warn');
      else if (!(res.frame.rtt_ms > 0) || res.frame.jitter_sample_ok !== true || v6CurrentJitter(V6.blackbox) == null) {
        toast('已读取流量快照，等待连续的 RTT 样本', 'warn');
      } else toast('已读取最近的延迟波动样本');
    });
  });
  return busyWhile(button, request).catch(function (e) { toast(errText(e), 'err'); });
}

function v6CurrentJitter(bb) {
  if (!bb || bb.rtt_probe_active !== true || bb.jitter_sample_ok !== true ||
      !freshNetworkSample(bb.jitter_sampled_at) || !Number.isFinite(bb.latest_jitter_ms) || bb.latest_jitter_ms < 0) return null;
  return bb.latest_jitter_ms;
}

function v6RenderLatencyCompareHtml() {
  var rtt = autorateRttReading(S.autorate);
  var jitter = v6CurrentJitter(V6.blackbox);
  var text, badge = '', cls = 'b-gray';
  if (!v6IsHotspotActive()) text = '热点未开启，等待新的延迟样本';
  else if (rtt.current) {
    text = '上游 RTT ' + rtt.current + ' ms' + (rtt.base ? ' · 基线 ' + rtt.base + ' ms' : '');
    if (rtt.delta != null) {
      cls = rtt.delta >= num(S.autorate.rtt_delta_ms, 25) ? 'b-warn' : 'b-ok';
      badge = '平滑增量 +' + rtt.delta + ' ms';
    }
  } else if (rtt.last) text = '上次读数 ' + rtt.last + ' ms · 等待新样本';
  else text = '尚无有效 RTT 样本，暂不能判断网络是否拥塞';
  if (jitter != null && v6IsHotspotActive()) text += ' · 抖动 ' + jitter.toFixed(1) + ' ms';
  return '<div class="v6-lat-cmp" data-mkey="v6-exp-lat"><div class="v6-lat-top">' +
    '<div><b>延迟与拥塞观测</b><small>' + escapeHtml(text) + '</small></div>' +
    (badge ? '<span class="badge ' + cls + '">' + escapeHtml(badge) + '</span>' : '') + '</div></div>';
}

function v6HeroHeadlineInfo() {
  var hsActive = v6IsHotspotActive();
  var onlineCnt = v6OnlineClientCount();
  var escortCnt = (hsActive && onlineCnt > 0 && V6.express.enabled) ? v6UniqueEscortCount(V6.express) : 0;
  var leashCnt = v6ActiveLeashedCount();
  var unreadLg = v6UnreadLeakHits();
  var effTemp = v6EffectiveTempC(V6.thermo);

  var hv = v6BulkheadHumanHtml(true);
  if (S.connected === false) {
    return { dot: 'warn', title: '与 HNC 后端连接中断', sub: '正在重试，等待重新读取护航状态' };
  }
  if (hv.overall.state === 'stale') {
    return { dot: 'warn', title: '健康数据已过期', sub: '等待新的健康快照，当前策略状态待确认' };
  }
  if (hv.overall.state === 'bad') {
    return { dot: 'bad', title: '部分底层服务异常，已自动隔离降级', sub: '基础联网不受影响，点击右侧状态按钮可查看具体模块' };
  }
  if (hsActive && V6.thermo.apply_pending) {
    return { dot: 'warn', title: v6ThermoStageZh(V6.thermo.stage), sub: '当前队列可能仍沿用上一次限速' };
  }
  if (V6.thermo.enabled && !v6IsThermoSensorUnreadable(V6.thermo) && V6.thermo.stage >= 2) {
    return {
      dot: 'bad',
      title: '机身温度偏高（' + effTemp.toFixed(1) + '°C），正在自动降载降温',
      sub: hsActive ? '已温和收紧后台大流量下载，防止系统过热强关热点' : '热点待机中 · 本机温控巡航与后台守护持续运行'
    };
  }
  if (!hsActive) {
    if (unreadLg > 0) {
      return {
        dot: 'warn',
        title: '热点待机中 · 新发现 ' + unreadLg + ' 次明文外发',
        sub: '热点未开启；本机应用联网监测与隐私安检正在值守，可在下方查看拦截'
      };
    }
    return {
      dot: 'ok',
      title: '热点待机中 · 本机守护运行中',
      sub: '可在本机守护中查看应用联网、防火墙和明文安检状态'
    };
  }
  if (onlineCnt == null) {
    return { dot: 'warn', title: '设备列表待刷新', sub: '暂时无法确认在线设备和优先目标数量' };
  }
  if (onlineCnt <= 0) {
    if (unreadLg > 0) {
      return {
        dot: 'warn',
        title: '热点已就绪 · 新发现 ' + unreadLg + ' 次明文外发',
        sub: '当前暂无设备连入热点；可在下方查看本机守护或隐私安检记录'
      };
    }
    return {
      dot: 'ok',
      title: '热点已就绪 · 暂无接入设备',
      sub: '设备连入后可查看游戏通话优先策略和后台更新限制'
    };
  }
  if (escortCnt > 0) {
    var view = v6ExpressReading(V6.express);
    return { dot: view.tone === 'err' ? 'bad' : view.tone,
      title: '优先目标 ' + escortCnt + ' 台 · ' + view.text,
      sub: view.detail || '查看游戏与视频优先的策略判定及规则状态' };
  }
  if (leashCnt > 0) {
    return { dot: V6.leash.dataplane_status === 'partial' ? 'warn' : 'acc',
      title: '已核验 ' + leashCnt + ' 项更新限幅规则',
      sub: V6.leash.dataplane_error || '符合条件的更新会话共享下载上限，实际速度以流量采样为准' };
  }
  if (unreadLg > 0) {
    return { dot: 'warn', title: '热点守护 ' + onlineCnt + ' 台设备 · 新发现 ' + unreadLg + ' 次明文外发', sub: '可在下方「隐私安检」查看具体应用域名并一键拦截' };
  }
  return { dot: 'ok', title: '热点已连接 ' + onlineCnt + ' 台设备', sub: '可查看已启用的护航策略与延迟样本' };
}

// HNC-05: 四舱壁健康判定 —— 首页与详情共用同一份判定。
//   传 true 返回结构化总判定 { overall, items, fresh, ageMs, ttlMs }; 不传返回 HTML。
//   只有「明确存在 + 新鲜」的观测才能显示正常; 真实异常无论是否新鲜都必须显示;
//   未知 / 未接入 / 过期一律不得给出绿色正常提示。
function v6BulkheadHumanHtml(wantVerdict) {
  var dpTierTxt = v6DataplaneTierZh(V6.express && V6.express.tier, V6.express && V6.express.tierProbe);
  var map = [
    ['dataplane', '流量限速引擎' + (dpTierTxt ? '（探测能力 · ' + dpTierTxt + '）' : '')],
    ['dpi_shm', '应用识别引擎'],
    ['android_bridge', '系统热点桥接'],
    ['storage', '规则配置存储']
  ];
  var bh = (S.bulkheads && typeof S.bulkheads === 'object') ? S.bulkheads : null;
  var snap = (S.coreSnap && typeof S.coreSnap === 'object') ? S.coreSnap : null;
  var nowMs = (typeof Date !== 'undefined' && Date.now) ? Date.now() : 0;
  var ageMs = (snap && snap.observedAt) ? (nowMs - snap.observedAt) : -1;
  var ttlMs = (snap && snap.ttlMs > 0) ? snap.ttlMs : 60000;
  var fresh = !!(snap && !snap.offline && S.connected !== false && !S.coreSyncErr && ageMs >= 0 && ageMs <= ttlMs);
  var unsupported = S.vectorSyncState === 'unsupported';
  var items = map.map(function (it) {
    var st = bh ? bh[it[0]] : null;
    var lanes = S.workLanes || {};
    // 存储队列不承接写盘。仅在有真实写入结果时用 rules_store 替代队列状态。
    var writer = lanes.rules_store;
    var label = it[1];
    if (it[0] === 'storage' && st && st.wired === false && writer && writer.enabled && writer.last_result) {
      label += '（最近写入）';
      st = { healthy: writer.last_result === 'ok' };
    }
    if (it[0] === 'dataplane' && st && [lanes.dataplane_actor, lanes.dataplane_side_effects].some(function (lane) {
      return lane && lane.enabled && lane.last_result === 'failed';
    })) st = Object.assign({}, st, { healthy: false });
    var state, text, cls, dot;
    if (unsupported) {
      state = 'not_integrated'; text = '未接入'; cls = 'b-gray'; dot = 'idle';
    } else if (!st || typeof st !== 'object') {
      state = 'unknown'; text = bh ? '未上报' : '待检测'; cls = 'b-gray'; dot = 'idle';
    } else if (st.wired === false || st.enabled === false) {
      state = 'not_integrated'; text = '未接入'; cls = 'b-gray'; dot = 'idle';
    } else if (st.healthy === false || st.circuit_state === 'open') {
      state = 'bad'; text = (st.circuit_state === 'open' ? '熔断降级' : '降级'); cls = 'b-bad'; dot = 'bad';
    } else if (st.healthy !== true) {
      state = 'unknown'; text = '未上报'; cls = 'b-gray'; dot = 'idle';
    } else if (!fresh) {
      state = 'stale'; text = snap ? '数据过期' : '待确认'; cls = 'b-warn'; dot = 'warn';
    } else {
      state = 'ok'; text = '正常'; cls = 'b-ok'; dot = 'ok';
    }
    return { key: it[0], label: label, state: state, text: text, cls: cls, dot: dot };
  });
  var badCnt = 0, okCnt = 0;
  items.forEach(function (x) { if (x.state === 'bad') badCnt++; else if (x.state === 'ok') okCnt++; });
  var overall;
  if (badCnt > 0 || (!unsupported && S.coreHealthy === false)) {
    overall = { state: 'bad', ok: false, text: '查看异常' };
  } else if (okCnt === items.length) {
    overall = { state: 'ok', ok: true, text: '系统正常' };
  } else if (unsupported) {
    overall = { state: 'not_integrated', ok: false, text: '健康数据未接入' };
  } else if (!snap) {
    overall = { state: 'unknown', ok: false, text: '健康数据待检测' };
  } else if (!fresh) {
    overall = { state: 'stale', ok: false, text: '健康数据已过期' };
  } else {
    overall = { state: 'partial', ok: false, text: '部分组件未上报' };
  }
  if (wantVerdict === true) return { overall: overall, items: items, fresh: fresh, ageMs: ageMs, ttlMs: ttlMs };
  var pills = items.map(function (it) {
    return '<span class="v6-mono-badge ' + it.cls + '"><span class="v6-dot ' + it.dot + '"></span>' + escapeHtml(it.label) + '：' + escapeHtml(it.text) + '</span>';
  }).join('');
  var upMin = S.coreUptimeSec > 0 ? Math.max(1, Math.floor(S.coreUptimeSec / 60)) : 0;
  return '<div style="display:flex;flex-wrap:wrap;gap:6px">' + pills + '</div>' +
    (upMin > 0 ? '<span class="note" style="margin:0">进程已运行 ' + upMin + ' 分钟（仅运行时长，不代表健康）</span>' : '');
}

function v6RenderArbiterBarHtml() {
  if (!v6IsHotspotActive()) return '';
  var arb = v6ActiveLimiterInfo();
  if (!arb || !arb.active) return '';
  var ceilParts = [];
  if (arb.down_mbps > 0) ceilParts.push('下行上限 ' + trim0(arb.down_mbps.toFixed(3)) + ' Mbps');
  if (arb.up_mbps > 0) ceilParts.push('上行上限 ' + trim0(arb.up_mbps.toFixed(3)) + ' Mbps');
  var srcExtra = (arb.sources && arb.sources.length > 1)
    ? (' · 参与仲裁：' + arb.sources.map(function (s) { return s.label; }).filter(Boolean).join(' / '))
    : '';
  return '<div class="v6-lat-cmp" data-mkey="v6-arbiter-bar">' +
    '<div class="v6-lat-top">' +
      '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">' +
        '<span class="v6-dot warn"></span>' +
        '<b>总带宽策略 · ' + escapeHtml(arb.sourceLabel) + '</b>' +
      '</div>' +
      '<span class="v6-mono-badge b-warn">' + escapeHtml(ceilParts.join(' · ') || '上限待核验') + '</span>' +
    '</div>' +
    '<div class="note" style="margin:4px 0 0;color:var(--text-2)">' + escapeHtml(arb.reason + srcExtra) + '</div>' +
  '</div>';
}

// The disclosure and the adjacent switch are separate controls. Its state
// survives polling, while each rule still uses its original handlers and fields.
function v6FocusDisclosure(id, title, status, icon, control, body, tone, reveal) {
  var key = 'focus-' + id, bodyId = 'v6-info-' + id;
  var expanded = V6.advOpen[key] == null ? !!reveal : V6.advOpen[key];
  var flag = tone === 'err' ? ' bad' : tone === 'warn' ? ' warn' : '';
  return '<section id="v6-card-' + id + '" class="focus-disclosure' + (expanded ? ' open' : '') + '" data-disclosure="' + key + '">' +
    '<div class="focus-heading">' +
      '<button type="button" class="focus-opener press" data-v6-act="focus-fold" aria-expanded="' + !!expanded + '" aria-controls="' + bodyId + '">' +
        icon + '<span><b>' + title + ico('chev', 'chev') + '</b><small class="focus-reading' + flag + '">' + escapeHtml(status) + '</small></span>' +
      '</button>' + control +
    '</div>' +
    '<div class="fold" id="' + bodyId + '"' + (expanded ? '' : ' inert') + '><div>' + body + '</div></div>' +
  '</section>';
}

function v6RenderHeroCardHtml() {
  var hl = v6HeroHeadlineInfo();
  var hv = v6BulkheadHumanHtml(true);
  var allOk = hv.overall.ok;
  V6.healthDeadline = hv.fresh ? S.coreSnap.observedAt + hv.ttlMs : 0;
  var stale = S.connected === false || !!(S.coreSnap && !hv.fresh);
  var focus = typeof focusLayout === 'function' && focusLayout();
  // Remember a manual collapse for this report, across refreshes and layouts.
  // A new fault (including a core failure while a component is already down)
  // or recovery invalidates that choice. The status indicator stays visible.
  var healthKey = allOk ? '' : hv.overall.state +
    (S.vectorSyncState !== 'unsupported' && S.coreHealthy === false ? '-core-' : '-') +
    hv.items.map(function (it) { return it.state; }).join('-');
  if (V6.dismissedHealth !== healthKey) V6.dismissedHealth = '';
  var showHealth = V6.healthOpen || (!allOk && !V6.dismissedHealth);
  var hsActive = v6IsHotspotActive();
  var onlineCnt = v6OnlineClientCount();
  var hsConns = v6HotspotFlowCount();
  var hostConns = v6HostFlowCount();

  var expCnt = (hsActive && onlineCnt > 0 && V6.express.enabled) ? v6UniqueEscortCount(V6.express) : 0;
  var expSub = (expCnt ? expCnt + ' 台 · ' : '') + v6ExpressReading(V6.express).text;

  var leashView = v6LeashReading(V6.leash), leashSub = leashView.text;

  var sensorUnreadable = v6IsThermoSensorUnreadable(V6.thermo);
  var effTemp = v6EffectiveTempC(V6.thermo);
  var tempShort = sensorUnreadable ? '传感器异常' : (effTemp > 0 ? (effTemp.toFixed(1) + '°C') : '待采样');
  var batShort = V6.thermo.capacity_pct > 0 ? (V6.thermo.capacity_pct + '%') : '';
  var thSub = !V6.thermo.enabled
    ? ('已关闭 · ' + tempShort)
    : (sensorUnreadable
      ? '已安全跳过控温'
      : (V6.thermo.stage >= 2
        ? (tempShort + ' · 降温中')
        : (tempShort + (batShort ? (' · ' + batShort) : ' · 正常'))));
  if (V6.thermo.apply_pending) thSub = v6ThermoStageZh(V6.thermo.stage);
  var thStateCls = (!sensorUnreadable && V6.thermo.stage >= 2) ? 'th-hot' : ((!sensorUnreadable && V6.thermo.stage === 1) ? 'th-warn' : 'th-ok');
  if (stale) expSub = leashSub = thSub = '状态待刷新';
  var bSvg = typeof bentoSvg === 'function' ? bentoSvg : function (k) { return v6Svg(k === 'sqm' ? 'express' : k); };

  var headline = '<div class="v6-hero-top" data-mkey="v6-hero-top">' +
      '<div class="v6-hero-headline">' +
        '<div class="v6-hero-title"><span class="v6-dot ' + hl.dot + '"></span><span>' + escapeHtml(hl.title) + '</span></div>' +
        '<div class="v6-hero-sub">' + escapeHtml(hl.sub) + '</div>' +
      '</div>' +
      '<button type="button" class="v6-health-pill press" data-v6-act="toggle-health" aria-controls="v6-health-drawer" data-health-state="' + healthKey + '" aria-expanded="' + showHealth + '">' +
        '<span class="v6-dot ' + (allOk ? 'ok' : (hv.overall.state === 'bad' ? 'bad' : 'warn')) + '"></span>' +
        '<span>' + escapeHtml(allOk ? '系统正常' : hv.overall.text) + '</span>' +
      '</button>' +
    '</div>' +
    '<div class="v6-health-drawer" id="v6-health-drawer"' + (showHealth ? '' : ' hidden') + '>' + v6BulkheadHumanHtml() + '</div>';
  var connections = '<div class="v6-conn-pair" data-mkey="v6-conn-pair" role="group" aria-label="热点与本机连接">' +
      '<button type="button" class="v6-conn-pill press" data-v6-act="open-scalpel" data-scope="hotspot" data-mac="" data-ip="" data-name="">' +
        '<span class="v6-conn-pill-l"><span class="v6-dot ' + (hsActive && onlineCnt > 0 ? 'ok' : 'idle') + '"></span><span>热点连接</span></span>' +
        '<span class="v6-conn-pill-r"><span>' + hsConns + '</span>' + ico('right') + '</span>' +
      '</button>' +
      '<button type="button" class="v6-conn-pill press" data-v6-act="open-scalpel" data-scope="host" data-mac="" data-ip="" data-name="">' +
        '<span class="v6-conn-pill-l"><span class="v6-dot acc"></span><span>本机连接</span></span>' +
        '<span class="v6-conn-pill-r"><span>' + hostConns + '</span>' + ico('right') + '</span>' +
      '</button>' +
    '</div>';
  var shortcuts = '<div class="cc-bento-row" data-mkey="v6-bento-row" role="group" aria-label="核心护航快捷控制">' +
      '<button type="button" class="cc-tile sqm-tile press' + (!stale && V6.express.configKnown && V6.express.enabled ? ' on sqm-on' : '') + '" data-v6-tile="express">' +
        '<span class="cc-orb">' + bSvg('sqm') + '</span>' +
        '<span class="cc-txt"><b>游戏通话优先</b><small>' + escapeHtml(expSub) + '</small></span>' +
      '</button>' +
      '<button type="button" class="cc-tile qos-tile press' + (!stale && leashView.fresh && V6.leash.enabled ? ' on qos-on' : '') + '" data-v6-tile="leash">' +
        '<span class="cc-orb">' + bSvg('leash') + '</span>' +
        '<span class="cc-txt"><b>后台更新限幅</b><small>' + escapeHtml(leashSub) + '</small></span>' +
      '</button>' +
      '<button type="button" class="cc-tile th-tile press' + (!stale && V6.thermo.enabled ? (' on ' + thStateCls) : '') + '" data-v6-tile="thermo">' +
        '<span class="cc-orb">' + bSvg('thermo') + '</span>' +
        '<span class="cc-txt"><b>机身温控</b><small>' + escapeHtml(thSub) + '</small></span>' +
      '</button>' +
    '</div>';
  if (focus) {
    var limiter = hsActive && v6ActiveLimiterInfo();
    var warn = sensorUnreadable || V6.thermo.stage >= 1 || hl.dot === 'bad' ||
      V6.leash.dataplane_status === 'failed' || V6.leash.dataplane_status === 'partial';
    var caption = warn ? '请检查策略状态' : (limiter ? limiter.sourceLabel : thSub);
    return '<div class="focus-overview">' + headline + connections +
      v6FocusDisclosure('shortcuts', '护航详情', caption, '', '', v6RenderArbiterBarHtml() + shortcuts, warn ? 'warn' : '', warn) +
    '</div>';
  }
  return '<div class="glass hero v6-hero" id="v6-hero-card">' +
    headline + v6RenderArbiterBarHtml() + connections + shortcuts + '</div>';
}

function v6BuildMainSegLabel(tabKey) {
  var compact = typeof focusLayout === 'function' && focusLayout();
  var name = function (text) {
    if (!compact) return text;
    var head = text.slice(0, 2), tail = text.slice(2);
    var hidden = '<span class="focus-label-rest">';
    return tabKey === 'troubleshoot' ? hidden + head + '</span>' + tail : head + hidden + tail + '</span>';
  };
  if (tabKey === 'escort') return name('网速护航');
  if (tabKey === 'host') {
    if (V6.host.fwErr) return name('本机守护');
    var fwCnt = Math.max(0, num(V6.host.firewall.uid_rule_count, 0) + num(V6.host.firewall.blocked_domain_count, 0));
    return name('本机守护') + (fwCnt > 0 ? ('<span class="v6-seg-cnt">' + (fwCnt > 99 ? '99+' : fwCnt) + '</span>') : '');
  }
  if (tabKey === 'privacy') {
    var lgUnread = v6UnreadLeakHits();
    if (lgUnread > 0) return name('隐私安检') + '<span class="v6-seg-cnt unread">' + (lgUnread > 99 ? '99+' : lgUnread) + '</span>';
    return name('隐私安检');
  }
  var scCnt = Math.max(0, num(V6.scalpel.activeRulesCount, 0));
  return name('连接排障') + (scCnt > 0 ? ('<span class="v6-seg-cnt">' + scCnt + '</span>') : '');
}

function v6RenderMainSegHtml() {
  return seg('v6-tab', [
    ['escort', v6BuildMainSegLabel('escort')],
    ['host', v6BuildMainSegLabel('host')],
    ['privacy', v6BuildMainSegLabel('privacy')],
    ['troubleshoot', v6BuildMainSegLabel('troubleshoot')]
  ], V6.subtab, 'glass');
}

/* 就地更新分段器按钮文字角标且不破坏 <i class="thumb"> 弹簧变换状态 */
function v6RefreshNavBadges() {
  var nav = document.getElementById('v6-nav-mount');
  if (!nav || S.page !== 'vector') return;
  var segEl = nav.querySelector('[data-seg="v6-tab"]');
  if (!segEl) return;
  ['escort', 'host', 'privacy', 'troubleshoot'].forEach(function (k) {
    var btn = segEl.querySelector('button[data-v="' + k + '"]');
    if (!btn) return;
    var nextHtml = v6BuildMainSegLabel(k);
    if (btn.innerHTML !== nextHtml) btn.innerHTML = nextHtml;
    btn.classList.toggle('on', V6.subtab === k);
  });
  if (typeof placeSegs === 'function') placeSegs(nav);
}

/* ═════════════════════ Sub-Tab 1: 网速护航 (全站标准 .sgrp.scard.glass 卡片) ═════════════════════ */
function v6FriendlyDevLabel(d, fallbackMac) {
  if (!d) return fallbackMac || '未知设备';
  if (d.name && String(d.name).toLowerCase() !== String(d.mac || '').toLowerCase()) return d.name;
  var base = (d.ident && (d.ident.model || d.ident.brand || (d.ident.os ? d.ident.os + ' 设备' : ''))) || d.idShort || '匿名设备';
  var ipTail = d.ip && d.ip.indexOf('.') >= 0 ? (' (.' + d.ip.split('.').pop() + ')') : '';
  return base + ipTail;
}

function v6BuildExpressDeviceList() {
  var devs = v6DeviceRoster(), targets = v6ExpressTargets(V6.express) || [];
  var byMac = {};
  if (devs) devs.forEach(function (d) { if (d && d.mac) byMac[String(d.mac).toLowerCase()] = d; });

  var out = [];
  var seen = {};
  (V6.express.macsKnown ? V6.express.forced_macs : []).forEach(function (m) {
    var ml = String(m || '').toLowerCase();
    if (!ml || seen[ml]) return;
    seen[ml] = 1;
    var d = byMac[ml];
    out.push({
      mac: ml,
      name: v6FriendlyDevLabel(d, ml),
      online: devs ? !!(d && d.online && v6IsHotspotActive()) : null,
      forced: true,
      autoEscort: !!(d && d.online && targets.indexOf(ml) >= 0)
    });
  });

  if (devs && v6IsHotspotActive()) {
    var rest = devs.filter(function (d) {
      var ml = String((d && d.mac) || '').toLowerCase();
      return d && d.online && !d.blocked && ml && !seen[ml];
    });
    rest.sort(function (a, b) {
      var ea = targets.indexOf(String(a.mac).toLowerCase()) >= 0 ? 1 : 0;
      var eb = targets.indexOf(String(b.mac).toLowerCase()) >= 0 ? 1 : 0;
      return eb - ea;
    });
    rest.slice(0, 10).forEach(function (d) {
      var ml = String(d.mac).toLowerCase();
      seen[ml] = 1;
      out.push({
        mac: ml,
        name: v6FriendlyDevLabel(d, ml),
        online: true,
        forced: false,
        autoEscort: targets.indexOf(ml) >= 0
      });
    });
  }
  return out;
}

function v6RenderExpressCardHtml() {
  var ex = V6.express;
  var view = v6ExpressReading(ex), candDevs = v6BuildExpressDeviceList();
  var rosterKnown = !!v6DeviceRoster(), selectedCount = v6UniqueEscortCount(ex);
  var ceiling = ex.active ? ex.bg_ceil_pct : ex.configured_bg_ceil_pct;
  var devPillsHtml = candDevs.length ? candDevs.map(function (it) {
    var cls = it.forced ? ' on' : (it.autoEscort && ex.enabled ? ' is-auto' : '');
    var dotCls = it.autoEscort && view.verified && view.tone === 'ok' ? 'ok' : it.forced ? 'acc' : '';
    var suffix = it.forced ? (it.online === false ? ' · 离线常驻' : ' · 已设常驻') : (it.autoEscort && ex.enabled ? ' · 策略选中' : '');
    return '<button type="button" class="v6-dev-pill press' + cls + '" data-mkey="expdev-' + escapeHtml(it.mac) + '" data-v6-act="express-dev" data-mac="' + escapeHtml(it.mac) + '" title="点按切换该设备的常驻优先状态">' +
      '<span class="v6-dot ' + dotCls + '"></span><span>' + escapeHtml(it.name) + suffix + '</span>' +
    '</button>';
  }).join('') : rosterKnown ? '<div class="note" style="margin:0">当前暂无在线设备；设备连入热点后可点选固定为常驻优先</div>' : '';

  var qdiscHuman = escapeHtml(ex.qdisc || '未上报');
  var tierHuman = v6DataplaneTierZh(ex.tier, ex.tierProbe);
  var focus = typeof focusLayout === 'function' && focusLayout();
  var button = (ex.configKnown ? toggle(ex.enabled, 'data-v6-tog="express" aria-label="游戏与视频优先总开关"') :
        '<button class="v6-mini-btn press" data-v6-tile="express">重新读取</button>');
  var body = '<div class="v6-scard-body">' +
      '<div class="note ' + (view.tone === 'ok' ? '' : view.tone) + '" data-mkey="exp-receipt">' +
        escapeHtml(view.text + (view.detail ? ' · ' + view.detail : '')) + '</div>' +
      '<div class="lgd-sw-row' + (ex.enabled ? '' : ' v6-dimmed') + '">' +
        '<span>自动识别手游与音视频会议<small>无需手动配置，检测到实时互动流量时自动选择优先目标</small></span>' +
        (ex.configKnown ? toggle(ex.auto_detect, 'data-v6-tog="express-auto" aria-label="自动识别手游与音视频会议"' + (ex.enabled ? '' : ' disabled')) : '<small>未核验</small>') +
      '</div>' +
      '<div class="' + (ex.enabled ? '' : 'v6-dimmed') + '">' +
        '<div class="note" style="margin:0 0 6px">' + (!rosterKnown ? '设备列表待刷新，暂时无法确认在线状态' : !ex.macsKnown ? '名单未读到，点选设备先刷新配置' : ex.enabled ? '点按设备可固定常驻优先，再次点按解除' : '策略已关闭，新增常驻设备时将重新开启') + '</div>' +
        '<div class="v6-dev-pills">' + devPillsHtml + '</div>' +
      '</div>' +
      (focus ? '' : v6RenderLatencyCompareHtml()) +
      '<details class="v6-adv-fold" data-v6-fold="exp"' + (V6.advOpen.exp ? ' open' : '') + '>' +
        '<summary><span>底层队列与调度详情</span><span class="v6-adv-r"><span>' + escapeHtml(view.text) + (tierHuman ? ' · 探测能力 ' + escapeHtml(tierHuman) : '') + '</span><span class="v6-adv-chev">' + v6Svg('chev') + '</span></span></summary>' +
        '<div class="v6-adv-body">' +
          '<div class="v6-kpi-row">' +
            '<div class="v6-kpi"><span>策略选中</span><b>' + (selectedCount == null ? '—' : selectedCount) + '<small>台</small></b></div>' +
            '<div class="v6-kpi is-acc"><span>后台上限目标</span><b>' + (ceiling > 0 ? ceiling : '—') + '<small>%</small></b></div>' +
            '<div class="v6-kpi"><span>策略切换</span><b>' + (ex.transitions == null ? '—' : ex.transitions) + '<small>次</small></b></div>' +
          '</div>' +
          '<div class="note" style="margin:0">' + (tierHuman ? ('探测能力 · ' + escapeHtml(tierHuman) + ' · ') : '') + '队列目标 · ' + qdiscHuman + (ex.cooldown_remaining_sec > 0 ? (' · 对局结束平稳过渡剩余 ' + ex.cooldown_remaining_sec + ' 秒') : '') + '</div>' +
        '</div>' +
      '</details>' +
    '</div>';
  if (focus) {
    var summary = view.verified && view.tone === 'ok' && selectedCount != null
      ? '已选 ' + selectedCount + ' 台 · ' + (ex.auto_detect ? '自动识别已开' : '自动识别已关') : view.text;
    return v6FocusDisclosure('express', '游戏与视频优先', summary, gi('green', 'bolt'), button,
      '<div class="note">策略会调整设备优先级，实际延迟取决于网络和内核支持。</div>' + body,
      view.tone, view.tone === 'err' || ex.dataplane_status === 'partial');
  }
  return '<div class="sgrp scard glass open" id="v6-card-express">' +
    '<div class="sgrp-h scard-h scard-head">' +
      gi('green', 'bolt') +
      '<span class="tx"><b>游戏与视频优先</b><small>按策略选择优先设备，实际延迟取决于网络和内核支持</small></span>' +
      button +
    '</div>' +
    body + '</div>';
}

function v6LeashRows(ul, view) {
  var list = ul.sessions.filter(function (s) {
    return s.paused || (ul.enabled && ul.hotspotAtRead && v6IsHotspotActive());
  });
  if (!ul.sessionsKnown) return '<div class="note warn">更新会话暂不可读</div>';
  if (!list.length) return '<div class="lgd-summary-line"><span>' + (!ul.enabled ? '共享下载上限已关闭，其他策略仍单独执行' :
    !v6IsHotspotActive() ? '热点未开启，等待新会话' : '本次未观测到符合条件的更新会话') + '</span></div>';
  return '<div class="v6-flow-list">' + list.map(function (s, i) {
    var current = view.fresh && v6IsHotspotActive();
    var verified = view.applied > 0 && s.verified;
    var state = !view.fresh ? '待刷新' : !ul.pauseKnown ? '暂停状态未知' : s.paused ? '已设暂停' : !current ? '待刷新' :
      s.bypass_once ? '本次放行标记' : verified ? '共享上限已核验' : s.target ? '限幅待核验' :
      s.state === 'waiting_resume' ? '等待续传' : s.accounting !== 'available' ? '计量不完整' : s.state === 'grace_fullspeed' ?
        '额度内' + (s.rem_mb == null ? '' : ' · 余 ' + trim0(s.rem_mb.toFixed(1)) + ' MiB') : '状态未知';
    var amount = s.down_mb == null ? '累计未知' : s.accounting === 'partial' ?
      '累计至少 ' + trim0((Math.floor(s.down_mb * 10) / 10).toFixed(1)) + ' MiB' : '累计 ' + trim0(s.down_mb.toFixed(1)) + ' MiB';
    if (s.accounting !== 'available') amount += ' · 余量未知';
    var rate = current && s.cur_kbps != null ? '采样 ' + trim0((s.cur_kbps / 1000).toFixed(3)) + ' Mbps' : '速率待采样';
    var attrs = ' data-skey="' + escapeHtml(s.session_key) + '" data-mac="' + escapeHtml(s.mac) + '" data-host="' + escapeHtml(s.dst_host) + '"';
    var controls = '';
    if (!s.selectable) controls = '<span class="note">设备或会话未核实</span>';
    else if (view.fresh) {
      if (current && !s.bypass_once && !s.paused && ul.enabled) {
        controls += '<button type="button" class="v6-mini-btn ok press" data-v6-act="leash-release"' + attrs + '>本次放行</button>';
      }
      controls += '<button type="button" class="v6-mini-btn ' + (s.paused ? 'pri' : 'warn') +
        ' press" data-v6-act="leash-pause-toggle" data-paused="' + (s.paused ? '1' : '0') + '"' + attrs + '>' +
        (s.paused ? '解除暂停' : '暂停更新') + '</button>';
    }
    var key = s.selectable ? s.session_key : 'unknown-' + i;
    return '<div class="v6-flow-item" data-mkey="ul-' + escapeHtml(key) + '">' +
      '<div class="v6-flow-main"><div class="v6-flow-t"><span class="v6-mono-badge b-' +
        (verified ? 'ok' : s.paused ? 'bad' : s.target ? 'warn' : 'acc') + '">' + state + '</span><span>' +
        escapeHtml(s.devName) + ' · ' + escapeHtml(s.vendor_label || s.dst_host || '未知服务') + '</span></div>' +
        '<div class="v6-flow-s">' + amount + ' · ' + escapeHtml(s.dst_host || '未知地址') + ' · ' + rate + '</div>' +
        (s.coverage && ul.pauseKnown ? '<div class="note warn">仍受以下规则限制 · ' + escapeHtml(s.coverage) + '</div>' : '') + '</div>' +
      '<div style="display:inline-flex;gap:6px;flex-wrap:wrap">' + controls + '</div></div>';
  }).join('') + '</div>';
}
function v6RenderLeashCardHtml() {
  var ul = V6.leash, view = v6LeashReading(ul);
  var desc = '共享下载上限 ' + trim0((ul.leash_kbps / 1000).toFixed(3)) + ' Mbps · 每组前 ' + ul.grace_mb + ' MiB 免限';
  var retry = '<button type="button" class="v6-mini-btn press" data-v6-tile="leash">重新读取</button>';
  var focus = typeof focusLayout === 'function' && focusLayout();
  var button = (view.fresh ? toggle(ul.enabled, 'data-v6-tog="leash" aria-label="后台大下载自动限幅总开关"') : retry);
  var header = '<div class="sgrp scard glass open" id="v6-card-leash">' +
    '<div class="sgrp-h scard-h scard-head">' + gi('blue', 'leash') +
      '<span class="tx"><b>后台大下载自动限幅</b><small style="white-space:normal">' + (ul.configKnown ? desc : escapeHtml(view.text)) + '</small></span>' +
      button + '</div>';
  var message = '<div class="note' + (view.tone === 'ok' ? '' : ' warn') + '">' +
    escapeHtml(view.text + (view.detail ? ' · ' + view.detail : '')) + '</div>';
  if (!ul.configKnown && (!ul.hasConfig || ul.configError)) {
    if (ul.repairSHA && S.connected !== false) message += '<div class="btns"><button class="btn sec press" data-v6-act="leash-repair">重建限幅配置</button></div>';
    if (focus) return v6FocusDisclosure('leash', '后台大下载自动限幅', view.text, gi('blue', 'leash'), button, message, 'warn', true);
    return header + message + '</div>';
  }
  var sessHtml = message + v6LeashRows(ul, view);
  if (!view.fresh) sessHtml += '<div class="note">下方为上次读取的设置，需重新核对才能提交。</div>';
  var presets = [100, 200, 500, 1024];
  var presetChips = presets.map(function (mb) {
    var on = ul.grace_mb === mb;
    return '<button type="button" class="lgd-tchip' + (on ? ' on' : '') + '" data-v6-act="leash-preset-grace" data-mb="' + mb + '">' + (mb >= 1024 ? '1 GiB' : (mb + ' MiB')) + '</button>';
  }).join('');

  var body = '<div class="v6-scard-body">' +
      sessHtml +
      '<details class="v6-adv-fold" data-mkey="leash-form" data-v6-fold="leash"' + (V6.advOpen.leash ? ' open' : '') + '>' +
        '<summary><span>额度与共享下载上限</span><span class="v6-adv-r"><span>' + ul.grace_mb + ' MiB / ' + ul.leash_kbps + ' kbps</span><span class="v6-adv-chev">' + v6Svg('chev') + '</span></span></summary>' +
        '<div class="v6-adv-body">' +
          '<div class="v6-quick-chips"><span class="note" style="margin:0">常用额度：</span>' + presetChips + '</div>' +
          '<div class="v6-num-grid">' +
            '<label class="v6-num-field"><span>每组免限额</span><span class="v6-num-box"><input id="v6-ul-grace" type="number" min="10" max="10240" step="1" inputmode="numeric" value="' + ul.grace_mb + '"><span class="u">MiB</span></span></label>' +
            '<label class="v6-num-field"><span>共享下载上限</span><span class="v6-num-box"><input id="v6-ul-kbps" type="number" min="128" max="1000000" step="1" inputmode="numeric" value="' + ul.leash_kbps + '"><span class="u">kbps</span></span></label>' +
          '</div>' +
          '<div style="display:flex;justify-content:flex-end">' +
            '<button type="button" class="btn sm pri press" data-v6-act="leash-save">保存限幅设置</button>' +
          '</div>' +
        '</div>' +
      '</details>' +
    '</div>';
  if (focus) {
    var summary = ul.enabled && view.tone === 'ok' ? '共享 ' + trim0((ul.leash_kbps / 1000).toFixed(3)) + '\u00a0Mbps · 每组免限 ' + ul.grace_mb + '\u00a0MiB' : view.text;
    return v6FocusDisclosure('leash', '后台大下载自动限幅', summary, gi('blue', 'leash'), button,
      body, view.tone, ul.dataplane_status === 'failed' || ul.dataplane_status === 'partial');
  }
  return header + body + '</div>';
}

function v6RenderThermoCardHtml() {
  var th = V6.thermo;
  var sensorUnreadable = v6IsThermoSensorUnreadable(th);
  var effTemp = v6EffectiveTempC(th);
  var hasTemp = !sensorUnreadable && effTemp > 0;
  var batStr = th.capacity_pct > 0 ? (th.capacity_pct + '%') : '';
  var stBadgeCls = !th.enabled || sensorUnreadable || !hasTemp
    ? ''
    : (th.stage >= 2 ? 'b-bad' : (th.stage === 1 ? 'b-warn' : 'b-ok'));
  var stDotCls = !th.enabled || sensorUnreadable || !hasTemp
    ? 'idle'
    : (th.stage >= 2 ? 'bad' : (th.stage === 1 ? 'warn' : 'ok'));

  var tempBadges = '';
  if (!sensorUnreadable) {
    if (th.shell_temp_available && th.shell_temp_c > 0) {
      tempBadges += '<span class="v6-mono-badge b-acc">机身壳温 ' + th.shell_temp_c.toFixed(1) + '°C</span>';
      if (th.battery_temp_c > 0) {
        tempBadges += '<span class="v6-mono-badge">电池传感器 ' + th.battery_temp_c.toFixed(1) + '°C</span>';
      }
    } else if (hasTemp) {
      tempBadges += '<span class="v6-mono-badge">当前温度 ' + effTemp.toFixed(1) + '°C</span>';
    }
  }

  var extraNotes = '';
  if (sensorUnreadable) {
    var sensorHint = th.reason_zh || (th.reason_code ? ('诊断码：' + th.reason_code) : '内核温控节点未暴露或读数越界，已安全跳过温控降速保护');
    extraNotes += '<div class="note" style="margin:0;color:var(--text-3)">' + escapeHtml(sensorHint) + '</div>';
  } else {
    if (th.battery_spoof_suspected) {
      extraNotes += '<div class="note" style="margin:0;color:var(--text-2)">检测到电池温度读数偏低，已自动采用机身真实温度巡航</div>';
    }
    if (th.enabled && th.raw_stage === 2 && th.stage === 1 && th.stage2_exempt === true) {
      extraNotes += '<div class="note" style="margin:0;color:var(--badge-warn)">本次免于二阶温控，其他限速仍生效</div>';
    } else if (th.cool_hold_remaining_sec > 0) {
      extraNotes += '<div class="note" style="margin:0">温度正在回落，稳态观察剩余 ' + th.cool_hold_remaining_sec + ' 秒（防止临界温度反复跳变）</div>';
    }
  }

  if (th.apply_pending) {
    stBadgeCls = 'b-warn';
    stDotCls = 'warn';
    extraNotes += '<div class="note" style="margin:0;color:var(--badge-warn)">当前队列可能仍沿用上一次限速。</div>';
  } else if (th.suppressed && th.enabled && th.stage2_shaper_enabled) {
    extraNotes += '<div class="note" style="margin:0">规则撤销期间暂停温控限速，撤销满十分钟后按当时的温度重新判断。</div>';
  }
  var giColor = (!sensorUnreadable && th.stage >= 2) ? 'red' : 'orange';
  var button = toggle(th.enabled, 'data-v6-tog="thermo" aria-label="高温与低电量自动保护总开关"');
  var body = '<div class="v6-scard-body">' +
      '<div class="v6-thermo-flags">' +
        '<span class="v6-mono-badge ' + stBadgeCls + '"><span class="v6-dot ' + stDotCls + '"></span>' + escapeHtml(v6ThermoStageZh(th.stage)) + '</span>' +
        tempBadges +
        (batStr ? '<span class="v6-mono-badge">电量 ' + escapeHtml(batStr) + '</span>' : '') +
        (th.is_charging ? '<span class="v6-mono-badge">充电中</span>' : '') +
        (th.vector_express_active ? '<span class="v6-mono-badge b-ok">护航中</span>' : '') +
        (th.low_battery_cruise ? '<span class="v6-mono-badge b-warn">低电量省电中</span>' : '') +
      '</div>' +
      extraNotes +
      '<details class="v6-adv-fold" data-v6-fold="thermo"' + (V6.advOpen.thermo ? ' open' : '') + '>' +
        '<summary><span>修改温控触发阈值</span><span class="v6-adv-r"><span>' + th.stage1_temp_c + '°C 省电 / ' + th.stage2_temp_c + '°C 降温</span><span class="v6-adv-chev">' + v6Svg('chev') + '</span></span></summary>' +
        '<div class="v6-adv-body">' +
          '<div class="lgd-sw-row">' +
            '<span>严重过热时自动收紧后台下载网速<small>达到二级降温温度且未获温控豁免时启用</small></span>' +
            toggle(th.stage2_shaper_enabled, 'data-v6-tog="thermo-shaper" aria-label="严重过热自动收紧后台网速"') +
          '</div>' +
          '<div class="v6-num-grid">' +
            '<label class="v6-num-field"><span>一级省电温度（降低采样功耗）</span><span class="v6-num-box"><input id="v6-th-t1" type="number" min="30" max="70" step="1" inputmode="numeric" value="' + th.stage1_temp_c + '"><span class="u">°C</span></span></label>' +
            '<label class="v6-num-field"><span>二级降温温度（收紧后台大下载）</span><span class="v6-num-box"><input id="v6-th-t2" type="number" min="32" max="75" step="1" inputmode="numeric" value="' + th.stage2_temp_c + '"><span class="u">°C</span></span></label>' +
          '</div>' +
          '<div style="display:flex;justify-content:flex-end">' +
            '<button type="button" class="btn sm pri press" data-v6-act="thermo-save">保存温度阈值</button>' +
          '</div>' +
        '</div>' +
      '</details>' +
    '</div>';
  if (typeof focusLayout === 'function' && focusLayout()) {
    var reading = (hasTemp ? effTemp.toFixed(1) + '°C · ' : '') + v6ThermoStageZh(th.stage);
    var attention = th.apply_pending || sensorUnreadable || th.enabled && (th.stage >= 1 || th.low_battery_cruise);
    if (th.enabled && !sensorUnreadable && th.low_battery_cruise) reading += ' · 低电量省电中';
    return v6FocusDisclosure('thermo', '高温与低电量保护', reading, gi(giColor, 'thermo'), button,
      '<div class="note">热点发热时降低后台负载，温控豁免仅适用于二阶降温。</div>' + body,
      attention ? 'warn' : '', attention);
  }
  return '<div class="sgrp scard glass open" id="v6-card-thermo">' +
    '<div class="sgrp-h scard-h scard-head">' +
      gi(giColor, 'thermo') +
      '<span class="tx"><b>高温与低电量自动保护</b><small>热点发热时降低后台负载，温控豁免仅适用于二阶降温</small></span>' +
      button +
    '</div>' +
    body + '</div>';
}

/* ═════════════════════ Sub-Tab 2: 本机守护 (Host Guardian 全功能工作台 · 严守零唤醒租约纪律) ═════════════════════ */
var V6_APP_AV_GRADS = [
  'linear-gradient(145deg,#0a84ff,#0066cc)',
  'linear-gradient(145deg,#34c759,#1f9d55)',
  'linear-gradient(145deg,#ff9f0a,#e07a00)',
  'linear-gradient(145deg,#af52de,#8938b8)',
  'linear-gradient(145deg,#00c7be,#00968f)',
  'linear-gradient(145deg,#ff453a,#d72b2b)'
];

function v6AppAvatarHtml(name, pkg, uid) {
  var raw = String(name || pkg || 'A').trim();
  var ch = raw.charAt(0).toUpperCase();
  if (/^com\.|^org\.|^net\.|^io\./i.test(raw)) {
    var segs = raw.split('.');
    var tail = segs[segs.length - 1] || raw;
    ch = tail.charAt(0).toUpperCase();
  }
  var seed = Math.abs(Math.round(num(uid, 0)) || raw.charCodeAt(0) || 0);
  var bg = V6_APP_AV_GRADS[seed % V6_APP_AV_GRADS.length];
  return '<span class="v6-app-ic" style="background:' + bg + '" aria-hidden="true">' + escapeHtml(ch || 'A') + '</span>';
}

function v6NormFwMode(mode) {
  var m = String(mode || 'allow').toLowerCase().trim();
  if (m === 'block_http' || m === 'cleartext' || m === 'block_cleartext') return 'block_cleartext';
  if (m === 'block_mobile' || m === 'cellular' || m === 'block_cellular') return 'block_cellular';
  if (m === 'block_all' || m === 'deny' || m === 'all') return 'block_all';
  return 'allow';
}

function v6FwModeBadgeHtml(mode) {
  var m = v6NormFwMode(mode);
  if (m === 'block_cleartext') return '<span class="v6-mono-badge b-acc">仅禁明文</span>';
  if (m === 'block_cellular') return '<span class="v6-mono-badge b-warn">禁移动网</span>';
  if (m === 'block_all') return '<span class="v6-mono-badge b-bad">全局禁网</span>';
  return '';
}

function v6HostModeBadgeHtml(uid) {
  if (V6.host.fwErr || !V6.host.fwLoadedAt) return '';
  var mode = v6HostUidMode(uid);
  if (mode !== 'allow' && V6.host.firewall.sync_dirty) return '<span class="v6-mono-badge b-warn">规则待同步</span>';
  return v6FwModeBadgeHtml(mode);
}

function v6FwModeZh(mode) {
  var m = v6NormFwMode(mode);
  if (m === 'block_cleartext') return '仅禁明文HTTP';
  if (m === 'block_cellular') return '禁移动数据';
  if (m === 'block_all') return '全局禁网';
  return '正常放行';
}

function v6LookupHostUidRule(uid) {
  var u = Math.round(num(uid, -1));
  if (u < 0 || !V6.host || !V6.host.firewall || !V6.host.firewall.uid_map) return null;
  var r = V6.host.firewall.uid_map[String(u)];
  if (r) return r;
  var appId = u % 100000;
  if (appId >= 20000 && appId <= 29999) {
    return V6.host.firewall.uid_map[String(u - 10000)] || null;
  }
  return null;
}

function v6HostUidMode(uid) {
  var r = v6LookupHostUidRule(uid);
  return r ? v6NormFwMode(r.mode) : 'allow';
}

function v6HostUidBlockTargets(uid) {
  var r = v6LookupHostUidRule(uid);
  return (r && Array.isArray(r.block_targets)) ? r.block_targets : [];
}

function v6IsHostDomainBlocked(hostRaw) {
  if (!V6.host || !V6.host.firewall || !V6.host.firewall.blocked_set) return false;
  var s = String(hostRaw || '').trim().toLowerCase();
  if (!s || s === '-' || s === '—') return false;
  if (v6ExtractPureIp(s)) return false;
  if (s.indexOf(':') >= 0) s = s.split(':')[0];
  s = s.replace(/^\.+|\.+$/g, '');
  if (!s) return false;
  var bSet = V6.host.firewall.blocked_set;
  var cur = s;
  while (cur) {
    if (bSet[cur]) return true;
    var dot = cur.indexOf('.');
    if (dot < 0 || dot + 1 >= cur.length) break;
    cur = cur.slice(dot + 1);
  }
  return false;
}

function v6IsHostIpTargetBlocked(uid, ipOrHostRaw) {
  var u = Math.round(num(uid, 0));
  if (u <= 0) return false;
  var rawLow = String(ipOrHostRaw || '').trim().toLowerCase();
  if (!rawLow || rawLow === '-' || rawLow === '—') return false;
  var pureIp = v6ExtractPureIp(rawLow).toLowerCase();
  if (V6.lg && V6.lg.blocked_set) {
    if (V6.lg.blocked_set['uid:' + u + '|' + rawLow]) return true;
    if (pureIp && V6.lg.blocked_set['uid:' + u + '|' + pureIp]) return true;
  }
  var targets = v6HostUidBlockTargets(u);
  for (var i = 0; i < targets.length; i++) {
    var tLow = String(targets[i] || '').trim().toLowerCase();
    if (!tLow) continue;
    if (tLow === rawLow) return true;
    if (pureIp && (tLow === pureIp || v6ExtractPureIp(tLow).toLowerCase() === pureIp)) return true;
  }
  return false;
}

function v6IsCleartextHttpPortProto(port, proto) {
  var lp = String(proto || '').trim().toLowerCase();
  if (lp && lp !== 'tcp' && lp !== 'http') return false;
  var p = Math.round(num(port, 0));
  return p === 0 || p === 80 || p === 8080 || p === 8000 || p === 8008 || p === 8888;
}

function v6HostAppBlockingModeForEvent(uid, port, proto) {
  var u = Math.round(num(uid, 0));
  if (u <= 0 || v6IsHostAppProtected(u, '')) return '';
  var m = v6HostUidMode(u);
  if (m === 'block_all') return 'block_all';
  if (m === 'block_cleartext' && v6IsCleartextHttpPortProto(port, proto)) return 'block_cleartext';
  return '';
}

function v6ClassifyHostLeakBlockState(ev) {
  if (!ev || ev.origin !== 'host') {
    return { targetBlocked: !!(ev && ev.is_blocked), appMode: '', appOnlyBlocked: false };
  }
  var evUid = Math.round(num(ev.uid, 0));
  var primaryHost = String(ev.dst_host && ev.dst_host !== '—' ? ev.dst_host : ev.dst_ip).trim();
  var pureIp = v6ExtractPureIp(primaryHost);
  var targetBlocked = pureIp
    ? v6IsHostIpTargetBlocked(evUid, primaryHost)
    : (v6IsHostDomainBlocked(primaryHost) || (ev.dst_ip ? v6IsHostIpTargetBlocked(evUid, ev.dst_ip) : false));
  var appMode = v6HostAppBlockingModeForEvent(evUid, ev.dst_port, ev.proto);
  return {
    targetBlocked: targetBlocked,
    appMode: appMode,
    appOnlyBlocked: !targetBlocked && !!appMode
  };
}

function v6SyncHostLeakEventsBlocked() {
  if (!V6.lg || !Array.isArray(V6.lg.events)) return;
  V6.lg.events.forEach(function (ev) {
    if (!ev || ev.origin !== 'host') return;
    var st = v6ClassifyHostLeakBlockState(ev);
    ev.is_blocked = !!(st.targetBlocked || st.appMode);
  });
}

function v6IsHostAppProtected(uid, pkg) {
  var u = Math.round(num(uid, 0));
  var appId = u >= 0 ? (u % 100000) : -1;
  if (u >= 0 && (appId < 10000 || appId >= 90000)) return true;
  var p = v6CleanHostRealPkg(pkg).toLowerCase();
  if (!p) return false;
  var list = V6.host.firewall.protected_packages || [];
  for (var i = 0; i < list.length; i++) {
    if (String(list[i] || '').toLowerCase() === p) return true;
  }
  return false;
}

function v6IsSheetShowing() {
  if (V6.appSheet && V6.appSheet.open) return true;
  if (V6.host.appSheet && V6.host.appSheet.open) return true;
  if (typeof document !== 'undefined') {
    var sh = document.getElementById('sheet');
    if (sh && sh.classList && sh.classList.contains('show')) return true;
  }
  return false;
}

function v6FmtDurMs(ms) {
  var sec = Math.max(0, Math.round(num(ms, 0) / 1000));
  if (sec <= 0) return '0 秒';
  if (sec < 60) return sec + ' 秒';
  var m = Math.floor(sec / 60), s = sec % 60;
  if (m < 60) return m + ' 分' + (s > 0 && m < 10 ? (' ' + s + ' 秒') : '');
  var h = Math.floor(m / 60), rm = m % 60;
  return h + ' 小时' + (rm > 0 ? (' ' + rm + ' 分') : '');
}

/* 仅实时联网、后台耗流需要 2.5 秒采样。耗电与防火墙保留进入时的快照和手动刷新。 */
function v6SyncHostPollTimer(forceStop) {
  var host = V6.host;
  function shouldPoll() {
    return S.page === 'vector' && V6.subtab === 'host' &&
      (host.mode === 'live' || host.mode === 'traffic') && backgroundReadsAllowed();
  }
  if (forceStop || !shouldPoll()) {
    if (host.pollTimer) clearInterval(host.pollTimer);
    host.pollTimer = 0;
    return;
  }
  if (host.pollTimer) return;
  var timer = host.pollTimer = setInterval(function () {
    if (timer !== host.pollTimer) return;
    if (!shouldPoll()) return v6SyncHostPollTimer(true);
    if (!host.trafficLoading) v6LoadHostTraffic(false);
  }, 2500);
}

// 子页面读取相互独立。刷新、换筛选或写配置后，先发后到的响应不能覆盖新结果。
function v6HostRead(kind, force, params, request, apply) {
  var host = V6.host, key = kind + 'Read', loading = kind + 'Loading', err = kind + 'Err';
  var query = JSON.stringify(params), gen = api.writeGen;
  var current = host[key];
  if (!force && current && current.query === query && current.gen === gen) return current.promise;
  var slot = host[key] = { query: query, gen: gen };
  host[loading] = true;
  slot.promise = request().then(function (r) {
    if (host[key] !== slot) return null;
    if ((kind === 'fw' || kind === 'privacy') && (gen !== api.writeGen || api.writeInFlight)) {
      throw new Error('读取期间配置发生变化，请刷新');
    }
    if (kind === 'fw' && v6HostFirewallProblem(r)) throw HttpError('本机防火墙配置不可读', 503, r);
    if (!r || r.ok === false || r.error) throw new Error(r && (r.detail || r.error) || '读取失败');
    if (kind === 'privacy' && !host.selfSaving && Date.now() >= V6.mutUntil.selfCap) {
      if (typeof r.self_capture_enabled === 'boolean') host.privacy.self_capture_enabled = r.self_capture_enabled;
      if (r.self_capture_mode != null) host.privacy.self_capture_mode = String(r.self_capture_mode || '');
    }
    if (r.available === false) throw new Error(r.reason || r.reason_code || '当前系统未开放该统计');
    var rows = kind === 'privacy' ? r.findings : kind === 'fw' ? r.uid_rules : r.apps;
    if (!Array.isArray(rows) || rows.some(function (x) { return !x || typeof x !== 'object'; }) ||
        (kind === 'fw' && !Array.isArray(r.blocked_domains))) throw new Error('返回的数据不完整');
    if (kind === 'fw') {
      var uids = Object.create(null);
      var invalid = rows.some(function (x) {
        if (!Number.isInteger(x.uid) || x.uid <= 0 || uids[x.uid] ||
            !/^(allow|block_cleartext|block_cellular|block_all)$/.test(x.mode)) return true;
        uids[x.uid] = true;
        return x.block_targets != null && (!Array.isArray(x.block_targets) ||
          x.block_targets.some(function (target) { return typeof target !== 'string' || !target.trim(); }));
      });
      if (invalid || r.blocked_domains.some(function (d) {
        var domain = typeof d === 'string' ? d : d && (d.domain || d.host || d.value);
        return typeof domain !== 'string' || !domain.trim();
      })) throw new Error('本机规则的目标或模式无效，请核对配置');
    }
    apply(r);
    host[kind + 'LoadedAt'] = Date.now();
    host[err] = '';
    if (kind === 'fw') host.fwNeedsRecovery = false;
    return r;
  }).catch(function (e) {
    if (host[key] !== slot) return null;
    var problem = kind === 'fw' && v6HostFirewallProblem(e && e.body);
    if (problem) host.fwNeedsRecovery = true;
    host[err] = problem || (kind === 'fw' && e && (e.status === 401 || e.status === 403)
      ? '没有权限读取本机防火墙，请核对当前授权' : errText(e));
    return null;
  }).then(function (r) {
    if (host[key] !== slot) return null;
    host[key] = null;
    host[loading] = false;
    if (S.page === 'vector') {
      if (kind === 'fw') v6RefreshNavBadges();
      if (V6.subtab === 'host' || (kind === 'fw' && V6.subtab === 'privacy')) {
        if (v6IsSheetShowing()) host._deferTrafficPaint = true;
        else { host._deferTrafficPaint = false; v6RefreshActiveSubviewDom(); }
      }
    }
    if (kind === 'fw' && host.appSheet.open) v6PaintHostAppSheetFwButtons();
    return r;
  });
  return slot.promise;
}

function v6LoadHostTraffic(manual) {
  var q = {
    period: V6.host.period || 'today', net: V6.host.net || 'all', sort: V6.host.mode === 'traffic' ? 'bg_bytes' : 'rate',
    include_system: V6.host.includeSystem ? '1' : '0', limit: 100
  };
  return v6HostRead('traffic', manual, q, function () {
    return api.get(V6_API.localTraffic, q, { timeout: 8000 });
  }, function (r) {
    var t = V6.host.traffic;
    t.available = true;
    t.rate_source = r.rate_source || 'unavailable';
    t.rate_warming_up = r.rate_warming_up === true;
    t.rate_valid_for_ms = r.rate_valid_for_ms;
    t.history_limited = r.history_limited === true;
    t.history_source = r.history_source || '';
    t.history_reason_code = r.history_reason_code || '';
    t.bg_split_available = r.bg_split_available !== false;
    t.summary = r.summary || {};
    t.apps = r.apps;
  });
}

function v6LoadHostPower(forceRefresh) {
  var q = { sort: V6.host.powerSort || 'bg_mah', include_system: V6.host.includeSystem ? '1' : '0' };
  if (forceRefresh) q.refresh = '1';
  return v6HostRead('power', forceRefresh, q, function () {
    return api.get(V6_API.localPower, q, { timeout: 12000 });
  }, function (r) {
    var p = V6.host.power;
    p.available = true;
    p.cached = r.cached === true;
    p.refresh_throttled = r.refresh_throttled === true;
    p.bg_mah_available = r.bg_mah_available === true;
    p.bg_mah_reason = String(r.bg_mah_reason || '');
    p.screen_off_mah_available = r.screen_off_mah_available === true;
    p.device_summary = r.device_summary || {};
    p.apps = r.apps;
  });
}

function v6LoadHostPrivacy(forceAccept) {
  var q = { include_system: V6.host.includeSystem ? '1' : '0' };
  return v6HostRead('privacy', forceAccept, q, function () {
    return api.get(V6_API.localPrivacy, q, { timeout: 8000 });
  }, function (r) {
    V6.host.privacy.available = true;
    V6.host.privacy.summary = r.summary || {};
    V6.host.privacy.findings = r.findings;
  });
}

function v6ApplyHostFirewallData(r) {
  if (!r || typeof r !== 'object') return;
  V6.host.firewall.reselect_uids = Array.isArray(r.reselect_uids) ? r.reselect_uids.slice() : [];
  V6.host.firewall.sync_dirty = r.sync_dirty === true;
  V6.host.firewall.last_sync_error = r.sync_dirty ? String(r.last_sync_error || '').slice(0, 180) : '';
  V6.host.firewall.updated_at = num(r.updated_at, 0);
  if (Array.isArray(r.protected_packages) && r.protected_packages.length) {
    V6.host.firewall.protected_packages = r.protected_packages.map(String);
  }
  if (Array.isArray(r.uid_rules)) {
    if (V6.lg && V6.lg.blocked_set) {
      Object.keys(V6.lg.blocked_set).forEach(function (k) {
        if (k.indexOf('uid:') === 0) delete V6.lg.blocked_set[k];
      });
    }
    var uMap = {};
    V6.host.firewall.uid_rules = r.uid_rules.map(function (it) {
      var u = Math.round(num(it.uid, 0));
      var bTargets = Array.isArray(it.block_targets)
        ? it.block_targets.map(function (t) { return String(t || '').trim(); }).filter(Boolean)
        : [];
      var norm = {
        uid: u,
        sdk_sandbox_uid: Math.round(num(it.sdk_sandbox_uid, 0)),
        pkg: v6CleanHostRealPkg(it.pkg || it.package || ''),
        packages: Array.isArray(it.packages) ? it.packages.slice().sort() : [],
        app_name: String(it.app_name || it.display_name || ''),
        mode: v6NormFwMode(it.mode),
        block_targets: bTargets,
        updated_at: num(it.updated_at, 0)
      };
      if (u > 0 && bTargets.length > 0 && V6.lg && V6.lg.blocked_set) {
        bTargets.forEach(function (tgt) {
          var tLow = tgt.toLowerCase();
          V6.lg.blocked_set['uid:' + u + '|' + tLow] = 1;
          var pIp = v6ExtractPureIp(tgt);
          if (pIp) V6.lg.blocked_set['uid:' + u + '|' + pIp.toLowerCase()] = 1;
        });
      }
      if (norm.mode !== 'allow' || norm.block_targets.length > 0) uMap[String(u)] = norm;
      return norm;
    }).filter(function (x) { return x.mode !== 'allow' || (x.block_targets && x.block_targets.length > 0); });
    V6.host.firewall.uid_map = uMap;
    V6.host.firewall.uid_rule_count = V6.host.firewall.uid_rules.length;
  } else if (r.uid_rule_count != null) {
    V6.host.firewall.uid_rule_count = Math.max(0, Math.round(num(r.uid_rule_count, 0)));
  }
  if (Array.isArray(r.blocked_domains)) {
    var bSet = {};
    V6.host.firewall.blocked_domains = r.blocked_domains.map(function (d) {
      var dom = typeof d === 'string' ? d.trim().toLowerCase() : String((d && (d.domain || d.host || d.value)) || '').trim().toLowerCase();
      if (dom) bSet[dom] = 1;
      return dom;
    }).filter(Boolean);
    V6.host.firewall.blocked_set = bSet;
    V6.host.firewall.blocked_domain_count = V6.host.firewall.blocked_domains.length;
  } else if (r.blocked_domain_count != null) {
    V6.host.firewall.blocked_domain_count = Math.max(0, Math.round(num(r.blocked_domain_count, 0)));
  }
  v6SyncHostLeakEventsBlocked();
}

function v6LoadHostFirewall(forceAccept) {
  if (!forceAccept && Date.now() < V6.mutUntil.hostFw) return Promise.resolve(null);
  return v6HostRead('fw', forceAccept, null, function () {
    return api.get(V6_API.localFirewall, null, { timeout: 7000 });
  }, v6ApplyHostFirewallData);
}

function v6HostRefreshFeedback(results, names) {
  var failed = names.filter(function (_, i) { return !results[i]; });
  if (failed.length) return { text: failed.join('、') + '未刷新，请检查读取状态', tone: 'warn' };
  var cached = results.some(function (r) { return r.cached || r.refresh_throttled; });
  var pending = results.some(function (r) { return r.sync_dirty; });
  return { text: names.join('、') + '已读取' + (cached ? ' · 含缓存数据' : '') +
    (pending ? ' · 防火墙待同步' : ''), tone: pending ? 'warn' : 'ok' };
}

function v6EnsureHostModeLoaded(forceAll) {
  v6SyncHostPollTimer();
  // 后台到达的子页跳转只记住目标，回前台或重连时再读取总览。
  if (!forceAll && !backgroundReadsAllowed()) return;
  v6LoadHostTraffic(!!forceAll);
  v6LoadHostFirewall(!!forceAll);
  if (forceAll || V6.host.mode === 'power' || !V6.host.powerLoadedAt) {
    v6LoadHostPower(!!forceAll);
  }
  if (forceAll || V6.host.mode === 'firewall' || !V6.host.privacyLoadedAt) {
    v6LoadHostPrivacy(!!forceAll);
  }
}

/* ── UID 实时连接与四档防火墙抽屉 (Bottom Sheet) ── */
function v6PauseHostAppSheetTimer() {
  if (V6.host.appSheet.timer) {
    clearInterval(V6.host.appSheet.timer);
    V6.host.appSheet.timer = 0;
  }
}

function v6StartHostAppSheetTimer() {
  v6PauseHostAppSheetTimer();
  if (!V6.host.appSheet.open || !backgroundReadsAllowed()) return;
  V6.host.appSheet.timer = setInterval(function () {
    if (!V6.host.appSheet.open || !backgroundReadsAllowed()) {
      v6PauseHostAppSheetTimer();
      return;
    }
    if (!V6.host.appSheet.loading) v6FetchHostAppFlows();
  }, 2500);
}

function v6StopHostAppSheetTimer() {
  v6PauseHostAppSheetTimer();
  V6.host.appSheet.open = false;
  V6.host.appSheet.reqSeq = (V6.host.appSheet.reqSeq || 0) + 1;
  if (V6.host._deferTrafficPaint) {
    V6.host._deferTrafficPaint = false;
    var flushDeferred = function () {
      if (typeof S !== 'undefined' && S.page === 'vector' && (V6.subtab === 'host' || V6.subtab === 'privacy') && !v6IsSheetShowing()) {
        v6RefreshActiveSubviewDom();
      }
    };
    if (typeof sheetSettled === 'function') sheetSettled().then(flushDeferred);
    else setTimeout(flushDeferred, 260);
  }
}

function v6HostAppFlowsInnerHtml() {
  var st = V6.host.appSheet;
  if (st.loading && !st.flows.length) {
    return '<div class="note">正在读取该应用的内核实时连接…</div>';
  }
  if (st.err) {
    return '<div class="note err">' + escapeHtml(st.err) + '</div>';
  }
  if (!st.flows.length) {
    return '<div class="lgd-summary-line"><span>当前该应用没有活跃网络套接字连接</span></div>';
  }
  return (st.partial ? '<div class="note warn">仅读到部分连接</div>' : '') +
    '<div class="v6-tuple-list" style="max-height:300px">' + st.flows.map(function (f) {
    var rxB = f.rx_bps == null ? { v: '—', u: '' } : bps(f.rx_bps);
    var txB = f.tx_bps == null ? { v: '—', u: '' } : bps(f.tx_bps);
    var pCls = f.frozen ? 'b-bad' : (f.protoBadge === 'QUIC' ? 'b-pur' : (f.proto === 'udp' ? 'b-acc' : ''));
    var remMin = f.frozen ? Math.max(1, Math.ceil((f.frozen_until - Date.now() / 1000) / 60)) : 0;
    var riskBadge = f.cleartext_risk === 'http_cleartext'
      ? '<span class="v6-mono-badge b-bad">HTTP明文</span>'
      : (f.cleartext_risk === 'dns_direct' ? '<span class="v6-mono-badge b-warn">直连DNS</span>' : '');
    var titleMain = f.dst_host || v6FmtHostPort(f.dst_ip, f.dport);
    return '<div class="v6-tuple-row" data-mkey="huid-' + escapeHtml(f.id) + '">' +
      '<div class="v6-tuple-5">' +
        '<div class="v6-tuple-primary">' +
          '<span class="v6-mono-badge mono ' + pCls + '">' + escapeHtml(f.frozen ? ('封禁剩' + remMin + '分') : f.protoBadge) + '</span>' +
          riskBadge +
          '<span>' + escapeHtml(titleMain) + '</span>' +
        '</div>' +
        '<div class="ep">' + escapeHtml(v6FmtHostPort(f.src_ip, f.sport) + ' -> ' + v6FmtHostPort(f.dst_ip, f.dport)) + '</div>' +
      '</div>' +
      '<div class="v6-tuple-rate">↓ ' + rxB.v + ' ' + rxB.u + '<br>↑ ' + txB.v + ' ' + txB.u + '</div>' +
      (v6BuildScalpelCutPayload(f, 'cut_once') ?
      '<div class="v6-tuple-acts">' +
        '<button type="button" class="lgd-act-btn warn press" data-v6-act="host-sheet-cut" data-freeze="0" data-fid="' + escapeHtml(f.id) + '">' + v6Svg('cut') + '<span>秒断</span></button>' +
        '<button type="button" class="lgd-act-btn dan press" data-v6-act="host-sheet-cut" data-freeze="1" data-fid="' + escapeHtml(f.id) + '">' + v6Svg('freeze') + '<span>冻结15分</span></button>' +
      '</div>' : '<span class="v6-mono-badge">信息不完整 · 只读</span>') +
    '</div>';
  }).join('') + '</div>';
}

function v6FetchHostAppFlows() {
  var st = V6.host.appSheet;
  if (!st.open || st.uid < 0 || document.hidden) return Promise.resolve();
  var reqUid = st.uid;
  var reqSeq = (st.reqSeq || 0) + 1;
  st.reqSeq = reqSeq;
  st.loading = true;
  return api.get(V6_API.scalpelFlows, { scope: 'host', uid: reqUid, limit: 100 }, { timeout: 6000 }).then(function (r) {
    if (!st.open || reqUid !== V6.host.appSheet.uid || reqSeq !== st.reqSeq) return;
    v6ValidateFlowReply(r, 'host', true);
    st.partial = r.count_partial === true;
    var flows = v6NormScalpelFlowList(r.flows);
    // Android 的主应用和同一用户的配对 SDK 沙盒可能共用详情页。
    var appId = reqUid % 100000;
    var paired = appId >= 10000 && appId < 30000 ? (appId < 20000 ? reqUid + 10000 : reqUid - 10000) : null;
    if (flows.some(function (f) { return f.scope !== 'host' || (f.uid !== reqUid && f.uid !== paired); })) {
      throw new Error('连接归属与当前应用不符，请刷新');
    }
    st.loading = false;
    st.err = '';
    st.flows = flows;
    var box = document.getElementById('v6-host-sheet-flows');
    if (box) morph(box, v6HostAppFlowsInnerHtml());
    var cnt = document.getElementById('v6-host-sheet-cnt');
    if (cnt) cnt.textContent = st.flows.length + ' 条连接';
  }).catch(function (e) {
    if (!st.open || reqUid !== V6.host.appSheet.uid || reqSeq !== st.reqSeq) return;
    st.loading = false;
    st.err = errText(e);
    st.flows = [];
    var box = document.getElementById('v6-host-sheet-flows');
    if (box) {
      var errHtml = v6HostAppFlowsInnerHtml();
      if (box.firstElementChild && typeof morph === 'function') morph(box, errHtml);
      else box.innerHTML = errHtml;
    }
    var cnt = document.getElementById('v6-host-sheet-cnt');
    if (cnt) cnt.textContent = '读取失败';
  });
}

function v6HostFirewallPendingHtml() {
  var fw = V6.host.firewall;
  var stale = fw.reselect_uids || [];
  return (stale.length ? '<div class="note warn">应用归属已变化，旧规则已停用。请重新选择 UID ' +
    escapeHtml(stale.join('、')) + ' 对应的应用。</div>' : '') +
    (fw.sync_dirty ? '<div class="note warn">已保存的规则仍待防火墙同步' +
    (fw.last_sync_error ? ' · ' + escapeHtml(fw.last_sync_error) : '') + '</div>' : '');
}

function v6HostAppSheetIpTargetsInnerHtml(uid, pkg, appName, members) {
  var note = v6HostReadNote('fw');
  if (note) return note;
  var pending = v6HostFirewallPendingHtml();
  // 沙盒继承的 IP 规则只能从宿主入口调整。
  var rule = V6.host.firewall.uid_map[String(uid)];
  var targets = rule && rule.block_targets || [];
  if (!targets.length) return pending;
  var cleanPkg = v6CleanHostRealPkg(pkg);
  if (rule.packages && rule.packages.length) {
    if ((members || []).join(',') !== rule.packages.join(',') ||
        (cleanPkg && members.indexOf(cleanPkg) < 0) || (rule.pkg && members.indexOf(rule.pkg) < 0)) {
      return pending + '<div class="note warn">应用归属已变化，请重新选择。</div>';
    }
    // 同一共享 UID 的流量行与目标规则可能由不同成员代表。
    cleanPkg = rule.pkg || cleanPkg;
  }
  var disp = v6HostEventAppLabel(appName, cleanPkg, uid);
  return pending + '<div style="margin:12px 0 4px">' +
    '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px">' +
      '<b style="font-size:12.5px;color:var(--text-2)">该应用的目标 IP 规则（' + targets.length + ' 项）</b>' +
      (targets.length > 1 ? '<button type="button" class="v6-mini-btn ok press" data-v6-act="host-uid-ip-clear" data-uid="' + uid + '" data-pkg="' + escapeHtml(cleanPkg) + '" data-name="' + escapeHtml(disp) + '"' + v6HostMembersAttr(rule) + '>全部解封</button>' : '') +
    '</div>' +
    '<div class="v6-flow-list">' + targets.map(function (t) {
      return '<div class="v6-flow-item" data-mkey="hsip-' + uid + '-' + escapeHtml(t) + '">' +
        '<div class="v6-flow-main"><div class="v6-flow-t"><span class="v6-mono-badge b-bad">IP拦截</span><span class="mono">' + escapeHtml(t) + '</span></div></div>' +
        '<button type="button" class="v6-mini-btn ok press" data-v6-act="host-ip-unblock" data-uid="' + uid + '" data-ip="' + escapeHtml(t) + '" data-pkg="' + escapeHtml(cleanPkg) + '" data-name="' + escapeHtml(disp) + '"' + v6HostMembersAttr(rule) + '>解除封禁</button>' +
      '</div>';
    }).join('') + '</div>' +
  '</div>';
}

// 点击详情时固定当时看到的完整成员，防止后台刷新将用户的选择悄悄换成新应用。
function v6HostMembersAttr(app) {
  return Array.isArray(app.packages) && app.packages.length
    ? ' data-members="' + escapeHtml(app.packages.join(',')) + '"' : '';
}

function v6HostSharedBadge(app) {
  return Array.isArray(app.packages) && app.packages.length > 1
    ? '<span class="v6-mono-badge b-warn">共享 UID · ' + app.packages.length + ' 包合计</span>' : '';
}

function v6HostSharedNames(members) {
  return Array.isArray(members) && members.length > 1
    ? '<div class="note warn" style="overflow-wrap:anywhere">共享 UID 的用量为所有成员合计。更改规则会影响 ' +
      escapeHtml(members.join('、')) + '。</div>' : '';
}

function v6HostAppOwnerHtml(uid, members) {
  var html = v6HostSharedNames(members);
  var appId = uid % 100000;
  if (appId < 20000 || appId > 29999 || V6.host.fwErr || !V6.host.fwLoadedAt) return html;
  var map = V6.host.firewall.uid_map, parent = map[String(uid - 10000)];
  if (!parent) return html;
  var mode = parent.mode === 'allow' ? '单独的 IP 限制' : v6FwModeZh(parent.mode);
  return html + '<div class="note warn">' + (map[String(uid)] ? '移除沙盒规则后将继承' : '当前继承') +
    '宿主 UID ' + parent.uid + ' 的' + mode + ' ' +
    '<button type="button" class="v6-mini-btn press" data-v6-act="host-app-open" data-uid="' + parent.uid +
    '" data-pkg="' + escapeHtml(parent.pkg) + '" data-name="' + escapeHtml(parent.app_name) + '"' +
    v6HostMembersAttr(parent) + '>查看宿主规则</button></div>';
}

function v6PaintHostAppSheetFwButtons() {
  var st = V6.host.appSheet;
  if (!st.open) return;
  var curMode = V6.host.fwErr || !V6.host.fwLoadedAt ? '' : v6HostUidMode(st.uid);
  $$('#v6-host-fw-picker [data-fw-mode]').forEach(function (b) {
    var m = b.getAttribute('data-fw-mode');
    b.classList.toggle('on', m === curMode);
    if (!b.classList.contains('busy')) b.disabled = !curMode || (m !== 'allow' && (v6IsHostAppProtected(st.uid, st.pkg) ||
      (st.packages || []).some(function (p) { return v6IsHostAppProtected(st.uid, p); })));
  });
  var owner = document.getElementById('v6-host-sheet-owner');
  if (owner) morph(owner, v6HostAppOwnerHtml(st.uid, st.packages || []));
  var ipBox = document.getElementById('v6-host-sheet-ips');
  if (ipBox) {
    morph(ipBox, v6HostAppSheetIpTargetsInnerHtml(st.uid, st.pkg, st.appName, st.packages));
  }
}

function v6OpenHostAppSheet(uid, pkg, appName, isSystem, memberList) {
  uid = Math.round(num(uid, -1));
  if (uid < 0 || typeof sheet !== 'function') return;
  pkg = v6CleanHostRealPkg(pkg);
  appName = v6HostEventAppLabel(appName, pkg, uid);
  v6PauseHostAppSheetTimer();

  var curMode = V6.host.fwErr || !V6.host.fwLoadedAt ? '' : v6HostUidMode(uid);
  var members = memberList ? memberList.split(',').sort() : [];
  if (!members.length) {
    var known = v6LookupHostUidRule(uid);
    if (known && known.packages && known.packages.indexOf(pkg) >= 0) members = known.packages.slice();
    else if (pkg) members = [pkg];
  }
  var isProt = v6IsHostAppProtected(uid, pkg) || members.some(function (name) { return v6IsHostAppProtected(uid, name); });
  var disAttr = isProt || !curMode ? ' disabled' : '';

  var html = '<h3>' + escapeHtml(appName) + '</h3>' +
    '<div class="sub mono">' + escapeHtml((pkg ? pkg + ' · ' : '') + 'UID ' + uid + (isSystem ? ' · 系统组件' : '')) + '</div>' +
    '<div style="margin:10px 0 6px;font-size:12.5px;font-weight:700;color:var(--text-2)">本机应用联网规则（按 UID）</div>' +
    '<div id="v6-host-sheet-owner">' + v6HostAppOwnerHtml(uid, members) + '</div>' +
    (isProt ? '<div class="note warn" style="margin:0 0 8px">该组件属于 Android 核心系统、隔离沙盒或 Root / WebView 保护白名单，已锁定防断网自锁，仅支持查看连接</div>' : '') +
    '<div class="v6-fw-grid' + (isProt ? ' v6-dimmed' : '') + '" id="v6-host-fw-picker">' +
      '<button type="button" class="v6-fw-btn m-allow press' + (curMode === 'allow' ? ' on' : '') + '" data-v6-act="host-fw-set" data-fw-mode="allow" data-uid="' + uid + '" data-pkg="' + escapeHtml(pkg) + '" data-name="' + escapeHtml(appName) + '"' + (curMode ? '' : ' disabled') + '><b><span>正常放行</span></b><small>保留单独设置的 IP 规则</small></button>' +
      '<button type="button" class="v6-fw-btn m-http press' + (curMode === 'block_cleartext' ? ' on' : '') + '" data-v6-act="host-fw-set" data-fw-mode="block_cleartext" data-uid="' + uid + '" data-pkg="' + escapeHtml(pkg) + '" data-name="' + escapeHtml(appName) + '"' + disAttr + '><b><span>仅禁明文HTTP</span></b><small>阻断80端口防裸奔，HTTPS正常</small></button>' +
      '<button type="button" class="v6-fw-btn m-mob press' + (curMode === 'block_cellular' ? ' on' : '') + '" data-v6-act="host-fw-set" data-fw-mode="block_cellular" data-uid="' + uid + '" data-pkg="' + escapeHtml(pkg) + '" data-name="' + escapeHtml(appName) + '"' + disAttr + '><b><span>禁移动数据</span></b><small>仅允许Wi-Fi联网，省流量</small></button>' +
      '<button type="button" class="v6-fw-btn m-all press' + (curMode === 'block_all' ? ' on' : '') + '" data-v6-act="host-fw-set" data-fw-mode="block_all" data-uid="' + uid + '" data-pkg="' + escapeHtml(pkg) + '" data-name="' + escapeHtml(appName) + '"' + disAttr + '><b><span>全局禁网</span></b><small>阻断前后台一切联网</small></button>' +
    '</div>' +
    '<div id="v6-host-sheet-ips">' + v6HostAppSheetIpTargetsInnerHtml(uid, pkg, appName, members) + '</div>' +
    '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin:14px 0 8px">' +
      '<b style="font-size:13px;color:var(--text-1)">当前活跃连接</b>' +
      '<span class="v6-mono-badge" id="v6-host-sheet-cnt">读取中…</span>' +
    '</div>' +
    '<div id="v6-host-sheet-flows"><div class="note">正在读取该应用的内核实时连接…</div></div>' +
    '<button type="button" class="btn sec wide press" data-close style="margin-top:12px">关闭</button>';

  /* 必须先调用 sheet() 让前一次已打开弹窗的 prevClose 执行完毕，再置 open=true 并拉取连接 */
  sheet(html, { tall: true, kind: 'v6-host-app', onClose: v6StopHostAppSheetTimer });
  V6.host.appSheet.open = true;
  V6.host.appSheet.uid = uid;
  V6.host.appSheet.pkg = pkg;
  V6.host.appSheet.packages = members;
  V6.host.appSheet.appName = appName;
  V6.host.appSheet.isSystem = !!isSystem;
  V6.host.appSheet.flows = [];
  V6.host.appSheet.loading = true;
  V6.host.appSheet.err = '';
  if ((!V6.host.fwLoadedAt || V6.host.fwErr) && !V6.host.fwLoading) v6LoadHostFirewall(false);
  v6FetchHostAppFlows();
  v6StartHostAppSheetTimer();
}

/* ── 本机防火墙与自抓包写操作封装 ── */
// 本机规则先读当前配置，再提交最小改动并重新核对。失败时保留上次快照，避免把乐观值当成系统状态。
function v6CommitHostFirewall(triggerEl, prepare, onError) {
  var host = V6.host;
  if (host.fwSaving) { toast('上一条本机规则仍在处理，请稍候', 'warn'); return Promise.resolve(false); }
  host.fwSaving = true;
  var op;
  var done = function () {
    host.fwSaving = false;
    V6.mutUntil.hostFw = 0;
    if (host.appSheet && host.appSheet.open) v6PaintHostAppSheetFwButtons();
    if (op && op.leak) v6LoadLeakGuard(true);
    if (op && host.mode === 'firewall') v6LoadHostPrivacy();
  };
  var run = v6LoadHostFirewall(true).then(function (r) {
    if (!r || host.fwErr) throw new Error(host.fwErr || '无法核对当前本机规则，请刷新后重试');
    op = prepare(host.firewall);
    if (!op) return false;
    V6.mutUntil.hostFw = Date.now() + 15000;
    return op.send().then(function (result) {
      if (!result || result.ok !== true || result.error) throw new Error(result && result.error || '规则提交未确认');
      return v6LoadHostFirewall(true).then(function (actual) {
        if (!actual || !op.matches(host.firewall)) {
          toast('已提交请求，规则读回未确认，请刷新核对', 'warn');
          return false;
        }
        if (actual.sync_dirty || (result.status && !/^(ok|applied|verified)$/.test(result.status))) {
          toast('规则已保存，防火墙同步尚未确认', 'warn');
          return false;
        }
        if (op.applied) op.applied();
        if (op.undo && typeof undoToast === 'function') undoToast(op.message, op.undo);
        else toast(op.message);
        return true;
      });
    });
  }).catch(function (e) {
    // 超时或脚本失败时，落盘状态可能已改变。重新查询，绝不假设自动回滚。
    return (op ? v6LoadHostFirewall(true) : Promise.resolve()).then(function (current) {
      var body = e && e.body || {}, steps = body.steps || {};
      if (op && body.status === 'partial' && steps.config === 'applied' && steps.firewall === 'failed') {
        toast(current && op.matches(host.firewall) ? '规则已保存，防火墙同步失败，请刷新核对' :
          '防火墙同步失败，当前配置未确认，请重新读取', 'warn');
        return false;
      }
      if (op && body.error === 'conflict' && /重新选择/.test(body.detail || '')) throw new Error(body.detail);
      if (steps.config === 'failed') throw new Error('本机规则未保存 · ' + (host.fwErr || errText(e)));
      throw e;
    });
  });
  return busyWhile(triggerEl, run).then(function (ok) { done(); return ok; }, function (e) {
    done();
    if (onError && onError(e)) return false;
    toast(errText(e), 'err');
    return false;
  });
}

function v6SetHostUidFirewall(uid, rawMode, pkg, appName, triggerEl, fromUndo, expectedMode, expectedMembers) {
  uid = Number(uid);
  if (!Number.isInteger(uid) || uid < 0 || !/^(allow|block_cleartext|block_cellular|block_all)$/.test(rawMode)) {
    toast('应用或联网模式无效', 'err'); return Promise.resolve(false);
  }
  pkg = v6CleanHostRealPkg(pkg);
  if (rawMode !== 'allow' && v6IsHostAppProtected(uid, pkg)) {
    toast('该系统或管理组件受保护', 'warn'); return Promise.resolve(false);
  }
  var shown = expectedMode || (V6.host.fwLoadedAt && !V6.host.fwErr ? v6HostUidMode(uid) : '');
  var fromList = triggerEl && triggerEl.getAttribute('data-members');
  var st = V6.host.appSheet;
  var members = expectedMembers || (fromList ? fromList.split(',') :
    (st && st.open && st.uid === uid && st.packages || (pkg ? [pkg] : [])));
  members = members.slice().sort();
  return v6CommitHostFirewall(triggerEl, function (fw) {
    if ((fw.reselect_uids || []).indexOf(uid) >= 0 && shown !== v6HostUidMode(uid)) throw new Error('应用归属已变化，请重新选择');
    if (!shown || shown !== v6HostUidMode(uid)) throw new Error('应用联网规则已变化，请核对后再操作');
    if (rawMode !== 'allow' && v6IsHostAppProtected(uid, pkg)) throw new Error('该系统或管理组件受保护');
    var previous = fw.uid_map[String(uid)];
    if (previous && previous.pkg && pkg && previous.pkg !== pkg && members.indexOf(previous.pkg) < 0) {
      throw new Error('应用归属已变化，请重新选择');
    }
    var prevMode = previous ? previous.mode : 'allow';
    var targets = previous && previous.block_targets || [];
    var params = { uid: String(uid), mode: rawMode, pkg: pkg, app_name: appName || '' };
    if (members.length) params.packages = JSON.stringify(members);
    var appId = uid % 100000;
    var parent = rawMode === 'allow' && !targets.length && appId >= 20000 && appId <= 29999
      ? fw.uid_map[String(uid - 10000)] : null;
    var effective = parent ? parent.mode : rawMode;
    var inherited = parent && ('仍继承宿主 UID ' + parent.uid + ' 的' +
      (parent.mode === 'allow' ? '单独的 IP 限制' : v6FwModeZh(parent.mode)) + '，请从宿主规则调整');
    return {
      // 即使切回放行，也由后端保留其他入口写入的单 IP 限制。
      send: function () { return api.action('self_firewall_set', params); },
      matches: function (current) {
        var rule = current.uid_map[String(uid)];
        var active = v6LookupHostUidRule(uid);
        return (rule ? rule.mode : 'allow') === rawMode && v6HostUidMode(uid) === effective &&
          (!parent || (active && active.uid === parent.uid)) &&
          (!rule || !rule.packages || !rule.packages.length || !members.length ||
            rule.packages.join(',') === members.join(',')) &&
          targets.every(function (target) { return rule && rule.block_targets.indexOf(target) !== -1; });
      },
      message: inherited || '已保存「' + (appName || pkg || 'UID ' + uid) + '」' + v6FwModeZh(rawMode) +
        (targets.length && rawMode === 'allow' ? ' · 保留单独的 IP 限制' : ''),
      undo: !fromUndo && prevMode !== rawMode ? function () {
        return v6SetHostUidFirewall(uid, prevMode, pkg, appName, null, true, effective, members);
      } : null
    };
  });
}

function v6UnblockHostUidIp(uid, targetRaw, pkg, appName, triggerEl, fromUndo) {
  uid = Number(uid);
  var target = String(targetRaw || '').trim();
  if (!Number.isInteger(uid) || uid <= 0 || !target) return Promise.resolve(false);
  var cleanPkg = v6CleanHostRealPkg(pkg);
  var dispApp = v6HostEventAppLabel(appName, cleanPkg, uid);
  var isIp = v6ValidIp(target);
  var shown = triggerEl && triggerEl.getAttribute('data-members');
  var selectedPackages = shown ? shown.split(',') : (V6.host.firewall.uid_map[String(uid)] || {}).packages;
  var sameOwner = function (rule) {
    return (rule.packages || []).join(',') === (selectedPackages || []).join(',') &&
      (!rule.pkg || !cleanPkg || rule.pkg === cleanPkg);
  };
  var changeIp = function (block) {
    return api.post(V6_API.lgBlockDomain, {
      action: block ? 'block' : 'unblock', target_scope: 'host', uid: uid, dst_host: target, mac: '',
      pkg: cleanPkg, packages: selectedPackages, app_name: appName || '', force: false
    });
  };
  return v6CommitHostFirewall(triggerEl, function (fw) {
    var rule = fw.uid_map[String(uid)];
    if (!rule || rule.block_targets.indexOf(target) < 0 || !sameOwner(rule)) {
      throw new Error('当前应用的 IP 规则已变化，请重新选择');
    }
    var kept = rule.block_targets.filter(function (x) { return x !== target; });
    return {
      send: function () {
        return isIp ? changeIp(false) : api.action('self_firewall_set', {
          uid: String(uid), mode: rule.mode, pkg: cleanPkg, app_name: appName || '', block_targets: JSON.stringify(kept),
          packages: rule.packages && rule.packages.length ? JSON.stringify(rule.packages) : undefined
        });
      },
      matches: function (current) {
        var next = current.uid_map[String(uid)];
        var targets = next && next.block_targets || [];
        return (!next || sameOwner(next)) && (next ? next.mode : 'allow') === rule.mode && targets.indexOf(target) < 0 &&
          kept.every(function (t) { return targets.indexOf(t) >= 0; });
      },
      message: '已移除「' + dispApp + '」的 IP 规则 · ' + target,
      leak: true,
      undo: !fromUndo && isIp ? function () {
        return v6CommitHostFirewall(null, function (current) {
          var prev = current.uid_map[String(uid)];
          if (prev && !sameOwner(prev)) throw new Error('应用归属已变化，请重新选择');
          return {
            send: function () { return changeIp(true); },
            matches: function (active) {
              var next = active.uid_map[String(uid)];
              return next && sameOwner(next) && next.block_targets.indexOf(target) >= 0;
            },
            message: '已恢复「' + dispApp + '」的 IP 规则 · ' + target,
            leak: true
          };
        });
      } : null
    };
  });
}

function v6ClearHostUidIps(uid, pkg, appName, triggerEl) {
  uid = Number(uid);
  if (!Number.isInteger(uid) || uid <= 0) return Promise.resolve(false);
  var cleanPkg = v6CleanHostRealPkg(pkg);
  var currentRule = V6.host.firewall.uid_map[String(uid)] || {};
  var previous = currentRule.block_targets || [];
  var members = (triggerEl && triggerEl.getAttribute('data-members')) || (currentRule.packages || []).join(',');
  return v6CommitHostFirewall(triggerEl, function (fw) {
    var rule = fw.uid_map[String(uid)];
    if (!rule || (rule.packages || []).join(',') !== members || !previous.length || rule.block_targets.length !== previous.length ||
        previous.some(function (t) { return rule.block_targets.indexOf(t) < 0; }) ||
        (rule.pkg && cleanPkg && rule.pkg !== cleanPkg)) throw new Error('该应用的 IP 规则已变化，请重新核对');
    return {
      send: function () {
        return api.action('self_firewall_set', { uid: String(uid), mode: rule.mode, pkg: cleanPkg,
          app_name: appName || '', block_targets: '[]',
          packages: rule.packages && rule.packages.length ? JSON.stringify(rule.packages) : undefined });
      },
      matches: function (current) {
        var next = current.uid_map[String(uid)];
        return (!next || (next.packages || []).join(',') === members) &&
          (next ? next.mode : 'allow') === rule.mode && (!next || !next.block_targets.length);
      },
      message: '已清除「' + v6HostEventAppLabel(appName, cleanPkg, uid) + '」的 ' + previous.length + ' 项 IP 规则',
      leak: true
    };
  });
}

function v6BlockHostDomain(domainRaw, triggerEl, opts) {
  opts = opts || {};
  var dom = String(domainRaw || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/\.$/, '');
  if (!dom || dom.indexOf('.') < 0) {
    toast('请输入有效的目标域名', 'warn');
    return Promise.resolve(false);
  }
  var params = { domain: dom };
  if (opts.force) params.force = 'true';
  return v6CommitHostFirewall(triggerEl, function (fw) {
    if (fw.blocked_set[dom]) { toast('该域名已有规则'); return null; }
    return {
      send: function () { return api.action('self_dns_block', params); },
      matches: function (current) { return !!current.blocked_set[dom]; },
      message: '已保存本机域名规则 · ' + dom,
      applied: function () {
        var inp = document.getElementById('v6-host-dom-inp');
        if (inp && inp.value === domainRaw) inp.value = '';
      },
      undo: opts.fromUndo ? null : function () { return v6UnblockHostDomain(dom, null, true); }
    };
  }, function (e) {
    var msg = errText(e);
    if (/hard_block|核心公共|禁止封禁/i.test(msg)) {
      toast('该域名属于系统联网检测核心域，禁止拦截以免断网', 'warn');
      return true;
    }
    if (opts.force || !/guard_warn_confirm|共享|公共/i.test(msg)) return false;
    confirmSheet('确认拦截共享域名？', '<b class="mono">' + escapeHtml(dom) +
      '</b> 可能被多款应用共用，拦截后可能影响其他应用联网。', '确认拦截').then(function (ok) {
        if (ok) v6BlockHostDomain(dom, triggerEl, { force: true, fromUndo: opts.fromUndo });
      });
    return true;
  });
}

function v6UnblockHostDomain(domainRaw, triggerEl, fromUndo) {
  var dom = String(domainRaw || '').trim().toLowerCase();
  if (!dom) return Promise.resolve(false);
  return v6CommitHostFirewall(triggerEl, function (fw) {
    if (!fw.blocked_set[dom]) throw new Error('域名规则已变化，请刷新后核对');
    return {
      send: function () { return api.action('self_dns_unblock', { domain: dom }); },
      matches: function (current) { return !current.blocked_set[dom]; },
      message: '已移除本机域名规则 · ' + dom,
      undo: fromUndo ? null : function () { return v6BlockHostDomain(dom, null, { fromUndo: true }); }
    };
  });
}

function v6ClearHostFirewall(btn) {
  var fw = V6.host.firewall;
  var tot = fw.uid_rules.length + fw.blocked_domains.length;
  if (!tot || V6.host.fwErr || !V6.host.fwLoadedAt) { toast('请先刷新并核对本机规则', 'warn'); return; }
  var before = JSON.stringify([fw.uid_rules, fw.blocked_domains]);
  return confirmSheet('清空全部本机管控规则？', '将删除 ' + tot + ' 条本机应用和域名规则，保留热点设备规则。', '清空规则').then(function (ok) {
    if (!ok) return false;
    return v6CommitHostFirewall(btn, function (current) {
      if (JSON.stringify([current.uid_rules, current.blocked_domains]) !== before) {
        throw new Error('规则列表已变化，未清空，请重新核对');
      }
      return {
        send: function () { return api.action('self_firewall_clear', {}); },
        matches: function (next) { return !next.uid_rules.length && !next.blocked_domains.length; },
        message: '已清空本机应用与域名规则',
        leak: true
      };
    });
  });
}

function v6SelfCaptureSelected(pv) {
  return pv.self_capture_mode === 'smart_screen' || pv.self_capture_mode === 'lease_15m' ||
    (!pv.self_capture_mode && pv.self_capture_enabled === true);
}

function v6ToggleSelfCapture(nextOn, togEl) {
  var pv = V6.host.privacy;
  if (V6.host.selfSaving) {
    if (togEl) togEl.setAttribute('aria-checked', String(v6SelfCaptureSelected(pv)));
    return Promise.resolve();
  }
  V6.host.selfSaving = true;
  V6.mutUntil.selfCap = Date.now() + 9000;
  // 服务端保留既有的快训租约，亮屏策略在熄屏时仍保持选中。
  var p = api.post(V6_API.selfToggle, { enabled: !!nextOn }, { timeout: 7000 }).then(function (r) {
    var feedback = studioWriteFeedback(r, !!nextOn);
    pv.self_capture_mode = feedback.mode || (nextOn ? 'smart_screen' : 'off');
    if (typeof r.self_capture_enabled === 'boolean') pv.self_capture_enabled = r.self_capture_enabled;
    toast(feedback.text, feedback.tone);
  }).catch(function (e) { toast(errText(e), 'err'); }).then(function () {
    V6.host.selfSaving = false;
    V6.mutUntil.selfCap = 0;
    if (togEl) togEl.setAttribute('aria-checked', String(v6SelfCaptureSelected(pv)));
    return v6LoadHostPrivacy(true);
  });
  return busyWhile(togEl, p);
}

/* ── 本机守护 4 子模式渲染器 ── */
function v6FilterHostApps(list) {
  var q = String(V6.host.q || '').trim().toLowerCase();
  if (!q) return list;
  return list.filter(function (a) {
    if (!a) return false;
    var doms = Array.isArray(a.top_domains) ? a.top_domains.join(' ') : '';
    var wls = (a.top_wakelocks || []).map(function (w) { return (w && (w.tag || w.name || (typeof w === 'string' ? w : ''))) || ''; }).join(' ');
    var als = (a.top_wakeup_alarms || []).map(function (al) { return (al && (al.tag || al.name || (typeof al === 'string' ? al : ''))) || ''; }).join(' ');
    var hay = ((a.app_name || '') + ' ' + (a.package || '') + ' ' + (a.packages || []).join(' ') + ' ' + a.uid + ' ' + doms + ' ' + wls + ' ' + als).toLowerCase();
    return hay.indexOf(q) >= 0;
  });
}

function v6HostReadNote(kind) {
  var err = V6.host[kind + 'Err'], loaded = V6.host[kind + 'LoadedAt'];
  if (err) return '<div class="note err">' + escapeHtml(err) +
    (loaded ? ' · 上次记录已保留，请刷新后再操作' : ' · 暂时无法读取，请重试') +
    (kind === 'fw' ? ' <button type="button" class="v6-mini-btn press" data-v6-act="host-fw-refresh">重读规则</button>' : '') + '</div>';
  return loaded ? '' : '<div class="note">等待读取…</div>';
}

function v6HostHistoryNote(tf) {
  if (tf.history_reason_code === 'netstats_too_large') return '系统统计超过 32 MiB，未能完整读取。';
  if (tf.history_reason_code === 'netstats_boot_boundary_unknown') return '无法核验设备开机时间，已跳过系统历史。';
  if (tf.history_reason_code === 'netstats_rotation_uncertain') return '系统正在归档，暂时无法合并历史流量。';
  if (!tf.history_limited) return '';
  if (tf.history_source === 'netstats_boot_limited') return '系统仅提供开机以来的记录，所选时段可能不完整。';
  if (tf.history_source === 'ebpf_unarchived_only') return '系统历史不可用，仅显示尚未归档的流量。';
  return '系统记录未覆盖整个时段，累计流量可能不完整。';
}

function v6HostFrameExpired(tf) {
  var age = Date.now() - V6.host.trafficLoadedAt;
  return tf.rate_source === 'ebpf_uid_map' && Number.isFinite(tf.rate_valid_for_ms) && (age < 0 || age >= tf.rate_valid_for_ms);
}

function v6HostRateNote(tf, rx, tx) {
  if (tf.rate_source !== 'ebpf_uid_map' || v6HostFrameExpired(tf)) return '速率不可用';
  if (tf.rate_warming_up) return '等待速率采样';
  return Number.isFinite(rx) && rx >= 0 && Number.isFinite(tx) && tx >= 0 ? '' : '速率不可用';
}

function v6HostLiveRate(tf, a) {
  return v6HostRateNote(tf, a.rx_bps, a.tx_bps) ? 0 : a.rx_bps + a.tx_bps;
}

function v6HostIsBackground(a) {
  return a.current_state === 'bg' || a.current_state === 'background';
}

function v6RenderHostLiveListHtml() {
  var tf = V6.host.traffic;
  var readNote = v6HostReadNote('traffic');
  if (readNote) return readNote;
  var apps = v6FilterHostApps((tf.apps || []).slice());
  apps.sort(function (a, b) {
    return (v6HostLiveRate(tf, b) - v6HostLiveRate(tf, a)) || (num(b.active_conns, 0) - num(a.active_conns, 0)) || (num(b.bg_total_bytes, 0) - num(a.bg_total_bytes, 0));
  });
  if (!apps.length) {
    return '<div class="empty">' + (V6.host.q ? '没有匹配搜索词的本机应用' : '当前暂无产生流量的本机应用') + '</div>';
  }
  return '<div class="scard-rows">' + apps.slice(0, 60).map(function (a) {
    var uid = Math.round(num(a.uid, 0));
    var pkg = v6CleanHostRealPkg(a.package);
    var nm = v6HostEventAppLabel(a.app_name, pkg, uid);
    var expired = v6HostFrameExpired(tf);
    var isFg = !expired && (a.current_state === 'fg' || a.current_state === 'foreground');
    var stateBadge = isFg
      ? '<span class="v6-mono-badge b-ok">前台</span>'
      : !expired && v6HostIsBackground(a) ? '<span class="v6-mono-badge b-warn">后台</span>'
      : '<span class="v6-mono-badge">状态未知</span>';
    var fwBadge = v6HostSharedBadge(a) + v6HostModeBadgeHtml(uid);
    var flags = Array.isArray(a.cleartext_flags) ? a.cleartext_flags : [];
    var riskHtml = '';
    if (flags.indexOf('http_cleartext') >= 0) riskHtml += '<span class="v6-mono-badge b-bad">HTTP明文</span>';
    if (flags.indexOf('dns_direct') >= 0) riskHtml += '<span class="v6-mono-badge b-warn">直连DNS</span>';
    var sysBadge = a.is_system ? '<span class="v6-mono-badge">系统</span>' : '';

    var rateNote = v6HostRateNote(tf, a.rx_bps, a.tx_bps);
    var rx = bps(a.rx_bps), tx = bps(a.tx_bps);
    var connsCnt = expired ? 0 : Math.round(num(a.active_conns, 0));
    var doms = Array.isArray(a.top_domains) && a.top_domains.length ? ('近期访问：' + a.top_domains.slice(0, 3).join('、')) : '';

    return '<div class="v6-app-row press" role="button" tabindex="0" data-mkey="hlive-' + uid + '" data-v6-act="host-app-open" data-uid="' + uid + '" data-pkg="' + escapeHtml(pkg) + '" data-name="' + escapeHtml(nm) + '" data-sys="' + (a.is_system ? '1' : '0') + '"' + v6HostMembersAttr(a) + '>' +
      v6AppAvatarHtml(nm, pkg, uid) +
      '<div class="v6-app-main">' +
        '<div class="v6-app-t"><span class="nm">' + escapeHtml(nm) + '</span>' + stateBadge + fwBadge + riskHtml + sysBadge + '</div>' +
        '<div class="v6-app-s">' + escapeHtml((pkg ? pkg + ' · ' : '') + 'UID ' + uid + (connsCnt > 0 ? (' · ' + connsCnt + ' 条活跃连接') : '')) + '</div>' +
        (doms ? '<div class="v6-app-doms">' + escapeHtml(doms) + '</div>' : '') +
      '</div>' +
      '<div class="v6-app-metrics">' +
        (rateNote ? '<small>' + rateNote + '</small>' :
          '<span class="rx">↓ ' + rx.v + ' ' + rx.u + '</span>' +
          '<span class="tx">↑ ' + tx.v + ' ' + tx.u + '</span>') +
        '<small>累计 ' + bytes(a.total_bytes) + '</small>' +
      '</div>' +
    '</div>';
  }).join('') + '</div>';
}

function v6RenderHostTrafficRankHtml() {
  var tf = V6.host.traffic;
  var readNote = v6HostReadNote('traffic');
  if (readNote) return readNote;
  var apps = v6FilterHostApps((tf.apps || []).slice());
  var splitOk = tf.bg_split_available !== false;
  apps.sort(function (a, b) {
    return splitOk
      ? ((num(b.bg_total_bytes, 0) - num(a.bg_total_bytes, 0)) || (num(b.total_bytes, 0) - num(a.total_bytes, 0)))
      : (num(b.total_bytes, 0) - num(a.total_bytes, 0));
  });
  apps = apps.filter(function (a) { return num(a.total_bytes, 0) > 0; });
  if (!apps.length) {
    return '<div class="empty">该统计周期内暂无本机应用流量记录</div>';
  }
  var maxTot = Math.max.apply(null, apps.map(function (a) { return num(a.total_bytes, 0); }).concat([1]));
  return '<div style="display:grid;gap:4px">' + apps.slice(0, 50).map(function (a) {
    var uid = Math.round(num(a.uid, 0));
    var pkg = v6CleanHostRealPkg(a.package);
    var nm = v6HostEventAppLabel(a.app_name, pkg, uid);
    var bgB = Math.max(0, num(a.bg_total_bytes, 0));
    var fgB = Math.max(0, num(a.fg_total_bytes, Math.max(0, num(a.total_bytes, 0) - bgB)));
    var totB = Math.max(1, bgB + fgB, num(a.total_bytes, 0));
    var bgW = splitOk ? Math.min(100, (bgB / maxTot) * 100) : 0;
    var fgW = splitOk ? Math.min(100 - bgW, (fgB / maxTot) * 100) : Math.min(100, (totB / maxTot) * 100);
    var bgPct = splitOk ? Math.round(clamp(num(a.bg_ratio_pct, (bgB / totB) * 100), 0, 100)) : 0;
    var fwBadge = v6HostSharedBadge(a) + v6HostModeBadgeHtml(uid);

    return '<div class="hbar is-dual press" role="button" tabindex="0" data-mkey="htrf-' + uid + '" data-v6-act="host-app-open" data-uid="' + uid + '" data-pkg="' + escapeHtml(pkg) + '" data-name="' + escapeHtml(nm) + '" data-sys="' + (a.is_system ? '1' : '0') + '"' + v6HostMembersAttr(a) + '>' +
      '<span class="n" style="min-width:0">' +
        '<span style="display:flex;align-items:center;gap:5px;flex-wrap:wrap"><b style="font-weight:700;color:var(--text-1)">' + escapeHtml(nm) + '</b>' + fwBadge + '</span>' +
        '<small style="display:block;font-size:10.5px;color:var(--text-3)">' + (splitOk ? ('后台占比 ' + bgPct + '%') : escapeHtml(pkg || ('UID ' + uid))) + '</small>' +
      '</span>' +
      '<div class="hbar-track" title="橙色：后台流量 · 蓝色：前台流量">' +
        (bgW > 0 ? '<i class="hbar-seg-bg" style="width:' + Math.max(1.8, bgW).toFixed(1) + '%"></i>' : '') +
        (fgW > 0 ? '<i class="hbar-seg-fg" style="width:' + Math.max(1.8, fgW).toFixed(1) + '%"></i>' : '') +
      '</div>' +
      '<span class="v" style="text-align:right">' +
        (splitOk
          ? ('<span style="color:var(--badge-warn)">后台 ' + bytes(bgB) + '</span><small style="display:block;color:var(--text-3)">前台 ' + bytes(fgB) + '</small>')
          : ('<span>总计 ' + bytes(totB) + '</span>')) +
      '</span>' +
    '</div>';
  }).join('') + '</div>';
}

function v6BgMahReasonZh(reasonRaw) {
  var r = String(reasonRaw || '').trim();
  if (!r) return '当前系统未单独拆分前后台毫安时，已自动按真实内核持锁与射频唤醒时长排序（零估算伪造）';
  if (/[\u4e00-\u9fa5]/.test(r)) return r;
  var low = r.toLowerCase();
  if (low === 'rom_uid_power_no_bg_split') {
    return '当前系统 ROM 仅输出应用总耗电、未拆分前后台毫安时，已自动按真实总耗电与内核持锁时长排序（零估算伪造）';
  }
  if (low === 'power_profile_uid_split_missing' || low === 'hardware_timers_only') {
    return '当前系统未开放按应用毫安时归因，已自动按真实内核持锁与射频唤醒时长排序（零估算伪造）';
  }
  if (low === 'batterystats_unavailable' || low === 'dumpsys_failed') {
    return '当前系统暂无法读取电池耗电明细，已按可用内核持锁与唤醒指标展示';
  }
  return '当前系统未单独拆分前后台毫安时，已自动按真实内核持锁与射频唤醒时长排序（零估算伪造）';
}

function v6RenderHostPowerListHtml() {
  var pw = V6.host.power;
  var readNote = v6HostReadNote('power');
  if (readNote) return readNote;
  var apps = v6FilterHostApps((pw.apps || []).slice());
  if (!apps.length) {
    return '<div class="empty">暂无可归因的后台耗电或持锁唤醒记录（拔掉充电器使用一段时间后数据更完整）</div>';
  }
  return '<div class="scard-rows">' + apps.slice(0, 50).map(function (a) {
    var uid = Math.round(num(a.uid, 0));
    var pkg = v6CleanHostRealPkg(a.package);
    var nm = v6HostEventAppLabel(a.app_name, pkg, uid);
    var fwBadge = v6HostSharedBadge(a) + v6HostModeBadgeHtml(uid);
    var wlMs = num(a.wakelock_partial_ms, 0);
    var byWake = V6.host.powerSort === 'wakelock_ms';
    var hasBg = a.wakelock_bg_available !== false && a.wakelock_bg_ms != null;
    var bgWake = hasBg ? v6FmtDurMs(a.wakelock_bg_ms) : '未提供';
    var radioMs = num(a.mobile_radio_active_ms, 0);
    var cpuBgMs = num(a.cpu_bg_ms, 0);
    var alarms = Math.round(num(a.wakeup_alarms_count, 0));
    var bgMah = Math.max(0, num(a.bg_mah, 0));
    var fgsMah = Math.max(0, num(a.fgs_mah, 0));
    var topWl = (Array.isArray(a.top_wakelocks) && a.top_wakelocks[0] && a.top_wakelocks[0].name) ? a.top_wakelocks[0].name : '';
    var topAl = (!topWl && Array.isArray(a.top_wakeup_alarms) && a.top_wakeup_alarms[0] && a.top_wakeup_alarms[0].name) ? a.top_wakeup_alarms[0].name : '';

    var detailParts = [];
    if (fgsMah > 0) detailParts.push('前台服务 ' + fgsMah.toFixed(1) + ' mAh');
    if (!byWake && wlMs > 0) detailParts.push('总持锁 ' + v6FmtDurMs(wlMs));
    if (radioMs > 0) detailParts.push('射频 ' + v6FmtDurMs(radioMs));
    if (cpuBgMs > 0) detailParts.push('后台CPU ' + v6FmtDurMs(cpuBgMs));
    if (alarms > 0) detailParts.push('唤醒 ' + alarms + ' 次');
    if (!detailParts.length && num(a.total_mah, 0) > 0) detailParts.push('总耗电 ' + num(a.total_mah, 0).toFixed(1) + ' mAh');

    var rightMain = '';
    var rightSub = '';
    if (byWake) {
      rightMain = '<span>后台持锁 ' + bgWake + '</span>';
      rightSub = '总持锁 ' + v6FmtDurMs(wlMs);
    } else if (a.bg_mah_available && (bgMah > 0 || fgsMah > 0)) {
      rightMain = bgMah > 0
        ? ('<span style="color:var(--badge-warn)">后台 ' + bgMah.toFixed(1) + ' mAh</span>')
        : ('<span style="color:var(--badge-warn)">前台服务 ' + fgsMah.toFixed(1) + ' mAh</span>');
      rightSub = num(a.screen_off_mah, 0) > 0
        ? ('息屏 ' + num(a.screen_off_mah, 0).toFixed(1) + ' mAh')
        : (num(a.total_mah) > 0 ? ('总计 ' + num(a.total_mah).toFixed(1) + ' mAh') : '总耗电未知');
    } else if (num(a.total_mah, 0) > 0) {
      rightMain = '<span>总计 ' + num(a.total_mah, 0).toFixed(1) + ' mAh</span>';
      rightSub = wlMs > 0 ? ('持锁 ' + v6FmtDurMs(wlMs)) : (alarms > 0 ? ('唤醒 ' + alarms + ' 次') : '点击管控联网');
    } else {
      rightMain = '<span style="color:var(--badge-warn)">' + (wlMs > 0 ? ('持锁 ' + v6FmtDurMs(wlMs)) : (radioMs > 0 ? ('射频 ' + v6FmtDurMs(radioMs)) : ('唤醒 ' + alarms + ' 次'))) + '</span>';
      rightSub = cpuBgMs > 0 ? ('后台CPU ' + v6FmtDurMs(cpuBgMs)) : '点击管控联网';
    }

    return '<div class="v6-app-row press" role="button" tabindex="0" data-mkey="hpwr-' + uid + '" data-v6-act="host-app-open" data-uid="' + uid + '" data-pkg="' + escapeHtml(pkg) + '" data-name="' + escapeHtml(nm) + '" data-sys="' + (a.is_system ? '1' : '0') + '"' + v6HostMembersAttr(a) + '>' +
      v6AppAvatarHtml(nm, pkg, uid) +
      '<div class="v6-app-main">' +
        '<div class="v6-app-t"><span class="nm">' + escapeHtml(nm) + '</span>' + fwBadge + (a.is_system ? '<span class="v6-mono-badge">系统</span>' : '') + '</div>' +
        '<div class="v6-app-s">' + escapeHtml(detailParts.join(' · ') || (pkg || ('UID ' + uid))) + '</div>' +
        ((topWl || topAl) ? '<div class="v6-app-doms">主要唤醒源：' + escapeHtml(topWl || topAl) + '</div>' : '') +
      '</div>' +
      '<div class="v6-app-metrics">' + rightMain + '<small>' + escapeHtml(rightSub) + '</small></div>' +
    '</div>';
  }).join('') + '</div>';
}

function v6RenderHostFirewallModeHtml() {
  var pv = V6.host.privacy;
  var fw = V6.host.firewall;
  var pvSum = pv.summary || {};
  var findings = Array.isArray(pv.findings) ? pv.findings : [];

  var privacyNote = v6HostReadNote('privacy'), fwNote = v6HostReadNote('fw');
  var findingsHtml = privacyNote;
  if (!privacyNote && !findings.length) {
    findingsHtml = '<div class="lgd-summary-line"><span>当前可见连接中暂无匹配记录</span></div>';
  } else if (!privacyNote) {
    var seenPvfKeys = {};
    findingsHtml = '<div class="v6-flow-list">' + findings.slice(0, 30).map(function (f, idx) {
      var uid = Math.round(num(f.uid, 0));
      var pkg = v6CleanHostRealPkg(f.package);
      var appNm = v6HostEventAppLabel(f.app_name || f.name, pkg, uid);
      var rType = String(f.risk_type || '');
      var isHttpClear = (rType === 'http_cleartext' || rType === 'cleartext_http');
      var isDnsDirect = (rType === 'dns_direct' || rType === 'direct_dns');
      var rBadge = isHttpClear
        ? '<span class="v6-mono-badge b-bad">HTTP明文</span>'
        : (isDnsDirect
          ? '<span class="v6-mono-badge b-warn">直连DNS</span>'
          : (rType === 'bg_silent_uplink'
            ? '<span class="v6-mono-badge b-acc">后台外发</span>'
            : '<span class="v6-mono-badge b-pur">' + escapeHtml(f.sdk_name || '追踪SDK') + '</span>'));
      var rIp = f.remote_ip || f.dst_ip || '';
      var rPort = f.remote_port != null ? f.remote_port : (f.dport != null ? f.dport : '');
      var targetStr = f.domain ? v6FmtHostPort(f.domain, rPort) : v6FmtHostPort(rIp, rPort);
      var isProt = v6IsHostAppProtected(uid, pkg) ||
        (f.packages || []).some(function (name) { return v6IsHostAppProtected(uid, name); });
      var curMode = V6.host.fwErr || !V6.host.fwLoadedAt ? '' : v6HostUidMode(uid);
      var domBlocked = !!(f.domain && fw.blocked_set[String(f.domain).toLowerCase()]);
      var isBgState = (f.app_state === 'background' || f.app_state === 'bg' || f.current_state === 'background');
      var pvfKey = uid + '|' + rType + '|' + targetStr;
      if (seenPvfKeys[pvfKey]) pvfKey += '#' + idx;
      seenPvfKeys[pvfKey] = 1;

      return '<div class="v6-flow-item" data-mkey="hpvf-' + escapeHtml(pvfKey) + '">' +
        '<div class="v6-flow-main">' +
          '<div class="v6-flow-t">' + rBadge + '<span>' + escapeHtml(appNm) + '</span>' + (isBgState ? '<span class="v6-mono-badge">后台</span>' : '') + '</div>' +
          '<div class="v6-flow-s">' + escapeHtml(targetStr + (f.detail ? (' · ' + f.detail) : '')) + '</div>' +
          v6HostSharedNames(f.packages) +
        '</div>' +
        '<div style="display:inline-flex;gap:6px;flex-wrap:wrap">' +
          (!fwNote && !isProt && isHttpClear && curMode !== 'block_cleartext' && curMode !== 'block_all'
            ? '<button type="button" class="v6-mini-btn pri press" data-v6-act="host-fw-set" data-fw-mode="block_cleartext" data-uid="' + uid + '" data-pkg="' + escapeHtml(pkg) + '" data-name="' + escapeHtml(appNm) + '"' + v6HostMembersAttr(f) + '>仅禁明文</button>'
            : '') +
          (!fwNote && f.domain
            ? (domBlocked
              ? '<span class="v6-mono-badge b-acc">已有域名规则</span>'
              : '<button type="button" class="v6-mini-btn warn press" data-v6-act="host-dns-block" data-domain="' + escapeHtml(f.domain) + '">拦截域名</button>')
            : '') +
          '<button type="button" class="v6-mini-btn press" data-v6-act="host-app-open" data-uid="' + uid + '" data-pkg="' + escapeHtml(pkg) + '" data-name="' + escapeHtml(appNm) + '" data-sys="' + (f.is_system ? '1' : '0') + '"' + v6HostMembersAttr(f) + '>管控</button>' +
        '</div>' +
      '</div>';
    }).join('') + '</div>';
  }

  var ipTargetEntries = [];
  fw.uid_rules.forEach(function (r) {
    var rPkg = v6CleanHostRealPkg(r.pkg);
    var disp = v6HostEventAppLabel(r.app_name, rPkg, r.uid);
    var bts = Array.isArray(r.block_targets) ? r.block_targets : [];
    bts.forEach(function (t) {
      var ts = String(t || '').trim();
      if (ts) ipTargetEntries.push({ uid: r.uid, pkg: rPkg, packages: r.packages, disp: disp, target: ts });
    });
  });

  var uidRulesHtml = fw.uid_rules.length ? ('<div class="v6-flow-list">' + fw.uid_rules.map(function (r) {
    var rPkg = v6CleanHostRealPkg(r.pkg);
    var disp = v6HostEventAppLabel(r.app_name, rPkg, r.uid);
    var rMode = v6NormFwMode(r.mode);
    var bts = Array.isArray(r.block_targets) ? r.block_targets : [];
    var modeBadges = rMode !== 'allow'
      ? (v6FwModeBadgeHtml(rMode) + (bts.length ? ('<span class="v6-mono-badge b-warn">+' + bts.length + ' IP</span>') : ''))
      : ('<span class="v6-mono-badge b-warn">单IP封禁 (' + bts.length + ')</span>');
    var subMeta = (rPkg ? rPkg + ' · ' : '') + 'UID ' + r.uid +
      (r.sdk_sandbox_uid > 0 ? (' · 同步沙箱 ' + r.sdk_sandbox_uid) : '') +
      (bts.length ? (' · 目标 IP ' + bts.slice(0, 3).join('、') + (bts.length > 3 ? (' 等 ' + bts.length + ' 项') : '')) : '');
    var inherits = !bts.length && r.uid % 100000 >= 20000 && r.uid % 100000 <= 29999 &&
      fw.uid_map[String(r.uid - 10000)];
    var rightBtnHtml = rMode !== 'allow'
      ? '<button type="button" class="v6-mini-btn ok press" data-v6-act="host-fw-set" data-fw-mode="allow" data-uid="' + r.uid + '" data-pkg="' + escapeHtml(rPkg) + '" data-name="' + escapeHtml(disp) + '"' + v6HostMembersAttr(r) + '>' + (inherits ? '恢复继承' : '恢复放行') + '</button>'
      : '<button type="button" class="v6-mini-btn ok press" data-v6-act="host-uid-ip-clear" data-uid="' + r.uid + '" data-pkg="' + escapeHtml(rPkg) + '" data-name="' + escapeHtml(disp) + '"' + v6HostMembersAttr(r) + '>清空IP封禁</button>';
    return '<div class="v6-flow-item" data-mkey="hfwu-' + r.uid + '">' +
      '<div class="v6-flow-main">' +
        '<div class="v6-flow-t">' + v6HostSharedBadge(r) + modeBadges + '<span>' + escapeHtml(disp) + '</span></div>' +
        '<div class="v6-flow-s">' + escapeHtml(subMeta) + '</div>' +
        v6HostSharedNames(r.packages) +
      '</div>' +
      '<div style="display:inline-flex;gap:6px;flex-wrap:wrap">' +
        '<button type="button" class="v6-mini-btn press" data-v6-act="host-app-open" data-uid="' + r.uid + '" data-pkg="' + escapeHtml(rPkg) + '" data-name="' + escapeHtml(disp) + '" data-sys="0"' + v6HostMembersAttr(r) + '>改档位</button>' +
        rightBtnHtml +
      '</div>' +
    '</div>';
  }).join('') + '</div>') : '<div class="note" style="margin:0">暂无受限应用（在「实时联网 / 后台耗流 / 后台耗电」点任意应用即可一键设为仅禁明文、禁移动网或全局禁网）</div>';

  var ipRulesHtml = ipTargetEntries.length ? ('<div class="v6-flow-list">' + ipTargetEntries.map(function (it) {
    return '<div class="v6-flow-item" data-mkey="hfwip-' + it.uid + '-' + escapeHtml(it.target) + '">' +
      '<div class="v6-flow-main">' +
        '<div class="v6-flow-t"><span class="v6-mono-badge b-bad">应用级IP拦截</span><span class="mono">' + escapeHtml(it.target) + '</span></div>' +
        '<div class="v6-flow-s">' + escapeHtml('所属应用：' + it.disp + '（' + (it.pkg ? it.pkg + ' · ' : '') + 'UID ' + it.uid + '）') + '</div>' +
        v6HostSharedNames(it.packages) +
      '</div>' +
      '<button type="button" class="v6-mini-btn ok press" data-v6-act="host-ip-unblock" data-uid="' + it.uid + '" data-ip="' + escapeHtml(it.target) + '" data-pkg="' + escapeHtml(it.pkg) + '" data-name="' + escapeHtml(it.disp) + '"' + v6HostMembersAttr(it) + '>解除封禁</button>' +
    '</div>';
  }).join('') + '</div>') : '<div class="note" style="margin:0">暂无按应用封禁的纯 IP 目标（可在「隐私安检」对直连公网 IP 的明文请求一键封禁）</div>';

  var domRulesHtml = fw.blocked_domains.length ? ('<div class="v6-flow-list">' + fw.blocked_domains.map(function (dom) {
    return '<div class="v6-flow-item" data-mkey="hfwd-' + escapeHtml(dom) + '">' +
      '<div class="v6-flow-main">' +
        '<div class="v6-flow-t"><span class="v6-mono-badge b-bad">本机拦截</span><span class="mono">' + escapeHtml(dom) + '</span></div>' +
      '</div>' +
      '<button type="button" class="v6-mini-btn ok press" data-v6-act="host-dns-unblock" data-domain="' + escapeHtml(dom) + '">解除拦截</button>' +
    '</div>';
  }).join('') + '</div>') : '<div class="note" style="margin:0">暂无本机域名黑名单</div>';

  var totRules = num(fw.uid_rule_count, 0) + num(fw.blocked_domain_count, 0);

  return '<div class="v6-shell">' +
    '<div class="sgrp scard glass open" id="v6-host-privacy-card">' +
      '<div class="sgrp-h scard-h scard-head">' +
        gi('orange', 'eye') +
        '<span class="tx"><b>本机明文与追踪风险巡检</b><small>依照可见端口和域名提示风险，需结合应用行为判断</small></span>' +
        '<button type="button" class="v6-mini-btn press" data-v6-act="host-privacy-refresh">立即扫描</button>' +
      '</div>' +
      '<div class="v6-scard-body">' +
        (privacyNote ? '' : '<div class="v6-ov-grid">' +
          '<div class="v6-ov-cell"><span>80 端口连接</span><b>' + num(pvSum.cleartext_http_conns) + '</b><small>可能使用明文 HTTP</small></div>' +
          '<div class="v6-ov-cell"><span>53 端口连接</span><b>' + num(pvSum.direct_dns_conns) + '</b><small>可能直连 DNS</small></div>' +
          '<div class="v6-ov-cell"><span>追踪/广告连接</span><b>' + num(pvSum.tracker_sdk_conns) + '</b><small>已知统计与广告域</small></div>' +
          '<div class="v6-ov-cell"><span>涉及应用</span><b>' + num(pvSum.risky_apps_count) + '</b><small>仅统计可归属连接</small></div>' +
        '</div>') +
        '<div class="lgd-sw-row">' +
          '<span>本机采集与明文审计<small>与自训工作台共用采集策略。' +
            (pv.self_capture_mode === 'lease_15m' ? '集中快训期间可关闭采集。' : '亮屏时尝试采集可见的 HTTP 明文，熄屏暂停。') +
            '实际采集状态见自训工作台。</small></span>' +
          toggle(v6SelfCaptureSelected(pv), 'data-v6-tog="host-self-capture" aria-label="本机采集与明文审计"') +
        '</div>' +
        findingsHtml +
      '</div>' +
    '</div>' +
    '<div class="sgrp scard glass open" id="v6-host-fw-card">' +
      '<div class="sgrp-h scard-h scard-head">' +
        gi('red', 'lock') +
        '<span class="tx"><b>本机防火墙与域名黑名单</b><small>显示已保存的应用与域名规则</small></span>' +
        (!fwNote && totRules > 0 ? '<button type="button" class="v6-mini-btn dan press" data-v6-act="host-fw-clear">清空全部</button>' : '') +
      '</div>' +
      '<div class="v6-scard-body">' +
        // 编辑器固定在首行，插入或移除同步提示时仍保留焦点。不可读时隐藏并禁用，恢复后保留草稿。
        '<div id="v6-host-domain-editor" style="display:' + (fwNote ? 'none' : 'flex') + ';gap:8px;flex-wrap:wrap">' +
          '<label class="lgd-search-mini" style="max-width:none;flex:1 1 200px">' + ico('globe') + '<input id="v6-host-dom-inp" type="text" placeholder="输入要在本机屏蔽的域名，如 ad.example.com" autocomplete="off"' + (fwNote ? ' disabled' : '') + '></label>' +
          '<button type="button" class="btn sm pri press" data-v6-act="host-dns-add"' + (fwNote ? ' disabled' : '') + '>添加本机拦截</button>' +
        '</div>' +
        (fwNote || v6HostFirewallPendingHtml()) +
        (fwNote ? '' :
        '<div><div class="note" style="margin:0 0 6px;font-weight:700;color:var(--text-2)">应用联网限制（' + fw.uid_rules.length + ' 款）</div>' + uidRulesHtml + '</div>' +
        '<div><div class="note" style="margin:0 0 6px;font-weight:700;color:var(--text-2)">本机目标 IP 规则（' + ipTargetEntries.length + ' 个）</div>' + ipRulesHtml + '</div>' +
        '<div><div class="note" style="margin:0 0 6px;font-weight:700;color:var(--text-2)">本机屏蔽域名（' + fw.blocked_domains.length + ' 个）</div>' + domRulesHtml + '</div>') +
      '</div>' +
    '</div>' +
  '</div>';
}

function v6RenderHostSubviewHtml() {
  var tf = V6.host.traffic;
  var ts = tf.summary || {};
  var pw = V6.host.power;
  var ds = pw.device_summary || {};
  var fw = V6.host.firewall;
  var trafficKnown = V6.host.trafficLoadedAt && !V6.host.trafficErr;
  var powerKnown = V6.host.powerLoadedAt && !V6.host.powerErr;
  var fwKnown = V6.host.fwLoadedAt && !V6.host.fwErr;
  var rateNote = trafficKnown ? v6HostRateNote(tf, ts.total_rx_bps, ts.total_tx_bps)
    : V6.host.trafficErr ? '速率不可用' : '等待读取';
  var rxB = bps(ts.total_rx_bps), txB = bps(ts.total_tx_bps);
  var historyNote = trafficKnown && v6HostHistoryNote(tf);
  var bgSneakCnt = v6HostFrameExpired(tf) ? 0 : (tf.apps || []).filter(function (a) {
    return v6HostIsBackground(a) && (num(a.active_conns, 0) > 0 || v6HostLiveRate(tf, a) > 0);
  }).length;
  var fwTotal = num(fw.uid_rule_count, 0) + num(fw.blocked_domain_count, 0);

  var hasOffDrain = powerKnown && num(ds.screen_off_discharge_mah) > 0;
  var hasTotalDrain = powerKnown && num(ds.actual_discharge_mah) > 0;
  var drainMain = hasOffDrain ? num(ds.screen_off_discharge_mah).toFixed(1) + ' mAh' :
    hasTotalDrain ? num(ds.actual_discharge_mah).toFixed(1) + ' mAh' : '—';
  var drainSub = powerKnown && num(ds.screen_off_on_battery_ms) > 0
    ? ('息屏时长 ' + v6FmtDurMs(ds.screen_off_on_battery_ms)) : '等待系统统计';
  var stale = [['traffic', '流量'], ['power', '耗电'], ['fw', '防火墙'], ['privacy', '风险巡检']].filter(function (pair) {
    return V6.host[pair[0] + 'Err'];
  }).map(function (pair) { return pair[1]; });

  var modeBodyHtml = '';
  if (V6.host.mode === 'firewall') {
    modeBodyHtml = v6RenderHostFirewallModeHtml();
  } else if (V6.host.mode === 'traffic') {
    modeBodyHtml = '<div class="sgrp scard glass open" id="v6-host-list-card">' +
      '<div class="sgrp-h scard-h scard-head">' +
        gi('orange', 'stats') +
        '<span class="tx"><b>本机应用前后台流量排行</b><small>橙色为后台静默消耗，点按任意应用可一键限制移动网或禁网</small></span>' +
      '</div>' +
      '<div class="v6-scard-body">' +
        '<div class="v6-toolbar-row">' +
          seg('v6-host-period', [['boot', '自开机'], ['today', '今日'], ['7d', '近7天'], ['30d', '近30天']], V6.host.period, 'small') +
          seg('v6-host-net', [['all', '全部'], ['mobile', '移动网'], ['wifi', 'Wi-Fi']], V6.host.net, 'small') +
        '</div>' +
        (tf.bg_split_available === false ? '<div class="lgd-summary-line"><span>当前内核未单独拆分 UID 前后台历史字节，已按总流量真实排序</span></div>' : '') +
        '<label class="lgd-search-mini" style="max-width:none;width:100%">' + ico('search') + '<input id="v6-host-q" type="search" placeholder="搜索本机应用名或包名" value="' + escapeHtml(V6.host.q) + '" autocomplete="off"></label>' +
        '<div id="v6-host-dynamic-list">' + v6RenderHostTrafficRankHtml() + '</div>' +
      '</div>' +
    '</div>';
  } else if (V6.host.mode === 'power') {
    var pDims = [
      ['bg_mah', '后台耗电'],
      ['screen_off_mah', '息屏掉电'],
      ['wakelock_ms', '后台持锁'],
      ['radio_ms', '射频唤醒'],
      ['cpu_bg_ms', '后台CPU']
    ];
    modeBodyHtml = '<div class="sgrp scard glass open" id="v6-host-list-card">' +
      '<div class="sgrp-h scard-h scard-head">' +
        gi('purple', 'power') +
        '<span class="tx"><b>后台耗电与持锁唤醒归因</b><small>直读系统 batterystats 真实持锁、射频激活与闹钟唤醒源</small></span>' +
        '<button type="button" class="v6-mini-btn press" data-v6-act="host-power-refresh">刷新统计</button>' +
      '</div>' +
      '<div class="v6-scard-body">' +
        '<div class="lgd-type-chips">' +
          pDims.map(function (pd) {
            return '<button type="button" class="lgd-tchip' + (V6.host.powerSort === pd[0] ? ' on' : '') + '" data-v6-act="host-psort" data-sort="' + pd[0] + '">' + pd[1] + '</button>';
          }).join('') +
        '</div>' +
        (V6.host.powerLoadedAt && !pw.bg_mah_available
          ? '<div class="lgd-summary-line"><span>' + escapeHtml(v6BgMahReasonZh(pw.bg_mah_reason)) + '</span></div>'
          : '') +
        '<label class="lgd-search-mini" style="max-width:none;width:100%">' + ico('search') + '<input id="v6-host-q" type="search" placeholder="搜索应用名、包名或唤醒锁名称" value="' + escapeHtml(V6.host.q) + '" autocomplete="off"></label>' +
      '</div>' +
      '<div id="v6-host-dynamic-list">' + v6RenderHostPowerListHtml() + '</div>' +
    '</div>';
  } else {
    modeBodyHtml = '<div class="sgrp scard glass open" id="v6-host-list-card">' +
      '<div class="sgrp-h scard-h scard-head">' +
        gi('green', 'globe') +
        '<span class="tx"><b>本机应用实时联网监控</b><small>实时显示前后台网速、活跃连接与访问域名，点按应用开启四档管控</small></span>' +
      '</div>' +
      '<div class="v6-scard-body" style="padding-bottom:10px">' +
        '<label class="lgd-search-mini" style="max-width:none;width:100%">' + ico('search') + '<input id="v6-host-q" type="search" placeholder="搜索应用名、包名或正在访问的域名" value="' + escapeHtml(V6.host.q) + '" autocomplete="off"></label>' +
      '</div>' +
      '<div id="v6-host-dynamic-list">' + v6RenderHostLiveListHtml() + '</div>' +
    '</div>';
  }

  return '<div class="v6-shell">' +
    '<div class="sgrp scard glass open" id="v6-host-ov-card">' +
      '<div class="sgrp-h scard-h scard-head">' +
        gi('blue', 'screen') +
        '<span class="tx"><b>本机守护总览</b><small>停留本页时按需刷新，离开或页面隐藏后暂停前台轮询</small></span>' +
        '<button type="button" class="v6-mini-btn press" data-v6-act="host-refresh-all">刷新</button>' +
      '</div>' +
      '<div class="v6-scard-body">' +
        (stale.length ? '<div class="note err">' + stale.join('、') + '暂不可用，请刷新重试</div>' : '') +
        (historyNote ? '<div class="note">' + historyNote + '</div>' : '') +
        '<div class="v6-ov-grid">' +
          '<div class="v6-ov-cell"><span>本机实时网速</span><b>' + (rateNote ? '—' : '↓' + rxB.v + rxB.u) +
            '</b><small>' + (rateNote || '↑' + txB.v + txB.u) + '</small></div>' +
          '<div class="v6-ov-cell"><span>后台活跃联网</span><b>' + (trafficKnown ? bgSneakCnt + ' 款' : '—') +
            '</b><small>' + (trafficKnown && tf.bg_split_available && num(ts.total_bytes) > 0 && Number.isFinite(ts.bg_ratio_pct)
              ? '后台流量占比 ' + Math.round(clamp(ts.bg_ratio_pct, 0, 100)) + '%' : '暂无前后台占比') + '</small></div>' +
          '<div class="v6-ov-cell"><span>' + (!hasOffDrain && hasTotalDrain ? '系统总掉电' : '息屏待机掉电') +
            '</span><b>' + escapeHtml(drainMain) + '</b><small>' + escapeHtml(drainSub) + '</small></div>' +
          '<div class="v6-ov-cell"><span>已保存管控规则</span><b>' + (fwKnown ? fwTotal + ' 条' : '—') +
            '</b><small>' + (!fwKnown ? (V6.host.fwErr ? '规则不可读' : '等待规则读取') : fw.sync_dirty ? '等待防火墙同步' :
              num(fw.uid_rule_count) + ' 款应用 · ' + num(fw.blocked_domain_count) + ' 个域名') + '</small></div>' +
        '</div>' +
        '<div class="lgd-sw-row">' +
          '<span>包含系统底层组件<small>默认仅展示日常安装应用，开启后包含 Android 核心系统服务</small></span>' +
          toggle(V6.host.includeSystem, 'data-v6-tog="host-sys" aria-label="包含系统底层组件"') +
        '</div>' +
        seg('v6-host-mode', [
          ['live', '实时联网'],
          ['traffic', '后台耗流'],
          ['power', '后台耗电'],
          ['firewall', '明文与防火墙']
        ], V6.host.mode, 'small') +
      '</div>' +
    '</div>' +
    modeBodyHtml +
  '</div>';
}

/* ═════════════════════ Sub-Tab 3: 隐私安检 (LeakGuard 零解密明文外泄取证 · 支持本机+热点双来源) ═════════════════════ */
function v6StreamModeBadgeHtml() {
  if (S.connected === false) return '<span class="v6-mono-badge b-warn"><span class="v6-dot warn"></span>连接已断开</span>';
  if (KSU) return '<span class="v6-mono-badge b-acc"><span class="v6-dot acc"></span>自动巡检中</span>';
  if (V6.lg.sseActive) return '<span class="v6-mono-badge b-ok"><span class="v6-dot ok"></span>实时监测中</span>';
  return '<span class="v6-mono-badge b-acc"><span class="v6-dot acc"></span>定时巡检中</span>';
}

function v6UpdateStreamBadgeDom() {
  var el = document.getElementById('lgd-stream-mode');
  if (!el) return;
  var nextHtml = v6StreamModeBadgeHtml();
  if (el.firstElementChild && typeof morph === 'function') morph(el, nextHtml);
  else el.innerHTML = nextHtml;
}

function v6FilteredLeakEvents() {
  var of = V6.lg.originFilter || 'ALL';
  var tf = V6.lg.typeFilter || 'ALL';
  var q = String(V6.lg.q || '').trim().toLowerCase();
  return V6.lg.events.filter(function (ev) {
    if (of !== 'ALL' && (ev.origin || 'hotspot') !== of) return false;
    if (tf !== 'ALL' && leakTypeGroup(ev.leak_type) !== tf) return false;
    if (!q) return true;
    var hay = (ev.devName + ' ' + (ev.pkg || '') + ' ' + ev.src_ip + ' ' + ev.mac + ' ' + ev.leak_label + ' ' + ev.leak_type + ' ' + ev.raw_value + ' ' + ev.dst_host + ' ' + ev.dst_ip + ' ' + ev.url_path).toLowerCase();
    return hay.indexOf(q) >= 0;
  });
}

function v6RenderLeakForensicInnerHtml(ev) {
  var srcEnd = ev.src_ip ? v6FmtHostPort(ev.src_ip, ev.src_port || '') : '—';
  var dstEnd = v6FmtHostPort(ev.dst_ip || ev.dst_host || '—', ev.dst_port);
  var tupleStr = srcEnd + ' -> ' + dstEnd + ' (' + (ev.proto || '协议未知').toUpperCase() + ')';
  var hostAppLbl = v6HostEventAppLabel(ev.app_name, ev.pkg, ev.uid);
  var realPkg = v6CleanHostRealPkg(ev.pkg);
  var srcOwner = ev.origin === 'host'
    ? ('本机应用 · ' + hostAppLbl + (realPkg && realPkg !== hostAppLbl ? ' (' + realPkg + ')' : '') + (ev.uid > 0 && hostAppLbl.indexOf('UID ') !== 0 ? ' [UID ' + ev.uid + ']' : ''))
    : ('热点设备 · ' + ev.devName + (ev.mac ? ' (' + ev.mac + ')' : ''));
  var urlHost = String(ev.dst_host || '');
  if (urlHost && urlHost.charAt(0) !== '[' && urlHost.indexOf(':') >= 0 && v6ValidIp(urlHost)) {
    urlHost = '[' + urlHost + ']';
  }
  return '<dl class="lgd-forensic-meta">' +
      '<dt>事件来源</dt><dd>' + escapeHtml(srcOwner) + '</dd>' +
      '<dt>通信地址</dt><dd>' + escapeHtml(tupleStr) + '</dd>' +
      '<dt>请求路径</dt><dd>' + escapeHtml(ev.method + ' http://' + urlHost + ev.url_path) + '</dd>' +
      '<dt>客户端标识</dt><dd>' + escapeHtml(ev.user_agent) + '</dd>' +
      '<dt>泄露原文</dt><dd>' + escapeHtml(ev.raw_value) + '</dd>' +
    '</dl>' +
    '<pre class="lgd-forensic-pre">' + highlightRawSnippet(ev.raw_snippet, ev.raw_value) + '</pre>';
}

function v6InfraGuardBadgeHtml(ig) {
  if (!ig || !ig.level) return '';
  if (ig.level === 'hard_block') {
    return '<span class="v6-mono-badge b-pur" title="系统联网检测或核心公共基础设施域名，禁止封禁以免断网">核心域保护 · ' + escapeHtml(ig.label) + '</span>';
  }
  if (ig.level === 'warn_confirm') {
    return '<span class="v6-mono-badge b-warn" title="多款应用共用的公共 CDN 或云底座，封禁前需确认连带影响">共享底座 · ' + escapeHtml(ig.label) + '</span>';
  }
  return '';
}

function v6LeakStreamHtml() {
  if (V6.lg.readErr) return '<div class="note err">' + escapeHtml(V6.lg.readErr) + ' · 请刷新后查看</div>';
  if (!V6.lg.loadedAt && !V6.lg.events.length) return '<div class="note">等待安检记录…</div>';
  var list = v6FilteredLeakEvents();
  if (!list.length) {
    if (V6.lg.events.length > 0) {
      return '<div class="lgd-summary-line"><span>没有匹配当前筛选条件的记录，可切回「全部」查看</span></div>';
    }
    return '<div class="lgd-summary-line"><span>当前可见记录中暂无明文外发事件，采集范围取决于系统和网络环境</span></div>';
  }
  var capLim = Math.max(20, num(V6.lg.visibleLimit, 30));
  var shown = list.slice(0, capLim);
  var rem = list.length - shown.length;

  var focus = typeof focusLayout === 'function' && focusLayout();
  var cardsHtml = shown.map(function (ev) {
    var isOpen = !!V6.lg.openIds[ev.id];
    var isHostEv = ev.origin === 'host';
    var dObj = (!isHostEv && ev.mac) ? devBy(ev.mac) : null;
    var dispDev = isHostEv
      ? v6HostEventAppLabel(ev.app_name, ev.pkg, ev.uid)
      : ((dObj && dObj.name && dObj.name !== dObj.mac) ? dObj.name : (ev.devName && !v6ValidMac(ev.devName) && !v6ValidIp(ev.devName) ? ev.devName : (dObj ? v6FriendlyDevLabel(dObj, ev.devName) : ev.devName)));
    var originTag = isHostEv
      ? '<span class="v6-mono-badge b-acc">本机应用</span>'
      : '<span class="v6-mono-badge">热点设备</span>';
    var realPkg = v6CleanHostRealPkg(ev.pkg);
    var evUid = Math.round(num(ev.uid, 0));
    var devTitle = isHostEv
      ? [realPkg, evUid > 0 ? ('UID ' + evUid) : '本机未知连接'].filter(Boolean).join(' ')
      : [ev.src_ip, ev.mac].filter(Boolean).join(' ');

    var pureIp = v6ExtractPureIp(ev.dst_host);
    var appId = evUid > 0 ? (evUid % 100000) : -1;
    var isNormalHostApp = isHostEv && evUid > 0 && appId >= 10000 && appId < 90000 && !v6IsHostAppProtected(evUid, ev.pkg);
    var isFakeOrPriv = pureIp ? v6IsFakeOrPrivateIp(pureIp) : false;
    // 仅对明确不可读或同步未确认的本机规则降级，不改变热点设备按钮。
    var fwWarning = isHostEv && (V6.host.fwErr ? '规则不可读' : V6.host.firewall.sync_dirty ? '规则待同步' : '');
    var blocked = ev.is_blocked && !fwWarning;
    var hostBlkState = isHostEv ? v6ClassifyHostLeakBlockState(ev) : null;
    var appOnlyBlocked = !!(blocked && hostBlkState && hostBlkState.appOnlyBlocked);
    var blkDimmed = false;
    var blkBtnTxt;
    var blkBtnActAttr = ' data-v6-act="lgd-block-domain" data-id="' + escapeHtml(ev.id) + '"';
    if (fwWarning && evUid <= 0) {
      blkBtnTxt = '重读规则';
      blkBtnActAttr = ' data-v6-act="host-fw-refresh"';
    } else if (fwWarning || blocked) {
      if (fwWarning || appOnlyBlocked) {
        blkBtnTxt = fwWarning ? '查看规则' : hostBlkState.appMode === 'block_all' ? '已全局禁网 · 管控' : '已禁明文 · 管控';
        blkBtnActAttr = ' data-v6-act="host-app-open" data-uid="' + evUid + '" data-pkg="' + escapeHtml(realPkg) + '" data-name="' + escapeHtml(dispDev) + '" data-sys="0"';
      } else {
        blkBtnTxt = '解除封禁';
      }
    } else if (pureIp) {
      if (isFakeOrPriv || (isHostEv && !isNormalHostApp)) {
        blkBtnTxt = '封禁此 IP';
        blkDimmed = true;
      } else if (isHostEv) {
        blkBtnTxt = '封禁该应用此 IP';
      } else {
        blkBtnTxt = '封禁热点此 IP';
      }
    } else {
      blkBtnTxt = isHostEv ? '拦截本机域名' : '封禁热点域名';
    }
    var blkBadgeLabel = appOnlyBlocked
      ? (hostBlkState.appMode === 'block_all' ? '应用已禁网' : '应用已禁明文')
      : '已封禁目标';
    var blkBtnCls = 'lgd-act-btn ' + (blocked ? 'ok' : (blkDimmed ? 'is-dim' : 'warn')) + ' press';
    var blkBtnExtra = blkDimmed ? ' style="opacity:.52" aria-disabled="true" title="系统/代理内网流请用断开或应用防火墙"' : '';

    var identity = '<span class="lgd-r1">' +
          '<span class="lgd-r1-l">' +
            originTag +
            '<span class="lgd-dev" title="' + escapeHtml(devTitle) + '">' + escapeHtml(dispDev) + '</span>' +
            '<span class="v6-mono-badge ' + leakTypeBadgeCls(ev.leak_type) + '">' + escapeHtml(leakTypeZh(ev.leak_type)) + '</span>' +
            v6InfraGuardBadgeHtml(ev.infra_guard) +
            (fwWarning ? '<span class="v6-mono-badge b-warn">' + fwWarning + '</span>' :
              blocked ? '<span class="v6-mono-badge b-ok">' + blkBadgeLabel + '</span>' : '') +
          '</span>' +
          '<span class="lgd-r1-r">' +
            (ev.hit_count > 1 ? '<span class="lgd-cnt">' + ev.hit_count + ' 次</span>' : '') +
            '<span>' + escapeHtml(ev.timeStr) + '</span>' +
          '</span>' +
        '</span>';
    // Show the recipient and any warning first. The raw request, copy
    // action and control buttons stay in the original event until opened.
    var attrs = focus ? ' name="lgd-record"' + (V6.lg.inspectedId === String(ev.id) ? ' open' : '') : '';
    return '<' + (focus ? 'details' : 'div') + ' class="lgd-item' + (isOpen ? ' is-open' : '') + (blocked ? ' is-blocked' : '') + '" data-mkey="lgd-' + escapeHtml(ev.id) + '" data-lgd-id="' + escapeHtml(ev.id) + '"' + attrs + '>' +
      (focus ? '<summary><span>' + identity + '<span class="lgd-host">' + escapeHtml(ev.dst_host) +
        '</span></span>' + ico('chev', 'chev') + '</summary>' : '') +
      '<div class="lgd-card-body">' +
        (focus ? '' : identity) +
        '<div class="lgd-raw-box" data-v6-act="lgd-copy-raw" data-id="' + escapeHtml(ev.id) + '" title="点击复制完整未打码明文">' +
          '<code class="lgd-raw-val">' + escapeHtml(ev.raw_value || '(空值)') + '</code>' +
          '<span class="lgd-copy-hint">复制</span>' +
        '</div>' +
        '<div class="lgd-r3">' +
          '<span class="lgd-host" title="' + escapeHtml(ev.dst_host + ev.url_path) + '">发往 -> ' + escapeHtml(ev.dst_host) + (ev.url_path && ev.url_path !== '/' ? (' ' + escapeHtml(ev.url_path)) : '') + '</span>' +
        '</div>' +
        '<div class="lgd-acts">' +
          '<button type="button" class="' + blkBtnCls + '"' + blkBtnExtra + blkBtnActAttr + '>' + blkBtnTxt + '</button>' +
          '<button type="button" class="lgd-act-btn press" data-v6-act="lgd-ignore-sheet" data-id="' + escapeHtml(ev.id) + '">忽略误报</button>' +
          (v6BuildScalpelCutPayload(ev, 'cut_once')
            ? '<button type="button" class="lgd-act-btn dan press" data-v6-act="lgd-cut-conn" data-id="' + escapeHtml(ev.id) + '">断开连接</button>'
            : '<button type="button" class="lgd-act-btn press" data-v6-act="lgd-cut-conn" data-id="' + escapeHtml(ev.id) + '">连接详情</button>') +
          '<button type="button" class="lgd-act-btn press" data-v6-act="lgd-toggle-btn" data-id="' + escapeHtml(ev.id) + '">' + (isOpen ? '收起原文' : '查看原文') + '</button>' +
        '</div>' +
      '</div>' +
      '<div class="lgd-forensic"' + (isOpen ? '' : ' hidden') + '>' + (isOpen ? v6RenderLeakForensicInnerHtml(ev) : '') + '</div>' +
    (focus ? '</details>' : '</div>');
  }).join('');

  if (rem > 0) {
    cardsHtml += '<button type="button" class="btn sec lgd-more-btn press" data-v6-act="lgd-show-more">展开更多记录（剩余 ' + rem + ' 条）</button>';
  }
  return cardsHtml;
}

function v6WhitelistScopeLabel(w) {
  if (!w) return '域名忽略';
  if (w.scope === 'app_host_type' || w.scope === 'app_host' || w.uid > 0 || w.pkg) {
    var aName = v6HostEventAppLabel(w.app_name, w.pkg, w.uid);
    if (w.leak_type) {
      return '仅本机应用「' + aName + '」访问此目标的「' + leakTypeZh(w.leak_type) + '」豁免';
    }
    return '仅本机应用「' + aName + '」豁免';
  }
  if (w.scope === 'device_host_type' || w.scope === 'device_host' || w.mac) {
    var dName = w.device_name || (w.mac && devBy(w.mac) ? devBy(w.mac).name : '') || w.mac || '指定设备';
    if (w.leak_type) {
      return '仅设备「' + dName + '」访问此域名的「' + leakTypeZh(w.leak_type) + '」豁免';
    }
    return '仅设备「' + dName + '」豁免';
  }
  if (w.scope === 'host_type' || w.leak_type) {
    return '同类字段：' + leakTypeZh(w.leak_type || 'PLAINTEXT');
  }
  return '整域名全部明文豁免';
}

function v6RenderLeakGuardManagerBodyHtml() {
  var lg = V6.lg;
  var undoList = Array.isArray(lg.undo_stack) ? lg.undo_stack.slice(0, 10) : [];
  var wlList = Array.isArray(lg.whitelist) ? lg.whitelist : [];

  var seenUndoKeys = {};
  var undoHtml = undoList.length ? ('<div class="v6-flow-list">' + undoList.map(function (u, idx) {
    var subParts = [];
    if (u.also_ip) subParts.push('连带 IP ' + u.also_ip);
    if (u.device_name) subParts.push('范围 ' + u.device_name);
    if (u.timeStr) subParts.push(u.timeStr);
    var uKey = String(u.hasServerId ? u.id : ((u.target_scope || '') + '|' + (u.uid || 0) + '|' + (u.dst_host || '') + '|' + (u.ts || '')));
    if (!uKey || seenUndoKeys[uKey]) uKey += '#' + idx;
    seenUndoKeys[uKey] = 1;
    return '<div class="v6-flow-item" data-mkey="lgundo-' + escapeHtml(uKey) + '">' +
      '<div class="v6-flow-main">' +
        '<div class="v6-flow-t"><span class="v6-mono-badge b-warn">已封禁</span><span class="mono">' + escapeHtml(u.dst_host) + '</span></div>' +
        (subParts.length ? '<div class="v6-flow-s">' + escapeHtml(subParts.join(' · ')) + '</div>' : '') +
      '</div>' +
      '<button type="button" class="v6-mini-btn ok press" data-v6-act="lgd-undo-block" data-uid="' + escapeHtml(u.hasServerId ? u.id : '') + '" data-app-uid="' + escapeHtml(u.uid > 0 ? String(u.uid) : '') + '" data-host="' + escapeHtml(u.dst_host) + '" data-tscope="' + escapeHtml(u.target_scope || '') + '">撤销封禁</button>' +
    '</div>';
  }).join('') + '</div>') : '<div class="note" style="margin:0">暂无最近封禁操作记录（封禁追踪域名或目标 IP 后最多保留最近 10 条供一键反悔恢复）</div>';

  var wlHtml = wlList.length ? ('<div class="v6-flow-list">' + wlList.map(function (w) {
    var scopeTxt = v6WhitelistScopeLabel(w);
    var noteTxt = w.note || w.label || '';
    var ns = w.scope === 'device_host' ? 'device_host_type' : (w.scope === 'app_host' ? 'app_host_type' : (w.scope || 'host'));
    var wid = w.id || w.comboKey || (ns + '|' + (w.dst_host || '') + '|' + (w.leak_type || '') + '|' + (w.mac || '') + '|' + (w.uid > 0 ? w.uid : '') + '|' + (w.pkg || ''));
    return '<div class="v6-flow-item" data-mkey="lgwl-' + escapeHtml(wid) + '">' +
      '<div class="v6-flow-main">' +
        '<div class="v6-flow-t"><span class="v6-mono-badge b-acc">已忽略</span><span class="mono">' + escapeHtml(w.dst_host || '全局规则') + '</span></div>' +
        '<div class="v6-flow-s">' + escapeHtml(scopeTxt + (noteTxt ? ' · ' + noteTxt : '')) + '</div>' +
      '</div>' +
      '<button type="button" class="v6-mini-btn dan press" data-v6-act="lgd-wl-remove" data-wid="' + escapeHtml(wid) + '">移除</button>' +
    '</div>';
  }).join('') + '</div>') : '<div class="note" style="margin:0">暂无已忽略的白名单规则（可在下方任意记录点「忽略误报」按粒度添加）</div>';

  return '<div style="display:grid;gap:10px">' +
    '<div><div class="note" style="margin:0 0 6px;font-weight:700;color:var(--text-2)">最近封禁记录（最多 10 条）</div>' + undoHtml + '</div>' +
    '<div><div class="note" style="margin:0 0 6px;font-weight:700;color:var(--text-2)">已忽略误报白名单（共 ' + wlList.length + ' 项）</div>' + wlHtml + '</div>' +
  '</div>';
}

function v6LeakSummaryInnerHtml() {
  var lg = V6.lg;
  if (lg.readErr) return '<span>安检读取失败' + (lg.loadedAt ? ' · 已保留上次记录' : '') + '</span>';
  if (!lg.loadedAt && !lg.events.length) return '<span>等待安检记录…</span>';
  if (lg.detailDirty) return '<span>正在同步安检记录…</span>';
  var curCnt = Array.isArray(lg.events) ? lg.events.length : 0;
  var wlCnt = Math.max(lg.whitelist ? lg.whitelist.length : 0, Math.round(num(lg.whitelist_count, 0)));
  var blkCnt = Math.max(0, Math.round(num(lg.blocked_domains, 0)));
  var hitExtra = (curCnt > 0 && num(lg.total_hits) > curCnt) ? ('（共触发 ' + num(lg.total_hits) + ' 次）') : '';
  return '<span>当前有效记录 <b class="' + (curCnt > 0 ? 'bad' : '') + '">' + curCnt + '</b> 条' + hitExtra +
    ' · 涉及 <b>' + (curCnt > 0 ? num(lg.affected_devices) : 0) + '</b> 个来源 · 已封禁 <b>' + blkCnt + '</b> 个追踪目标' +
    (wlCnt > 0 ? (' · 已忽略 <b>' + wlCnt + '</b> 项白名单') : '') + '</span>';
}

// Keep less-used filter and device choices out of the reading flow.
// Existing <details> state and scroll handlers are shared with the other panes.
function v6FocusOptions(key, title, summary, body) {
  return '<details class="v6-adv-fold focus-options" data-v6-fold="' + key + '"' + (V6.advOpen[key] ? ' open' : '') + '>' +
    '<summary><span>' + title + '</span><span class="v6-adv-r"><span>' + escapeHtml(summary) +
      '</span><span class="v6-adv-chev">' + v6Svg('chev') + '</span></span></summary>' +
    '<div class="v6-adv-body">' + body + '</div>' +
  '</details>';
}

function v6FocusFilterLabel() {
  var filters = document.querySelector('[data-v6-fold="focusFilter"]');
  if (!filters) return;
  var names = $$('.lgd-tchip.on', filters).map(function (b) { return b.textContent; });
  filters.querySelector('.v6-adv-r > span').textContent = names.join(' · ');
}

function v6RenderPrivacySubviewHtml() {
  var lg = V6.lg;
  var undoCnt = Math.max(0, Math.round(num(lg.undo_count, lg.undo_stack ? lg.undo_stack.length : 0)));
  var wlCnt = Math.max(lg.whitelist ? lg.whitelist.length : 0, Math.round(num(lg.whitelist_count, 0)));
  var originTypes = [
    ['ALL', '全部来源'],
    ['host', '本机应用'],
    ['hotspot', '热点设备']
  ];
  var filterTypes = [
    ['ALL', '全部类别'],
    ['PHONE', '手机/证件'],
    ['DEVICE_ID', '设备指纹'],
    ['GPS', '精准定位'],
    ['MAC_ADDR', '网卡地址'],
    ['TOKEN', '账号/凭据'],
    ['OTHER', '其他明文']
  ];
  var focus = typeof focusLayout === 'function' && focusLayout();
  var picked = [];
  var originChipsHtml = originTypes.map(function (ot) {
    var on = (lg.originFilter || 'ALL') === ot[0];
    if (on) picked.push(ot[1]);
    return '<button type="button" class="lgd-tchip' + (on ? ' on' : '') + '" data-v6-act="lgd-origin-filter" aria-pressed="' + on + '" data-origin="' + ot[0] + '">' + ot[1] + '</button>';
  }).join('');
  var chipsHtml = filterTypes.map(function (ft) {
    var on = (lg.typeFilter || 'ALL') === ft[0];
    if (on) picked.push(ft[1]);
    return '<button type="button" class="lgd-tchip' + (on ? ' on' : '') + '" data-v6-act="lgd-filter" aria-pressed="' + on + '" data-type="' + ft[0] + '">' + ft[1] + '</button>';
  }).join('');

  var controls = '<div class="lgd-type-chips">' + originChipsHtml + '</div>' +
    '<div class="lgd-type-chips">' + chipsHtml + '</div>';
  var search = '<label class="lgd-search-mini">' + ico('search') + '<input id="lgd-q" type="search" placeholder="搜索应用名、设备名、域名或明文内容" value="' + escapeHtml(lg.q) + '" autocomplete="off"></label>';
  return '<div class="sgrp scard glass open" id="v6-leakguard-card">' +
    '<div class="sgrp-h scard-h scard-head">' +
      gi('red', 'eye') +
      '<span class="tx"><b>隐私明文安检 <span id="lgd-stream-mode">' + v6StreamModeBadgeHtml() + '</span></b><small>' + (focus ? '检查本机和热点的明文请求，不安装证书或解密 HTTPS' : '不安装证书、不解密 HTTPS，实时抓出本机与热点裸奔发送敏感信息的明文请求') + '</small></span>' +
      '<div id="lgd-head-acts">' +
        (undoCnt > 0 ? '<button type="button" class="v6-mini-btn warn press" data-v6-act="lgd-undo-block">撤销 (' + undoCnt + ')</button>' : '') +
        '<button type="button" class="v6-mini-btn press" data-v6-act="lgd-refresh">刷新</button>' +
        '<button type="button" class="v6-mini-btn dan press" data-v6-act="lgd-clear">清空</button>' +
      '</div>' +
    '</div>' +
    '<div class="v6-scard-body">' +
      '<div class="lgd-summary-line" id="lgd-summary-line">' +
        v6LeakSummaryInnerHtml() +
      '</div>' +
      '<details class="v6-adv-fold" data-v6-fold="lgCfg"' + (V6.advOpen.lgCfg ? ' open' : '') + '>' +
        '<summary><span>' + (focus ? '通知与保留' : '手机通知提醒与保留条数设置') + '</span><span class="v6-adv-r"><span>' + (lg.notify_enabled ? '通知已开' : '通知已关') + ' · 保留 ' + lg.capacity + ' 条</span><span class="v6-adv-chev">' + v6Svg('chev') + '</span></span></summary>' +
        '<div class="v6-adv-body">' +
          '<div class="lgd-ctrl-bar">' +
            '<div class="lgd-switches">' +
              '<div class="lgd-sw-row"><span>发现明文泄露时发系统通知<small>受本机系统通知设置控制，提醒不含泄露原文</small></span>' + toggle(lg.notify_enabled, 'data-v6-tog="lgd-notify" aria-label="发现明文泄露时发系统通知"') + '</div>' +
            '</div>' +
            '<div class="lgd-cfg-box">' +
              '<div class="v6-num-grid">' +
                '<label class="v6-num-field"><span>最多保留记录数</span><span class="v6-num-box"><input id="lgd-cap-inp" type="number" min="10" max="2000" step="10" inputmode="numeric" value="' + lg.capacity + '"><span class="u">条</span></span></label>' +
                '<label class="v6-num-field"><span>同类重复提醒间隔</span><span class="v6-num-box"><input id="lgd-cd-inp" type="number" min="0" max="86400" step="30" inputmode="numeric" value="' + lg.cooldown_sec + '"><span class="u">秒</span></span></label>' +
              '</div>' +
              '<div class="lgd-cfg-acts"><button type="button" class="btn sm pri press" data-v6-act="lgd-save-cfg">保存通知设置</button></div>' +
            '</div>' +
          '</div>' +
        '</div>' +
      '</details>' +
      '<details class="v6-adv-fold" data-v6-fold="lgGuard"' + (V6.advOpen.lgGuard ? ' open' : '') + '>' +
        '<summary><span>' + (focus ? '恢复与白名单' : '误封恢复与忽略白名单管理') + '</span><span class="v6-adv-r"><span id="lgd-guard-cnt">可撤销 ' + undoCnt + ' 条 · 白名单 ' + wlCnt + ' 项</span><span class="v6-adv-chev">' + v6Svg('chev') + '</span></span></summary>' +
        '<div class="v6-adv-body" id="lgd-guard-body">' + v6RenderLeakGuardManagerBodyHtml() + '</div>' +
      '</details>' +
      (focus ? v6FocusOptions('focusFilter', '筛选记录', picked.join(' · '), controls) + search :
        '<div class="lgd-type-chips">' + originChipsHtml + '</div><div class="lgd-filter-bar">' +
          '<div class="lgd-type-chips">' + chipsHtml + '</div>' + search + '</div>') +
      '<div class="lgd-stream" id="lgd-stream-list">' + v6LeakStreamHtml() + '</div>' +
    '</div>' +
  '</div>';
}

/* ═════════════════════ Sub-Tab 4: 连接排障 (异常连接清理 + 卡顿抓拍归因 · 配置备份收口至设置页) ═════════════════════ */
function v6RenderScalpelCardHtml() {
  var sc = V6.scalpel;
  var hsActive = v6IsHotspotActive();
  var hsConns = v6HotspotFlowCount();
  var hostConns = v6HostFlowCount();
  var roster = v6DeviceRoster();
  var focus = typeof focusLayout === 'function' && focusLayout();
  var onlineDevs = hsActive && roster ? roster.filter(function (d) { return d && d.online; }) : [];
  if (!focus) onlineDevs = onlineDevs.slice(0, 10);
  var devJumpHtml = onlineDevs.length ? onlineDevs.map(function (d) {
    return '<button type="button" class="v6-dev-pill press" data-mkey="scdev-' + escapeHtml(d.mac) + '" data-v6-act="open-scalpel" data-scope="hotspot" data-mac="' + escapeHtml(d.mac) + '" data-ip="' + escapeHtml(d.ip || '') + '" data-name="' + escapeHtml(d.name) + '">' +
      v6Svg('scalpel') + '<span>' + escapeHtml(d.name) + '</span>' +
    '</button>';
  }).join('') : '<span class="note">' + (!hsActive
    ? (hsConns === '—' ? '热点状态待确认' : '当前热点未开启（仍可清理本机应用活跃连接）')
    : roster ? '当前暂无在线热点设备' : '设备列表待刷新') + '</span>';

  var targets = '<div class="v6-dev-pills">' + devJumpHtml + '</div>';
  if (focus) {
    var link = function (scope, label, status) {
      return '<button type="button" class="focus-destination press" data-v6-act="open-scalpel" data-scope="' + scope + '">' +
        '<b>' + label + '</b><span>' + status + '</span>' + ico('right') + '</button>';
    };
    return '<section id="v6-card-scalpel" class="focus-connections">' +
      '<div class="scard-head">' + gi('blue', 'scalpel') + '<b>连接管理</b></div>' +
      link('hotspot', '热点设备连接', hsConns + ' 条') + link('host', '本机应用连接', hostConns + ' 条') +
      link('all', '管理全网连接', '冻结中 ' + num(sc.activeRulesCount) + ' 条') +
      (onlineDevs.length ? v6FocusOptions('focusDevices', '按设备查看', '在线 ' + onlineDevs.length + ' 台', targets) : targets) +
      '<div class="note">可单独断开连接或冻结 15 分钟。</div></section>';
  }
  return '<div class="sgrp scard glass open" id="v6-card-scalpel">' +
    '<div class="sgrp-h scard-h scard-head">' +
      gi('blue', 'scalpel') +
      '<span class="tx"><b>异常连接手术刀</b><small>不断开整机网络，正交管理热点设备与本机应用连接，支持冻结 15 分钟</small></span>' +
    '</div>' +
    '<div class="v6-scard-body">' +
      '<div class="v6-kpi-row">' +
        '<div class="v6-kpi is-ok"><span>热点设备连接</span><b>' + hsConns + '<small>条</small></b></div>' +
        '<div class="v6-kpi is-acc"><span>本机应用连接</span><b>' + hostConns + '<small>条</small></b></div>' +
        '<div class="v6-kpi ' + (sc.activeRulesCount > 0 ? 'is-warn' : '') + '"><span>15分钟冻结中</span><b>' + num(sc.activeRulesCount) + '<small>条</small></b></div>' +
      '</div>' +
      '<div><div class="note" style="margin:0 0 6px">点选在线热点设备单独查看连接：</div>' + targets + '</div>' +
      '<div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px">' +
        '<button type="button" class="btn sec press" data-v6-act="open-scalpel" data-scope="host" data-mac="" data-ip="" data-name="">管理本机连接 (' + hostConns + ')</button>' +
        '<button type="button" class="btn pri press" data-v6-act="open-scalpel" data-scope="all" data-mac="" data-ip="" data-name="">管理全网连接</button>' +
      '</div>' +
    '</div>' +
  '</div>';
}

/* ── 黑匣子四维人话归因字典与证据格式器 ── */
var V6_BB_DIMS = {
  uplink_saturated: { key: 'uplink_saturated', label: '手机上行占满', cls: 'b-warn' },
  cell_jitter:      { key: 'cell_jitter',      label: '基站信号抖动', cls: 'b-acc' },
  device_hog:       { key: 'device_hog',       label: '设备大流量抢网', cls: 'b-pur' },
  thermal_throttle: { key: 'thermal_throttle', label: '发热温控降速', cls: 'b-bad' }
};

function v6BlackboxDim(inc) {
  inc = inc || {};
  var rawDim = String(inc.dimension || inc.cause_dim || inc.root_cause || inc.cause || inc.category || '').toLowerCase().trim();
  if (V6_BB_DIMS[rawDim]) return V6_BB_DIMS[rawDim];
  var rLow = String(inc.reason || '').toLowerCase().trim();
  if (V6_BB_DIMS[rLow]) return V6_BB_DIMS[rLow];
  var zhText = String(inc.verdict_zh || '') + ' ' + String(inc.root_cause_zh || '') + ' ' + String(inc.culprit_device || '');
  if (num(inc.thermal_stage, 0) >= 2 || num(inc.temp_c, 0) >= 45 || /thermal|温控|过热|降温/.test(rLow + ' ' + zhText)) {
    return V6_BB_DIMS.thermal_throttle;
  }
  if (num(inc.uplink_util_pct, 0) >= 80 || num(inc.up_util_pct, 0) >= 80 || /uplink|上行占满|上行拥塞/.test(rLow + ' ' + zhText)) {
    return V6_BB_DIMS.uplink_saturated;
  }
  if (inc.culprit_is_hog === false || (!inc.culprit_mac && (rLow === 'rtt_spike' || /基站|空口|切站|信号|cell|nr|lte|pci/i.test(zhText)))) {
    return V6_BB_DIMS.cell_jitter;
  }
  return V6_BB_DIMS.device_hog;
}

function v6BlackboxVerdictZh(inc, dim) {
  inc = inc || {};
  if (inc.verdict_zh && String(inc.verdict_zh).trim()) return String(inc.verdict_zh).trim();
  if (inc.root_cause_zh && String(inc.root_cause_zh).trim()) return String(inc.root_cause_zh).trim();
  var r = String(inc.reason || '').trim();
  var rl = r.toLowerCase();
  if (rl === 'rtt_and_bw_spike') return '热点带宽瞬时跑满引发排队延迟抬升';
  if (rl === 'bw_saturated') return '热点总带宽瞬时占满，已触发平滑限流保护';
  if (rl === 'rtt_spike') return (dim && dim.key === 'cell_jitter') ? '手机蜂窝基站信号波动引起短暂跳 Ping' : '无线链路或上游网络出现短暂延迟抬升';
  if (rl === 'uplink_saturated') return '手机蜂窝上行带宽占满引起确认包排队';
  if (rl === 'cell_jitter') return '手机蜂窝基站切站或弱信号引起空口抖动';
  if (rl === 'device_hog') return '连接设备突发大流量下载抢占网速';
  if (rl === 'thermal_throttle') return '手机机身偏热触发温控保护降载';
  if (r && /[\u4e00-\u9fa5]/.test(r)) return r;
  if (dim && dim.key === 'thermal_throttle') return '手机温度偏高触发温控降载保护';
  if (dim && dim.key === 'uplink_saturated') return '手机蜂窝上行通道占满引起延迟抬升';
  if (dim && dim.key === 'cell_jitter') return '蜂窝基站空口抖动引起短暂延迟波动';
  return '突发流量拥塞引起延迟抬升';
}

function v6BlackboxEvidenceLine(inc, dim) {
  inc = inc || {};
  var peakRtt = num(inc.peak_rtt_ms, inc.rtt_ms);
  var dRtt = num(inc.delta_rtt_ms);
  var rttTail = peakRtt > 0
    ? ('峰值 ' + peakRtt.toFixed(1) + ' ms' + (dRtt > 0 ? ' (+' + dRtt.toFixed(1) + ' ms)' : ''))
    : (num(inc.jitter_ms) > 0 ? ('抖动 ' + num(inc.jitter_ms).toFixed(1) + ' ms') : '');
  var isNonHog = (inc.culprit_is_hog === false) ||
    (inc.culprit_is_hog === undefined && (dim.key === 'cell_jitter' || dim.key === 'thermal_throttle') && !v6ValidMac(inc.culprit_mac));

  if (isNonHog) {
    var evParts = [];
    var presetEv = String(inc.evidence_zh || inc.signal_evidence_zh || inc.env_evidence || '').trim();
    if (presetEv) {
      evParts.push(presetEv);
    } else {
      var sigObj = (inc.signal && typeof inc.signal === 'object') ? inc.signal : inc;
      var ratBand = [sigObj.display_rat || sigObj.rat || '', sigObj.band || ''].filter(Boolean).join(' ');
      if (ratBand) evParts.push(ratBand);
      if (sigObj.rsrp_dbm != null && num(sigObj.rsrp_dbm, 0) !== 0) evParts.push('信号 ' + Math.round(num(sigObj.rsrp_dbm)) + ' dBm');
      if (sigObj.sinr_db != null && isFinite(parseFloat(sigObj.sinr_db))) evParts.push('SINR ' + Math.round(num(sigObj.sinr_db)) + ' dB');
      var upPct = inc.uplink_util_pct != null ? num(inc.uplink_util_pct, -1) : num(inc.up_util_pct, -1);
      if (upPct > 0) evParts.push('上行占用 ' + Math.round(upPct) + '%');
      var tc = num(inc.temp_c != null ? inc.temp_c : (inc.thermal_temp_c != null ? inc.thermal_temp_c : 0), 0);
      if (tc > 0) evParts.push('机身 ' + tc.toFixed(1) + '°C');
      var rcZh = String(inc.root_cause_zh || '').trim();
      if (!evParts.length && rcZh && rcZh !== String(inc.verdict_zh || '').trim()) evParts.push(rcZh);
      if (!evParts.length && inc.culprit_device && !v6ValidMac(inc.culprit_device)) evParts.push(String(inc.culprit_device));
      if (!evParts.length) evParts.push(dim.key === 'thermal_throttle' ? '热点手机温控降载保护生效（非连接设备抢网）' : '上游蜂窝基站空口波动（非连接设备抢网）');
    }
    if (rttTail && presetEv.indexOf('ms') < 0) evParts.push(rttTail);
    return '现场证据：' + evParts.join(' · ');
  }

  var culpritDev = inc.culprit_name || inc.culprit_device || inc.culprit_mac || '连接设备突发流量';
  var appSuffix = inc.active_app_name
    ? ('（' + inc.active_app_name + (inc.culprit_share_pct ? ' · 占 ' + Math.round(num(inc.culprit_share_pct)) + '%' : '') + '）')
    : (inc.culprit_share_pct ? ('（占 ' + Math.round(num(inc.culprit_share_pct)) + '%）') : '');
  return '主要来源：' + culpritDev + appSuffix + (rttTail ? (' · ' + rttTail) : '');
}

function v6SecondaryDimsBadgesHtml(inc, primaryKey) {
  if (!inc || !Array.isArray(inc.secondary_dims) || !inc.secondary_dims.length) return '';
  return inc.secondary_dims.map(function (sd) {
    var k = String(sd || '').toLowerCase().trim();
    var m = V6_BB_DIMS[k];
    if (!m || m.key === primaryKey) return '';
    return '<span class="v6-mono-badge">' + escapeHtml('伴随：' + m.label) + '</span>';
  }).join('');
}

function v6RenderBlackboxCardHtml() {
  var bb = V6.blackbox, mi = V6.multiIface, sb = V6.subtrees;
  var hasInc = !!(bb.incidents && bb.incidents.length);

  var latestVerdictBoxHtml = '';
  if (hasInc) {
    var inc0 = bb.incidents[0];
    var dim0 = v6BlackboxDim(inc0);
    var rawMs0 = num(inc0.ts_unix_ms, inc0.unix_ms);
    var ts0 = rawMs0 ? fmtClockTs(rawMs0) : '--:--:--';
    var vZh0 = v6BlackboxVerdictZh(inc0, dim0);
    var ev0 = v6BlackboxEvidenceLine(inc0, dim0);
    var lbl0 = String(inc0.cause_label_zh || dim0.label);
    latestVerdictBoxHtml = '<div class="v6-lat-cmp" data-mkey="bb-latest-verdict">' +
      '<div class="v6-lat-top">' +
        '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">' +
          '<b>最近一次卡顿结论</b>' +
          '<span class="v6-mono-badge ' + dim0.cls + '">' + escapeHtml(lbl0) + '</span>' +
          v6SecondaryDimsBadgesHtml(inc0, dim0.key) +
        '</div>' +
        '<span class="v6-mono-badge mono">' + escapeHtml(ts0) + '</span>' +
      '</div>' +
      '<div style="font-size:13px;font-weight:650;color:var(--text-1);margin-top:5px;line-height:1.45">' + escapeHtml(vZh0) + '</div>' +
      '<div class="note" style="margin:3px 0 0">' + escapeHtml(ev0) + '</div>' +
    '</div>';
  }

  var seenBbKeys = {};
  var incHtml = hasInc ? ('<div class="v6-flow-list">' + bb.incidents.slice(0, 5).map(function (inc, idx) {
    var dim = v6BlackboxDim(inc);
    var rawMs = num(inc.ts_unix_ms, inc.unix_ms);
    var ts = rawMs ? fmtClockTs(rawMs) : '--:--:--';
    var verdictZh = v6BlackboxVerdictZh(inc, dim);
    var subEvidence = v6BlackboxEvidenceLine(inc, dim);
    var dimLbl = String(inc.cause_label_zh || dim.label);
    var canLocate = v6ValidMac(inc.culprit_mac) && (inc.culprit_is_hog === true || (inc.culprit_is_hog !== false && dim.key !== 'cell_jitter' && dim.key !== 'thermal_throttle'));
    var bbKey = String(inc.id || inc.incident_id || ((rawMs || inc.ts || '') + '|' + dim.key + '|' + (inc.culprit_mac || inc.reason || '')));
    if (!bbKey || seenBbKeys[bbKey]) bbKey += '#' + idx;
    seenBbKeys[bbKey] = 1;
    return '<div class="v6-flow-item" data-mkey="bbinc-' + escapeHtml(bbKey) + '">' +
      '<div class="v6-flow-main">' +
        '<div class="v6-flow-t">' +
          '<span class="v6-mono-badge mono">' + escapeHtml(ts) + '</span>' +
          '<span class="v6-mono-badge ' + dim.cls + '">' + escapeHtml(dimLbl) + '</span>' +
          v6SecondaryDimsBadgesHtml(inc, dim.key) +
          '<span>' + escapeHtml(verdictZh) + '</span>' +
        '</div>' +
        '<div class="v6-flow-s">' + escapeHtml(subEvidence) + '</div>' +
      '</div>' +
      (canLocate ? '<button type="button" class="v6-mini-btn press" data-jump-mac="' + escapeHtml(inc.culprit_mac) + '">定位设备</button>' : '') +
    '</div>';
  }).join('') + '</div>') : '<div class="lgd-summary-line"><span style="display:inline-flex;align-items:center;gap:7px"><span class="v6-dot ok"></span><span>当前列表没有卡顿记录，采样不足时也可能为空</span></span></div>';

  var interfaces = v6MultiIfaceReading(mi);
  var focus = typeof focusLayout === 'function' && focusLayout();
  var jitter = v6CurrentJitter(bb);
  var rttKpiHtml = jitter == null
    ? '<div class="v6-kpi"><span>上游抖动</span><b style="font-size:13px;color:var(--text-3);font-weight:650">等待连续样本</b></div>'
    : '<div class="v6-kpi ' + (jitter > 25 ? 'is-warn' : 'is-ok') + '"><span>当前延迟波动</span><b>' + jitter.toFixed(1) + '<small>ms</small></b></div>';

  return '<div class="sgrp scard glass open" id="v6-card-blackbox">' +
    '<div class="sgrp-h scard-h scard-head">' +
      gi('purple', 'heart') +
      '<span class="tx"><b>' + (focus ? '卡顿与多网状态' : '卡顿抓拍与多网状态') + '</b><small>根据流量、延迟和温度样本分析可能原因</small></span>' +
      '<div style="display:inline-flex;gap:6px;flex-wrap:wrap">' +
        '<button type="button" class="v6-mini-btn press" data-v6-act="bb-sample">检测</button>' +
        (hasInc ? '<button type="button" class="v6-mini-btn dan press" data-v6-act="bb-clear">清空</button>' : '') +
      '</div>' +
    '</div>' +
    '<div class="v6-scard-body">' +
      '<div class="v6-kpi-row">' +
        rttKpiHtml +
        '<div class="v6-kpi ' + (hasInc ? 'is-warn' : '') + '"><span>' + (focus ? '卡顿记录' : '列表内卡顿事件') + '</span><b>' + (bb.incidents || []).length + '<small>次</small></b></div>' +
        '<div class="v6-kpi is-acc"><span>三档网速配比</span><b>' + sb.tier1_pct + '/' + sb.tier2_pct + '/' + sb.tier3_pct + '</b></div>' +
      '</div>' +
      latestVerdictBoxHtml +
      incHtml +
      '<details class="v6-adv-fold" data-v6-fold="bbNet"' + (V6.advOpen.bbNet ? ' open' : '') + '>' +
        '<summary><span>多网接口与代理防环详情</span><span class="v6-adv-r"><span>' + interfaces.summary + '</span><span class="v6-adv-chev">' + v6Svg('chev') + '</span></span></summary>' +
        '<div class="v6-adv-body">' +
          '<div class="v6-thermo-flags">' +
            '<span class="v6-mono-badge ' + (interfaces.current ? 'b-acc' : 'b-warn') + '">' + escapeHtml(interfaces.targets) + '</span>' +
            (interfaces.current && mi.primary_downstream && mi.lan_fastlane_gbps ? '<span class="v6-mono-badge b-acc">局域网互传目标 ' + mi.lan_fastlane_gbps + ' Gbps</span>' : '') +
            '<span class="v6-mono-badge ' + interfaces.cls + '">本机 VPN 防环 · ' + interfaces.vpn + '</span>' +
            (interfaces.current && mi.dual_band_or_mlo ? '<span class="v6-mono-badge b-acc">双频或多链路</span>' : '') +
            (interfaces.current && mi.usb_tether_active ? '<span class="v6-mono-badge b-acc">检测到 USB 共享</span>' : '') +
          '</div>' +
          '<div style="display:flex;justify-content:flex-end">' +
            '<button type="button" class="v6-mini-btn press" data-v6-act="subtrees-sync">重新同步底层分流规则</button>' +
          '</div>' +
        '</div>' +
      '</details>' +
    '</div>' +
  '</div>';
}

function v6RenderSubviewHtml() {
  if (V6.subtab === 'host') {
    return v6RenderHostSubviewHtml();
  }
  if (V6.subtab === 'privacy') {
    return v6RenderPrivacySubviewHtml();
  }
  if (V6.subtab === 'troubleshoot') {
    return '<div class="v6-grid cols-2">' +
      v6RenderScalpelCardHtml() +
      v6RenderBlackboxCardHtml() +
    '</div>';
  }
  if (typeof focusLayout === 'function' && focusLayout()) {
    return '<div class="focus-rules">' +
      v6RenderExpressCardHtml() + v6RenderLeashCardHtml() + v6RenderThermoCardHtml() +
      v6RenderLatencyCompareHtml() + '</div>';
  }
  return '<div class="v6-grid cols-2">' +
    v6RenderExpressCardHtml() +
    v6RenderLeashCardHtml() +
    '</div>' +
    v6RenderThermoCardHtml();
}

/* ═════════════════════ 页面主渲染、弹簧分段器切换与跨页面跳转契约 ═════════════════════ */
function renderVectorPage(anim1) {
  var p = document.getElementById('p-vector');
  if (!p) return;
  var focus = typeof focusLayout === 'function' && focusLayout();
  // These two forms move between their own surfaces and expandable rows.
  // Restore only their unsent values and only against an unchanged readback.
  var reflow = p.firstElementChild && p.firstElementChild.classList.contains('focus-guard') !== focus;
  var drafts = reflow ? $$('#v6-ul-grace, #v6-ul-kbps, #v6-th-t1, #v6-th-t2', p).filter(function (input) {
    return input.getAttribute('data-dirty') === '1';
  }) : [];
  var html = '<div class="wrap v6-shell' + (focus ? ' focus-guard' : '') + '">' +
    '<div id="v6-hero-mount"' + (focus ? (fusionLayout() ? ' class="fd-hero"' : ' class="focus-surface"') : '') + '>' + v6RenderHeroCardHtml() + '</div>' +
    '<div id="v6-nav-mount">' + v6RenderMainSegHtml() + '</div>' +
    '<div id="v6-subview-mount" class="v6-shell' + (focus ? ' focus-surface' : '') + '">' + v6RenderSubviewHtml() + '</div>' +
  '</div>';
  if (!anim1 && p.firstElementChild) morph(p, html);
  else p.innerHTML = html;
  drafts.forEach(function (old) {
    var input = document.getElementById(old.id);
    if (input && !input.disabled && input.defaultValue === old.getAttribute('data-dirty-base') && input.value !== old.value) {
      markDirtyInput(input);
      input.value = old.value;
    }
  });
  if (typeof placeSegs === 'function') placeSegs(p);
  v6MarkLeakGuardSeen();
  v6SyncHostPollTimer();
  if (anim1 && typeof stagger === 'function') stagger($('.v6-shell', p));
}

// 沿用前台已有的时间检查，健康帧过期时重绘一次。
function v6RefreshHealthAge() {
  if (V6.healthDeadline && Date.now() > V6.healthDeadline) v6RefreshHeroDom();
}

function v6RefreshHeroDom() {
  var m = document.getElementById('v6-hero-mount');
  if (!m || S.page !== 'vector') return;
  var nextHtml = v6RenderHeroCardHtml();
  if (m.firstElementChild && m._v6LastHtml === nextHtml) return;
  m._v6LastHtml = nextHtml;
  morph(m, nextHtml);
}

function v6RefreshLeakRows() {
  var list = document.getElementById('lgd-stream-list');
  if (list) {
    morph(list, v6LeakStreamHtml());
    v6MarkLeakGuardSeen();
  }
}

function v6RefreshActiveSubviewDom() {
  if (S.page !== 'vector') return;
  var ae = document.activeElement;
  // 域名编辑器以固定 ID 保留输入，仍须刷新防火墙权限与同步提示。其他输入框只刷新列表。
  if (ae && ae.tagName === 'INPUT' && ae.closest('#p-vector') && ae.id !== 'v6-host-dom-inp') {
    if (V6.subtab === 'privacy') {
      v6RefreshLeakRows();
      var gb = document.getElementById('lgd-guard-body');
      if (gb) morph(gb, v6RenderLeakGuardManagerBodyHtml());
      var lg = V6.lg;
      var undoCnt = Math.max(0, Math.round(num(lg.undo_count, lg.undo_stack ? lg.undo_stack.length : 0)));
      var wlCnt = Math.max(lg.whitelist ? lg.whitelist.length : 0, Math.round(num(lg.whitelist_count, 0)));
      var gc = document.getElementById('lgd-guard-cnt');
      if (gc) gc.textContent = '可撤销 ' + undoCnt + ' 条 · 白名单 ' + wlCnt + ' 项';
      var sl = document.getElementById('lgd-summary-line');
      if (sl) {
        var nextSumHtml = v6LeakSummaryInnerHtml();
        if (!sl.firstElementChild || sl._v6LastHtml !== nextSumHtml) {
          sl._v6LastHtml = nextSumHtml;
          if (sl.firstElementChild && typeof morph === 'function') morph(sl, nextSumHtml);
          else sl.innerHTML = nextSumHtml;
        }
      }
      var ha = document.getElementById('lgd-head-acts');
      if (ha) {
        morph(ha, (undoCnt > 0 ? '<button type="button" class="v6-mini-btn warn press" data-v6-act="lgd-undo-block">撤销 (' + undoCnt + ')</button>' : '') +
          '<button type="button" class="v6-mini-btn press" data-v6-act="lgd-refresh">刷新</button>' +
          '<button type="button" class="v6-mini-btn dan press" data-v6-act="lgd-clear">清空</button>');
      }
    } else if (V6.subtab === 'host' && ae.id === 'v6-host-q') {
      var hl = document.getElementById('v6-host-dynamic-list');
      if (hl) {
        var nextInner = V6.host.mode === 'traffic'
          ? v6RenderHostTrafficRankHtml()
          : (V6.host.mode === 'power' ? v6RenderHostPowerListHtml() : v6RenderHostLiveListHtml());
        morph(hl, nextInner);
      }
    }
    return;
  }
  var sub = document.getElementById('v6-subview-mount');
  if (sub) {
    /* 备份内部 .seg 滑块坐标以防 morph 清空内联 transform 后丢失过渡基线 */
    var segSnaps = [];
    $$('.seg', sub).forEach(function (sg) {
      var th = $('.thumb', sg);
      if (th && th.style.transform) {
        segSnaps.push({ id: sg.getAttribute('data-seg'), w: th.style.width, tf: th.style.transform, lx: th._lx });
      }
    });
    morph(sub, v6RenderSubviewHtml());
    v6MarkLeakGuardSeen();
    var restored = [];
    segSnaps.forEach(function (sn) {
      var sg2 = sub.querySelector('.seg[data-seg="' + sn.id + '"]');
      var th2 = sg2 && $('.thumb', sg2);
      if (th2) {
        th2.style.transition = 'none';
        th2.style.width = sn.w;
        th2.style.transform = sn.tf;
        th2._lx = sn.lx;
        restored.push(th2);
      }
    });
    if (restored.length) {
      // 同一子页的滑块统一提交过渡起点，避免每写一个坐标就同步布局一次。
      void sub.offsetWidth;
      restored.forEach(function (th) { th.style.transition = ''; });
    }
    if (typeof placeSegs === 'function') placeSegs(sub);
  }
}

function onEnterVectorPage() {
  if (typeof window !== 'undefined' && window.__pendingV6Subtab) {
    var pend = window.__pendingV6Subtab;
    window.__pendingV6Subtab = null;
    openV6Subtab(pend.tab, pend.opts);
  }
  if (V6.apiSupported.lg) v6LoadLeakGuard();
  if (V6.apiSupported.v6) v6LoadCockpitAll();
  if (!KSU) v6StartLeakGuardSSE();
  if (V6.subtab === 'host') {
    v6EnsureHostModeLoaded(false);
  } else {
    v6SyncHostPollTimer();
  }
}

/* 跨页面统一跳转契约：供设备页、应用页、统计页一键跳入「本机守护」或任意子分区 */
function openV6Subtab(tab, opts) {
  var nextTab = ['escort', 'host', 'privacy', 'troubleshoot'].indexOf(tab) >= 0 ? tab : 'escort';
  var hm = typeof opts === 'string' ? opts : (opts && (opts.hostMode || opts.mode || opts.submode));
  if (hm && ['live', 'traffic', 'power', 'firewall'].indexOf(hm) >= 0) {
    V6.host.mode = hm;
    LS.set('hnc6.v6_host_mode', hm);
    if (!tab || tab === 'host') nextTab = 'host';
  }
  V6.subtab = nextTab;
  LS.set('hnc6.v6_subtab', nextTab);

  if (typeof S !== 'undefined' && S.page !== 'vector' && typeof go === 'function') {
    go('vector');
    v6RefreshHeroDom();
    v6RefreshNavBadges();
    v6RefreshActiveSubviewDom();
    if (nextTab === 'host') v6EnsureHostModeLoaded(false);
    else v6SyncHostPollTimer();
  } else {
    v6RefreshHeroDom();
    v6RefreshNavBadges();
    v6RefreshActiveSubviewDom();
    if (nextTab === 'host') v6EnsureHostModeLoaded(false);
    else v6SyncHostPollTimer();
  }
  if (opts && opts.openScalpel) {
    var scDom = ['all', 'hotspot', 'host'].indexOf(opts.openScalpel) >= 0 ? opts.openScalpel : 'all';
    setTimeout(function () { openScalpelDrawer('', '', '', scDom); }, 40);
  }
}
if (typeof window !== 'undefined') window.openV6Subtab = openV6Subtab;

function v6FocusPrivacyPanel() {
  openV6Subtab('privacy');
  setTimeout(function () {
    var el = document.getElementById('v6-leakguard-card');
    if (el && el.scrollIntoView) el.scrollIntoView({ behavior: motionOn() ? 'smooth' : 'auto', block: 'start' });
  }, 60);
}
var v6ScrollToLeakGuard = v6FocusPrivacyPanel;

/* ═════════════════════ FlowScalpel 正交双域连接清理抽屉（支持全部 / 热点设备 / 本机应用切换） ═════════════════════ */
function v6FilteredScalpelDrawerFlows() {
  var isDevScoped = !!(V6.scalpel.scopeMac || V6.scalpel.scopeIp);
  var src = Array.isArray(V6.scalpel.drawerFlows) ? V6.scalpel.drawerFlows : [];
  var domScope = isDevScoped ? 'hotspot' : (V6.scalpel.scopeDomain || 'all');
  var pf = V6.scalpel.protoFilter || 'ALL';
  var q = String(V6.scalpel.q || '').trim().toLowerCase();
  return src.filter(function (f) {
    if (domScope !== 'all' && f.scope !== domScope) return false;
    if (pf === 'TCP' && f.proto !== 'tcp') return false;
    if (pf === 'UDP' && f.proto !== 'udp') return false;
    if (pf === 'FROZEN' && !f.frozen) return false;
    if (!q) return true;
    var srcEp = v6FmtHostPort(f.src_ip, f.sport);
    var dstEp = v6FmtHostPort(f.dst_ip, f.dport);
    var hay = (f.devName + ' ' + (f.pkg || '') + ' ' + f.app_name + ' ' + f.dst_host + ' ' + srcEp + ' ' + dstEp + ' ' + f.src_ip + ' ' + f.dst_ip + ' ' + f.protoBadge).toLowerCase();
    return hay.indexOf(q) >= 0;
  });
}

function v6CachedFlowNote() {
  var sc = V6.scalpel, mac = sc.scopeMac;
  var cached = mac && S.conn && S.conn[mac], d = mac && devBy(mac);
  var age = cached && Date.now() - cached.at;
  if (!cached || !(age >= 0 && age <= 15000) || !d || !d.online || S.devicesStale || S.rulesStale ||
      !cached.ip || cached.ip !== d.ip || (sc.scopeIp && sc.scopeIp !== d.ip) || !!d.sim !== cached.sim) return '';
  var r = cached.r;
  if (!r || r.readable === false || !Array.isArray(r.conns) || !r.conns.length ||
      (r.mac && String(r.mac).toLowerCase() !== mac)) return '';
  return '<div class="note warn">上次读取的连接 · 仅供参考</div>' +
    r.conns.slice(0, 8).map(function (c) {
      if (!c || typeof c !== 'object') return '';
      return '<div class="v6-tuple-row"><div class="ep">' + escapeHtml((c.name || c.app || '') + ' ' +
        v6FmtHostPort(c.dst || c.dst_ip, v6FlowNumber(c.dport, 65535, 0))) + '</div></div>';
    }).join('');
}

function v6ScalpelListHtml() {
  var hasDrawerArr = Array.isArray(V6.scalpel.drawerFlows);
  var list = v6FilteredScalpelDrawerFlows();
  if (V6.scalpel.loading && !hasDrawerArr && !list.length) {
    return '<div class="empty">正在读取实时活跃连接…</div>';
  }
  if (V6.scalpel.err) {
    return '<div class="note err">' + escapeHtml(V6.scalpel.err) + '</div>' + v6CachedFlowNote();
  }
  var partial = V6.scalpel.drawerPartial ? '<div class="note warn">仅能读取部分连接，请核对系统权限和采样范围</div>' : '';
  if (!list.length && partial) return partial;
  if (!list.length) {
    return '<div class="empty">' + (V6.scalpel.scopeDomain === 'hotspot' && !v6IsHotspotActive() ? '当前热点未开启，热点连接为 0' : '当前筛选范围内没有活跃连接') + '</div>';
  }
  return partial + list.map(function (f) {
    var rxB = f.rx_bps == null ? { v: '—', u: '' } : bps(f.rx_bps);
    var txB = f.tx_bps == null ? { v: '—', u: '' } : bps(f.tx_bps);
    var pCls = f.frozen ? 'b-bad' : (f.protoBadge === 'QUIC' ? 'b-pur' : (f.proto === 'udp' ? 'b-acc' : ''));
    var dstEp = v6FmtHostPort(f.dst_ip, f.dport);
    var srcEp = v6FmtHostPort(f.src_ip, f.sport);
    var titleMain = f.app_name ? (f.app_name + (f.dst_host ? ' · ' + f.dst_host : '')) : (f.dst_host || dstEp);
    var remMin = f.frozen ? Math.max(1, Math.ceil((f.frozen_until - Date.now() / 1000) / 60)) : 0;
    var isHost = f.scope === 'host';
    var canJumpHostApp = isHost && f.uid >= 0;
    var hostJumpAttrs = canJumpHostApp
      ? (' role="button" tabindex="0" data-v6-act="host-app-open" data-uid="' + f.uid + '" data-pkg="' + escapeHtml(f.pkg || '') + '" data-name="' + escapeHtml(f.host_app_name || f.devName || '') + '" data-sys="' + (f.is_system ? '1' : '0') + '" style="cursor:pointer" title="点击打开该本机应用的联网防火墙与连接详情"')
      : '';
    var ownerBadge = !V6.scalpel.scopeMac
      ? ('<span class="v6-mono-badge ' + (isHost ? 'b-acc' : '') + (canJumpHostApp ? ' press' : '') + '"' + hostJumpAttrs + '>' + escapeHtml((isHost ? '本机 · ' : '') + f.devName) + '</span>')
      : '';
    var titleSpanHtml = canJumpHostApp
      ? ('<span class="press"' + hostJumpAttrs + '>' + escapeHtml(titleMain) + '</span>')
      : ('<span>' + escapeHtml(titleMain) + '</span>');
    var riskBadge = f.cleartext_risk === 'http_cleartext'
      ? '<span class="v6-mono-badge b-bad">HTTP明文</span>'
      : (f.cleartext_risk === 'dns_direct' ? '<span class="v6-mono-badge b-warn">直连DNS</span>' : '');

    return '<div class="v6-tuple-row" data-mkey="sc-' + escapeHtml(f.id) + '">' +
      '<div class="v6-tuple-5">' +
        '<div class="v6-tuple-primary">' +
          '<span class="v6-mono-badge mono ' + pCls + '">' + escapeHtml(f.frozen ? ('冻结剩' + remMin + '分') : f.protoBadge) + '</span>' +
          riskBadge +
          titleSpanHtml +
          ownerBadge +
        '</div>' +
        '<div class="ep">' + escapeHtml(srcEp + ' -> ' + dstEp) + (f.state && f.state !== 'ESTABLISHED' && f.state !== 'ASSURED' ? (' · ' + escapeHtml(f.state)) : '') + '</div>' +
      '</div>' +
      '<div class="v6-tuple-rate">↓ ' + rxB.v + ' ' + rxB.u + '<br>↑ ' + txB.v + ' ' + txB.u + '</div>' +
      (v6BuildScalpelCutPayload(f, 'cut_once') ?
      '<div class="v6-tuple-acts">' +
        '<button type="button" class="lgd-act-btn warn press" data-v6-act="scalpel-cut-once" data-fid="' + escapeHtml(f.id) + '">' + v6Svg('cut') + '<span>断开一次</span></button>' +
        '<button type="button" class="lgd-act-btn dan press" data-v6-act="scalpel-cut-freeze" data-fid="' + escapeHtml(f.id) + '">' + v6Svg('freeze') + '<span>冻结15分</span></button>' +
      '</div>' : '<span class="v6-mono-badge">信息不完整 · 只读</span>') +
    '</div>';
  }).join('');
}

function v6ResetScalpelScroll() {
  var listEl = document.getElementById('v6-scalpel-list') || document.querySelector('#v6-scalpel-drawer .v6-tuple-list');
  if (listEl) listEl.scrollTop = 0;
}

function v6ScalpelDrawerBodyHtml() {
  var sc = V6.scalpel;
  var isScoped = !!(sc.scopeMac || sc.scopeIp);
  var hsCnt = v6HotspotFlowCount();
  var hostCnt = v6HostFlowCount();
  var scopeTitle = isScoped
    ? ('活跃连接 · ' + (sc.devName || sc.scopeIp || sc.scopeMac))
    : (sc.scopeDomain === 'hotspot' ? '热点设备活跃连接' : (sc.scopeDomain === 'host' ? '本机应用活跃连接' : '全网活跃连接手术刀'));
  var shownCount = v6FilteredScalpelDrawerFlows().length;
  var cntPillTxt = sc.err ? '读取失败' : (sc.loading && !Array.isArray(sc.drawerFlows) && !shownCount) ? '读取中…' : ('共 ' + shownCount + ' 条');
  var pTabs = [['ALL', '全部'], ['TCP', 'TCP'], ['UDP', 'UDP / QUIC'], ['FROZEN', '冻结中']];

  return '<div class="v6-drawer-head">' +
      '<div style="min-width:0">' +
        '<div style="display:flex;align-items:center;gap:6px;font-size:15px;font-weight:750;color:var(--text-1)" id="v6-sc-title">' + v6Svg('scalpel') + '<span>' + escapeHtml(scopeTitle) + '</span></div>' +
        '<div style="font-size:11.5px;color:var(--text-3);margin-top:2px">断开指定连接，或临时限制该目标的重新连接</div>' +
      '</div>' +
      '<button type="button" class="v6-mini-btn press" data-v6-act="scalpel-close">关闭</button>' +
    '</div>' +
    (!isScoped
      ? ('<div style="margin-bottom:8px" id="v6-sc-scope-mount">' + seg('v6-sc-scope', [
          ['all', '全部 (' + v6TotalFlowCount(hsCnt, hostCnt) + ')'],
          ['hotspot', '热点设备 (' + hsCnt + ')'],
          ['host', '本机应用 (' + hostCnt + ')']
        ], sc.scopeDomain || 'all', 'small') + '</div>')
      : '') +
    '<div class="v6-drawer-subbar">' +
      '<div class="lgd-type-chips">' +
        pTabs.map(function (pt) {
          return '<button type="button" class="lgd-tchip' + (sc.protoFilter === pt[0] ? ' on' : '') + '" data-v6-act="scalpel-proto" data-proto="' + pt[0] + '">' + pt[1] + '</button>';
        }).join('') +
      '</div>' +
      '<div style="display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap">' +
        '<span class="v6-mono-badge" id="v6-sc-cnt-pill">' + cntPillTxt + '</span>' +
        (isScoped ? '<button type="button" class="v6-mini-btn pri press" data-v6-act="scalpel-all-scope">看全网</button>' : '') +
        '<button type="button" class="v6-mini-btn' + (sc.paused ? ' warn' : '') + ' press" data-v6-act="scalpel-pause">' + (sc.paused ? '已暂停刷新' : '2秒自动刷新') + '</button>' +
      '</div>' +
    '</div>' +
    '<div class="v6-drawer-tools">' +
      '<label class="lgd-search-mini" style="max-width:none;width:100%">' + ico('search') + '<input id="v6-sc-q" type="search" placeholder="搜索本机应用、设备名、域名、IP 或端口" value="' + escapeHtml(sc.q) + '" autocomplete="off"></label>' +
    '</div>' +
    '<div class="v6-tuple-list" id="v6-scalpel-list">' + v6ScalpelListHtml() + '</div>';
}

function v6RefreshScalpelDrawerList() {
  var listEl = document.getElementById('v6-scalpel-list');
  if (listEl) morph(listEl, v6ScalpelListHtml());
  var cntEl = document.getElementById('v6-sc-cnt-pill');
  if (cntEl) {
    var shownLen = v6FilteredScalpelDrawerFlows().length;
    cntEl.textContent = V6.scalpel.err ? '读取失败' : (V6.scalpel.loading && !Array.isArray(V6.scalpel.drawerFlows) && !shownLen)
      ? '读取中…'
      : ('共 ' + shownLen + ' 条');
  }
  var scopeMount = document.getElementById('v6-sc-scope-mount');
  if (scopeMount) {
    var hsCnt = v6HotspotFlowCount(), hostCnt = v6HostFlowCount();
    var bAll = scopeMount.querySelector('button[data-v="all"]');
    var bHs = scopeMount.querySelector('button[data-v="hotspot"]');
    var bHo = scopeMount.querySelector('button[data-v="host"]');
    if (bAll) bAll.textContent = '全部 (' + v6TotalFlowCount(hsCnt, hostCnt) + ')';
    if (bHs) bHs.textContent = '热点设备 (' + hsCnt + ')';
    if (bHo) bHo.textContent = '本机应用 (' + hostCnt + ')';
    if (typeof placeSegs === 'function') placeSegs(scopeMount);
  }
}

function v6FetchScalpelFlows() {
  if (!V6.scalpel.open) return Promise.resolve();
  var isDevScoped = !!(v6ValidMac(V6.scalpel.scopeMac) || v6ValidIp(V6.scalpel.scopeIp));
  var domScope = isDevScoped ? 'hotspot' : (V6.scalpel.scopeDomain || 'all');
  var isScopedReq = isDevScoped || domScope !== 'all';
  var hotspotRev = S.hotspotRev;
  var reqMac = V6.scalpel.scopeMac;
  var reqIp = V6.scalpel.scopeIp;
  var reqSeq = (V6.scalpel.reqSeq || 0) + 1;
  V6.scalpel.reqSeq = reqSeq;
  var params = { scope: domScope, limit: 200 };
  if (v6ValidMac(reqMac)) params.mac = reqMac;
  if (v6ValidIp(reqIp)) params.ip = reqIp;

  V6.scalpel.loading = true;
  return api.get(V6_API.scalpelFlows, params, { timeout: 7000 }).then(function (r) {
    if (!V6.scalpel.open || reqSeq !== V6.scalpel.reqSeq) return;
    V6.scalpel.loading = false;
    if (hotspotRev !== S.hotspotRev) return;
    if (V6.scalpel.paused && Array.isArray(V6.scalpel.drawerFlows)) return;
    if (r && r.readable === false) V6.scalpel.readable = false;
    v6ValidateFlowReply(r, domScope);
    if (isDevScoped && r.flows.some(function (f) {
      return !f || f.scope === 'host' || (reqMac && f.mac && String(f.mac).toLowerCase() !== reqMac) ||
        (reqIp && f.src_ip !== reqIp && f.dst_ip !== reqIp);
    })) throw new Error('连接归属与当前设备不符，请刷新');
    V6.scalpel.err = '';
    v6ApplyScalpelData(r, isScopedReq, true);
    v6RefreshScalpelDrawerList();
    if (S.page === 'vector') {
      v6RefreshHeroDom();
      v6RefreshNavBadges();
      if (V6.subtab === 'troubleshoot') v6RefreshActiveSubviewDom();
    }
  }).catch(function (e) {
    if (!V6.scalpel.open || reqSeq !== V6.scalpel.reqSeq) return;
    V6.scalpel.loading = false;
    if (hotspotRev !== S.hotspotRev) return;
    if (V6.scalpel.paused && Array.isArray(V6.scalpel.drawerFlows)) return;
    V6.scalpel.drawerFlows = [];
    V6.scalpel.drawerTotal = 0;
    if (!isScopedReq) V6.scalpel.readable = false;
    V6.scalpel.err = errText(e);
    v6RefreshScalpelDrawerList();
  });
}

function openScalpelDrawer(mac, ip, devName, initialScope) {
  if (typeof closeSheet === 'function' && $('#sheet') && $('#sheet').classList.contains('show')) closeSheet(0);
  V6.scalpel.scopeMac = v6ValidMac(mac) ? String(mac).toLowerCase() : '';
  V6.scalpel.scopeIp = v6ValidIp(ip) ? String(ip).trim() : '';
  if (!V6.scalpel.scopeIp && V6.scalpel.scopeMac) {
    var d0 = devBy(V6.scalpel.scopeMac);
    if (d0 && v6ValidIp(d0.ip)) V6.scalpel.scopeIp = d0.ip;
    if (!devName && d0) devName = d0.name;
  }
  V6.scalpel.devName = devName || '';
  if (V6.scalpel.scopeMac || V6.scalpel.scopeIp) {
    V6.scalpel.scopeDomain = 'hotspot';
  } else if (initialScope && ['all', 'hotspot', 'host'].indexOf(initialScope) >= 0) {
    V6.scalpel.scopeDomain = initialScope;
  } else {
    V6.scalpel.scopeDomain = 'all';
  }
  V6.scalpel.protoFilter = 'ALL';
  V6.scalpel.q = '';
  V6.scalpel.paused = false;
  V6.scalpel.loading = true;
  V6.scalpel.err = '';
  V6.scalpel.drawerFlows = null;
  V6.scalpel.drawerTotal = 0;
  V6.scalpel.open = true;

  var dr = document.getElementById('v6-scalpel-drawer');
  var sc = document.getElementById('v6-scalpel-scrim');
  var bd = document.getElementById('v6-scalpel-body');
  if (!dr || !bd) return;
  dr.hidden = false;
  bd.innerHTML = v6ScalpelDrawerBodyHtml();
  v6ResetScalpelScroll();
  if (typeof placeSegs === 'function') placeSegs(bd);
  void dr.offsetWidth;
  if (sc) sc.classList.add('show');
  dr.classList.add('show');
  requestAnimationFrame(function () {
    if (typeof placeSegs === 'function') placeSegs(bd);
  });
  if (typeof window.__hncSyncModalHistory === 'function') {
    V6.scalpel._pushedHist = false;
    window.__hncSyncModalHistory();
  } else {
    try {
      if (window.history && typeof window.history.pushState === 'function' && !(window.history.state && window.history.state.hncScalpel)) {
        window.history.pushState({ hncScalpel: 1 }, '');
        V6.scalpel._pushedHist = true;
      }
    } catch (_) {}
  }

  v6FetchScalpelFlows();
  v6StartScalpelTimer();
}

function v6StopScalpelTimer() {
  if (V6.scalpel.timer) {
    clearInterval(V6.scalpel.timer);
    V6.scalpel.timer = 0;
  }
}

function v6StartScalpelTimer() {
  v6StopScalpelTimer();
  if (!V6.scalpel.open || !backgroundReadsAllowed()) return;
  V6.scalpel.timer = setInterval(function () {
    if (!V6.scalpel.open || !backgroundReadsAllowed()) { v6StopScalpelTimer(); return; }
    if (!V6.scalpel.paused && !V6.scalpel.loading) v6FetchScalpelFlows();
  }, 2000);
}

function closeScalpelDrawer(fromPop) {
  if (!V6.scalpel.open) return;
  V6.scalpel.open = false;
  V6.scalpel.reqSeq = (V6.scalpel.reqSeq || 0) + 1;
  V6.scalpel.scopeDomain = 'all';
  V6.scalpel.scopeMac = '';
  V6.scalpel.scopeIp = '';
  V6.scalpel.devName = '';
  V6.scalpel.q = '';
  V6.scalpel.protoFilter = 'ALL';
  V6.scalpel.drawerFlows = null;
  V6.scalpel.drawerTotal = 0;
  clearInterval(V6.scalpel.timer);
  V6.scalpel.timer = 0;
  var dr = document.getElementById('v6-scalpel-drawer');
  var sc = document.getElementById('v6-scalpel-scrim');
  if (sc) sc.classList.remove('show');
  if (dr) {
    dr.classList.remove('show');
    clearTimeout(dr._hideTimer);
    dr._hideTimer = setTimeout(function () { if (!V6.scalpel.open) dr.hidden = true; },
      typeof drawerExitDelay === 'function' ? drawerExitDelay() : 260);
    if (sc && typeof shieldPanelExit === 'function') shieldPanelExit(dr, sc, true);
  }
  if (typeof window.__hncSyncModalHistory === 'function') {
    V6.scalpel._pushedHist = false;
    window.__hncSyncModalHistory(!!fromPop);
  } else if (!fromPop && V6.scalpel._pushedHist) {
    V6.scalpel._pushedHist = false;
    try {
      if (window.history && window.history.state && window.history.state.hncScalpel) {
        window.__hncSkipNextPop = true;
        window.history.back();
        setTimeout(function () { window.__hncSkipNextPop = false; }, 300);
      }
    } catch (_) {
      window.__hncSkipNextPop = false;
    }
  } else {
    V6.scalpel._pushedHist = false;
  }
}

/* ═════════════════════ 写操作 API 封装（严格对齐后端结构体 + 1.5s 乐观锁 + 5s 撤销胶囊） ═════════════════════ */
function v6SaveLeakGuardConfig(partial, triggerEl, okMsg) {
  var capEl = document.getElementById('lgd-cap-inp');
  var cdEl = document.getElementById('lgd-cd-inp');
  var capVal = clamp(Math.round(num(partial && partial.capacity != null ? partial.capacity : (capEl ? capEl.value : V6.lg.capacity), 300)), 10, 2000);
  var cdVal = clamp(Math.round(num(partial && partial.cooldown_sec != null ? partial.cooldown_sec : (cdEl ? cdEl.value : V6.lg.cooldown_sec), 300)), 0, 86400);
  var savedWl = Array.isArray(V6.lg.whitelist) ? V6.lg.whitelist.slice() : [];
  var savedWlCnt = V6.lg.whitelist_count;
  var payload = {
    capacity: capVal,
    cooldown_sec: cdVal,
    notify_enabled: partial && typeof partial.notify_enabled === 'boolean' ? partial.notify_enabled : V6.lg.notify_enabled,
    lockscreen_mask: partial && typeof partial.lockscreen_mask === 'boolean' ? partial.lockscreen_mask : V6.lg.lockscreen_mask
  };
  if (api && typeof api.bumpWriteGen === 'function') api.bumpWriteGen();
  V6.mutUntil.lg = Date.now() + 1500;
  V6.lg.capacity = capVal;
  V6.lg.cooldown_sec = cdVal;
  V6.lg.notify_enabled = payload.notify_enabled;
  V6.lg.lockscreen_mask = payload.lockscreen_mask;
  return busyWhile(triggerEl, api.post(V6_API.lgConfig, payload, { timeout: 8000 })).then(function (r) {
    if (r) v6ApplyLeakGuardData(r, true);
    var respHasWl = !!(r && (Array.isArray(r.ignore_rules) || Array.isArray(r.whitelist) || (r.config && (Array.isArray(r.config.ignore_rules) || Array.isArray(r.config.whitelist)))));
    if (!respHasWl && savedWl.length && !V6.lg.whitelist.length) {
      V6.lg.whitelist = savedWl;
      V6.lg.whitelist_count = Math.max(savedWl.length, savedWlCnt);
    }
    v6RefreshActiveSubviewDom();
    toast(okMsg || '隐私安检设置已保存');
  }).catch(function (e) {
    V6.mutUntil.lg = 0;
    toast(errText(e), 'err');
    v6LoadLeakGuard(true);
  });
}

function v6ClearLeakGuard(btn) {
  confirmSheet('清空隐私安检记录？', '将清空当前列表中的全部明文传输记录（已手动封禁的追踪域名、IP 规则与忽略白名单会继续保留）。', '清空记录').then(function (ok) {
    if (!ok) return;
    if (api && typeof api.bumpWriteGen === 'function') api.bumpWriteGen();
    V6.mutUntil.lg = Date.now() + 1500;
    busyWhile(btn, api.post(V6_API.lgClear, {}, { timeout: 8000 })).then(function (r) {
      V6.mutUntil.lg = 0;
      var empty = Object.assign({}, r, { events: [], total_hits: 0, window_hits: 0, host_hits: 0,
        hotspot_hits: 0, affected_apps: 0, affected_devices: 0 });
      if (empty.clear_seq == null) empty.clear_seq = V6.lg.clearSeq + 1;
      v6ApplyLeakGuardData(empty, true);
      v6RefreshHeroDom();
      v6RefreshNavBadges();
      v6RefreshActiveSubviewDom();
      v6RefreshDevicesBannerDom();
      toast('已清空隐私安检历史记录');
    }).catch(function (e) {
      V6.mutUntil.lg = 0;
      toast(errText(e), 'err');
    });
  });
}

function v6OpenLeakWhitelistSheet(ev) {
  if (!ev) return;
  var hostVal = String(ev.dst_host && ev.dst_host !== '—' ? ev.dst_host : ev.dst_ip).trim().toLowerCase();
  if (!hostVal) { toast('该记录缺少可忽略的目标域名或 IP', 'warn'); return; }
  var typeZh = leakTypeZh(ev.leak_type);
  var isHostEv = ev.origin === 'host';
  var evUid = Math.round(num(ev.uid, 0));
  var realPkg = v6CleanHostRealPkg(ev.pkg);
  var hasHostApp = isHostEv && (evUid > 0 || !!realPkg);
  var appLbl = hasHostApp ? v6HostEventAppLabel(ev.app_name, realPkg, evUid) : '';
  var dObj = (!isHostEv && ev.mac) ? devBy(ev.mac) : null;
  var dispDev = (dObj && dObj.name && dObj.name !== dObj.mac) ? dObj.name : (ev.devName || ev.mac || '当前设备');
  var hasMac = !isHostEv && v6ValidMac(ev.mac);
  var defaultScope = hasHostApp ? 'app_host_type' : 'host_type';

  var optRowStyle = 'display:flex;align-items:flex-start;gap:9px;padding:10px 12px;border-radius:12px;background:var(--input);border:1px solid var(--stroke);cursor:pointer;margin-bottom:8px';
  var html = '<h3>加入忽略误报白名单</h3>' +
    '<div class="sub">选择对 <b class="mono">' + escapeHtml(hostVal) + '</b> 的忽略粒度（随时可在「误封恢复与忽略白名单管理」中移除）：</div>' +
    '<div id="v6-wl-scope-box" style="margin:10px 0 4px">' +
      (hasHostApp ? (
        '<label style="' + optRowStyle + '">' +
          '<input type="radio" name="v6_wl_scope" value="app_host_type" checked style="margin-top:3px">' +
          '<span><b style="display:block;font-size:13px;color:var(--text-1)">仅忽略该应用访问此目标的「' + escapeHtml(typeZh) + '」提醒（推荐）</b>' +
          '<small style="display:block;font-size:11.5px;color:var(--text-3);margin-top:2px">仅对本机应用「' + escapeHtml(appLbl) + '」访问此目标的「' + escapeHtml(typeZh) + '」免提醒，手机上其他应用或其他敏感类别（如密码或凭据）仍正常检测</small></span>' +
        '</label>'
      ) : '') +
      '<label style="' + optRowStyle + '">' +
        '<input type="radio" name="v6_wl_scope" value="host_type"' + (!hasHostApp ? ' checked' : '') + ' style="margin-top:3px">' +
        '<span><b style="display:block;font-size:13px;color:var(--text-1)">仅忽略此目标的「' + escapeHtml(typeZh) + '」提醒' + (!hasHostApp ? '（推荐）' : '') + '</b>' +
        '<small style="display:block;font-size:11.5px;color:var(--text-3);margin-top:2px">若该目标后续明文传输其他敏感类别（如密码或凭据）仍会正常报警</small></span>' +
      '</label>' +
      '<label style="' + optRowStyle + '">' +
        '<input type="radio" name="v6_wl_scope" value="host" style="margin-top:3px">' +
        '<span><b style="display:block;font-size:13px;color:var(--text-1)">忽略此目标的全部明文提醒</b>' +
        '<small style="display:block;font-size:11.5px;color:var(--text-3);margin-top:2px">将该目标视为公开无害接口，不再对其产生任何明文安检告警</small></span>' +
      '</label>' +
      (hasMac ? (
        '<label style="' + optRowStyle + '">' +
          '<input type="radio" name="v6_wl_scope" value="device_host_type" style="margin-top:3px">' +
          '<span><b style="display:block;font-size:13px;color:var(--text-1)">仅忽略该设备访问此目标的此类提醒</b>' +
          '<small style="display:block;font-size:11.5px;color:var(--text-3);margin-top:2px">仅对设备「' + escapeHtml(dispDev) + '」访问此目标的「' + escapeHtml(typeZh) + '」免提醒，其他设备或其他敏感类别仍正常检测</small></span>' +
        '</label>'
      ) : '') +
    '</div>' +
    '<div class="btns">' +
      '<button type="button" class="btn sec press" data-close>取消</button>' +
      '<button type="button" class="btn pri press" id="v6-wl-submit">确认忽略</button>' +
    '</div>';

  if (typeof sheet !== 'function') return;
  sheet(html);
  var subBtn = document.getElementById('v6-wl-submit');
  if (!subBtn) return;
  subBtn.onclick = function () {
    var checked = document.querySelector('input[name="v6_wl_scope"]:checked');
    var scopeVal = checked ? checked.value : defaultScope;
    if (typeof closeSheet === 'function') closeSheet(0);
    v6AddLeakWhitelist(ev, hostVal, scopeVal, null);
  };
}

function v6AddLeakWhitelist(ev, hostVal, scopeVal, triggerEl) {
  if (scopeVal === 'device_host') scopeVal = 'device_host_type';
  if (scopeVal === 'app_host') scopeVal = 'app_host_type';
  var reqBody = {
    action: 'add',
    scope: scopeVal,
    dst_host: hostVal
  };
  if ((scopeVal === 'host_type' || scopeVal === 'device_host_type' || scopeVal === 'app_host_type') && ev && ev.leak_type) {
    reqBody.leak_type = ev.leak_type;
  }
  if (scopeVal === 'device_host_type' && ev && v6ValidMac(ev.mac)) {
    reqBody.mac = ev.mac;
  }
  if (scopeVal === 'app_host_type' && ev) {
    var evUid = Math.round(num(ev.uid, 0));
    var realPkg = v6CleanHostRealPkg(ev.pkg).toLowerCase();
    if (evUid > 0) reqBody.uid = evUid;
    if (realPkg) reqBody.pkg = realPkg;
  }

  if (api && typeof api.bumpWriteGen === 'function') api.bumpWriteGen();
  V6.mutUntil.lg = Date.now() + 1500;

  var optItem = v6NormWhitelistItem({
    scope: scopeVal,
    dst_host: hostVal,
    leak_type: reqBody.leak_type || '',
    mac: reqBody.mac || '',
    uid: reqBody.uid || 0,
    pkg: reqBody.pkg || '',
    app_name: (ev && ev.app_name) || '',
    device_name: ev && ev.devName || ''
  }, V6.lg.whitelist.length);

  return busyWhile(triggerEl, api.post(V6_API.lgWhitelist, reqBody, { timeout: 8000 })).then(function (r) {
    var gotWl = !!(r && (Array.isArray(r.ignore_rules) || Array.isArray(r.whitelist) || (r.config && (Array.isArray(r.config.ignore_rules) || Array.isArray(r.config.whitelist)))));
    if (!gotWl && optItem) {
      V6.lg.whitelist.push(optItem);
      V6.lg.whitelist_count = V6.lg.whitelist.length;
    }
    if (r) v6ApplyLeakGuardData(r, true);
    V6.lg.events = V6.lg.events.filter(function (x) { return !v6IsEventWhitelisted(x, V6.lg.whitelist); });
    v6RecalcLeakWatermark(r);
    v6RefreshHeroDom();
    v6RefreshActiveSubviewDom();
    v6RefreshDevicesBannerDom();
    v6LoadLeakGuard(true);
    toast('已加入忽略误报白名单：' + hostVal);
  }).catch(function (e) {
    V6.mutUntil.lg = 0;
    toast(errText(e), 'err');
    v6LoadLeakGuard(true);
  });
}

function v6RemoveLeakWhitelist(widOrIdx, triggerEl) {
  var list = Array.isArray(V6.lg.whitelist) ? V6.lg.whitelist : [];
  var wIdx = -1;
  if (typeof widOrIdx === 'number' && widOrIdx >= 0 && widOrIdx < list.length) {
    wIdx = widOrIdx;
  } else {
    var targetWid = String(widOrIdx == null ? '' : widOrIdx);
    for (var i = 0; i < list.length; i++) {
      var w = list[i];
      if (!w) continue;
      var ns = w.scope === 'device_host' ? 'device_host_type' : (w.scope === 'app_host' ? 'app_host_type' : (w.scope || 'host'));
      var wk = w.comboKey || (ns + '|' + (w.dst_host || '') + '|' + (w.leak_type || '') + '|' + (w.mac || '') + '|' + (w.uid > 0 ? w.uid : '') + '|' + (w.pkg || ''));
      if (w.id === targetWid || wk === targetWid) {
        wIdx = i;
        break;
      }
    }
  }
  var item = wIdx >= 0 ? list[wIdx] : null;
  if (!item) return;
  var normScope = item.scope === 'device_host' ? 'device_host_type' : (item.scope === 'app_host' ? 'app_host_type' : (item.scope || 'host'));
  var reqBody = {
    action: 'remove',
    scope: normScope,
    dst_host: item.dst_host || ''
  };
  if (item.hasServerId && item.id) reqBody.id = item.id;
  if (item.leak_type) reqBody.leak_type = item.leak_type;
  if (item.mac) reqBody.mac = item.mac;
  if (item.uid > 0) reqBody.uid = item.uid;
  if (item.pkg) reqBody.pkg = item.pkg;

  if (api && typeof api.bumpWriteGen === 'function') api.bumpWriteGen();
  V6.mutUntil.lg = Date.now() + 1500;
  V6.lg.whitelist.splice(wIdx, 1);
  V6.lg.whitelist_count = V6.lg.whitelist.length;
  v6RefreshActiveSubviewDom();

  return busyWhile(triggerEl, api.post(V6_API.lgWhitelist, reqBody, { timeout: 8000 })).then(function (r) {
    if (r) v6ApplyLeakGuardData(r, true);
    v6RecalcLeakWatermark(r);
    v6RefreshHeroDom();
    v6RefreshActiveSubviewDom();
    v6RefreshDevicesBannerDom();
    v6LoadLeakGuard(true);
    toast('已移除白名单规则：' + (item.dst_host || '指定规则'));
  }).catch(function (e) {
    V6.mutUntil.lg = 0;
    toast(errText(e), 'err');
    v6LoadLeakGuard(true);
  });
}

function v6UndoLeakBlock(undoId, fallbackHost, targetScope, triggerEl, fallbackAppUid) {
  var reqBody = {};
  if (undoId) reqBody.id = undoId;
  if (targetScope) reqBody.target_scope = targetScope;
  if (api && typeof api.bumpWriteGen === 'function') api.bumpWriteGen();
  V6.mutUntil.lg = Date.now() + 1500;

  return busyWhile(triggerEl, api.post(V6_API.lgUndoBlock, reqBody)).then(function (r) {
    var undoneObj = (r && r.undone && typeof r.undone === 'object') ? r.undone : r;
    var undoneId = String((undoneObj && undoneObj.id) || undoId || '').trim();
    var restoredHost = String((undoneObj && (undoneObj.dst_host || undoneObj.host || undoneObj.domain)) || fallbackHost || '').trim();
    var restoredIp = String((undoneObj && (undoneObj.also_ip || undoneObj.dst_ip)) || '').trim();
    var effScope = String((undoneObj && undoneObj.target_scope) || targetScope || '').toLowerCase();
    var effUid = Math.round(num(undoneObj && undoneObj.uid != null ? undoneObj.uid : fallbackAppUid, 0));
    if (restoredHost) {
      var rk = restoredHost.toLowerCase();
      var rkPureIp = v6ExtractPureIp(rk).toLowerCase();
      if (effScope !== 'host') delete V6.lg.blocked_set[rk];
      if (effScope === 'host' && effUid > 0) {
        delete V6.lg.blocked_set['uid:' + effUid + '|' + rk];
        if (rkPureIp) delete V6.lg.blocked_set['uid:' + effUid + '|' + rkPureIp];
        var existRule = V6.host.firewall.uid_map[String(effUid)];
        if (existRule && Array.isArray(existRule.block_targets)) {
          existRule.block_targets = existRule.block_targets.filter(function (t) {
            var tLow = String(t || '').toLowerCase();
            return tLow !== rk && (!rkPureIp || v6ExtractPureIp(tLow).toLowerCase() !== rkPureIp);
          });
          if (v6NormFwMode(existRule.mode) === 'allow' && existRule.block_targets.length === 0) {
            delete V6.host.firewall.uid_map[String(effUid)];
            V6.host.firewall.uid_rules = V6.host.firewall.uid_rules.filter(function (x) { return x.uid !== effUid; });
            V6.host.firewall.uid_rule_count = V6.host.firewall.uid_rules.length;
          }
        }
      } else if (effScope === 'host' || effScope === 'both') {
        delete V6.host.firewall.blocked_set[rk];
        V6.host.firewall.blocked_domains = V6.host.firewall.blocked_domains.filter(function (x) { return x !== rk; });
        V6.host.firewall.blocked_domain_count = V6.host.firewall.blocked_domains.length;
      }
      V6.lg.events.forEach(function (x) {
        if (String(x.dst_host || '').toLowerCase() === rk || (restoredIp && x.dst_ip === restoredIp)) {
          if (x.origin === 'host') {
            var xSt = v6ClassifyHostLeakBlockState(x);
            x.is_blocked = !!(xSt.targetBlocked || xSt.appMode);
          } else if (!effScope || effScope === 'both' || (x.origin || 'hotspot') === effScope) {
            x.is_blocked = false;
          }
        }
      });
    }
    if (Array.isArray(V6.lg.undo_stack) && V6.lg.undo_stack.length) {
      var rmIdx = -1;
      for (var i = 0; i < V6.lg.undo_stack.length; i++) {
        var u = V6.lg.undo_stack[i];
        if ((undoneId && u.id === undoneId) || (!undoneId && restoredHost && String(u.dst_host || '').toLowerCase() === restoredHost.toLowerCase())) {
          rmIdx = i;
          break;
        }
      }
      if (rmIdx >= 0) V6.lg.undo_stack.splice(rmIdx, 1);
      else if (!undoId) V6.lg.undo_stack.shift();
    }
    if (r && r.remaining_undo != null) {
      V6.lg.undo_count = Math.max(0, Math.round(num(r.remaining_undo, V6.lg.undo_stack.length)));
    } else {
      V6.lg.undo_count = V6.lg.undo_stack.length;
    }
    if (r) v6ApplyLeakGuardData(r, true);
    if (effScope === 'host' || effScope === 'both') v6LoadHostFirewall(true);
    v6RefreshHeroDom();
    v6RefreshNavBadges();
    v6RefreshActiveSubviewDom();
    v6LoadLeakGuard(true);
    toast('已撤销封禁' + (restoredHost ? ('：' + restoredHost) : ''));
  }).catch(function (e) {
    V6.mutUntil.lg = 0;
    toast(errText(e), 'err');
    v6LoadLeakGuard(true);
  });
}

function v6BlockLeakDomain(evId, btn, opts) {
  opts = opts || {};
  var ev = V6.lg.events.filter(function (x) { return x.id === evId; })[0] || opts.evSnapshot;
  if (!ev) return;
  var evUid = Math.round(num(ev.uid, 0));
  var cleanPkg = v6CleanHostRealPkg(ev.pkg);
  if (!opts.targetAction && ev.is_blocked && ev.origin === 'host') {
    var hbs0 = v6ClassifyHostLeakBlockState(ev);
    if (hbs0.appOnlyBlocked) {
      v6OpenHostAppSheet(evUid, cleanPkg, v6HostEventAppLabel(ev.app_name, cleanPkg, evUid), false);
      return Promise.resolve();
    }
  }
  var wantBlock = opts.targetAction ? (opts.targetAction === 'block') : !ev.is_blocked;
  var act = wantBlock ? 'block' : 'unblock';
  var primaryHost = String(ev.dst_host && ev.dst_host !== '—' ? ev.dst_host : ev.dst_ip).trim();
  if (!primaryHost) { toast('该记录缺少可封禁的目标域名或公网 IP', 'warn'); return; }
  var targetScope = String(opts.targetScope || (ev.origin === 'host' ? 'host' : 'hotspot')).toLowerCase();
  var pureIp = v6ExtractPureIp(primaryHost);
  var appId = evUid > 0 ? (evUid % 100000) : -1;
  var isNormalHostApp = targetScope === 'host' && evUid > 0 && appId >= 10000 && appId < 90000 && !v6IsHostAppProtected(evUid, cleanPkg);

  if (pureIp) {
    if (wantBlock && (v6IsFakeOrPrivateIp(pureIp) || (targetScope === 'host' && !isNormalHostApp))) {
      toast('系统/代理内网流请用断开或应用防火墙', 'warn');
      return Promise.resolve();
    }
    if (targetScope === 'host') {
      if (!isNormalHostApp) {
        toast('系统/代理内网流请用断开或应用防火墙', 'warn');
        return Promise.resolve();
      }
      var hostIpPayload = {
        action: act,
        target_scope: 'host',
        uid: evUid,
        dst_host: pureIp,
        mac: '',
        pkg: cleanPkg,
        app_name: ev.app_name || '',
        force: !!opts.force
      };
      if (api && typeof api.bumpWriteGen === 'function') api.bumpWriteGen();
      V6.mutUntil.lg = Date.now() + 1500;
      var evIpSnap = Object.assign({}, ev);

      return busyWhile(btn, api.post(V6_API.lgBlockDomain, hostIpPayload)).then(function (r) {
        var dkIp = primaryHost.toLowerCase();
        var pIpLow = pureIp.toLowerCase();
        if (wantBlock) {
          V6.lg.blocked_set['uid:' + evUid + '|' + pIpLow] = 1;
          V6.lg.blocked_set['uid:' + evUid + '|' + dkIp] = 1;
          var curR = V6.host.firewall.uid_map[String(evUid)];
          if (!curR) {
            curR = {
              uid: evUid,
              sdk_sandbox_uid: (appId >= 10000 && appId <= 19999) ? (evUid + 10000) : 0,
              pkg: cleanPkg,
              app_name: ev.app_name || '',
              mode: 'allow',
              block_targets: [pureIp],
              updated_at: Math.round(Date.now() / 1000)
            };
            V6.host.firewall.uid_map[String(evUid)] = curR;
            V6.host.firewall.uid_rules.unshift(curR);
            V6.host.firewall.uid_rule_count = V6.host.firewall.uid_rules.length;
          } else {
            if (!Array.isArray(curR.block_targets)) curR.block_targets = [];
            if (curR.block_targets.indexOf(pureIp) < 0) curR.block_targets.push(pureIp);
          }
        } else {
          delete V6.lg.blocked_set['uid:' + evUid + '|' + pIpLow];
          delete V6.lg.blocked_set['uid:' + evUid + '|' + dkIp];
          var curR2 = V6.host.firewall.uid_map[String(evUid)];
          if (curR2 && Array.isArray(curR2.block_targets)) {
            curR2.block_targets = curR2.block_targets.filter(function (t) {
              var tl = String(t || '').toLowerCase();
              return tl !== pIpLow && v6ExtractPureIp(tl).toLowerCase() !== pIpLow;
            });
            if (v6NormFwMode(curR2.mode) === 'allow' && curR2.block_targets.length === 0) {
              delete V6.host.firewall.uid_map[String(evUid)];
              V6.host.firewall.uid_rules = V6.host.firewall.uid_rules.filter(function (x) { return x.uid !== evUid; });
              V6.host.firewall.uid_rule_count = V6.host.firewall.uid_rules.length;
            }
          }
        }
        var stillAppBlockedIp = !wantBlock && !!v6HostAppBlockingModeForEvent(evUid, ev.dst_port, ev.proto);
        ev.is_blocked = wantBlock || stillAppBlockedIp;
        V6.lg.events.forEach(function (x) {
          if (x.origin === 'host' && Math.round(num(x.uid, 0)) === evUid) {
            var xHost = String(x.dst_host || '').toLowerCase();
            if (xHost === dkIp || v6ExtractPureIp(xHost).toLowerCase() === pIpLow) {
              var xSt = v6ClassifyHostLeakBlockState(x);
              x.is_blocked = !!(xSt.targetBlocked || xSt.appMode);
            }
          }
        });
        if (r) v6ApplyLeakGuardData(r, true);
        v6LoadHostFirewall(true);
        v6RefreshNavBadges();
        v6RefreshActiveSubviewDom();
        v6LoadLeakGuard(true);
        var appLbl = v6HostEventAppLabel(ev.app_name, cleanPkg, evUid);
        var ipMsg = wantBlock
          ? ('已封禁「' + appLbl + '」访问目标 IP：' + pureIp)
          : ('已解除「' + appLbl + '」目标 IP 封禁：' + pureIp + (stillAppBlockedIp ? '（该应用仍受应用防火墙限制）' : ''));
        if (!opts.fromUndo && typeof undoToast === 'function') {
          undoToast(ipMsg, function () {
            return v6BlockLeakDomain(evId, null, {
              fromUndo: true,
              targetAction: wantBlock ? 'unblock' : 'block',
              targetScope: 'host',
              force: true,
              evSnapshot: evIpSnap
            });
          });
        } else {
          toast(ipMsg);
        }
      }).catch(function (e) {
        V6.mutUntil.lg = 0;
        if (e && e.status === 409 && e.body) {
          var gLvlIp = String(e.body.guard_level || (e.body.infra_guard && e.body.infra_guard.level) || '').toLowerCase();
          var gRsnIp = String(e.body.detail || e.body.reason_zh || e.body.message || e.body.error || '涉及公共网络基础设施');
          if (gLvlIp === 'warn_confirm') {
            confirmSheet(
              '确认强制封禁共享节点 IP？',
              '<b>' + escapeHtml(pureIp) + '</b> 属于共享云底座或 CDN 节点（' + escapeHtml(gRsnIp) + '），仅对该应用封禁仍可能影响其正常加载内容，确定强制封禁吗？',
              '强制封禁'
            ).then(function (ok) {
              if (ok) {
                v6BlockLeakDomain(evId, btn, {
                  force: true,
                  fromUndo: opts.fromUndo,
                  targetAction: 'block',
                  targetScope: 'host',
                  evSnapshot: evIpSnap
                });
              }
            });
            return;
          }
          if (gLvlIp === 'hard_block') {
            toast('核心公共服务 IP 受保护：' + gRsnIp, 'warn');
            return;
          }
        }
        toast(errText(e), 'err');
      });
    }
  }

  var macArg = (targetScope !== 'host' && v6ValidMac(ev.mac)) ? ev.mac : '';
  var alsoIp = (targetScope !== 'host' && !pureIp && !opts.skipAlsoIp && v6ValidIp(ev.dst_ip) && ev.dst_ip.toLowerCase() !== primaryHost.toLowerCase()) ? ev.dst_ip : '';
  var reqPayload = {
    action: act,
    target_scope: targetScope,
    uid: targetScope === 'hotspot' ? 0 : (evUid > 0 ? evUid : 0),
    dst_host: pureIp || primaryHost,
    mac: macArg,
    pkg: targetScope === 'hotspot' ? '' : cleanPkg,
    app_name: targetScope === 'hotspot' ? '' : (ev.app_name || ''),
    force: !!opts.force
  };
  if (targetScope !== 'host' && !macArg) reqPayload.scope = 'global';
  if (alsoIp) reqPayload.also_ip = alsoIp;

  if (api && typeof api.bumpWriteGen === 'function') api.bumpWriteGen();
  V6.mutUntil.lg = Date.now() + 1500;
  var evSnap = Object.assign({}, ev);

  return busyWhile(btn, api.post(V6_API.lgBlockDomain, reqPayload)).then(function (r) {
    var skippedSharedIp = !!(wantBlock && r && r.skipped_shared_ip === true);
    var effAlsoIp = skippedSharedIp ? '' : alsoIp;
    var dk = primaryHost.toLowerCase();
    if (wantBlock) {
      if (targetScope !== 'host') V6.lg.blocked_set[dk] = 1;
      if (targetScope === 'host' || targetScope === 'both') {
        if (!V6.host.firewall.blocked_set[dk]) {
          V6.host.firewall.blocked_set[dk] = 1;
          V6.host.firewall.blocked_domains.unshift(dk);
          V6.host.firewall.blocked_domain_count = V6.host.firewall.blocked_domains.length;
        }
      }
    } else {
      if (targetScope !== 'host') delete V6.lg.blocked_set[dk];
      if (targetScope === 'host' || targetScope === 'both') {
        delete V6.host.firewall.blocked_set[dk];
        V6.host.firewall.blocked_domains = V6.host.firewall.blocked_domains.filter(function (x) { return x !== dk; });
        V6.host.firewall.blocked_domain_count = V6.host.firewall.blocked_domains.length;
      }
    }
    var stillAppBlockedDom = (!wantBlock && ev.origin === 'host') ? !!v6HostAppBlockingModeForEvent(evUid, ev.dst_port, ev.proto) : false;
    ev.is_blocked = wantBlock || stillAppBlockedDom;
    V6.lg.events.forEach(function (x) {
      if (String(x.dst_host || '').toLowerCase() === dk || (effAlsoIp && x.dst_ip === effAlsoIp)) {
        if (targetScope === 'both' || (x.origin || 'hotspot') === targetScope) {
          if (x.origin === 'host') {
            var xSt = v6ClassifyHostLeakBlockState(x);
            x.is_blocked = !!(xSt.targetBlocked || xSt.appMode);
          } else {
            x.is_blocked = wantBlock;
          }
        }
      }
    });
    if (r) v6ApplyLeakGuardData(r, true);
    if (targetScope === 'host' || targetScope === 'both') v6LoadHostFirewall(true);
    v6RefreshNavBadges();
    v6RefreshActiveSubviewDom();
    v6LoadLeakGuard(true);
    var scopeZh = pureIp ? '热点目标 IP' : (targetScope === 'host' ? '本机域名' : (targetScope === 'both' ? '双端域名' : '热点域名'));
    var msgTxt;
    if (wantBlock && skippedSharedIp) {
      msgTxt = '已封禁' + scopeZh + '：' + primaryHost + '（共享 CDN IP 已自动跳过防误伤）';
    } else if (wantBlock) {
      msgTxt = '已封禁' + scopeZh + (effAlsoIp ? '与 IP' : '') + '：' + primaryHost;
    } else {
      msgTxt = '已解除封禁：' + primaryHost + (stillAppBlockedDom ? '（该应用仍受应用防火墙限制）' : '');
    }
    if (!opts.fromUndo && typeof undoToast === 'function') {
      undoToast(msgTxt, function () {
        return v6BlockLeakDomain(evId, null, {
          fromUndo: true,
          targetAction: wantBlock ? 'unblock' : 'block',
          targetScope: targetScope,
          force: true,
          skipAlsoIp: skippedSharedIp,
          evSnapshot: evSnap
        });
      });
    } else {
      toast(msgTxt);
    }
  }).catch(function (e) {
    V6.mutUntil.lg = 0;
    if (e && e.status === 409 && e.body) {
      var gLevel = String(e.body.guard_level || (e.body.infra_guard && e.body.infra_guard.level) || '').toLowerCase();
      var gReason = String(e.body.detail || e.body.reason_zh || e.body.message || e.body.error || '涉及公共网络基础设施');
      if (gLevel === 'warn_confirm') {
        confirmSheet(
          '确认强制封禁共享底座域名？',
          '<b>' + escapeHtml(primaryHost) + '</b> 属于多款应用共用的公共 CDN 或云底座（' + escapeHtml(gReason) + '）。<br><br>直接封禁可能导致使用同一节点的其他正常应用无法加载资源，确定仍要强制封禁吗？',
          '强制封禁'
        ).then(function (ok) {
          if (ok) {
            v6BlockLeakDomain(evId, btn, {
              force: true,
              fromUndo: opts.fromUndo,
              targetAction: 'block',
              targetScope: targetScope,
              evSnapshot: evSnap
            });
          }
        });
        return;
      }
      if (gLevel === 'hard_block') {
        confirmSheet(
          '核心公共域名受保护',
          '<b>' + escapeHtml(primaryHost) + '</b> 属于系统联网检测或核心基础公共服务（' + escapeHtml(gReason) + '），一旦封禁会导致设备误判无网络而断流，系统已阻止封禁。<br><br>如果确认该明文请求为正常公开参数，可将其转入忽略误报白名单。',
          '转入忽略误报',
          { safe: true }
        ).then(function (ok) {
          if (ok) v6OpenLeakWhitelistSheet(evSnap);
        });
        return;
      }
    }
    toast(errText(e), 'err');
  });
}

function v6FlowAddress(raw) {
  if (typeof raw !== 'string') return '';
  var ip = raw.trim();
  if (!v6ValidIp(ip)) return '';
  if (ip.charAt(0) === '[' && ip.charAt(ip.length - 1) === ']') ip = ip.slice(1, -1);
  if (ip.indexOf(':') < 0) return /(^|\.)0\d/.test(ip) ? '' : ip;
  // 只用 URL 的本地解析器核验 IPv6 语法，不发起请求。
  try { return new URL('http://[' + ip + ']/').hostname ? ip : ''; } catch (_) { return ''; }
}

function v6BuildScalpelCutPayload(flowObj, modeStr) {
  if (!flowObj || flowObj.readOnly || (modeStr !== 'cut_once' && modeStr !== 'cut_freeze_15m')) return null;
  var p = String(flowObj.proto || '').toLowerCase();
  var scope = flowObj.scope || flowObj.origin;
  if (flowObj.origin && flowObj.origin !== scope || !/^(tcp|udp|quic)$/.test(p)) return null;
  var out = {
    mode: modeStr, scope: scope, proto: p === 'quic' ? 'udp' : p,
    src_ip: v6FlowAddress(flowObj.src_ip),
    sport: v6FlowNumber(flowObj.sport != null ? flowObj.sport : flowObj.src_port, 65535, 0),
    dst_ip: v6FlowAddress(flowObj.dst_ip),
    dport: v6FlowNumber(flowObj.dport != null ? flowObj.dport : flowObj.dst_port, 65535, 0)
  };
  if (!out.src_ip || !out.dst_ip || !out.sport || !out.dport ||
      (out.src_ip.indexOf(':') >= 0) !== (out.dst_ip.indexOf(':') >= 0)) return null;
  if (scope === 'host') {
    var uid = v6FlowNumber(flowObj.uid, 2147483647, -1);
    if (uid < 0 || (uid === 0 && flowObj.leak_type) || flowObj.mac) return null;
    out.uid = uid;
  } else if (scope === 'hotspot') {
    if (!v6ValidMac(flowObj.mac) || S.devicesStale) return null;
    out.mac = String(flowObj.mac).trim().toLowerCase();
    var d = devBy(out.mac);
    if (!d || !d.online || (d.ip && out.src_ip.indexOf(':') < 0 && d.ip !== out.src_ip)) return null;
    if (S.devices.some(function (x) { return x.online && x.ip === out.src_ip && x.mac !== out.mac; })) return null;
  } else return null;
  return out;
}

function v6CutFlow(flowObj, freeze15m, btn) {
  var mode = freeze15m ? 'cut_freeze_15m' : 'cut_once';
  var payload = v6BuildScalpelCutPayload(flowObj, mode);
  if (!payload) {
    toast('无法确认唯一的连接和归属，请刷新列表', 'warn');
    return;
  }
  return busyWhile(btn, api.post(V6_API.scalpelCut, payload, { timeout: 8000 })).then(function (r) {
    if (!r || r.ok !== true || (r.mode && r.mode !== mode)) throw new Error(r && r.error || '未收到有效的操作确认，请重新核验');
    var untilSec = v6FlowNumber(r.frozen_until, Number.MAX_SAFE_INTEGER, 0);
    var frozen = freeze15m && untilSec > Date.now() / 1000;
    var cleared = r.conntrack_deleted === true;
    var msg = cleared ? '已清理连接记录' : '已下发请求，连接清理待确认';
    if (freeze15m) msg += frozen ? ' · 已下发冻结规则' : ' · 冻结状态待确认';
    toast((r.sim ? '模拟 · ' : '') + msg, cleared && (!freeze15m || frozen) ? 'ok' : 'warn');
    if (V6.scalpel.open) {
      if (V6.scalpel.paused) {
        if (Array.isArray(V6.scalpel.drawerFlows)) {
          if (frozen) {
            V6.scalpel.drawerFlows.forEach(function (x) {
              if (x === flowObj) { x.frozen = true; x.frozen_until = untilSec; }
            });
          } else if (!freeze15m && cleared) {
            V6.scalpel.drawerFlows = V6.scalpel.drawerFlows.filter(function (x) { return x !== flowObj; });
          }
        }
        v6RefreshScalpelDrawerList();
      } else {
        v6FetchScalpelFlows();
      }
    }
    if (V6.host.appSheet.open) v6FetchHostAppFlows();
    if (S.page === 'vector') v6LoadCockpitAll();
  }).catch(function (e) { toast(errText(e), 'err'); });
}

function v6CutLeakEventConn(ev, btn) {
  if (!ev) return;
  if (v6BuildScalpelCutPayload(ev, 'cut_once')) return v6CutFlow(ev, false, btn);
  // 历史事件可能只有域名、端口或一个 IP。这些信息不足以定位当前连接。
  var src = v6FmtHostPort(ev.src_ip, ev.sport || ev.src_port);
  var dst = v6FmtHostPort(ev.dst_ip || ev.dst_host, ev.dport || ev.dst_port);
  sheet('<h3>连接详情 · 只读</h3><div class="sub">' + escapeHtml(ev.devName || ev.mac || '归属未确认') +
    '</div><div class="note">' + escapeHtml(src + ' → ' + dst + ' · ' + (ev.proto || '协议未知')) +
    '</div><div class="note warn">现有记录不足以确认唯一连接，未执行断开操作。请在实时连接列表中核对设备、应用和两端地址。</div>' +
    '<button type="button" class="btn sec wide press" data-close>关闭</button>');
}

function v6UniqueFlowById(rows, id) {
  var matches = (rows || []).filter(function (x) { return x && x.id === id; });
  if (matches.length === 1) return matches[0];
  toast('所选记录已变化或存在重复，请刷新后重新选择', 'warn');
  return null;
}

function v6RefreshExpress() {
  v6RefreshHeroDom();
  if (V6.subtab === 'escort') v6RefreshActiveSubviewDom();
  v6RefreshDevicesBannerDom();
  if (S.page === 'devices') renderDevList(false);
}
function v6StopExpressWatch() {
  var ex = V6.express;
  if (ex && ex.watching) { clearTimeout(ex.watching.timer); ex.watching = null; }
}
function v6WatchExpress() {
  var ex = V6.express, waits = [750, 1750, 3500];
  v6StopExpressWatch();
  if (ex.dataplane_status !== 'pending_sync' || !backgroundReadsAllowed()) return;
  var slot = ex.watching = { gen: api.writeGen };
  function valid() {
    return slot === ex.watching && api.writeGen === slot.gen && !api.writeInFlight && backgroundReadsAllowed();
  }
  function read() {
    if (!valid()) { if (slot === ex.watching) v6StopExpressWatch(); return; }
    api.get(V6_API.express, null, { timeout: 7000 }).then(update, function () { update(null); });
  }
  function update(r) {
    if (slot !== ex.watching) return;
    if (!valid()) { v6StopExpressWatch(); return; }
    v6ApplyExpressData(r, true);
    if (waits.length && ex.dataplane_status === 'pending_sync' && v6IsHotspotActive()) slot.timer = setTimeout(read, waits.shift());
    else v6StopExpressWatch();
    v6RefreshExpress();
  }
  slot.timer = setTimeout(read, waits.shift());
}
// 只重放用户这一次点选。名单从新读回的配置构建，另一台设备的变动不应被整表撤销。
function v6ExpressPlan(before, current, op, guarded) {
  if (!before || !current) return null;
  var body = {}, undo = { undo: true };
  if (op.mac) {
    if (!v6ValidMac(op.mac) || !before.forced_macs || !current.forced_macs) return null;
    var list = current.forced_macs.slice(), index = list.indexOf(op.mac);
    if ((index >= 0) === op.add || (before.forced_macs.indexOf(op.mac) >= 0) === op.add) return null;
    if (guarded) body.expected_forced_macs = list.slice();
    if (op.add) {
      if (!op.undo && before.enabled !== current.enabled) return null;
      list.push(op.mac);
      if (!op.undo && !current.enabled) { body.enabled = true; undo.undoAuto = true; }
    } else {
      list.splice(index, 1);
      if (op.undoAuto && !list.length && current.enabled && current.auto_detect === before.auto_detect) body.enabled = false;
    }
    body.forced_macs = list.sort();
    undo.mac = op.mac; undo.add = !op.add;
  } else {
    var key = typeof op.enabled === 'boolean' ? 'enabled' : 'auto_detect';
    if (before[key] !== current[key] || op[key] === current[key] || typeof op[key] !== 'boolean') return null;
    if (key === 'auto_detect' && !op.undo && !current.enabled) return null;
    body[key] = op[key];
    undo[key] = current[key];
  }
  return { body: body, undo: undo };
}
function v6ExpressMatches(cfg, body) {
  if (!cfg) return false;
  if (body.forced_macs && (!cfg.forced_macs || cfg.forced_macs.join() !== body.forced_macs.join())) return false;
  return (body.enabled == null || body.enabled === cfg.enabled) && (body.auto_detect == null || body.auto_detect === cfg.auto_detect);
}
function v6PostExpress(op, el) {
  var ex = V6.express;
  if (ex.saving || api.repairBusy || api.syncBusy || api.queuedActions || api.writeInFlight) {
    toast(ex.saving ? '正在核对优先策略，请稍后再试' : '有其他操作正在执行，本次未提交', 'warn');
    return Promise.resolve(false);
  }
  v6StopExpressWatch();
  ex.saving = true;
  var before = op.expected || (ex.configKnown ? V6._committed.express : null);
  var phase = 'read', gen = api.writeGen, page = S.page;
  var get = function () { return api.get(V6_API.express, null, { timeout: 7000 }); };
  var run = get().then(function (response) {
    if (api.writeGen !== gen || api.writeInFlight || !backgroundReadsAllowed() || page !== S.page) {
      toast('状态已变化，优先策略未提交', 'warn'); return false;
    }
    var src = v6ExpressSnapshot(response);
    if (!v6ApplyExpressData(response, true)) { toast('优先策略读取失败，本次未提交', 'warn'); return false; }
    var plan = v6ExpressPlan(before, V6._committed.express, op, !!src.dataplane_status);
    if (!plan) { toast('已重新读取优先配置，请核对后再操作', 'warn'); return false; }
    phase = 'write';
    return api.post(V6_API.express, plan.body, { timeout: 20000, maxTime: 18 }).then(function (r) {
      var snapshot = v6ExpressSnapshot(r), saved = v6ExpressConfig(snapshot);
      // api.post 在写入开始、结束各推进一次代次。期间其他写入或服务重启都需要重新核对。
      if (api.writeGen !== gen + 2 || api.writeInFlight || !snapshot || (r.ok !== true && snapshot.ok !== true) ||
          !v6ExpressMatches(saved, plan.body)) throw new Error('未收到相符的保存回执');
      v6ApplyExpressData(r, true);
      var view = v6ExpressReading(ex);
      var msg = (op.undo ? '已撤销优先配置变更' : '优先配置已保存') + ' · ' + view.text;
      if (op.undo) toast(msg, view.tone);
      else {
        plan.undo.expected = saved;
        undoToast(msg, function () { return v6PostExpress(plan.undo, null); }, { kind: view.tone === 'ok' ? 'ok' : 'warn' });
      }
      return true;
    });
  }).catch(function (error) {
    if (phase === 'read') {
      if (api.writeGen === gen) v6ApplyExpressData(null, true);
      toast('优先策略未提交 · ' + errText(error), 'warn');
      return false;
    }
    var conflict = error.status === 409 && (!error.body || !/^(repair_busy|sync_busy)$/.test(error.body.error));
    var text = conflict ? '优先名单已变化，本次未覆盖' : '优先配置未确认 · ' + errText(error);
    toast(text, 'warn');
    v6ApplyExpressData(null, true);
    if (!backgroundReadsAllowed() || api.writeInFlight) return false;
    var readGen = api.writeGen;
    return get().then(function (r) {
      if (api.writeGen === readGen && !api.writeInFlight) v6ApplyExpressData(r, true);
      return false;
    }, function () { toast(text + ' · 回读失败，请刷新核对', 'warn'); return false; });
  });
  return busyWhile(el, run).then(function (ok) {
    ex.saving = false;
    v6RefreshExpress();
    v6WatchExpress();
    return ok;
  }, function (e) {
    ex.saving = false;
    toast(errText(e), 'err');
    return false;
  });
}

function v6LeashSession(ul, body, readback) {
  var rows = ul.sessions.filter(function (s) {
    return (readback ? s.identity : s.selectable) && s.session_key === body.session_key && s.mac === body.mac && s.dst_host === body.dst_host;
  });
  return rows.length === 1 ? rows[0] : null;
}
function v6LeashNumbers(grace, speed) {
  var mb = fieldNumber(grace), kbps = fieldNumber(speed);
  if (!Number.isInteger(mb) || mb < 10 || mb > 10240 || !Number.isInteger(kbps) || kbps < 128 || kbps > 1000000) {
    toast('额度应为 10–10240 MiB，下载上限应为 128–1000000 kbps，均填整数', 'warn');
    return null;
  }
  return { grace_mb: mb, leash_kbps: kbps };
}
function v6OpenLeashRepair(el) {
  var digest = V6.leash.repairSHA, gen = api.writeGen;
  if (!digest || V6.leash.saving || S.connected === false) { toast('请先重读限幅配置', 'warn'); return; }
  sheet('<h3>重建限幅配置</h3><div class="sub">无法从原文件确定设置，请重新选择开关和填写两个整数。</div>' +
    '<label class="field">后台大下载自动限幅<select id="v6-ul-repair-state" class="selbox">' +
      '<option value="">请选择</option><option value="off">关闭</option><option value="on">开启</option></select></label>' +
    '<label class="field">每组免限额' + inp('v6-ul-repair-grace', '', 'MiB', 'type="number" inputmode="numeric" min="10" max="10240" placeholder="10–10240"') + '</label>' +
    '<label class="field">共享下载上限' + inp('v6-ul-repair-rate', '', 'kbps', 'type="number" inputmode="numeric" min="128" max="1000000" placeholder="128–1000000"') + '</label>' +
    '<div class="btns"><button class="btn sec press" data-close>取消</button><button class="btn pri press" id="v6-ul-repair-review">核对设置</button></div>');
  $('#v6-ul-repair-review').onclick = function () {
    var state = $('#v6-ul-repair-state').value;
    if (state !== 'on' && state !== 'off') { toast('请选择开启或关闭限幅', 'warn'); return; }
    var values = v6LeashNumbers($('#v6-ul-repair-grace'), $('#v6-ul-repair-rate'));
    if (!values) return;
    var enabled = state === 'on';
    confirmSheet('确认重建限幅配置？', '自动限幅' + (enabled ? '开启' : '关闭') +
      '，每组前 ' + values.grace_mb + ' MiB 免限，共享下载上限 ' + values.leash_kbps +
      ' kbps。会先备份损坏原件再写入上述设置。', '确认重建').then(function (ok) {
      if (!ok) return;
      if (gen !== api.writeGen || digest !== V6.leash.repairSHA || S.page !== 'vector' || !el.isConnected || !backgroundReadsAllowed()) {
        toast('限幅配置或页面已变化，本次未覆盖', 'warn'); return;
      }
      return v6PostLeash({ action: 'config', repair_sha256: digest, enabled: enabled,
        grace_mb: values.grace_mb, leash_kbps: values.leash_kbps }, el);
    });
  };
}
function v6SaveLeashValues(el) {
  var grace = $('#v6-ul-grace'), speed = $('#v6-ul-kbps');
  var values = v6LeashNumbers(grace, speed);
  if (!values) return;
  var mb = values.grace_mb, kbps = values.leash_kbps;
  var body = { action: 'config' };
  // 非本次编辑项可能已在其他终端更改，不从旧表单回填。
  if (mb !== Number(grace.defaultValue)) body.grace_mb = mb;
  if (kbps !== Number(speed.defaultValue)) body.leash_kbps = kbps;
  if (body.grace_mb == null && body.leash_kbps == null) { toast('额度与上限未更改', 'warn'); return; }
  return v6PostLeash(body, el, null, { grace_mb: Number(grace.defaultValue), leash_kbps: Number(speed.defaultValue) });
}
function v6PostLeash(body, el, undoExpected, displayed) {
  var ul = V6.leash, act = body.action, config = act === 'config';
  var repair = config && !!body.repair_sha256, readingRepair = false;
  if (ul.saving || api.repairBusy || api.syncBusy || api.queuedActions || api.writeInFlight) {
    toast(ul.saving ? '正在核对更新限幅，请稍后再试' : '有其他操作正在执行，本次未提交', 'warn');
    return Promise.resolve(false);
  }
  var before = undoExpected || displayed || V6._committed.leash;
  var fresh = v6LeashReading(ul).fresh, gen = api.writeGen, page = S.page, wrote = false;
  var keys = ['enabled', 'grace_mb', 'leash_kbps'].filter(function (k) { return k in body; });
  var fields = { grace_mb: $('#v6-ul-grace'), leash_kbps: $('#v6-ul-kbps') }, draft = {};
  keys.forEach(function (k) { if (fields[k]) draft[k] = fields[k].value; });
  var sync = function (accepted) {
    keys.forEach(function (k) {
      if (fields[k]) syncNumberDraft(fields[k], draft[k], ul[k], accepted && !undoExpected);
    });
  };
  var undo = null, get = function () { return api.get(V6_API.updateLeash, null, { timeout: 7000 }); };
  var label = { pause_update: '暂停更新', resume_update: '解除暂停', bypass_once: '本次放行' }[act] || '更新限幅';
  ul.saving = true;
  var save = get().then(function (response) {
    if (api.writeGen !== gen || api.writeInFlight || page !== S.page || !backgroundReadsAllowed()) {
      toast('状态已变化，更新限幅未提交', 'warn'); return false;
    }
    var readable = v6ApplyLeashData(response, true);
    if (repair) {
      if (ul.repairSHA !== body.repair_sha256) { toast('配置已变化或无法安全重建，已重读，本次未覆盖', 'warn'); return false; }
    } else if (!readable) { toast(ul.configError || '更新限幅配置不可读，本次未提交', 'warn'); return false; }
    else if (!fresh || !before || act === 'read') { toast('已重新读取更新限幅，请核对配置', 'warn'); return false; }
    else if (config) {
      if (!keys.length || keys.some(function (k) { return before[k] !== ul[k]; })) {
        sync(false);
        toast('更新限幅配置已变化，已重读，本次未覆盖', 'warn'); return false;
      }
      if (keys.every(function (k) { return body[k] === ul[k]; })) { toast('更新限幅配置未变化', 'warn'); return false; }
      undo = { action: 'config' };
      keys.forEach(function (k) { undo[k] = ul[k]; });
    } else {
      var selected = v6LeashSession(ul, body);
      var restoring = act === 'pause_update' && undoExpected && undoExpected.restoreKey === body.session_key;
      if (restoring) {
        // 过期后已经没有下载行。只有刚刚核验过的同一条暂停才可以按原目标撤销。
        var sameKey = ul.sessions.filter(function (s) { return s.session_key === body.session_key; });
        if (gen !== undoExpected.restoreGen || !ul.sessionsKnown || response.pause_available !== true ||
            (undoExpected.ended ? sameKey.length !== 0 : sameKey.length !== 1 || !sameKey[0].identity || sameKey[0].paused || sameKey[0].coverage)) {
          toast('暂停目标已变化，未撤销', 'warn'); return false;
        }
      } else if (!selected || (act === 'resume_update' ? !selected.paused :
          selected.paused || !ul.enabled || !v6IsHotspotActive() || (act === 'bypass_once' && selected.bypass_once))) {
        toast('更新会话已变化或无法唯一确定，未提交', 'warn'); return false;
      }
      if (!restoring && act !== 'bypass_once' && !selected.bypass_once) {
        undo = Object.assign({}, body, { action: act === 'pause_update' ? 'resume_update' : 'pause_update' });
      }
    }
    wrote = true;
    return api.post(V6_API.updateLeash, body).then(function (r) {
      if (!r || r.ok !== true) throw HttpError('更新限幅回执异常', 200, r);
      if (!repair) return r;
      var cfg = v6LeashConfig(r);
      if (r.config_available !== true || !cfg || keys.some(function (k) { return body[k] !== cfg[k]; })) throw new Error('重建回执与请求不一致');
      readingRepair = true;
      return get();
    }).then(function (r) {
      if (repair && (!r || r.ok !== true || r.config_available !== true)) throw new Error('无法读回重建配置');
      if (api.writeGen !== gen + 2 || api.writeInFlight || !v6ApplyLeashData(r, true)) throw new Error('保存回执与当前状态不符');
      var view = v6LeashReading(ul), feedback;
      if (config) {
        if (keys.some(function (k) { return body[k] !== ul[k]; })) {
          if (repair) { toast('重建后配置已变化，已读回最新值，请核对', 'warn'); return false; }
          throw new Error('配置回执与请求不一致');
        }
        sync(true);
        feedback = { text: (repair ? '限幅配置已重建并回读' : undoExpected ? '已撤销限幅配置变更' : '更新限幅配置已保存') + ' · ' + view.text, tone: view.tone };
      } else {
        var row = v6LeashSession(ul, body, act !== 'bypass_once');
        var matched = row && (act === 'bypass_once' ? row.bypass_once && r.bypassed_sessions > 0 :
          row.paused === (act === 'pause_update'));
        var confirmed = act !== 'bypass_once' && (r.pause_available != null || r.session_key != null);
        var ended = false, covered = row && row.coverage;
        if (confirmed) {
          var exact = r.action === act && r.mac === body.mac && r.dst_host === body.dst_host && r.session_key === body.session_key &&
            r.paused === (act === 'pause_update');
          var known = r.pause_available === true && r.coverage_known === true && Array.isArray(r.covering_rules);
          var single = r.pause_changed === true && Array.isArray(r.changed_targets) && r.changed_targets.length === 1 && r.changed_targets[0] === body.dst_host;
          ended = exact && known && single && act === 'resume_update' && ul.sessionsKnown &&
            (r.session_end_reason === 'idle_expired' || r.session_end_reason === 'rule_only') &&
            !ul.sessions.some(function (s) { return s.session_key === body.session_key; });
          matched = exact && (known ? matched || ended : null);
          covered = v6LeashCoverage(r.covering_rules) || covered;
          if (!single) undo = null;
        }
        feedback = filterFeedback(label, r, null, matched);
        if (feedback.tone === 'ok' && ended) feedback.text = '本组暂停规则已解除，' + (r.session_end_reason === 'idle_expired' ? '会话已结束' : '当前无下载会话');
        if (act !== 'pause_update' && covered) {
          feedback.text = (feedback.tone === 'ok' ? (act === 'resume_update' ? '本组暂停已解除' : '本组已设放行') : feedback.text) +
            '，仍受以下规则限制 · ' + covered;
          feedback.tone = 'warn';
        }
        if (feedback.tone !== 'ok') undo = null;
        if (ul.dataplane_status === 'partial' || ul.dataplane_status === 'pending_sync') {
          feedback.text += ' · ' + view.text;
          feedback.tone = 'warn';
        }
      }
      if (!undoExpected && undo) {
        var expected = V6._committed.leash;
        if (act === 'resume_update' && confirmed) {
          expected = Object.assign({}, expected, { restoreKey: body.session_key, restoreGen: api.writeGen, ended: ended });
        }
        undoToast(feedback.text, function () { return v6PostLeash(undo, null, expected); }, { kind: feedback.tone });
      } else toast(feedback.text, feedback.tone);
      return true;
    });
  }).catch(function (e) {
    if (api.writeGen === gen || wrote && api.writeGen === gen + 2) v6ApplyLeashData(null, true);
    if (!wrote) { toast('更新限幅未提交 · ' + errText(e), 'warn'); return false; }
    if (readingRepair) { toast('已收到重建回执，回读未确认，请重新核对 · ' + errText(e), 'warn'); return false; }
    var base = repair && e.status === 409 ? errText(e) : label + '回执未确认 · ' + errText(e);
    if (!backgroundReadsAllowed() || api.writeInFlight) { toast(base + '，请刷新核对', 'warn'); return false; }
    var readGen = api.writeGen;
    return get().catch(function () { return null; }).then(function (r) {
      var known = readGen === api.writeGen && !api.writeInFlight && v6ApplyLeashData(r, true);
      if (config && known) sync(false);
      if (repair && !known && ul.repairSHA) {
        toast(base + ' · 原件仍损坏，请重新核对', 'warn');
      } else if (!config && e.body && e.body.steps) {
        var row = known && v6LeashSession(ul, body);
        var observed = row && (act === 'bypass_once' ? row.bypass_once : row.paused === (act === 'pause_update'));
        var f = filterFeedback(label, null, e, row ? observed : null);
        toast(f.text, f.tone);
      } else {
        toast(base + (known ? ' · 已重新读取，请核对当前设置' : ' · 回读失败，请刷新核对'), 'warn');
      }
      return false;
    });
  });
  var finish = function (ok) {
    ul.saving = false;
    V6.mutUntil.leash = Date.now() + 1500;
    v6RefreshExpress(); // 与优先策略共享概览磁贴、护航子页和设备状态条。
    return ok;
  };
  return busyWhile(el, save).then(finish, function (e) { toast(errText(e), 'err'); return finish(false); });
}

function v6PostThermo(payload, el, msg, fromUndo) {
  var undoPayload = {};
  var hasKey = false;
  ['enabled', 'stage2_shaper_enabled', 'stage1_temp_c', 'stage2_temp_c', 'low_bat_pct'].forEach(function (k) {
    if (payload && Object.prototype.hasOwnProperty.call(payload, k) && payload[k] !== undefined) {
      undoPayload[k] = V6._committed.thermo[k];
      hasKey = true;
    }
  });
  if (api && typeof api.bumpWriteGen === 'function') api.bumpWriteGen();
  V6.mutUntil.thermo = Date.now() + 1500;
  return busyWhile(el, api.post(V6_API.thermo, payload, { timeout: 8000 })).then(function (r) {
    v6ApplyThermoData(r || payload, true);
    v6PaintHeaderBadges();
    v6RefreshHeroDom();
    v6RefreshActiveSubviewDom();
    v6RefreshDevicesBannerDom();
    if (!fromUndo && msg && hasKey && typeof undoToast === 'function') {
      undoToast(msg, function () {
        ['enabled', 'stage2_shaper_enabled', 'stage1_temp_c', 'stage2_temp_c', 'low_bat_pct'].forEach(function (k) {
          if (Object.prototype.hasOwnProperty.call(undoPayload, k)) {
            V6.thermo[k] = undoPayload[k];
          }
        });
        v6RefreshHeroDom();
        return v6PostThermo(undoPayload, null, '已撤销温控保护变更', true);
      });
    } else if (msg) {
      toast(msg);
    }
  }).catch(function (e) {
    V6.mutUntil.thermo = 0;
    if (e && e.body && e.body.config_saved && e.body.thermo_apply_pending) {
      v6ApplyThermoData(e.body, true);
      v6RefreshHeroDom();
      v6RefreshActiveSubviewDom();
      v6RefreshDevicesBannerDom();
      toast('配置已保存，' + v6ThermoStageZh(V6.thermo.stage), 'warn');
    } else {
      toast(errText(e), 'err');
    }
    v6LoadCockpitAll();
  });
}

// 其它错误也可能带有 ipv6_partial。只有后端明确归类、且同一份恢复报告
// 已经回读时，才把失败原因显示为已确认的覆盖缺口。
function v6ConfirmedIPv6Partial(error, latest) {
  var body = error.status === 500 && error.body, report = body && body.report;
  if (!report || !latest || body.ok !== false || body.status !== 'partial' ||
      typeof body.detail !== 'string' || body.detail.indexOf('IPv6') < 0 || body.error !== body.detail ||
      report.complete !== false || report.firewall_updated !== true || report.ipv6_skipped ||
      !Array.isArray(report.downstream_ifaces) || !report.downstream_ifaces.length ||
      !Number.isSafeInteger(report.restored_at_ms) || report.restored_at_ms <= 0 ||
      !Array.isArray(report.warnings) || report.warnings.indexOf(body.detail) < 0 ||
      JSON.stringify(report) !== JSON.stringify(latest)) return false;
  var rows = report.ipv6_partial;
  if (!rows || typeof rows !== 'object' || Array.isArray(rows)) return false;
  var macs = Object.keys(rows), selected = 0;
  return macs.length > 0 && macs.every(function (mac) {
    var row = rows[mac];
    if (!v6ValidMac(mac) || !row || !Number.isInteger(row.mark_id) || row.mark_id < 1 || row.mark_id > 99 ||
        !Number.isInteger(row.selected) || row.selected < 0 || row.selected > 16 ||
        !Number.isSafeInteger(row.conflicts) || row.conflicts < 0 ||
        !Number.isSafeInteger(row.over_capacity) || row.over_capacity < 0) return false;
    selected += row.selected;
    return row.over_capacity > 0 ? row.selected > 0 : row.conflicts > 0;
  }) && Number.isSafeInteger(report.ipv6_addrs_synced) && report.ipv6_addrs_synced >= selected;
}
// 重放回执和最近一次报告必须指向同一次操作。断连时允许刷新状态，但不再触发重放。
function v6RestoreSubtrees(btn) {
  if (api.repairBusy || api.syncBusy) { toast(errText(repairConflict()), 'warn'); return Promise.resolve(false); }
  if (V6.restoringSubtrees) { toast('分流规则重放正在核验', 'warn'); return Promise.resolve(false); }
  V6.restoringSubtrees = true;
  var result, error, observed;
  var task = api.post(V6_API.nativeSubtrees, { action: 'full_restore' })
    .then(function (r) { result = r; }, function (e) { error = e; })
    .then(function () {
      if (error && error.status >= 400 && error.status < 500) return;
      var accept = statusReader();
      return api.get(V6_API.nativeSubtrees).then(function (r) {
        if (!accept('subtreeRestoreSeq') || !r || r.ok !== true) return;
        observed = r;
        var ratios = r.qos_ratios || r.dynamic_qos;
        v6ApplyScreenshotPackSummary({ native_subtrees: {
          full_restores: r.counters ? r.counters.full_restores : r.full_restores,
          dynamic_qos: ratios && ratios.mode && ratios.tier1_pct != null && ratios.tier2_pct != null && ratios.tier3_pct != null ? ratios : null
        } });
        v6RefreshActiveSubviewDom();
      });
    });
  return busyWhile(btn, task).then(function () {
    V6.restoringSubtrees = false;
    var report = result && result.report, latest = observed && observed.last_restore;
    if (error) {
      if (v6ConfirmedIPv6Partial(error, latest)) {
        toast('分流规则仅部分覆盖 · ' + error.body.detail, 'warn');
      } else {
        var body = error.body, message = errText(error);
        if (body && body.detail && body.detail === body.error && message === body.error + ' · ' + body.detail) message = body.detail;
        toast((error.status >= 400 && error.status < 500 ? '分流规则重放被拒绝' : '分流规则重放未确认') + ' · ' + message, 'err');
      }
    } else if (!result || result.ok !== true || result.status === 'partial' || !report || !latest ||
        !Number.isSafeInteger(report.restored_at_ms) || report.restored_at_ms <= 0 || report.ipv6_partial || latest.ipv6_partial ||
        latest.restored_at_ms !== report.restored_at_ms || latest.complete !== true || report.complete !== true) {
      toast('分流规则重放未完整核验，请核对最近一次报告', 'warn');
    } else {
      var pending = num(latest.app_limit_pending), warning = Array.isArray(latest.warnings) && latest.warnings[0] || latest.ipv6_skipped;
      if (pending || warning) {
        toast('分流规则已重放' + (pending ? ' · ' + pending + ' 项应用限速待同步' : '') + (warning ? ' · ' + warning : ''), 'warn');
      } else {
        toast('分流规则重放完成，已核对本次报告');
        return true;
      }
    }
    return false;
  }, function (e) {
    V6.restoringSubtrees = false;
    toast('分流规则重放回读失败 · ' + errText(e), 'err');
    return false;
  });
}
/* ═════════════════════ 全局事件委托与生命周期钩子 ═════════════════════ */
function v6BindEvents() {
  if (typeof document === 'undefined' || document.__v6Bound) return;
  document.__v6Bound = true;
  window.addEventListener('storage', function (ev) {
    if (ev.key !== V6_LEAK_RECEIPTS) return;
    v6RefreshLeakBadges();
    v6RefreshHeroDom();
    v6RefreshDevicesBannerDom();
  });

  var scScrim = document.getElementById('v6-scalpel-scrim');
  if (scScrim) scScrim.addEventListener('click', function () { closeScalpelDrawer(false); });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && V6.scalpel.open && !v6IsSheetShowing()) {
      closeScalpelDrawer(false);
      return;
    }
    if (e.key === 'Enter' && e.target && e.target.id === 'v6-host-dom-inp') {
      e.preventDefault();
      // 只有核对提交目标的回调才可清空输入，防止清掉用户继续键入的下一项。
      v6BlockHostDomain(e.target.value, e.target);
    }
  }, true);

  /* 记录 <details class="v6-adv-fold"> 展开态，保证后台轮询 morph 时不会自动合上用户展开的高级设置，并在用户点击展开时调用 ensureAboveTabbar 防底栏遮挡 */
  document.addEventListener('toggle', function (e) {
    var dt = typeof evEl === 'function' ? evEl(e) : (e && e.target && e.target.nodeType === 3 ? e.target.parentNode : e && e.target);
    if (dt && dt.matches && dt.matches('details[data-lgd-id]')) {
      var id = dt.getAttribute('data-lgd-id');
      if (dt.open && V6.lg.inspectedId !== id) {
        V6.lg.inspectedId = id;
        // Older WebViews don't support grouping native details by name.
        $$('details[data-lgd-id][open]', dt.parentNode).forEach(function (record) {
          if (record !== dt) record.open = false;
        });
        if (typeof ensureAboveTabbar === 'function') ensureAboveTabbar(dt);
      } else if (!dt.open && V6.lg.inspectedId === id) {
        V6.lg.inspectedId = '';
      }
    }
    if (dt && dt.matches && dt.matches('details[data-v6-fold]')) {
      var fk = dt.getAttribute('data-v6-fold');
      var wasOpen = fk ? !!V6.advOpen[fk] : false;
      if (fk) V6.advOpen[fk] = !!dt.open;
      var tapped = !!(dt._v6UserTapAt && Date.now() - dt._v6UserTapAt < 800);
      if (dt._v6UserTapAt) dt._v6UserTapAt = 0;
      if (dt.open && (tapped || !wasOpen) && typeof ensureAboveTabbar === 'function') {
        ensureAboveTabbar(dt);
      }
    }
  }, true);

  document.addEventListener('input', function (e) {
    var t = e.target;
    if (!t) return;
    if (t.id === 'lgd-q') {
      V6.lg.q = t.value;
      V6.lg.visibleLimit = 30;
      v6RefreshLeakRows();
    } else if (t.id === 'v6-sc-q') {
      V6.scalpel.q = t.value;
      v6RefreshScalpelDrawerList();
    } else if (t.id === 'v6-host-q') {
      V6.host.q = t.value;
      var hl = document.getElementById('v6-host-dynamic-list');
      if (hl) {
        var nextInner = V6.host.mode === 'traffic'
          ? v6RenderHostTrafficRankHtml()
          : (V6.host.mode === 'power' ? v6RenderHostPowerListHtml() : v6RenderHostLiveListHtml());
        morph(hl, nextInner);
      }
    }
  });

  document.addEventListener('click', function (e) {
    var t = typeof evEl === 'function' ? evEl(e) : (e && e.target && e.target.nodeType === 3 ? e.target.parentNode : e && e.target);
    if (!t || typeof t.closest !== 'function') return;
    if (!t.closest('.dd') && typeof closeDD === 'function') closeDD();

    var foldSum = t.closest('details[data-v6-fold] > summary');
    if (foldSum && foldSum.parentNode) {
      foldSum.parentNode._v6UserTapAt = Date.now();
    }

    /* 0. 全站原生 .seg 弹簧分段器（v6-tab / v6-host-mode / v6-host-period / v6-host-net / v6-sc-scope） */
    var segBtn = t.closest('.seg button');
    if (segBtn && segBtn.parentNode) {
      var sg = segBtn.parentNode;
      var sk = sg.getAttribute('data-seg');
      var sv = segBtn.getAttribute('data-v');
      if (sk === 'v6-tab' || sk === 'v6-host-mode' || sk === 'v6-host-period' || sk === 'v6-host-net' || sk === 'v6-sc-scope') {
        e.stopPropagation();
        if (segBtn.classList.contains('on') || sg.classList.contains('pending')) return;
        if (typeof haptic === 'function') haptic(8);
        $$('button', sg).forEach(function (b) { b.classList.toggle('on', b === segBtn); });
        sg.classList.remove('jelly');
        if (typeof placeSegs === 'function') placeSegs(sg.parentNode);

        if (sk === 'v6-tab') {
          V6.subtab = sv || 'escort';
          LS.set('hnc6.v6_subtab', V6.subtab);
          v6RefreshHeroDom();
          v6RefreshNavBadges();
          v6RefreshActiveSubviewDom();
          if (V6.subtab === 'host') v6EnsureHostModeLoaded(false);
          else v6SyncHostPollTimer();
        } else if (sk === 'v6-host-mode') {
          V6.host.mode = sv || 'live';
          LS.set('hnc6.v6_host_mode', V6.host.mode);
          v6RefreshActiveSubviewDom();
          v6EnsureHostModeLoaded(false);
        } else if (sk === 'v6-host-period') {
          V6.host.period = sv || 'today';
          LS.set('hnc6.v6_host_period', V6.host.period);
          v6LoadHostTraffic(true);
        } else if (sk === 'v6-host-net') {
          V6.host.net = sv || 'all';
          LS.set('hnc6.v6_host_net', V6.host.net);
          v6LoadHostTraffic(true);
        } else if (sk === 'v6-sc-scope') {
          V6.scalpel.scopeDomain = sv || 'all';
          V6.scalpel.loading = true;
          V6.scalpel.err = '';
          V6.scalpel.drawerFlows = null;
          V6.scalpel.drawerTotal = 0;
          v6RefreshScalpelDrawerList();
          v6ResetScalpelScroll();
          v6FetchScalpelFlows();
        }
        return;
      }
    }

    /* 1. 兼容旧式 data-v6-subtab 切换触发器 */
    var subBtn = t.closest('[data-v6-subtab]');
    if (subBtn) {
      e.stopPropagation();
      var nextSub = subBtn.getAttribute('data-v6-subtab') || 'escort';
      if (typeof haptic === 'function') haptic(8);
      openV6Subtab(nextSub);
      return;
    }

    /* 2. Hero 控制中心三联磁贴 (.cc-tile[data-v6-tile] 与兼容 [data-v6-bento]) */
    var tileBtn = t.closest('[data-v6-tile], [data-v6-bento]');
    if (tileBtn) {
      e.stopPropagation();
      if (tileBtn.classList.contains('busy')) return;
      if (typeof haptic === 'function') haptic(10);
      var bKind = tileBtn.getAttribute('data-v6-tile') || tileBtn.getAttribute('data-v6-bento');
      if (bKind === 'express') {
        v6PostExpress({ enabled: !V6.express.enabled }, tileBtn);
      } else if (bKind === 'leash') {
        v6PostLeash(v6LeashReading(V6.leash).fresh ? { action: 'config', enabled: !V6.leash.enabled } : { action: 'read' }, tileBtn);
      } else if (bKind === 'thermo') {
        var nextTh = !V6.thermo.enabled;
        V6.thermo.enabled = nextTh;
        v6RefreshHeroDom();
        if (V6.subtab === 'escort') v6RefreshActiveSubviewDom();
        v6PostThermo({ enabled: nextTh }, tileBtn, nextTh ? '已开启机身温控保护' : '已关闭机身温控保护');
      }
      return;
    }

    /* 3. 卡片内圆形拨动开关 */
    var vTog = t.closest('[data-v6-tog]');
    if (vTog) {
      e.stopPropagation();
      e.preventDefault();
      if (vTog.disabled || vTog.classList.contains('pending')) return;
      var nextOn = vTog.getAttribute('aria-checked') !== 'true';
      if (typeof haptic === 'function') haptic(10);
      var kind = vTog.getAttribute('data-v6-tog');
      if (kind !== 'express' && kind !== 'express-auto' && kind !== 'leash') vTog.setAttribute('aria-checked', String(nextOn));
      if (kind === 'lgd-notify') {
        v6SaveLeakGuardConfig({ notify_enabled: nextOn }, vTog, nextOn ? '已允许发送泄露提醒' : '已关闭手机状态栏提醒');
      } else if (kind === 'express') {
        v6PostExpress({ enabled: nextOn }, vTog);
      } else if (kind === 'express-auto') {
        v6PostExpress({ auto_detect: nextOn }, vTog);
      } else if (kind === 'leash') {
        v6PostLeash({ action: 'config', enabled: nextOn }, vTog);
      } else if (kind === 'thermo') {
        V6.thermo.enabled = nextOn;
        v6RefreshHeroDom();
        v6PostThermo({ enabled: nextOn }, vTog, nextOn ? '高温与低电量保护已开启' : '高温与低电量保护已关闭');
      } else if (kind === 'thermo-shaper') {
        V6.thermo.stage2_shaper_enabled = nextOn;
        v6PostThermo({ stage2_shaper_enabled: nextOn }, vTog, nextOn ? '已开启严重过热自动收紧后台网速' : '已关闭过热限速降温');
      } else if (kind === 'host-sys') {
        V6.host.includeSystem = nextOn;
        LS.set('hnc6.v6_host_sys', nextOn ? '1' : '0');
        v6EnsureHostModeLoaded(true);
      } else if (kind === 'host-self-capture') {
        v6ToggleSelfCapture(nextOn, vTog);
      }
      return;
    }

    /* 4. 按钮动作分发 */
    var actEl = t.closest('[data-v6-act]');
    if (!actEl) return;
    var act = actEl.getAttribute('data-v6-act');
    var readSession = S.dpiSession;
    e.stopPropagation();

    switch (act) {
      case 'go-vector':
        if (typeof go === 'function') go('vector');
        break;
      case 'go-privacy':
        v6FocusPrivacyPanel();
        break;
      case 'go-host':
        openV6Subtab('host', { mode: actEl.getAttribute('data-mode') || 'live' });
        break;
      case 'focus-fold':
        var section = actEl.closest('[data-disclosure]');
        var disclosure = section && section.querySelector('.fold');
        if (!disclosure) return;
        var expanded = section.classList.toggle('open');
        V6.advOpen[section.getAttribute('data-disclosure')] = expanded;
        actEl.setAttribute('aria-expanded', String(expanded));
        if (expanded) {
          disclosure.removeAttribute('inert');
          if (typeof ensureAboveTabbar === 'function') ensureAboveTabbar(section);
        } else {
          disclosure.setAttribute('inert', '');
        }
        break;
      case 'toggle-health':
        var hd = document.getElementById('v6-health-drawer');
        V6.healthOpen = hd ? hd.hidden : !V6.healthOpen;
        V6.dismissedHealth = V6.healthOpen ? '' : actEl.getAttribute('data-health-state');
        if (hd) hd.hidden = !V6.healthOpen;
        actEl.setAttribute('aria-expanded', String(V6.healthOpen));
        var hm = document.getElementById('v6-hero-mount');
        if (hm) hm._v6LastHtml = '';
        break;
      case 'open-scalpel':
        openScalpelDrawer(
          actEl.getAttribute('data-mac') || '',
          actEl.getAttribute('data-ip') || '',
          actEl.getAttribute('data-name') || '',
          actEl.getAttribute('data-scope') || ''
        );
        break;
      case 'scalpel-close':
        closeScalpelDrawer();
        break;
      case 'scalpel-all-scope':
        V6.scalpel.scopeMac = '';
        V6.scalpel.scopeIp = '';
        V6.scalpel.devName = '';
        V6.scalpel.scopeDomain = 'all';
        V6.scalpel.loading = true;
        V6.scalpel.err = '';
        V6.scalpel.drawerFlows = null;
        V6.scalpel.drawerTotal = 0;
        var bd0 = document.getElementById('v6-scalpel-body');
        if (bd0) {
          var nextBdHtml = v6ScalpelDrawerBodyHtml();
          if (bd0.firstElementChild && typeof morph === 'function') morph(bd0, nextBdHtml);
          else bd0.innerHTML = nextBdHtml;
          if (typeof placeSegs === 'function') placeSegs(bd0);
        }
        v6ResetScalpelScroll();
        v6FetchScalpelFlows();
        break;
      case 'scalpel-pause':
        V6.scalpel.paused = !V6.scalpel.paused;
        actEl.textContent = V6.scalpel.paused ? '已暂停刷新' : '2秒自动刷新';
        actEl.classList.toggle('warn', V6.scalpel.paused);
        if (!V6.scalpel.paused) v6FetchScalpelFlows();
        break;
      case 'scalpel-proto':
        V6.scalpel.protoFilter = actEl.getAttribute('data-proto') || 'ALL';
        $$('#v6-scalpel-body [data-v6-act="scalpel-proto"]').forEach(function (b) { b.classList.toggle('on', b === actEl); });
        v6RefreshScalpelDrawerList();
        v6ResetScalpelScroll();
        break;
      case 'scalpel-cut-once':
      case 'scalpel-cut-freeze':
        var fid = actEl.getAttribute('data-fid');
        var fl = v6UniqueFlowById(v6FilteredScalpelDrawerFlows(), fid);
        if (fl) v6CutFlow(fl, act === 'scalpel-cut-freeze', actEl);
        break;
      case 'host-fw-refresh':
        busyWhile(actEl, v6LoadHostFirewall(true)).then(function (r) {
          if (readSession !== S.dpiSession) return;
          var feedback = v6HostRefreshFeedback([r], ['防火墙']);
          toast(feedback.text, feedback.tone);
        });
        break;
      case 'host-refresh-all':
        busyWhile(actEl, Promise.all([
          v6LoadHostTraffic(true),
          v6LoadHostFirewall(true),
          v6LoadHostPower(true),
          v6LoadHostPrivacy(true)
        ])).then(function (results) {
          if (readSession !== S.dpiSession) return;
          var feedback = v6HostRefreshFeedback(results, ['流量', '防火墙', '耗电', '风险巡检']);
          toast(feedback.text, feedback.tone);
        });
        break;
      case 'host-power-refresh':
        busyWhile(actEl, v6LoadHostPower(true)).then(function (r) {
          if (readSession !== S.dpiSession) return;
          var feedback = v6HostRefreshFeedback([r], ['耗电统计']);
          toast(feedback.text, feedback.tone);
        });
        break;
      case 'host-psort':
        V6.host.powerSort = actEl.getAttribute('data-sort') || 'bg_mah';
        LS.set('hnc6.v6_host_psort', V6.host.powerSort);
        $$('#v6-host-list-card [data-v6-act="host-psort"]').forEach(function (b) { b.classList.toggle('on', b === actEl); });
        v6LoadHostPower(false);
        break;
      case 'host-privacy-refresh':
        busyWhile(actEl, v6LoadHostPrivacy(true)).then(function (r) {
          if (readSession !== S.dpiSession) return;
          var feedback = v6HostRefreshFeedback([r], ['风险巡检']);
          toast(feedback.text, feedback.tone);
        });
        break;
      case 'host-app-open':
        v6OpenHostAppSheet(
          num(actEl.getAttribute('data-uid'), -1),
          actEl.getAttribute('data-pkg') || '',
          actEl.getAttribute('data-name') || '',
          actEl.getAttribute('data-sys') === '1',
          actEl.getAttribute('data-members') || ''
        );
        break;
      case 'host-fw-set':
        v6SetHostUidFirewall(
          num(actEl.getAttribute('data-uid'), -1),
          actEl.getAttribute('data-fw-mode'),
          actEl.getAttribute('data-pkg') || '',
          actEl.getAttribute('data-name') || '',
          actEl,
          false
        );
        break;
      case 'host-fw-clear':
        v6ClearHostFirewall(actEl);
        break;
      case 'host-dns-block':
        v6BlockHostDomain(actEl.getAttribute('data-domain') || '', actEl);
        break;
      case 'host-dns-add':
        var dinp = document.getElementById('v6-host-dom-inp');
        v6BlockHostDomain(dinp ? dinp.value : '', actEl);
        break;
      case 'host-dns-unblock':
        v6UnblockHostDomain(actEl.getAttribute('data-domain') || '', actEl, false);
        break;
      case 'host-ip-unblock':
        v6UnblockHostUidIp(
          num(actEl.getAttribute('data-uid'), -1),
          actEl.getAttribute('data-ip') || '',
          actEl.getAttribute('data-pkg') || '',
          actEl.getAttribute('data-name') || '',
          actEl,
          false
        );
        break;
      case 'host-uid-ip-clear':
        v6ClearHostUidIps(
          num(actEl.getAttribute('data-uid'), -1),
          actEl.getAttribute('data-pkg') || '',
          actEl.getAttribute('data-name') || '',
          actEl
        );
        break;
      case 'host-sheet-cut':
        var hfid = actEl.getAttribute('data-fid');
        var hfl = v6UniqueFlowById(V6.host.appSheet.flows, hfid);
        if (hfl) v6CutFlow(hfl, actEl.getAttribute('data-freeze') === '1', actEl);
        break;
      case 'lgd-refresh':
        busyWhile(actEl, v6LoadLeakGuard(true)).then(function (r) {
          if (readSession !== S.dpiSession) return;
          if (r) toast('隐私安检列表已刷新');
          else toast(V6.lg.readErr || '安检列表尚未刷新，请稍后重试', 'warn');
        });
        break;
      case 'lgd-clear':
        v6ClearLeakGuard(actEl);
        break;
      case 'lgd-save-cfg':
        v6SaveLeakGuardConfig(null, actEl, '通知提醒与保留设置已保存');
        break;
      case 'lgd-origin-filter':
        V6.lg.originFilter = actEl.getAttribute('data-origin') || 'ALL';
        V6.lg.visibleLimit = 30;
        $$('#v6-leakguard-card [data-v6-act="lgd-origin-filter"]').forEach(function (b) {
          b.classList.toggle('on', b === actEl);
          b.setAttribute('aria-pressed', String(b === actEl));
        });
        if (typeof focusLayout === 'function' && focusLayout()) v6FocusFilterLabel();
        v6RefreshLeakRows();
        break;
      case 'lgd-filter':
        V6.lg.typeFilter = actEl.getAttribute('data-type') || 'ALL';
        V6.lg.visibleLimit = 30;
        $$('#v6-leakguard-card [data-v6-act="lgd-filter"]').forEach(function (b) {
          b.classList.toggle('on', b === actEl);
          b.setAttribute('aria-pressed', String(b === actEl));
        });
        if (typeof focusLayout === 'function' && focusLayout()) v6FocusFilterLabel();
        v6RefreshLeakRows();
        break;
      case 'lgd-show-more':
        V6.lg.visibleLimit = Math.max(30, num(V6.lg.visibleLimit, 30)) + 50;
        v6RefreshLeakRows();
        break;
      case 'lgd-copy-raw':
        var cpId = actEl.getAttribute('data-id');
        var cpEv = V6.lg.events.filter(function (x) { return x.id === cpId; })[0];
        if (cpEv && cpEv.raw_value) {
          if (typeof copyText === 'function') {
            copyText(cpEv.raw_value).then(function (ok) {
              toast(ok ? '已复制完整明文内容' : '复制失败', ok ? 'ok' : 'err');
            });
          } else if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(cpEv.raw_value).then(function () { toast('已复制完整明文内容'); }).catch(function () {});
          }
        }
        break;
      case 'lgd-toggle-row':
      case 'lgd-toggle-btn':
        var eid = actEl.getAttribute('data-id');
        if (!eid) break;
        if (V6.lg.openIds[eid]) delete V6.lg.openIds[eid];
        else V6.lg.openIds[eid] = 1;
        var itemEl = actEl.closest('.lgd-item');
        if (itemEl) {
          var openNow = !!V6.lg.openIds[eid];
          itemEl.classList.toggle('is-open', openNow);
          var fr = itemEl.querySelector('.lgd-forensic');
          if (fr) {
            if (openNow && !fr.innerHTML) {
              var evFound = V6.lg.events.filter(function (x) { return x.id === eid; })[0];
              if (evFound) fr.innerHTML = v6RenderLeakForensicInnerHtml(evFound);
            }
            fr.hidden = !openNow;
          }
          var tb = itemEl.querySelector('[data-v6-act="lgd-toggle-btn"]');
          if (tb) tb.textContent = openNow ? '收起原文' : '查看原文';
        }
        break;
      case 'lgd-block-domain':
        v6BlockLeakDomain(actEl.getAttribute('data-id'), actEl);
        break;
      case 'lgd-ignore-sheet':
        var igId = actEl.getAttribute('data-id');
        var igEv = V6.lg.events.filter(function (x) { return x.id === igId; })[0];
        if (igEv) v6OpenLeakWhitelistSheet(igEv);
        break;
      case 'lgd-wl-remove':
        var widAttr = actEl.getAttribute('data-wid');
        if (widAttr != null && widAttr !== '') {
          v6RemoveLeakWhitelist(widAttr, actEl);
        } else {
          var wIdx = Math.round(num(actEl.getAttribute('data-widx'), -1));
          if (wIdx >= 0) v6RemoveLeakWhitelist(wIdx, actEl);
        }
        break;
      case 'lgd-undo-block':
        v6UndoLeakBlock(
          actEl.getAttribute('data-uid') || '',
          actEl.getAttribute('data-host') || '',
          actEl.getAttribute('data-tscope') || '',
          actEl,
          actEl.getAttribute('data-app-uid') || ''
        );
        break;
      case 'lgd-cut-conn':
        var ceid = actEl.getAttribute('data-id');
        var cev = v6UniqueFlowById(V6.lg.events, ceid);
        if (cev) v6CutLeakEventConn(cev, actEl);
        break;
      case 'express-dev':
        var emac = String(actEl.getAttribute('data-mac') || '').toLowerCase();
        if (!v6ValidMac(emac)) break;
        v6PostExpress({ mac: emac, add: V6.express.forced_macs.indexOf(emac) < 0 }, actEl);
        break;
      case 'leash-preset-grace':
        var pMb = Number(actEl.getAttribute('data-mb'));
        if ([100, 200, 500, 1024].indexOf(pMb) >= 0) v6PostLeash({ action: 'config', grace_mb: pMb }, actEl);
        break;
      case 'leash-repair':
        v6OpenLeashRepair(actEl);
        break;
      case 'leash-save':
        v6SaveLeashValues(actEl);
        break;
      case 'leash-release':
        var rMac = actEl.getAttribute('data-mac') || '';
        v6PostLeash({
          action: 'bypass_once',
          session_key: actEl.getAttribute('data-skey') || '',
          mac: v6ValidMac(rMac) ? rMac : '',
          dst_host: actEl.getAttribute('data-host') || ''
        }, actEl);
        break;
      case 'leash-pause-toggle':
        var isPaused = actEl.getAttribute('data-paused') === '1';
        var pMac = actEl.getAttribute('data-mac') || '';
        v6PostLeash({
          action: isPaused ? 'resume_update' : 'pause_update',
          session_key: actEl.getAttribute('data-skey') || '',
          mac: v6ValidMac(pMac) ? pMac : '',
          dst_host: actEl.getAttribute('data-host') || ''
        }, actEl);
        break;
      case 'thermo-save':
        var t1 = clamp(Math.round(num(($('#v6-th-t1') || {}).value, 42)), 30, 70);
        var t2 = clamp(Math.round(num(($('#v6-th-t2') || {}).value, 45)), 32, 75);
        if (t2 < t1) {
          toast('二级降温温度不能低于一级省电温度', 'warn');
          break;
        }
        V6.thermo.stage1_temp_c = t1;
        V6.thermo.stage2_temp_c = t2;
        v6PostThermo({
          stage1_temp_c: t1,
          stage2_temp_c: t2
        }, actEl, '温控触发温度已保存：' + t1 + '°C / ' + t2 + '°C');
        break;
      case 'bb-sample':
      case 'bb-clear':
        v6BlackboxAction(act === 'bb-clear', actEl);
        break;
      case 'subtrees-sync': v6RestoreSubtrees(actEl); break;
      case 'backup-export':
        window.HNCSettingsPanel.exportBackup(actEl);
        break;
      case 'backup-import-pick':
        var fin = document.getElementById('v6-backup-file');
        if (!fin) {
          fin = document.createElement('input');
          fin.id = 'v6-backup-file';
          fin.type = 'file';
          fin.accept = '.json,application/json';
          fin.hidden = true;
          document.body.appendChild(fin);
        }
        fin.click();
        break;
    }
  }, true);
}

/* 启动与轮询协同 */
function v6RefreshSummarySilent() {
  if (S.vectorSyncState === 'supported') return;
  if (V6.apiSupported.lg) v6LoadLeakGuard();
  if (V6.apiSupported.v6) v6LoadCockpitAll();
}

function v6BootInit() {
  if (S.vectorSyncState !== 'supported') {
    v6RefreshSummarySilent();
  }
  v6EnsureLeakStream();
  if (V6.scalpel.open) v6StartScalpelTimer();
  if (V6.host.appSheet.open) v6StartHostAppSheetTimer();
}

function v6OnPollTick(tickN) {
  v6SyncHostPollTimer();
  if (S.page === 'vector') {
    if (S.coreSyncErr || !V6.healthDeadline) v6RefreshHeroDom();
    if ((KSU || !V6.lg.sseActive) && tickN % 2 === 0 && V6.apiSupported.lg) v6LoadLeakGuard();
    if (tickN % 3 === 0 && V6.apiSupported.v6) v6LoadCockpitAll();
  } else if (S.vectorSyncState !== 'supported' && tickN % 10 === 0) {
    if (V6.apiSupported.lg) v6LoadLeakGuard();
  }
}

function v6OnVisibility(hidden) {
  hidden = hidden || !backgroundReadsAllowed();
  v6SyncHostPollTimer(hidden);
  if (hidden) {
    v6StopExpressWatch();
    v6StopLeakGuardSSE();
    v6StopScalpelTimer();
    v6PauseHostAppSheetTimer();
  } else {
    v6EnsureLeakStream();
    if (S.page === 'vector') {
      v6LoadLeakGuard();
      v6LoadCockpitAll();
      if (V6.subtab === 'host') v6EnsureHostModeLoaded(false);
    }
    if (V6.scalpel.open) {
      if (!V6.scalpel.paused) v6FetchScalpelFlows();
      v6StartScalpelTimer();
    }
    if (V6.host.appSheet.open) {
      v6FetchHostAppFlows();
      v6StartHostAppSheetTimer();
    }
  }
}

v6BindEvents();
if (typeof window !== 'undefined' && !window.HNCVectorV6) {
  window.openV6Subtab = openV6Subtab;
  window.HNCVectorV6 = {
    V6: V6,
    escapeHtml: escapeHtml,
    highlightRawSnippet: highlightRawSnippet,
    openSubtab: openV6Subtab,
    openScalpelDrawer: openScalpelDrawer,
    closeScalpelDrawer: closeScalpelDrawer,
    focusPrivacy: v6FocusPrivacyPanel,
    ingestSync: v6IngestVectorSync,
    renderVectorPage: renderVectorPage
  };
}
