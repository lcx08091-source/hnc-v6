/* HNC WebUI · core.js —— 基础工具、图标、传输层(KSU 桥接 / 同源 fetch)、toast、全局状态 S、能力、数据加载

  脚本组织: 经典脚本(不是 ES module —— 部分 KSU WebView 用 file:// 加载, module 脚本会被拒),
  由 index.html 按 hyalite → core → fx → devices → apps → stats → settings → sheets → main 的顺序
  同步加载。各文件顶层的 var / function 共处同一个全局作用域, 与拆分前的单个 IIFE 等价。
  约束: 文件里"加载时立即执行"的代码(含它注册的回调最终会调用的函数)只能依赖本文件及之前文件
  定义的名字 —— 远程加载时两个 <script> 之间事件循环可能先跑 rAF/事件回调; 启动逻辑全在 main.js。 */
'use strict';

/* ═════════════════════ 老内核 WebView 兼容补丁与基础工具 ═════════════════════ */
if (!String.prototype.padStart) {
  String.prototype.padStart = function (len, fill) {
    var s = String(this), n = len >> 0, p = String(fill === undefined ? ' ' : fill);
    if (s.length >= n || !p) return s;
    n -= s.length;
    while (p.length < n) p += p;
    return p.slice(0, n) + s;
  };
}
if (typeof Element !== 'undefined') {
  if (!Element.prototype.matches) {
    Element.prototype.matches = Element.prototype.msMatchesSelector || Element.prototype.webkitMatchesSelector || function () { return false; };
  }
  if (!Element.prototype.closest) {
    Element.prototype.closest = function (s) {
      var el = this;
      while (el && el.nodeType === 1) { if (el.matches(s)) return el; el = el.parentElement || el.parentNode; }
      return null;
    };
  }
  if (!Element.prototype.replaceWith) {
    Element.prototype.replaceWith = function (nu) {
      if (this.parentNode && nu) this.parentNode.replaceChild(nu, this);
    };
  }
  if (!Element.prototype.remove) {
    Element.prototype.remove = function () {
      if (this.parentNode) this.parentNode.removeChild(this);
    };
  }
}
function evEl(e) { var t = e && e.target; return t && t.nodeType === 3 ? t.parentNode : t; }
function isUsbTetherIface(s) { return /(^|_)(rndis|ncm|usb)\d*$/i.test(String(s || '').trim()); }

var $ = function (s, r) { return (r || document).querySelector(s); };
var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[c]; }); }
function sum(a, f) { return a.reduce(function (s, x) { return s + (f ? f(x) : x); }, 0); }
function num(v, d, min) {
  // 指定下限时只接受完整的数值或旧版数字字符串，缺测可显式回退到 null。
  if (min != null) {
    if (typeof v === 'string' && /^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(v.trim())) v = Number(v);
    return Number.isFinite(v) && v >= min ? v : d;
  }
  var n = parseFloat(v);
  return isFinite(n) ? n : (d || 0);
}
function clamp(v, a, b) { return Math.max(a, Math.min(b, v)); }
function trim0(s) { return String(s).replace(/(\.\d*?[1-9])0+$/, '$1').replace(/\.0+$/, ''); }
function pad2(n) { return String(n).padStart(2, '0'); }
var _memLS = { 'hnc6.style': 'liquid', 'hnc6.theme': 'light', 'hnc6.glass_tint': '38' };
if (typeof window !== 'undefined' && window.__HNC_BOOT_PREFS__ && typeof window.__HNC_BOOT_PREFS__ === 'object') {
  Object.keys(window.__HNC_BOOT_PREFS__).forEach(function (k) {
    if (window.__HNC_BOOT_PREFS__[k] != null) _memLS[k] = String(window.__HNC_BOOT_PREFS__[k]);
  });
}
var LS = {
  get: function (k, d) {
    try { var v = localStorage.getItem(k); if (v != null) return v; } catch (_) { if (Object.prototype.hasOwnProperty.call(_memLS, k)) return _memLS[k]; }
    return (typeof window !== 'undefined' && (window.__HNC_MOCK_META || window.__HNC_BOOT_PREFS__) && Object.prototype.hasOwnProperty.call(_memLS, k)) ? _memLS[k] : d;
  },
  set: function (k, v) { _memLS[k] = String(v); try { localStorage.setItem(k, v); } catch (_) {} },
  del: function (k) { delete _memLS[k]; try { localStorage.removeItem(k); } catch (_) {} }
};
// A layout is a view of the Liquid theme, never a different device policy.
function liquidLayout() {
  var root = typeof document !== 'undefined' && document.documentElement;
  if (!root || !root.getAttribute || root.getAttribute('data-glass') !== 'liquid') return 'standard';
  var choice = root.getAttribute('data-layout');
  return choice === 'focus' || choice === 'fusion' ? choice : 'standard';
}
// Both compact presentations share navigation, row editors and draft state.
function focusLayout() { return liquidLayout() !== 'standard'; }
function fusionLayout() { return liquidLayout() === 'fusion'; }
function normLgVariant(v) {
  return (v === 'prism' || v === 'dew' || v === 'pure') ? v : 'pure';
}
var _memSS = {};
var SS = {
  get: function (k) { try { var v = sessionStorage.getItem(k); if (v != null) return v; } catch (_) {} return _memSS[k] || null; },
  set: function (k, v) { _memSS[k] = String(v); try { sessionStorage.setItem(k, v); } catch (_) {} }
};

var wideMQ = matchMedia('(min-width: 900px)');
function wide() { return wideMQ.matches; }
var calm = matchMedia('(prefers-reduced-motion: reduce)').matches;

/* 单位: 后端限速一律 Mbps, 界面一律 MB/s(= Mbps / 8); 速率 rx_bps/tx_bps 是字节/秒 */
// 后端最小步长为 1 kbit/s，即 0.000125 MB/s。回填保留全部六位小数。
function mbpsToMBs(m) { m = num(m); return m > 0 ? trim0((m / 8).toFixed(6)) : ''; }
function mbsToMbps(v) { return Number(v) * 8; }
// 实时速率由 B/s 转成十进制 MB/s，与限速输入一致。累计流量和配额另行换算。
function liveRateMBs(b) { return b / 1000000; }
// 原生 number 输入框在只输入负号等中间状态下 value 也会为空，不能当作清除。
function fieldNumber(el) {
  if (!el || (el.validity && el.validity.badInput)) return NaN;
  var v = Number(el.value);
  return isFinite(v) && v >= 0 ? v : NaN;
}
// 单设备、时段和全局沿用后端 validateRate 的 64..10485760 kbit/s 边界。
function rateIssue(down, up, kind) {
  var max = kind === 'template' ? 10240 : (kind === 'app' || kind === 'policy') ? 10000 : 10485.76;
  if (![down, up].every(function (v) { return typeof v === 'number' && isFinite(v) && v >= 0 && v <= max; })) {
    return '速率应为 0 到 ' + (kind === 'global' ? max + ' Mbps' : trim0((max / 8).toFixed(6)) + ' MB/s');
  }
  if (kind !== 'app' && ((down > 0 && down < 0.064) || (up > 0 && up < 0.064))) {
    return '最小限速为 ' + (kind === 'global' ? '0.064 Mbps' : '0.008 MB/s') + '（64 kbit/s）';
  }
  if ([down, up].some(function (v) { return (v > 0 && v < 0.001) || Math.abs(v * 1000 - Math.round(v * 1000)) > 1e-6; })) {
    return '限速须精确到整数 kbit/s（每档 ' + (kind === 'global' ? '0.001 Mbps' : '0.000125 MB/s') + '）';
  }
  return '';
}
function delayIssue(delay, jitter, loss, sim) {
  var max = sim ? 5000 : 10000;
  if (!Number.isInteger(delay) || delay < 0 || delay > max) return '延迟应为 0 到 ' + max + ' 的整数毫秒';
  if (!Number.isInteger(jitter) || jitter < 0 || jitter > 5000) return '抖动应为 0 到 5000 的整数毫秒';
  if (typeof loss !== 'number' || !isFinite(loss) || loss < 0 || loss > 100 ||
      (loss > 0 && loss < 0.01) || Math.abs(loss * 100 - Math.round(loss * 100)) > 1e-8) return '丢包率应为 0 到 100%，最多两位小数';
  return '';
}
// status 是整体结果，steps 保留每个方向的细节。待同步可与上行不支持同时出现。
// 旧服务只返回 ok 时只能确认请求已接收。已下发与核验成功分别展示。
function controlOutcome(r, wantDown, wantUp, canUp, simulated) {
  var st = r && r.status || '', steps = r && r.steps || {};
  if (!r || r.ok !== true || st === 'failed' || st === 'unsupported') {
    var error = new Error(r && (r.detail || r.error) || '未收到执行结果');
    error.body = r;
    throw error;
  }
  var down = steps.down, up = steps.up;
  var accepted = function (v) { return v === 'applied' || v === 'verified'; };
  if (wantUp && canUp === false && !accepted(up) && (!up || up === 'not_applicable')) up = 'unsupported';
  // 应用规则另行同步，不能把它的失败当成某个方向下发失败。
  var appNote = steps.app_limits === 'pending' ? '应用限速待同步' : steps.app_limits === 'failed' ? '应用限速同步失败' : '';
  var deviceAccepted = steps.readback === 'verified' || ((wantDown || wantUp) && (!wantDown || accepted(down)) && (!wantUp || accepted(up)));
  var partial = st === 'partial' && !(appNote && deviceAccepted), pending = st === 'pending_sync', unknown = false;
  var states = Object.keys(steps).filter(function (k) { return !appNote || k !== 'app_limits'; }).map(function (k) { return steps[k]; });
  if (up && up !== steps.up) states.push(up);
  states.forEach(function (v) {
    if (v === 'pending' || v === 'pending_sync') pending = true;
    else if (v === 'failed' || v === 'partial' || v === 'unsupported' || v === 'compensated') partial = true;
    else if (v !== 'not_applicable' && !accepted(v)) unknown = true;
  });
  // 对请求过的方向，缺项和 not_applicable 都不能当作已完成。
  var incomplete = function (v) { return v === 'not_applicable' || (!v && (down || up)); };
  if ((wantDown && incomplete(down)) || (wantUp && incomplete(up))) unknown = true;
  if (st && !accepted(st) && st !== 'partial' && st !== 'pending_sync') unknown = true;
  if (!st && !simulated && !states.some(accepted)) unknown = true;
  var verified = steps.readback === 'verified' || (st === 'verified' && !states.some(function (v) { return v === 'applied'; }));
  var failed = states.some(function (v) { return v === 'failed' || v === 'compensated'; });
  var mode = failed ? 'partial' : pending ? 'pending' : partial ? 'partial' : unknown ? 'unknown' : verified ? 'verified' : 'applied';
  var primaryMode = mode;
  if (appNote && (mode === 'verified' || mode === 'applied')) mode = steps.app_limits === 'pending' ? 'pending' : 'partial';
  var complete = mode === 'verified' || mode === 'applied';
  // 清除弱网时的方向降级可能来自后续 SQM 恢复。老接口缺少步骤时仍仅提示部分完成。
  var sqmNote = '';
  if (!wantDown && !wantUp && st === 'partial' && !failed && !pending && !unknown && steps.delay === 'verified') {
    if (steps.sqm === 'partial' && accepted(down) && up === 'unsupported') sqmNote = '弱网已清除，低延迟仅恢复下行';
    if (steps.sqm === 'unsupported' && !down && !up) sqmNote = '弱网已清除，当前内核不支持低延迟队列，已保留设置';
  }
  return {
    mode: mode, primaryMode: primaryMode, appNote: appNote, sqmNote: sqmNote, complete: complete, tone: complete ? '' : 'warn', resp: r, simulated: !!simulated,
    clearing: !wantDown && !wantUp, upDropped: up === 'unsupported',
    down: accepted(down) || (!down && wantDown && complete),
    up: accepted(up) || (!up && wantUp && complete)
  };
}
function controlText(res, label, name) {
  var mode = res.primaryMode || res.mode;
  var suffix = (res.appNote ? ' · ' + res.appNote : '') + (name ? ' · ' + name : '');
  var action = (res.clearing ? '清除' : '') + label;
  if (mode === 'pending') return action + '已保存，待同步' + (res.upDropped ? ' · 上行暂不可用' : '') + suffix;
  if (mode === 'partial') {
    if (res.sqmNote) return res.sqmNote + suffix;
    if (!res.clearing && res.down && !res.up) return label + '仅下行已下发 · 上行未生效' + suffix;
    if (!res.clearing && res.up && !res.down) return label + '仅上行已下发 · 下行未生效' + suffix;
    return action + '仅部分完成，请检查设备状态' + suffix;
  }
  if (mode === 'unknown') return action + '请求已提交，结果未核验' + suffix;
  if (res.simulated) return '已更新模拟设备的' + label + '设置' + suffix;
  if (mode === 'verified') return action + '已核验' + suffix;
  return action + '指令已下发' + suffix;
}
function fmtRate(mbps) { return (mbps >= 1 && Math.abs(mbps - Math.round(mbps)) < 1e-9) ? Math.round(mbps) + 'mbit' : Math.max(1, Math.round(mbps * 1000)) + 'kbit'; }
function bps(b) {
  b = num(b);
  if (b >= 1000000) return { v: liveRateMBs(b).toFixed(2), u: 'MB/s' };
  if (b >= 1000) return { v: String(Math.round(b / 1000)), u: 'KB/s' };
  return { v: String(Math.round(b)), u: 'B/s' };
}
function bytes(b) { b = num(b); if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB'; if (b >= 1048576) return (b / 1048576).toFixed(1) + ' MB'; if (b >= 1024) return Math.round(b / 1024) + ' KB'; return Math.round(b) + ' B'; }
function gb(b) { return num(b) / 1073741824; }
function ago(ts, now) {
  ts = num(ts); if (!ts) return '—';
  var s = Math.max(0, Math.round((Number.isFinite(now) ? now : Date.now() / 1000) - ts));
  if (s < 60) return s + ' 秒前'; if (s < 3600) return Math.round(s / 60) + ' 分钟前';
  if (s < 86400) return Math.round(s / 3600) + ' 小时前'; return Math.round(s / 86400) + ' 天前';
}
function hms(sec) { sec = Math.max(0, Math.round(num(sec))); var h = Math.floor(sec / 3600), m = Math.floor(sec % 3600 / 60); return h ? h + ' 时 ' + m + ' 分' : m + ' 分 ' + (sec % 60) + ' 秒'; }
function today() { var d = new Date(); return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()); }
function isMac(s) { return /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(String(s || '')); }
function isRandomMac(m) { var c = parseInt(String(m || '').charAt(1), 16); return !isNaN(c) && (c & 2) === 2; }
function cleanVer(v, fb) {
  var s = String(v == null ? '' : v).trim();
  if (!s || /^(dev|0|unknown|none|null|undefined|-)$/i.test(s)) return fb == null ? '' : fb;
  return s;
}

/* ═════════════════════ v5.38.0 双层光学矢量图标系统 (24×24 · 1.85px · 零位图) ═════════════════════ */
var I = {
  dev:'<rect x="2.5" y="3.5" width="19" height="13" rx="2.6" fill="currentColor" fill-opacity=".16"/><rect x="2.5" y="3.5" width="19" height="13" rx="2.6"/><path d="M8.5 20.5h7"/><path d="M12 16.5v4"/>',
  apps:'<rect x="3.2" y="3.2" width="7.2" height="7.2" rx="2.1" fill="currentColor" fill-opacity=".18"/><rect x="13.6" y="3.2" width="7.2" height="7.2" rx="2.1"/><rect x="3.2" y="13.6" width="7.2" height="7.2" rx="2.1"/><rect x="13.6" y="13.6" width="7.2" height="7.2" rx="2.1" fill="currentColor" fill-opacity=".18"/><rect x="3.2" y="3.2" width="7.2" height="7.2" rx="2.1"/><rect x="13.6" y="13.6" width="7.2" height="7.2" rx="2.1"/>',
  stats:'<rect x="4" y="12.5" width="3.8" height="7.5" rx="1.2" fill="currentColor" fill-opacity=".18"/><rect x="10.1" y="5.5" width="3.8" height="14.5" rx="1.2" fill="currentColor" fill-opacity=".22"/><rect x="16.2" y="9.5" width="3.8" height="10.5" rx="1.2" fill="currentColor" fill-opacity=".18"/><rect x="4" y="12.5" width="3.8" height="7.5" rx="1.2"/><rect x="10.1" y="5.5" width="3.8" height="14.5" rx="1.2"/><rect x="16.2" y="9.5" width="3.8" height="10.5" rx="1.2"/>',
  gear:'<circle cx="12" cy="12" r="3.2" fill="currentColor" fill-opacity=".2"/><circle cx="12" cy="12" r="3.2"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  chev:'<path d="m6.5 9.5 5.5 5.5 5.5-5.5"/>', right:'<path d="m9.5 6.5 5.5 5.5-5.5 5.5"/>',
  search:'<circle cx="11" cy="11" r="7.5" fill="currentColor" fill-opacity=".14"/><circle cx="11" cy="11" r="7.5"/><path d="m20.5 20.5-4.2-4.2"/>',
  bolt:'<polygon points="13.2 2.4 4.2 13.6 11.8 13.6 10.8 21.6 19.8 10.4 12.2 10.4 13.2 2.4" fill="currentColor" fill-opacity=".18"/><polygon points="13.2 2.4 4.2 13.6 11.8 13.6 10.8 21.6 19.8 10.4 12.2 10.4 13.2 2.4"/>',
  home:'<path d="M3.5 9.5 12 3l8.5 6.5V20a1.8 1.8 0 0 1-1.8 1.8H5.3A1.8 1.8 0 0 1 3.5 20Z" fill="currentColor" fill-opacity=".14"/><path d="M3.5 9.5 12 3l8.5 6.5V20a1.8 1.8 0 0 1-1.8 1.8H5.3A1.8 1.8 0 0 1 3.5 20Z"/><path d="M9.5 21.8V13h5v8.8"/>',
  refresh:'<path d="M21 4.5v5.5h-5.5"/><path d="M3 19.5V14h5.5"/><path d="M4.2 9.2A8.5 8.5 0 0 1 18.6 6L21 10M3 14l2.4 4A8.5 8.5 0 0 0 19.8 14.8"/>',
  trash:'<path d="M4 6.5h16"/><path d="M18.2 6.5 17.3 19.6a2 2 0 0 1-2 1.9H8.7a2 2 0 0 1-2-1.9L5.8 6.5" fill="currentColor" fill-opacity=".14"/><path d="M18.2 6.5 17.3 19.6a2 2 0 0 1-2 1.9H8.7a2 2 0 0 1-2-1.9L5.8 6.5"/><path d="M9.2 6.5V4.2a1.2 1.2 0 0 1 1.2-1.2h3.2a1.2 1.2 0 0 1 1.2 1.2v2.3"/><path d="M10 11v6M14 11v6"/>',
  power:'<circle cx="12" cy="12" r="9" fill="currentColor" fill-opacity=".14"/><path d="M12 3v8"/><path d="M17.6 6.4a8 8 0 1 1-11.2 0"/>',
  check:'<path d="m20 6.5-10.5 11L4.5 12.5"/>',
  box:'<rect x="3.5" y="3.5" width="17" height="17" rx="3.2" fill="currentColor" fill-opacity=".14"/><rect x="3.5" y="3.5" width="17" height="17" rx="3.2"/><path d="m8.2 12.2 2.6 2.6 5.2-5.4"/>',
  star:'<polygon points="12 2.6 14.9 8.5 21.4 9.4 16.7 14 17.8 20.5 12 17.4 6.2 20.5 7.3 14 2.6 9.4 9.1 8.5 12 2.6" fill="currentColor" fill-opacity=".18"/><polygon points="12 2.6 14.9 8.5 21.4 9.4 16.7 14 17.8 20.5 12 17.4 6.2 20.5 7.3 14 2.6 9.4 9.1 8.5 12 2.6"/>',
  edit:'<path d="M12 20h8.5"/><path d="M16.2 3.8a2.1 2.1 0 0 1 3 3L7.5 18.5l-4 1 1-4Z" fill="currentColor" fill-opacity=".16"/><path d="M16.2 3.8a2.1 2.1 0 0 1 3 3L7.5 18.5l-4 1 1-4Z"/>',
  doc:'<path d="M14 2.5H6.5A2 2 0 0 0 4.5 4.5v15a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V8Z" fill="currentColor" fill-opacity=".14"/><path d="M14 2.5H6.5A2 2 0 0 0 4.5 4.5v15a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V8Z"/><path d="M14 2.5V8h5.5"/><path d="M8.5 13h7M8.5 16.8h4.8"/>',
  wifi:'<path d="M5 12.6a10.5 10.5 0 0 1 14 0"/><path d="M1.8 9a15.5 15.5 0 0 1 20.4 0"/><path d="M8.5 16.2a5.5 5.5 0 0 1 7 0"/><circle cx="12" cy="19.6" r="1.2" fill="currentColor" stroke="none"/>',
  gauge:'<path d="M4.2 18.5a9 9 0 1 1 15.6 0Z" fill="currentColor" fill-opacity=".15"/><path d="M4.2 18.5a9 9 0 1 1 15.6 0"/><path d="m12 13.5 3.8-4"/><circle cx="12" cy="13.5" r="1.4" fill="currentColor" stroke="none"/>',
  shield:'<path d="M12 21.5s7.5-3.6 7.5-9.8V5.4L12 2.6 4.5 5.4v6.3c0 6.2 7.5 9.8 7.5 9.8Z" fill="currentColor" fill-opacity=".16"/><path d="M12 21.5s7.5-3.6 7.5-9.8V5.4L12 2.6 4.5 5.4v6.3c0 6.2 7.5 9.8 7.5 9.8Z"/>',
  globe:'<circle cx="12" cy="12" r="9.2" fill="currentColor" fill-opacity=".13"/><circle cx="12" cy="12" r="9.2"/><path d="M2.8 12h18.4"/><path d="M12 2.8a14.2 14.2 0 0 1 3.8 9.2 14.2 14.2 0 0 1-3.8 9.2 14.2 14.2 0 0 1-3.8-9.2A14.2 14.2 0 0 1 12 2.8Z"/>',
  cpu:'<rect x="5" y="5" width="14" height="14" rx="2.4" fill="currentColor" fill-opacity=".15"/><rect x="5" y="5" width="14" height="14" rx="2.4"/><rect x="9" y="9" width="6" height="6" rx="1"/><path d="M9 2v3M15 2v3M9 19v3M15 19v3M19 9h3M19 15h3M2 9h3M2 15h3"/>',
  heart:'<path d="M21.5 12h-3.8l-2.6 8-5.8-16-2.7 8H2.5"/>',
  tool:'<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.5-3.5a5.8 5.8 0 0 1-7.6 7.6l-6.6 6.6a2.1 2.1 0 0 1-3-3l6.6-6.6a5.8 5.8 0 0 1 7.6-7.6Z" fill="currentColor" fill-opacity=".15"/><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.5-3.5a5.8 5.8 0 0 1-7.6 7.6l-6.6 6.6a2.1 2.1 0 0 1-3-3l6.6-6.6a5.8 5.8 0 0 1 7.6-7.6Z"/>',
  flask:'<path d="M9 2.5h6M10.2 2.5v5.6L4.4 19.6a1.4 1.4 0 0 0 1.25 2h12.7a1.4 1.4 0 0 0 1.25-2L13.8 8.1V2.5" fill="currentColor" fill-opacity=".14"/><path d="M9 2.5h6M10.2 2.5v5.6L4.4 19.6a1.4 1.4 0 0 0 1.25 2h12.7a1.4 1.4 0 0 0 1.25-2L13.8 8.1V2.5"/><path d="M7.2 14.5h9.6"/>',
  info:'<circle cx="12" cy="12" r="9.2" fill="currentColor" fill-opacity=".14"/><circle cx="12" cy="12" r="9.2"/><path d="M12 16v-4.2M12 8.2h.01"/>',
  palette:'<path d="M12 2.8a9.2 9.2 0 0 0 0 18.4c.9 0 1.5-.7 1.5-1.6 0-.4-.16-.8-.42-1.1-.28-.28-.43-.62-.43-1.1a1.6 1.6 0 0 1 1.6-1.6h1.9a5.3 5.3 0 0 0 5.3-5.3C21.45 6.4 17.2 2.8 12 2.8Z" fill="currentColor" fill-opacity=".15"/><path d="M12 2.8a9.2 9.2 0 0 0 0 18.4c.9 0 1.5-.7 1.5-1.6 0-.4-.16-.8-.42-1.1-.28-.28-.43-.62-.43-1.1a1.6 1.6 0 0 1 1.6-1.6h1.9a5.3 5.3 0 0 0 5.3-5.3C21.45 6.4 17.2 2.8 12 2.8Z"/><circle cx="13.5" cy="7" r="1.2" fill="currentColor" stroke="none"/><circle cx="17.2" cy="10.5" r="1.2" fill="currentColor" stroke="none"/><circle cx="8.5" cy="8" r="1.2" fill="currentColor" stroke="none"/><circle cx="6.8" cy="12.5" r="1.2" fill="currentColor" stroke="none"/>',
  rocket:'<path d="M12 15.2 8.8 12a21 21 0 0 1 2-3.9A12.5 12.5 0 0 1 21.5 2.5c0 2.7-.8 7.3-5.8 10.7a21 21 0 0 1-3.7 2Z" fill="currentColor" fill-opacity=".16"/><path d="M12 15.2 8.8 12a21 21 0 0 1 2-3.9A12.5 12.5 0 0 1 21.5 2.5c0 2.7-.8 7.3-5.8 10.7a21 21 0 0 1-3.7 2Z"/><path d="M4.8 16.4c-1.4 1.2-1.9 4.8-1.9 4.8s3.6-.5 4.8-1.9a2.1 2.1 0 0 0-2.9-2.9Z"/>',
  layers:'<polygon points="12 2.8 2.8 7.5 12 12.2 21.2 7.5 12 2.8" fill="currentColor" fill-opacity=".18"/><polygon points="12 2.8 2.8 7.5 12 12.2 21.2 7.5 12 2.8"/><path d="m2.8 12.2 9.2 4.7 9.2-4.7"/><path d="m2.8 16.8 9.2 4.7 9.2-4.7"/>',
  down:'<path d="M20.5 15v3.8a1.8 1.8 0 0 1-1.8 1.8H5.3a1.8 1.8 0 0 1-1.8-1.8V15"/><path d="m7.2 10.2 4.8 4.8 4.8-4.8"/><path d="M12 15V3.2"/>',
  copy:'<rect x="8.8" y="8.8" width="12.2" height="12.2" rx="2.2" fill="currentColor" fill-opacity=".15"/><rect x="8.8" y="8.8" width="12.2" height="12.2" rx="2.2"/><path d="M5.2 15.2H4.2a1.8 1.8 0 0 1-1.8-1.8V4.6a1.8 1.8 0 0 1 1.8-1.8h8.8a1.8 1.8 0 0 1 1.8 1.8v1"/>',
  link:'<path d="M10 13a4.8 4.8 0 0 0 7.2.5l2.8-2.8a4.8 4.8 0 0 0-6.8-6.8l-1.6 1.6"/><path d="M14 11a4.8 4.8 0 0 0-7.2-.5L4 13.3a4.8 4.8 0 0 0 6.8 6.8l1.6-1.6"/>',
  lock:'<rect x="3.8" y="10.8" width="16.4" height="10.4" rx="2.4" fill="currentColor" fill-opacity=".16"/><rect x="3.8" y="10.8" width="16.4" height="10.4" rx="2.4"/><path d="M7.5 10.8V7.2a4.5 4.5 0 0 1 9 0v3.6"/>',
  x:'<path d="M18 6 6 18M6 6l12 12"/>',
  undo:'<path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/>',
  warn:'<path d="M10.3 3.9 2 18a2 2 0 0 0 1.7 3h16.6a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" fill="currentColor" fill-opacity=".16"/><path d="M10.3 3.9 2 18a2 2 0 0 0 1.7 3h16.6a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path d="M12 9.2v4M12 17h.01"/>',
  trend:'<path d="m22 6.5-8.8 8.8-4.6-4.6L2 17.3"/><path d="M16 6.5h6v6"/>',
  eye:'<path d="M1.8 12S5.5 5 12 5s10.2 7 10.2 7-3.7 7-10.2 7S1.8 12 1.8 12Z" fill="currentColor" fill-opacity=".14"/><path d="M1.8 12S5.5 5 12 5s10.2 7 10.2 7-3.7 7-10.2 7S1.8 12 1.8 12Z"/><circle cx="12" cy="12" r="2.8"/>',
  tunnel:'<path d="M3.2 20.5v-8.5a8.8 8.8 0 0 1 17.6 0v8.5" fill="currentColor" fill-opacity=".14"/><path d="M3.2 20.5v-8.5a8.8 8.8 0 0 1 17.6 0v8.5"/><path d="M8.2 20.5v-7.5a3.8 3.8 0 0 1 7.6 0v7.5"/><path d="M1.5 20.5h21"/>',
  merge:'<circle cx="6" cy="5.5" r="2.4" fill="currentColor" fill-opacity=".18"/><circle cx="6" cy="18.5" r="2.4" fill="currentColor" fill-opacity=".18"/><circle cx="18" cy="12" r="2.6" fill="currentColor" fill-opacity=".22"/><circle cx="6" cy="5.5" r="2.4"/><circle cx="6" cy="18.5" r="2.4"/><circle cx="18" cy="12" r="2.6"/><path d="M6 8v8M8.4 6.4c3.5.8 5.2 3.2 7 4.4"/>',
  screen:'<rect x="5.5" y="2.5" width="13" height="19" rx="2.8" fill="currentColor" fill-opacity=".15"/><rect x="5.5" y="2.5" width="13" height="19" rx="2.8"/><path d="M10.5 18.2h3"/>',
  rmac:'<path d="M16.2 3.5h4.3v4.3"/><path d="M4.2 19.8 20.5 3.5"/><path d="M20.5 16.2v4.3h-4.3"/><path d="m14.8 14.8 5.7 5.7"/><path d="m4.2 4.2 4.8 4.8"/>',
  isolate:'<circle cx="7" cy="12" r="2.8" fill="currentColor" fill-opacity=".18"/><circle cx="17" cy="12" r="2.8" fill="currentColor" fill-opacity=".18"/><circle cx="7" cy="12" r="2.8"/><circle cx="17" cy="12" r="2.8"/><path d="M12 4.5v15"/>',
  sim:'<path d="M7 2.8h6.8L18.5 7.5v12.2a1.8 1.8 0 0 1-1.8 1.8H7a1.8 1.8 0 0 1-1.8-1.8V4.6A1.8 1.8 0 0 1 7 2.8Z" fill="currentColor" fill-opacity=".16"/><path d="M7 2.8h6.8L18.5 7.5v12.2a1.8 1.8 0 0 1-1.8 1.8H7a1.8 1.8 0 0 1-1.8-1.8V4.6A1.8 1.8 0 0 1 7 2.8Z"/><rect x="8.5" y="11" width="7" height="6.5" rx="1.2"/>',
  rule_hub:'<circle cx="12" cy="12" r="8.8" fill="currentColor" fill-opacity=".14"/><circle cx="12" cy="12" r="8.8"/><polygon points="12 6.5 15.8 14.8 8.2 14.8" fill="currentColor" fill-opacity=".22"/><polygon points="12 6.5 15.8 14.8 8.2 14.8"/>',
  signal:'<rect x="3" y="15.5" width="3" height="5" rx="1" fill="currentColor"/><rect x="8" y="12" width="3" height="8.5" rx="1" fill="currentColor"/><rect x="13" y="8.2" width="3" height="12.3" rx="1" fill="currentColor"/><rect x="18" y="4.2" width="3" height="16.3" rx="1" fill="currentColor" fill-opacity=".35"/>',
  vector:'<polygon points="12 2.6 20.6 7.5 20.6 16.5 12 21.4 3.4 16.5 3.4 7.5" fill="currentColor" fill-opacity=".15"/><polygon points="12 2.6 20.6 7.5 20.6 16.5 12 21.4 3.4 16.5 3.4 7.5"/><circle cx="12" cy="12" r="2.8"/><path d="M12 2.6v6.6M20.6 16.5l-5.8-3.3M3.4 16.5l5.8-3.3"/>',
  scalpel:'<path d="m19.6 4.4-9.8 9.8-4.6 1.2 1.2-4.6 9.8-9.8a2.4 2.4 0 0 1 3.4 3.4Z" fill="currentColor" fill-opacity=".16"/><path d="m19.6 4.4-9.8 9.8-4.6 1.2 1.2-4.6 9.8-9.8a2.4 2.4 0 0 1 3.4 3.4Z"/><path d="M3.5 20.5h11"/><path d="m14.5 6.5 3 3"/>',
  leash:'<rect x="3" y="6.5" width="7.5" height="11" rx="3.6" fill="currentColor" fill-opacity=".15"/><rect x="13.5" y="6.5" width="7.5" height="11" rx="3.6" fill="currentColor" fill-opacity=".15"/><rect x="3" y="6.5" width="7.5" height="11" rx="3.6"/><rect x="13.5" y="6.5" width="7.5" height="11" rx="3.6"/><path d="M8.2 12h7.6"/>',
  thermo:'<path d="M14 14.76V5.5a2 2 0 1 0-4 0v9.26a4 4 0 1 0 4 0Z" fill="currentColor" fill-opacity=".16"/><path d="M14 14.76V5.5a2 2 0 1 0-4 0v9.26a4 4 0 1 0 4 0Z"/><circle cx="12" cy="17.5" r="1.5" fill="currentColor" stroke="none"/><path d="M16.8 6h2.2M16.8 9.5h1.6"/>'
};
/* One local SVG definition per Liquid symbol. Both cached device avatars and
   already-open sheets follow the root theme without recreating their widgets.
   The shared 24-unit grid has a 20-unit ink box and optical overshoot for arcs. */
var HNC_LIQUID_ICONS = {
  'device-phone': '<rect x="5.6" y="1.9" width="12.8" height="20.2" rx="3.6" fill="currentColor" fill-opacity=".12"/><path d="M10.6 4.9h2.8M10 19.2h4" stroke-width="1.6"/>',
  'device-tablet': '<rect x="1.8" y="4" width="20.4" height="16" rx="3.3" fill="currentColor" fill-opacity=".12"/><path d="M9.5 17h5" stroke-width="1.6"/>',
  'device-pc': '<path d="M3.7 16V6.9A2.4 2.4 0 0 1 6.1 4.5h11.8a2.4 2.4 0 0 1 2.4 2.4V16" fill="currentColor" fill-opacity=".12"/><path d="M1.5 16H9l.8.9h4.4l.8-.9h7.5A3.6 3.6 0 0 1 19 19.5H5A3.6 3.6 0 0 1 1.5 16Z"/>',
  'device-tv': '<rect x="1.7" y="3.7" width="20.6" height="13.5" rx="2.7" fill="currentColor" fill-opacity=".12"/><path d="m7 17.3-2.6 3m12.6-3 2.6 3M5 7h4" />',
  'device-console': '<path d="M8 5.3h8c3.1 0 4.3 2.6 4.9 5.1l1.3 5.4a2.8 2.8 0 0 1-4.9 2.5l-2.6-3.1H9.3l-2.6 3.1a2.8 2.8 0 0 1-4.9-2.5l1.3-5.4C3.7 7.9 4.9 5.3 8 5.3Z" fill="currentColor" fill-opacity=".12"/><path d="M5.9 10.2h4M7.9 8.2v4"/><path d="M15.1 11.3h.01m2.1-2.2h.01" stroke-width="2.2"/>',
  'device-iot': '<path d="M2.4 10.5 10 3.8a3 3 0 0 1 4 0l7.6 6.7M4.5 8.8v9.1a3 3 0 0 0 3 3h9a3 3 0 0 0 3-3V8.8"/><path d="M8.4 12.1a5.6 5.6 0 0 1 7.2 0" /><circle cx="12" cy="15.5" r="1.6" stroke="none" fill="currentColor"/>',
  'device-watch': '<rect x="5.2" y="5.5" width="13" height="13" rx="4.4" fill="currentColor" fill-opacity=".12"/><path d="M7.8 5.5 8.5 2H15l.7 3.5m-7.9 13 .7 3.5H15l.7-3.5M11.8 8.8V12l2 1.5m6.8-3v2"/>',
  'device-router': '<rect x="2" y="13.5" width="20" height="7" rx="2.7" fill="currentColor" fill-opacity=".12"/><path d="M4.8 13.5 3.5 5M19.2 13.5 20.5 5M7.6 5.2a6.8 6.8 0 0 1 8.8 0m-6.8 3a3.8 3.8 0 0 1 4.8 0M6 17h.1m3.1 0h.1m5.5 0H18"/>',
  dev: '<rect x="1.9" y="3.7" width="20.2" height="13" rx="2.7" fill="currentColor" fill-opacity=".12"/><path d="M12 17v3.3M8 20.3h8"/>',
  search: '<circle cx="10.4" cy="10.4" r="7.6"/><path d="m16.1 16.1 5.1 5.1" stroke-width="2.35"/>',
  chev: '<path d="m5.7 9 6.3 6.4L18.3 9" stroke-width="2.35"/>',
  right: '<path d="m9 5.7 6.4 6.3L9 18.3" stroke-width="2.35"/>',
  refresh: '<path d="M20.2 9a8.6 8.6 0 1 0-.3 6.5M20.2 3.7V9h-5.3"/>',
  copy: '<rect x="8.2" y="8.2" width="13" height="13" rx="3" fill="currentColor" fill-opacity=".12"/><path d="M4.9 15.4A3 3 0 0 1 2.8 12.5V5.8a3 3 0 0 1 3-3h6.7a3 3 0 0 1 2.9 2.1"/>',
  edit: '<path d="M15.9 4.1a2.9 2.9 0 1 1 4 4L8.3 19.7l-5.2 1.2 1.2-5.2Zm-1.5 1.5 4 4M14 20.5h7"/>',
  down: '<path d="M12 2.5v12.7M6.8 10l5.2 5.2 5.2-5.2M3 15.4V18a2.8 2.8 0 0 0 2.8 2.8h12.4A2.8 2.8 0 0 0 21 18v-2.6"/>',
  check: '<path d="m3.9 12.5 5.4 5.4L20.1 6.1" stroke-width="2.35"/>',
  shield: '<path d="M4 6.8c0-1 .5-1.6 1.4-1.9L11 2.7a3 3 0 0 1 2 0l5.6 2.2c.9.3 1.4.9 1.4 1.9v4c0 4.5-2.9 8.1-7 10.5a2 2 0 0 1-2 0c-4.1-2.4-7-6-7-10.5Z" fill="currentColor" fill-opacity=".1"/><path d="M8.6 11.8 11 14.2l4.5-4.7"/>',
  bell: '<path d="M5.8 9.1a6.2 6.2 0 0 1 12.4 0c0 2.7.5 4.2 1.8 6.1.7 1.1 0 2.4-1.3 2.4H5.3c-1.3 0-2-1.3-1.3-2.4 1.3-1.9 1.8-3.4 1.8-6.1Z" fill="currentColor" fill-opacity=".1"/><path d="M10 20.5a2.7 2.7 0 0 0 4 0"/>',
  theme: '<circle cx="12" cy="12" r="9.3"/><path d="M12 2.7a9.3 9.3 0 1 1 0 18.6Z" fill="currentColor" stroke="none"/>',
  radio: '<path d="M4.8 15.4a10 10 0 0 1 0-12.8M19.2 15.4a10 10 0 0 0 0-12.8M7.6 5.5a5.5 5.5 0 0 0 0 7m8.8-7a5.5 5.5 0 0 1 0 7M8.1 21.4 12 9l3.9 12.4m-6.4-4h5"/><circle cx="12" cy="9" r="2" fill="currentColor" stroke="none"/>',
  gauge: '<path d="M4.7 19h14.6c1.1 0 2-.6 2.3-1.7a10 10 0 1 0-19.2 0c.3 1.1 1.2 1.7 2.3 1.7Z" fill="currentColor" fill-opacity=".1"/><path d="m12 14 4.5-5M6 13.7h.1M8 9.6h.1M12 8h.1"/><circle cx="12" cy="14" r="1.7" stroke="none" fill="currentColor"/>',
  wifi: '<path d="M1.7 8.5a15 15 0 0 1 20.6 0M5.1 12a10 10 0 0 1 13.8 0M8.5 15.5a5.2 5.2 0 0 1 7 0" stroke-width="2.15"/><circle cx="12" cy="18.8" r="1.55" stroke="none" fill="currentColor"/>',
  globe: '<circle cx="12" cy="12" r="9.7" fill="currentColor" fill-opacity=".08"/><ellipse cx="12" cy="12" rx="4.1" ry="9.7"/><path d="M2.5 12h19"/>',
  palette: '<path d="M12 2.5a9.5 9.5 0 0 0 0 19c1.9 0 2.9-1.4 2-3.1-.9-1.6-.1-2.9 1.4-2.9H17c3.2 0 4.5-2.1 4.5-4.9 0-4.5-4.9-8.1-9.5-8.1Z" fill="currentColor" fill-opacity=".08"/><path d="M6.6 13h.01M8.7 8.5h.01m4.59-1.6h.01m3.79 3.1h.01" stroke-width="2.8"/>',
  bolt: '<path d="M13.8 2.2 4.9 13.4h6.5L10.2 22l8.9-11.4h-6.5Z" fill="currentColor" fill-opacity=".22"/>',
  vector: '<path d="M10.6 2.9a3.1 3.1 0 0 1 2.8 0l6.1 3.4a2.7 2.7 0 0 1 1.4 2.4v6.6a2.7 2.7 0 0 1-1.4 2.4l-6.1 3.4a3.1 3.1 0 0 1-2.8 0l-6.1-3.4a2.7 2.7 0 0 1-1.4-2.4V8.7a2.7 2.7 0 0 1 1.4-2.4Z" fill="currentColor" fill-opacity=".1"/><path d="m7 13 2.8-.1L12 8l2.2 6.5 1.1-2.2H17"/>',
  layers: '<path d="m3 7 9-4.4L21 7l-9 4.4Z" fill="currentColor" fill-opacity=".15"/><path d="m3 12 9 4.4 9-4.4M3 17l9 4.4 9-4.4"/>',
  rocket: '<path d="M8.1 12.5C10 6.4 15.4 3 21 3c0 5.6-3.4 11-9.5 12.9ZM10.2 8 6 8.6 2.7 12h5.4m3.9 3.9v5.4l3.4-3.3.6-4.2M7 17c-1.7 0-3 1.4-3.4 3.4C5.7 20 7 18.7 7 17Z"/><circle cx="15.7" cy="8.3" r="1.5" fill="currentColor" stroke="none"/>',
  merge: '<circle cx="5.6" cy="5.9" r="2.9"/><circle cx="5.6" cy="18.1" r="2.9"/><circle cx="18.4" cy="12" r="2.9"/><path d="M8.5 5.9c4.1 0 3 6.1 7 6.1m-7 6.1c4.1 0 3-6.1 7-6.1"/>',
  heart: '<path d="M2 12h5.1l3-8.7 4.1 17.4 2.7-8.7H22"/>',
  tool: '<path d="M15.1 6.7 18.8 3a6 6 0 0 0-7.9 7.6l-7.2 7.2a2 2 0 1 0 2.8 2.8l7.2-7.2a6 6 0 0 0 7.6-7.9l-3.7 3.7Z" fill="currentColor" fill-opacity=".12"/>',
  cpu: '<rect x="5" y="5" width="14" height="14" rx="3.5" fill="currentColor" fill-opacity=".1"/><path d="M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3"/><rect x="9" y="9" width="6" height="6" rx="1.8"/>',
  doc: '<path d="M13.5 2.2H7.4a3 3 0 0 0-3 3v13.6a3 3 0 0 0 3 3h9.2a3 3 0 0 0 3-3V8.3Z" fill="currentColor" fill-opacity=".1"/><path d="M13.5 2.2v4.1a2 2 0 0 0 2 2h4.1M8.4 12.8h7.2m-7.2 4h4.5"/>',
  trash: '<path d="M3 6.1h18M9 6V4.4a2.1 2.1 0 0 1 2.1-2.1h1.8A2.1 2.1 0 0 1 15 4.4V6M5 6l.9 12.6a3 3 0 0 0 3 2.8h6.2a3 3 0 0 0 3-2.8L19 6m-9 4 .3 7m3.7-7-.3 7"/>',
  box: '<rect x="3" y="3" width="18" height="18" rx="4.8" fill="currentColor" fill-opacity=".1"/><path d="m7.8 12.2 2.9 2.9 5.5-5.7"/>',
  flask: '<path d="M8 2.5h8M9.6 2.5v5.4l-5.4 10a2.3 2.3 0 0 0 2 3.4h11.6a2.3 2.3 0 0 0 2-3.4l-5.4-10V2.5M7.2 13.1c3.6-2.4 6.2 2.5 10 .4"/>',
  lock: '<rect x="4.3" y="10.2" width="15.4" height="11.2" rx="3.4" fill="currentColor" fill-opacity=".1"/><path d="M7.4 10V7a4.6 4.6 0 0 1 9.2 0v3M12 14.5V17"/>',
  tunnel: '<path d="M3.1 20.3v-8.6a8.9 8.9 0 0 1 17.8 0v8.6M8 20v-8a4 4 0 0 1 8 0v8M1.8 20.5h20.4"/>',
  isolate: '<path d="M12 3v18"/><circle cx="5" cy="12" r="3" fill="currentColor" fill-opacity=".1"/><circle cx="19" cy="12" r="3" fill="currentColor" fill-opacity=".1"/>',
  sim: '<path d="M13.3 2.3H8a3 3 0 0 0-3 3v13.4a3 3 0 0 0 3 3h8a3 3 0 0 0 3-3V8Z"/><rect x="8.8" y="10.3" width="6.4" height="7.3" rx="2" fill="currentColor" fill-opacity=".18"/>',
  thermo: '<path d="M14.5 13.7V5a2.8 2.8 0 1 0-5.6 0v8.7a4.5 4.5 0 1 0 5.6 0Z" fill="currentColor" fill-opacity=".12"/><circle cx="11.7" cy="17.1" r="1.6" fill="currentColor" stroke="none"/><path d="M18.4 6h1.7m-1.7 4h1.1"/>',
  leash: '<rect x="2.4" y="6.2" width="7.8" height="11.6" rx="3.9"/><rect x="13.8" y="6.2" width="7.8" height="11.6" rx="3.9"/><path d="M7.2 12h9.6"/>',
  conns: '<circle cx="12" cy="12" r="9.6" fill="currentColor" fill-opacity=".1"/><path d="M12 12 18.7 5.3M16.7 12a4.7 4.7 0 1 1-4.7-4.7"/><circle cx="12" cy="12" r="1.5" fill="currentColor" stroke="none"/>',
  trend: '<path d="m2.2 17.4 6.4-6.7 4.6 4.4 8.2-8.5m-6.5 0h6.5v6.5"/>',
  warn: '<path d="M9.7 4a2.7 2.7 0 0 1 4.6 0l7.5 13a2.7 2.7 0 0 1-2.3 4H4.5a2.7 2.7 0 0 1-2.3-4Z" fill="currentColor" fill-opacity=".11"/><path d="M12 9v4.3m0 3.5h.01" stroke-width="2.3"/>',
  ban: '<circle cx="12" cy="12" r="9.6" fill="currentColor" fill-opacity=".08"/><path d="m5.3 5.3 13.4 13.4"/>',
  checked: '<circle cx="12" cy="12" r="9.6" fill="currentColor" fill-opacity=".12"/><path d="m7.7 12.2 2.8 2.8 5.8-6"/>',
  cross: '<circle cx="12" cy="12" r="9.6" fill="currentColor" fill-opacity=".12"/><path d="m8.8 8.8 6.4 6.4m0-6.4-6.4 6.4"/>',
  info: '<circle cx="12" cy="12" r="9.5" fill="currentColor" fill-opacity=".1"/><path d="M10.6 11.5H12V17m-1.7 0h3.4"/><circle cx="12" cy="7.4" r="1.2" fill="currentColor" stroke="none"/>'
};
function iconLayers(key, base) {
  if (!Object.prototype.hasOwnProperty.call(HNC_LIQUID_ICONS, key)) return base;
  return '<g class="symbol-base">' + base + '</g><use class="symbol-fluid" display="none" href="#hnc-icon-' + key + '"/>';
}
function ico(k, cls) {
  return '<svg class="' + (cls || '') + '" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + iconLayers(k, I[k] || '') + '</svg>';
}

/* 轮廓层和透镜层共用坐标，拖动时只改变填色。动效作用于图标内部，避开透镜的位移。 */
var HNC_TAB_SVGS = {
  dev: '<path d="M18 6.4V5.3A2.3 2.3 0 0 0 15.7 3H4.3A2.3 2.3 0 0 0 2 5.3v8.4A2.3 2.3 0 0 0 4.3 16h6.5V11c0-2.6 2-4.6 4.6-4.6Z"/><path d="M8.5 16v4M5.5 20h5.2"/><g class="nav-handset"><rect x="13.4" y="9" width="8.6" height="12.5" rx="2.1"/><path d="M17 18.7h1.4"/></g>',
  apps: '<rect x="3" y="3" width="7" height="7" rx="2.2"/><rect x="3" y="14" width="7" height="7" rx="2.2"/><rect x="14" y="14" width="7" height="7" rx="2.2"/><rect class="nav-tile" x="14.1" y="3.1" width="6.8" height="6.8" rx="2"/>',
  vector: '<path d="M11 2.6a3 3 0 0 1 2 0L20 5v6.3c0 4-2.9 7.7-8 10.2-5.1-2.5-8-6.2-8-10.2V5Z"/><path class="nav-pulse" d="M7 12h2.5l1.8-4.2 2.1 7 1.5-3.6H17" fill="none"/>',
  stats: '<rect class="nav-bar" x="3" y="10" width="4" height="10" rx="1.8"/><rect class="nav-bar" x="10" y="3.5" width="4" height="16.5" rx="1.8"/><rect class="nav-bar" x="17" y="7" width="4" height="13" rx="1.8"/>',
  gear: '<path class="nav-cog" fill-rule="evenodd" d="M10 2.5h4l.8 2.3 1.9 1.1 2.4-.5 2 3.5-1.6 1.8v2.6l1.6 1.8-2 3.5-2.4-.5-1.9 1.1-.8 2.3h-4l-.8-2.3-1.9-1.1-2.4.5-2-3.5 1.6-1.8v-2.6L2.9 8.9l2-3.5 2.4.5 1.9-1.1ZM15.5 12a3.5 3.5 0 1 0-7 0 3.5 3.5 0 1 0 7 0Z"/>'
};
/* Fluid glyphs keep a single sharp outline. Ink travels with the moving lens
   using the same continuous coverage as its zoom, even midway between tabs. */
var HNC_LIQUID_TABS = {
  dev: '<path d="M10.2 16H4.7A2.7 2.7 0 0 1 2 13.3v-7a2.7 2.7 0 0 1 2.7-2.7h10.6A2.7 2.7 0 0 1 18 6.3V6h-3.2a4.6 4.6 0 0 0-4.6 4.6Z" fill-opacity="calc(.05 + var(--cover, 0)*.52)" stroke="none"/><path d="M10 16H4.7A2.7 2.7 0 0 1 2 13.3v-7a2.7 2.7 0 0 1 2.7-2.7h10.6a2.7 2.7 0 0 1 2.7 2.5M8 16v4m-2.4 0h4.6" fill="none"/><rect x="13" y="8.7" width="9" height="12.6" rx="2.6" fill-opacity="calc(.05 + var(--cover, 0)*.54)"/><path d="M16.7 18.6h1.6" stroke-width="1.5"/>',
  apps: '<rect x="2.9" y="2.9" width="7.1" height="7.1" rx="2.35"/><rect x="2.9" y="14" width="7.1" height="7.1" rx="2.35"/><rect x="14" y="14" width="7.1" height="7.1" rx="2.35"/><rect class="nav-tile" x="14.1" y="3.1" width="6.8" height="6.8" rx="2.1"/>',
  vector: '<path d="M4 6.8c0-1 .5-1.6 1.4-1.9L11 2.7a3 3 0 0 1 2 0l5.6 2.2c.9.3 1.4.9 1.4 1.9v4c0 4.5-2.9 8.1-7 10.5a2 2 0 0 1-2 0c-4.1-2.4-7-6-7-10.5Z" fill-opacity="calc(.05 + var(--cover, 0)*.44)"/><path d="m8.6 11.8 2.4 2.4 4.5-4.7" fill="none" stroke-width="2.1"/>',
  stats: '<rect x="2.9" y="12" width="3.9" height="8.5" rx="1.8"/><rect x="10.05" y="3.5" width="3.9" height="17" rx="1.8"/><rect x="17.2" y="7.7" width="3.9" height="12.8" rx="1.8"/>',
  gear: '<path d="M10.8 2.3h2.4a1.2 1.2 0 0 1 1.2 1l.3 1.5 1.5.9 1.6-.5a1.3 1.3 0 0 1 1.5.6l1.2 2.1a1.3 1.3 0 0 1-.2 1.6l-1.2 1.2v2.6l1.2 1.2a1.3 1.3 0 0 1 .2 1.6l-1.2 2.1a1.3 1.3 0 0 1-1.5.6l-1.6-.5-1.5.9-.3 1.5a1.2 1.2 0 0 1-1.2 1h-2.4a1.2 1.2 0 0 1-1.2-1l-.3-1.5-1.5-.9-1.6.5a1.3 1.3 0 0 1-1.5-.6l-1.2-2.1a1.3 1.3 0 0 1 .2-1.6l1.2-1.2v-2.6L3.7 9.5a1.3 1.3 0 0 1-.2-1.6l1.2-2.1a1.3 1.3 0 0 1 1.5-.6l1.6.5 1.5-.9.3-1.5a1.2 1.2 0 0 1 1.2-1ZM15.4 12a3.4 3.4 0 1 0-6.8 0 3.4 3.4 0 1 0 6.8 0Z"/>'
};
function tabSvg(k, filled) {
  return '<svg class="tab-ic' + (filled ? ' is-fill' : '') + '" width="23" height="23" viewBox="0 0 24 24" fill="' + (filled ? 'currentColor' : 'none') + '" fill-opacity=".18" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<g class="nav-outline">' + (HNC_TAB_SVGS[k] || HNC_TAB_SVGS.dev) + '</g>' +
    '<g class="nav-solid" fill="currentColor" fill-opacity="calc(.05 + var(--cover, 0)*.82)" fill-rule="evenodd" stroke-width="1.85">' +
    (HNC_LIQUID_TABS[k] || HNC_LIQUID_TABS.dev) + '</g></svg>';
}

/* 实时 0..4 格 5G / Wi-Fi 信号阶梯矢量图标 */
function cellSvg(bars, mode) {
  var b = clamp(Math.round(num(bars, 0)), 0, 4);
  if (mode === 'wifi_sta') {
    var o1 = b >= 1 ? '1' : '.25', o2 = b >= 2 ? '1' : '.25', o3 = b >= 3 ? '1' : '.25';
    return '<svg class="sig-ic" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><path d="M2.2 8.8a15.2 15.2 0 0 1 19.6 0" stroke-opacity="' + o3 + '"/><path d="M5.6 12.8a10.2 10.2 0 0 1 12.8 0" stroke-opacity="' + o2 + '"/><path d="M9 16.8a5.2 5.2 0 0 1 6 0" stroke-opacity="' + o1 + '"/><circle cx="12" cy="20" r="1.4" fill="currentColor" stroke="none"/></svg>';
  }
  var hs = [[3, 15.5, 5], [8, 12, 8.5], [13, 8.2, 12.3], [18, 4.2, 16.3]];
  return '<svg class="sig-ic" width="14" height="14" viewBox="0 0 24 24" fill="none" aria-hidden="true">' + hs.map(function (x, idx) {
    var on = idx < b;
    return '<rect x="' + x[0] + '" y="' + x[1] + '" width="3.2" height="' + x[2] + '" rx="1.1" fill="currentColor" fill-opacity="' + (on ? '1' : '.24') + '"/>';
  }).join('') + '</svg>';
}

/* 共享基础设施 CDN / SDK 智能识别字典(供应用规则中心与未识别域名补库共用) */
var INFRA_EXACT = {
  'kunlunca.com': ['cdn', '阿里云 CDN'], 'alikunlun.com': ['cdn', '阿里云 CDN'], 'alikunlun.net': ['cdn', '阿里云 CDN'],
  'alicdn.com': ['cdn', '阿里云公共 CDN'], 'tbcdn.cn': ['cdn', '阿里公共静态资源'], 'mmstat.com': ['sdk', '阿里统计 SDK'],
  'cdngslb.com': ['cdn', '网宿 GSLB'], 'chinanetcenter.com': ['cdn', '网宿科技 CDN'], 'wscdns.com': ['cdn', '网宿 CDN'], 'wsglb0.com': ['cdn', '网宿 GSLB'],
  'qtlcdn.com': ['cdn', '网宿海外 CDN'], 'ksyuncdn.com': ['cdn', '金山云 CDN'], 'ks-cdn.com': ['cdn', '金山云 CDN'],
  'dnsv1.com': ['cdn', '腾讯云 DNSPod/CDN'], 'dnsv1.com.cn': ['cdn', '腾讯云 CDN'], 'smtcdns.net': ['cdn', '腾讯云智能调度'], 'cdntip.com': ['cdn', '腾讯云边缘 CDN'],
  'myqcloud.com': ['cloud', '腾讯云对象存储'], 'gtimg.cn': ['cdn', '腾讯公共静态 CDN'],
  'volccdn.com': ['cdn', '火山引擎公共 CDN'], 'bytefcdn.com': ['cdn', '火山边缘融合 CDN'],
  'bdydns.com': ['cdn', '百度智能云 CDN'], 'jomodns.com': ['cdn', '京东云 CDN'], 'baishan-cloud.net': ['cdn', '白山云 CDN'],
  'myhuaweicloud.com': ['cloud', '华为云底座'], 'hwcdn.net': ['cdn', '华为云 CDN'],
  'cloudfront.net': ['cdn', 'AWS CloudFront'], 'akamaiedge.net': ['cdn', 'Akamai CDN'], 'akamaihd.net': ['cdn', 'Akamai HD'],
  'cdn.cloudflare.net': ['cdn', 'Cloudflare CDN'], 'fastly.net': ['cdn', 'Fastly CDN'],
  'umeng.com': ['sdk', '友盟统计 SDK'], 'umengcloud.com': ['sdk', '友盟推送 SDK'],
  'getui.com': ['sdk', '个推推送 SDK'], 'igexin.com': ['sdk', '个推长连接 SDK'], 'jpush.cn': ['sdk', '极光推送 SDK'],
  'pangolin-sdk-toutiao.com': ['sdk', '穿山甲广告 SDK'], 'pglstatp-toutiao.com': ['sdk', '穿山甲统计 SDK'],
  'gdt.qq.com': ['sdk', '优量汇广告 SDK'], 'bugly.qq.com': ['sdk', 'Bugly 崩溃上报 SDK'],
  'doubleclick.net': ['sdk', 'Google Ads SDK'], 'googlesyndication.com': ['sdk', 'Google 广告 SDK'], 'app-measurement.com': ['sdk', 'Firebase 统计 SDK']
};
function classifyInfraHost(host) {
  var h = String(host || '').toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!h) return null;
  for (var suf in INFRA_EXACT) {
    if (h === suf || h.slice(-(suf.length + 1)) === '.' + suf) {
      var inf = INFRA_EXACT[suf];
      return { kind: inf[0], label: inf[1], shared: true };
    }
  }
  var parts = h.split('.').filter(Boolean);
  var reg = parts.length <= 2 ? h : (/^(com|net|org|gov|edu)\.cn$|^co\.(uk|jp)$|^com\.(au|br|hk|tw)$/.test(parts.slice(-2).join('.')) ? parts.slice(-3).join('.') : parts.slice(-2).join('.'));
  if (/^kunlun[a-z0-9-]*\.(com|net|cn)$/.test(reg)) return { kind: 'cdn', label: '阿里昆仑 CDN 簇', shared: true };
  if (/^cdnhwc[a-z0-9-]*\.(com|net|cn)$/.test(reg)) return { kind: 'cdn', label: '华为云 CDN 簇', shared: true };
  if (/^(t?dnsv[0-9a-z-]*|smtcdns[0-9a-z-]*)\.(com|net|cn|com\.cn)$/.test(reg)) return { kind: 'cdn', label: '腾讯 GSLB/CDN 簇', shared: true };
  if (/(gslb|cdngslb|wsglb|ksyungslb|alikunlun|qiniudns|baishan-cloud|bsclink)/.test(h)) return { kind: 'cdn', label: '公共 GSLB/CDN 调度', shared: true };
  if (/(^|\.)(cdn[0-9]*|static-cdn|imgcdn|vodcdn)\./.test(h) || /-cdn\.(com|net|cn)$/.test(reg)) return { kind: 'cdn', label: '疑似公共 CDN 节点', shared: true };
  if (/^(sdk|ads?|adx|track|telemetry|beacon|metrics|stat|crash)\./.test(h)) return { kind: 'sdk', label: '疑似通用统计/广告 SDK', shared: true };
  return { kind: 'app', label: '可归因专属域名', shared: false };
}
function infraBadgeHtml(info) {
  if (!info) return '';
  var prefix = info.kind === 'cdn' ? '公共 CDN · ' : info.kind === 'sdk' ? '共享 SDK · ' : info.kind === 'cloud' ? '公共云网关 · ' : '';
  return '<span class="infra-tag ' + info.kind + '">' + esc(prefix + info.label) + '</span>';
}
function gi(color, k) { return '<span class="gi ' + color + '">' + ico(k) + '</span>'; }
function toggle(on, attrs) { return '<button class="toggle" role="switch" aria-checked="' + !!on + '" ' + (attrs || '') + '></button>'; }
function seg(id, opts, cur, cls) {
  return '<div class="seg ' + (cls || 'glass') + '" data-seg="' + id + '"><i class="thumb"></i>' + opts.map(function (o) {
    return '<button type="button" data-v="' + esc(o[0]) + '" class="' + (String(o[0]) === String(cur) ? 'on' : '') + '">' + o[1] + '</button>'; }).join('') + '</div>';
}
function placeSegs(root) {
  $$('.seg', root || document).forEach(function (s) {
    var on = $('button.on', s), th = $('.thumb', s); if (!on || !on.offsetWidth) { if (th) th.style.width = '0px'; return; }
    var nx = on.offsetLeft, nw = on.offsetWidth, w = nw + 'px', tf = 'translate3d(' + nx + 'px,0,0)';
    var prevX = th._lx;
    if (th.style.width === w && th.style.transform === tf) return;
    var first = prevX == null || !th.style.transform || th.style.width === '0px';
    th._lx = nx;
    if (first) {
      th.style.transition = 'none';
      th.style.width = w; th.style.transform = tf;
      void th.offsetWidth; th.style.transition = '';
      return;
    }
    var dx = nx - prevX, adx = Math.abs(dx);
    s.style.setProperty('--seg-dir', dx >= 0 ? '1' : '-1');
    th.style.width = w; th.style.transform = tf;
    if (adx > 6 && th.animate && typeof motionOn === 'function' && motionOn()) {
      var stretch = Math.min(1.12, 1 + adx / 420), squash = Math.max(0.91, 1 - (stretch - 1) * 0.55);
      var midX = prevX + dx * 0.52;
      try {
        th.animate([
          { transform: 'translate3d(' + prevX + 'px,0,0) scale(1,1)' },
          { transform: 'translate3d(' + midX.toFixed(1) + 'px,0,0) scale(' + stretch.toFixed(3) + ',' + squash.toFixed(3) + ')', offset: 0.42 },
          { transform: 'translate3d(' + (nx + (dx > 0 ? 1.5 : -1.5)).toFixed(1) + 'px,0,0) scale(0.985,1.015)', offset: 0.82 },
          { transform: tf + ' scale(1,1)' }
        ], { duration: 340, easing: 'cubic-bezier(.22,1,.36,1)' });
      } catch (_) {}
    }
  });
}

/* ═════════════════════ 就地更新(morph) ═════════════════════
 * 把新 HTML 合并进现有 DOM, 而不是 innerHTML 整块替换: 节点按 key(data-dev / data-side / data-foldkey / id /
 * data-app / data-mkey)或「位置 + 标签」复用, 只改变化了的属性和文字。
 * 好处: 展开的折叠、滚动位置、焦点、正在输入的值、进行中的过渡都不被打断; 进度条/柱子/侧栏这类 CSS 入场
 * 动画不会因为后台刷新重放; 每次刷新替换的节点从几百上千降到个位数。
 *  - 输入框: 只有模板里的 value 变了(后端数据变了)才覆盖当前值, 且从不动正在聚焦的框 —— 用户正在填的值保留
 *  - data-keep: 异步填进来的内容(日志/趋势图/授权列表), 整个子树跳过
 *  - .pending(或其所在 .seg.pending): 请求进行中的乐观状态, 不被后台刷新改回去(避免开关来回闪)
 *  - 临时 class(busy / pending / jelly / run)保留 */
var MORPH_KEEP_CLS = ['busy', 'pending', 'jelly', 'run'];
function _dirtyBaseOf(el) {
  if (!el || !el.getAttribute) return '';
  var av = el.getAttribute('value');
  if (av != null) return av;
  if (el.nodeName === 'SELECT' && el.options && el.options.length) {
    for (var i = 0; i < el.options.length; i++) {
      if (el.options[i].defaultSelected) return el.options[i].value || '';
    }
    return el.options[0].value || '';
  }
  if (el.nodeName === 'TEXTAREA') return el.defaultValue || '';
  return '';
}
function markDirtyInput(el) {
  if (!el || el.nodeType !== 1) return;
  var tag = el.nodeName;
  if (tag !== 'INPUT' && tag !== 'SELECT' && tag !== 'TEXTAREA') return;
  if (tag === 'INPUT' && (el.type === 'file' || el.type === 'checkbox' || el.type === 'radio' || el.type === 'button' || el.type === 'submit' || el.type === 'reset')) return;
  if (el.getAttribute('data-dirty') !== '1') {
    el.setAttribute('data-dirty-base', _dirtyBaseOf(el));
    el.setAttribute('data-dirty', '1');
  }
}
// 保存过程中又编辑时，只更新服务器基准。中途刷新可能已清除改回原值的编辑标记。
function syncInputDraft(el, submitted, value, accepted) {
  if (!el || !el.isConnected) return;
  var current = el.value;
  var keep = current !== value && (current !== submitted || !accepted && el.getAttribute('data-dirty') === '1');
  el.defaultValue = value;
  if (keep) {
    if (el.value !== current) el.value = current;
    el.setAttribute('data-dirty', '1');
    el.setAttribute('data-dirty-base', value);
  } else {
    if (el.value !== value) el.value = value;
    clearDirtyInputs(el);
  }
}
function syncNumberDraft(el, submitted, observed, accepted, blank) {
  if (Number.isFinite(observed)) syncInputDraft(el, submitted, observed === blank ? '' : String(observed), accepted);
}
function clearDirtyInputs(root) {
  if (arguments.length > 0 && !root) return;
  var scope = root || (typeof document !== 'undefined' ? document : null);
  if (!scope) return;
  if (scope.nodeType === 1 && scope.removeAttribute) {
    scope.removeAttribute('data-dirty');
    scope.removeAttribute('data-dirty-base');
  }
  if (scope.querySelectorAll) {
    var list = scope.querySelectorAll('[data-dirty], [data-dirty-base]');
    for (var i = 0; i < list.length; i++) {
      list[i].removeAttribute('data-dirty');
      list[i].removeAttribute('data-dirty-base');
    }
  }
}
if (typeof window !== 'undefined') {
  window.clearDirtyInputs = clearDirtyInputs;
  window.markDirtyInput = markDirtyInput;
}
if (typeof document !== 'undefined' && document.addEventListener) {
  var _onFormDirtyEvt = function (e) {
    var t = e && e.target;
    if (t && t.nodeType === 1) markDirtyInput(t);
  };
  document.addEventListener('input', _onFormDirtyEvt, true);
  document.addEventListener('change', _onFormDirtyEvt, true);
}
function mkey(n) {
  if (n.nodeType !== 1) return '';
  var k = n.getAttribute('data-dev') || n.getAttribute('data-side') || n.getAttribute('data-foldkey') || n.id || n.getAttribute('data-app') || n.getAttribute('data-mkey') || n.getAttribute('data-cnk') || n.getAttribute('data-dev-pane') || n.getAttribute('data-seg');
  return k ? n.nodeName + ':' + k : '';
}
function morphAttrs(a, b) {
  var i, at, frozen = a.classList.contains('pending') || a.classList.contains('busy') || !!(a.parentNode && a.parentNode.classList && (a.parentNode.classList.contains('pending') || a.parentNode.classList.contains('busy')));
  var activeEl = typeof document !== 'undefined' ? document.activeElement : null;
  var segDir = a.classList.contains('seg') ? a.style.getPropertyValue('--seg-dir') : '';
  var isTextInp = a.nodeName === 'INPUT' && a.type !== 'checkbox' && a.type !== 'radio' && a.type !== 'file';
  var hasBVal = isTextInp && b.hasAttribute('value');
  var bVal = hasBVal ? b.getAttribute('value') : '';
  var keepDirty = a.getAttribute('data-dirty') === '1';
  if (isTextInp && keepDirty) {
    var baseVal = a.getAttribute('data-dirty-base');
    if (baseVal == null) baseVal = '';
    var control = a.closest && a.closest('.bw-ctrl, [data-applim], [data-foldkey^="dly-"], [data-foldkey^="q-"], [data-foldkey="gs"], [data-foldkey="autorate"], [data-foldkey="hs"], [data-foldkey="hsched"], [data-foldkey="iface"], [data-foldkey="rmacpol"], #v6-card-leash, #webacc-macs');
    // 编辑后又改回原值时，未聚焦的数字框应接受其他终端更新，避免用旧值覆盖新配置。
    var unchangedNumber = a !== activeEl && a.type === 'number' && baseVal !== '' && a.value === baseVal;
    // 配额版本冲突时，改回原值也可能是在途的新编辑。由用户明确决定是否放弃。
    var quota = unchangedNumber && b.closest && b.closest('[data-foldkey^="q-"]');
    if (quota && quota.querySelector('[data-act="quota-reload"]')) unchangedNumber = false;
    if (bVal === a.value || unchangedNumber || (!control && bVal !== baseVal)) {
      keepDirty = false;
      a.removeAttribute('data-dirty');
      a.removeAttribute('data-dirty-base');
    }
  }
  for (i = a.attributes.length - 1; i >= 0; i--) {
    at = a.attributes[i].name;
    if (at === "data-refract") continue;  // 光学标记由合成器随可见性清理。
    if (b.hasAttribute(at) || (at === 'style' && (a.classList.contains('thumb') || !!segDir))) continue;
    if (keepDirty && (at === 'data-dirty' || at === 'data-dirty-base')) continue;
    if (frozen && (at === 'class' || at === 'aria-checked' || at === 'disabled' || at === 'aria-busy')) continue;
    a.removeAttribute(at);
  }
  for (i = 0; i < b.attributes.length; i++) {
    at = b.attributes[i];
    if (keepDirty && at.name === 'aria-checked') continue;
    if (isTextInp && keepDirty && (at.name === 'value' || at.name === 'data-limit-mbps')) continue;
    var cur = a.getAttribute(at.name); if (cur === at.value) continue;
    if (at.name === 'class') {
      if (frozen) continue;
      var keep = MORPH_KEEP_CLS.filter(function (c) { return a.classList.contains(c) && !b.classList.contains(c); });
      a.setAttribute('class', at.value + (keep.length ? ' ' + keep.join(' ') : ''));
      continue;
    }
    if (frozen && (at.name === 'aria-checked' || at.name === 'disabled' || at.name === 'aria-busy')) continue;
    if (at.name === 'style' && a.classList.contains('thumb')) continue;
    a.setAttribute(at.name, at.value);
    if (isTextInp && at.name === 'value' && !keepDirty && a !== activeEl) a.value = at.value;
  }
  if (isTextInp && !keepDirty && hasBVal && a !== activeEl && a.value !== bVal) {
    a.value = bVal;
  }
  if (segDir && a.style.getPropertyValue('--seg-dir') !== segDir) {
    a.style.setProperty('--seg-dir', segDir);
  }
  // 轮询与展开重绘可能替换整条 style。业务属性按新数据更新，再续上此刻的按压状态。
  if (a._hncContact) a._hncContact.sync();
  if (a.nodeName === 'INPUT' && (a.type === 'checkbox' || a.type === 'radio')) {
    var ck = b.hasAttribute('checked');
    if (a.defaultChecked !== ck) { if (a !== activeEl) a.checked = ck; a.defaultChecked = ck; }
  }
  if (a.nodeName === 'OPTION') {
    var sel = b.hasAttribute('selected');
    if (a.defaultSelected !== sel) a.defaultSelected = sel;
  }
}
function morphNode(a, b) {
  if (a.nodeType !== 1) { if (a.nodeValue !== b.nodeValue) a.nodeValue = b.nodeValue; return a; }
  if (a.hasAttribute('data-keep')) return a;
  var activeEl = typeof document !== 'undefined' ? document.activeElement : null;
  var hasSelVal = a.nodeName === 'SELECT' && b.options && b.options.length > 0;
  var wantSel = hasSelVal ? b.value : '';
  var isDirtySel = hasSelVal && a.getAttribute('data-dirty') === '1';
  var selBase = isDirtySel ? (a.getAttribute('data-dirty-base') || '') : '';
  var prevSelVal = hasSelVal ? a.value : '';
  var prevSelIdx = hasSelVal ? a.selectedIndex : -1;
  morphAttrs(a, b);
  if (a.nodeName !== 'TEXTAREA') morphKids(a, b);
  else if (a.getAttribute('data-dirty') === '1') {
    var bTaVal = b.value || b.textContent || '';
    var taBase = a.getAttribute('data-dirty-base') || '';
    if (bTaVal === a.value || bTaVal !== taBase) {
      a.removeAttribute('data-dirty');
      a.removeAttribute('data-dirty-base');
      if (a !== activeEl && a.value !== bTaVal) a.value = bTaVal;
    }
  }
  if (hasSelVal) {
    if (isDirtySel) {
      if (wantSel === prevSelVal || wantSel !== selBase) {
        a.removeAttribute('data-dirty');
        a.removeAttribute('data-dirty-base');
        if (a !== activeEl && a.value !== wantSel) a.value = wantSel;
      } else if (a.value !== prevSelVal) {
        a.value = prevSelVal;
        if (a.value !== prevSelVal && prevSelIdx >= 0 && prevSelIdx < a.options.length) {
          a.selectedIndex = prevSelIdx;
        }
      }
    } else if (a !== activeEl && a.value !== wantSel) {
      a.value = wantSel;
    }
  }
  return a;
}
function morphKids(a, b) {
  var olds = Array.prototype.slice.call(a.childNodes), news = Array.prototype.slice.call(b.childNodes), keyed = {}, free = [], fi = 0;
  olds.forEach(function (n) { var k = mkey(n); if (k && !keyed[k]) keyed[k] = n; else free.push(n); });
  for (var i = 0; i < news.length; i++) {
    var nn = news[i], k = mkey(nn), m = null;
    if (k) { m = keyed[k] || null; if (m) delete keyed[k]; }
    else {
      // 按位置找第一个同类型的旧节点(往后最多看 3 个: 中间插入/删掉一两块时后面的仍能对上)
      for (var j = fi; j < free.length && j < fi + 3; j++) { var f = free[j]; if (f && f.nodeName === nn.nodeName && !mkey(f)) { m = f; free[j] = null; fi = j + 1; break; } }
    }
    var ref = a.childNodes[i] || null;
    if (m) { if (m !== ref) a.insertBefore(m, ref); morphNode(m, nn); }
    else a.insertBefore(nn, ref);
  }
  while (a.childNodes.length > news.length) a.removeChild(a.lastChild);
}
/* 用 html 更新 el 的内容(el 本身保留) */
function morph(el, html) {
  if (!el) return el;
  var t = document.createElement('div'); t.innerHTML = html; morphKids(el, t); return el;
}
/* 用 html(单个根元素)更新 el 本身; 标签不同则整个替换。返回更新后的元素 */
function morphOuter(el, html) {
  var t = document.createElement('div'); t.innerHTML = html;
  var nu = t.firstElementChild; if (!nu) return el;
  if (nu.nodeName !== el.nodeName) { el.replaceWith(nu); return nu; }
  return morphNode(el, nu);
}

/* ═════════════════════ 传输层 ═════════════════════
 * KSU 模式: 探测支持多行输出的 exec 接口，优先使用回调 (exitCode, stdout, stderr)。
 *   - curl 追加 -w 取 HTTP 状态码: 旧版没取, 401/500 的错误体被当成功数据静默吞掉。
 *   - 本地密钥读失败不永久缓存(旧版第一次失败就一直不带密钥 → 全部 401)。
 * 浏览器模式: 同源 fetch + cookie; 401 → /pair 配对页。 */
var API_BASE = 'http://127.0.0.1:8444';
var HNC_DIR = '/data/local/hnc';
var MOD_DIR = '/data/adb/modules/hotspot_net_ctl';
var KSU = typeof window.ksu !== 'undefined' && window.ksu && typeof window.ksu.exec === 'function';
var IS_LOCAL = KSU || /^(127\.0\.0\.1|localhost|\[?::1\]?)$/i.test((typeof location !== 'undefined' && location && location.hostname) || '');
// Android 注入的 Java 重载没有可靠的 Function.length。KernelSU Next 的单参
// exec 用 fastCmd，只回最后一行，恰好会丢掉 HTTP 状态标记之前的整个 JSON。
var rawCb = 0, ksuModeP = null;
var KSU_PROBE = "printf 'HNC_A\\nHNC_B\\n'";
function ksuProbeOK(out) { return typeof out === 'string' && out.replace(/\r\n/g, '\n').trim() === 'HNC_A\nHNC_B'; }
function ksuRun(mode, cmd, timeoutMs) {
  return new Promise(function (resolve) {
    var done = false, tm, name = mode === 1 ? '' : '__hnc6_cb_' + (++rawCb);
    function finish(code, out, err) {
      if (done) return;
      done = true;
      clearTimeout(tm);
      if (name) { try { delete window[name]; } catch (_) {} }
      var n = parseInt(String(code), 10);
      resolve({ code: isNaN(n) ? -1 : n, out: String(out == null ? '' : out), err: String(err == null ? '' : err) });
    }
    function failed() {
      // 异常消息可能含完整命令（含本地鉴权头），不回显到页面。
      finish(-1, '', '管理器未能执行桥接命令');
    }
    try {
      if (name) {
        window[name] = finish;
        var ret = mode === 2 ? window.ksu.exec(cmd, name) : window.ksu.exec(cmd, '{}', name);
        // 部分管理器会先返回任务编号，再异步回调。只有探测命令直接返回两行
        // 结果时才提前试单参签名（单参 JS 封装可能忽略多余参数）。
        if (ret != null) Promise.resolve(ret).then(function (v) {
          if (cmd === KSU_PROBE && ksuProbeOK(typeof v === 'string' ? v : v && (v.stdout || v.out))) failed();
        }, failed);
      } else {
        Promise.resolve(window.ksu.exec(cmd)).then(function (r) {
          if (typeof r === 'string') return finish(0, r, '');
          if (!r || typeof r !== 'object') return failed();
          var code = r.errno != null ? r.errno : (r.code != null ? r.code : (r.exitCode != null ? r.exitCode : 0));
          finish(code, r.stdout != null ? r.stdout : r.out, r.stderr != null ? r.stderr : r.err);
        }, failed);
      }
      // Next 同步等待 shell 结束后才让 WebView 投递回调。此时开始计时，
      // 避免慢启动期间到期的 JS 定时器抢先注销回调。HTTP 仍受 curl 自身超时约束。
      if (!done) tm = setTimeout(function () { finish(-1, '', 'timeout'); }, timeoutMs);
    } catch (_) { failed(); }
  });
}
function execRaw(cmd, timeoutMs) {
  if (!KSU || window.__HNC_MOCK_PREVIEW__ === true) return Promise.resolve({ code: -1, out: '', err: 'no ksu bridge' });
  // 只用无副作用的两行输出识别桥接。并发请求共用探测，真实命令只执行一次。
  if (!ksuModeP) {
    var probe = function (mode) {
      return ksuRun(mode, KSU_PROBE, 1500).then(function (r) {
        if (r.code === 0 && ksuProbeOK(r.out)) return mode;
        if (mode === 2) return probe(1);
        if (mode === 1) return probe(3);
        ksuModeP = null;
        return 0;
      });
    };
    ksuModeP = probe(2);
  }
  return ksuModeP.then(function (mode) {
    if (!mode) return { code: -1, out: '', err: '管理器桥接无法返回完整输出，请用本机浏览器打开面板' };
    return ksuRun(mode, cmd, timeoutMs || 30000);
  });
}
function sq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
var secret = '', secretAt = 0, secretP = null;
function loadSecret(force) {
  if (!KSU) return Promise.resolve('');
  if (secret && !force) return Promise.resolve(secret);
  if (secretP) return secretP;
  if (!force && secretAt && Date.now() - secretAt < 3000) return Promise.resolve(secret);
  secretP = execRaw('cat ' + HNC_DIR + '/run/local_admin.secret 2>/dev/null', 1500).then(function (r) {
    var s = (r.out || '').trim(); secretAt = Date.now(); secretP = null;
    if (r.code === 0 && /^[0-9a-fA-F]{64}$/.test(s)) secret = s;
    return secret;
  });
  return secretP;
}
function HttpError(msg, status, body) { var e = new Error(msg); e.status = status; e.body = body; return e; }
// 浏览器可读响应头，本机桥接只带回正文和状态码。只提示用户，不重发写入。
function responseError(method, status, body, headers) {
  var msg = (body && body.error || 'HTTP ' + status) + (body && body.detail ? ' · ' + body.detail : '');
  if (method === 'POST' && status === 429 && body && /^write rate limited\b/.test(body.error)) {
    var sec = body.retry_after_sec;
    if (!Number.isInteger(sec) || sec < 1 || sec > 60) {
      var header = headers && headers.get && headers.get('Retry-After');
      sec = /^[1-9]\d?$/.test(header) ? Number(header) : 0;
    }
    msg = '写入过于频繁，请' + (sec > 0 && sec <= 60 ? '在 ' + sec + ' 秒后' : '稍后') + '手动重试';
    // 有的面板单独处理 429。没有通过通用错误提示显示等待时间时，补一次提醒。
    if (typeof document !== 'undefined' && !document.hidden && typeof requestAnimationFrame === 'function') requestAnimationFrame(function () {
      var t = $('#toast');
      if (t && (!t.classList.contains('show') || t.textContent.indexOf(msg) < 0)) toast(msg, 'warn');
    });
  }
  return HttpError(msg, status, body);
}
function parseJSON(txt, status) {
  if (!txt) return {};
  try { return JSON.parse(txt); }
  catch (_) { throw HttpError(status >= 400 ? 'HTTP ' + status + ' · ' + String(txt).slice(0, 60) : '返回的不是 JSON: ' + String(txt).slice(0, 60), status); }
}
// 保险箱按原始数值拼法核验摘要。普通对象仍按原接口编码。
function postJSONText(path, body) {
  if (path === '/api/backup' && typeof body === 'string') return body;
  return JSON.stringify(body || {});
}
// Linux 的单参数限制按字节计算。sq 会把每个单引号转为 4 个 ASCII 字节。
// 每段最多 96 KiB，给 curl、请求头与管理器包装预留 32 KiB，完整保留 UTF-16 代理对。
function splitShellBody(str) {
  var chunks = [], start = 0, bytes = 0;
  for (var i = 0; i < str.length; i++) {
    var c = str.charCodeAt(i);
    var pair = c >= 0xd800 && c <= 0xdbff && str.charCodeAt(i + 1) >= 0xdc00 && str.charCodeAt(i + 1) <= 0xdfff;
    var n = pair || c === 39 ? 4 : c < 128 ? 1 : c < 2048 ? 2 : 3;
    if (bytes + n > 96 * 1024) {
      chunks.push(str.slice(start, i));
      start = i; bytes = 0;
    }
    bytes += n;
    if (pair) i++;
  }
  chunks.push(str.slice(start));
  return chunks;
}
function curlCmd(method, path, bodyStr, sec, maxTime, bodyFile) {
  var runner = 'curl', cfg = '';
  var c = ' -g -sS --connect-timeout 1 --max-time ' + (maxTime || 6) + " -w '\\n__HNC_HTTP__%{http_code}'";
  // Keep the HNC ticket, channel and PCI out of curl's argv. The local
  // manager is still trusted to handle the command. No temporary file.
  if (method === 'POST' && (path === '/api/radio/lock' || path === '/api/radio/preference') && !bodyFile) {
    cfg = 'data-raw = ' + JSON.stringify(bodyStr || '{}') + '\n';
    if (sec) cfg += 'header = ' + JSON.stringify('X-HNC-Local-Admin: ' + sec) + '\n';
    runner = "printf '%s' " + sq(cfg) + " | curl -q --noproxy '*' --config -";
  }
  if (method === 'POST') {
    c += ' -X POST -H ' + sq('Content-Type: application/json') + ' -H ' + sq('X-HNC-CSRF: 1');
    if (bodyFile) c += ' --data-binary @' + sq(bodyFile);
    else if (!cfg) c += ' --data-raw ' + sq(bodyStr || '{}');
  }
  if (sec && !cfg) c += ' -H ' + sq('X-HNC-Local-Admin: ' + sec);
  return runner + c + ' -H ' + sq('Cache-Control: no-cache') + ' ' + sq(API_BASE + path);
}
function ksuBridge(method, path, body, sec, opt) {
  var bodyStr = method === 'POST' ? postJSONText(path, body) : '';
  var tmo = (opt.timeout || 9000) + 2000;
  var parts = splitShellBody(bodyStr);
  if (method !== 'POST' || parts.length === 1) {
    return execRaw(curlCmd(method, path, bodyStr, sec, opt.maxTime, ''), tmo);
  }
  var tmpPath = '';
  // 不截断碰巧重名的暂存文件。第一个写入失败时路径尚未回传，须在同一条命令中回收。
  var stage = 'umask 077 && mkdir -p /data/local/hnc/run && _f="/data/local/hnc/run/.webui_req.$$.tmp"' +
    ' && (set -C; : > "$_f") && { printf \'%s\' ' + sq(parts[0]) +
    ' >> "$_f" && printf \'%s\' "$_f" || { rm -f "$_f"; exit 1; }; }';
  var p = execRaw(stage, 8000).then(function (r0) {
    var fp = String(r0.out || '').trim();
    if (r0.code !== 0 || !/^\/data\/local\/hnc\/run\/\.webui_req\.[0-9]+\.tmp$/.test(fp)) {
      return { code: r0.code || -1, out: '', err: r0.err || 'failed to stage request chunk 0' };
    }
    tmpPath = fp;
    var chain = Promise.resolve({ code: 0 });
    for (var idx = 1; idx < parts.length; idx++) {
      (function (chunk) {
        chain = chain.then(function (prev) {
          if (prev.code !== 0) return prev;
          return execRaw("printf '%s' " + sq(chunk) + ' >> ' + sq(tmpPath), 8000);
        });
      })(parts[idx]);
    }
    return chain.then(function (lastW) {
      if (lastW.code !== 0) return lastW;
      var sendCmd = curlCmd(method, path, '', sec, Math.max(opt.maxTime || 6, 15), tmpPath) + '; _rc=$?; rm -f ' + sq(tmpPath) + '; exit $_rc';
      return execRaw(sendCmd, Math.max(tmo, 18000));
    });
  });
  var clean = function () {
    return tmpPath ? execRaw('rm -f ' + sq(tmpPath), 3000) : Promise.resolve();
  };
  return p.then(function (res) {
    if (res.code !== 0) return clean().then(function () { return res; });
    return res;
  }, function (e) { return clean().then(function () { throw e; }); });
}
function bridgeReq(method, path, body, opt, retried) {
  opt = opt || {};
  return loadSecret().then(function (sec) {
    // 等待读取本机密钥时也可能刚刚进入暂停，不在此时追加 HTTP 请求。
    if (typeof hncControlBlocked === 'function' && hncControlBlocked()) throw HttpError('HNC 服务正在切换或已暂停', 0);
    return ksuBridge(method, path, body, sec, opt);
  }).then(function (r) {
    if (r.code !== 0) {
      var raw = r.err || '';
      if (r.code === 7 || /failed to connect|connection refused|port \d+ after/i.test(raw)) throw HttpError('后端未就绪 · hnc_httpd 没有在运行', 0);
      if (r.code === 28 || /timed out|timeout/i.test(raw)) throw HttpError('后端无响应 · 超时', 0);
      if (path.indexOf('/api/radio/') === 0) throw HttpError('蜂窝服务桥接未完成，请核对本机状态', 0);
      throw HttpError('桥接失败 exit=' + r.code + (raw ? ' ' + raw.slice(0, 80) : ''), 0);
    }
    var marker = /\r?\n__HNC_HTTP__(\d{3})\s*$/.exec(r.out);
    if (!marker) throw HttpError('管理器桥接返回不完整，请用本机浏览器打开面板', 0);
    var status = Number(marker[1]), out = r.out.slice(0, marker.index);
    if (status === 0) throw HttpError('后端未就绪 · hnc_httpd 没有在运行', 0);
    if (status === 401 && !retried) {
      secret = ''; secretAt = 0;
      // 只自动重试读取，写入由用户核实后再操作。
      if (method === 'GET') return loadSecret(true).then(function () { return bridgeReq(method, path, body, opt, true); });
    }
    if (status < 400 && !out.trim()) throw HttpError('管理器桥接未返回响应正文，请用本机浏览器打开面板', status);
    if (opt.rawJSON && method === 'GET' && status === 200) return out;
    var obj = parseJSON(out, status);
    if (status === 401 && typeof invalidateDpiSession === 'function') invalidateDpiSession('本地密钥校验失败');
    if (status >= 400 || (opt.noRedirect && (status < 200 || status >= 300))) {
      if (status === 401) throw HttpError('本地密钥校验失败 (401) · 可在设置里重启服务', status, obj);
      throw responseError(method, status, obj);
    }
    return obj;
  });
}
function fetchReq(method, path, body, opt) {
  opt = opt || {};
  var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
  var tm, timedOut = false;
  var timeout = new Promise(function (resolve, reject) {
    tm = setTimeout(function () {
      timedOut = true;
      try { ctrl && ctrl.abort(); } catch (_) {}
      reject(HttpError('请求超时', 0));
    }, opt.timeout || 9000);
  });
  var init = { method: method, credentials: 'same-origin', cache: 'no-store', headers: { 'Cache-Control': 'no-cache' }, signal: ctrl ? ctrl.signal : undefined };
  if (opt.noRedirect) init.redirect = 'error';
  // 超时覆盖响应正文; Promise.race 也让没有 AbortController 的旧 WebView 能释放请求队列。
  var response = Promise.resolve().then(function () {
    if (method === 'POST') { init.headers['Content-Type'] = 'application/json'; init.headers['X-HNC-CSRF'] = '1'; init.body = postJSONText(path, body); }
    return fetch(path, init);
  }).then(function (resp) {
    return resp.text().then(function (txt) {
      if (timedOut) throw HttpError('请求超时', 0);
      if (resp.status === 401) {
        if (typeof invalidateDpiSession === 'function') invalidateDpiSession('需要重新配对');
        if (location.pathname.indexOf('/pair') !== 0) setTimeout(function () {
          if (typeof S === 'undefined' || !S.logoutPending) location.href = '/pair';
        }, 600);
        throw HttpError('需要先配对这台设备', 401);
      }
      if (opt.rawJSON && method === 'GET' && resp.status === 200) return txt;
      var obj = parseJSON(txt, resp.status);
      if (!resp.ok) throw responseError(method, resp.status, obj, resp.headers);
      return obj;
    });
  });
  return Promise.race([response, timeout]).then(function (obj) { clearTimeout(tm); return obj; }, function (e) {
    clearTimeout(tm);
    if (e && e.status !== undefined) throw e;
    throw HttpError(e && e.name === 'AbortError' ? '请求超时' : '网络错误 · ' + (e && e.message || e), 0);
  });
}
function req(method, path, body, opt) {
  if (!KSU) return fetchReq(method, path, body, opt);
  if (typeof hncControlBlocked === 'function' && hncControlBlocked()) return Promise.reject(HttpError('HNC 服务正在切换或已暂停', 0));
  return bridgeReq(method, path, body, opt);
}
function qs(params) {
  if (!params) return '';
  var q = Object.keys(params).filter(function (k) { return params[k] !== undefined && params[k] !== null && params[k] !== ''; })
    .map(function (k) { return encodeURIComponent(k) + '=' + encodeURIComponent(params[k]); }).join('&');
  return q ? '?' + q : '';
}
// 与后端 dpParamTruthy 同步。只有用户发起的重下发才需要长超时。
function isDataplaneRepair(name, params) {
  var yes = function (v) { return /^(1|true|yes|on|ok)$/i.test(String(v || '').trim()); };
  return name === 'dataplane_verify_run' && !!params && (yes(params.resync) || yes(params.repair));
}
// 只有这些写入会等待跨进程恢复或较长的规则同步。秒数给 curl，外层控制器多预留 2~5 秒。
var syncWriteLabels = {
  webui_access_set: 'WebUI 访问设置', whitelist_set: '全局白名单', device_whitelist_set: '设备白名单',
  bl_add: '设备封锁', bl_del: '解除设备封锁',
  client_isolation_set: '客户端隔离', rmac_policy_set: '随机 MAC 策略',
  delay_set: '弱网设置', delay_clear: '清除弱网', rule_sqm: '低延迟模式',
  encdns_set: '加密 DNS', conn_block_add: '连接封锁', conn_block_del: '解除连接封锁',
  app_time_limit_set: '应用时长设置', app_time_limit_del: '清除应用时长', category_block_set: '应用分类设置',
  device_merge: '设备合并', device_unmerge: '设备拆分', hotspot_stop: '关闭热点', cleanup_offline_confirmed: '清理离线设备', cleanup_rules: '规则撤销', dpi_rebind: 'DPI 接口重绑',
  '/api/leakguard/block-domain': '访问规则设置', '/api/leakguard/undo-block': '撤销访问规则',
  '/api/v6/update_leash': '后台更新限幅', '/api/backup': '配置恢复', '/api/restore': '配置恢复', '/api/v6/native_subtrees': '分流规则重放'
};
function syncWriteBudget(key, body) {
  if (!Object.prototype.hasOwnProperty.call(syncWriteLabels, key)) return null;
  if (key === '/api/v6/native_subtrees' && String(body && body.action || '').trim() !== 'full_restore') return null;
  var scope = String(body && body.target_scope || '').toLowerCase().trim();
  // 离线清理含排队、复核与逐台撤销，沿用 90 秒 HTTP 写入操作的默认预算。
  var seconds = 95;
  if (key === '/api/backup' || key === '/api/restore' || key === 'device_merge' || key === 'device_unmerge') seconds = 425;
  else if (key === 'client_isolation_set' || key === 'rmac_policy_set') seconds = 52;
  else if (key === 'delay_set' || key === 'delay_clear' || key === 'rule_sqm') seconds = 125;
  else if (key === '/api/v6/native_subtrees') seconds = 175;
  else if ((key === '/api/leakguard/block-domain' && scope === 'both') ||
           (key === '/api/leakguard/undo-block' && (!scope || scope === 'both'))) seconds = 185;
  else if (/^(webui_access_set|whitelist_set|device_whitelist_set|dpi_rebind|hotspot_stop)$/.test(key)) seconds = 50;
  var margin = seconds === 50 ? 2 : (seconds === 52 || seconds === 95) ? 3 : 5;
  return { label: syncWriteLabels[key], maxTime: seconds, timeout: (seconds + margin) * 1000 };
}
function syncBusyError(label) {
  var text = api.syncBusy ? api.syncBusy + '正在执行，本次操作未提交' : '有其他操作正在提交，请稍后再试' + label;
  return HttpError(text, 409, { error: 'sync_busy' });
}
function runSyncWrite(opt, run) {
  if (api.syncBusy || api.queuedActions || api.writeInFlight) return Promise.reject(syncBusyError(opt.label));
  api.syncBusy = opt.label;
  var timer = setTimeout(function () {
    if (typeof toast === 'function') toast('正在执行' + opt.label + '，其他修改请在完成后提交', 'warn');
  }, 1500);
  var clear = function () { clearTimeout(timer); api.syncBusy = ''; };
  return run().then(function (r) { clear(); return r; }, function (e) { clear(); throw e; });
}
function repairConflict() {
  if (api.syncBusy) return syncBusyError();
  return HttpError(api.repairBusy ? '限速修复进行中，本次操作未提交，请稍后重试' : '有其他操作正在提交，请稍后再修复限速', 409, { error: 'repair_busy' });
}
var api = {
  repairBusy: false,
  syncBusy: '',
  queuedActions: 0,
  writeGen: 0,
  writeInFlight: 0,
  bumpWriteGen: function () { api.writeGen = (api.writeGen || 0) + 1; return api.writeGen; },
  // 告警每分钟才轮询一次。只有告警操作和可能清理告警的 LeakGuard 写入才使其回读失效。
  alertWrites: { writeGen: 0, writeInFlight: 0 },
  beginWrite: function (skipFence, key) {
    if (skipFence) return function () {};
    var alerts = /^(alert_|\/api\/leakguard\/)/.test(key);
    api.bumpWriteGen(); api.writeInFlight++;
    if (alerts) { api.alertWrites.writeGen++; api.alertWrites.writeInFlight++; }
    return function (reply) {
      api.writeInFlight = Math.max(0, api.writeInFlight - 1); api.bumpWriteGen();
      if (alerts) { api.alertWrites.writeInFlight--; api.alertWrites.writeGen++; }
      // 只有明确成功的模拟写入改变历史来源。先废弃旧响应，再发起当前页面的刷新。
      if (reply && reply.ok === true && /^sim_/.test(key) && typeof simulationUsageChanged === 'function') simulationUsageChanged();
    };
  },
  get: function (path, params, opt) {
    return req('GET', path + qs(params), null, opt).then(function (o) {
      if (o && o.ok === false) { var e = HttpError(o.error || '接口返回失败', 200, o); e.detail = o.detail; throw e; }
      return o || {};
    });
  },
  getSafe: function (path, params, fallback) { return api.get(path, params).catch(function () { return fallback; }); },
  post: function (path, body, opt) {
    var skipFence = /^\/api\/(logout|export|rollback_ack)/.test(String(path || ''));
    if (!skipFence && (api.repairBusy || api.syncBusy)) return Promise.reject(repairConflict());
    var sync = syncWriteBudget(path, body);
    var run = function () {
      var done = api.beginWrite(skipFence, path === '/api/action' ? body && body.action : path);
      return Promise.resolve().then(function () { return req('POST', path, body, sync || opt); })
        .then(function (r) { done(r); return r; }, function (e) { done(); throw e; });
    };
    return sync ? runSyncWrite(sync, run) : run();
  },
  /* 写操作: 全局串行(与旧版一致, 避免 tc/json 竞态); params 的值必须全是字符串(后端 map[string]string) */
  _q: Promise.resolve(),
  action: function (name, params, opt) {
    var repair = isDataplaneRepair(name, params);
    if (api.syncBusy || api.repairBusy || (repair && (api.queuedActions || api.writeInFlight))) return Promise.reject(repairConflict());
    var p = {}; params = params || {};
    Object.keys(params).forEach(function (k) { if (params[k] !== undefined && params[k] !== null) p[k] = String(params[k]); });
    var slow = /^(debug_bundle|cleanup_all|dpi_rules_update|capture_record|selfcheck_run|selfcheck_export|compat_report|self_studio_start|self_studio_distill|self_studio_export|dpi_distill_now|flow_cls_retrain|dpi_rulepack_export|device_merge|device_unmerge|encdns_set|clsact_mode_set|dataplane_verify_run)$/.test(name);
    var skipFence = /^(debug_bundle|selfcheck_run|selfcheck_export|compat_report|capture_record|dpi_rulepack_export|self_studio_export|clsact_check)$/.test(name);
    // 设备限速的独立预算包含写队列、TC 锁、脚本执行、失败恢复和回读。
    var defOpt = name === 'rule_set' || name === 'rule_clear' ? { timeout: 40000, maxTime: 37 } :
      name === 'qos_set' ? { timeout: 23000, maxTime: 20 } :
      slow ? { timeout: 35000, maxTime: 30 } : { timeout: 12000, maxTime: 10 };
    // 手动恢复的服务端预算为 170 秒，给 curl 和 WebView 逐层预留响应时间。
    var sync = syncWriteBudget(name, p);
    var options = repair ? { timeout: 180000, maxTime: 175 } :
      name === 'debug_bundle' ? { timeout: 110000, maxTime: 105 } : sync || Object.assign({}, defOpt, opt);
    // 307/308 会重发 POST。设备名单写入只接受本次请求的直接回执。
    if (name === 'bl_add' || name === 'bl_del') options.noRedirect = true;
    var run = function () {
      var done = api.beginWrite(skipFence, name);
      return Promise.resolve().then(function () {
        return req('POST', '/api/action', { action: name, params: p }, options);
      }).then(function (o) {
        done(o);
        if (!o || o.ok !== true) { var e = HttpError((o && o.error) || '操作失败或回包无效', 200, o); e.detail = o && o.detail; throw e; }
        return o;
      }, function (e) {
        done();
        throw e;
      });
    };
    // 预约与互斥判断同步进行，不让后续点击排到几分钟之后才执行。
    if (repair) {
      api.repairBusy = true;
      return run().then(function (r) { api.repairBusy = false; return r; },
        function (e) { api.repairBusy = false; throw e; });
    }
    if (sync) return runSyncWrite(sync, run);
    // 只读诊断包在服务端独立加锁，不占用设备写入队列。
    if (name === 'debug_bundle') return run();
    api.queuedActions++;
    var release = function () { api.queuedActions--; };
    var pr = api._q.then(run);
    api._q = pr.then(release, release);
    return pr;
  }
};
function errText(e) { return (e && e.message) ? e.message + (e.detail && e.message.indexOf(e.detail) < 0 ? ' · ' + String(e.detail).slice(0, 120) : '') : String(e || '未知错误'); }
function detailJSON(r) { try { return typeof r.detail === 'string' ? JSON.parse(r.detail) : (r.detail || {}); } catch (_) { return {}; } }
/* 只在 KSU WebView 里能用的本机 shell(诊断/兜底类), 浏览器模式下这些入口隐藏 */
function shell(cmd, timeoutMs) {
  return execRaw(cmd, timeoutMs || 15000).then(function (r) {
    if (r.code !== 0) throw new Error((r.err || r.out || 'exit ' + r.code).slice(0, 160));
    return r.out;
  });
}

/* ═════════════════════ 交互组件: toast / 5秒撤销胶囊(undoToast) / 弹层 / 确认 ═════════════════════ */
var toastT;
function toast(m, kind) {
  var t = $('#toast'), ic = $('#toast-ic');
  if (!t || !ic) return;
  // 窄屏上的回滚横幅会换行并覆盖提示。只在固定定位时避让，保留输入法的布局。
  var banner = $('#rollback-banner');
  if (t.style.top) t.style.removeProperty('top');
  if (banner) {
    var edge = Math.ceil(banner.getBoundingClientRect().bottom) + 8, style = getComputedStyle(t);
    if (style.position === 'fixed' && edge > parseFloat(style.top)) t.style.top = edge + 'px';
  }
  $('#toast-t').textContent = m;
  ic.style.color = kind === 'err' ? 'var(--red)' : kind === 'warn' ? 'var(--orange)' : 'var(--green)';
  ic.innerHTML = kind === 'err' ? I.x : kind === 'warn' ? I.warn : I.check;
  t.classList.remove('show'); void t.offsetWidth; t.classList.add('show');
  clearTimeout(toastT); toastT = setTimeout(function () { t.classList.remove('show'); }, kind === 'err' ? 3600 : 2200);
}

var undoT = 0, undoHideT = 0, undoCur = null, undoRunning = false, undoBound = false;
function dismissUndo(immediate) {
  clearTimeout(undoT); undoT = 0;
  clearTimeout(undoHideT); undoHideT = 0;
  undoCur = null; undoRunning = false;
  var pill = typeof document !== 'undefined' ? document.getElementById('undo-pill') : null;
  if (!pill) return;
  var btn = document.getElementById('undo-btn');
  if (btn) btn.disabled = false;
  pill.classList.remove('show');
  var noMotion = immediate || (typeof motionOn === 'function' && !motionOn());
  if (noMotion) {
    pill.hidden = true;
  } else {
    undoHideT = setTimeout(function () {
      undoHideT = 0;
      if (!undoCur && pill) pill.hidden = true;
    }, 220);
  }
}
function bindUndoOnce() {
  if (undoBound || typeof document === 'undefined') return;
  var pill = document.getElementById('undo-pill');
  if (!pill) return;
  undoBound = true;
  var btn = document.getElementById('undo-btn');
  var xBtn = document.getElementById('undo-x');
  if (btn) btn.addEventListener('click', function () {
    if (undoRunning || !undoCur || typeof undoCur.fn !== 'function') return;
    undoRunning = true;
    btn.disabled = true;
    clearTimeout(undoT); undoT = 0;
    var cur = undoCur;
    if (typeof haptic === 'function') haptic(8);
    Promise.resolve().then(cur.fn).then(function (res) {
      if (cur !== undoCur) return;
      var uMsg = cur.opt && cur.opt.undoMsg;
      dismissUndo(true);
      if (uMsg) toast(typeof uMsg === 'function' ? uMsg(res) : String(uMsg));
    }, function (e) {
      if (cur !== undoCur) return;
      dismissUndo(true);
      toast(errText(e), 'err');
    });
  });
  if (xBtn) xBtn.addEventListener('click', function () { dismissUndo(false); });
  document.addEventListener('visibilitychange', function () {
    if (document.hidden) dismissUndo(true);
  });
}
function undoToast(msg, undoFn, opt) {
  if (msg && typeof msg === 'object' && typeof undoFn !== 'function') {
    opt = msg; undoFn = opt.undo || opt.onUndo || opt.fn; msg = opt.msg || opt.text || '';
  }
  opt = opt || {};
  if (typeof undoFn !== 'function') { toast(msg, opt.kind); return; }
  var pill = typeof document !== 'undefined' ? document.getElementById('undo-pill') : null;
  var msgEl = typeof document !== 'undefined' ? document.getElementById('undo-msg') : null;
  if (!pill || !msgEl) { toast(msg, opt.kind); return; }
  bindUndoOnce();
  var topToast = document.getElementById('toast');
  if (topToast && topToast.classList.contains('show')) { clearTimeout(toastT); topToast.classList.remove('show'); }
  clearTimeout(undoT); undoT = 0;
  clearTimeout(undoHideT); undoHideT = 0;
  undoRunning = false;
  var btn = document.getElementById('undo-btn');
  if (btn) btn.disabled = false;
  var btnTxt = document.getElementById('undo-btn-t');
  if (btnTxt) btnTxt.textContent = String(opt.label || '撤销');
  var statusIcon = document.getElementById('undo-ic');
  if (statusIcon) {
    var warn = opt.kind === 'warn';
    statusIcon.innerHTML = warn ? I.warn : I.check;
    statusIcon.style.color = warn ? 'var(--orange)' : '';
    statusIcon.style.background = warn ? 'var(--badge-warn-bg)' : '';
  }
  msgEl.textContent = String(msg == null ? '' : msg);
  undoCur = { fn: undoFn, opt: opt };
  pill.hidden = false;
  pill.classList.remove('show');
  void pill.offsetWidth;
  pill.classList.add('show');
  var dur = clamp(Math.round(num(opt.duration || opt.timeout, 5000)), 1500, 15000);
  undoT = setTimeout(function () { dismissUndo(false); }, dur);
}

/* ═════════════════════ 状态 ═════════════════════ */
var DEFAULT_TEMPLATES = [
  { name: '视频会议', down: 5, up: 2, delay: 0, jitter: 0, loss: 0 },
  { name: '轻度浏览', down: 2, up: 1, delay: 0, jitter: 0, loss: 0 },
  { name: '游戏限流', down: 10, up: 10, delay: 20, jitter: 5, loss: 0 },
  { name: '弱网测试', down: 1, up: 0.5, delay: 200, jitter: 50, loss: 3 },
  { name: '解除全部', down: 0, up: 0, delay: 0, jitter: 0, loss: 0 }
];
var S = {
  page: 'devices', connected: false, booted: false, bootErr: '',
  live: null, lastOk: 0, sig: '', hotspot: { active: null, iface: '', ip: '', ifindex: 0 },
  devices: [], devLoaded: false, devicesStale: false, rulesStale: false, fullDevicesAt: 0, devRetryAt: 0,
  cfg: {}, caps: {}, capsLoaded: false,
  offload: { active: false, detail: '' }, alerts: { unread: 0, list: [] },
  appLimits: [], templates: [], onlineMin: {}, spark: [], sparkTx: [],
  filter: LS.get('hnc_device_filter', 'recent'), q: '', batch: false, picked: {}, open: {}, sel: null, busy: {},
  refreshMode: LS.get('hnc.refresh-mode', 'balanced'),
  statsRange: 'today', aseg: 'stats', appsSub: 'active', devTab: {}, puEditSlot: 0, signal: null,
  theme: LS.get('hnc6.theme', 'auto'), motion: LS.get('hnc6.motion', '1') !== '0', glassTint: clamp(Math.round(num(LS.get('hnc6.glass_tint', '50'), 50)), 0, 100), style: (function(){ var sv = LS.get('hnc6.style', 'default'); if (sv === 'apple') sv = 'cyber'; return ['cyber', 'liquid', 'alpha2'].indexOf(sv) >= 0 ? sv : 'default'; })(),
  lgVariant: normLgVariant((typeof window !== 'undefined' && window.__HNC_PREVIEW_VARIANT__) || LS.get('hnc6.lg_variant', 'pure')),
  dpi: null, probe: null, dpiHist: {}, dpiDays: 1, dpiFilter: 'all', dpiSpark: { packets: [], dns_events: [], tls_events: [], kernel_drops: [] },
  self: null, selfCfg: {}, logFile: 'combined',
  vectorSyncState: 'unknown', coreHealthy: null, coreUptimeSec: 0, bulkheads: null, coreSnap: null, coreSyncErr: '', v6: null
};
if (['recent', 'online_only', 'all', 'offline_rules'].indexOf(S.filter) < 0) S.filter = 'recent';
/* 折叠状态记在本机(设置分组、「高级」「诊断」、设备卡里的「更多控制」和各小节); 设备卡本身展开与否、自检分组不记 */
var FOLD_LS = 'hnc6.folds';
function foldRemembered(k) { return !!k && !isMac(k) && !/^sc-/.test(k); }
(function () { try { var o = JSON.parse(LS.get(FOLD_LS, '{}')) || {}; Object.keys(o).forEach(function (k) { if (o[k] && foldRemembered(k)) S.open[k] = true; }); } catch (_) {} })();
function saveFolds(k) {
  if (!foldRemembered(k)) return;
  try {
    var o = JSON.parse(LS.get(FOLD_LS, '{}')) || {};
    if (S.open[k]) o[k] = 1; else delete o[k];
    var ks = Object.keys(o); if (ks.length > 300) ks.slice(0, ks.length - 300).forEach(function (x) { delete o[x]; });
    LS.set(FOLD_LS, JSON.stringify(o));
  } catch (_) {}
}
if (['realtime', 'balanced', 'powersave'].indexOf(S.refreshMode) < 0) S.refreshMode = 'balanced';

/* ═════════════════════ 能力 ═════════════════════ */
function hotspotStatusUnknown() {
  return S.hotspot.active !== true && (S.hotspot.active !== false || !!(S.live && S.live.hotspot_state_available === false));
}
// 未确认时仍可向服务端提交，让当前接口的实际回执裁决。展示支持情况必须看明确的布尔值。
function cap(k) {
  var c = S.caps, hs = S.hotspot || {};
  if (!c || (c.probe_complete === false && k !== 'probe_complete')) return undefined;
  if (c.schema === 2) {
    if (hs.active === false || !hs.iface || c.probe_iface !== hs.iface || c.qdisc_probe === 'pending' || c.qdisc_probe === 'failed') return undefined;
    if (hs.ifindex > 0 && c.probe_ifindex !== hs.ifindex) return undefined;
    if (c.generated_at != null && (!Number.isInteger(c.generated_at) ||
        c.generated_at > Date.now() / 1000 + 5 || Date.now() / 1000 - c.generated_at >= 21600)) return undefined;
  }
  return c[k];
}
function htbOk() { return cap('tc_htb') !== false; }
function netemOk() { return htbOk() && cap('tc_netem') !== false; }
function upOk() { return htbOk() && (cap('uplink_supported') !== false || cap('uplink_police_supported') === true); }
function qosFallback() { return cap('qos_fallback_required') === true || /root_htb|htb_root/.test(String(cap('downlink_mode') || '')) || S.cfg.qos_fallback === true; }
var QD_T = { cake: 'CAKE', fq_codel: 'fq_codel', fq: 'fq', sfq: 'sfq', pfifo: 'pfifo' };
// 队列探测中断会保留上次文件。即使基础能力有效，也要核对本轮探测结果。
function currentQdiscCaps() {
  var c = S.caps || {}, q = S.qcaps;
  if (!q || !Array.isArray(q.available) || q.available.some(function (k) { return !Object.prototype.hasOwnProperty.call(QD_T, k); }) ||
      (q.available.length ? q.available.indexOf(q.chosen) < 0 : q.chosen !== '')) return null;
  if ((c.probe_id || '') !== (q.probe_id || '')) return null;
  if (c.schema === 2 && (cap('qdisc_probe') !== 'done' || q.chosen !== c.qdisc_lowlat_chosen)) return null;
  return q;
}
function qdChosen() { var q = currentQdiscCaps(); return q ? q.chosen : ''; }
var IFM_T = { override: '手动指定', tethering: '系统共享服务', tetherctrl: 'tetherctrl 转发表', wifi_softap: 'WiFi 热点服务', scan: '接口扫描（兜底）', none: '未识别' };
function offloadGuardTakenOver(og) {
  var o = S.offload || {}, g = og || o.guard || (!o.unavailable && S.cfg && S.cfg.offload_guard);
  if (!g || g.stale === true || g.generation_current === false || (g.iface && S.hotspot.iface && g.iface !== S.hotspot.iface) ||
      g.mode === 'off' || g.hwnat === 'detected_no_knob' || g.hwnat === 'failed' ||
      g.clsact === 'degraded' || g.clsact === 'failed') return false;
  // 挂载 clsact、写入系统偏好、清零映射都不能单独证明已切换转发路径。
  return (g.fallback_active === true && g.hwnat !== 'already_disabled') || g.slowpath === 'ok' || g.slowpath_active === true ||
    g.hwnat === 'disabled' || g.hwnat === 'suppressed';
}
function applyOffloadStatus(o) {
  var guard = o && (o.offload_guard || o.guard) || {};
  var iface = S.hotspot && S.hotspot.iface;
  if (!o || typeof o !== 'object' || guard.stale === true || guard.generation_current === false ||
      (iface && guard.iface && guard.iface !== iface) ||
      (S.hotspot && S.hotspot.ifindex > 0 && guard.ifindex > 0 && guard.ifindex !== S.hotspot.ifindex) ||
      (S.hotspot && S.hotspot.active === true && (o.detail || guard.offload_state) === 'NOHOTSPOT')) {
    S.offload = { active: false, detail: 'UNKNOWN', hint: '状态读取失败，等待重新检测', guard: null, unavailable: true };
    return;
  }
  if (typeof o.sample_available === 'boolean') guard = Object.assign({}, guard, { sample_available: o.sample_available, sample_reason: o.sample_reason });
  if (!guard.hwnat && o.hwnat) guard = Object.assign({}, guard, { hwnat: o.hwnat });
  var detail = o.detail || guard.offload_state || 'UNKNOWN';
  S.offload = {
    active: detail === 'ACTIVE' && o.active !== false && guard.sample_available !== false,
    detail: detail, hint: typeof o.hint === 'string' ? o.hint : '', guard: guard
  };
}
function hasActiveControlPolicy(cfg) {
  var c = cfg || S.cfg || {}, o = S.offload || {};
  var og = o.guard || (!o.unavailable && c.offload_guard);
  if (og && !og.stale && og.generation_current !== false && (!og.iface || og.iface === S.hotspot.iface) &&
      (og.policy_active === true || og.has_active_policy === true)) return true;
  if (c.global_shaper_enabled === true || (c.autorate && c.autorate.enabled === true) || c.quic_block === true || c.client_isolation_enabled === true || c.whitelist_mode === true || c.whitelist_enabled === true) return true;
  if (Array.isArray(c.blacklist) && c.blacklist.length > 0) return true;
  if ((S.appLimits || []).length > 0) return true;
  if ((S.devices || []).some(function (d) {
    return !d.sim && (d.limitOn || d.hasDelay || d.blocked || d.sqm || d.appQos || !!d.quota || !!d.sched || (d.atl && d.atl.length > 0) || (d.cblocks && d.cblocks.length > 0));
  })) return true;
  if (S.live && S.live.active_limiter_reason && S.live.active_limiter_reason !== 'none') return true;
  return false;
}
function offloadPresentation() {
  var o = S.offload || {}, c = S.cfg || {}, g = o.guard || (!o.unavailable && c.offload_guard) || {};
  if (S.hotspot.active !== true && S.live && S.live.hotspot_state_available === false) {
    return { label: '热点状态待确认', hint: '暂时无法读取热点状态，请稍后刷新', warning: false, idle: false, taken: false, key: 'unavailable' };
  }
  if (g.stale === true || g.generation_current === false || (g.iface && S.hotspot.iface && g.iface !== S.hotspot.iface)) { g = {}; o = {}; }
  var state = o.detail || g.offload_state || 'UNKNOWN';
  var idle = S.hotspot.active === false || (state === 'NOHOTSPOT' && S.hotspot.active !== true);
  var degraded = g.hwnat === 'detected_no_knob' || g.hwnat === 'failed' || g.clsact === 'degraded' || g.clsact === 'failed';
  var active = o.active === true && state === 'ACTIVE' && g.sample_available !== false;
  var taken = !idle && !degraded && c.clsact_bpf_mode !== 'off' && offloadGuardTakenOver(g);
  var unobserved = g.sample_available === false || state === 'UNKNOWN' || state === 'CAPABLE';
  var label = idle ? '热点未开启 · 待机' : degraded ? '硬件加速控制受限' :
    active ? '采样发现硬件转发' : taken ? '已报告慢路径或硬件开关介入' :
    g.hwnat === 'already_disabled' ? '硬件开关原已关闭' :
    state === 'PENDING' ? '等待检测' : state === 'IDLE' && g.sample_available !== false ? '采样未见活跃转发' :
    state === 'NOMAP' ? '未发现系统加速映射' : '硬件转发状态未确认';
  var hint = idle ? '' : o.hint || (degraded ? '缺少可用控制开关或挂载受限，请核对实际限速' :
    active ? '硬件转发可能绕过队列，请产生流量后重新核验' :
    unobserved ? '未取得有效计数样本，不能判断是否绕过队列' : '');
  var warning = !idle && (degraded || active || o.unavailable || !!o.hint || g.bypass_detected === true);
  return { label: label, hint: hint, warning: !!warning, idle: idle, taken: taken, key: [S.hotspot.iface, S.hotspotRev, state, g.hwnat, g.clsact, hint].join('|') };
}
function offloadRisk() {
  return hasActiveControlPolicy() && offloadPresentation().warning;
}

/* ═════════════════════ 数据加载 ═════════════════════ */
/* 设备类型。平板横置，电视双脚，电脑带底座，窄屏下也能区分。 */
var HNC_DEV_SVGS = {
  phone: '<rect x="5.7" y="2.2" width="12.6" height="19.6" rx="3.3"/><path d="M11 5h2m-2.7 13.9h3.4"/>',
  tablet: '<rect x="2" y="4.2" width="20" height="15.6" rx="2.8"/><path d="M9.6 16.8h4.8"/>',
  pc: '<path d="M4 16V6.5a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2V16M2 16h20l-1.1 2.3A2 2 0 0 1 19 19.5H5a2 2 0 0 1-1.9-1.2Z"/>',
  tv: '<rect x="2" y="4" width="20" height="13.5" rx="2.3"/><path d="m7.2 17.5-2.3 2.7m11.9-2.7 2.3 2.7"/>',
  console: '<path d="M7.6 5.6h8.8c2.5 0 3.9 1.6 4.4 4l1.3 6A2.9 2.9 0 0 1 17 18l-2.2-2.7H9.2L7 18a2.9 2.9 0 0 1-5.1-2.4l1.3-6c.5-2.4 1.9-4 4.4-4Z"/><path d="M5.9 10.7h3.6M7.7 8.9v3.6m7.6-.8h.1m1.8-2h.1"/>',
  iot: '<rect x="5.1" y="2.5" width="13.8" height="19" rx="4"/><circle cx="12" cy="14.5" r="3.6"/><path d="M10.8 6.7h2.4"/>',
  watch: '<rect x="5.5" y="5.5" width="13" height="13" rx="4"/><path d="M8.3 5.5 9 2h6l.7 3.5m-7.4 13L9 22h6l.7-3.5M12 8.8V12l2.1 1.5"/>',
  router: '<rect x="2.5" y="13" width="19" height="7" rx="2.2"/><path d="M5.5 13 4 4.5M18.5 13 20 4.5M8.4 7a5.5 5.5 0 0 1 7.2 0m-5.1 2.8a2.2 2.2 0 0 1 3 0M6.2 16.5h.1m2.8 0h.1m5.1 0h3.4"/>'
};
function devSvg(k, cls) {
  var body = iconLayers('device-' + k, HNC_DEV_SVGS[k] || HNC_DEV_SVGS.router);
  return '<svg class="dev-svg' + (cls ? ' ' + cls : '') + '" width="20" height="20" viewBox="0 0 24 24" fill="currentColor" fill-opacity=".1" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + body + '</svg>';
}

var HNC_BENTO_SVGS = {
  sqm: '<path d="M13.2 2.5 4.8 13.2h6.1l-.9 8.3 8.4-10.7h-6.1l.9-8.3Z" fill="currentColor" fill-opacity=".22"/><path d="M13.2 2.5 4.8 13.2h6.1l-.9 8.3 8.4-10.7h-6.1l.9-8.3Z"/>',
  appqos: '<polygon points="12 2.8 2.8 7.5 12 12.2 21.2 7.5 12 2.8" fill="currentColor" fill-opacity=".24"/><polygon points="12 2.8 2.8 7.5 12 12.2 21.2 7.5 12 2.8"/><path d="m2.8 12.2 9.2 4.7 9.2-4.7"/><path d="m2.8 16.8 9.2 4.7 9.2-4.7"/>',
  wl: '<path d="M12 21.5s7.5-3.6 7.5-9.8V5.4L12 2.6 4.5 5.4v6.3c0 6.2 7.5 9.8 7.5 9.8Z" fill="currentColor" fill-opacity=".20"/><path d="M12 21.5s7.5-3.6 7.5-9.8V5.4L12 2.6 4.5 5.4v6.3c0 6.2 7.5 9.8 7.5 9.8Z"/><path d="m8.8 12.1 2.2 2.2 4.4-4.6"/>',
  conns: '<circle cx="12" cy="12" r="9" fill="currentColor" fill-opacity=".18"/><circle cx="12" cy="12" r="9"/><path d="M12 12 18.2 5.8"/><path d="M16.2 12a4.2 4.2 0 1 1-4.2-4.2"/><circle cx="12" cy="12" r="1.6" fill="currentColor" stroke="none"/>',
  leash: '<rect x="3" y="6.5" width="7.5" height="11" rx="3.6" fill="currentColor" fill-opacity=".20"/><rect x="13.5" y="6.5" width="7.5" height="11" rx="3.6" fill="currentColor" fill-opacity=".20"/><rect x="3" y="6.5" width="7.5" height="11" rx="3.6"/><rect x="13.5" y="6.5" width="7.5" height="11" rx="3.6"/><path d="M8.2 12h7.6"/>',
  thermo: '<path d="M14 14.76V5.5a2 2 0 1 0-4 0v9.26a4 4 0 1 0 4 0Z" fill="currentColor" fill-opacity=".22"/><path d="M14 14.76V5.5a2 2 0 1 0-4 0v9.26a4 4 0 1 0 4 0Z"/><circle cx="12" cy="17.5" r="1.5" fill="currentColor" stroke="none"/><path d="M16.8 6h2.2M16.8 9.5h1.6"/>'
};
function bentoSvg(k) {
  var name = { sqm: 'bolt', appqos: 'layers', wl: 'shield' }[k] || k;
  var body = iconLayers(name, HNC_BENTO_SVGS[k] || HNC_BENTO_SVGS.conns);
  return '<svg class="cc-svg" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + body + '</svg>';
}

var HNC_STUDIO_SVGS = {
  prism: '<polygon points="11.2 3.2 3.6 18.8 18.8 18.8" fill="var(--orb-c1,var(--blue))" fill-opacity=".16"/><polygon points="11.2 3.2 11.2 18.8 18.8 18.8" fill="var(--orb-c2,var(--purple))" fill-opacity=".20"/><path d="M1.8 12.2h4.7" stroke="var(--orb-c1,var(--blue))" stroke-width="1.85"/><path d="M15.1 9.8 20.8 6.8" stroke="var(--orb-c1,var(--blue))" stroke-width="1.65"/><path d="M16.3 12.6h4.9" stroke="var(--orb-c2,var(--purple))" stroke-width="1.65"/><path d="M17.3 15.4 21 17.4" stroke="var(--orb-c3,var(--green))" stroke-width="1.65"/><circle cx="21.3" cy="6.5" r="1.2" fill="var(--orb-c1,var(--blue))" stroke="none"/><circle cx="21.7" cy="12.6" r="1.2" fill="var(--orb-c2,var(--purple))" stroke="none"/><circle cx="21.4" cy="17.6" r="1.2" fill="var(--orb-c3,var(--green))" stroke="none"/><polygon points="11.2 3.2 3.6 18.8 18.8 18.8" stroke="var(--orb-c1,var(--blue))" stroke-width="1.75"/><path d="m6.5 12.2 8.6-2.4M6.5 12.2l9.8.4" stroke="var(--orb-c2,var(--purple))" stroke-width="1.3" stroke-opacity=".8"/>',
  discover: '<circle cx="12" cy="12" r="8.8" fill="var(--orb-c1,var(--blue))" fill-opacity=".13"/><polygon points="12 4.6 5.6 16.8 18.4 16.8" fill="var(--orb-c2,var(--purple))" fill-opacity=".18"/><polygon points="12 4.6 5.6 16.8 18.4 16.8" stroke="var(--orb-c1,var(--blue))" stroke-width="1.75"/><path d="M12 4.6v7.6m0 0-6.4 4.6m6.4-4.6 6.4 4.6" stroke="var(--orb-c2,var(--purple))" stroke-width="1.35" stroke-opacity=".82"/><circle cx="12" cy="12.2" r="1.6" fill="var(--orb-c1,var(--blue))" stroke="none"/><path d="m18.6 4.2.7 1.6 1.6.7-1.6.7-.7 1.6-.7-1.6-1.6-.7 1.6-.7.7-1.6Z" fill="var(--orb-c3,var(--green))" stroke="none"/>'
};
function studioSvg(k) {
  var body = HNC_STUDIO_SVGS[k] || HNC_STUDIO_SVGS.prism;
  return '<svg class="studio-svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + body + '</svg>';
}

var HNC_UI_SVGS = {
  mic: '<rect x="9" y="2.5" width="6" height="11" rx="3" fill="currentColor" fill-opacity=".18"/><rect x="9" y="2.5" width="6" height="11" rx="3"/><path d="M5.5 10.5a6.5 6.5 0 0 0 13 0M12 17v4m-3 0h6"/>',
  music: '<circle cx="8" cy="18" r="3" fill="currentColor" fill-opacity=".20"/><circle cx="18" cy="16" r="3" fill="currentColor" fill-opacity=".20"/><path d="M11 18V6l10-2v12"/><circle cx="8" cy="18" r="3"/><circle cx="18" cy="16" r="3"/>',
  phone: '<path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.8 19.8 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6A19.8 19.8 0 0 1 2.12 4.18 2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.12.96.36 1.9.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.91.34 1.85.58 2.81.7A2 2 0 0 1 22 16.92Z" fill="currentColor" fill-opacity=".18"/>',
  ban: '<circle cx="12" cy="12" r="9" fill="currentColor" fill-opacity=".14"/><circle cx="12" cy="12" r="9"/><path d="m5.7 5.7 12.6 12.6"/>',
  warn: '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z" fill="currentColor" fill-opacity=".16"/><path d="M12 9v4m0 4h.01"/>',
  check: '<circle cx="12" cy="12" r="9" fill="currentColor" fill-opacity=".16"/><path d="m8.4 12.4 2.3 2.3 4.9-5.1"/>',
  cross: '<circle cx="12" cy="12" r="9" fill="currentColor" fill-opacity=".15"/><path d="m9.3 9.3 5.4 5.4m0-5.4-5.4 5.4"/>',
  info: '<circle cx="12" cy="12" r="9" fill="currentColor" fill-opacity=".14"/><path d="M12 11v5m0-8h.01"/>',
  sparkles: '<path d="m12 3 1.9 4.6L18.5 9.5l-4.6 1.9L12 16l-1.9-4.6L5.5 9.5l4.6-1.9L12 3Z" fill="currentColor" fill-opacity=".20"/><path d="m19 15 .85 2 2 .85-2 .85-.85 2-.85-2-2-.85 2-.85.85-2ZM5.2 16.2l.65 1.5 1.5.65-1.5.65-.65 1.5-.65-1.5-1.5-.65 1.5-.65.65-1.5Z"/>',
  bolt: '<polygon points="13 2.5 3.8 13.5 11.8 13.5 10.8 21.5 20.2 10.5 12.2 10.5 13 2.5" fill="currentColor" fill-opacity=".20"/>',
  trend: '<path d="m3 17 6-6 4 4 8-8"/><path d="M15 7h6v6"/>',
  chart: '<rect x="3.5" y="12" width="4" height="8" rx="1" fill="currentColor" fill-opacity=".20"/><rect x="10" y="7.5" width="4" height="12.5" rx="1" fill="currentColor" fill-opacity=".20"/><rect x="16.5" y="4" width="4" height="16" rx="1" fill="currentColor" fill-opacity=".20"/><path d="M2.5 20h19"/>',
  traffic: '<path d="M4.2 18a9 9 0 1 1 15.6 0Z" fill="currentColor" fill-opacity=".15"/><path d="M4.2 18a9 9 0 1 1 15.6 0"/><path d="m12 13 3.8-3.8"/><circle cx="12" cy="13" r="1.4" fill="currentColor" stroke="none"/>',
  hourglass: '<path d="M6.5 3h11M6.5 21h11"/><path d="M7.5 3v3.8a4.5 4.5 0 0 0 2.1 3.8L12 12l-2.4 1.4a4.5 4.5 0 0 0-2.1 3.8V21h9v-3.8a4.5 4.5 0 0 0-2.1-3.8L12 12l2.4-1.4a4.5 4.5 0 0 0 2.1-3.8V3h-9Z" fill="currentColor" fill-opacity=".16"/>',
  merge: '<circle cx="6" cy="6" r="2.5" fill="currentColor" fill-opacity=".18"/><circle cx="6" cy="18" r="2.5" fill="currentColor" fill-opacity=".18"/><circle cx="18" cy="12" r="2.5" fill="currentColor" fill-opacity=".24"/><path d="M8.5 6.8c3.8.6 4.8 4.1 7 5.2m-7 5.2c3.8-.6 4.8-4.1 7-5.2"/>',
  isolate: '<circle cx="7" cy="12" r="2.6" fill="currentColor" fill-opacity=".18"/><circle cx="17" cy="12" r="2.6" fill="currentColor" fill-opacity=".18"/><circle cx="7" cy="12" r="2.6"/><circle cx="17" cy="12" r="2.6"/><path d="M12 4.5v15"/>'
};
function uiSvg(name, cls) {
  var symbol = { traffic: 'gauge', check: 'checked' }[name] || name;
  var body = iconLayers(symbol, HNC_UI_SVGS[name] || HNC_UI_SVGS.sparkles);
  return '<svg class="ui-ic' + (cls ? ' ' + cls : '') + '" data-ic="' + name + '" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + body + '</svg>';
}

var TYPE_T = { phone: '手机', tablet: '平板', pc: '电脑', tv: '电视 / 投屏', iot: '智能设备', console: '游戏机', watch: '手表' };
var TYPE_I = {
  phone: devSvg('phone'),
  tablet: devSvg('tablet'),
  pc: devSvg('pc'),
  tv: devSvg('tv'),
  iot: devSvg('iot'),
  console: devSvg('console'),
  watch: devSvg('watch')
};
/* dpid 被动识别(DHCP / mDNS / 域名指纹) → 「小米 · Android 14 · 手机」 */
function identText(id, max) {
  if (!id) return '';
  var a = [], os = id.os ? id.os + (id.os_ver ? ' ' + id.os_ver : '') : '';
  if (id.brand) a.push(id.brand);
  if (id.model && String(id.model).toLowerCase() !== String(id.brand || '').toLowerCase()) a.push(id.model);
  if (os && (!id.brand || String(os).indexOf(id.brand) < 0)) a.push(os);
  if (TYPE_T[id.type] && a.length < 3) a.push(TYPE_T[id.type]);
  return (max ? a.slice(0, max) : a).join(' · ');
}
function devIcon(d) {
  if (d.ident && TYPE_I[d.ident.type] && num(d.ident.confidence) >= 40) return TYPE_I[d.ident.type];
  var s = (d.name + ' ' + (d.vendor || '') + ' ' + (d.idText || '')).toLowerCase();
  if (/watch|band|手环|手表/.test(s)) return devSvg('watch');
  if (/ipad|tablet|pad|平板|tab/.test(s)) return devSvg('tablet');
  if (/tv|电视|box|盒子|projector|投影/.test(s)) return devSvg('tv');
  if (/switch|nintendo|playstation|ps[45]|xbox|steam/.test(s)) return devSvg('console');
  if (/mac|book|laptop|thinkpad|surface|desktop|pc|windows|dell|lenovo|asus|acer|hp-|legion/.test(s)) return devSvg('pc');
  if (/phone|iphone|android|xiaomi|redmi|oppo|vivo|huawei|honor|realme|oneplus|samsung|meizu|nubia|iqoo|pixel|mi-|手机/.test(s)) return devSvg('phone');
  if (/miiot|aqara|yeelight|mijia|espressif|tuya|iot|smart|音箱|插座|灯|空调|扫地/.test(s)) return devSvg('iot');
  return devSvg('router');
}
/* v5.30 T1b: 垃圾主机名("null" 等)当作没有名字(后端已挡, 这里防御旧后端)。
 * 与 hotspotd / Go(hnc.io/dpid/hostname)同一张表(test/unit/test_v530_junk_table_sync.sh 核对)。 */
function isJunkName(s) {
  s = String(s == null ? '' : s).trim();
  if (!s || /^[0-9]+$/.test(s)) return true;
  return ['null', '(null)', 'nil', 'none', '(none)', 'undefined', 'unknown', 'localhost', 'localhost.localdomain', '*', '-'].indexOf(s.toLowerCase()) >= 0;
}
/* v5.30 T4: 按应用分优先级(rules.json devices[mac].app_qos; 旧后端没有这个字段 → 关) */
function appQosOf(d) {
  var flag = d.app_qos;
  return flag === true || flag === 1 || (typeof flag === 'string' && /^(true|1|on|yes)$/i.test(flag.trim()));
}
/* 设备显示名: 主机名 > name > 厂商 > MAC; 手动命名原样用, 其余跳过垃圾名 */
function devName(d, mac) {
  var hn = d.hostname_src === 'manual' ? d.hostname : (isJunkName(d.hostname) ? '' : d.hostname);
  return String(hn || (isJunkName(d.name) ? '' : d.name) || d.vendor || mac || '');
}
// 简版快照只有在线和速率。旧的实时推断不能跟着设备地址或热点一起变化。
function clearDeviceActivity(d) {
  d.live = [];
  d.call = d.fg = d.ttype = d.vpn = null;
}
// 同一个地址在重新接入后仍可复用。撤掉请求槽，避免旧响应写回新网络。
function resetConnectionReads(mac, switched) {
  // 名册或单机变化只影响连接读取。热点切换还须隔离旧接口上的在途响应。
  if (switched) {
    S.hotspotRev = (S.hotspotRev || 0) + 1;
    S.caps = {}; S.qcaps = null; S.capsLoaded = false; S.capsReason = ''; S.capsCheckAt = 0; S.capsRetry = false;
    S.offload = { active: false, detail: 'PENDING', guard: {} };
    S.clsact = S.guardModeNotice = null;
    if (typeof v6ResetHotspotReadings === 'function') v6ResetHotspotReadings();
    if (typeof syncHotspotEvidence === 'function') syncHotspotEvidence(true);
    if (typeof closeScalpelDrawer === 'function' && V6.scalpel.open && V6.scalpel.scopeDomain !== 'host') closeScalpelDrawer();
  }
  // 详情页清理按钮绑定打开时的地址。换网或设备失联时连同轮询一起收回。
  if (S.connMac && (!mac || S.connMac === mac)) closeSheet();
  S.connRev = (S.connRev || 0) + 1;
  S.connCountsUnavailable = true;
  if (S.connCountsSampleAt) S.connCountsDirty = true;
  if (!mac) S.connCountsSampleAt = 0;
  S.connCountsTotal = null;
  if (mac) {
    if (S.conn) delete S.conn[mac];
    if (S.connCounts) delete S.connCounts[mac];
    if (typeof connReads !== 'undefined') delete connReads[mac];
  } else {
    S.conn = {};
    S.connCounts = {};
    if (typeof connReads !== 'undefined') connReads = Object.create(null);
  }
}
// 热点可能在两帧之间重开并复用名称和网关地址。汇总和完整列表共用最后一次确认的接口索引。
function hotspotChanged(active, iface, ip, ifindex, checkOnly) {
  var hs = S.hotspot;
  var index = hs.active === true && Number.isSafeInteger(ifindex) && ifindex > 0 ? ifindex : 0;
  var prior = hs.ifindex || (S.caps && S.caps.probe_iface === iface && S.caps.probe_ifindex);
  var changed = (typeof active === 'boolean' && active !== hs.active) ||
    (iface && hs.iface && iface !== hs.iface) || (ip && hs.ip && ip !== hs.ip) ||
    (index > 0 && prior > 0 && index !== prior);
  // 旧版后端可能只有一个接口带索引，缺字段本身不表示切网。
  if (!checkOnly && (index || changed || hs.active === false)) hs.ifindex = index;
  return changed;
}
function mapDevice(d) {
  var mac = String(d.mac || '').toLowerCase();
  var active = S.hotspot.active !== false;
  var name = devName(d, mac);
  var autoFrom = isMac(d.auto_inherited_from) ? String(d.auto_inherited_from).toLowerCase() : '';
  var mfList = Array.isArray(d.merged_from)
    ? d.merged_from.map(function (x) { return isMac(x) ? String(x).toLowerCase() : (x && isMac(x.old_mac) ? String(x.old_mac).toLowerCase() : ''); }).filter(Boolean)
    : (isMac(d.merged_from) ? [String(d.merged_from).toLowerCase()] : []);
  var mfPrimary = mfList[0] || autoFrom;
  var mfName = d.merged_from_name || (Array.isArray(d.merged_from) && d.merged_from[0] && d.merged_from[0].old_name) || d.auto_inherited_name || '';
  var limitEnabled = d.limit_enabled !== false && d.limit_enabled !== 'false';
  var delayEnabled = d.delay_enabled !== false && d.delay_enabled !== 'false';
  var o = {
    mac: mac, ip: d.ip || '', name: name, manual: d.hostname_src === 'manual', vendor: d.vendor || '',
    lastSeen: (typeof d.last_seen === 'number' || typeof d.last_seen === 'string') &&
      /^[1-9]\d{9}$/.test(String(d.last_seen)) ? Number(d.last_seen) : 0,
    lastSeenSource: d.last_seen_source === 'rule' ? 'rule' : 'observed',
    cleanupHasEntry: d.cleanup_has_entry === true,
    blocked: d.status === 'blocked', online: (active || d.sim === true) && d.online === true,
    down: limitEnabled ? num(d.down_mbps) : 0, up: limitEnabled ? num(d.up_mbps) : 0,
    targetUp: limitEnabled ? num(d.limit_target_up_mbps) : 0,
    limitOn: limitEnabled && (num(d.down_mbps) > 0 || num(d.up_mbps) > 0 || num(d.limit_target_up_mbps) > 0),
    delay: delayEnabled ? num(d.delay_ms) : 0, jitter: delayEnabled ? num(d.jitter_ms) : 0,
    loss: delayEnabled ? num(d.loss_pct) : 0,
    limitPending: d.limit_pending_sync === true || d.limit_pending_sync === 'true',
    delayPending: d.delay_pending_sync === true || d.delay_pending_sync === 'true',
    appControlsUnknown: d.app_controls_available === false, appControlsPending: d.app_controls_sync_pending === true,
    sqm: d.sqm_enabled === true || d.sqm_enabled === 'true', wl: d.whitelist === true || d.whitelist === 'true', appQos: appQosOf(d),
    rx: 0, tx: 0, apps: Array.isArray(d.dpi_apps) ? d.dpi_apps : [], live: Array.isArray(d.live_apps) ? d.live_apps : [], call: d.live_call && d.live_call.label ? d.live_call : null,
    limitMode: d.limit_apply_mode || '', delayMode: d.delay_apply_mode || '', applyError: d.apply_error || '',
    mark: d.mark_id, iface: d.iface || '',
    ident: d.ident && typeof d.ident === 'object' ? d.ident : null, hnSrc: d.hostname_src || '',
    // 模拟设备 / 配额 / 分时段 / 实际生效 / 应用时长 / 类别封锁(旧后端没有这些字段时全部为空)
    sim: d.sim === true, quota: d.quota && typeof d.quota === 'object' ? d.quota : null,
    quotaRevision: typeof d.quota_revision === 'string' ? d.quota_revision : '',
    scheduleRevision: typeof d.schedule_revision === 'string' ? d.schedule_revision : '',
    sched: d.schedule && typeof d.schedule === 'object' && Array.isArray(d.schedule.windows) ? d.schedule : null,
    eff: d.effective && typeof d.effective === 'object' ? d.effective : null,
    atl: Array.isArray(d.app_time_limits) ? d.app_time_limits : [], cblocks: Array.isArray(d.category_blocks) ? d.category_blocks : [],
    // 随机 MAC / 疑似同一设备建议 / 已被合并 / VPN·代理检测(旧后端没有这些字段 → 随机 MAC 按首字节本地管理位推断)
    rmac: typeof d.randomized_mac === 'boolean' ? d.randomized_mac : d.sim !== true && isRandomMac(mac),
    merge: d.merge_suggestion && typeof d.merge_suggestion === 'object' && isMac(d.merge_suggestion.old_mac) ? d.merge_suggestion : null,
    mergedInto: isMac(d.merged_into) ? String(d.merged_into).toLowerCase() : '',
    mergedFrom: mfPrimary,
    mergedFromList: mfList.length ? mfList : (mfPrimary ? [mfPrimary] : []),
    mergedFromName: String(mfName || ''),
    autoInhFrom: autoFrom,
    autoInhName: d.auto_inherited_name || '',
    autoInhScore: num(d.auto_inherited_score),
    rmacGuarded: false,
    rmacGuardMode: d.rmac_guard_mode || '',
    vpn: d.vpn && (d.vpn.level === 'likely' || d.vpn.level === 'certain') ? d.vpn : null,
    // DPI v2: 前台应用推断 / 此刻的流量形态(旧后端没有 → null)
    fg: d.fg && typeof d.fg === 'object' && d.fg.state ? d.fg : null,
    ttype: d.traffic_type && typeof d.traffic_type === 'object' && d.traffic_type.type ? d.traffic_type : null
  };
  o.idText = identText(o.ident); o.idShort = identText(o.ident, 2);
  o.counterGap = o.online && d.counter_gap === 'ipv6_without_ipv4';
  if (o.online) {
    o.rx = o.counterGap ? null : num(d.rx_bps, null, 0);
    o.tx = o.counterGap ? null : num(d.tx_bps, null, 0);
  }
  else clearDeviceActivity(o);
  o.hasDelay = o.delay > 0 || o.jitter > 0 || o.loss > 0;
  o.hasRule = o.limitOn || o.limitPending || o.hasDelay || o.delayPending || o.blocked || o.sqm || o.wl ||
    !!o.quota || !!o.sched || o.appQos || o.atl.length > 0 || o.cblocks.length > 0;
  o.icon = devIcon(o);
  return o;
}
function devBy(mac) { mac = String(mac || '').toLowerCase(); for (var i = 0; i < S.devices.length; i++) if (S.devices[i].mac === mac) return S.devices[i]; return null; }
// 与黑匣子的 15 秒上限一致。旧后端只有控制器更新时间，不能当作本轮探测成功。
function freshNetworkSample(sampledAt) {
  var age = Math.floor(Date.now() / 1000) - sampledAt;
  return Number.isFinite(sampledAt) && sampledAt > 0 && age >= 0 && age <= 15;
}
// 旧版 live 和 CoreHub 摘要可能只看见一侧。未声明可读时，仅非零值有观测依据。
function liveFlowCount(domain) {
  var live = S.live || {}, value = live[domain + '_flows'], readable = live[domain + '_readable'];
  var at = live.sampled_at == null ? Math.floor(S.lastOk / 1000) : live.sampled_at;
  if (S.ratesStale || live.count_partial || readable === false || !freshNetworkSample(at)) return '—';
  if (typeof value === 'string' && /^\d+$/.test(value)) value = Number(value);
  return Number.isSafeInteger(value) && (value > 0 || (value === 0 && readable === true)) ? value : '—';
}
function autorateRttReading(ar) {
  ar = ar || {};
  var raw = Number.isFinite(ar.rtt_ms) && ar.rtt_ms > 0 ? ar.rtt_ms : 0;
  var live = ar.enabled === true && (ar.state === 'active' || ar.state === 'backoff') &&
    ar.rtt_sample_ok === true && freshNetworkSample(ar.rtt_sampled_at) && raw > 0;
  return {
    current: live ? raw : 0,
    base: live && Number.isFinite(ar.base_rtt_ms) && ar.base_rtt_ms > 0 ? ar.base_rtt_ms : 0,
    delta: live && Number.isFinite(ar.delta_rtt_ms) && ar.delta_rtt_ms >= 0 ? ar.delta_rtt_ms : null,
    last: live || ar.enabled !== true ? 0 : (Number.isFinite(ar.last_rtt_ms) && ar.last_rtt_ms > 0 ? ar.last_rtt_ms : raw)
  };
}
function backgroundReadsAllowed() {
  return S.booted && S.connected && !document.hidden && !(typeof hncControlBlocked === 'function' && hncControlBlocked());
}
// 同一写入代次内，手动刷新和轮询也会交错。分开记录汇总与设备的接收次序。
var statusReadSeq = 0, deviceRead;
function statusReader(guardGen, options) {
  var writes = options && options.writes || api;
  var id = ++statusReadSeq, gen = guardGen == null ? writes.writeGen : guardGen, session = S.dpiSession || 0;
  var hotspotRev = S.hotspotRev;
  return function (area, checkOnly) {
    if (session !== (S.dpiSession || 0)) return false;
    if (typeof hncControlBlocked === 'function' && hncControlBlocked()) return false;
    // 只有发现切网的同一帧实时响应可以携带新热点的能力与转发证据。
    if (hotspotRev !== S.hotspotRev && S.liveReadSeq !== id &&
        (area === 'liveReadSeq' || area === 'vectorReadSeq' || area === 'devicesReadSeq' || area === 'capsReadSeq' || area === 'offloadReadSeq')) return false;
    // 身份、能力等独立信息可在操作期间到达，仍必须属于当前连接和最新一轮读取。
    if (!(options && options.duringWrite) && (gen !== writes.writeGen || writes.writeInFlight > 0)) return false;
    if (id < (S[area] || 0)) return false;
    if (!checkOnly) S[area] = id;
    return true;
  };
}
function deviceSnapshotError(r, brief) {
  // 设备和规则来自同一份完整列表。部分缺失时保留最后可用的一整份，避免把空规则写回表单。
  S.devicesStale = !r || r.devices_available === false;
  S.rulesStale = !r || r.rules_available === false;
  if (!S.devicesStale && !S.rulesStale) S.devicesStale = true;
  (S.devices || []).forEach(clearDeviceActivity);
  if (typeof paintUpdateNotice === 'function') paintUpdateNotice();
  resetConnectionReads();
  if (!brief || !S.devRetryAt) S.devRetryAt = Date.now() + 4000;
  if (typeof paintFresh === 'function') paintFresh();
  return S.devices;
}
function applyLive(l, snapshot) {
  if (!l || typeof l !== 'object' || Array.isArray(l) ||
      (typeof l.hotspot_active !== 'boolean' && !Number.isFinite(l.rx_bps))) {
    throw new Error('后端未返回有效的实时状态');
  }
  var bv = cleanVer(l.backend_version, '');
  if (bv) l.backend_version = bv; else delete l.backend_version;
  var bvc = cleanVer(l.backend_version_code, '');
  if (bvc) l.backend_version_code = bvc; else delete l.backend_version_code;
  var availabilityChanged = S.live && S.hotspot.active !== true &&
    (S.live.hotspot_state_available === false) !== (l.hotspot_state_available === false);
  S.live = l; S.ratesStale = false; S.lastOk = Date.now(); S.connected = true;
  var oldIface = S.hotspot.iface, oldActive = S.hotspot.active, oldIP = S.hotspot.ip;
  var act = l.hotspot_active; S.hotspot.active = typeof act === 'boolean' ? act : S.hotspot.active;
  S.hotspot.iface = l.hotspot_iface || l.iface || (S.hotspot.active === false ? '' : S.hotspot.iface);
  S.hotspot.ip = S.hotspot.active === false ? '' : (l.hotspot_ip || (oldIface !== S.hotspot.iface ? '' : oldIP));
  var changed = hotspotChanged(oldActive, oldIface, oldIP, l.hotspot_ifindex);
  if (changed) {
    S.spark.length = S.sparkTx.length = 0;
    deviceRead = null;
    S.devicesStale = true;
    if (typeof paintUpdateNotice === 'function') paintUpdateNotice();
    resetConnectionReads(null, true);
    (S.devices || []).forEach(function (d) { if (!d.sim) clearDeviceActivity(d); });
    S.devRefreshPending = (S.devRefreshPending || 0) + 1;
  } else if ((availabilityChanged || (oldActive && !oldIface && S.hotspot.iface) ||
      (S.capsCheckAt && Date.now() >= S.capsCheckAt)) && typeof syncHotspotEvidence === 'function') {
    syncHotspotEvidence(false);
  }
  // 实时汇总可能来自写入前的缓存。它只能更新观测，不能改写已读回的开关或带宽边界。
  var cfg = S.cfg && S.cfg.autorate, ar = l.autorate;
  var matches = ar && typeof ar === 'object' && !Array.isArray(ar) && ar.enabled === true &&
    (!cfg || (cfg.enabled === true &&
      (!(cfg.updated_at > 0) || (Number.isFinite(ar.updated_at) && ar.updated_at >= cfg.updated_at)) &&
      ['down_min_mbps', 'down_max_mbps', 'up_min_mbps', 'up_max_mbps', 'rtt_delta_ms'].every(function (k) {
        return cfg[k] == null || ar[k] === cfg[k];
      })));
  // 未返回匹配的观测时撤下旧目标。相同热点、同一策略的聚合缓存也可能落后于单独的实时读。
  if (!matches) {
    S.autorate = cfg && cfg.enabled === true ? { enabled: true } : null;
  } else if (changed || !S.autorate || !(S.autorate.updated_at > 0) || ar.updated_at >= S.autorate.updated_at) {
    S.autorate = ar;
  }
  if (typeof paintAutorateObservation === 'function') paintAutorateObservation();
  if (S.shaper && typeof paintShaperObservation === 'function') paintShaperObservation();
  // 汇总是缓存快照，可能早于信号面板的独立采样。
  if (l && l.signal && typeof l.signal.available === 'boolean' &&
      num(l.signal.updated_at) >= num(S.signal && S.signal.updated_at)) {
    S.signal = l.signal;
    if (typeof ingestSignalSample === 'function') { try { ingestSignalSample(l.signal); } catch (_) {} }
    if (typeof paintSignalPill === 'function') paintSignalPill();
  }
  // 快轮询可能多次命中同一聚合帧。仅曲线去重，旧实时接口每次仍是独立采样。
  var frame = snapshot && Number.isSafeInteger(snapshot.seq) && snapshot.seq > 0 ?
    [S.dpiSession || 0, S.hotspotRev || 0, snapshot.core_instance || '', snapshot.seq, snapshot.generated_mono_ns || snapshot.generated_at || ''].join('/') : '';
  if (l.devices_available === false || !Number.isFinite(l.rx_bps) || l.rx_bps < 0) {
    S.spark.length = S.sparkTx.length = 0;
  } else if (!frame || frame !== S.sparkFrame || !S.spark.length) {
    if (frame) S.sparkFrame = frame;
    S.spark.push(l.rx_bps); if (S.spark.length > 30) S.spark.shift();
    if (Number.isFinite(l.tx_bps) && l.tx_bps >= 0) {
      S.sparkTx.push(l.tx_bps); if (S.sparkTx.length > 30) S.sparkTx.shift();
    } else S.sparkTx.length = 0;
  }
  if (typeof renderOffloadBanner === 'function') renderOffloadBanner();
  if (!snapshot) {
    if (S.coreSnap) S.coreSnap.liveSuperseded = true;
    if (S.page === 'vector' && typeof v6RefreshHeroDom === 'function') v6RefreshHeroDom();
    if (S.page === 'devices' && typeof v6RefreshDevicesBannerDom === 'function') v6RefreshDevicesBannerDom();
  }
}
function loadLive(guardGen, requireFresh) {
  var accept = statusReader(guardGen);
  return api.get('/api/live', null, { timeout: 7000 }).then(function (l) {
    if (!accept('liveReadSeq')) return requireFresh ? null : S.live || l;
    applyLive(l);
    if ((l.devices_available === false || l.rules_available === false) && accept('devicesReadSeq')) deviceSnapshotError(l, true);
    return l;
  });
}
// 隐藏标记只在当前文档内有效。重连、新规则或离开完整快照后不再沿用。
function activeOfflineMarks(marks) {
  var keep = Object.create(null);
  S.devices.forEach(function (d) {
    var mark = marks[d.mac];
    if (!mark || d.online || d.sim || d.cleanupHasEntry || d.hasRule || d.appQos || d.atl.length || d.cblocks.length) return;
    if (d.eff && (d.eff.blocked || d.eff.down_mbps > 0 || d.eff.up_mbps > 0)) return;
    if (d.lastSeenSource === 'observed' && d.lastSeen > mark.seen) return;
    keep[d.mac] = mark;
  });
  (S.appLimits || []).forEach(function (rule) { if (rule) delete keep[String(rule.mac || '').toLowerCase()]; });
  return Object.keys(keep).length ? keep : null;
}
function loadDevices(guardGen, requireSnapshot) {
  var gen = guardGen == null ? api.writeGen : guardGen;
  // 清理只接受本次完整接口实际采纳的原始回包，不以缓存或聚合简表代替。
  function result(slot) {
    if (!requireSnapshot) return slot.promise;
    return slot.promise.then(function (list) {
      return list === S.devices && slot.seq === S.devicesReadSeq && !S.devicesStale && !S.rulesStale ? slot.payload || null : null;
    });
  }
  if (deviceRead && deviceRead.gen === gen) return result(deviceRead);
  var accept = statusReader(gen), request = deviceRead = { gen: gen };
  var finish = function () { if (deviceRead === request) deviceRead = null; };
  request.promise = api.get('/api/devices', null, { timeout: 8000 }).then(function (r) {
    if (deviceRead !== request || !accept('devicesReadSeq')) return S.devices;
    request.payload = r; request.seq = S.devicesReadSeq;
    return applyDevices(r);
  }, function (e) {
    if (deviceRead !== request || !accept('devicesReadSeq')) return S.devices;
    deviceSnapshotError(null);
    throw e;
  }).then(function (v) { finish(); return v; }, function (e) { finish(); throw e; });
  return result(request);
}
function applyDevices(r, rowsOnly) {
  if (!r || !Array.isArray(r.devices) || r.devices_available === false || r.rules_available === false ||
      r.devices.some(function (d) { return !d || !isMac(d.mac); })) return deviceSnapshotError(r);
  var oldIface = S.hotspot.iface, oldActive = S.hotspot.active, oldIP = S.hotspot.ip, oldDevices = S.devices;
  if (typeof r.hotspot_active === 'boolean') S.hotspot.active = r.hotspot_active;
  if (S.hotspot.active === false) {
    S.hotspot.ip = '';
    if (!r.hotspot_iface) S.hotspot.iface = '';
  } else {
    if (r.hotspot_iface) S.hotspot.iface = r.hotspot_iface;
    if (r.hotspot_ip) S.hotspot.ip = r.hotspot_ip;
    else if (oldIface !== S.hotspot.iface) S.hotspot.ip = '';
  }
  if (hotspotChanged(oldActive, oldIface, oldIP, r.hotspot_ifindex)) {
    // 完整列表也可能先于实时汇总发现切网。隔离上一接口的读数和在途响应。
    S.liveReadSeq = Math.max(S.liveReadSeq || 0, S.devicesReadSeq || 0);
    S.ratesStale = true;
    S.spark.length = S.sparkTx.length = 0;
    resetConnectionReads(null, true);
  } else if (oldActive && !oldIface && S.hotspot.iface && typeof syncHotspotEvidence === 'function') {
    syncHotspotEvidence(false);
  }
  S.devices = r.devices.map(mapDevice).sort(function (a, b) {
    // 稳定排序: 在线在前、封锁在后、再按名字 —— 不按实时速率, 否则每次轮询卡片都会跳来跳去
    return (b.online - a.online) || (a.blocked - b.blocked) || (a.online ? 0 : b.lastSeen - a.lastSeen) || a.name.localeCompare(b.name, 'zh-CN') || a.mac.localeCompare(b.mac);
  });
  // 旧版实时接口只附设备行，不能清除名单级告警或推迟下一次完整核对。
  if (!rowsOnly) {
    S.fullDevicesAt = Date.now();
    S.appControlsUnknown = r.app_controls_available === false;
    S.appControlsPending = r.app_controls_sync_pending === true;
  }
  if (S.appControlsUnknown || S.appControlsPending) {
    S.devices.forEach(function (d) {
      if (d.sim) return;
      if (S.appControlsUnknown) d.appControlsUnknown = true;
      if (S.appControlsPending) d.appControlsPending = true;
    });
  }
  S.devLoaded = true;
  if (S.hiddenOffline) S.hiddenOffline = activeOfflineMarks(S.hiddenOffline);
  S.devicesStale = S.rulesStale = false;
  // MAC 轮换、地址变化或模拟状态切换后，不可重用上一个地址的连接明细。
  if (S.conn) {
    var known = Object.create(null);
    S.devices.forEach(function (d) { known[d.mac] = d; });
    (oldDevices || []).forEach(function (p) {
      var d = known[p.mac];
      if (!d || d.online !== p.online || d.ip !== p.ip || !!d.sim !== !!p.sim) resetConnectionReads(p.mac);
    });
    Object.keys(S.conn).forEach(function (mac) {
      var d = known[mac], c = S.conn[mac];
      if (!d || !d.online || !c || d.ip !== c.ip || !!d.sim !== c.sim) delete S.conn[mac];
    });
  }
  if (typeof paintUpdateNotice === 'function') paintUpdateNotice();
  S.devRetryAt = 0;
  // 后端有没有限速策略引擎(配额 / 分时段) —— 旧后端的设备行里没有 effective 字段, 此时不显示这两块
  S.polSupport = r.devices.some(function (x) { return x && typeof x.effective === 'object' && x.effective; });
  S.sig = r.devices_sig || (S.live && S.live.devices_sig) || '';
  if (S.page === 'devices' && typeof v6RefreshDevicesBannerDom === 'function') v6RefreshDevicesBannerDom();
  if (typeof renderOffloadBanner === 'function') renderOffloadBanner();
  return S.devices;
}
/* 一次请求同时拿汇总和设备列表(本机桥接每个请求都要拉起一个 curl 进程) */
function loadLiveAndDevices(guardGen, stopped, options) {
  var gen = guardGen == null ? api.writeGen : guardGen, accept = statusReader(gen);
  var prior = options && options.ifChanged, snapshot = options && options.snapshot;
  var query = prior ? { devices_if_changed: prior } : { devices: 1 };
  return api.get('/api/live', query, { timeout: 8000 }).then(function (l) {
    if (!accept('liveReadSeq')) return snapshot ? null : S.live || l;
    applyLive(l);
    // 只有本轮实际采纳的完整响应才能用于操作核对。旧后端只给摘要时复用在途列表。
    // 部分旧版只附设备行。首次、定期和操作后核对时仍须取得名单级应用管控状态。
    var checkControls = options && (options.checkControls || options.fallback || snapshot);
    var rowsOnly = Array.isArray(l.devices) && l.devices.length > 0 && typeof l.app_controls_available !== 'boolean';
    var hasList = Array.isArray(l.devices) && !(rowsOnly && checkControls);
    var hasSnapshot = hasList || l.devices_available === false || l.rules_available === false;
    if (!accept('devicesReadSeq', !hasSnapshot)) return snapshot ? null : l;
    if (hasSnapshot) {
      applyDevices(l, rowsOnly);
      return snapshot && (S.devicesStale || S.rulesStale) ? null : l;
    }
    // 按签名读取时，是否需要补拉旧后端的列表由轮询统一判断。
    if (prior || (stopped && stopped())) return snapshot ? null : l;
    var fallback = options && options.fallback ? options.fallback(gen) : loadDevices(gen, snapshot);
    return fallback.then(function (raw) { return snapshot ? raw : l; });
  }, function (e) {
    if (snapshot && accept('devicesReadSeq')) deviceSnapshotError(null);
    throw e;
  });
}
// 首屏、设置页、保存后的回读可能同时在途。旧代次、旧请求及空正文均不能重置开关。
function configSnapshotValid(c) {
  return !!c && typeof c.remote_enabled === 'boolean' && typeof c.hotspot_autostart === 'boolean' &&
    typeof c.whitelist_mode === 'boolean' && typeof c.global_shaper_enabled === 'boolean';
}
function readSettingsSnapshot(alerts, guardGen) {
  var key = alerts ? 'alertCfg' : 'cfg', seq = key + 'ReadSeq', error = key + 'Error';
  var accept = statusReader(typeof guardGen === 'number' ? guardGen : undefined);
  return api.get(alerts ? '/api/alert_config' : '/api/config').then(function (c) {
    var valid = alerts ? c && typeof c.enabled === 'boolean' && ['monthly_quota', 'unknown_device', 'anomaly_traffic'].every(function (name) {
      return c[name] && typeof c[name].enabled === 'boolean';
    }) : configSnapshotValid(c);
    if (!valid) throw new Error((alerts ? '告警' : '') + '配置回包不完整');
    if (!accept(seq)) return null;
    S[error] = '';
    S[key] = c;
    if (!alerts) {
      S.autorate = c.autorate && c.autorate.enabled === true ? c.autorate : null;
      if (typeof paintAutorateObservation === 'function') paintAutorateObservation();
      if (typeof renderOffloadBanner === 'function') renderOffloadBanner();
    }
    return c;
  }).catch(function (e) {
    if (!accept(seq)) return null;
    var changed = !S[error];
    S[error] = errText(e);
    // 某些表单仅在读取成功时主动重绘。首次失败也要撤下旧的可编辑控件。
    if (changed && S.page === 'settings' && typeof renderSettings === 'function') renderSettings(false);
    throw e;
  });
}
function loadConfig(guardGen) { return readSettingsSnapshot(false, guardGen); }
function loadAlertConfig(guardGen) { return readSettingsSnapshot(true, guardGen); }
function applyCapabilitySnapshot(r, extraQ) {
  var valid = r && typeof r === 'object' && !Array.isArray(r) && r.available !== false;
  var caps = valid && (r.capabilities || (r.available == null && r));
  var q = valid && (r.qdisc_caps || extraQ);
  S.caps = caps && typeof caps === 'object' && !Array.isArray(caps) ? caps : {};
  S.capsLoaded = true;
  S.capsReason = !valid ? (r && r.reason || 'unconfirmed') : '';
  if (S.caps.schema != null && (S.caps.schema !== 2 || S.caps.probe_complete !== true ||
      !(S.caps.generated_at > 0) || !Number.isInteger(S.caps.probe_ifindex) || S.caps.probe_ifindex <= 0 || !cap('schema'))) {
    S.capsReason = S.caps.qdisc_probe === 'pending' ? 'pending' : S.caps.probe_complete === true ? 'stale' : 'unconfirmed';
    S.caps = {};
    q = null;
  }
  S.qcaps = q && typeof q === 'object' && !Array.isArray(q) ? q : null;
  if (S.caps.schema === 2) S.qcaps = currentQdiscCaps();
  // 跟随已有实时刷新检查过期，不做后台探测。
  S.capsCheckAt = S.caps.schema === 2 && S.caps.generated_at > 0 ? (S.caps.generated_at + 21600) * 1000 : 0;
  if (S.capsCheckAt) S.capsRetry = false;
  else if (!S.live && S.hotspot.active == null) S.capsCheckAt = Date.now(); // 兼容启动时 live 比能力晚到。
  else if (S.capsReason === 'pending' && !S.capsRetry) {
    S.capsRetry = true; S.capsCheckAt = Date.now() + 12000;
  }
}
// 同名热点重新开启也会产生新代次。等当前帧合并完再补读，避免重发已经拿到的请求。
function syncHotspotEvidence(switched) {
  var rev = S.hotspotRev;
  S.capsCheckAt = 0;
  Promise.resolve().then(function () {
    if (rev !== S.hotspotRev) return;
    function paint() {
      if (rev !== S.hotspotRev || document.hidden) return;
      if (S.page === 'settings' && window.HNCSettingsPanel) renderSettings(false);
      if (S.page === 'devices' && typeof renderOffloadBanner === 'function') renderOffloadBanner();
    }
    paint();
    // 只收到开关帧时尚无可对应的目标。首次出现接口名时再补读。
    if (S.hotspot.active !== true || !S.hotspot.iface) return;
    if (!backgroundReadsAllowed()) {
      if (S.connected && !S.capsCheckAt) S.capsCheckAt = Date.now();
      return;
    }
    var reads = [];
    if (!S.capsLoaded || S.capsReason === 'stale' || (!switched && typeof cap('tc_htb') !== 'boolean')) reads.push(loadCaps());
    if (S.offload.detail === 'PENDING' || (switched && S.offload.unavailable)) reads.push(loadOffload());
    if (!reads.length) return;
    Promise.all(reads).then(function () {
      if (rev !== S.hotspotRev || !backgroundReadsAllowed()) return;
      if (switched && !S.capsCheckAt && !S.caps.schema && !S.capsRetry) {
        S.capsRetry = true; S.capsCheckAt = Date.now() + 12000;
      }
      if (S.page === 'devices') renderDevList(false);
      paint();
    });
  });
}
function loadCaps() {
  var accept = statusReader(null, { duringWrite: true });
  return api.get('/api/capabilities').then(function (r) {
    if (!accept('capsReadSeq')) return S.caps;
    applyCapabilitySnapshot(r);
    return S.caps;
  }).catch(function () {
    if (accept('capsReadSeq')) applyCapabilitySnapshot({ available: false, reason: 'read_failed' });
    return S.caps;
  });
}
function loadOffload(options) {
  var accept = statusReader(null, options);
  return api.getSafe('/api/offload_status', null, null).then(function (o) {
    if (!accept('offloadReadSeq')) return;
    applyOffloadStatus(o);
    renderOffloadBanner();
  });
}
// 日志不可读时明细接口仍可能返回 ok 与空数组。汇总包也不能用这种回包覆盖已验证的列表。
function alertSnapshot(a, legacy) {
  if (!a || a.ok === false || a.error_hint || !Number.isSafeInteger(a.unread) || a.unread < 0) return null;
  var list = legacy && a.alerts == null ? a.list : a.alerts;
  if (!Array.isArray(list) || list.some(function (row) { return !row || typeof row !== 'object' || Array.isArray(row); })) return null;
  return { unread: a.unread, list: list, session: S.dpiSession || 0 };
}
function applyAlertSnapshot(snapshot) {
  if (snapshot) {
    S.alerts = snapshot;
    var b = $('#bell-n');
    if (b) { b.hidden = !snapshot.unread; b.textContent = snapshot.unread > 99 ? '99+' : snapshot.unread; }
  } else {
    S.alerts.failed = true;
    S.alerts.loading = false;
  }
  var sh = $('#sheet');
  if (sh && sh.dataset.kind === 'alerts') renderAlertsSheet(true);
}
function loadAlerts() {
  var accept = statusReader(null, { writes: api.alertWrites });
  return api.getSafe('/api/alerts', null, null).then(function (a) {
    var snapshot = alertSnapshot(a);
    // 失败只更新提示，不占用序号。仍允许同一代较早发出的有效回读更新列表。
    if (!accept('alertsReadSeq', !snapshot)) return false;
    applyAlertSnapshot(snapshot);
    return !!snapshot;
  });
}
// 应用、分析与慢轮询共用快照。可读、采集可见、统计有样本分别判断。
// 用手机的读时核验时间加上本地经过的秒数。老版本退回到快照生成时间。
var dpiRead = null;
function dpiClockAnchor(st) {
  var stamp = st.capture_checked_at == null ? (st.generated_at || st.timestamp || st.stats_sampled_at) : st.capture_checked_at;
  return Number.isSafeInteger(stamp) && stamp > 0 ? stamp : 0;
}
function dpiServerNow() {
  var base = dpiClockAnchor(S.dpi && S.dpi.state || {});
  var elapsed = S.dpiReadAt ? (Date.now() - S.dpiReadAt) / 1000 : 0;
  return base && elapsed >= -5 ? base + Math.floor(Math.max(0, elapsed)) : 0;
}
function dpiObservation() {
  var r = S.dpi || {}, st = r.state || {}, stats = st.stats || {};
  var state = r.capture_status || st.capture_status || 'unknown';
  var reason = S.dpiErr || r.capture_reason || st.capture_reason || r.error || '';
  var reported = typeof r.capture_available === 'boolean' ? r.capture_available : st.capture_available;
  var available = !S.dpiErr && r.available === true && !!r.state;
  var elapsed = S.dpiReadAt ? (Date.now() - S.dpiReadAt) / 1000 : 0;
  var stamp = st.stats_sampled_at, generated = st.generated_at || st.timestamp || stamp;
  var now = dpiServerNow(), eventAt = st.last_capture_event_at;
  var timed = Number.isSafeInteger(stamp) && stamp > 0 && Number.isSafeInteger(generated) && generated > 0 && now > 0;
  var labels = { active: '采集中', waiting: '等待样本', idle: '热点待机', disabled: '已关闭', blind: '采集受限', stale: '快照已过期', unknown: '状态未知' };
  if (!Object.prototype.hasOwnProperty.call(labels, state) || S.dpiErr || !available && state === 'active') state = 'unknown';
  // 热点的 45 秒事件/样本窗口独立于同一快照内的本机接口和 UID 时钟。
  var snapshotStale = r.stale || st.stale || elapsed < -5 || elapsed > 90 ||
    (now && Number.isFinite(generated) && (now - generated > 90 || generated > now + 5));
  if (available && (snapshotStale ||
      ((state === 'active' || state === 'waiting') && timed && (now - stamp > 45 || stamp > generated + 5)))) {
    if (state !== 'stale') reason = 'DPI 采样已过期，等待新数据';
    state = 'stale';
  } else if (state === 'active' && (reported !== true || r.alive === false || st.alive === false ||
      /crash|dead|stopped|error|degraded/i.test(String(st.health)))) {
    state = 'unknown'; reason = '采集状态不一致，请刷新核验';
  } else if (state === 'active' && (!timed || !Number.isFinite(stats.packets) || stats.packets <= 0)) {
    state = 'waiting'; reason = '等待当前采集接口的有效样本';
  } else if (state === 'active' && (eventAt != null || st.capture_checked_at != null) &&
      (!Number.isSafeInteger(eventAt) || eventAt <= 0 || now - eventAt > 45 || eventAt > stamp + 5)) {
    state = 'waiting'; reason = '近期没有可解析的热点事件';
  }
  // 不让旧热点的可用状态覆盖切网结果。本机快照有独立的时钟，不随热点清空。
  var hs = S.hotspot || {}, live = S.live || {};
  var off = hs.active === false && !live.sim_active && !live.sim;
  var different = hs.iface && st.interface && hs.iface !== st.interface &&
    (live.hotspot_state_available === true || st.hotspot_evidence_ready === true);
  // 正在打开或重绑接口时，后端的等待原因仍然有效，此时没有可展示的样本。
  var binding = state === 'waiting' && st.mode === 'blind';
  if ((state === 'active' || state === 'waiting') &&
      (off || S.dpiHotspotRev !== S.hotspotRev || (!binding && (different || st.hotspot_evidence_ready === false)))) {
    state = off && live.hotspot_state_available !== false ? 'idle' : 'blind';
    reason = state === 'idle' ? '热点已关闭，等待重新采集' : '热点采集会话尚未核实，等待恢复';
  }
  var hasStats = available && timed && !binding && (state === 'active' || state === 'waiting') &&
    Number.isFinite(stats.packets) && stats.packets >= 0;
  var usable = available && !snapshotStale && now > 0 && Number.isFinite(generated) && generated > 0 && st.alive !== false && r.alive !== false;
  var label = !S.dpi && !S.dpiErr ? '加载中' : labels[state];
  return {
    status: state, active: state === 'active', usable: usable, label: label,
    reason: String(reason || (state === 'unknown' ? '尚无采集状态，请刷新核验' : label)),
    hasStats: hasStats, stats: hasStats ? stats : {}, stamp: hasStats ? stamp : 0
  };
}
function ingestDpiState(r, error, startedAt) {
  if (r && r.dpi_state && !r.state) r = { available: true, state: r.dpi_state };
  var old = S.dpi && S.dpi.state, st = r && r.state || {};
  // 会话标识为纳秒字符串，同一接口重连也要从新样本开始。
  var rebound = S.dpiHotspotRev !== S.hotspotRev || (old && old.hotspot_session_ns !== st.hotspot_session_ns);
  S.dpiHotspotRev = S.hotspotRev;
  var sameClock = old && dpiClockAnchor(old) && dpiClockAnchor(old) === dpiClockAnchor(st);
  // 考虑传输等待，重复的原响应不能使过期样本重新变成可用。
  if (!sameClock || !S.dpiReadAt) S.dpiReadAt = startedAt || Date.now();
  S.dpi = r || null;
  S.dpiErr = error || '';
  var obs = dpiObservation();
  S.self = obs.usable ? st.self || null : null;
  // 重绑、休眠或计数器归零时开始新的趋势，重复读取同一快照不能制造零流量段。
  var reset = rebound || !obs.hasStats || S.dpiIface !== st.interface || obs.stamp < S.dpiSampleAt || obs.stats.packets < S.dpiPackets;
  if (reset || S.dpiSampleAt !== obs.stamp) {
    Object.keys(S.dpiSpark).forEach(function (key) {
      var arr = S.dpiSpark[key], value = obs.stats[key];
      if (reset || !Number.isFinite(value) || value < 0) arr.length = 0;
      if (Number.isFinite(value) && value >= 0) {
        arr.push(value);
        if (arr.length > 30) arr.shift();
      }
    });
    S.dpiSampleAt = obs.stamp;
    S.dpiPackets = obs.stats.packets;
    S.dpiIface = st.interface;
  }
  return obs;
}
function loadDpiState() {
  if (S.connected === false || S.logoutNotice) return Promise.resolve(false);
  var gen = api.writeGen, rev = S.hotspotRev;
  if (dpiRead && dpiRead.gen === gen && dpiRead.rev === rev) return dpiRead.promise;
  var current = dpiRead = { gen: gen, rev: rev, startedAt: Date.now() };
  var valid = function () { return current === dpiRead && rev === S.hotspotRev && S.connected !== false && !S.logoutNotice && gen === api.writeGen && !api.writeInFlight; };
  var finish = function () { if (current === dpiRead) dpiRead = null; };
  current.promise = api.get('/api/dpi_state', null, { timeout: 9000 }).then(function (r) {
    if (!valid()) return false;
    if (!r || typeof r.available !== 'boolean' || (r.available && (!r.state || typeof r.state !== 'object'))) {
      ingestDpiState(null, 'DPI 状态格式无效'); return false;
    }
    ingestDpiState(r, '', current.startedAt);
    return r.available === true;
  }, function (e) {
    if (valid()) ingestDpiState(null, errText(e));
    return false;
  }).then(function (ok) { finish(); return ok; }, function (e) { finish(); throw e; });
  return current.promise;
}
function loadAppLimits(guardGen) {
  var accept = statusReader(typeof guardGen === 'number' ? guardGen : undefined);
  return api.getSafe('/api/app_limits', null, null).then(function (r) {
    if (!accept('limitsReadSeq')) return S.appLimits;
    S.appLimitsStale = !r || !Array.isArray(r.items) || r.ok === false;
    if (S.appLimitsStale) return S.appLimits;
    S.appLimits = r.items;
    if (S.hiddenOffline) S.hiddenOffline = activeOfflineMarks(S.hiddenOffline);
    // 逃生口「包含共享 CDN IP」; 旧后端没有这个字段 → 设置里不显示开关
    S.appLimitSharedKnown = !!(r && typeof r.include_shared_ips === 'boolean');
    S.appLimitShared = !!(r && r.include_shared_ips === true);
    if (typeof renderOffloadBanner === 'function') renderOffloadBanner();
    return S.appLimits;
  });
}
/* v5.30 T1a: 在线时长按分钟(online_min); 旧后端只有 hours(一行算 1 小时)→ 换算成分钟兜底 */
function onlineMinMap(r) {
  if (!r || r.ok === false || r.available === false ||
      (r.data_status != null && ['ok', 'empty', 'partial'].indexOf(r.data_status) < 0)) return null;
  if (r.data_status === 'empty') return {};
  var legacy = r.online_min == null, src = legacy ? r.hours : r.online_min;
  if (!src || typeof src !== 'object' || Array.isArray(src)) return null;
  var out = Object.create(null);
  var valid = Object.keys(src).every(function (mac) {
    var days = src[mac];
    if (!days || typeof days !== 'object' || Array.isArray(days)) return false;
    out[mac] = Object.create(null);
    return Object.keys(days).every(function (k) {
      var v = days[k];
      if (typeof v === 'string' && /^\d+(\.\d+)?$/.test(v)) v = Number(v);
      if (!Number.isFinite(v) || v < 0 || v > (legacy ? 24 : 1440)) return false;
      out[mac][k] = legacy ? v * 60 : v;
      return true;
    });
  });
  return valid ? out : null;
}
function loadOnlineHours() {
  // 同日、同一写入代次共享读取；较早的成功或失败都不能覆盖后一次结果。
  var current = S.onlineRead, day = today();
  if (current && current.day === day && current.gen === api.writeGen) return current.promise;
  current = S.onlineRead = { day: day, gen: api.writeGen };
  S.onlineMin = {}; S.onlineDate = ''; S.onlinePending = false;
  S.onlineStatus = 'loading';
  paintOnlineHours();
  current.promise = api.getSafe('/api/online_hours', { days: 7 }, null).then(function (r) {
    if (S.onlineRead !== current) return;
    S.onlineRead = null;
    var m = current.gen === api.writeGen && current.day === today() ? onlineMinMap(r) : null;
    S.onlineDate = m && typeof r.window_end === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(r.window_end) ? r.window_end : '';
    S.onlinePending = !!(m && r.clock_pending);
    S.onlineMin = m || {};
    S.onlineStatus = m ? r.data_status || 'ok' : 'unavailable';
    paintOnlineHours();
  });
  return current.promise;
}
// 统一处理启动聚合与独立读取。旧模板允许省略某个方向，损坏值不能被解释成解除限制。
function parseTemplates(remote, local) {
  var list = [], seen = Object.create(null);
  function append(name, t, fromServer) {
    if (!t || typeof t !== 'object' || typeof name !== 'string' || !name.trim() || seen[name]) return;
    var fields = fromServer ? ['down_mbps', 'up_mbps', 'delay_ms', 'jitter_ms', 'loss_pct'] : ['down', 'up', 'delay', 'jitter', 'loss'];
    if (!fields.some(function (key) { return t[key] !== undefined; })) return;
    var values = fields.map(function (key) {
      var v = t[key];
      if (v === undefined) return 0;
      if (typeof v === 'string' && /^\d+(?:\.\d+)?$/.test(v.trim())) return Number(v);
      return typeof v === 'number' ? v : NaN;
    });
    seen[name] = true;
    list.push({ name: name, down: values[0], up: values[1], delay: values[2], jitter: values[3], loss: values[4] });
  }
  Object.keys(remote || {}).forEach(function (n) { append(n, remote[n], true); });
  if (Array.isArray(local)) local.forEach(function (t) { if (t) append(t.name, t, false); });
  return list.length ? list : DEFAULT_TEMPLATES.slice();
}
function applyTemplates(remote) {
  var local = [];
  try { local = JSON.parse(LS.get('hnc.templates', '[]')); } catch (_) {}
  S.templates = parseTemplates(remote, local);
}
function loadTemplates() {
  var accept = statusReader(null, { duringWrite: true });
  return api.getSafe('/api/templates', null, {}).then(function (r) {
    if (accept('templatesReadSeq')) applyTemplates(r);
  });
}
function counterNotice(reason) {
  if (reason === 'ipv6_without_ipv4') return '仅见 IPv6，设备流量暂未计量';
  if (reason === 'period_unverified') return '账期起点待核实';
  if (reason === 'counter_unverified') return '计数起点不完整';
  if (reason === 'handoff_unverified') return '设备合并或拆分前后的用量归属待核实';
  if (reason === 'writer_failed') return '历史记录的写入或采样时间待核实';
  if (reason === 'read_failed') return '未能完整读取历史记录';
  if (reason === 'truncated') return '历史记录超出本次读取范围';
  if (reason === 'invalid_row') return '部分历史记录缺少有效计数';
  if (reason === 'counter_pending') return '正在等待新的计数';
  return '';
}
// 进度条和设备卡共用字节阈值，避免刚好在阈值下方时四舍五入成达限。
function quotaReading(used, limit, warn) {
  if (!Number.isFinite(used) || used < 0 || used > Number.MAX_SAFE_INTEGER ||
      !Number.isSafeInteger(limit) || limit <= 0) return null;
  var pct = used / limit * 100, rounded = Math.round(pct), label = rounded + '%';
  var full = used >= limit, near = used >= Math.floor(limit / 100) * warn + Math.ceil((limit % 100) * warn / 100);
  if (rounded === 0 && used > 0) label = '<1%';
  else if ((!full && rounded === 100) || (!near && rounded === warn)) label = '<' + label;
  else if (used > limit && rounded === 100) label = '>100%';
  return { pct: pct, label: label, full: full, near: near };
}
/* 本计费周期流量与月度配额告警同源，读取失败不可沿用上个周期的数值。 */
S.usage = null;
function loadUsage() {
  var accept = statusReader(), request = S.usageRequest = new Date();
  return api.get('/api/usage_month').catch(function (e) {
    return { ok: false, history_reason: e && e.body && e.body.history_reason };
  }).then(function (r) {
    if (S.usageRequest !== request) return;
    if (request.toDateString() !== new Date().toDateString() || !accept('usageReadSeq')) r = null;
    S.usageAt = Date.now();
    S.usage = null;
    S.usageNotice = r && r.clock_pending ? '系统时间待确认，按上次可信日期显示' : counterNotice(r && r.history_reason);
    if (r && r.ok !== false && r.available !== false && r.devices && typeof r.devices === 'object' &&
        !Array.isArray(r.devices) && (r.data_status == null || ['ok', 'empty', 'partial'].indexOf(r.data_status) >= 0)) {
      // 旧版常规路径使用 RX/TX，冷启动读取使用 rx/tx。只选一次，卡片和排行共用。
      var devices = Object.create(null), malformed = false;
      function count(value) {
        if (typeof value === 'string' && /^\d+$/.test(value)) value = Number(value);
        return Number.isSafeInteger(value) && value >= 0 ? value : null;
      }
      if (r.data_status !== 'empty') Object.keys(r.devices).forEach(function (key) {
        var mac = key.toLowerCase(), u = r.devices[key] || {};
        var rx = count(u.rx === undefined ? u.RX : u.rx), tx = count(u.tx === undefined ? u.TX : u.tx);
        if (!mac || rx == null || tx == null || !Number.isSafeInteger(rx + tx)) { malformed = true; return; }
        if (devices[mac]) {
          if (devices[mac].rx !== rx || devices[mac].tx !== tx) malformed = true;
          return;
        }
        if ((u.RX !== undefined && count(u.RX) !== rx) || (u.TX !== undefined && count(u.TX) !== tx)) malformed = true;
        devices[mac] = { rx: rx, tx: tx };
        if (u.sim === true) devices[mac].sim = true;
      });
      if (!malformed || Object.keys(devices).length) {
        S.usage = Object.assign({}, r, { devices: devices, data_status: malformed ? 'partial' : r.data_status });
      }
    }
    S.usageUnavailable = !S.usage;
    paintUsage();
  });
}
function usageOf(mac) {
  var u = S.usage && S.usage.devices && S.usage.devices[mac.toLowerCase()];
  return u ? u.rx + u.tx : null;
}
function paintUsage() {
  var partial = S.usage && (S.usage.data_status === 'partial' || S.usageNotice);
  var q = !partial && !S.usageUnavailable && !S.alertCfgError && S.alertCfg && S.alertCfg.enabled !== false && S.alertCfg.monthly_quota;
  var globalLimit = q && q.enabled ? num(q.limit_bytes, 0, 1) : 0;
  var since = S.usage && num(S.usage.period_start || S.usage.since);
  var od = S.usage && num(S.usage.oldest_data);
  var coverage = since && od - since > 2 * 86400 ? '最早可见的应用流量记录为 ' + new Date(od * 1000).toLocaleDateString() + '，此前记录是否完整尚不确定。' : '';
  S.devices.forEach(function (d) {
    var el = document.getElementById('mu-' + d.mac.replace(/:/g, '')); if (!el) return;
    var v = usageOf(d.mac), device = d.quota, lim = globalLimit, warn = q && num(q.warn_at_pct, 80);
    // 单独设置月配额后引擎跳过全局月提醒；只有日配额的设备仍使用全局月提醒。
    if (device && num(device.monthly_gb, 0, 0) > 0) {
      lim = Math.floor(Number(device.monthly_gb) * 1073741824);
      warn = 80;
      if (device.state === 'unknown' || (device.history_status && device.history_status !== 'ok') ||
          (since && device.month_start && num(device.month_start) !== since)) lim = 0;
    }
    if (!Number.isSafeInteger(lim) || v == null || partial || S.usageUnavailable || S.devicesStale || S.rulesStale || d.sim || d.counterGap) lim = 0;
    var progress = quotaReading(v, lim, warn);
    var note = d.counterGap ? counterNotice('ipv6_without_ipv4') : S.usageNotice;
    if (S.usageUnavailable) el.textContent = ' · 本期用量不可用' + (note ? '，' + note : '');
    else if (note) el.textContent = ' · ' + note + (v > 0 ? ' · 已记录 ' + bytes(v) : '');
    else if (partial) el.textContent = v > 0 ? ' · 本期（部分）' + bytes(v) : ' · 本期记录不完整';
    else el.textContent = v == null || (v === 0 && S.usage.data_status !== 'ok') ? '' : ' · 本期 ' + bytes(v) + (progress ? '（配额 ' + progress.label + '）' : '');
    el.title = v == null || d.sim ? '' : coverage;
    el.style.color = progress && progress.full ? 'var(--badge-red)' : progress && progress.near ? 'var(--badge-warn)' : '';
  });
}
function onlineMinOf(mac) { var h = S.onlineMin[mac] || S.onlineMin[mac.toUpperCase()]; if (!h) return 0; var t = S.onlineDate || today(); return num(h[t.replace(/-/g, '')] != null ? h[t.replace(/-/g, '')] : h[t]); }
/* < 60 分钟显示「N 分钟」, ≥ 60 显示「N.N 小时」, 0 不显示 */
function onlineText(min, partial) {
  min = Math.round(num(min)); if (min <= 0) return '';
  return (partial ? ' · 今日在线（部分） ' : ' · 今日在线 ') + (min < 60 ? min + ' 分钟' : trim0((min / 60).toFixed(1)) + ' 小时');
}
function paintOnlineHours() {
  paintUsage();
  S.devices.forEach(function (d) {
    var el = document.getElementById('oh-' + d.mac.replace(/:/g, '')); if (!el) return;
    // 小屏收起卡片限制两行，部分采样提示须置于数值前以免被截掉。
    var text = onlineText(onlineMinOf(d.mac), S.onlineStatus === 'partial');
    if (S.onlineStatus === 'loading') text = ' · 在线时长读取中';
    else if (S.onlineStatus === 'unavailable') text = ' · 在线时长不可用';
    else if (S.onlineStatus === 'empty') text = ' · 暂无在线记录';
    else if (S.onlineStatus === 'partial' && !text) text = ' · 在线记录不完整';
    if (S.onlinePending) text = ' · 系统时间待确认' + text.replace('今日', '上次记录');
    else if (S.onlineDate && S.onlineDate !== today()) text = text.replace('今日', S.onlineDate.slice(5) + ' ');
    el.textContent = text;
  });
}

/* === v5.38.0 Optical Duotone Vector SVG Icon System Active === */

/* ═════════════════════ v6.0.0 · Vector 聚合快路径 (/api/vector_sync) ═════════════════════
 * KSU 模式下单次调用同时喂饱顶栏健康度、四大隔离舱壁状态、实时速率与 v6 战术摘要;
 * 对轻量级 VectorDevice 列表做就地速率/在线态热补丁，不冲掉 /api/devices 的完整画像与配额字段;
 * 若旧后端返回 404/405/501 则无缝回退原有请求链，确保 100% 向后兼容。 */
var V6_SYNC_PATH = '/api/vector_sync';
function computeVecDevSig(arr) {
  if (!Array.isArray(arr)) return '';
  return arr.map(function (d) {
    if (!d || !d.mac) return '?';
    return [String(d.mac || '').toLowerCase(), d.ip || '', d.counter_gap || '', d.online ? 1 : 0, d.status || '', d.limit_enabled ? 1 : 0, num(d.down_mbps), num(d.up_mbps), d.hostname || ''].join(':');
  }).join('|');
}
function patchVectorDevicesInPlace(arr) {
  if (!S.devLoaded || S.devicesStale || S.rulesStale || !Array.isArray(arr) || !Array.isArray(S.devices)) return false;
  if (!arr.length && S.devices.length) return false;
  var byMac = {};
  S.devices.forEach(function (d) { byMac[d.mac] = d; });
  for (var i = 0; i < arr.length; i++) {
    var vd = arr[i] || {}, mk = String(vd.mac || '').toLowerCase();
    if (!mk || !byMac[mk] || typeof vd.online !== 'boolean' || !!vd.sim !== !!byMac[mk].sim) return false; // 发现新接入 MAC，需拉一次完整 /api/devices
  }
  var seen = {}, active = S.hotspot.active !== false, onlineChanged = false;
  arr.forEach(function (vd) {
    var mk = String(vd.mac || '').toLowerCase(), d = byMac[mk];
    if (!d) return;
    seen[mk] = 1;
    var online = (active || d.sim === true || vd.sim === true) && vd.online === true;
    if (d.ip !== (vd.ip || '') || d.online !== online) {
      if (d.online !== online) onlineChanged = true;
      clearDeviceActivity(d);
      resetConnectionReads(mk);
    }
    d.ip = vd.ip || '';
    d.online = online;
    if (S.hiddenOffline && (vd.online || vd.cleanup_has_entry === true || vd.limit_enabled === true || vd.status === 'blocked')) delete S.hiddenOffline[mk];
    // 简版快照不能覆盖完整规则，变化由签名触发完整拉取。
    d.counterGap = online && vd.counter_gap === 'ipv6_without_ipv4';
    d.rx = d.counterGap ? null : online ? num(vd.rx_bps, null, 0) : 0;
    d.tx = d.counterGap ? null : online ? num(vd.tx_bps, null, 0) : 0;
  });
  S.devices.forEach(function (d) {
    if (!seen[d.mac] && !d.sim) {
      if (d.online) { onlineChanged = true; resetConnectionReads(d.mac); }
      d.online = d.counterGap = false; d.rx = 0; d.tx = 0;
      clearDeviceActivity(d);
    }
  });
  if (onlineChanged && typeof paintUpdateNotice === 'function') paintUpdateNotice();
  return true;
}
// HNC-05: 记录健康快照的观测元数据(序号 / 后端生成时间 / 后端启动信息 / 本地接收时间)。
// 只有「快照确实更新过」才刷新观测时间: 连续收到同一旧快照不得无限续期;
// 后端重启(运行时长回退)时接受序号重置; 旧版后端没有 seq 时退化为按内容签名判断是否更新。
function noteCoreSnap(r, nowMs) {
  if (!r || typeof r !== 'object') return;
  var hasBulk = !!(r.bulkheads && typeof r.bulkheads === 'object' && !Array.isArray(r.bulkheads));
  if (!hasBulk && typeof r.healthy !== 'boolean') return; // 没有健康数据就不建立观测
  var prev = (S.coreSnap && typeof S.coreSnap === 'object') ? S.coreSnap : null;
  var instance = typeof r.core_instance === 'string' ? r.core_instance : '';
  if (prev && (prev.instance || '') !== instance) prev = null;
  var seq = (typeof r.seq === 'number' && isFinite(r.seq)) ? r.seq : null;
  var genAt = (r.generated_at != null && isFinite(num(r.generated_at, 0))) ? num(r.generated_at, 0) : null;
  var upSec = (r.core_uptime_sec != null) ? num(r.core_uptime_sec, 0) : null;
  var refreshMs = (r.refresh_interval_ms != null) ? num(r.refresh_interval_ms, 0) : 0;
  var sig = (seq == null) ? JSON.stringify([r.healthy, r.bulkheads, genAt]) : '';
  var restarted = !!(prev && prev.upSec != null && upSec != null && upSec + 2 < prev.upSec);
  var changed;
  if (!prev) {
    changed = true;
  } else if (seq != null && prev.seq != null) {
    if (seq === prev.seq) changed = restarted && genAt != null && genAt > prev.genAt;
    else if (seq < prev.seq) changed = (restarted && (genAt == null || prev.genAt == null || genAt >= prev.genAt)) || (genAt != null && prev.genAt != null && genAt > prev.genAt); // 序号回退: 只有重启/更新的生成时间才接受
    else changed = true;
  } else if (seq != null) {
    changed = true;
  } else {
    changed = (sig !== prev.sig) || restarted || (genAt != null && prev.genAt != null && genAt > prev.genAt);
  }
  var ttlMs = refreshMs > 0 ? Math.max(60000, refreshMs * 4) : 60000;
  if (ttlMs > 300000) ttlMs = 300000;
  // 先判定快照次序，再一起替换健康值、各组件和时间戳。迟到的响应不应覆盖任何新值。
  if (prev && genAt != null && prev.genAt != null && genAt < prev.genAt) return false;
  if (!prev || changed) {
    S.coreHealthy = typeof r.healthy === 'boolean' ? r.healthy : null;
    S.coreUptimeSec = upSec;
    S.bulkheads = hasBulk ? r.bulkheads : null;
    S.workLanes = r.work_lanes && typeof r.work_lanes === 'object' ? r.work_lanes : null;
    S.coreSnap = {
      instance: instance, seq: seq, genAt: genAt, upSec: upSec, sig: sig,
      observedAt: nowMs, lastSeenAt: nowMs, ttlMs: ttlMs,
      hasBulkheads: hasBulk, source: seq != null ? 'seq' : 'signature'
    };
  } else {
    if (seq !== prev.seq) return false;
    prev.lastSeenAt = nowMs;
  }
}
// active_tier 是能力探测，shaper_backend 才是最近一次实际选择的下发方式。
function applyShaperObservation(tier) {
  if (!tier || typeof tier !== 'object') return;
  S.shaper = {
    tier: String(tier.active_tier || ''), probe: tier, backend: String(tier.shaper_backend || ''),
    status: String(tier.shaper_status || ''),
    down: Number.isFinite(tier.global_down_kbps) && tier.global_down_kbps >= 0 ? tier.global_down_kbps : null,
    up: Number.isFinite(tier.global_up_kbps) && tier.global_up_kbps >= 0 ? tier.global_up_kbps : null
  };
  if (typeof paintShaperObservation === 'function') paintShaperObservation();
}
function applyVectorSyncPayload(r, accept) {
  if (!r || typeof r !== 'object') return {};
  var got = { health: false, live: false, devices: false, cfg: false, caps: false, alerts: false, offload: false, appLimits: false, templates: false };
  var ordered = noteCoreSnap(r, Date.now()) !== false;
  if (accept && S.coreSnap && S.coreSnap.ttlMs && Date.now() - S.coreSnap.observedAt > S.coreSnap.ttlMs) {
    throw new Error('聚合快照已过期，改用实时接口');
  }
  if (!ordered) { got.stale = true; return got; }
  // 新请求也可能命中切网前缓存的同一帧。不能让这帧再次覆盖独立实时读或完整名册。
  var frame = S.coreSnap && Number.isSafeInteger(r.seq) && r.seq > 0 && S.coreSnap.seq === r.seq ? S.coreSnap : null;
  if (frame && frame.hotspotRev != null && frame.hotspotRev !== (S.hotspotRev || 0)) { got.stale = true; return got; }

  var hObj = (r.health && typeof r.health === 'object') ? r.health : null;
  if (hObj || r.rollback || typeof r.healthy === 'boolean') {
    var hv = cleanVer((hObj && hObj.backend_version) || r.version || r.backend_version, '');
    S.lastHealth = hObj ? Object.assign({}, hObj, { backend_version: cleanVer(hObj.backend_version, hv) }) : { ok: r.healthy !== false, rollback: r.rollback, backend_version: hv };
    got.health = true;
  }
  var lvObj = (r.live && typeof r.live === 'object') ? r.live : ((r.rx_bps !== undefined || r.hotspot_active !== undefined) ? r : null);
  // 聚合请求可能首次就命中直接回读前的缓存。单调时间只在同一进程内可比。
  var keepLive = lvObj && frame && S.live && (frame.liveSuperseded ||
    (frame.instance && frame.instance === S.live.core_instance && Number.isFinite(r.generated_mono_ns) &&
     Number.isFinite(S.live.generated_mono_ns) && r.generated_mono_ns <= S.live.generated_mono_ns));
  var otherHotspot = false;
  if (keepLive) {
    if (!S.connected || S.ratesStale) { got.stale = true; return got; }
    otherHotspot = hotspotChanged(lvObj.hotspot_active, lvObj.hotspot_iface || lvObj.iface, lvObj.hotspot_ip, lvObj.hotspot_ifindex, true);
    got.live = true;
    lvObj = null;
    r = Object.assign({}, r, {live: S.live});
  }
  var rawDevArr = keepLive ? null : Array.isArray(r.devices) ? r.devices
    : (r.devices && typeof r.devices === 'object' && Array.isArray(r.devices.devices) ? r.devices.devices
    : (lvObj && Array.isArray(lvObj.devices) ? lvObj.devices : null));

  var devMeta = r.devices && !Array.isArray(r.devices) ? r.devices : {};
  var flags = {
    devices_available: r.devices_available !== false && devMeta.devices_available !== false && (!lvObj || lvObj.devices_available !== false),
    rules_available: r.rules_available !== false && devMeta.rules_available !== false && (!lvObj || lvObj.rules_available !== false)
  };
  var complete = flags.devices_available && flags.rules_available;
  if (lvObj && accept && !accept('liveReadSeq')) { got.stale = true; return got; }
  if (lvObj) {
    var verStr = cleanVer((hObj && hObj.backend_version) || r.version || r.backend_version, '');
    if (verStr && !cleanVer(lvObj.backend_version, '')) lvObj.backend_version = verStr;
    var verCode = cleanVer((hObj && (hObj.backend_version_code || hObj.version_code)) || r.version_code || r.backend_version_code, '');
    if (verCode && !cleanVer(lvObj.backend_version_code, '')) lvObj.backend_version_code = verCode;
    if (complete && rawDevArr && !lvObj.devices_sig) lvObj.devices_sig = 'vsync:' + computeVecDevSig(rawDevArr);
    if (!flags.devices_available) lvObj.devices_available = false;
    applyLive(lvObj, r);
    if (frame) frame.hotspotRev = S.hotspotRev || 0;
    got.live = true;
  }
  if (!keepLive && !complete) {
    if (!accept || accept('devicesReadSeq')) {
      deviceSnapshotError(flags, true);
      got.devicesUnavailable = true;
    }
  } else if (rawDevArr && (!accept || (!deviceRead && accept('devicesReadSeq')))) {
    var hasFullMeta = rawDevArr.some(function (x) {
      return x && (x.ident !== undefined || x.effective !== undefined || x.dpi_apps !== undefined || x.sqm_enabled !== undefined || x.delay_ms !== undefined);
    });
    if (hasFullMeta) {
      applyDevices({
        devices: rawDevArr,
        devices_sig: r.devices_sig || (lvObj && lvObj.devices_sig) || '',
        hotspot_active: lvObj ? lvObj.hotspot_active : r.hotspot_active,
        hotspot_iface: lvObj ? (lvObj.hotspot_iface || lvObj.iface) : r.hotspot_iface,
        hotspot_ip: lvObj ? lvObj.hotspot_ip : r.hotspot_ip,
        hotspot_ifindex: lvObj ? lvObj.hotspot_ifindex : r.hotspot_ifindex
      });
      got.fullDevices = true;
      got.devices = !S.devicesStale && !S.rulesStale;
    } else if (patchVectorDevicesInPlace(rawDevArr)) {
      got.devices = true;
    }
  }
  // 汇总包通过实时读序列校验，且切换到同一帧的热点接口后，才能展示探测结果。
  if (!keepLive && r.extensions && r.extensions.dataplane_tier) applyShaperObservation(r.extensions.dataplane_tier);
  var cfgObj = r.config || r.cfg;
  if (cfgObj && configSnapshotValid(cfgObj) && (!accept || accept('cfgReadSeq'))) {
    S.cfgError = '';
    S.cfg = cfgObj;
    if (S.cfg.autorate && S.cfg.autorate.enabled === true) S.autorate = S.cfg.autorate;
    else if (S.cfg.autorate || !got.live) S.autorate = null;
    if (typeof paintAutorateObservation === 'function') paintAutorateObservation();
    got.cfg = true;
  }
  // 聚合包内分项单独缓存。旧接口的分项不能抹掉已经从明细接口读回的新证据。
  var capObj = r.capabilities || r.caps, index = S.hotspot && S.hotspot.ifindex;
  var probeIndex = capObj && (capObj.capabilities || capObj).probe_ifindex;
  if (!otherHotspot && capObj && typeof capObj === 'object' && !(index > 0 && probeIndex > 0 && probeIndex !== index) &&
      (!accept || accept('capsReadSeq'))) {
    applyCapabilitySnapshot(capObj, r.qdisc_caps);
    got.caps = true;
  }
  if (r.alerts && typeof r.alerts === 'object') {
    var snapshot = alertSnapshot(r.alerts, true);
    if (!accept || accept('alertsReadSeq', !snapshot)) {
      applyAlertSnapshot(snapshot);
      got.alerts = !!snapshot;
    }
  }
  var offObj = r.offload_status || r.offload;
  var guardIndex = offObj && (offObj.offload_guard || offObj.guard || {}).ifindex;
  if (!otherHotspot && offObj && typeof offObj === 'object' && !(index > 0 && guardIndex > 0 && guardIndex !== index) &&
      (!accept || accept('offloadReadSeq'))) {
    applyOffloadStatus(offObj);
    if (typeof renderOffloadBanner === 'function') renderOffloadBanner();
    got.offload = true;
  }
  if (r.app_limits && r.app_limits.ok !== false && (Array.isArray(r.app_limits.items) || Array.isArray(r.app_limits)) &&
      (!accept || accept('limitsReadSeq'))) {
    S.appLimitsStale = false;
    S.appLimits = Array.isArray(r.app_limits.items) ? r.app_limits.items : r.app_limits;
    if (S.hiddenOffline) S.hiddenOffline = activeOfflineMarks(S.hiddenOffline);
    if (typeof r.app_limits.include_shared_ips === 'boolean') {
      S.appLimitSharedKnown = true;
      S.appLimitShared = r.app_limits.include_shared_ips === true;
    }
    got.appLimits = true;
  }
  if (r.templates && typeof r.templates === 'object' && (!accept || accept('templatesReadSeq'))) {
    applyTemplates(r.templates);
    got.templates = true;
  }
  var syncRev = otherHotspot ? -1 : S.hotspotRev || 0;
  if (typeof v6IngestVectorSync === 'function') {
    try { v6IngestVectorSync(r, syncRev); } catch (_) {}
  } else {
    S.pendingVectorSync = r;
    S.pendingVectorHotspotRev = syncRev;
  }
  return got;
}

function loadVectorSync(params, guardGen) {
  if (S.vectorSyncState === 'unsupported') {
    var uErr = new Error('vector_sync unsupported');
    uErr.status = 404;
    uErr.isVectorSyncUnsupported = true;
    return Promise.reject(uErr);
  }
  var accept = statusReader(guardGen);
  var stale = function () { return { got: {}, stale: true, live: S.live }; };
  return api.get(V6_SYNC_PATH, params || null, { timeout: 8000 }).then(function (r) {
    if (!accept('vectorReadSeq')) return stale();
    var got = applyVectorSyncPayload(r, accept);
    if (got.stale) return stale();
    if (!got.live) throw new Error('聚合快照缺少有效的实时状态');
    S.vectorSyncState = 'supported';
    S.vectorRetryAt = 0;
    S.coreSyncErr = '';
    return { raw: r, got: got, live: S.live };
  }).catch(function (e) {
    if (!accept('vectorReadSeq')) return stale();
    // HNC-05: 失败 / 旧版不支持一律不得沿用旧健康数据冒充新鲜观测(观测时间不续期, 自然过期)。
    S.coreSyncErr = String((e && (e.message || e.error)) || e || 'vector_sync failed');
    S.coreSyncErrAt = Date.now();
    if (e && (e.status === 404 || e.status === 405 || e.status === 501)) {
      S.vectorSyncState = 'unsupported';
      e.isVectorSyncUnsupported = true;
      S.bulkheads = null;
      S.workLanes = null;
      S.coreSnap = null;
      S.coreHealthy = null;
    }
    throw e;
  });
}

if (typeof window !== 'undefined' && typeof window.openV6Subtab !== 'function') {
  window.openV6Subtab = function (tab, opts) {
    window.__pendingV6Subtab = { tab: tab || 'escort', opts: opts || null };
    if (typeof go === 'function') go('vector');
  };
}
