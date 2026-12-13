/* HNC WebUI · main.js —— 页面切换、底栏液态玻璃透镜、主题切换、事件委托、轮询、启动(最后加载) */
'use strict';

/* ═════════════════════ 页面切换(方向感知 + 弹簧) ═════════════════════ */
var ORDER = ['devices', 'apps', 'vector', 'stats', 'settings'];
var vectorPlaceholder = document.querySelector('script[data-hnc-src^="js/vector_v6.js?"]');
var vectorLoad = null;

function ensureVectorScript() {
  if (!vectorPlaceholder || window.HNCVectorV6) return Promise.resolve();
  if (vectorLoad) return vectorLoad;
  vectorLoad = new Promise(function (resolve, reject) {
    var script = document.createElement('script');
    script.src = vectorPlaceholder.getAttribute('data-hnc-src');
    function failed() {
      script.remove();
      reject(new Error('智能护航资源加载失败，点标签重试'));
    }
    script.onerror = failed;
    script.onload = function () {
      if (!window.HNCVectorV6) { failed(); return; }
      resolve();
    };
    document.head.appendChild(script);
  }).then(function () {
    if (S.pendingVectorSync) {
      var snapshot = S.pendingVectorSync;
      delete S.pendingVectorSync;
      v6IngestVectorSync(snapshot);
    }
    if (S.booted) v6BootInit();
    if (S.page === 'devices') v6RefreshDevicesBannerDom();
  }).catch(function (error) {
    vectorLoad = null;
    throw error;
  });
  return vectorLoad;
}

var RENDER = {
  devices: renderDevices,
  apps: renderApps,
  vector: function (anim1) { if (typeof renderVectorPage === 'function') renderVectorPage(anim1); },
  stats: renderStats,
  settings: renderSettings
};
function onEnter(name) {
  var syncPrismPage = function () {
    if (S.style === 'liquid' && S.lgVariant === 'prism' && typeof rebindHyaliteTargets === 'function') rebindHyaliteTargets();
    scheduleWpSceneSync();
  };
  if (name === 'devices') { paintHero(true); loadOnlineHours(); loadUsage(); if (typeof v6RefreshSummarySilent === 'function') v6RefreshSummarySilent(); syncPrismPage(); }
  if (name === 'apps') loadApps().then(function () { if (S.page === 'apps') { renderApps(false); syncPrismPage(); } });
  if (name === 'vector') {
    if (vectorPlaceholder && !window.HNCVectorV6) {
      ensureVectorScript().then(function () {
        if (S.page === 'vector') { RENDER.vector(false); onEnter('vector'); }
      }).catch(function (err) { if (S.page === 'vector') toast(errText(err), 'err'); });
      return;
    }
    if (typeof onEnterVectorPage === 'function') onEnterVectorPage();
    syncPrismPage();
  }
  if (name === 'stats') { afterAseg(); syncPrismPage(); loadUsage().then(function () { var rk = $('#pu-dev-rank'); if (rk && typeof hsMonthRankHtml === 'function') rk.innerHTML = hsMonthRankHtml(); scheduleWpSceneSync(); }); }
  if (name === 'settings') loadSettingsData().then(function () { if (S.page === 'settings') { renderSettings(false); syncPrismPage(); } if (S.cfg.clsact_bpf_mode === 'on' && !S.clsact) clsactCheck(true); });
  schedulePoll(50);
}
var enterT = 0;
function markTabBtn(name) {
  $$('#tabs [data-tab]').forEach(function (el) {
    var on = el.getAttribute('data-tab') === name;
    el.classList.toggle('on', on);
    el.setAttribute('aria-selected', String(on));
    el.tabIndex = on ? 0 : -1;
  });
}
function go(name) {
  if (ORDER.indexOf(name) < 0) return;
  markTabBtn(name);
  if (name === S.page) {
    if (name === 'vector' && vectorPlaceholder && !window.HNCVectorV6) onEnter(name);
    $('#p-' + name).scrollTo({ top: 0, behavior: motionOn() ? 'smooth' : 'auto' });
    syncTab(name);
    if (name === 'apps' && typeof paintAppsDot === 'function') paintAppsDot();
    scheduleWpSceneSync();
    return;
  }
  var from = $('#p-' + S.page), to = $('#p-' + name);
  S.page = name; closeDD(); syncTab(name); LS.set('hnc6.page', name); navSync();
  to.classList.add('on'); from.classList.remove('on');
  if (!to.firstElementChild) {
    RENDER[name](false);
  } else {
    placeSegs(to);
  }
  if (name === 'apps' && typeof paintAppsDot === 'function') paintAppsDot();
  if (S.style === 'liquid' && S.lgVariant === 'prism' && typeof rebindHyaliteTargets === 'function') {
    rebindHyaliteTargets();
  }
  scheduleWpSceneSync();
  // v5.35 升级: 严禁对 .page 本身施加位移或半透明组隔离(彻底保护子层 .glass backdrop-filter 采样根与零水平漂移)
  if (typeof runPageEnterFx === 'function') runPageEnterFx(to);
  clearTimeout(enterT);
  enterT = setTimeout(function () { onEnter(name); }, 90);
}

/* ═════════════════════ 底栏: 微信 / iOS 26 液态玻璃滑动膨胀放大折射引擎 + 根治卡片展开乱滑 ═════════════════════ */
var TABS = [['devices', '设备', 'dev'], ['apps', '应用', 'apps'], ['vector', '护航', 'vector'], ['stats', '分析', 'stats'], ['settings', '设置', 'gear']];
try { document.documentElement.style.setProperty('--tab-n', String(TABS.length)); } catch (_) {}
function buildTabItems(filled) {
  return TABS.map(function (t) {
    var ic = typeof tabSvg === 'function' ? tabSvg(t[2], filled) : ico(t[2]);
    var dotHtml = (t[0] === 'apps' ? '<span class="dot" hidden></span>' : (t[0] === 'vector' ? '<span class="dot v6-tab-dot" hidden></span>' : ''));
    return '<div class="tab" role="' + (filled ? 'presentation' : 'tab') + '" tabindex="-1" data-tab="' + t[0] + '">' + ic + t[1] + dotHtml + '</div>';
  }).join('');
}
$('#tabs').innerHTML = buildTabItems(false);
$('#lens-in').innerHTML = buildTabItems(true);
var bar = $('#tabbar'), lens = $('#lens'), lensIn = $('#lens-in'), tabsEl = $('#tabs');
var L = { x: 6, v: 0, tx: 6, s: 1, sv: 0, ts: 1, drag: false, down: false, hitIdx: 0, raf: 0, last: 0, gx: 0, moved: 0, fx0: 0, fx: 0, ft: 0, fv: 0, lockT: 0 };
function lensPhys() {
  return (typeof themePhys === 'function' ? themePhys() : { mode: 'default', lens: { k: 960, c: 62, dk: 1160, dc: 68, sk: 980, sc: 63, tapV: -.38, dragS: 1.08, maxSp: .12, dragSp: .16, sqRatio: .28, wallBounce: .18, rigid: false } }).lens;
}
function pulseCyberLens() {
  if (!lens || !motionOn() || (typeof motionTheme === 'function' && motionTheme() !== 'cyber')) return;
  lens.classList.remove('cy-lens-lock');
  void lens.offsetWidth;
  lens.classList.add('cy-lens-lock');
  clearTimeout(L.lockT);
  L.lockT = setTimeout(function () { lens.classList.remove('cy-lens-lock'); }, 150);
}
function tabGeom() {
  /* 使用不受入场 navPop scale(.9) 缩放污染的布局盒尺寸，彻底根治第 5 个 Tab「设置」被透镜裁半边问题 */
  var padL = tabsEl.offsetWidth > 0 ? Math.max(0, tabsEl.offsetLeft) : 5;
  var totalW = tabsEl.offsetWidth > 0 ? tabsEl.offsetWidth : Math.max(160, bar.clientWidth - padL * 2);
  var w = totalW / TABS.length;
  var minX = padL, maxX = padL + (TABS.length - 1) * w;
  return { padL: padL, w: w, totalW: totalW, minX: minX, maxX: maxX };
}
function hitTabIdx(clientX, g) {
  g = g || tabGeom();
  var tr = tabsEl.getBoundingClientRect();
  var slotScreenW = tr.width > 0 ? (tr.width / TABS.length) : g.w;
  return clamp(Math.floor((clientX - tr.left) / slotScreenW), 0, TABS.length - 1);
}
function slotW() { return tabGeom().w; }
function layoutLens() {
  var g = tabGeom();
  lens.style.width = g.w.toFixed(2) + 'px';
  if (lensIn) lensIn.style.width = g.totalW.toFixed(2) + 'px';
  var curIdx = Math.max(0, ORDER.indexOf(S.page));
  L.tx = g.padL + curIdx * g.w;
  if (!L.drag && !L.raf) { L.x = L.tx; paintLens(); }
}
function paintLens() {
  var g = tabGeom(), lp = lensPhys();
  var dragOver = lp.rigid ? 0 : 6;
  var px = L.drag ? clamp(L.x, g.minX - dragOver, g.maxX + dragOver) : clamp(L.x, g.minX, g.maxX);
  var relX = px - g.padL;
  // 动态挖空底层轮廓标签，让液态透镜内部的放大实心折射层独享视野，绝不重影
  tabsEl.style.setProperty('--ml', Math.max(0, relX + 2).toFixed(1) + 'px');
  tabsEl.style.setProperty('--mr', Math.min(g.totalW, relX + g.w - 2).toFixed(1) + 'px');

  var sxs = 1, sys = 1;
  if (!lp.rigid && motionOn() && !(typeof lowFx === 'function' && lowFx())) {
    var capSp = L.drag ? Math.max(.14, lp.dragSp) : Math.max(.08, lp.maxSp);
    var rawSp = capSp > 0 ? Math.min(Math.abs(L.v) / (L.drag ? 2400 : 2800), capSp) : 0;
    var pressInflateX = L.drag ? 1.14 : L.down ? 1.08 : 1.0;
    var pressInflateY = L.drag ? 1.26 : L.down ? 1.15 : 1.0;
    sxs = L.s * pressInflateX * (1 + rawSp * .65);
    sys = L.s * pressInflateY * (1 - rawSp * .22);
    var tilt = clamp(L.v / 1700, -1, 1);
    lens.style.setProperty('--lens-v', rawSp.toFixed(3));
    lens.style.setProperty('--lens-tilt', tilt.toFixed(3));
  } else {
    lens.style.setProperty('--lens-v', '0');
    lens.style.setProperty('--lens-tilt', '0');
  }
  lens.style.transform = 'translate3d(' + px.toFixed(2) + 'px,0,0) scale(' + sxs.toFixed(4) + ',' + sys.toFixed(4) + ')';
  if (lensIn) {
    // 反向平移以锁定世界坐标系下的 4 个标签位置，同时抵消外层椭圆非等比形变以保持字体不拉伸
    var invX = 1 / Math.max(.7, sxs), invY = 1 / Math.max(.7, sys);
    var mag = L.drag ? 1.13 : L.down ? 1.08 : 1.02;
    lensIn.style.transformOrigin = (relX + g.w * .5).toFixed(1) + 'px 50%';
    lensIn.style.transform = 'translate3d(' + (-relX).toFixed(2) + 'px,0,0) scale(' + (invX * mag).toFixed(4) + ',' + (invY * mag).toFixed(4) + ')';
  }
}
function stepLens(t) {
  var dt = L.last ? Math.min(.030, (t - L.last) / 1000) : 1 / 120; L.last = t;
  var lp = lensPhys(), k = L.drag ? lp.dk : lp.k, c = L.drag ? lp.dc : lp.c, n = 6, h = dt / n, g = tabGeom();
  for (var i = 0; i < n; i++) {
    L.v += (-k * (L.x - L.tx) - c * L.v) * h; L.x += L.v * h;
    if (lp.rigid) { L.s = 1; L.sv = 0; }
    else { L.sv += (-lp.sk * (L.s - L.ts) - lp.sc * L.sv) * h; L.s += L.sv * h; }
  }
  if (!L.drag) {
    if (L.x < g.minX) {
      if (lp.wallBounce && L.v < -45) L.sv -= Math.min(.45, Math.abs(L.v) / 1050) * lp.wallBounce;
      L.x = g.minX; if (L.v < 0) L.v = 0;
    } else if (L.x > g.maxX) {
      if (lp.wallBounce && L.v > 45) L.sv -= Math.min(.45, Math.abs(L.v) / 1050) * lp.wallBounce;
      L.x = g.maxX; if (L.v > 0) L.v = 0;
    }
  }
  paintLens();
  if (!L.down && !L.drag && Math.abs(L.x - L.tx) < .18 && Math.abs(L.v) < 2.2 && Math.abs(L.s - L.ts) < .0018 && Math.abs(L.sv) < .018) {
    L.x = L.tx; L.v = 0; L.s = L.ts; L.sv = 0; paintLens(); L.raf = 0; L.last = 0; return;
  }
  L.raf = requestAnimationFrame(stepLens);
}
function kick() { if (!motionOn()) { L.x = L.tx; L.s = L.ts; L.v = L.sv = 0; paintLens(); return; } if (!L.raf) { L.last = 0; L.raf = requestAnimationFrame(stepLens); } }
function idxAtX(x, g) { g = g || tabGeom(); return clamp(Math.round((x - g.padL) / g.w), 0, TABS.length - 1); }
function localLensX(e, g) { g = g || tabGeom(); var r = bar.getBoundingClientRect(); var sx = bar.offsetWidth > 0 ? (r.width / bar.offsetWidth) : 1; return (e.clientX - r.left) / (sx || 1) - (bar.clientLeft || 0) - g.w / 2; }
bar.addEventListener('pointerdown', function (e) {
  if (e.button != null && e.button !== 0) return;
  e.preventDefault();
  try { bar.setPointerCapture(e.pointerId); } catch (_) {}
  var g = tabGeom(), x = localLensX(e, g), hit = hitTabIdx(e.clientX, g);
  L.down = true; L.drag = false; L.hitIdx = hit; L.moved = 0; L.fx0 = L.fx = x; L.ft = performance.now(); L.fv = 0;
  L.gx = Math.abs(x - L.x) < g.w * .55 ? L.x - x : 0;
  bar.classList.add('pressing');
  L.tx = g.padL + hit * g.w;
  markTabBtn(TABS[hit][0]);
  var lp = lensPhys();
  if (motionOn() && fxOn('press') && !(typeof lowFx === 'function' && lowFx())) {
    if (lp.rigid) pulseCyberLens();
    else { L.sv = 0.22; kick(); }
  } else paintLens();
});
bar.addEventListener('pointermove', function (e) {
  if (!L.down) return;
  var g = tabGeom(), fx = localLensX(e, g), lp = lensPhys();
  var now = performance.now(), dt = Math.max(1, now - L.ft);
  L.fv = L.fv * .4 + (fx - L.fx) / dt * 1000 * .6; L.fx = fx; L.ft = now;
  L.moved = Math.max(L.moved, Math.abs(fx - L.fx0));
  if (!L.drag) {
    if (L.moved < 6) return;
    L.drag = true; L.ts = 1.03; bar.classList.add('drag');
  }
  var dragPad = lp.rigid ? 0 : 6;
  var raw = clamp(fx + L.gx, g.minX - dragPad, g.maxX + dragPad);
  var prev = idxAtX(L.tx, g), cur = idxAtX(raw, g); L.tx = raw;
  if (cur !== prev) {
    markTabBtn(TABS[cur][0]);
    pulseCyberLens();
    if (typeof haptic === 'function') haptic(6);
  }
  kick();
});
function releaseLens(e) {
  if (!L.down) return;
  var wasDrag = L.drag;
  L.down = false; L.drag = false; bar.classList.remove('drag', 'pressing');
  var g = tabGeom(), i;
  if (!wasDrag || L.moved < 6) {
    i = e && e.clientX != null && e.type !== 'pointercancel'
      ? hitTabIdx(e.clientX, g)
      : L.hitIdx;
  } else {
    var fv = performance.now() - L.ft < 120 ? L.fv : 0, af = Math.abs(fv);
    var fling = af > 700 ? (fv > 0 ? 1 : -1) * Math.min(g.w * .45, (af - 700) * .05) : 0;
    i = idxAtX(L.tx + fling, g);
  }
  var prevIdx = ORDER.indexOf(S.page);
  L.tx = g.padL + i * g.w; L.ts = 1;
  if (i !== prevIdx) pulseCyberLens();
  markTabBtn(TABS[i][0]);
  kick(); go(TABS[i][0]);
}
bar.addEventListener('pointerup', releaseLens);
bar.addEventListener('pointercancel', releaseLens);
function syncTab(name, instant) {
  var g = tabGeom(), idx = Math.max(0, ORDER.indexOf(name));
  markTabBtn(name); L.tx = g.padL + idx * g.w; L.ts = 1;
  if (instant) { L.x = L.tx; L.v = 0; L.s = 1; L.sv = 0; paintLens(); } else kick();
}
if (typeof ResizeObserver === 'function') {
  try { new ResizeObserver(function () { layoutLens(); if (typeof refreshHyaliteTargets === 'function') refreshHyaliteTargets(); }).observe(bar); } catch (_) {}
}
bar.addEventListener('animationend', function (e) { if (e.target === bar) { layoutLens(); if (typeof refreshHyaliteTargets === 'function') refreshHyaliteTargets(); } });
/* v5.38.0 根治乱滑: 展开设备卡(.dev)绝不因卡片总高超出底栏而强制大幅滚走页面，仅当卡片标题头本身被底栏遮挡时微调 */
function ensureAboveTabbar(el) {
  if (!el || !bar) return;
  if (el.classList && el.classList.contains('dev')) {
    var hdr = $('.dev-h', el);
    if (!hdr) return;
    var hr = hdr.getBoundingClientRect(), br0 = bar.getBoundingClientRect();
    if (hr.bottom > br0.top - 8) {
      var pg0 = $('#p-' + S.page);
      if (pg0) pg0.scrollBy({ top: Math.min(120, hr.bottom - br0.top + 28), behavior: motionOn() ? 'smooth' : 'auto' });
    }
    return;
  }
  var waitMs = !motionOn() ? 30 : (typeof themePhys === 'function' ? themePhys().foldMs : 220);
  setTimeout(function () {
    var pg = $('#p-' + S.page); if (!pg) return;
    var er = el.getBoundingClientRect(), br = bar.getBoundingClientRect();
    var overlap = er.bottom - (br.top - 16);
    var maxUp = Math.min(320, Math.max(0, er.top - 76));
    if (overlap > 0 && maxUp > 0) pg.scrollBy({ top: Math.min(overlap, maxUp), behavior: motionOn() ? 'smooth' : 'auto' });
  }, waitMs);
}

/* ═══ 顶栏热点手机本机 5G-A / Wi-Fi 7 MLO 全频段实时胶囊与双轨样条波形·四维干扰诊断弹层 ═══ */
var _sigClientHist = [];
var _sigHistKey = '';
var _sigPollT = 0;
var _sigPollBusy = false;
var _sigTechFoldOpen = false;
var _sigPressing = false;
var _sigPressStartAt = 0;
var _sigPressEndAt = 0;
var _sigPressAutoResetT = 0;
var _sigDeferT = 0;
var _sigPressGuardsBound = false;
var _SIG_PILL_Q_CLS = ['q-excellent', 'q-good', 'q-fair', 'q-weak', 'q-critical', 'q-unknown'];

var SIG_REASON_ZH = {
  pending_first_sample: '后台信号探针正在执行首次异步采样，请稍候刷新',
  no_upstream: '当前未检测到可用蜂窝或 Wi-Fi 上游连接',
  airplane_mode: '手机当前处于飞行模式，无线电已关闭',
  modem_unavailable: '基带服务暂未就绪或未上报有效信号单元',
  sim_absent: '未检测到有效 SIM 卡或上网卡槽未激活',
  permission_denied: '系统服务读取受限，无法获取基站射频参数',
  dumpsys_timeout: '系统 telephony 服务响应超时，已跳过阻塞采样'
};

function clearSignalClientHistory() {
  _sigClientHist = [];
  _sigHistKey = '';
}
window.clearSignalClientHistory = clearSignalClientHistory;

function _sigCtxKeyOf(s) {
  var simFlag = Boolean((s && s.sim) || (S.live && (S.live.sim || S.live.sim_active)) || (S.sim && S.sim.enabled));
  var modeStr = s && s.mode ? String(s.mode) : '';
  var slotStr = s && s.slot ? String(s.slot) : '';
  var subStr = s && s.sub_id ? String(s.sub_id) : '';
  var wifiTag = s ? String(s.bssid_tag || s.ssid || '') : '';
  return (simFlag ? 'sim' : 'real') + '|' + modeStr + '|' + slotStr + '|' + subStr + '|' + wifiTag;
}

function _sigSyncContext(sig) {
  var nk = _sigCtxKeyOf(sig);
  if (_sigHistKey && _sigHistKey !== nk) {
    _sigClientHist = [];
  }
  if (sig && (sig.mode || sig.available)) {
    _sigHistKey = nk;
  }
}

function _sigValidDbm(v) {
  if (v === null || v === undefined || v === '' || typeof v === 'boolean') return false;
  var n = Number(v);
  return isFinite(n) && n <= -15 && n >= -150;
}

function rsrpTone(val, isWifi) {
  if (!_sigValidDbm(val)) return '';
  var v = Number(val);
  if (isWifi) {
    if (v >= -68) return 'is-ok';
    if (v >= -77) return '';
    if (v >= -85) return 'is-warn';
    return 'is-bad';
  }
  if (v >= -95) return 'is-ok';
  if (v >= -108) return '';
  if (v >= -115) return 'is-warn';
  return 'is-bad';
}
window.rsrpTone = rsrpTone;

function _sigRsrpLabel(val, isWifi, rawLbl) {
  if (!_sigValidDbm(val)) return rawLbl || '待采样';
  var v = Number(val);
  if (isWifi) {
    return v >= -58 ? '极强' : v >= -68 ? '良好' : v >= -77 ? '一般' : v >= -85 ? '偏弱' : '极弱';
  }
  return rawLbl || (v >= -85 ? '极强' : v >= -95 ? '良好' : v >= -105 ? '一般' : v >= -115 ? '偏弱' : '极弱');
}

function _sigHasSinr(s, isWifi) {
  if (!s || s.has_sinr === false) return false;
  if (s.has_sinr === true) {
    return s.sinr_db === undefined || (typeof s.sinr_db === 'number' && isFinite(s.sinr_db)) || (s.sinr_db != null && isFinite(Number(s.sinr_db)));
  }
  if (isWifi && !_sigValidDbm(s.wifi_noise_dbm) && s.sinr_db === 0) return false;
  return typeof s.sinr_db === 'number' && isFinite(s.sinr_db) && (s.sinr_db !== 0 || s.has_sinr !== false);
}

function _sigHasRsrq(s, isWifi) {
  if (!s || isWifi || s.has_rsrq === false) return false;
  if (s.has_rsrq === true) {
    return s.rsrq_db === undefined || (typeof s.rsrq_db === 'number' && isFinite(s.rsrq_db)) || (s.rsrq_db != null && isFinite(Number(s.rsrq_db)));
  }
  return typeof s.rsrq_db === 'number' && isFinite(s.rsrq_db) && (s.rsrq_db !== 0 || s.has_rsrq !== false);
}

function _sigNormPoint(pt, isWifiFallback, rttFallback) {
  if (!pt || typeof pt !== 'object') return null;
  var ts = Math.round(num(pt.ts, 0));
  if (!(ts > 0)) return null;
  var rsrp = _sigValidDbm(pt.rsrp_dbm) ? Math.round(Number(pt.rsrp_dbm)) : 0;
  var wrssi = _sigValidDbm(pt.wifi_rssi_dbm) ? Math.round(Number(pt.wifi_rssi_dbm)) : 0;
  var hasSinr = pt.has_sinr === false
    ? false
    : (pt.has_sinr === true
      ? (pt.sinr_db === undefined || (pt.sinr_db != null && isFinite(Number(pt.sinr_db))))
      : ((!isWifiFallback || Number(pt.sinr_db) !== 0) && typeof pt.sinr_db === 'number' && isFinite(pt.sinr_db) && (pt.sinr_db !== 0 || pt.has_sinr !== false)));
  var hasPci = pt.has_pci === true || (pt.pci != null && Number(pt.pci) > 0);
  return {
    ts: ts,
    rsrp_dbm: rsrp,
    wifi_rssi_dbm: wrssi,
    sinr_db: hasSinr ? Math.round(num(pt.sinr_db, 0)) : 0,
    has_sinr: !!hasSinr,
    rsrq_db: pt.rsrq_db != null && isFinite(Number(pt.rsrq_db)) ? Math.round(Number(pt.rsrq_db)) : 0,
    pci: hasPci ? Math.round(num(pt.pci, 0)) : 0,
    has_pci: !!hasPci,
    band: String(pt.band || ''),
    rtt_ms: num(pt.rtt_ms, num(rttFallback, 0))
  };
}

function ingestSignalSample(sig) {
  if (sig && typeof sig === 'object') _sigSyncContext(sig);
  if (!sig || typeof sig !== 'object' || !sig.available) return _sigClientHist;
  var arRaw = S.autorate || (S.cfg && S.cfg.autorate);
  var ar = (arRaw && arRaw.enabled === true) ? arRaw : {};
  var rttFb = num(ar.rtt_ms, 0);
  var isWifi = sig.mode === 'wifi_sta';
  var map = {};
  var i, p, np;
  for (i = 0; i < _sigClientHist.length; i++) {
    p = _sigClientHist[i];
    if (p && p.ts > 0) map[p.ts] = p;
  }
  if (Array.isArray(sig.history)) {
    for (i = 0; i < sig.history.length; i++) {
      np = _sigNormPoint(sig.history[i], isWifi, 0);
      if (np) map[np.ts] = np;
    }
  }
  var curTs = Math.round(num(sig.updated_at, 0));
  if (curTs > 0 && (_sigValidDbm(sig.rsrp_dbm) || _sigValidDbm(sig.wifi_rssi_dbm))) {
    var curHasSinr = _sigHasSinr(sig, isWifi);
    var curHasPci = !isWifi && (sig.has_pci === true || num(sig.pci, 0) > 0);
    var curPt = _sigNormPoint({
      ts: curTs,
      rsrp_dbm: sig.rsrp_dbm,
      wifi_rssi_dbm: sig.wifi_rssi_dbm,
      sinr_db: curHasSinr ? num(sig.sinr_db, 0) : 0,
      has_sinr: curHasSinr,
      rsrq_db: sig.rsrq_db,
      pci: sig.pci,
      has_pci: curHasPci,
      band: sig.band || sig.band_combo || '',
      rtt_ms: rttFb
    }, isWifi, rttFb);
    if (curPt) map[curPt.ts] = curPt;
  }
  var keys = Object.keys(map).map(function (k) { return Number(k); }).filter(function (n) { return isFinite(n) && n > 0; }).sort(function (a, b) { return a - b; });
  if (keys.length) {
    var maxTs = keys[keys.length - 1];
    keys = keys.filter(function (n) { return n >= maxTs - 600; });
  }
  if (keys.length > 60) keys = keys.slice(keys.length - 60);
  _sigClientHist = keys.map(function (k) { return map[k]; });
  return _sigClientHist;
}

function _mergeSigHistory(sig) {
  if (sig && typeof sig === 'object') _sigSyncContext(sig);
  if (sig && sig.available) ingestSignalSample(sig);
  return _sigClientHist.slice();
}

function _svgCoord(v, fb) {
  var n = Number(v);
  return isFinite(n) ? Number(n.toFixed(1)) : fb;
}

function _sigMonotoneCubicD(coords) {
  var n = coords ? coords.length : 0;
  if (!n) return '';
  if (n === 1) return 'M ' + coords[0][0] + ',' + coords[0][1];
  var dx = new Array(n - 1), sl = new Array(n - 1);
  var i;
  for (i = 0; i < n - 1; i++) {
    dx[i] = Math.max(0.1, coords[i + 1][0] - coords[i][0]);
    sl[i] = (coords[i + 1][1] - coords[i][1]) / dx[i];
  }
  var tg = new Array(n);
  tg[0] = sl[0];
  tg[n - 1] = sl[n - 2];
  for (i = 1; i < n - 1; i++) {
    if (sl[i - 1] * sl[i] <= 0) {
      tg[i] = 0;
    } else {
      var avg = (sl[i - 1] + sl[i]) * 0.5;
      var lim = 3 * Math.min(Math.abs(sl[i - 1]), Math.abs(sl[i]));
      tg[i] = clamp(avg, -lim, lim);
    }
  }
  var d = 'M ' + coords[0][0] + ',' + coords[0][1];
  for (i = 0; i < n - 1; i++) {
    var h3 = dx[i] / 3;
    var c1x = _svgCoord(coords[i][0] + h3, coords[i][0]);
    var c1y = _svgCoord(coords[i][1] + tg[i] * h3, coords[i][1]);
    var c2x = _svgCoord(coords[i + 1][0] - h3, coords[i + 1][0]);
    var c2y = _svgCoord(coords[i + 1][1] - tg[i + 1] * h3, coords[i + 1][1]);
    d += ' C ' + c1x + ',' + c1y + ' ' + c2x + ',' + c2y + ' ' + coords[i + 1][0] + ',' + coords[i + 1][1];
  }
  return d;
}

function sigShortCarrier(sig) {
  if (!sig) return '';
  if (sig.carrier_short) return sig.carrier_short;
  var c = String(sig.carrier || '');
  if (/广电|BROADNET|CBN/i.test(c)) return '广电';
  if (/移动|MOBILE|CMCC/i.test(c)) return '移动';
  if (/联通|UNICOM|CUCC/i.test(c)) return '联通';
  if (/电信|TELECOM|CTCC|CHN-CT/i.test(c)) return '电信';
  return c.length <= 4 ? c : '';
}

function _sigIsWifiMlo(sig, isWifi) {
  if (!isWifi || !sig) return false;
  if (sig.is_mlo === true || sig.mlo_active === true) return true;
  if (Array.isArray(sig.mlo_links) && sig.mlo_links.length >= 2) return true;
  if (Array.isArray(sig.carriers) && sig.carriers.length >= 2) return true;
  return false;
}

function sigFallbackTrait(band, combo, bw, isWifi, sig) {
  if (isWifi) {
    var wGen = sig && sig.wifi_gen ? (String(sig.wifi_gen) + ' · ') : '';
    var bwSuffix = bw > 0 ? ('（' + bw + 'MHz 频宽）') : '';
    if (_sigIsWifiMlo(sig, true)) {
      return wGen + 'MLO 多链路并发聚合 ' + (combo || band || '') + bwSuffix + ' · 高低频协同并发，兼顾超高速吞吐与穿墙抗抖动';
    }
    if (/6GHz/i.test(String(combo || band || ''))) return wGen + '6GHz 超宽信道' + bwSuffix + ' · 干扰极少网速快，隔墙衰减略明显';
    if (/5GHz/i.test(String(combo || band || ''))) return wGen + '5GHz 高速频段' + bwSuffix + ' · 信道干净网速快，隔墙衰减略明显';
    return wGen + '2.4GHz 穿墙频段' + bwSuffix + ' · 覆盖距离远，易受同频蓝牙或邻居家路由干扰';
  }
  var b = String(combo || band || '');
  var bwTxt = bw > 0 ? ('（' + bw + 'MHz）') : '';
  if (/n41.*n28|n28.*n41/.test(b)) return '5G-A 黄金高低频双载波聚合 ' + b + bwTxt + ' · 兼顾 2.6GHz 百兆极速与 700MHz 强穿墙稳连接';
  if (/n78\+n78/.test(b)) return '5G-A 3.5GHz 双百兆载波聚合 ' + b + bwTxt + ' · 电联旗舰满血高速通道';
  if (/n28|B28|B5|B8|n5|n8/.test(b)) return '700–900MHz 黄金低频穿墙频段' + bwTxt + ' · 室内深处与电梯信号稳，单载波峰值适中';
  if (/n41/.test(b)) return '2.6GHz 移动/广电主力高速频段' + bwTxt + ' · 兼顾百兆大带宽吞吐与城区室内覆盖';
  if (/n78|n77/.test(b)) return '3.5GHz 电信/联通主力高速频段' + bwTxt + ' · 容量大网速极快，隔两堵墙略有衰减';
  if (/n79/.test(b)) return '4.9GHz 高频超大容量频段' + bwTxt + ' · 商圈场馆高速专道，穿墙能力偏弱';
  if (/n1|B1|n3|B3/.test(b)) return '1.8–2.1GHz 中频均衡频段' + bwTxt + ' · 覆盖距离与上下行均衡稳定';
  return b ? ('当前工作频段 ' + b + bwTxt) : '';
}

function _sigEffectiveQuality(sig, isWifi, dbm) {
  var q = (sig && sig.quality) ? String(sig.quality) : 'good';
  if (isWifi && _sigValidDbm(dbm)) {
    var v = Number(dbm);
    if (v < -85) return 'critical';
    if (v < -77 && (q === 'excellent' || q === 'good' || q === 'fair')) return 'weak';
    if (v < -68 && q === 'excellent') return 'good';
  }
  return q;
}

function paintSignalPill() {
  var btn = $('#sig-pill'); if (!btn) return;
  var sig = S.signal;
  if (!sig || !sig.available) {
    if (!btn.hidden) { btn.hidden = true; btn._sigPillKey = ''; }
    return;
  }
  if (btn.hidden) btn.hidden = false;
  var isWifi = sig.mode === 'wifi_sta';
  var dbm = isWifi ? sig.wifi_rssi_dbm : sig.rsrp_dbm;
  var q = _sigEffectiveQuality(sig, isWifi, dbm);
  var isMlo = _sigIsWifiMlo(sig, isWifi);
  var dRat = sig.display_rat || (sig.is_5ga ? '5G-A' : (isWifi ? ((sig.wifi_gen || 'Wi-Fi') + (isMlo && String(sig.wifi_gen || '').indexOf('MLO') < 0 ? ' MLO' : '')) : (sig.rat || '5G')));
  var cShort = isWifi ? '' : sigShortCarrier(sig);
  var bandVal = sig.band_combo && (sig.is_5ga || isMlo) ? sig.band_combo : sig.band;
  var bandShort = bandVal ? (' · ' + bandVal) : '';
  var labelMain = (cShort ? cShort + ' ' : '') + dRat + bandShort;
  var dbmTxt = _sigValidDbm(dbm) ? (' ' + Math.round(Number(dbm)) + 'dBm') : '';
  var barsNorm = clamp(Math.round(num(sig.bars, 0)), 0, 4);
  var iconKey = barsNorm + '|' + (sig.mode || '');
  var pillKey = q + '|' + iconKey + '|' + labelMain + '|' + dbmTxt;
  if (btn._sigPillKey === pillKey) return;
  btn._sigPillKey = pillKey;

  btn.classList.add('sig-pill', 'press');
  var wantQ = 'q-' + q;
  for (var qi = 0; qi < _SIG_PILL_Q_CLS.length; qi++) {
    var qc = _SIG_PILL_Q_CLS[qi];
    if (qc !== wantQ && btn.classList.contains(qc)) btn.classList.remove(qc);
  }
  if (!btn.classList.contains(wantQ)) btn.classList.add(wantQ);

  var mainEl = btn.querySelector ? btn.querySelector('.sig-pill-txt') : null;
  var unitEl = btn.querySelector ? btn.querySelector('.sig-unit') : null;
  if (mainEl && unitEl && btn._sigIconKey === iconKey) {
    if (mainEl.textContent !== labelMain) mainEl.textContent = labelMain;
    if (unitEl.textContent !== dbmTxt) unitEl.textContent = dbmTxt;
    unitEl.hidden = !dbmTxt;
    return;
  }
  btn._sigIconKey = iconKey;
  btn.innerHTML = cellSvg(barsNorm, sig.mode) + '<span><span class="sig-pill-txt">' + esc(labelMain) + '</span><span class="sig-unit"' + (dbmTxt ? '' : ' hidden') + '>' + esc(dbmTxt) + '</span></span>';
}

function _buildSigCarrierStripHtml(sig, isWifi, combo) {
  if (isWifi) {
    var mloLinks = Array.isArray(sig.mlo_links) && sig.mlo_links.length ? sig.mlo_links : null;
    var wifiCarriers = !mloLinks && Array.isArray(sig.carriers) && sig.carriers.length ? sig.carriers : null;
    var wGen = sig.wifi_gen ? String(sig.wifi_gen) : '';
    if (mloLinks) {
      var hasExplicitPri = mloLinks.some(function (lk) { return lk && lk.is_primary === true; });
      var mloChips = mloLinks.map(function (lk, idx) {
        if (!lk || typeof lk !== 'object') return '';
        var isPri = lk.is_primary === true || (!hasExplicitPri && idx === 0);
        var role = mloLinks.length >= 2
          ? ('MLO ' + (isPri ? '主链' : ('辅链' + (mloLinks.length > 2 ? idx : ''))))
          : ((wGen || 'Wi-Fi') + ' 主信道');
        var segs = [role];
        var lBand = lk.band || lk.net_type || (num(lk.freq_mhz) >= 5925 ? '6GHz' : (num(lk.freq_mhz) >= 4900 ? '5GHz' : (num(lk.freq_mhz) >= 2400 ? '2.4GHz' : '')));
        if (lBand) segs.push(String(lBand));
        var lCh = num(lk.channel, 0);
        if (lCh > 0) segs.push('CH' + Math.round(lCh));
        else if (num(lk.freq_mhz) > 0) segs.push(Math.round(num(lk.freq_mhz)) + 'MHz');
        var lBw = num(lk.bw_mhz, num(lk.bandwidth_mhz, 0));
        if (lBw > 0) segs.push(Math.round(lBw) + 'MHz');
        var lRssi = _sigValidDbm(lk.rssi_dbm) ? lk.rssi_dbm : (_sigValidDbm(lk.wifi_rssi_dbm) ? lk.wifi_rssi_dbm : null);
        if (lRssi != null) segs.push(Math.round(Number(lRssi)) + 'dBm');
        var lRate = num(lk.link_mbps, num(lk.tx_mbps, num(lk.rx_mbps, 0)));
        if (lRate > 0) segs.push(Math.round(lRate) + 'Mbps');
        return '<span class="sig-ca-chip' + (isPri ? ' is-pcc' : '') + '">' + esc(segs.join(' · ')) + '</span>';
      }).filter(Boolean).join('');
      return mloChips ? ('<div class="sig-ca-strip">' + mloChips + '</div>') : '';
    }
    if (wifiCarriers) {
      var hasWcPri = wifiCarriers.some(function (c) { return c && c.is_primary === true; });
      var wcChips = wifiCarriers.map(function (c, idx) {
        if (!c || typeof c !== 'object') return '';
        var isPri = c.is_primary === true || (!hasWcPri && idx === 0);
        var role = wifiCarriers.length >= 2
          ? ('MLO ' + (isPri ? '主链' : ('辅链' + (wifiCarriers.length > 2 ? idx : ''))))
          : ((wGen || 'Wi-Fi') + ' 主信道');
        var segs = [role];
        if (c.band || c.net_type) segs.push(String(c.band || c.net_type));
        var cCh = num(c.channel, num(c.arfcn, 0));
        if (cCh > 0) segs.push('CH' + Math.round(cCh));
        else if (num(c.freq_mhz) > 0) segs.push(Math.round(num(c.freq_mhz)) + 'MHz');
        var cBw = num(c.bw_mhz, num(c.bandwidth_mhz, isPri ? num(sig.bw_mhz, num(sig.bandwidth_mhz, 0)) : 0));
        if (cBw > 0) segs.push(Math.round(cBw) + 'MHz');
        if (_sigValidDbm(c.rssi_dbm)) segs.push(Math.round(Number(c.rssi_dbm)) + 'dBm');
        if (num(c.link_mbps) > 0) segs.push(Math.round(num(c.link_mbps)) + 'Mbps');
        else if (isPri && num(sig.wifi_link_mbps) > 0) segs.push(Math.round(num(sig.wifi_link_mbps)) + 'Mbps');
        return '<span class="sig-ca-chip' + (isPri ? ' is-pcc' : '') + '">' + esc(segs.join(' · ')) + '</span>';
      }).filter(Boolean).join('');
      return wcChips ? ('<div class="sig-ca-strip">' + wcChips + '</div>') : '';
    }
    var topCh = num(sig.channel, num(sig.wifi_channel, 0));
    var topBw = num(sig.bw_mhz, num(sig.bandwidth_mhz, num(sig.total_bw_mhz, 0)));
    if (wGen || sig.band || topCh > 0 || topBw > 0 || num(sig.wifi_link_mbps) > 0) {
      var wSegs = [(wGen || 'Wi-Fi') + ' 主信道'];
      if (sig.band) wSegs.push(String(sig.band));
      if (topCh > 0) wSegs.push('CH' + Math.round(topCh));
      else if (num(sig.freq_mhz) > 0) wSegs.push(Math.round(num(sig.freq_mhz)) + 'MHz');
      if (topBw > 0) wSegs.push(Math.round(topBw) + 'MHz');
      if (num(sig.wifi_link_mbps) > 0) wSegs.push(Math.round(num(sig.wifi_link_mbps)) + 'Mbps');
      return '<div class="sig-ca-strip"><span class="sig-ca-chip is-pcc">' + esc(wSegs.join(' · ')) + '</span></div>';
    }
    return '';
  }

  var list = Array.isArray(sig.carriers) && sig.carriers.length ? sig.carriers.slice() : [];
  if (!list.length && combo) {
    var parts = String(combo).split('+').map(function (s) { return s.trim(); }).filter(Boolean);
    parts.forEach(function (b, idx) {
      list.push({
        is_primary: idx === 0,
        band: b,
        bw_mhz: idx === 0 ? num(sig.bandwidth_mhz, num(sig.bw_mhz, 0)) : 0,
        arfcn: idx === 0 ? num(sig.arfcn, 0) : 0,
        pci: idx === 0 ? num(sig.pci, 0) : 0,
        has_pci: idx === 0 && (sig.has_pci === true || num(sig.pci, 0) > 0)
      });
    });
  }
  if (!list.length) return '';
  var hasCellPri = list.some(function (c) { return c && c.is_primary === true; });
  var chips = list.map(function (c, idx) {
    var isPcc = c.is_primary === true || (!hasCellPri && idx === 0);
    var role = isPcc ? 'PCC 主载波' : ('SCC' + (list.length > 2 ? idx : '') + ' 辅载波');
    var segs = [role];
    if (c.band || c.net_type) segs.push(String(c.band || c.net_type));
    var bw = num(c.bw_mhz, num(c.bandwidth_mhz, 0));
    if (bw > 0) segs.push(Math.round(bw) + 'MHz');
    if (c.has_pci === true || (c.pci != null && c.pci !== '' && num(c.pci, 0) > 0)) {
      segs.push('PCI ' + Math.round(num(c.pci, 0)));
    }
    if (num(c.arfcn, 0) > 0) {
      segs.push('ARFCN ' + Math.round(num(c.arfcn, 0)));
    }
    if (_sigValidDbm(c.rsrp_dbm)) {
      segs.push(Math.round(Number(c.rsrp_dbm)) + 'dBm');
    }
    return '<span class="sig-ca-chip' + (isPcc ? ' is-pcc' : '') + '">' + esc(segs.join(' · ')) + '</span>';
  }).join('');
  return '<div class="sig-ca-strip">' + chips + '</div>';
}

function _buildSigWaveCardHtml(sig, isWifi, curDbm, curSinr) {
  var rawPts = _mergeSigHistory(sig);
  var hasSinrNow = _sigHasSinr(sig, isWifi);
  var validPts = [];
  var i, p, vDbm;
  for (i = 0; i < rawPts.length; i++) {
    p = rawPts[i];
    vDbm = isWifi ? (p.wifi_rssi_dbm || p.rsrp_dbm) : (p.rsrp_dbm || p.wifi_rssi_dbm);
    if (_sigValidDbm(vDbm)) {
      validPts.push({
        ts: num(p.ts, 0),
        dbm: vDbm,
        sinr: num(p.sinr_db, 0),
        has_sinr: Boolean(p.has_sinr),
        pci: p.pci,
        has_pci: p.has_pci,
        band: p.band
      });
    }
  }
  if (!validPts.length && _sigValidDbm(curDbm)) {
    validPts.push({
      ts: Math.round(num(sig.updated_at, 0)),
      dbm: Math.round(Number(curDbm)),
      sinr: Math.round(num(curSinr, 0)),
      has_sinr: hasSinrNow,
      pci: Math.round(num(sig.pci, 0)),
      has_pci: !isWifi && (sig.has_pci === true || num(sig.pci, 0) > 0),
      band: String(sig.band || sig.band_combo || '')
    });
  }

  var minDbm = 0, maxDbm = 0, avgDbm = 0, sumDbm = 0, detHandover = 0;
  if (validPts.length) {
    minDbm = validPts[0].dbm;
    maxDbm = validPts[0].dbm;
    for (i = 0; i < validPts.length; i++) {
      var dVal = validPts[i].dbm;
      if (dVal < minDbm) minDbm = dVal;
      if (dVal > maxDbm) maxDbm = dVal;
      sumDbm += dVal;
      if (i > 0) {
        var prev = validPts[i - 1], cur = validPts[i];
        var withinGap = cur.ts > 0 && prev.ts > 0 && (cur.ts - prev.ts) <= 300;
        var pciChg = cur.has_pci && prev.has_pci && cur.pci !== prev.pci;
        var bandChg = cur.band && prev.band && cur.band !== prev.band;
        if (withinGap && (pciChg || bandChg)) detHandover++;
      }
    }
    avgDbm = Math.round(sumDbm / validPts.length);
  }
  var dispMax = _sigValidDbm(sig.max_dbm) ? Math.round(Number(sig.max_dbm)) : maxDbm;
  var dispAvg = _sigValidDbm(sig.avg_dbm) ? Math.round(Number(sig.avg_dbm)) : avgDbm;
  var dispJitter = sig.jitter_db != null && num(sig.jitter_db, -1) >= 0
    ? Math.round(num(sig.jitter_db, 0))
    : (validPts.length >= 2 ? Math.max(0, Math.round(maxDbm - minDbm)) : 0);
  var handoverCnt = Math.max(detHandover, Math.round(num(sig.handover_count, num(sig.handover_count_5m, 0))));

  var noSinrLegend = isWifi ? '网卡未上报底噪' : '基带未上报 SINR';
  var sinrLegendHtml = hasSinrNow
    ? '<span class="sig-leg-item"><i class="sig-leg-sw is-sinr"></i>' + (isWifi ? '抗干扰信噪比 SNR (dB)' : '抗干扰信噪比 SINR (dB)') + '</span>'
    : '<span class="sig-leg-item" style="color:var(--text-3)"><i class="sig-leg-sw" style="background:var(--text-3);opacity:.38"></i>' + noSinrLegend + '</span>';

  if (validPts.length < 2) {
    var singleMeta = validPts.length === 1 ? ('当前 ' + validPts[0].dbm + 'dBm · 待下一次采样') : '等待有效采样点';
    return {
      handoverCount: handoverCnt,
      jitterDb: dispJitter,
      html: '<div class="sig-wave-card">' +
        '<div class="sig-chart-head">' +
          '<span class="sig-live-badge"><i class="sig-live-dot"></i>2.5s 实时监测</span>' +
          '<span class="sig-chart-meta">' + esc(singleMeta) + '</span>' +
        '</div>' +
        '<div class="note" style="margin:6px 0 4px;padding:24px 12px;text-align:center;border-radius:12px;background:var(--ap-inset)">采样收集中（需至少 2 个采样点生成曲线）</div>' +
        '<div class="sig-chart-legend">' +
          '<span class="sig-leg-item"><i class="sig-leg-sw is-rsrp"></i>信号强度 (dBm)</span>' +
          sinrLegendHtml +
        '</div>' +
      '</div>'
    };
  }

  var curSvgEl = typeof document !== 'undefined' ? $('#sheet-body .sig-wave-svg') : null;
  var sbEl = typeof document !== 'undefined' ? $('#sheet-body') : null;
  var rawW = (curSvgEl && curSvgEl.clientWidth >= 200)
    ? curSvgEl.clientWidth
    : ((sbEl && sbEl.clientWidth >= 230) ? (sbEl.clientWidth - 28) : (((typeof window !== 'undefined' && window.innerWidth) || 390) - 58));
  var W = clamp(Math.round(rawW), 260, 460);
  var H = clamp(Math.round(W * 0.34), 104, 136);
  var padL = 10, padR = 10, plotW = W - padL - padR, topY = 12, botY = H - 12, plotH = botY - topY;
  var refStrong = isWifi ? -58 : -85;
  var refWeak = isWifi ? -77 : -105;
  var domLo = Math.min(isWifi ? -90 : -120, minDbm - 4);
  var domHi = Math.max(isWifi ? -42 : -65, maxDbm + 4);
  var domSpan = Math.max(1, domHi - domLo);
  var yDbm = function (v) {
    var ratio = (num(v, domLo) - domLo) / domSpan;
    ratio = clamp(isFinite(ratio) ? ratio : 0.5, 0, 1);
    return _svgCoord(botY - ratio * plotH, 60);
  };
  var xIdx = function (idx, total) {
    if (total <= 1) return padL + plotW;
    return _svgCoord(padL + (idx / (total - 1)) * plotW, padL);
  };

  var yRefStrong = yDbm(refStrong);
  var yRefWeak = yDbm(refWeak);
  var refLinesSvg =
    '<line x1="' + padL + '" y1="' + yRefStrong + '" x2="' + (W - padR) + '" y2="' + yRefStrong + '" stroke="currentColor" stroke-opacity="0.16" stroke-width="1" stroke-dasharray="3 3"/>' +
    '<text x="' + (padL + 2) + '" y="' + _svgCoord(Math.max(10, yRefStrong - 3), 12) + '" font-size="9" fill="currentColor" opacity="0.48">' + refStrong + 'dBm</text>' +
    '<line x1="' + padL + '" y1="' + yRefWeak + '" x2="' + (W - padR) + '" y2="' + yRefWeak + '" stroke="currentColor" stroke-opacity="0.16" stroke-width="1" stroke-dasharray="3 3"/>' +
    '<text x="' + (padL + 2) + '" y="' + _svgCoord(Math.min(H - 4, yRefWeak - 3), 90) + '" font-size="9" fill="currentColor" opacity="0.48">' + refWeak + 'dBm</text>';

  var handoverSvg = '';
  var rsrpCoords = [];
  for (i = 0; i < validPts.length; i++) {
    var cx = xIdx(i, validPts.length);
    var cy = yDbm(validPts[i].dbm);
    rsrpCoords.push([cx, cy]);
    if (i > 0) {
      var pv = validPts[i - 1], cv = validPts[i];
      var pvWithin = cv.ts > 0 && pv.ts > 0 && (cv.ts - pv.ts) <= 300;
      if (pvWithin && ((cv.has_pci && pv.has_pci && cv.pci !== pv.pci) || (cv.band && pv.band && cv.band !== pv.band))) {
        handoverSvg += '<line x1="' + cx + '" y1="' + topY + '" x2="' + cx + '" y2="' + botY + '" stroke="#FF9500" stroke-width="1.25" stroke-dasharray="3 2" stroke-opacity="0.88"/>';
      }
    }
  }

  var firstC = rsrpCoords[0], lastC = rsrpCoords[rsrpCoords.length - 1];
  var rsrpSplineD = _sigMonotoneCubicD(rsrpCoords);
  var areaD = rsrpSplineD + ' L ' + lastC[0] + ',' + botY + ' L ' + firstC[0] + ',' + botY + ' Z';
  var rsrpSvg =
    '<path d="' + areaD + '" fill="url(#sigRsrpGrad)"/>' +
    '<path fill="none" stroke="#007AFF" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" d="' + rsrpSplineD + '"/>' +
    '<circle cx="' + lastC[0] + '" cy="' + lastC[1] + '" r="3.4" fill="#007AFF" stroke="#ffffff" stroke-width="1.5"/>';

  var sinrPts = [];
  var sMin = 999, sMax = -999;
  if (hasSinrNow) {
    for (i = 0; i < validPts.length; i++) {
      if (validPts[i].has_sinr && isFinite(Number(validPts[i].sinr))) {
        var sv = Number(validPts[i].sinr);
        if (sv < sMin) sMin = sv;
        if (sv > sMax) sMax = sv;
        sinrPts.push({ idx: i, val: sv });
      }
    }
  }
  var sinrSvg = '';
  if (hasSinrNow && sinrPts.length >= 2) {
    var sLo = Math.min(-5, sMin - 3), sHi = Math.max(30, sMax + 3), sSpan = Math.max(1, sHi - sLo);
    var ySinr = function (sv2) {
      var sr = (num(sv2, sLo) - sLo) / sSpan;
      sr = clamp(isFinite(sr) ? sr : 0.5, 0, 1);
      return _svgCoord((botY - 6) - sr * (plotH - 12), 64);
    };
    var sCoords = [];
    for (i = 0; i < sinrPts.length; i++) {
      sCoords.push([xIdx(sinrPts[i].idx, validPts.length), ySinr(sinrPts[i].val)]);
    }
    var sinrSplineD = _sigMonotoneCubicD(sCoords);
    var sLast = sCoords[sCoords.length - 1];
    sinrSvg =
      '<path fill="none" stroke="#00C7BE" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" opacity="0.94" d="' + sinrSplineD + '"/>' +
      '<circle cx="' + sLast[0] + '" cy="' + sLast[1] + '" r="2.7" fill="#00C7BE" stroke="#ffffff" stroke-width="1.1"/>';
  }

  var metaTxt = '峰值 ' + dispMax + 'dBm' +
    ' · 均值 ' + dispAvg + 'dBm' +
    ' · 波动 Δ' + dispJitter + 'dB' +
    (handoverCnt > 0 ? (' · 切换 ' + handoverCnt + ' 次') : '');

  return {
    handoverCount: handoverCnt,
    jitterDb: dispJitter,
    html: '<div class="sig-wave-card">' +
      '<div class="sig-chart-head">' +
        '<span class="sig-live-badge"><i class="sig-live-dot"></i>2.5s 实时监测</span>' +
        '<span class="sig-chart-meta">' + esc(metaTxt) + '</span>' +
      '</div>' +
      '<svg class="sig-wave-svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="实时信号强度与抗干扰双轨波形">' +
        '<defs><linearGradient id="sigRsrpGrad" x1="0" y1="0" x2="0" y2="1">' +
          '<stop offset="0%" stop-color="#007AFF" stop-opacity="0.30"/>' +
          '<stop offset="100%" stop-color="#007AFF" stop-opacity="0.02"/>' +
        '</linearGradient></defs>' +
        refLinesSvg +
        handoverSvg +
        rsrpSvg +
        sinrSvg +
      '</svg>' +
      '<div class="sig-chart-legend">' +
        '<span class="sig-leg-item"><i class="sig-leg-sw is-rsrp"></i>信号强度 (dBm)</span>' +
        sinrLegendHtml +
      '</div>' +
    '</div>'
  };
}

function _sigIntfRowTone(lv, pct) {
  var s = String(lv || '').toLowerCase();
  if (s === 'severe' || s === 'bad' || s === 'critical' || s === 'high' || s === 'is-bad') return 'is-bad';
  if (s === 'moderate' || s === 'mild' || s === 'warn' || s === 'fair' || s === 'medium' || s === 'is-warn') return 'is-warn';
  if (s === 'clean' || s === 'ok' || s === 'good' || s === 'low' || s === 'is-ok') return 'is-ok';
  return pct >= 75 ? 'is-bad' : (pct >= 25 ? 'is-warn' : 'is-ok');
}

function _buildSigIntfCardHtml(sig, isWifi) {
  var unavailFallback = isWifi ? '当前网卡/驱动未暴露' : '当前内核/基带未暴露';
  var srcList = Array.isArray(sig.interference_sources) && sig.interference_sources.length ? sig.interference_sources : null;
  if (!srcList) {
    return '<div class="sig-intf-card">' +
      '<div class="sig-intf-head"><b>实时多维干扰源拆解</b><span class="badge b-gray">' + unavailFallback + '</span></div>' +
      '<div class="note" style="margin:4px 0 0">' + unavailFallback + '多维干扰源指标</div>' +
    '</div>';
  }

  var availCount = 0;
  var rowsHtml = srcList.map(function (it) {
    if (!it || typeof it !== 'object') return '';
    if (it.available === false) {
      var unavailVal = (it.value && String(it.value).trim() && String(it.value).trim() !== '0%' && String(it.value).trim() !== '0')
        ? String(it.value).trim()
        : unavailFallback;
      return '<div class="sig-intf-row is-unavail" style="opacity:.78">' +
        '<div class="sig-intf-top">' +
          '<span class="sig-intf-name">' + esc(it.name || it.id || '') + '</span>' +
          '<span class="sig-intf-val" style="color:var(--text-3)">' + esc(unavailVal) + '</span>' +
        '</div>' +
        (it.summary ? '<div class="sig-intf-sub">' + esc(it.summary) + '</div>' : '') +
      '</div>';
    }
    availCount++;
    var pct = clamp(Math.round(num(it.pct, 0)), 0, 100);
    var tone = _sigIntfRowTone(it.level, pct);
    return '<div class="sig-intf-row ' + tone + '">' +
      '<div class="sig-intf-top">' +
        '<span class="sig-intf-name">' + esc(it.name || it.id || '') + '</span>' +
        '<span class="sig-intf-val mono">' + esc(it.value != null && it.value !== '' ? String(it.value) : (pct + '%')) + '</span>' +
      '</div>' +
      '<div class="sig-ibar"><i style="width:' + pct + '%"></i></div>' +
      (it.summary ? '<div class="sig-intf-sub">' + esc(it.summary) + '</div>' : '') +
    '</div>';
  }).join('');

  var headBadgeHtml;
  if (!availCount || sig.interference_available === false) {
    headBadgeHtml = '<span class="badge b-gray">' + unavailFallback + '</span>';
  } else if (sig.interference_pct != null && num(sig.interference_pct, -1) >= 0) {
    var intfPct = clamp(Math.round(num(sig.interference_pct)), 0, 100);
    var intfTone = _sigIntfRowTone(sig.interference_level, intfPct);
    var intfLbl = sig.interference_label || (intfPct >= 75 ? '强干扰' : (intfPct >= 50 ? '中度干扰' : (intfPct >= 25 ? '轻度干扰' : '信道纯净')));
    var intfBadgeCls = intfTone === 'is-bad' ? 'b-red' : (intfTone === 'is-warn' ? 'b-warn' : 'b-ok');
    headBadgeHtml = '<span class="badge ' + intfBadgeCls + '">干扰指数 ' + intfPct + '% · ' + esc(intfLbl) + '</span>';
  } else {
    headBadgeHtml = '<span class="badge b-gray">实测分项上报</span>';
  }

  return '<div class="sig-intf-card">' +
    '<div class="sig-intf-head">' +
      '<b>实时多维干扰源拆解</b>' +
      headBadgeHtml +
    '</div>' +
    '<div class="sig-intf-list">' + rowsHtml + '</div>' +
  '</div>';
}

function signalSheetHtml() {
  var sig = S.signal;
  if (!sig || !sig.available) {
    var rCode = sig && sig.reason_code ? String(sig.reason_code).trim() : '';
    var rDetail = (sig && (sig.reason_cn || sig.reason || sig.error || sig.diagnosis_cn))
      ? String(sig.reason_cn || sig.reason || sig.error || sig.diagnosis_cn).trim()
      : (SIG_REASON_ZH[rCode] || '当前暂无可用实时信号采样数据');
    return '<h3>热点手机实时信号与频段诊断</h3>' +
      '<div class="sub">开窗期间每 2.5 秒实时采样（关闭弹窗或页面隐藏后暂停）</div>' +
      '<div class="dbox" style="margin:12px 0;padding:16px 14px">' +
        '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px">' +
          '<b style="font-size:14px">实时信号暂不可用</b>' +
          '<span class="badge b-gray">' + esc(sig && sig.quality_cn ? sig.quality_cn : '未就绪') + '</span>' +
        '</div>' +
        '<div class="note" style="margin:0;color:var(--text-2)">' + esc(rDetail) + '</div>' +
        (rCode ? '<div class="note mono" style="margin-top:6px">原因码：' + esc(rCode) + '</div>' : '') +
      '</div>' +
      '<div class="btns" style="margin-top:12px"><button class="btn sec press" id="sig-refresh-btn">立即刷新信号</button><button class="btn pri press" data-close>完成</button></div>';
  }
  var arRaw = S.autorate || (S.cfg && S.cfg.autorate);
  var ar = (arRaw && arRaw.enabled === true) ? arRaw : {};
  var isWifi = sig.mode === 'wifi_sta';
  var isMlo = _sigIsWifiMlo(sig, isWifi);
  var dbmRaw = isWifi ? sig.wifi_rssi_dbm : sig.rsrp_dbm;
  var validDbm = _sigValidDbm(dbmRaw);
  var dbm = validDbm ? Math.round(Number(dbmRaw)) : 0;
  var hasSinr = _sigHasSinr(sig, isWifi);
  var hasRsrq = _sigHasRsrq(sig, isWifi);
  var sinr = Math.round(num(sig.sinr_db, 0)), rsrq = Math.round(num(sig.rsrq_db, 0));
  var rtt = num(ar.rtt_ms), dRtt = num(ar.delta_rtt_ms);
  var wGen = isWifi && sig.wifi_gen ? String(sig.wifi_gen) : '';
  var dRat = sig.display_rat || (sig.is_5ga ? '5G-A' : (isWifi ? ((wGen || 'Wi-Fi 中继') + (isMlo && String(wGen).indexOf('MLO') < 0 ? ' MLO' : '')) : (sig.rat || '5G')));
  var combo = sig.band_combo || sig.band || '';
  var totBw = num(sig.total_bw_mhz, num(sig.bw_mhz, num(sig.bandwidth_mhz, 0)));
  var wifiCh = isWifi ? num(sig.channel, num(sig.wifi_channel, 0)) : 0;
  var mloCnt = isWifi ? (Array.isArray(sig.mlo_links) && sig.mlo_links.length ? sig.mlo_links.length : (Array.isArray(sig.carriers) && sig.carriers.length >= 2 ? sig.carriers.length : 0)) : 0;
  var caCnt = !isWifi ? num(sig.ca_count, combo.indexOf('+') > 0 ? combo.split('+').length : (combo ? 1 : 0)) : mloCnt;

  var rsrpLbl = _sigRsrpLabel(dbmRaw, isWifi, sig.rsrp_label);
  var noSinrTxt = isWifi ? '网卡未上报底噪' : '基带未上报 SINR';
  var sinrLbl = !hasSinr ? noSinrTxt : (sig.sinr_label || (sinr >= 20 ? '极纯净' : sinr >= 13 ? '纯净' : sinr >= 3 ? '轻度干扰' : '嘈杂易跳Ping'));
  var wifiBandSummary = combo ? (combo + (wifiCh > 0 ? ' · CH' + Math.round(wifiCh) : '') + (totBw > 0 ? ' · ' + Math.round(totBw) + 'MHz' : '')) : (totBw > 0 ? (Math.round(totBw) + 'MHz') : '自动协商');
  var rsrqLbl = isWifi ? wifiBandSummary : (sig.rsrq_label || (!hasRsrq ? '基带未上报' : (rsrq >= -10 ? '基站空闲' : rsrq >= -14 ? '负载正常' : rsrq >= -17 ? '晚高峰偏忙' : '基站拥塞')));
  var hasSp = sig.speed_potential_pct != null || (sig.rf_ceiling_factor != null && num(sig.rf_ceiling_factor) > 0);
  var spPct = hasSp ? num(sig.speed_potential_pct, Math.round(num(sig.rf_ceiling_factor, 1) * 100)) : 0;
  var spTxt = hasSp ? (sig.speed_potential_text || (spPct >= 95 ? '可跑满套餐峰值' : ('约发挥 ' + spPct + '% 潜力'))) : '待评估';

  var toneRsrp = rsrpTone(dbmRaw, isWifi);
  var toneSinr = !hasSinr ? '' : (sinr >= 13 ? 'is-ok' : (sinr >= 3 ? 'is-warn' : 'is-bad'));
  var toneRsrq = isWifi ? ((combo || totBw > 0) ? 'is-ok' : '') : (!hasRsrq ? '' : (rsrq >= -14 ? 'is-ok' : (rsrq >= -17 ? 'is-warn' : 'is-bad')));
  var toneSp = !hasSp ? '' : (spPct >= 90 ? 'is-ok' : (spPct >= 75 ? 'is-warn' : 'is-bad'));

  var effQual = _sigEffectiveQuality(sig, isWifi, dbmRaw);
  var dispQualCn = sig.quality_cn || '待评估';
  if (isWifi && validDbm && dbm < -77 && (sig.quality === 'good' || sig.quality === 'excellent' || !sig.quality_cn)) {
    dispQualCn = dbm < -85 ? '信号极弱' : '信号偏弱';
  }

  var quadTitle = isWifi ? '上游 Wi-Fi 信号通畅 · 中继链路稳定' : '手机信号通畅 · 可跑满物理网速';
  var quadDesc = sig.diagnosis_cn || (isWifi
    ? '当前上游 Wi-Fi 信道质量良好，热点中继转发可稳定发挥高速带宽。'
    : '当前手机基站信号纯净、排队延迟平稳，连热点的设备可顺畅跑满高速带宽。');
  var quadCls = effQual === 'unknown' ? 'b-gray' : 'b-ok';
  if (effQual === 'weak' || effQual === 'critical' || sig.diagnosis === 'rf_weak') {
    if (isWifi) {
      quadTitle = '当前连接的上游 Wi-Fi 信号偏弱';
      quadDesc = (sig.diagnosis === 'rf_weak' && sig.diagnosis_cn)
        ? sig.diagnosis_cn
        : ('上游 Wi-Fi 接收信号较弱' + (validDbm ? '（' + dbm + ' dBm）' : '') + '，易产生空口重传与掉速；建议将热点手机移近上游路由器或切换穿墙更稳的频段。');
      quadCls = (effQual === 'critical' || (validDbm && dbm < -85)) ? 'b-red' : 'b-warn';
    } else {
      quadTitle = '手机当前位置基站信号偏弱';
      quadDesc = '手机接收信号较弱' + (hasSp ? '（网速发挥约 ' + spPct + '%）' : '') + '，建议将热点手机移至靠近窗户或开阔位置，并开启「5G 自适应总带宽」防止打游戏断流。';
      quadCls = effQual === 'critical' ? 'b-red' : 'b-warn';
    }
  } else if (sig.diagnosis === 'rf_interference' || (hasSinr && sinr < 13)) {
    quadTitle = sinr < 3 ? '同频电磁干扰明显 · 易触发丢包跳 Ping' : '信号格数正常，但存在同频邻区轻度干扰';
    quadDesc = (sig.diagnosis === 'rf_interference' && sig.diagnosis_cn)
      ? sig.diagnosis_cn
      : ('当前抗干扰信噪比 ' + (isWifi ? 'SNR' : 'SINR') + ' 为 ' + sinr + ' dB（低于 13 dB 纯净基线），多由墙体反射或同频信道重叠引起；建议移近窗边或开阔处，远离遮挡源。');
    quadCls = sinr < 3 ? 'b-red' : 'b-warn';
  } else if (sig.diagnosis === 'congestion' || dRtt > 25 || (hasRsrq && rsrq <= -17)) {
    quadTitle = isWifi ? '上游 Wi-Fi 信道较忙 · 排队延迟升高' : '信号格数充足，但当前基站上网人数较多';
    quadDesc = dRtt > 25
      ? ('当前上游链路排队延迟升高 +' + Math.round(dRtt) + ' ms，处于高峰繁忙状态；HNC 智能带宽正在自动介入稳住延迟。')
      : '手机信号强度充足，但基站信道负载偏忙（RSRQ ' + rsrq + ' dB），高峰期下载速度可能略有波动。';
    quadCls = 'b-warn';
  } else if (sig.diagnosis === 'lan_bottleneck') {
    quadTitle = '上游网络信号良好，瓶颈在热点局域网侧';
    quadDesc = sig.diagnosis_cn || '上游信号与延迟正常，但热点局域网信道拥挤或连接设备距离过远，建议切至 5GHz 热点频段或靠近热点手机。';
    quadCls = 'b-warn';
  }

  var carrierTitle = isWifi
    ? ('Wi-Fi 中继上网' + (sig.ssid ? ' · ' + sig.ssid : (sig.upstream_iface ? ' (' + sig.upstream_iface + ')' : '')))
    : ('卡' + (sig.slot || 1) + ' · ' + (sig.carrier || '移动网络'));
  var bandLine;
  if (isWifi) {
    var wfParts = [];
    if (wGen) wfParts.push(wGen);
    if (combo) wfParts.push('频段 ' + combo);
    if (wifiCh > 0) wfParts.push('信道 CH' + Math.round(wifiCh));
    if (totBw > 0) wfParts.push((mloCnt >= 2 ? '聚合频宽 ' : '频宽 ') + Math.round(totBw) + 'MHz');
    if (mloCnt >= 2) wfParts.push('MLO ' + mloCnt + ' 链并发');
    bandLine = wfParts.length ? wfParts.join(' · ') : (sig.upstream_iface ? ('出口接口 ' + sig.upstream_iface) : '等待网卡上报信道参数');
  } else {
    bandLine = combo
      ? ('频段 ' + combo + (totBw > 0 ? (' · ' + (caCnt >= 2 ? '聚合总带宽 ' : '带宽 ') + Math.round(totBw) + 'MHz') : '') + (caCnt >= 2 ? (' (' + caCnt + 'CC)') : ''))
      : (sig.upstream_iface ? ('出口接口 ' + sig.upstream_iface) : '等待基带上报频段');
  }
  var traitTxt = sig.band_trait || sigFallbackTrait(sig.band, combo, totBw, isWifi, sig);

  var caStripHtml = _buildSigCarrierStripHtml(sig, isWifi, combo);
  var waveRes = _buildSigWaveCardHtml(sig, isWifi, dbmRaw, sinr);
  var intfHtml = _buildSigIntfCardHtml(sig, isWifi);

  var pciSegs = [];
  if (!isWifi && (sig.has_pci === true || (sig.pci != null && num(sig.pci, 0) > 0))) pciSegs.push('NR/主小区 PCI ' + Math.round(num(sig.pci, 0)));
  if (!isWifi && (sig.has_lte_pci === true || (sig.lte_pci != null && num(sig.lte_pci, 0) > 0))) pciSegs.push('LTE 锚点 PCI ' + Math.round(num(sig.lte_pci, 0)));
  var lteSegs = [];
  if (!isWifi && _sigValidDbm(sig.lte_rsrp_dbm)) lteSegs.push('RSRP ' + Math.round(Number(sig.lte_rsrp_dbm)) + ' dBm');
  var hasLteRsrq = !isWifi && (
    sig.has_lte_rsrq === true
      ? (sig.lte_rsrq_db === undefined || (sig.lte_rsrq_db != null && isFinite(Number(sig.lte_rsrq_db))))
      : (sig.has_lte_rsrq !== false && typeof sig.lte_rsrq_db === 'number' && isFinite(sig.lte_rsrq_db) && sig.lte_rsrq_db !== 0)
  );
  if (hasLteRsrq) lteSegs.push('RSRQ ' + Math.round(num(sig.lte_rsrq_db, 0)) + ' dB');
  var hasLteSinr = !isWifi && (
    sig.has_lte_sinr === true
      ? (sig.lte_sinr_db === undefined || (sig.lte_sinr_db != null && isFinite(Number(sig.lte_sinr_db))))
      : (sig.has_lte_sinr !== false && typeof sig.lte_sinr_db === 'number' && isFinite(sig.lte_sinr_db) && (sig.lte_sinr_db !== 0 || sig.has_lte_sinr !== false))
  );
  if (hasLteSinr) lteSegs.push('SINR ' + Math.round(num(sig.lte_sinr_db, 0)) + ' dB');
  var totalRssiTxt = isWifi
    ? (_sigValidDbm(sig.wifi_rssi_dbm) ? (Math.round(Number(sig.wifi_rssi_dbm)) + ' dBm' + (_sigValidDbm(sig.wifi_noise_dbm) ? ' (底噪 ' + Math.round(Number(sig.wifi_noise_dbm)) + ' dBm)' : ' (网卡未上报底噪)')) : '')
    : (_sigValidDbm(sig.rssi_dbm) ? (Math.round(Number(sig.rssi_dbm)) + ' dBm') : '');

  var heroTechBadge = (sig.is_5ga || dRat === '5G-A')
    ? '<span class="sig-5ga-tag">5G-A</span>'
    : (isWifi && isMlo
      ? '<span class="sig-5ga-tag">' + esc((wGen || 'Wi-Fi 7') + (String(wGen).indexOf('MLO') < 0 ? ' MLO' : '')) + '</span>'
      : '<span class="badge b-acc">' + esc(dRat) + '</span>');

  var cell2Tone = (isWifi && sig.wifi_link_mbps && !hasSinr) ? (num(sig.wifi_link_mbps) >= 300 ? 'is-ok' : '') : toneSinr;
  var cell2Sub = hasSinr
    ? ('<small>' + (isWifi ? 'SNR ' : 'SINR ') + sinr + ' dB</small>')
    : (isWifi && sig.wifi_link_mbps ? '<small>网卡未上报底噪</small>' : '');

  var foldCls = 'v6-adv-fold' + (_sigTechFoldOpen ? ' open' : '');
  var foldAttr = _sigTechFoldOpen ? ' open' : '';

  return '<h3>热点手机实时信号与频段诊断</h3>' +
    '<div class="sub">开窗期间每 2.5 秒实时采样（关闭弹窗或页面隐藏后暂停） · 支持 5G-A 多载波与 Wi-Fi 7 MLO 诊断</div>' +
    '<div class="sig-hero-bar">' +
      '<div class="sig-hero-l">' +
        '<div class="sig-hero-carrier">' +
          '<span>' + esc(carrierTitle) + '</span>' +
          heroTechBadge +
          (sig.sharing_mode ? '<span class="badge b-pur">' + esc(sig.sharing_mode) + '</span>' : '') +
        '</div>' +
        '<div class="sig-hero-band">' + esc(bandLine) + '</div>' +
      '</div>' +
      '<span class="badge ' + quadCls + '" style="font-size:12px;padding:5px 10px">' + esc(dispQualCn) + '</span>' +
    '</div>' +
    caStripHtml +
    waveRes.html +
    '<div class="sig-4d-grid">' +
      '<div class="sig-4d-cell ' + toneRsrp + '"><span class="sig-4d-k">信号强度</span><div class="sig-4d-v"><span>' + esc(rsrpLbl) + '</span><small>' + (validDbm ? dbm + ' dBm' : '—') + '</small></div></div>' +
      '<div class="sig-4d-cell ' + cell2Tone + '"><span class="sig-4d-k">' + (isWifi && sig.wifi_link_mbps ? '连接速率' : '信号纯净度') + '</span><div class="sig-4d-v"><span>' + esc(isWifi && sig.wifi_link_mbps ? (Math.round(num(sig.wifi_link_mbps)) + ' Mbps') : sinrLbl) + '</span>' + cell2Sub + '</div></div>' +
      '<div class="sig-4d-cell ' + toneRsrq + '"><span class="sig-4d-k">' + (isWifi ? '信道与频宽' : '基站空闲度') + '</span><div class="sig-4d-v"><span>' + esc(rsrqLbl) + '</span>' + (hasRsrq ? '<small>RSRQ ' + rsrq + ' dB</small>' : '') + '</div></div>' +
      '<div class="sig-4d-cell ' + toneSp + '"><span class="sig-4d-k">网速发挥度</span><div class="sig-4d-v"><span>' + (hasSp ? (spPct + '%') : '—') + '</span><small>' + esc(spTxt) + '</small></div></div>' +
    '</div>' +
    intfHtml +
    (traitTxt ? '<div class="sig-band-box"><b>当前频段解读：</b>' + esc(traitTxt) + '</div>' : '') +
    '<div class="dbox" style="margin-bottom:10px"><div style="font-weight:750;margin-bottom:3px">' + esc(quadTitle) + '</div><div class="note" style="margin:0">' + esc(quadDesc) + '</div></div>' +
    '<details class="' + foldCls + '" id="sig-tech-fold"' + foldAttr + '>' +
      '<summary><span>底层射频工程参数（' + (isWifi ? '协议 / 信道 / 底噪 / 漫游' : 'PCI / RSSI / 频点 / 切换') + '）</span><span class="v6-adv-r"><span>展开详情</span></span></summary>' +
      '<div class="v6-adv-body">' +
        '<div class="dbox">' +
          '<div class="row2"><span class="k">协议制式 / 出口网卡</span><span class="v mono">' + esc((wGen || sig.rat || '—') + (sig.is_5ga ? ' (NR_ADVANCED)' : (isMlo ? ' (MLO)' : '')) + (sig.upstream_iface ? ' · ' + sig.upstream_iface : '')) + '</span></div>' +
          (sig.mcc_mnc ? '<div class="row2"><span class="k">运营商 PLMN 编码</span><span class="v mono">' + esc(sig.mcc_mnc) + '</span></div>' : '') +
          (isWifi && sig.bssid_tag ? '<div class="row2"><span class="k">接入点标识摘要</span><span class="v mono">' + esc(sig.bssid_tag) + '</span></div>' : '') +
          (isWifi && (wifiCh > 0 || num(sig.freq_mhz) > 0) ? '<div class="row2"><span class="k">工作信道 / 中心频率</span><span class="v mono">' + esc((wifiCh > 0 ? 'CH ' + Math.round(wifiCh) : '') + (wifiCh > 0 && num(sig.freq_mhz) > 0 ? ' · ' : '') + (num(sig.freq_mhz) > 0 ? Math.round(num(sig.freq_mhz)) + ' MHz' : '') + (totBw > 0 ? ' (' + Math.round(totBw) + ' MHz)' : '')) + '</span></div>' : '') +
          (pciSegs.length ? '<div class="row2"><span class="k">物理小区标识 (PCI)</span><span class="v mono">' + esc(pciSegs.join(' · ')) + '</span></div>' : '') +
          (!isWifi && sig.arfcn ? '<div class="row2"><span class="k">下行频点号 (ARFCN)</span><span class="v mono">' + sig.arfcn + (sig.freq_mhz ? ' (~' + sig.freq_mhz + ' MHz)' : '') + '</span></div>' : '') +
          (totalRssiTxt ? '<div class="row2"><span class="k">' + (isWifi ? '接收信号与底噪' : '总接收功率 (RSSI)') + '</span><span class="v mono">' + esc(totalRssiTxt) + '</span></div>' : '') +
          '<div class="row2"><span class="k">近 5 分钟' + (isWifi ? '频段/漫游切换' : '基站切换') + '次数</span><span class="v mono">' + waveRes.handoverCount + ' 次</span></div>' +
          (lteSegs.length ? '<div class="row2"><span class="k">4G 锚点信号 (NSA/LTE)</span><span class="v mono">' + esc(lteSegs.join(' · ')) + '</span></div>' : '') +
          (hasSp ? '<div class="row2"><span class="k">Autorate 射频上限系数</span><span class="v mono">' + Math.round(num(sig.rf_ceiling_factor, 1) * 100) + '%</span></div>' : '') +
          (rtt > 0 ? '<div class="row2"><span class="k">实测链路延迟 / 排队增量</span><span class="v mono">' + rtt.toFixed(1) + ' ms (Δ ' + dRtt.toFixed(1) + ' ms)</span></div>' : '') +
        '</div>' +
      '</div>' +
    '</details>' +
    '<div class="btns" style="margin-top:12px"><button class="btn sec press" id="sig-refresh-btn">立即刷新信号</button><button class="btn pri press" data-close>完成</button></div>';
}

function isSignalSheetOpen() {
  var sh = $('#sheet');
  return !!(sh && sh.classList.contains('show') && !(typeof SM !== 'undefined' && SM.closing) && sh.dataset && sh.dataset.kind === 'signal');
}

function _resetSigPressing(markEnd) {
  if (_sigPressAutoResetT) {
    clearTimeout(_sigPressAutoResetT);
    _sigPressAutoResetT = 0;
  }
  if (_sigPressing) {
    _sigPressing = false;
    _sigPressStartAt = 0;
    if (markEnd) _sigPressEndAt = Date.now();
  }
}

function _ensureSigSheetPressGuards() {
  if (_sigPressGuardsBound) return;
  var sh = $('#sheet');
  if (!sh) return;
  _sigPressGuardsBound = true;
  var onDown = function () {
    if (!isSignalSheetOpen()) return;
    _sigPressing = true;
    _sigPressStartAt = Date.now();
    if (_sigPressAutoResetT) clearTimeout(_sigPressAutoResetT);
    _sigPressAutoResetT = setTimeout(function () {
      _sigPressAutoResetT = 0;
      if (_sigPressing) {
        _sigPressing = false;
        _sigPressStartAt = 0;
        if (isSignalSheetOpen() && !_sigDeferT) _renderSignalSheetInPlace(null, false);
      }
    }, 1500);
  };
  var onUp = function () {
    _resetSigPressing(true);
  };
  var onResetImmediate = function () {
    _resetSigPressing(false);
  };
  sh.addEventListener('pointerdown', onDown, true);
  sh.addEventListener('touchstart', onDown, { capture: true, passive: true });
  window.addEventListener('pointerup', onUp, true);
  window.addEventListener('pointercancel', onUp, true);
  window.addEventListener('touchend', onUp, true);
  window.addEventListener('touchcancel', onUp, true);
  window.addEventListener('blur', onResetImmediate);
  document.addEventListener('visibilitychange', function () {
    if (document.hidden) onResetImmediate();
  });
}

function stopSignalSheetPoll() {
  if (_sigPollT) { clearInterval(_sigPollT); _sigPollT = 0; }
  if (_sigDeferT) { clearTimeout(_sigDeferT); _sigDeferT = 0; }
  _resetSigPressing(false);
  _sigPollBusy = false;
}

function _renderSignalSheetInPlace(sig, forceImmediate) {
  if (sig && typeof sig === 'object') {
    _sigSyncContext(sig);
    S.signal = sig;
    if (sig.available) ingestSignalSample(sig);
  }
  paintSignalPill();
  if (!isSignalSheetOpen()) return;
  var sh = $('#sheet'), sb = $('#sheet-body');
  if (!sh || !sb) return;
  if (_sigPressing && _sigPressStartAt > 0 && Date.now() - _sigPressStartAt >= 1500) {
    _resetSigPressing(false);
  }
  if (!forceImmediate && (sh.classList.contains('is-dragging') || _sigPressing || (Date.now() - _sigPressEndAt < 420))) {
    if (!_sigDeferT) {
      _sigDeferT = setTimeout(function () {
        _sigDeferT = 0;
        if (isSignalSheetOpen()) _renderSignalSheetInPlace(null, false);
      }, 430);
    }
    return;
  }
  if (_sigDeferT) { clearTimeout(_sigDeferT); _sigDeferT = 0; }
  var prevSbTop = sb.scrollTop || 0;
  var foldEl = $('#sig-tech-fold');
  if (foldEl) _sigTechFoldOpen = !!(foldEl.open || foldEl.classList.contains('open'));
  if (typeof morph === 'function') morph(sb, signalSheetHtml());
  else sb.innerHTML = signalSheetHtml();
  var nf = $('#sig-tech-fold');
  if (nf) {
    nf.open = !!_sigTechFoldOpen;
    nf.classList.toggle('open', !!_sigTechFoldOpen);
  }
  bindSignalSheetBtn();
  sb.scrollTop = prevSbTop;
}
var renderSignalSheet = _renderSignalSheetInPlace;
function tickSignalSheetPoll() {
  if (!isSignalSheetOpen()) { stopSignalSheetPoll(); return; }
  if (document.hidden || _sigPollBusy) return;
  _sigPollBusy = true;
  api.get('/api/signal', { refresh: 1 }, { timeout: 4500 }).then(function (r) {
    _sigPollBusy = false;
    if (r && typeof r === 'object') _renderSignalSheetInPlace(r, false);
  }).catch(function () {
    _sigPollBusy = false;
  });
}
function startSignalSheetPoll() {
  stopSignalSheetPoll();
  if (document.hidden || !isSignalSheetOpen()) return;
  _sigPollT = setInterval(tickSignalSheetPoll, 2500);
}
function bindSignalSheetBtn() {
  var nf = $('#sig-tech-fold');
  if (nf && !nf.__sigBound) {
    nf.__sigBound = true;
    nf.addEventListener('toggle', function () {
      _sigTechFoldOpen = !!nf.open;
      nf.classList.toggle('open', _sigTechFoldOpen);
    });
  }
  var rb = $('#sig-refresh-btn');
  if (rb) rb.onclick = function () {
    busyWhile(rb, api.get('/api/signal', { refresh: 1 }, { timeout: 5000 }).then(function (r) {
      _renderSignalSheetInPlace(r, true);
      toast('实时信号与频段已刷新');
    }).catch(function (e) { toast(errText(e), 'err'); }));
  };
}
function signalSheet() {
  if (S.signal && S.signal.available) ingestSignalSample(S.signal);
  sheet(signalSheetHtml(), { kind: 'signal', tall: true, onClose: stopSignalSheetPoll });
  _ensureSigSheetPressGuards();
  bindSignalSheetBtn();
  startSignalSheetPoll();
  tickSignalSheetPoll();
}

/* ═════════════════════ 8×4 视口壁纸实景采样矩阵 & 三版本液态玻璃瞬切引擎 ═════════════════════ */
var _wpRawSceneGrid = null;
var _wpSceneGrid = null;
var _wpRowLum = null;
var _wpSceneCv = null;
var _wpSceneRaf = 0;
var _prismDirtyEls = [];

var WP_SCENE_PRESET_STOPS = {
  aurora: [[[12, 38, 76], [14, 96, 150]], [[24, 142, 188], [45, 196, 178]], [[16, 84, 136], [76, 92, 196]]],
  slate:  [[[12, 20, 32], [28, 48, 72]], [[24, 42, 64], [58, 108, 152]], [[15, 26, 40], [38, 76, 108]]],
  dusk:   [[[36, 78, 212], [116, 58, 214]], [[132, 42, 192], [236, 72, 108]], [[32, 24, 68], [18, 24, 46]]],
  prism:  [[[196, 228, 252], [236, 216, 252]], [[168, 218, 248], [244, 198, 226]], [[176, 232, 226], [252, 222, 228]]],
  ocean:  [[[8, 46, 94], [14, 116, 178]], [[12, 132, 198], [38, 186, 212]], [[8, 62, 112], [18, 98, 154]]],
  sunset: [[[88, 44, 138], [198, 62, 102]], [[232, 96, 76], [250, 156, 68]], [[64, 28, 54], [42, 22, 44]]]
};

if (typeof S === 'object' && S) {
  S.lgVariant = typeof normLgVariant === 'function'
    ? normLgVariant(S.lgVariant || LS.get('hnc6.lg_variant', 'pure'))
    : ((function (rv) { return (rv === 'prism' || rv === 'dew') ? rv : 'pure'; })(S.lgVariant || LS.get('hnc6.lg_variant', 'pure')));
  try { document.documentElement.setAttribute('data-lg-variant', S.lgVariant); } catch (_) {}
}

function rebuildEffectiveWpScene() {
  if (!_wpRawSceneGrid || _wpRawSceneGrid.length !== 32) {
    _wpSceneGrid = null;
    _wpRowLum = null;
    return;
  }
  var dimRatio = clamp(num(S.wpDim, 12), 0, 75) / 100;
  var darkNow = isDark();
  var scrimAlpha = darkNow
    ? clamp(0.46 + dimRatio * 0.60, 0.42, 0.88)
    : clamp(dimRatio, 0, 0.78);
  var keep = 1 - scrimAlpha;
  var grid = new Array(32);
  var rowLum = new Array(8);
  for (var r = 0; r < 8; r++) {
    var rLumSum = 0;
    for (var c = 0; c < 4; c++) {
      var idx = r * 4 + c;
      var cell = _wpRawSceneGrid[idx];
      var er = Math.round(cell.r * keep);
      var eg = Math.round(cell.g * keep);
      var eb = Math.round(cell.b * keep);
      var lum = (0.2126 * er + 0.7152 * eg + 0.0722 * eb) / 255;
      grid[idx] = { r: er, g: eg, b: eb, lum: lum };
      rLumSum += lum;
    }
    rowLum[r] = rLumSum * 0.25;
  }
  _wpSceneGrid = grid;
  _wpRowLum = rowLum;
}

function applyPresetToWpScene(presetId) {
  var stops = WP_SCENE_PRESET_STOPS[presetId];
  if (!stops) return false;
  var raw = new Array(32);
  for (var r = 0; r < 8; r++) {
    var ty = r / 7;
    var seg = ty <= 0.5 ? 0 : 1;
    var fy = seg === 0 ? (ty * 2) : ((ty - 0.5) * 2);
    var s0 = stops[seg], s1 = stops[seg + 1];
    for (var c = 0; c < 4; c++) {
      var tx = c / 3;
      var topR = s0[0][0] + (s0[1][0] - s0[0][0]) * tx;
      var topG = s0[0][1] + (s0[1][1] - s0[0][1]) * tx;
      var topB = s0[0][2] + (s0[1][2] - s0[0][2]) * tx;
      var botR = s1[0][0] + (s1[1][0] - s1[0][0]) * tx;
      var botG = s1[0][1] + (s1[1][1] - s1[0][1]) * tx;
      var botB = s1[0][2] + (s1[1][2] - s1[0][2]) * tx;
      raw[r * 4 + c] = {
        r: clamp(Math.round(topR + (botR - topR) * fy), 0, 255),
        g: clamp(Math.round(topG + (botG - topG) * fy), 0, 255),
        b: clamp(Math.round(topB + (botB - topB) * fy), 0, 255)
      };
    }
  }
  _wpRawSceneGrid = raw;
  rebuildEffectiveWpScene();
  return true;
}

function seedWpSceneFromTones(tones) {
  var tTop = (tones && tones.top) === 'light' ? 206 : 58;
  var tMid = (tones && tones.tone) === 'light' ? 196 : 64;
  var tBot = (tones && tones.bot) === 'light' ? 188 : 52;
  var raw = new Array(32);
  for (var r = 0; r < 8; r++) {
    var base = r < 2 ? tTop : (r < 6 ? tMid : tBot);
    for (var c = 0; c < 4; c++) {
      raw[r * 4 + c] = { r: base, g: base, b: base };
    }
  }
  _wpRawSceneGrid = raw;
  rebuildEffectiveWpScene();
}

function applyPresetOrFallbackWpScene(wpId, tones) {
  if (!applyPresetToWpScene(wpId)) {
    seedWpSceneFromTones(tones || { top: 'dark', tone: 'dark', bot: 'dark' });
  }
}

function sampleDrawableToWpScene(drawable) {
  if (!drawable) return false;
  try {
    if (!_wpSceneCv) {
      _wpSceneCv = document.createElement('canvas');
      _wpSceneCv.width = 32;
      _wpSceneCv.height = 64;
    }
    var sctx = _wpSceneCv.getContext('2d', { willReadFrequently: true }) || _wpSceneCv.getContext('2d');
    if (!sctx) return false;
    var nw = drawable.naturalWidth || drawable.width || 0;
    var nh = drawable.naturalHeight || drawable.height || 0;
    var vw = (typeof window !== 'undefined' && window.innerWidth) || 390;
    var vh = (typeof window !== 'undefined' && window.innerHeight) || 844;
    if (nw > 0 && nh > 0 && vw > 0 && vh > 0) {
      var imgR = nw / nh, vpR = vw / vh;
      var sx = 0, sy = 0, sw = nw, sh = nh;
      if (imgR > vpR) { sw = Math.max(1, nh * vpR); sx = (nw - sw) * 0.5; }
      else if (imgR < vpR) { sh = Math.max(1, nw / vpR); sy = (nh - sh) * 0.5; }
      sctx.drawImage(drawable, sx, sy, sw, sh, 0, 0, 32, 64);
    } else {
      sctx.drawImage(drawable, 0, 0, 32, 64);
    }
    var data = sctx.getImageData(0, 0, 32, 64).data;
    var raw = new Array(32);
    for (var gr = 0; gr < 8; gr++) {
      for (var gc = 0; gc < 4; gc++) {
        var sumR = 0, sumG = 0, sumB = 0;
        var y0 = gr * 8, x0 = gc * 8;
        for (var py = y0; py < y0 + 8; py++) {
          var rowOff = py * 128 + x0 * 4;
          for (var px = 0; px < 8; px++, rowOff += 4) {
            sumR += data[rowOff];
            sumG += data[rowOff + 1];
            sumB += data[rowOff + 2];
          }
        }
        raw[gr * 4 + gc] = {
          r: (sumR + 32) >> 6,
          g: (sumG + 32) >> 6,
          b: (sumB + 32) >> 6
        };
      }
    }
    _wpRawSceneGrid = raw;
    rebuildEffectiveWpScene();
    return true;
  } catch (_) {
    return false;
  }
}

function clearPrismInlineVars() {
  for (var i = 0; i < _prismDirtyEls.length; i++) {
    var el = _prismDirtyEls[i];
    if (!el) continue;
    el._prismKey = '';
    el._prismTracked = false;
    if (el.style) {
      el.style.removeProperty('--prism-hi');
      el.style.removeProperty('--prism-hi-side');
      el.style.removeProperty('--prism-lo');
      el.style.removeProperty('--prism-lo-side');
    }
  }
  _prismDirtyEls.length = 0;
}

function clearBtZoneAttrs() {
  var zoned = document.querySelectorAll('[data-bt-zone]');
  for (var i = 0; i < zoned.length; i++) {
    zoned[i].removeAttribute('data-bt-zone');
  }
}

function clearWpSceneAll() {
  _wpRawSceneGrid = null;
  _wpSceneGrid = null;
  _wpRowLum = null;
  clearBtZoneAttrs();
  clearPrismInlineVars();
}

var BT_ZONE_SEL = 'div.sec, #fresh, #apps-sub > .dsec, .set-top-meta, .foot.hnc-build-wm, #p-stats > .wrap > .note, #p-stats > .wrap > #aseg-body > .note';
var PRISM_CARD_SEL = '.glass:not(#tabbar), .search, .qpill:not(.on), .toolbar > .chip:not(.on)';
var _biSampleTL = { r: 0, g: 0, b: 0, lum: 0 };
var _biSampleBR = { r: 0, g: 0, b: 0, lum: 0 };
var _biSampleBT = { r: 0, g: 0, b: 0, lum: 0 };

function _sampleWpBilinear(x, y, vw, vh, out) {
  var gx = clamp((x / vw) * 4 - 0.5, 0, 3);
  var gy = clamp((y / vh) * 8 - 0.5, 0, 7);
  var c0 = Math.floor(gx), r0 = Math.floor(gy);
  var c1 = c0 < 3 ? c0 + 1 : 3;
  var r1 = r0 < 7 ? r0 + 1 : 7;
  var fx = gx - c0, fy = gy - r0;
  var w00 = (1 - fx) * (1 - fy);
  var w10 = fx * (1 - fy);
  var w01 = (1 - fx) * fy;
  var w11 = fx * fy;
  var g00 = _wpSceneGrid[r0 * 4 + c0];
  var g10 = _wpSceneGrid[r0 * 4 + c1];
  var g01 = _wpSceneGrid[r1 * 4 + c0];
  var g11 = _wpSceneGrid[r1 * 4 + c1];
  out.r = g00.r * w00 + g10.r * w10 + g01.r * w01 + g11.r * w11;
  out.g = g00.g * w00 + g10.g * w10 + g01.g * w01 + g11.g * w11;
  out.b = g00.b * w00 + g10.b * w10 + g01.b * w01 + g11.b * w11;
  out.lum = g00.lum * w00 + g10.lum * w10 + g01.lum * w01 + g11.lum * w11;
  return out;
}

function syncWpSceneZonesNow() {
  if (!_wpRowLum || !_wpSceneGrid || _wpSceneGrid.length !== 32) {
    clearBtZoneAttrs();
    if (_prismDirtyEls.length) clearPrismInlineVars();
    return;
  }
  var activePage = document.querySelector('.page.on');
  if (!activePage) return;
  var vh = Math.max(1, window.innerHeight || document.documentElement.clientHeight || 844);
  var vw = Math.max(1, window.innerWidth || document.documentElement.clientWidth || 390);
  var darkTheme = isDark();

  // 功能 A：裸文字零底框 2D 双线性亮度插值 + [0.47, 0.53] 迟滞防闪烁
  var btNodes = activePage.querySelectorAll(BT_ZONE_SEL);
  for (var i = 0; i < btNodes.length; i++) {
    var el = btNodes[i];
    if (el.offsetParent === null) continue;
    if (el.closest && el.closest('.glass, .sheet, .v6-drawer')) continue;
    var rect = el.getBoundingClientRect();
    var cx = rect.left + rect.width * 0.5;
    var cy = rect.top + rect.height * 0.5;
    var prevZone = el.getAttribute('data-bt-zone');
    var zone;
    if (darkTheme) {
      zone = 'dark';
    } else {
      var btLum = _sampleWpBilinear(cx, cy, vw, vh, _biSampleBT).lum;
      if (btLum > 0.53) zone = 'light';
      else if (btLum < 0.47) zone = 'dark';
      else zone = (prevZone === 'light' || prevZone === 'dark') ? prevZone : (btLum > 0.50 ? 'light' : 'dark');
    }
    if (prevZone !== zone) {
      el.setAttribute('data-bt-zone', zone);
    }
  }

  // 功能 B：版本 2（prism）2D 双线性连续光谱 + 滚速色偏增益 + 原地双指针零 GC 压缩
  var prismActive = S.style === 'liquid' && S.glassMode !== 'frosted' && S.lgVariant === 'prism';
  if (!prismActive) {
    if (_prismDirtyEls.length) clearPrismInlineVars();
    return;
  }

  if (_prismDirtyEls.length) {
    var writeIdx = 0;
    for (var k = 0; k < _prismDirtyEls.length; k++) {
      var tracked = _prismDirtyEls[k];
      if (!tracked || !tracked.isConnected) continue;
      if ((tracked.classList.contains('qpill') || tracked.classList.contains('chip')) && tracked.classList.contains('on')) {
        tracked._prismKey = '';
        tracked._prismTracked = false;
        tracked.style.removeProperty('--prism-hi');
        tracked.style.removeProperty('--prism-hi-side');
        tracked.style.removeProperty('--prism-lo');
        tracked.style.removeProperty('--prism-lo-side');
        continue;
      }
      _prismDirtyEls[writeIdx++] = tracked;
    }
    _prismDirtyEls.length = writeIdx;
  }

  var rootStyle = document.documentElement && document.documentElement.style;
  var rawVyStr = (rootStyle && rootStyle.getPropertyValue('--scroll-vy-abs')) || (activePage.style && activePage.style.getPropertyValue('--scroll-vy-abs')) || '';
  var rawVy = Math.abs(num(rawVyStr, 0));
  var vyNorm = rawVy > 10 ? clamp(rawVy / 2200, 0, 1) : clamp(rawVy > 1 ? rawVy / 3 : rawVy, 0, 1);

  var gNodes = activePage.querySelectorAll(PRISM_CARD_SEL);
  var satBoost = 1.48 + vyNorm * 0.44;
  var dispGain = 1 + vyNorm * 0.65;
  var warmShiftR = 14 * dispGain, warmShiftG = 6, warmShiftB = -10 * dispGain;
  var coolShiftR = -10 * dispGain, coolShiftG = 6 + 4 * vyNorm, coolShiftB = 18 * dispGain;

  for (var j = 0; j < gNodes.length; j++) {
    var card = gNodes[j];
    if (card.offsetParent === null) continue;
    var r = card.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0 || r.bottom <= -40 || r.top >= vh + 40) continue;

    var cTL = _sampleWpBilinear(r.left, r.top, vw, vh, _biSampleTL);
    var cBR = _sampleWpBilinear(r.right, r.bottom, vw, vh, _biSampleBR);

    var grayTL = 0.2126 * cTL.r + 0.7152 * cTL.g + 0.0722 * cTL.b;
    var hiR = clamp(Math.round(grayTL + (cTL.r - grayTL) * satBoost + warmShiftR), 0, 255);
    var hiG = clamp(Math.round(grayTL + (cTL.g - grayTL) * satBoost + warmShiftG), 0, 255);
    var hiB = clamp(Math.round(grayTL + (cTL.b - grayTL) * satBoost + warmShiftB), 0, 255);

    var grayBR = 0.2126 * cBR.r + 0.7152 * cBR.g + 0.0722 * cBR.b;
    var loR = clamp(Math.round(grayBR + (cBR.r - grayBR) * satBoost + coolShiftR), 0, 255);
    var loG = clamp(Math.round(grayBR + (cBR.g - grayBR) * satBoost + coolShiftG), 0, 255);
    var loB = clamp(Math.round(grayBR + (cBR.b - grayBR) * satBoost + coolShiftB), 0, 255);

    var qHiR = Math.min(255, (hiR + 4) & ~7), qHiG = Math.min(255, (hiG + 4) & ~7), qHiB = Math.min(255, (hiB + 4) & ~7);
    var qLoR = Math.min(255, (loR + 4) & ~7), qLoG = Math.min(255, (loG + 4) & ~7), qLoB = Math.min(255, (loB + 4) & ~7);
    var qLumTL = Math.round(cTL.lum * 25), qLumBR = Math.round(cBR.lum * 25);
    var pKey = qHiR + ',' + qHiG + ',' + qHiB + ',' + qLumTL + '|' + qLoR + ',' + qLoG + ',' + qLoB + ',' + qLumBR;

    if (card._prismKey !== pKey) {
      if (!card._prismTracked) {
        card._prismTracked = true;
        _prismDirtyEls.push(card);
      }
      card._prismKey = pKey;
      var lumBoost = 1 + vyNorm * 0.18;
      var aHi = clamp((0.07 + 0.36 * cTL.lum) * lumBoost, 0.05, 0.56).toFixed(3);
      var aHiSide = clamp((0.04 + 0.19 * cTL.lum) * lumBoost, 0.03, 0.32).toFixed(3);
      var aLo = clamp((0.06 + 0.30 * cBR.lum) * lumBoost, 0.04, 0.48).toFixed(3);
      var aLoSide = clamp((0.03 + 0.15 * cBR.lum) * lumBoost, 0.02, 0.28).toFixed(3);
      card.style.setProperty('--prism-hi', 'rgba(' + qHiR + ',' + qHiG + ',' + qHiB + ',' + aHi + ')');
      card.style.setProperty('--prism-hi-side', 'rgba(' + qHiR + ',' + qHiG + ',' + qHiB + ',' + aHiSide + ')');
      card.style.setProperty('--prism-lo', 'rgba(' + qLoR + ',' + qLoG + ',' + qLoB + ',' + aLo + ')');
      card.style.setProperty('--prism-lo-side', 'rgba(' + qLoR + ',' + qLoG + ',' + qLoB + ',' + aLoSide + ')');
    }
  }
}

function scheduleWpSceneSync() {
  if (_wpSceneRaf) return;
  _wpSceneRaf = requestAnimationFrame(function () {
    _wpSceneRaf = 0;
    syncWpSceneZonesNow();
  });
}
window.syncWpSceneZonesNow = syncWpSceneZonesNow;
window.scheduleWpSceneSync = scheduleWpSceneSync;

function setLgVariant(rawVal) {
  var v = typeof normLgVariant === 'function' ? normLgVariant(rawVal) : ((rawVal === 'prism' || rawVal === 'dew') ? rawVal : 'pure');
  S.lgVariant = v;
  LS.set('hnc6.lg_variant', v);
  document.documentElement.setAttribute('data-lg-variant', v);
  var varLbl = typeof lgVariantLabel === 'function'
    ? lgVariantLabel(v)
    : (typeof resolveLgVariantLabel === 'function' ? resolveLgVariantLabel(v) : ({ pure: '纯透无框', prism: '棱镜色散', dew: '凝脂水滴' }[v] || '纯透无框'));
  var varDesc = typeof lgVariantDesc === 'function'
    ? lgVariantDesc(v)
    : (typeof resolveLgVariantDesc === 'function' ? resolveLgVariantDesc(v) : '');
  $$('[data-lg-variant-pick]').forEach(function (b) {
    var on = b.getAttribute('data-lg-variant-pick') === v;
    b.classList.toggle('on', on);
    b.setAttribute('aria-checked', on ? 'true' : 'false');
  });
  var vv = $('#lg-variant-v');
  if (vv) vv.textContent = varLbl;
  var vd = $('#lg-variant-desc');
  if (vd && varDesc) vd.textContent = varDesc;
  syncLookCardSub();
  if (v !== 'prism' && _prismDirtyEls.length) clearPrismInlineVars();
  if (typeof rebindHyaliteTargets === 'function') rebindHyaliteTargets();
  scheduleWpSceneSync();
  if (typeof haptic === 'function') haptic(6);
}
window.setLgVariant = setLgVariant;

/* ═════════════════════ 主题(圆形扩散 / 战术瞬切) ═════════════════════ */
function setStyle(v, x, y) {
  if (v === 'frosted') {
    S.style = 'liquid';
    S.glassMode = 'frosted';
    LS.set('hnc6.glass_mode', 'frosted');
  } else if (v === 'liquid') {
    S.style = 'liquid';
    S.glassMode = 'liquid';
    LS.set('hnc6.glass_mode', 'liquid');
  } else {
    S.style = v === 'cyber' ? 'cyber' : 'default';
  }
  LS.set('hnc6.style', S.style);
  var activeKey = S.style === 'liquid' ? (S.glassMode === 'frosted' ? 'frosted' : 'liquid') : S.style;
  revealApply(function () { applyTheme(); if (typeof navSync === 'function') navSync(); syncLookCardSub(); scheduleWpSceneSync(); }, x, y);
  $$('[data-style-pick]').forEach(function (b) { b.classList.toggle('on', b.getAttribute('data-style-pick') === activeKey); });
  if (S.page === 'settings' && typeof renderSettings === 'function') setTimeout(function () { renderSettings(false); }, 70);
  setTimeout(function () { placeSegs(); layoutLens(); syncTab(S.page, true); scheduleWpSceneSync(); }, 60);
}
function syncLookCardSub() {
  var subTxt = typeof appearanceSubLabel === 'function'
    ? appearanceSubLabel()
    : (function () {
        var sk = S.style === 'liquid' ? (S.glassMode === 'frosted' ? 'frosted' : 'liquid') : (S.style === 'cyber' ? 'cyber' : 'default');
        var vLbl = typeof lgVariantLabel === 'function' ? lgVariantLabel(S.lgVariant) : ({ prism: '棱镜色散', dew: '凝脂水滴', pure: '纯透无框' }[S.lgVariant] || '纯透无框');
        var sn = sk === 'liquid' ? ('液态玻璃 · ' + vLbl) : ({ frosted: '经典毛玻璃', cyber: '赛博机甲', default: '极简精密' }[sk] || '液态玻璃');
        return sn + ' · ' + ({ auto: '跟随系统', light: '浅色', dark: '深色' }[S.theme] || '浅色') + ' · 自定义壁纸与视觉引擎';
      })();
  var subEl = $('#appearance-sub') || $('#p-settings [data-foldkey="scard-look"] > .scard-h .tx small');
  if (subEl) subEl.textContent = subTxt;
  var lookFoldSub = $('#p-settings [data-foldkey="look"] > .row-h .tx .s');
  if (lookFoldSub) {
    var stTitle = typeof appearanceStyleTitle === 'function' ? appearanceStyleTitle() : subTxt.split(' · ').slice(0, 2).join(' · ');
    lookFoldSub.textContent = stTitle + ' · 浅色 / 深色 / 跟随系统 · 120fps 动态引擎';
  }
}
function setTheme(t, x, y) {
  S.theme = t; LS.set('hnc6.theme', t);
  revealApply(function () {
    applyTheme();
    syncLookCardSub();
    rebuildEffectiveWpScene();
    scheduleWpSceneSync();
  }, x, y);
  $$('[data-theme-pick]').forEach(function (b) { b.classList.toggle('on', b.getAttribute('data-theme-pick') === t); });
  syncLookCardSub();
  rebuildEffectiveWpScene();
  scheduleWpSceneSync();
}
// 圆形扩散切换(主题 / 界面风格共用; Cyber 采用极速战术快切)
function revealApply(fn, x, y) {
  if (document.startViewTransition && motionOn() && !(typeof lowFx === 'function' && lowFx()) && x != null) {
    var r = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
    var vt = document.startViewTransition(fn);
    var isCy = S.style === 'cyber';
    vt.ready.then(function () {
      document.documentElement.animate({ clipPath: ['circle(0px at ' + x + 'px ' + y + 'px)', 'circle(' + r + 'px at ' + x + 'px ' + y + 'px)'] },
        { duration: isCy ? 260 : 480, easing: isCy ? 'cubic-bezier(.08,.94,.16,1)' : 'cubic-bezier(.22,1,.36,1)', fill: 'forwards', pseudoElement: '::view-transition-new(root)' });
    }).catch(function () {});
    setTimeout(function () { try { vt.skipTransition(); } catch (_) {} }, 1000);
  } else fn();
}
function isDark() { var a = document.documentElement.getAttribute('data-theme'); return a === 'dark' || (a !== 'light' && matchMedia('(prefers-color-scheme: dark)').matches); }
$('#theme-btn').addEventListener('click', function (e) { setTheme(isDark() ? 'light' : 'dark', e.clientX, e.clientY); });
$('#bell').addEventListener('click', openAlerts);
var v6NavBtnEl = $('#v6-nav-btn'); if (v6NavBtnEl) v6NavBtnEl.addEventListener('click', function () { if (typeof closeSheet === 'function' && $('#sheet') && $('#sheet').classList.contains('show')) closeSheet(0); if (typeof closeScalpelDrawer === 'function') closeScalpelDrawer(); if (typeof v6FocusPrivacyPanel === 'function') v6FocusPrivacyPanel(); else if (S.page !== 'vector') go('vector'); });
var sigPillEl = $('#sig-pill'); if (sigPillEl) sigPillEl.addEventListener('click', signalSheet);

/* ═════════════════════ 事件委托 ═════════════════════ */
function foldToggle(el, key) {
  if (!el) return;
  var on = !el.classList.contains('open'); el.classList.toggle('open', on); S.open[key] = on;
  if (on) {
    if (motionOn() && typeof motionTheme === 'function' && motionTheme() === 'cyber') {
      el.classList.remove('cy-fold-pulse');
      void el.offsetWidth;
      el.classList.add('cy-fold-pulse');
      clearTimeout(el._cyFoldT);
      el._cyFoldT = setTimeout(function () { el.classList.remove('cy-fold-pulse'); }, 180);
    }
    placeSegs(el); ensureAboveTabbar(el);
  }
  saveFolds(key);
  scheduleWpSceneSync();
  setTimeout(scheduleWpSceneSync, 240);
  return on;
}
function ctxDev(a) { var box = a.closest('[data-dev]') || a.closest('[data-side]'); return box ? { box: box, d: devBy(box.getAttribute('data-dev') || box.getAttribute('data-side')) } : { box: null, d: null }; }
function selectedDevs() { return S.devices.filter(function (x) { return S.picked[x.mac]; }); }
function runBatch(act) {
  var sel = selectedDevs(); if (!sel.length) { toast('先勾选设备', 'warn'); return; }
  if (act === 'b-tpl') { tplSheet(sel); return; }
  var T = { 'b-clear': ['清除限速', function (d) { return api.action('rule_clear', { mac: d.mac }); }],
    'b-cdelay': ['清除延迟', function (d) { return api.action('delay_clear', { mac: d.mac }); }],
    'b-block': ['封锁', function (d) { return api.action('bl_add', { mac: d.mac }); }],
    'b-unblock': ['解除封锁', function (d) { return d.blocked ? api.action('bl_del', { mac: d.mac }) : Promise.resolve(); }] }[act];
  var gw = act === 'b-block' ? sel.filter(looksLikeGateway) : [];
  confirmSheet('批量' + T[0], '将对 ' + sel.length + ' 台设备执行「' + T[0] + '」' + (gw.length ? '<br><b style="color:var(--red)">其中 ' + gw.map(function (d) { return esc(d.name); }).join('、') + ' 看起来像网关，封锁可能让热点断网</b>' : ''), T[0], { safe: act === 'b-unblock' }).then(function (ok) {
    if (!ok) return;
    var okN = 0, chain = Promise.resolve();
    sel.forEach(function (d) { chain = chain.then(function () { return T[1](d).then(function () { okN++; }, function () {}); }); });
    chain.then(function () { toast(T[0] + ' ' + okN + '/' + sel.length + ' 台完成', okN === sel.length ? 'ok' : 'warn'); return globalRefresh(); });
  });
}
document.addEventListener('click', function (e) {
  var t = evEl(e), q;
  if (!t || !t.closest) return;
  if (!t.closest('.dd')) closeDD();
  if ((q = t.closest('.seg button'))) {
    var sg = q.parentNode, k = sg.getAttribute('data-seg'), v = q.getAttribute('data-v');
    if (q.classList.contains('on') && k !== 'delay-pre') return;
    if (sg.classList.contains('pending')) return;   // 上一次切换还在提交
    var sgd = ctxDev(q).d; if (sgd && S.busy[sgd.mac] && k !== 'delay-pre' && k !== 'q-act') { toast('这台设备还有操作在进行', 'warn'); return; }
    $$('button', sg).forEach(function (b) { b.classList.toggle('on', b === q); });
    sg.classList.remove('jelly'); placeSegs(sg.parentNode);
    if (k === 'apps-sub') { S.appsSub = v; if (typeof paintAppsDot === 'function') paintAppsDot(); var bx = $('#apps-sub'); bx.innerHTML = appsSub(); placeSegs(bx); stagger(bx); if (v === 'rules') { if (typeof paintUnknown === 'function') paintUnknown(); if (S.open.fpl) loadFP(); if (S.open.rpack) loadRulepack(); } }
    else if (k === 'aseg') { S.aseg = v; var ab = $('#aseg-body'); ab.innerHTML = v === 'stats' ? statsBody() : dpiBody(); placeSegs(ab); stagger(ab); afterAseg(); }
    else if (k === 'range') { S.statsRange = v; refreshStats(); }
    else if (k === 'hist') { S.dpiDays = +v; paintDpiHist(); paintUnkTraffic(); Promise.all([loadDpiHist(S.dpiDays), loadAppUsage(S.dpiDays)]).then(paintDpiHist); loadDpiUnk(S.dpiDays).then(paintUnkTraffic); }
    else if (k === 'pu-period') { S.puPeriod = v; refreshPU(); }
    else if (k === 'dflt') { S.dpiFilter = v; paintClients(); }
    else if (k === 'fxp') { if (v === 'off') { S.motion = false; LS.set('hnc6.motion', '0'); } else { S.motion = true; LS.set('hnc6.motion', '1'); FX = Object.assign({}, FX_PRESETS[v]); saveFx(); } fxRefresh(); toast('动画效果：' + FXP_T[v]); }
    else if (k === 'guard-mode') { busyWhile(q, api.action('clsact_mode_set', { mode: v }, { timeout: 30000, maxTime: 28 })).then(function (r) { var g = detailJSON(r); S.cfg.clsact_bpf_mode = v; if (g && typeof g === 'object') S.cfg.offload_guard = g; S.clsact = null; toast('硬件加速兜底：' + q.textContent); if (S.page === 'settings') renderSettings(false); }).catch(function (e) { toast(errText(e), 'err'); if (S.page === 'settings') renderSettings(false); }); }
    else if (k === 'aqm-mode') { busyWhile(q, api.action('tc_leaf_aqm_set', { mode: v })).then(function () { S.aqmMode = v; LS.set('hnc6.aqm', v); toast('默认队列 AQM：' + q.textContent + ' · 之后新设 / 重设的限速生效'); if (S.page === 'settings') renderSettings(false); }).catch(function (e) { toast(errText(e), 'err'); if (S.page === 'settings') renderSettings(false); }); }
    else if (k === 'glass-mode') { if (typeof setGlassMode === 'function') setGlassMode(v); toast(v === 'frosted' ? '已切换：经典毛玻璃（均匀高斯柔雾）' : '已切换：iOS 27 液态玻璃（真光学边缘折射）'); }
    else if (k === 'fxspring') { FX.spring = v; saveFx(); fxRefresh(); }
    else if (k === 'connv') { S.connView = v; paintConnSheet(); }
    else if (k === 'webacc-mode') { S.webaccMode = v; }
    else if (k === 'dev-tab') { var d0 = ctxDev(q).d, b0 = ctxDev(q).box; if (d0 && b0) { S.devTab[d0.mac] = v; if (v === 'quota') atNeed(d0); $$('[data-dev-pane]', b0).forEach(function (pn) { pn.hidden = pn.getAttribute('data-dev-pane') !== v; }); placeSegs(b0); } }
    else if (k === 'studio-mode') {
      var prevStudioMode = typeof studioCurMode === 'function' ? studioCurMode() : 'off';
      busyWhile(sg, api.action('self_studio_start', { mode: v, auto_stop_min: '15' }, { timeout: 22000, maxTime: 20 })).then(function () {
        var mTxt = { smart_screen: '已切换为「亮屏智能常驻」：亮屏无感采集，熄屏暂停采集并按需蒸馏', lease_15m: '已开启「15 分钟集中快训」：到期恢复原模式并按需蒸馏', off: '已关闭本机自训采集' }[v] || '已切换自训模式';
        if (prevStudioMode && prevStudioMode !== v) {
          undoToast(mTxt, function () {
            return api.action('self_studio_start', { mode: prevStudioMode, auto_stop_min: '15' }, { timeout: 22000, maxTime: 20 }).then(function () {
              toast('已撤销 · 恢复为' + ({ smart_screen: '「亮屏智能常驻」', lease_15m: '「15m 集中快训」', off: '「关闭」' }[prevStudioMode] || prevStudioMode));
              return loadApps();
            }).then(function () {
              if (S.page === 'apps') renderApps(false);
              if (S.page === 'stats' && S.aseg === 'dpi') paintDpi();
            });
          });
        } else {
          toast(mTxt);
        }
        return loadApps();
      }).then(function () { if (S.page === 'apps') renderApps(false); if (S.page === 'stats' && S.aseg === 'dpi') paintDpi(); }).catch(function (e2) { toast(errText(e2), 'err'); if (S.page === 'apps') renderApps(false); if (S.page === 'stats' && S.aseg === 'dpi') paintDpi(); });
    }
    else if (k === 'fgdays') { var fgd = devBy(S.fgMac); if (fgd) loadFgTl(fgd, +v); }
    else if (k === 'dns-bm') { busyWhile(sg, api.action('dns_takeover_set', { block_mode: v })).then(function () { toast('拦截方式：' + q.textContent); return loadDNS(); }).catch(function (e) { toast(errText(e), 'err'); loadDNS(); }); }
    else if (k === 'eval-days') { S.evalDays = +v; loadEval(S.evalDays); }
    else if (k === 'fg-engine') { busyWhile(sg, api.action('dpi_fg_engine', { engine: v })).then(function () { toast('前台应用判断已切换为「' + (v === 'classic' ? '灵敏实时' : '智能防抖') + '」· 时间线从此刻起生效'); return loadFgEngine(); }).catch(function (e) { toast(errText(e), 'err'); loadFgEngine(); }); }
    else if (k === 'set-lv') {
      S.setLv = v; LS.set('hnc6.set_lv', v);
      $$('#p-settings [data-lv-sec]').forEach(function (sec) {
        sec.hidden = (v !== 'all' && sec.getAttribute('data-lv-sec') !== v);
      });
    }
    else if (k === 'rmode') { S.refreshMode = v; LS.set('hnc.refresh-mode', v); toast('刷新模式：' + q.textContent); schedulePoll(50); }
    else if (k === 'qos-mode') setQos('mode', v, q);
    else if (k === 'qos-scale') setQos('scale', v, q);
    else if (k === 'encdns') { var encOk = false; busyWhile(q, api.action('encdns_set', { policy: v }, { timeout: 30000, maxTime: 28 }).then(function (r) { encOk = true; return loadEncdns().then(function () { return r; }); }, function (e) { toast(errText(e), 'err'); return loadEncdns(); })).then(function (r) { if (S.page === 'settings') renderSettings(false); if (encOk) toast('加密 DNS 拦截：' + (ENC_T[v] || v) + encdnsDetailTxt(r)); }); }
    else if (k === 'encdns-dev') { var ec = ctxDev(q); if (ec.d) { var ed = ec.d; devAct(ed.mac, function () { return api.action('encdns_set', { scope: 'device', mac: ed.mac, policy: v }, { timeout: 30000, maxTime: 28 }).then(function (r) { return loadEncdns().then(function () { return r; }); }); }, function (r) { return ed.name + ' · 加密 DNS：' + (ENC_T[v] || v) + encdnsDetailTxt(r); }, q); } }
    else if (k === 'pu-ns') { busyWhile(q, api.action('phone_usage_set', { use_netstats: v })).then(function () { toast('流量数据来源：' + q.textContent); if (S.puCfg) S.puCfg.use_netstats = v; S.pu = {}; return refreshPU(true); }).catch(function (e) { toast(errText(e), 'err'); }); }
    else if (k === 'delay-pre') {
      var cx = ctxDev(q);
      if (cx.box) {
        var di = $('[data-f="delay"]', cx.box);
        if (di) { if (typeof markDirtyInput === 'function') markDirtyInput(di); di.value = +v ? v : ''; }
        if (!+v) {
          var ji = $('[data-f="jitter"]', cx.box), li = $('[data-f="loss"]', cx.box);
          if (ji) { if (typeof markDirtyInput === 'function') markDirtyInput(ji); ji.value = ''; }
          if (li) { if (typeof markDirtyInput === 'function') markDirtyInput(li); li.value = ''; }
        }
      }
    }
    return;
  }
  if ((q = t.closest('.toggle'))) {
    // 提交中的开关不再响应(防重复提交 / 来回翻); 卡片有别的操作在跑时也先不翻, 免得界面和实际不一致
    if (q.disabled || q.classList.contains('pending')) return;
    var tc = ctxDev(q);
    if (tc.d && S.busy[tc.d.mac]) { toast('这台设备还有操作在进行', 'warn'); return; }
    var nv = q.getAttribute('aria-checked') !== 'true'; q.setAttribute('aria-checked', String(nv));
    q.classList.remove('liquid-pop', 'tog-on-fx', 'tog-off-fx');
    if (motionOn() && !(typeof lowFx === 'function' && lowFx())) {
      void q.offsetWidth;
      q.classList.add(nv ? 'tog-on-fx' : 'tog-off-fx');
      clearTimeout(q._togFxT);
      q._togFxT = setTimeout(function () { q.classList.remove('tog-on-fx', 'tog-off-fx'); }, 360);
    }
    var ta = q.getAttribute('data-act');
    if (q.hasAttribute('data-set')) { setToggleCfg(q.getAttribute('data-set'), q); return; }
    if (q.hasAttribute('data-selftog')) { selfToggle(q, q.getAttribute('data-selftog')); return; }
    if (q.hasAttribute('data-local')) return;   // 表单内开关, 点「保存」才提交
    if (ta === 'wl-mode') { setWhitelistMode(nv, q); return; }
    if (!tc.d) return;
    var tMac = tc.d.mac, tNm = tc.d.name;
    if (ta === 'sqm') devAct(tMac, function () { return api.action('rule_sqm', { mac: tMac, enabled: String(nv) }); }, nv ? '已开启低延迟模式' : '已关闭低延迟模式', q, { undo: function () { return devAct(tMac, function () { return api.action('rule_sqm', { mac: tMac, enabled: String(!nv) }); }, !nv ? '已恢复开启低延迟模式' : '已撤销开启低延迟模式'); } });
    if (ta === 'appqos') devAct(tMac, function () { return api.action('app_qos_set', { mac: tMac, enabled: String(nv) }); }, nv ? '已开启按应用分优先级（约 3 秒内生效）' : '已关闭按应用分优先级', q, { undo: function () { return devAct(tMac, function () { return api.action('app_qos_set', { mac: tMac, enabled: String(!nv) }); }, !nv ? '已恢复开启按应用分优先级' : '已撤销开启按应用分优先级'); } });
    if (ta === 'wl') devAct(tMac, function () { return api.action('device_whitelist_set', { mac: tMac, enabled: String(nv) }); }, nv ? tNm + ' 已加入白名单' : tNm + ' 已移出白名单', q, { undo: function () { return devAct(tMac, function () { return api.action('device_whitelist_set', { mac: tMac, enabled: String(!nv) }); }, !nv ? tNm + ' 已恢复加入白名单' : tNm + ' 已移出白名单'); } });
    return;
  }
  if ((q = t.closest('[data-filter]'))) { S.filter = q.getAttribute('data-filter'); LS.set('hnc_device_filter', S.filter); closeDD(); listFreezeUntil = 0; renderDevList(false); renderDevices(false); return; }
  if ((q = t.closest('[data-style-pick]'))) { var rs = q.getBoundingClientRect(); setStyle(q.getAttribute('data-style-pick'), rs.left + rs.width / 2, rs.top + rs.height / 2); return; }
  if ((q = t.closest('[data-theme-pick]'))) { var r = q.getBoundingClientRect(); setTheme(q.getAttribute('data-theme-pick'), r.left + r.width / 2, r.top + r.height / 2); return; }
  if ((q = t.closest('[data-lg-variant-pick]'))) { setLgVariant(q.dataset ? q.dataset.lgVariantPick : q.getAttribute('data-lg-variant-pick')); return; }
  if ((q = t.closest('[data-gx-tint]'))) { setGlassTint(q.getAttribute('data-gx-tint')); return; }
  if ((q = t.closest('[data-wp-blur]'))) { LS.set('hnc6.wp_blur_manual', '1'); setWpBlur(q.getAttribute('data-wp-blur')); return; }
  if ((q = t.closest('[data-wp-dim]'))) { setWpDim(q.getAttribute('data-wp-dim')); return; }
  if ((q = t.closest('[data-wp-step]'))) { var sp0 = String(q.getAttribute('data-wp-step') || '').split(':'); if (sp0[0] === 'blur') { LS.set('hnc6.wp_blur_manual', '1'); setWpBlur(Math.round(num(S.wpBlur, 0)) + num(sp0[1], 0)); } else if (sp0[0] === 'dim') setWpDim(Math.round(num(S.wpDim, 12)) + num(sp0[1], 0)); return; }
  if ((q = t.closest('[data-qh-fix]'))) { execQuickHealthFix(q.getAttribute('data-qh-fix'), q.getAttribute('data-qh-params') || '', q); return; }
  if ((q = t.closest('[data-qh-jump]'))) { var qCard = q.closest('[data-qh-id]'); jumpQuickHealthTarget(q.getAttribute('data-qh-jump'), qCard ? qCard.getAttribute('data-qh-id') : ''); return; }
  if ((q = t.closest('[data-al]'))) { var row = q.closest('[data-alid]'); alertAction(q.getAttribute('data-al'), row.getAttribute('data-alid'), row.getAttribute('data-almac')); return; }
  if ((q = t.closest('[data-cand]'))) { candAct(q.getAttribute('data-cand'), q.closest('[data-apex]').getAttribute('data-apex')); return; }
  if ((q = t.closest('[data-excl]'))) { excludeApp(q.getAttribute('data-excl'), q.getAttribute('data-name')); return; }
  if ((q = t.closest('[data-exp-min]'))) { S.expMin = +q.getAttribute('data-exp-min'); $$('[data-exp-min]').forEach(function (b) { b.classList.toggle('on', b === q); }); $('#exp-from').value = dtLocal(Date.now() - S.expMin * 60000); $('#exp-to').value = dtLocal(Date.now()); return; }
  if ((q = t.closest('[data-dl]'))) { downloadExport(q.getAttribute('data-dl'), q.getAttribute('data-url')); return; }
  if ((q = t.closest('[data-cnk]'))) { var cm = S.connMac || (ctxDev(q).d || {}).mac; if (cm) connActSheet(cm, q.getAttribute('data-cnk')); return; }
  if ((q = t.closest('[data-cbdel]'))) {
    var kv2 = q.getAttribute('data-cbdel').split('|'), dm = S.connMac; if (!dm) return;
    var bKind = kv2[0], bVal = kv2.slice(1).join('|');
    var prevBlks = (S.conn[dm] && S.conn[dm].r && S.conn[dm].r.blocks) || [];
    var prevBlk = prevBlks.filter(function (x) { return x.kind === bKind && x.value === bVal; })[0];
    var prevLbl = prevBlk ? (prevBlk.label || '') : '';
    api.action('conn_block_del', { mac: dm, kind: bKind, value: bVal }).then(function () {
      undoToast('已解除封锁 ' + bVal, function () {
        return api.action('conn_block_add', { mac: dm, kind: bKind, value: bVal, label: prevLbl }).then(function () {
          toast('已恢复封锁 ' + bVal);
          return loadConns(dm);
        }).then(function () {
          if (S.connMac === dm) paintConnSheet();
          paintConnMini(dm);
        });
      });
      return loadConns(dm);
    }).then(paintConnSheet).catch(function (e2) { toast(errText(e2), 'err'); });
    return;
  }
  if ((q = t.closest('[data-unign]'))) { api.action('discover_unignore', { id: q.getAttribute('data-unign') }).then(function () { toast('已撤销忽略'); return loadDisc(); }).catch(function (e2) { toast(errText(e2), 'err'); }); return; }
  if ((q = t.closest('[data-urdel]'))) { var urid = q.getAttribute('data-urdel'), urn = q.getAttribute('data-name'); confirmSheet('删除规则「' + urn + '」？', '删除后这个应用又会变回「认不出」，可能重新出现在新发现列表里。', '删除').then(function (ok) { discSheet(); S.discManage = true; paintDiscSheet(); if (!ok) return; api.action('user_rule_del', { id: urid }).then(function () { toast('已删除'); return loadDisc(); }).catch(function (e2) { toast(errText(e2), 'err'); }); }); return; }
  if ((q = t.closest('[data-disc]'))) { discOpenDetail(q.getAttribute('data-disc')); return; }
  if ((q = t.closest('[data-dcat]'))) { if (S.discForm) { S.discForm.cat = q.getAttribute('data-dcat'); $$('[data-dcat]').forEach(function (b) { b.classList.toggle('on', b === q); }); } return; }
  if ((q = t.closest('[data-dsuf]'))) { if (S.discForm) { var sx = q.getAttribute('data-dsuf'); S.discForm.sufs[sx] = !S.discForm.sufs[sx]; q.classList.toggle('on', S.discForm.sufs[sx]); } return; }
  if ((q = t.closest('[data-rule-tpl]'))) { ruleTemplate(q.getAttribute('data-rule-tpl')); return; }
  if ((q = t.closest('[data-mm-open]'))) { var mmp = q.getAttribute('data-mm-open').split('|'); mergeSheet(mmp[0], mmp[1]); return; }
  if ((q = t.closest('[data-mm-unmerge]'))) { var mmu = q.getAttribute('data-mm-unmerge').split('|'); unmergeSheet(mmu[0], mmu[1] || ''); return; }
  // 模拟环境 / 应用限时 / 类别封锁
  if ((q = t.closest('[data-sim-preset]'))) { var spk = q.getAttribute('data-sim-preset'); api.action('sim_preset', { preset: spk }).then(simAfter('已载入预设「' + ((SIM_P[spk] || [spk])[0]) + '」· 模拟环境已开启')).then(function () { if (typeof pruneSimPicked === 'function') pruneSimPicked(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); return; }
  if ((q = t.closest('[data-sim-del]'))) { var sdm = q.getAttribute('data-sim-del'), sdn = q.getAttribute('data-name'); if (S.picked && sdm) delete S.picked[String(sdm).toLowerCase()]; api.action('sim_device_del', { mac: sdm }).then(simAfter('已删除 ' + sdn)).then(function () { if (typeof pruneSimPicked === 'function') pruneSimPicked(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); return; }
  if ((q = t.closest('[data-atl]'))) { var atd = ctxDev(q).d; if (atd) appTimeSheet(atd, q.getAttribute('data-atl'), q.getAttribute('data-name') || q.getAttribute('data-atl')); return; }
  if ((q = t.closest('[data-cblk]'))) {
    var cbd = ctxDev(q).d; if (!cbd) return;
    var cbMac = cbd.mac, cat = q.getAttribute('data-cblk'), catLbl = catLabel(cat), cen = !q.classList.contains('on'), ccnt = q.querySelector('small');
    var go2 = function () {
      return devAct(cbMac, function () { return api.action('category_block_set', { mac: cbMac, category: cat, enabled: String(cen) }); }, (cen ? '已封锁「' : '已解除「') + catLbl + '」类应用', null, {
        undo: function () {
          return devAct(cbMac, function () { return api.action('category_block_set', { mac: cbMac, category: cat, enabled: String(!cen) }); }, (!cen ? '已恢复封锁「' : '已撤销封锁「') + catLbl + '」类应用').then(function () { return loadAppTime(cbMac, true); });
        }
      }).then(function () { return loadAppTime(cbMac, true); });
    };
    if (cen) confirmSheet('封锁「' + catLbl + '」类应用？', esc(cbd.name) + ' 将无法使用这一类的' + (ccnt ? ' ' + esc(ccnt.textContent) + ' 个' : '') + '应用' + (cat === 'social' ? '。<br>「社交」包含字节系服务，同公司的其他应用也可能受影响' : '') + '。可以随时再点一次解除。', '封锁').then(function (ok) { if (ok) go2(); });
    else go2();
    return;
  }
  if ((q = t.closest('[data-fw-del]'))) {
    var pk = q.getAttribute('data-fw-del');
    api.action('flywheel_exclude_set', { op: 'remove', pkg: pk }).then(function () {
      undoToast('已移除 ' + pk, function () {
        return api.action('flywheel_exclude_set', { op: 'add', pkg: pk }).then(function () {
          toast('已恢复排除 ' + pk);
          return loadConfig();
        }).then(function () {
          if (S.page === 'settings') renderSettings(false);
          if (S.page === 'apps') renderApps(false);
        });
      });
      return loadConfig();
    }).then(function () { if (S.page === 'settings') renderSettings(false); if (S.page === 'apps') renderApps(false); }).catch(function (e2) { toast(errText(e2), 'err'); });
    return;
  }
  if ((q = t.closest('[data-fpdel]'))) { var fid = q.getAttribute('data-fpdel'), fall = fid === '__all'; confirmSheet(fall ? '撤销全部识别纠正？' : '撤销这条识别纠正？', '之后这类连接重新按规则库和自动学习来识别。', '撤销').then(function (ok) { if (ok) busyWhile(q, api.action('dpi_correct_del', fall ? { all: 'true' } : { id: fid })).then(function () { toast('已撤销'); return loadFP(); }).catch(function (e2) { toast(errText(e2), 'err'); }); }); return; }
  if ((q = t.closest('[data-revoke]'))) { var tid = q.getAttribute('data-revoke'); confirmSheet('撤销「' + q.getAttribute('data-label') + '」的授权？', '这台设备需要重新配对才能远程访问。', '撤销').then(function (ok) { if (ok) api.action('pair_revoke', { token: tid }).then(function () { toast('已撤销'); loadTokens(); }).catch(function (e2) { toast(errText(e2), 'err'); }); }); return; }
  if ((q = t.closest('[data-pu-pre]'))) { var sl = q.getAttribute('data-slot'), gv = q.getAttribute('data-pu-pre'), inpEl = $('#pu-in-plan-' + sl); if (inpEl) { if (typeof markDirtyInput === 'function') markDirtyInput(inpEl); inpEl.value = gv === '0' ? '0' : gv; } $$('[data-pu-pre][data-slot="' + sl + '"]').forEach(function (b) { b.classList.toggle('on', b === q); }); return; }
  var a = t.closest('[data-act]'); if (!a || a.disabled) return;
  var act = a.getAttribute('data-act'), cx2 = ctxDev(a), d = cx2.d, box = cx2.box;
  switch (act) {
    case 'dd': var dd = a.closest('.dd'), was = dd.classList.contains('open'); closeDD(); dd.classList.toggle('open', !was); break;
    case 'set-fold-toggle':
      var allCards = $$('#p-settings .scard[data-foldkey]');
      var visibleCards = allCards.filter(function (c) { var sec = c.closest('[data-lv-sec]'); return !sec || !sec.hidden; });
      var hasOpen = visibleCards.some(function (c) { return c.classList.contains('open'); });
      visibleCards.forEach(function (c, idx) {
        var k2 = c.getAttribute('data-foldkey'), shouldOpen = !hasOpen && (S.setLv !== 'all' || idx < 4);
        c.classList.toggle('open', shouldOpen); S.open[k2] = shouldOpen; saveFolds(k2);
        if (shouldOpen) placeSegs(c);
      });
      a.textContent = !hasOpen ? '全部收起' : '展开常用';
      break;
    case 'fold': var key = a.getAttribute('data-key'), selKey = (window.CSS && CSS.escape) ? CSS.escape(key) : String(key || '').replace(/["\\]/g, '\\$&'), fw = a.closest('[data-foldkey="' + selKey + '"]') || document.getElementById(key); var opened = foldToggle(fw, key);
      if (opened && key === 'scard-dpv' && typeof dpvLoadSilent === 'function' && (!DPV_STATE.lastData || !DPV_STATE.lastData.sampled_ok)) dpvLoadSilent();
      if (opened && (key === 'logs' || key === 'scard-diag') && S.open.logs) loadLog();
      if (opened && (key === 'tokens' || key === 'scard-rem') && S.open.tokens) loadTokens();
      if (opened && key === 'dnst') loadDNS(); if (opened && key === 'fpl') loadFP(); if (opened && key === 'pwr') loadPower(false);
      if (opened && key === 'deval') loadEval();
      if (opened && key === 'fgeng') loadFgEngine();
      if (opened && key === 'rpack') loadRulepack();
      if (opened && /^(at|cb)-/.test(key)) loadAppTime(key.slice(3));
      var ftBtn = $('#p-settings [data-act="set-fold-toggle"]');
      if (ftBtn) {
        var anyOp = $$('#p-settings .scard.open').length > 0;
        ftBtn.textContent = anyOp ? '全部收起' : '展开常用';
      }
      break;
    case 'toggle-dev':
      if (!d) break;
      if (S.batch) { if (S.picked[d.mac]) delete S.picked[d.mac]; else S.picked[d.mac] = 1; box.classList.toggle('picked', !!S.picked[d.mac]); var pn = $('#picked-n'); if (pn) pn.textContent = Object.keys(S.picked).length; anim(box, [{ transform: 'scale(.97)' }, { transform: 'none' }], { duration: 260, easing: 'ease-out' }); break; }
      if (wide()) {
        var same = S.sel === d.mac; S.sel = d.mac; $$('.dev.sel').forEach(function (x) { x.classList.remove('sel'); }); box.classList.add('sel');
        var sd = $('#dev-side'); if (same) morph(sd, devSide()); else sd.innerHTML = devSide();   // 换设备才播侧栏滑入; 点同一台只就地刷新
        placeSegs(sd); if (d.online) refreshConnMini(d.mac);
      }
      else {
        var fi = $('.fold-in', box); if (!S.open[d.mac]) { fi.innerHTML = devBody(d); }
        foldToggle(box, d.mac); a.setAttribute('aria-expanded', String(!!S.open[d.mac])); placeSegs(box);
        if (S.open[d.mac] && d.online) refreshConnMini(d.mac);
        if (!S.open[d.mac]) { (S.closingAt = S.closingAt || {})[d.mac] = Date.now(); freezeList(900); }   // 收起动画期间后台刷新不清空卡片内容   // 收起后等折叠动画走完, 再把顺序过时的列表平滑重排
      }
      break;
    case 'conns': if (d) connSheet(d); break;
    case 'ident-edit': if (d) identSheet(d); break;
    case 'fg-tl': if (d) fgTimelineSheet(d); break;
    case 'merge-yes': if (d && d.merge) doMerge(d.mac, d.merge.old_mac, d.merge.old_name || d.merge.old_mac, false); break;
    case 'merge-no': if (d && d.merge) dismissMerge(d.mac, d.merge.old_mac, d.merge.old_name || d.merge.old_mac); break;
    case 'device-unmerge': if (d) unmergeSheet(d.mergedInto || d.mac, d.mergedInto ? d.mac : (d.mergedFrom || '')); break;
    case 'fx-demo': fxDemo(a.getAttribute('data-demo')); break;
    case 'fx-perf': setLowFx(!PERF.low, false); PERF.strikes = 0; fxRefresh(); toast(PERF.low ? '已切到简化动画' : '已恢复完整动画'); break;
    case 'self-conns': selfConnSheet(); break;
    case 'quick-health': openQuickHealthSheet(false); break;
    case 'qh-refresh': openQuickHealthSheet(true); break;
    case 'qh-set-balanced':
      S.refreshMode = 'balanced'; LS.set('hnc.refresh-mode', 'balanced');
      toast('已切回均衡刷新模式 · 降低前台轮询耗电'); schedulePoll(50);
      if ($('#sheet') && $('#sheet').dataset.kind === 'quick-health') renderQuickHealthSheet(S.quickHealth, true);
      if (S.page === 'settings') renderSettings(false);
      break;
    case 'apply-limit':
      if (!d || !box) break;
      (function () {
        var lv = [readNum(box, 'down'), readNum(box, 'up')];
        var macL = d.mac, nmL = d.name, simL = d.sim, prevLimOn = d.limitOn, prevDn = d.down, prevUp = d.up;
        var newDn = mbsToMbps(lv[0]), newUp = mbsToMbps(lv[1]);
        var bwScope = a.closest('.bw-ctrl') || box;
        devAct(macL, function () {
          return doLimit(d, newDn, newUp).then(function (res) {
            if (typeof clearDirtyInputs === 'function') clearDirtyInputs(bwScope);
            return res;
          });
        }, function (res) { return limitDoneText(res, nmL); }, a, {
          undo: function () {
            return devAct(macL, function () {
              var curD = devBy(macL) || { mac: macL, sim: simL };
              return (prevLimOn && (prevDn > 0 || prevUp > 0) ? doLimit(curD, prevDn, prevUp) : api.action('rule_clear', { mac: macL })).then(function (res) {
                if (typeof clearDirtyInputs === 'function') clearDirtyInputs(bwScope);
                return res;
              });
            }, function (res) {
              if (res && res.mode) return limitDoneText(res, nmL);
              return prevLimOn && (prevDn > 0 || prevUp > 0) ? '已恢复 ' + nmL + ' 原有限速' : '已撤销 ' + nmL + ' 的限速';
            });
          }
        });
      })();
      break;
    case 'clear-limit':
      if (!d || !box) break;
      (function () {
        var macCL = d.mac, nmCL = d.name, simCL = d.sim, hadLim = d.limitOn && (d.down > 0 || d.up > 0), prevDnCL = d.down, prevUpCL = d.up;
        var bwScopeCL = a.closest('.bw-ctrl') || box;
        devAct(macCL, function () {
          return api.action('rule_clear', { mac: macCL }).then(function (res) {
            if (typeof clearDirtyInputs === 'function') clearDirtyInputs(bwScopeCL);
            return res;
          });
        }, '已清除 ' + nmCL + ' 的限速', a, hadLim ? {
          undo: function () {
            return devAct(macCL, function () {
              return doLimit(devBy(macCL) || { mac: macCL, sim: simCL }, prevDnCL, prevUpCL).then(function (res) {
                if (typeof clearDirtyInputs === 'function') clearDirtyInputs(bwScopeCL);
                return res;
              });
            }, function (res) { return res && res.mode ? limitDoneText(res, nmCL) : '已恢复 ' + nmCL + ' 的限速'; });
          }
        } : null);
      })();
      break;
    case 'apply-delay':
      if (!d || !box) break;
      (function () {
        var dv = [readNum(box, 'delay'), readNum(box, 'jitter'), readNum(box, 'loss')];
        var macD = d.mac, nmD = d.name, simD = d.sim, prevHasD = d.hasDelay, prevDly = d.delay, prevJit = d.jitter, prevLoss = d.loss;
        var dlyScope = a.closest('[data-foldkey]') || box;
        devAct(macD, function () {
          return doDelay(d, dv[0], dv[1], dv[2]).then(function (res) {
            if (typeof clearDirtyInputs === 'function') clearDirtyInputs(dlyScope);
            return res;
          });
        }, dv[0] || dv[1] || dv[2] ? '已对 ' + nmD + ' 注入延迟' : '已清除延迟', a, {
          undo: function () {
            return devAct(macD, function () {
              var curD = devBy(macD) || { mac: macD, sim: simD };
              return (prevHasD ? doDelay(curD, prevDly, prevJit, prevLoss) : api.action('delay_clear', { mac: macD })).then(function (res) {
                if (typeof clearDirtyInputs === 'function') clearDirtyInputs(dlyScope);
                return res;
              });
            }, prevHasD ? '已恢复 ' + nmD + ' 原有延迟参数' : '已撤销 ' + nmD + ' 的延迟注入');
          }
        });
      })();
      break;
    case 'clear-delay':
      if (!d || !box) break;
      (function () {
        var macCD = d.mac, nmCD = d.name, simCD = d.sim, hadDly = d.hasDelay, prevDlyCD = d.delay, prevJitCD = d.jitter, prevLossCD = d.loss;
        var dlyScopeCD = a.closest('[data-foldkey]') || box;
        devAct(macCD, function () {
          return api.action('delay_clear', { mac: macCD }).then(function (res) {
            if (typeof clearDirtyInputs === 'function') clearDirtyInputs(dlyScopeCD);
            return res;
          });
        }, '已清除 ' + nmCD + ' 的延迟', a, hadDly ? {
          undo: function () {
            return devAct(macCD, function () {
              return doDelay(devBy(macCD) || { mac: macCD, sim: simCD }, prevDlyCD, prevJitCD, prevLossCD).then(function (res) {
                if (typeof clearDirtyInputs === 'function') clearDirtyInputs(dlyScopeCD);
                return res;
              });
            }, '已恢复 ' + nmCD + ' 的延迟参数');
          }
        } : null);
      })();
      break;
    case 'unblock':
      if (!d || !box) break;
      (function () {
        var uMac = d.mac, uName = d.name;
        devAct(uMac, function () { return api.action('bl_del', { mac: uMac }); }, uName + ' 已解除封锁', a, {
          undo: function () { return devAct(uMac, function () { return api.action('bl_add', { mac: uMac }); }, uName + ' 已恢复封锁'); }
        });
      })();
      break;
    case 'rename': if (!d || !box) break; renameSheet(d.mac, d.manual || d.name !== d.mac ? d.name : ''); break;
    case 'copy-mac': if (!d || !box) break; copyText(d.mac).then(function (ok) { toast(ok ? '已复制 ' + d.mac : '复制失败', ok ? 'ok' : 'err'); }); break;
    case 'trend': if (!d || !box) break; busyWhile(a, loadTrend(d, box)); break;
    case 'applim-save': case 'applim-clear':
      if (!d || !box) break;
      var row2 = a.closest('[data-app]'); if (!row2) break;
      (function () {
        var app = row2.getAttribute('data-app'), lim = act === 'applim-clear' ? 0 : mbsToMbps($('input', row2).value);
        var aMac = d.mac;
        var prevIt = (S.appLimits || []).filter(function (x) { return String(x.mac || '').toLowerCase() === aMac && x.app_id === app; })[0];
        var prevAppLim = prevIt ? num(prevIt.down_mbps) : 0;
        var catItem = (typeof APP_CATALOG !== 'undefined' && APP_CATALOG && APP_CATALOG[app]);
        var nm = (catItem && catItem.name) || app;
        // 应用限速表先刷新再重绘卡片: 此前卡片先按旧表画一遍, 再按新表画一遍(两次整卡重绘, 保存的值闪回旧值)
        devAct(aMac, function () {
          return (lim > 0 ? api.action('app_limit_set', { mac: aMac, app_id: app, down_mbps: trim0(lim.toFixed(3)) }) : api.action('app_limit_clear', { mac: aMac, app_id: app })).then(function (r) {
            if (typeof clearDirtyInputs === 'function') clearDirtyInputs(row2);
            return loadAppLimits().then(function () { return r; });
          });
        }, lim > 0 ? '已限速 ' + nm : nm + ' 不再限速', a, (lim !== prevAppLim) ? {
          undo: function () {
            return devAct(aMac, function () {
              return (prevAppLim > 0
                ? api.action('app_limit_set', { mac: aMac, app_id: app, down_mbps: trim0(prevAppLim.toFixed(3)) })
                : api.action('app_limit_clear', { mac: aMac, app_id: app })
              ).then(function (r) {
                if (typeof clearDirtyInputs === 'function') clearDirtyInputs(row2);
                return loadAppLimits().then(function () { return r; });
              });
            }, prevAppLim > 0 ? '已恢复 ' + nm + ' 原有限速' : '已撤销 ' + nm + ' 限速');
          }
        } : null);
      })();
      break;
    case 'refresh': busyWhile(a, api.action('refresh', {}, { timeout: 15000, maxTime: 13 }).catch(function () {})).then(function () { return globalRefresh('已刷新 · ' + S.devices.filter(function (x) { return x.online; }).length + ' 台在线'); }); break;
    case 'clear-all': confirmSheet('清空所有规则', '移除全部限速、延迟、黑名单（设备列表保留）', '清空').then(function (ok) { if (ok) api.action('cleanup_rules', {}, { timeout: 30000, maxTime: 28 }).then(function () { if (typeof clearDirtyInputs === 'function') clearDirtyInputs(); return globalRefresh('已清空所有规则'); }).catch(function (e2) { toast(errText(e2), 'err'); }); }); break;
    case 'clean-offline': doCleanOffline(); break;
    case 'release': doRelease(); break;
    case 'batch': S.batch = !S.batch; S.picked = {}; renderDevices(false); break;
    case 'b-all': visibleDevs().forEach(function (x) { S.picked[x.mac] = 1; }); renderDevices(false); break;
    case 'b-none': S.picked = {}; renderDevices(false); break;
    case 'b-tpl': case 'b-clear': case 'b-cdelay': case 'b-block': case 'b-unblock': runBatch(act); break;
    case 'tpl':
      var tg = S.batch ? selectedDevs() : wide() && S.sel ? [devBy(S.sel)].filter(Boolean) : S.devices.filter(function (x) { return S.open[x.mac]; });
      tplSheet(tg, true); break;
    case 'quota-save':
      if (!d || !box) break;
      var qd = readNum(box, 'q-daily'), qm = readNum(box, 'q-month'), qt = mbsToMbps(readNum(box, 'q-thr')), qab = $('[data-seg="q-act"] button.on', box), qa = qab ? qab.getAttribute('data-v') : 'throttle';
      if (!(qd > 0) && !(qm > 0)) { toast('每日或每月至少填一个上限', 'warn'); break; }
      if (qd < 0 || qm < 0) { toast('上限不能是负数', 'err'); break; }
      var qScopeS = a.closest('[data-foldkey]') || box;
      devAct(d.mac, function () { var qp = { mac: d.mac, daily_gb: trim0(qd.toFixed(3)), monthly_gb: trim0(qm.toFixed(3)), action: qa }; if (qt > 0) qp.throttle_mbps = trim0(qt.toFixed(3)); return api.action('quota_set', qp).then(function (res) { if (typeof clearDirtyInputs === 'function') clearDirtyInputs(qScopeS); return res; }); }, '已保存 ' + d.name + ' 的流量配额', a); break;
    case 'quota-clear': if (!d || !box) break; (function () { var qScopeC = a.closest('[data-foldkey]') || box; devAct(d.mac, function () { return api.action('quota_clear', { mac: d.mac }).then(function (res) { if (typeof clearDirtyInputs === 'function') clearDirtyInputs(qScopeC); return res; }); }, '已删除流量配额', a); })(); break;
    case 'sched-edit': if (!d || !box) break; schedSheet(d); break;
    case 'sched-clear': if (!d || !box) break; confirmSheet('清除分时段？', '删除 ' + esc(d.name) + ' 的全部时段，恢复手动限速。', '清除').then(function (ok) { if (ok) devAct(d.mac, function () { return api.action('schedule_clear', { mac: d.mac }); }, '已清除分时段'); }); break;
    case 'pu-save': puSave(); break;
    case 'sim-off': simSet(false).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'sim-add': simAddSheet(); break;
    case 'sim-clear': confirmSheet('清空模拟设备？', '删除全部模拟设备（不影响真实设备）。', '清空').then(function (ok) { if (ok) { if (typeof pruneSimPicked === 'function') pruneSimPicked(true); api.action('sim_clear', {}).then(simAfter('已清空模拟设备')).then(function () { if (typeof pruneSimPicked === 'function') pruneSimPicked(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); } }); break;
    case 'offload-dismiss': SS.set('hnc.hw-dismiss', S.offload.detail); renderOffloadBanner(); break;
    case 'svc-pause': confirmPause(); break;
    case 'bridge-retry': boot(true); break;
    case 'bridge-start': runLocalControl('resume'); break;
    // 应用页
    case 'export-build': buildExport(a); break;
    case 'export-list': busyWhile(a, loadExports()); break;
    case 'self-purge': confirmSheet('清理自学习明细？', '删除 run/self_attrib.*.jsonl 明细（已学到的规则保留）。', '清理').then(function (ok) { if (ok) api.action('self_attrib_purge').then(function (r3) { toast('已清理 · ' + (r3.detail || '')); }).catch(function (e2) { toast(errText(e2), 'err'); }); }); break;
    // 分析页
    case 'dpi-refresh': loadDpi(true); toast('已刷新'); break;
    case 'disc-open': case 'disc-back': case 'disc-manage': case 'disc-scan': case 'disc-probe': case 'disc-ignore': case 'disc-confirm': discAct(act); break;
    case 'dpi-rebind': busyWhile(a, api.action('dpi_rebind')).then(function () { toast('已请求 dpid 重新绑定'); setTimeout(function () { loadDpi(true); }, 2500); setTimeout(function () { loadDpi(true); }, 6000); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'rules-export': case 'rules-import': case 'rules-reset': case 'rules-update': rulesAct(act); break;
    // 设置页
    case 'log-refresh': S.logFile = $('#log-file').value; loadLog(); break;
    case 'log-copy': copyText(S.logText || '').then(function (ok) { toast(ok ? '日志已复制' : '复制失败', ok ? 'ok' : 'err'); }); break;
    case 'hs-save': busyWhile(a, hsSave()); break;
    case 'hs-start': busyWhile(a, hsStart()); break;
    case 'hs-stop': confirmSheet('关闭热点？', '已连接的设备会立即断开。', '关闭').then(function (ok) { if (ok) api.action('hotspot_stop').then(function () { toast('已发出关热点命令'); setTimeout(globalRefresh, 2500); }).catch(function (e2) { toast(errText(e2), 'err'); }); }); break;
    case 'iface-save': var ifv = $('#iface-pref').value.trim(); if (ifv && ifv !== 'auto' && !/^[A-Za-z0-9_.-]{1,15}$/.test(ifv)) { toast('接口名不合法', 'err'); break; }
      busyWhile(a, api.action('hotspot_iface_set', { iface: ifv === 'auto' ? '' : ifv })).then(function () { toast('热点接口偏好：' + (ifv || 'auto')); return loadConfig(); }).then(function () { renderSettings(false); globalRefresh(); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'ud-save':
      var udSw = $('[data-set="ud"]'), udOn = udSw ? udSw.getAttribute('aria-checked') === 'true' : !(S.alertCfg && S.alertCfg.unknown_device && S.alertCfg.unknown_device.enabled === false);
      busyWhile(a, api.action('alert_config_set', udParams(udOn))).then(function () { toast('新设备提醒已保存'); return reloadAlertCfg(); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'aq-save': busyWhile(a, api.action('alert_config_set', { section: 'monthly_quota', enabled: 'true', limit_gb: String(num($('#aq-gb').value, 10)), warn_pct: String(clamp(Math.round(num($('#aq-pct').value, 80)), 1, 99)) })).then(function () { toast('月度配额已保存'); return api.getSafe('/api/alert_config', null, S.alertCfg); }).then(function (r3) { S.alertCfg = r3; paintUsage(); renderSettings(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'ar-save':
      var dMin = num($('#ar-dmin').value, 24), dMax = num($('#ar-dmax').value, 320), uMin = num($('#ar-umin').value, 8), uMax = num($('#ar-umax').value, 80), rDel = num($('#ar-delta').value, 25);
      if (dMax < dMin || uMax < uMin) { toast('峰值带宽不能低于保底带宽', 'err'); break; }
      busyWhile(a, api.action('autorate_set', { autorate_enabled: 'true', down_min_mbps: String(dMin), down_max_mbps: String(dMax), up_min_mbps: String(uMin), up_max_mbps: String(uMax), rtt_delta_ms: String(rDel) })).then(function () { toast('5G 自适应总带宽参数已保存并启用'); return loadConfig(); }).then(function () { renderSettings(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'pu-sim-edit':
      var targetSlot = Math.round(num(a.getAttribute('data-slot'), 0));
      S.puEditSlot = (S.puEditSlot === targetSlot) ? 0 : targetSlot;
      paintPU(); break;
    case 'pu-inline-save':
      var sSlot = Math.round(num(a.getAttribute('data-slot'), 1));
      var pIn = $('#pu-in-plan-' + sSlot), bdIn = $('#pu-in-bd-' + sSlot), ancIn = $('#pu-in-anc-' + sSlot);
      var pVal = pIn && pIn.value.trim() !== '' ? num(pIn.value, 0) : 0;
      var bdVal = clamp(Math.round(num(bdIn && bdIn.value, (S.puCfg && S.puCfg.billing_day) || 1)), 1, 28);
      var ancStr = ancIn ? ancIn.value.trim() : '';
      if (pVal < 0) { toast('套餐容量不能为负数', 'err'); break; }
      if (ancStr !== '' && !(isFinite(Number(ancStr)) && Number(ancStr) >= 0)) { toast('已用校准请填 0 或正数，留空则自动统计', 'err'); break; }
      var puParams = { billing_day: String(bdVal) };
      puParams[sSlot === 1 ? 'plan_sim1_gb' : 'plan_sim2_gb'] = trim0(pVal.toFixed(2));
      puParams[sSlot === 1 ? 'anchor_sim1_gb' : 'anchor_sim2_gb'] = ancStr === '' ? '-1' : trim0(Number(ancStr).toFixed(2));
      busyWhile(a, api.action('phone_usage_set', puParams)).then(function () {
        S.puEditSlot = 0; S.pu = {};
        var st0 = $('#pu-set'); if (st0) st0._filled = false;
        toast('已保存卡' + sSlot + (pVal > 0 ? ' 套餐 ' + pVal + ' GB' : '（不设套餐上限）'));
        if (typeof loadUsage === 'function') loadUsage().then(function () { var rk = $('#pu-dev-rank'); if (rk && typeof hsMonthRankHtml === 'function') rk.innerHTML = hsMonthRankHtml(); });
        return refreshPU(true);
      }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'go-rules-hub':
      S.appsSub = 'rules'; closeSheet(); go('apps'); renderApps(false); break;
    case 'go-dpi-studio':
      S.aseg = 'dpi'; closeSheet(); go('stats'); renderStats(false); break;
    case 'rmac-save':
      var rAuto = $('#rmac-auto') && $('#rmac-auto').getAttribute('aria-checked') === 'true';
      busyWhile(a, api.action('rmac_policy_set', {
        auto_inherit: String(rAuto),
        auto_inherit_score: String(clamp(Math.round(num($('#rmac-score').value, 85)), 65, 100)),
        ephemeral_gc_minutes: String(clamp(Math.round(num($('#rmac-gc').value, 30)), 5, 1440))
      })).then(function () { toast('随机 MAC 无感继承策略已保存'); return Promise.all([loadConfig(), loadDevices().catch(function () {})]); }).then(function () { renderSettings(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'aa-save': busyWhile(a, api.action('alert_config_set', { section: 'anomaly_traffic', enabled: 'true', ratio: String(num($('#aa-ratio').value, 3)), min_mb: String(Math.round(num($('#aa-mb').value, 50))) })).then(function () { toast('异常检测已保存'); return api.getSafe('/api/alert_config', null, S.alertCfg); }).then(function (r3) { S.alertCfg = r3; renderSettings(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'gs-apply': gsApply(a); break;
    case 'sched-save':
      var sT = $('[data-local="sched-time"]').getAttribute('aria-checked') === 'true', sC = $('[data-local="sched-charge"]').getAttribute('aria-checked') === 'true';
      var st = $('#hs-t-start').value, en = $('#hs-t-end').value;
      if (sT && !(/^\d\d:\d\d$/.test(st) && /^\d\d:\d\d$/.test(en))) { toast('请填好开始和结束时间', 'err'); break; }
      var sp = { time_enable: String(sT), charging_only: String(sC) }; if (/^\d\d:\d\d$/.test(st)) sp.start = st; if (/^\d\d:\d\d$/.test(en)) sp.end = en;
      busyWhile(a, api.action('hotspot_schedule_set', sp)).then(function () { toast(sT || sC ? '已保存 · 下一次检查（约 1 分钟内）开始生效' : '已关闭定时与充电规则'); return loadConfig(); }).then(function () { renderSettings(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'ttl-save':
      var td = Math.round(num($('#ttl-days').value, -1)); if (td < 0 || td > 3650) { toast('请填 0~3650 天', 'err'); break; }
      busyWhile(a, api.action('stale_ttl_set', { days: String(td) })).then(function () { toast(td ? '离线 ' + td + ' 天后自动清理规则' : '已关闭离线规则自动清理'); return loadConfig(); }).then(function () { renderSettings(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'fw-add': var fwScope = a.closest('.set-body, .fold-in, .rows') || document, fwEl = $('input[data-fw-inp], #fw-pkg', fwScope), pkg = (fwEl ? fwEl.value : '').trim(); if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/.test(pkg)) { toast('包名格式不对', 'err'); break; }
      busyWhile(a, api.action('flywheel_exclude_set', { op: 'add', pkg: pkg })).then(function () {
        if (fwEl) fwEl.value = '';
        undoToast('已排除 ' + pkg + ' · 约 5 分钟内生效', function () {
          return api.action('flywheel_exclude_set', { op: 'remove', pkg: pkg }).then(function () {
            toast('已撤销排除 ' + pkg);
            return loadConfig();
          }).then(function () {
            if (S.page === 'settings') renderSettings(false);
            if (S.page === 'apps') renderApps(false);
          });
        });
        return loadConfig();
      }).then(function () { if (S.page === 'settings') renderSettings(false); if (S.page === 'apps') renderApps(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'webacc-save': (function () {
      var mode = S.webaccMode || ((S.cfg.webui_access || {}).mode) || 'all', mi = $('#webacc-macs');
      busyWhile(a, api.action('webui_access_set', { mode: mode, macs: mi ? mi.value.replace(/[\s，]+/g, ',').replace(/,+/g, ',').replace(/^,|,$/g, '') : '' })).then(function () {
        S.webaccMode = null; toast('WebUI 访问控制：' + ({ all: '全部', allowlist: '白名单', local_only: '仅本机' }[mode] || mode)); return loadConfig();
      }).then(function () { if (S.page === 'settings') renderSettings(false); }).catch(function (e) {
        toast(e && e.status === 409 ? '这样设置会把当前设备锁在外面：请把它加进白名单，或在本机 WebUI 里修改' : errText(e), 'err');
      });
    })(); break;
    case 'url-copy': copyText(remoteUrl()).then(function (ok) { toast(ok ? '已复制访问地址' : '复制失败', ok ? 'ok' : 'err'); }); break;
    case 'url-share': if (navigator.share) navigator.share({ title: 'HNC', url: remoteUrl() }).catch(function () {}); else copyText(remoteUrl()).then(function () { toast('已复制访问地址'); }); break;
    case 'pair-new': busyWhile(a, pairNew()); break;
    case 'svc-restart': confirmSheet('重启 HNC 服务？', '重新启动所有后台管控与识别服务，已设好的规则不会丢失，期间网络管控会短暂重载约几秒。', '重启').then(function (ok) { if (ok) api.action('restart_service', {}, { timeout: 20000, maxTime: 18 }).then(function () { toast('正在重启…'); setTimeout(function () { location.reload(); }, 2500); }).catch(function (e2) { toast(errText(e2), 'err'); }); }); break;
    case 'cache-clear': busyWhile(a, api.action('cache_clear')).then(function (r3) { toast('缓存已清理' + (r3.detail ? ' · ' + r3.detail : '')); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'eval-enable': busyWhile(a, api.post('/api/self/toggle', { enabled: true }).then(function (r3) { if (r3 && r3.error) throw new Error(r3.error); return r3; })).then(function () { toast('本机流量归因已开启 · 5 秒后开始采集样本'); return loadEval(S.evalDays, true); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'eval-refresh': busyWhile(a, loadEval(S.evalDays, true)); break;
    case 'go-self-studio': S.aseg = 'dpi'; go('stats'); renderStats(false); break;
    case 'studio-recipe': S.studioRecipeOpen = !S.studioRecipeOpen; if (S.page === 'stats' && S.aseg === 'dpi') paintDpi(); else if (S.page === 'apps') renderApps(false); break;
    case 'studio-start': busyWhile(a, api.action('self_studio_start', { mode: 'full', auto_stop_min: '15' }, { timeout: 20000, maxTime: 18 })).then(function () { toast('已开启双路本机真值采集 · 15 分钟后自动停表并蒸馏'); return loadApps(); }).then(function () { if (S.page === 'apps') renderApps(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'studio-stop': busyWhile(a, api.action('self_studio_start', { mode: 'stop' }, { timeout: 25000, maxTime: 22 }).then(function () { return api.action('self_studio_distill', {}, { timeout: 25000, maxTime: 22 }); })).then(function (r3) { var d0 = detailJSON(r3) || {}; var fpN = num(d0.exclusive_fps, d0.usable_fp); toast('已停止采集并完成模型更新' + (fpN ? ' · 专属特征 ' + fpN + ' 个' : '')); return loadApps(); }).then(function () { if (S.page === 'apps') renderApps(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'studio-distill':
    case 'dpi-distill-now': busyWhile(a, api.action('self_studio_distill', {}, { timeout: 25000, maxTime: 22 })).then(function (r3) { var dj = detailJSON(r3); var d0 = (dj && dj.distill) || dj || {}; toast('学习模型已更新 · 专属特征 ' + num(d0.exclusive_fps, d0.usable_fp) + ' 个 · 启动特征 ' + num(d0.startup_usable, d0.usable_startup) + ' 个'); return Promise.all([loadApps(), S.page === 'settings' ? Promise.all([loadFP(), loadEval(S.evalDays, true), loadRulepack()]) : null]); }).then(function () { if (S.page === 'apps') renderApps(false); if (S.page === 'stats' && S.aseg === 'dpi') paintDpi(); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'studio-export': busyWhile(a, api.action('self_studio_export', { note: '本机真值自训练规则包' }, { timeout: 25000, maxTime: 22 })).then(function (r3) { var dj = detailJSON(r3), nm = String(dj.name || ''); if (nm && /^[A-Za-z0-9._-]+$/.test(nm)) { if (KSU) return shell('mkdir -p /sdcard/Download && cp ' + sq(HNC_DIR + '/exports/' + nm) + ' /sdcard/Download/ && echo ok').then(function () { toast('已蒸馏并存到 /sdcard/Download/' + nm); }); downloadExport(nm, '/api/exports/' + encodeURIComponent(nm)); toast('已蒸馏并导出 ' + nm); } else toast('规则包已生成'); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'startup-list': busyWhile(a, toggleStartupList()); break;
    case 'rpack-export': rulepackExport(a); break;
    case 'rpack-import': rulepackImport(a); break;
    case 'rpack-clear': confirmSheet('清除已导入的规则包？', '删除从别人那里导入的全部域名规则、指纹和启动指纹。这台手机自己学到的和你自己加的不受影响。', '清除').then(function (ok) { if (ok) busyWhile(a, api.action('dpi_rulepack_clear')).then(function () { toast('已清除导入的规则'); S.rpackRep = null; return loadRulepack(); }).catch(function (e2) { toast(errText(e2), 'err'); }); }); break;
    case 'eval-clear': confirmSheet('清除识别自评的样本？', '会删掉本机采集的标签样本、前台记录和自评结果，之后重新开始积累。不影响识别和限速。', '清除').then(function (ok) { if (ok) busyWhile(a, api.action('dpi_eval_clear')).then(function () { toast('已清除样本'); S.eval = null; return loadEval(S.evalDays, true); }).catch(function (e2) { toast(errText(e2), 'err'); }); }); break;
    case 'rules-json': busyWhile(a, exportRulesJson()); break;
    case 'json-health': location.href = 'json-health.html'; break;
    case 'debug-bundle': debugBundle(a); break;
    case 'sc-open': scSheet(); break;
    case 'sc-run': scRun(); break;
    case 'sc-export': scExport(a); break;
    case 'compat-report': compatExport(a); break;
    case 'rec-start': recStart(a); break;
    case 'rec-stop': recStop(a); break;
    case 'clsact-check': busyWhile(a, clsactCheck()); break;
    case 'clsact-repair': busyWhile(a, api.action('clsact_repair', {}, { timeout: 20000, maxTime: 18 })).then(function () { toast('已尝试修复'); return clsactCheck(); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'module-update': showModuleUpdate(); break;
    case 'changelog': showChangelog(); break;
    case 'pwr-refresh': loadPower(true).then(function () { toast('已刷新守护进程功耗采样'); }); break;
    case 'dns-log-open':
      api.get('/api/dns/log', { limit: 60 }).then(function (r) {
        var es = Array.isArray(r.entries) ? r.entries : [];
        var rows = es.length ? es.map(function (x) {
          return '<div class="row" style="padding:7px 0;min-height:0"><span class="tx"><div class="t mono">' + esc(x.qname || x.domain || '—') + '</div><div class="s">' + esc((x.mac || x.ip || '') + (x.qtype ? ' · ' + x.qtype : '') + (x.rcode ? ' · ' + x.rcode : '')) + '</div></span>' + val(x.blocked ? '已拦截' : (x.ms != null ? x.ms + 'ms' : '放行'), x.blocked ? 'warn' : 'ok') + '</div>';
        }).join('') : '<div class="note">暂无查询记录（确认热点设备正在通过网关发起明文 DNS 查询）</div>';
        sheet('<h3>最近 DNS 查询日志</h3><div class="sub">来自 /api/dns/log（最多显示最近 60 条）</div><div class="rows">' + rows + '</div><div class="btns" style="margin-top:12px"><button class="btn sec wide press" data-close>关闭</button></div>', { tall: true });
      }).catch(function (e) { toast('读取 DNS 日志失败：' + errText(e), 'err'); });
      break;
    case 'logout': confirmSheet('退出登录？', '这台设备需要重新配对才能访问。', '退出').then(function (ok) { if (ok) api.post('/api/logout', {}).catch(function () {}).then(function () { location.href = '/pair'; }); }); break;
  }
});
document.addEventListener('change', function (e) {
  if (e.target.id === 'log-file') { S.logFile = e.target.value; loadLog(); }
});
document.addEventListener('input', function (e) {
  if (e.target.id === 'q') { S.q = e.target.value; renderDevList(false); }
});
function setGlassTint(rawVal) {
  var v = clamp(Math.round(num(rawVal, 50)), 0, 100);
  S.glassTint = v;
  LS.set('hnc6.glass_tint', String(v));
  applyGlassTint(v);
  var lbl = glassTintLabel(v);
  var lb = $('#glass-tint-v');
  if (lb) lb.textContent = lbl;
  $$('#glass-tint [data-gx-tint]').forEach(function (b) {
    var on = glassTintLabel(num(b.getAttribute('data-gx-tint'), 50)) === lbl;
    b.classList.toggle('on', on);
    b.setAttribute('aria-pressed', String(on));
  });
  if (typeof haptic === 'function') haptic(6);
}
function syncWpNumericVars() {
  var r = document.documentElement;
  var blurPx = clamp(num(S.wpBlur, 0), 0, 24);
  var dimRatio = (clamp(num(S.wpDim, 12), 0, 75) / 100).toFixed(2);
  r.style.setProperty('--wp-blur', blurPx + 'px');
  r.style.setProperty('--wp-dim', dimRatio);
  if (blurPx > 0) r.setAttribute('data-wp-blurred', '1');
  else r.removeAttribute('data-wp-blurred');
}
function setWpBlur(rawVal) {
  var v = clamp(Math.round(num(rawVal, 0)), 0, 24);
  S.wpBlur = v;
  syncWpNumericVars();
  clearTimeout(S._wpBlurT);
  S._wpBlurT = setTimeout(function () { LS.set('hnc6.wp_blur', String(v)); }, 180);
  if (typeof window !== 'undefined' && typeof window.__hncUpdateWpBlurTex === 'function') {
    window.__hncUpdateWpBlurTex(v);
  }
  var bv = $('#wp-blur-v');
  if (bv) bv.textContent = v + ' px';
  $$('#wp-blur [data-wp-blur]').forEach(function (b) {
    var on = Math.round(num(b.getAttribute('data-wp-blur'), -1)) === v;
    b.classList.toggle('on', on);
    b.setAttribute('aria-pressed', String(on));
  });
  if (typeof haptic === 'function') haptic(6);
}
function setWpDim(rawVal) {
  var v = clamp(Math.round(num(rawVal, 12)), 0, 75);
  S.wpDim = v;
  syncWpNumericVars();
  clearTimeout(S._wpDimT);
  S._wpDimT = setTimeout(function () { LS.set('hnc6.wp_dim', String(v)); }, 180);
  var dv = $('#wp-dim-v');
  if (dv) dv.textContent = v + '%';
  $$('#wp-dim [data-wp-dim]').forEach(function (b) {
    var on = Math.round(num(b.getAttribute('data-wp-dim'), -1)) === v;
    b.classList.toggle('on', on);
    b.setAttribute('aria-pressed', String(on));
  });
  if (typeof rebuildEffectiveWpScene === 'function') rebuildEffectiveWpScene();
  if (typeof scheduleWpSceneSync === 'function') scheduleWpSceneSync();
  if (typeof haptic === 'function') haptic(6);
}
document.addEventListener('keydown', function (e) {
  var el = e.target; if (e.key !== 'Enter' || !el.closest) return;
  var box = el.closest('[data-dev],[data-side]'); if (!box || el.tagName !== 'INPUT') return;
  var f = el.getAttribute('data-f'), ba = { down: 'apply-limit', up: 'apply-limit', delay: 'apply-delay', jitter: 'apply-delay', loss: 'apply-delay', 'q-daily': 'quota-save', 'q-month': 'quota-save', 'q-thr': 'quota-save' }[f];
  var btn = ba && $('[data-act="' + ba + '"]', box); if (btn) { e.preventDefault(); btn.click(); }
});
/* 柱子点选气泡 */
document.addEventListener('click', function (e) {
  var bars = $('#bars'); if (!bars) return;
  var t0 = evEl(e); if (!t0 || !t0.closest) return;
  var col = t0.closest('.bcol'), old = $('.btip', bars);
  if (old) old.remove(); bars.classList.remove('picking'); $$('.bcol.pk', bars).forEach(function (c) { c.classList.remove('pk'); });
  // 柱子只有几像素宽, 手指很难点中 —— 点在图表区域内任意位置都选离得最近的柱子
  if (!col && bars.contains(t0)) {
    var best = null, bd = 1e9;
    $$('.bcol', bars).forEach(function (c) { var r = c.getBoundingClientRect(), dx = Math.abs(r.left + r.width / 2 - e.clientX); if (dx < bd) { bd = dx; best = c; } });
    if (best && bd < 40) col = best;
  }
  if (col && bars.contains(col)) barTip(col);
});
/* 长按封锁(0.8 秒) */
// 手指移动超过 10px(或页面开始滚动 → pointercancel)就取消。此前按住后滑走照样封锁;
//        且旧版在 document 上捕获所有 pointerleave, 鼠标划过任意子元素都会误取消。
// 触感反馈 —— 开关 / 分段 / 确认 / 长按开始
document.addEventListener('click', function (e) {
  var t = e.target; if (!t.closest) return;
  if (t.closest('.toggle')) haptic(10); else if (t.closest('#cf-ok')) haptic(15); else if (t.closest('.seg button, [data-style-pick], [data-theme-pick]')) haptic(6);
}, true);
document.addEventListener('pointerdown', function (e) { if (e.target.closest && e.target.closest('[data-act="hold"]')) haptic(8); }, true);
// 手指在设备列表里 → 这几秒内列表不重排(否则轮询刚好重排时, 点下去的位置已经换成另一台设备)
document.addEventListener('pointerdown', function (e) { if (e.target.closest && e.target.closest('#dev-list, #dev-side')) freezeList(2500); }, true);
var holdT = 0, holdP = null, swallowClick = false;
// 长按生效后, 这次手势结束时产生的 click 一律吞掉; 下一次按下即复位(不按时间算, 按多久都可靠)
document.addEventListener('click', function (e) { if (swallowClick) { swallowClick = false; e.stopPropagation(); e.preventDefault(); } }, true);
document.addEventListener('pointerdown', function () { swallowClick = false; }, true);
function holdCancel() { clearTimeout(holdT); holdT = 0; holdP = null; $$('.hold.run').forEach(function (b) { b.classList.remove('run'); }); }
document.addEventListener('pointerdown', function (e) {
  var hb = e.target.closest('[data-act="hold"]'); if (!hb || hb.disabled) return;
  var d = ctxDev(hb).d; if (!d) return;
  holdCancel(); hb.classList.add('run'); holdP = { id: e.pointerId, x: e.clientX, y: e.clientY };
  holdT = setTimeout(function () {
    holdT = 0; holdP = null; hb.classList.remove('run');
    // 长按触发后吞掉松手时的那次 click —— 封锁后卡片就地重绘, 同一位置变成「解除封锁」,
    // 手指多按一会儿再松开会点中它 → 刚封锁就被解封(网关确认弹窗时则会点到遮罩关掉弹窗)
    swallowClick = true;
    if (typeof canVib === 'function' && canVib()) try { navigator.vibrate(15); } catch (_) {}
    blockDevice(d);
  }, 800);
});
document.addEventListener('pointermove', function (e) {
  if (holdP && e.pointerId === holdP.id && Math.hypot(e.clientX - holdP.x, e.clientY - holdP.y) > 10) holdCancel();
}, true);
['pointerup', 'pointercancel'].forEach(function (ev) { document.addEventListener(ev, function (e) { if (holdP && e.pointerId === holdP.id) holdCancel(); }, true); });
document.addEventListener('scroll', function () { if (holdP) holdCancel(); }, true);

/* ═════════════════════ 轮询 ═════════════════════
 * 主循环 setTimeout 链; 页面不可见时停, 回前台立刻补一次。
 * 非省电模式下设备签名变化后 5 秒内 250ms 快轮询。省电模式仍响应事件，但不追加连续快轮询。 */
var pollT = 0, pollBusy = false, burstUntil = 0, tickN = 0;
/* 远程浏览器用 /api/events 实时推送(设备接入/离开/规则变化), 空闲时轮询放缓到 15~30 秒 */
var es = null, esRetryT = 0, esBackoff = 3000;
function startSSE() {
  if (KSU || typeof EventSource === 'undefined' || es || document.hidden) return;
  clearTimeout(esRetryT); esRetryT = 0;
  try {
    var curEs = new EventSource('/api/events');
    es = curEs;
    curEs.onopen = function () { S.sse = true; esBackoff = 3000; };
    curEs.addEventListener('changed', function () { burstUntil = Date.now() + 3000; schedulePoll(0); });
    curEs.onerror = function () {
      S.sse = false;
      try { curEs.close(); } catch (_) {}
      if (es === curEs) es = null;
      if (document.hidden || KSU) return;
      clearTimeout(esRetryT);
      var wait = esBackoff;
      esBackoff = Math.min(60000, esBackoff * 2);
      esRetryT = setTimeout(function () { esRetryT = 0; startSSE(); }, wait);
    };
  } catch (_) { es = null; }
}
function stopSSE() {
  clearTimeout(esRetryT); esRetryT = 0; esBackoff = 3000;
  if (es) { try { es.close(); } catch (_) {} es = null; S.sse = false; }
}
function pollDelay() {
  if (!S.connected) return 4000;
  if (S.refreshMode !== 'powersave' && Date.now() < burstUntil) return 250;
  var l = S.live || {}, m = S.refreshMode, simAct = Boolean(l.sim || l.sim_active || (typeof simOn === 'function' && simOn()));
  var on = num(l.online) || (simAct ? S.devices.filter(function (x) { return x.online; }).length : 0);
  if (S.sse && (S.page !== 'devices' || (l.hotspot_active === false && !simAct) || !on)) return m === 'powersave' ? 30000 : 15000;
  if (S.page !== 'devices') return m === 'powersave' ? 15000 : 5000;
  if (l.hotspot_active === false && !simAct) return m === 'powersave' ? 15000 : 3000;
  if (!on) return { realtime: 1500, balanced: 2000, powersave: 5000 }[m];
  return m === 'powersave' ? 3000 : 1000;
}
function schedulePoll(ms) { clearTimeout(pollT); if (document.hidden) return; pollT = setTimeout(pollOnce, ms == null ? pollDelay() : ms); }
function pollOnce() {
  // 切到后台时可能已发出请求，异步返回后不可再补拉设备、连接或护航数据。
  function stopped() { return document.hidden || (typeof hncControlBlocked === 'function' && hncControlBlocked()); }
  if (stopped()) return;
  if (pollBusy) { schedulePoll(); return; }
  if (api.writeInFlight > 0) { schedulePoll(300); return; }
  // 初次启动失败或断线后必须重走完整初始化, 不能只恢复 live/devices。
  if (!S.booted || !S.connected) { boot(false); return; }
  pollBusy = true; tickN++;
  var pollGen = api.writeGen || 0;
  var prevSig = S.sig, prevShape = shapeOf(), wasOk = S.connected;
  var hasAnyOn = num((S.live || {}).online) > 0 || S.devices.some(function (x) { return x.online; });
  // 设备页有在线设备时每轮都要刷新单台速率 → 直接用合并请求; 否则只拿汇总, 签名变了再补拉列表
  var wantDev = !S.devLoaded || (S.page === 'devices' && hasAnyOn && (S.refreshMode === 'realtime' || tickN % 2 === 0));
  var syncedDevs = false;
  var syncOrLive = (S.vectorSyncState === 'supported' && typeof loadVectorSync === 'function')
    ? loadVectorSync(null, pollGen).then(function (sr) { syncedDevs = !!(sr && sr.got && sr.got.devices); return sr ? sr.live : (S.live || {}); }, function (err) {
        if (stopped()) return null;
        if (err && err.isVectorSyncUnsupported) return wantDev ? loadLiveAndDevices(pollGen).then(function (l0) { syncedDevs = true; return l0; }) : loadLive(pollGen);
        throw err;
      })
    : (wantDev ? loadLiveAndDevices(pollGen).then(function (l0) { syncedDevs = true; return l0; }) : loadLive(pollGen));
  syncOrLive.then(function (l) {
    if (stopped() || pollGen !== api.writeGen || api.writeInFlight > 0 || !l) return;
    var sigChanged = l.devices_sig && l.devices_sig !== prevSig;
    if (sigChanged) burstUntil = Date.now() + 5000;
    var needDev = wantDev || sigChanged;
    var mustFetchFullDevs = !S.devLoaded || sigChanged || (needDev && !syncedDevs);
    return (mustFetchFullDevs ? loadDevices(pollGen) : Promise.resolve()).then(function () {
      if (stopped() || pollGen !== api.writeGen || api.writeInFlight > 0) return;
      if (l.devices_sig) S.sig = l.devices_sig;
      if (!wasOk) { S.bootErr = ''; if (S.page === 'devices') renderDevices(false); }
      if (S.page === 'devices') {
        paintHero(false); drawSpark(); paintFresh();
        if (needDev) { if (shapeOf() !== prevShape) renderDevList(false); else patchRates(); }
      }
      if (S.page === 'settings') { var fr = $('#fresh-row .v'); if (fr) { fr.textContent = '刚刚'; fr.className = 'v ok'; } }
    });
  }).catch(function (e) {
    if (stopped()) return;
    if (Date.now() - S.lastOk > 8000) { if (S.connected) { S.connected = false; S.bootErr = errText(e); if (S.page === 'devices') renderDevices(false); } }
    paintFresh();
  }).then(function () {
    pollBusy = false;
    if (stopped()) return;
    if (!api.writeInFlight && typeof v6OnPollTick === 'function') v6OnPollTick(tickN);
    if (S.page === 'stats' && S.aseg === 'dpi' && tickN % 3 === 0) loadDpi(tickN % 12 === 0);
    // 设备页 —— 每 5 轮刷新各设备连接数; 展开着的在线设备卡每 3 轮刷新连接摘要(弹层开着时由弹层自己 2s 刷)
    if (S.page === 'devices' && (num((S.live || {}).online) > 0 || S.devices.some(function (x) { return x.online; }))) {
      if (tickN % 5 === 1) loadConnCounts();
      if (tickN % 3 === 0 && !S.connMac) S.devices.forEach(function (x) { if (x.online && (wide() ? S.sel === x.mac : S.open[x.mac])) refreshConnMini(x.mac); });
    }
    if (S.page === 'apps' && tickN % 5 === 0) loadApps().then(function () {
      if (S.page !== 'apps' || document.querySelector('#p-apps :focus')) return;
      var sc = $('#p-stats .studio-card') || $('#p-apps .studio-card');
      if (sc && typeof selfStudioCardHtml === 'function') { sc = morphOuter(sc, selfStudioCardHtml()); placeSegs(sc); }
      if (!document.querySelector('#p-apps .row-wrap.open') && !document.querySelector('#p-apps #rules.open')) {
        var b = $('#apps-sub');
        if (b && S.appsSub !== 'export' && S.appsSub !== 'set') {
          b.innerHTML = appsSub();
          placeSegs(b);
          if (S.appsSub === 'rules' && typeof paintUnknown === 'function') paintUnknown();
        }
      }
    });
    schedulePoll();
  });
}
var freshT = 0, slowT = [];
function startFreshTick() {
  clearInterval(freshT); freshT = 0;
  if (S.booted && !document.hidden) freshT = setInterval(function () { if (!document.hidden && S.page === 'devices') paintFresh(); }, 1000);
}
function stopSlowPolls() {
  clearInterval(freshT); freshT = 0;
  slowT.forEach(clearInterval); slowT = [];
}
function startSlowPolls() {
  stopSlowPolls();
  if (!S.booted || document.hidden) return;
  startFreshTick();
  slowT = [setInterval(function () { if (!document.hidden) loadAlerts(); }, 60000),
    setInterval(function () { if (!document.hidden) loadOffload(); }, 60000),
    setInterval(function () { if (!document.hidden && S.page !== 'apps' && S.page !== 'stats') api.getSafe('/api/dpi_state', null, null).then(function (r) { if (r && r.available && r.state) { S.self = r.state.self || null; paintAppsDot(); } }); }, 25000),
    setInterval(function () { if (!document.hidden && S.page === 'devices') { loadOnlineHours(); loadUsage(); } }, 600000),
    setInterval(function () { if (!document.hidden && S.page === 'stats' && S.aseg === 'stats') { refreshStats(); refreshPU(true); } }, 300000)];
}
document.addEventListener('visibilitychange', function () {
  if (hncControlBlocked()) return;
  if (typeof v6OnVisibility === 'function') v6OnVisibility(document.hidden);
  if (document.hidden) {
    stopSignalSheetPoll();
    clearTimeout(pollT); stopSSE(); stopSlowPolls();
  } else {
    if (isSignalSheetOpen()) { startSignalSheetPoll(); tickSignalSheetPoll(); }
    if (S.booted) { startSlowPolls(); burstUntil = Date.now() + 2000; schedulePoll(0); loadAlerts(); startSSE(); }
    else if (!booting) { boot(true); }
  }
});

/* ═════════════════════ 启动 ═════════════════════
 * 旧版 bug: health 失败后重试成功只恢复了设备轮询, 配置/能力/告警/offload 全停在默认值。
 * 这里 boot() 每次都走完整初始化。 */
var booting = null;
// 直接使用管理器本机桥接。后端已停止时仍能读取状态和恢复服务。
var controlBusy = false, controlPaused = false;
function hncControlBlocked() { return controlBusy || controlPaused; }
function localControlAvailable() { return KSU && !window.__HNC_MOCK_PREVIEW__; }
function localControlRequest(action) {
  if (!localControlAvailable() || ['pause', 'resume', 'status'].indexOf(action) < 0) return Promise.reject(new Error('需要本机管理器'));
  return execRaw('sh ' + sq(MOD_DIR + '/bin/hnc_control.sh') + ' ' + action, action === 'status' ? 5000 : 90000).then(function (r) {
    var result;
    try { result = JSON.parse(r.out); } catch (_) {}
    if (!result || typeof result.paused !== 'boolean' || typeof result.state !== 'string') throw new Error('未收到完整的服务状态，请重新检查');
    // 暂停清理未完成时脚本会以非零状态返回，并保留暂停标记。
    if (action === 'status' && result.paused && result.state === 'error') return result;
    if (r.code !== 0 || result.ok !== true) throw new Error(result.error || '未能完成操作，请检查服务状态');
    return result;
  });
}
function showLocalControl(title, message, canResume, retryPause) {
  var card = $('#hnc-control');
  if (!card) {
    card = document.createElement('dialog');
    card.id = 'hnc-control';
    card.setAttribute('aria-labelledby', 'hnc-control-title');
    card.addEventListener('cancel', function (e) { e.preventDefault(); });
    document.body.appendChild(card);
  }
  card.innerHTML = '<h3 id="hnc-control-title">' + esc(title) + '</h3><p role="status">' + esc(message) + '</p>' +
    (controlBusy ? '' : '<div class="btns">' +
      (canResume ? '<button class="btn pri press" data-control="resume">恢复 HNC</button>' : '') +
      (retryPause ? '<button class="btn sec press" data-control="pause">重试暂停</button>' : '') +
      '<button class="btn sec press" data-control="status">重新检查</button></div>');
  card.onclick = function (e) {
    var action = e.target.getAttribute('data-control');
    // 重试仅在已有暂停请求且清理未确认时提供，无需在模态框下再打开确认层。
    if ((action === 'pause' && retryPause) || action === 'resume' || action === 'status') runLocalControl(action);
  };
  if (!card.open) {
    if (typeof card.showModal === 'function') card.showModal();
    else card.setAttribute('open', '');
  }
}
function confirmPause() {
  if (hncControlBlocked() || !localControlAvailable()) return;
  if (api.writeInFlight > 0) { toast('正在保存规则，请稍后重试', 'warn'); return; }
  confirmSheet('暂停 HNC？', '暂停会停止后台服务，撤销 HNC 的限速、封锁、DNS 和本机防火墙规则。配置保留，重启手机后也保持暂停。请先关闭热点，之后可在模块管理器的 WebUI 中恢复。', '暂停').then(function (ok) {
    if (!ok || hncControlBlocked()) return;
    if (api.writeInFlight > 0) return toast('正在保存规则，请稍后重试', 'warn');
    runLocalControl('pause');
  });
}
function runLocalControl(action) {
  if (controlBusy || !localControlAvailable()) return;
  controlBusy = true;
  S.booted = false;
  clearTimeout(pollT); stopSSE(); stopSlowPolls(); stopSignalSheetPoll();
  if (typeof v6OnVisibility === 'function') v6OnVisibility(true);
  showLocalControl('HNC', action === 'pause' ? '正在停止服务并检查网络规则…' : action === 'resume' ? '正在恢复服务并检查连接…' : '正在检查服务状态…');
  localControlRequest(action).then(function (r) {
    if (action === 'pause' && (r.state !== 'paused' || !r.paused)) throw new Error('未确认暂停成功');
    if (action === 'resume' && (r.state !== 'running' || r.paused)) throw new Error('未确认恢复成功');
    if (r.state === 'pausing' || r.state === 'resuming') {
      controlBusy = false; controlPaused = true;
      showLocalControl('正在切换服务', '请稍后重新检查。');
    } else {
      // 清空页面内的定时器、旧密钥和设备状态，重新从本机读取。
      location.reload();
    }
  }).catch(function (err) {
    controlBusy = false; controlPaused = true;
    showLocalControl('暂时无法确认服务状态', errText(err), true, action === 'pause');
  });
}
function boot(retry) {
  if (hncControlBlocked()) return Promise.resolve();
  if (booting) return booting;
  S.booted = false;
  if (retry) { S.bootErr = ''; S.connected = false; if (S.page === 'devices') renderDevices(false); if (KSU) loadSecret(true); }
  var legacyBootChain = function () {
    return api.get('/api/health', null, { timeout: 6000 }).then(function (h) {
      if (h && typeof h === 'object') S.lastHealth = h;
      // v5.29 T3: 升级回滚横幅(数据来自 /api/health 的 rollback 段)
      try { showRollbackBanner(h && h.rollback); } catch (e) {}
      return Promise.all([loadLive(), loadConfig().catch(function () {}), loadCaps(), loadTemplates(), loadAppLimits()]);
    }).then(function () {
      return loadDevices();
    });
  };
  var fastBootChain = function () {
    if (S.vectorSyncState === 'unsupported' || typeof loadVectorSync !== 'function') return legacyBootChain();
    return loadVectorSync({ boot: 1, devices: 1 }).then(function (sr) {
      var g = sr.got || {};
      try { if (S.lastHealth && S.lastHealth.rollback) showRollbackBanner(S.lastHealth.rollback); } catch (_) {}
      var rest = [];
      if (!g.live) rest.push(loadLive());
      if (!g.cfg) rest.push(loadConfig().catch(function () {}));
      if (!g.caps) rest.push(loadCaps());
      if (!g.templates) rest.push(loadTemplates());
      if (!g.appLimits) rest.push(loadAppLimits());
      return Promise.all(rest).then(function () {
        return g.devices ? S.devices : loadDevices();
      });
    }, function (err) {
      if (err && err.isVectorSyncUnsupported) return legacyBootChain();
      throw err;
    });
  };
  booting = fastBootChain().then(function () {
    if (hncControlBlocked()) return;
    S.booted = true; S.bootErr = '';
    $('#mode-pill').hidden = false; $('#mode-pill').textContent = IS_LOCAL ? '本机' : '远程';
    RENDER[S.page](!retry); onEnter(S.page);
    setTimeout(function () {
      ORDER.forEach(function (pName, idx) {
        if (pName !== S.page) {
          setTimeout(function () {
            var pg = $('#p-' + pName);
            if (pg && !pg.firstElementChild) RENDER[pName](false);
          }, (idx + 1) * 90);
        }
      });
    }, 220);
    loadAlerts(); loadOffload();
    loadOnlineHours(); loadUsage(); startSlowPolls(); startSSE();
    if (typeof v6BootInit === 'function') v6BootInit();
    else if (vectorPlaceholder && S.page !== 'vector') {
      setTimeout(function () {
        ensureVectorScript().catch(function () { /* 打开护航页时可再次加载。 */ });
      }, 1200);
    }
    loadEncdns().then(function (e) { if (e) S.devices.forEach(function (x) { if (S.open[x.mac] || S.sel === x.mac) refreshCard(x.mac); }); });   // 设备卡的按设备加密 DNS
    api.getSafe('/api/alert_config', null, null).then(function (r) { if (r) { S.alertCfg = r; paintUsage(); } });
    if (retry) toast('已连接 HNC 后端');
  }).catch(function (e) {
    if (hncControlBlocked()) return;
    S.connected = false; S.bootErr = errText(e);
    if (S.page === 'devices') renderDevices(false); else toast('连不上 HNC 后端：' + S.bootErr, 'err');
    schedulePoll(4000);
  }).then(function () { booting = null; });
  return booting;
}

function onMQChange(mq, fn) {
  if (!mq || typeof fn !== 'function') return;
  try {
    if (typeof mq.addEventListener === 'function') mq.addEventListener('change', fn);
    else if (typeof mq.addListener === 'function') mq.addListener(fn);
  } catch (_) {
    try { if (typeof mq.addListener === 'function') mq.addListener(fn); } catch (_2) {}
  }
}

var saved = LS.get('hnc6.page', 'devices');
if (ORDER.indexOf(saved) >= 0) S.page = saved;
$$('.page').forEach(function (p) { p.classList.toggle('on', p.getAttribute('data-page') === S.page); });
function startPanel() {
  controlBusy = false;
  RENDER[S.page](true);
  if (S.page === 'vector' && vectorPlaceholder) onEnter('vector');
  boot(false);
}
if (typeof navSync === 'function') navSync();
layoutLens(); syncTab(S.page, true);
// v6.1.0-rc.10: .tabbar-bg 已解耦底栏 Backdrop-Root，layoutLens 就位后统一由 rebindHyaliteTargets 挂载 #lens 真折射放大与 RGB 色散
if (typeof rebindHyaliteTargets === 'function') rebindHyaliteTargets(null, false);
onMQChange(wideMQ, function () { RENDER[S.page](false); scheduleWpSceneSync(); });
addEventListener('resize', function () { layoutLens(); syncTab(S.page, true); placeSegs(document); drawSpark(); scheduleWpSceneSync(); });
document.addEventListener('scroll', function (e) {
  var st = e && e.target;
  if (st && st.closest && st.closest('#sheet')) return;
  scheduleWpSceneSync();
}, { capture: true, passive: true });
onMQChange(typeof matchMedia === 'function' ? matchMedia('(prefers-color-scheme: dark)') : null, function () {
  if (S.theme === 'auto') {
    applyTheme();
    syncLookCardSub();
    rebuildEffectiveWpScene();
    scheduleWpSceneSync();
  }
});
if (localControlAvailable()) {
  controlBusy = true;
  localControlRequest('status').then(function (r) {
    if (!r.paused && r.state !== 'resuming' && r.state !== 'pausing') return startPanel();
    controlBusy = false; controlPaused = true;
    if (r.state === 'paused') showLocalControl('HNC 已暂停', '网络管控和后台服务已停止。规则已保留，恢复无需重启手机。', true);
    else if (r.state === 'error') showLocalControl('暂停未完成', r.error || '请重试暂停或恢复服务。', true, true);
    else showLocalControl('正在切换服务', '请稍后重新检查。');
  }, function (e) {
    // 旧安装包可能没有控制脚本。只尝试连接，不自动拉起后台。
    startPanel();
  });
} else startPanel();
window.__hnc6 = { S: S, go: go, api: api, boot: boot, L: L, setLgVariant: setLgVariant, syncWpSceneZonesNow: syncWpSceneZonesNow, scheduleWpSceneSync: scheduleWpSceneSync };   // 调试/截图用


// ── v5.29 T3: 升级回滚横幅 ──────────────────────────────────────────
// 数据: /api/health 的 rollback 段(rollback.go 转出; from = 启动失败的新版,
// to = 退回到的上一版)。rolled 且未 ack 时显示, 带「导出诊断包」与「知道了」
// (POST /api/rollback_ack 写 data/rollback.ack, 横幅消失)。
function rollbackBannerText(rb) {
  var bad = rb.from_name || rb.from, good = rb.to_name || rb.to;
  var t = '检测到 ' + (bad && bad !== 'unknown' ? 'v' + bad : '新版本') + ' 启动失败';
  if (rb.action === 'recorded_only') t += '(自动回滚已关闭,本次只记录)';
  else if (rb.action === 'no_snapshot') t += ',但没有上一版的快照,无法自动退回';
  else t += ',已自动退回 ' + (good && good !== 'unknown' ? 'v' + good : '上一版');
  return t + ';请把诊断包发给开发者';
}
function showRollbackBanner(rb) {
  if (!rb || !rb.rolled || rb.acknowledged) return;
  var old = document.getElementById('rollback-banner');
  if (old) old.remove();
  var bar = document.createElement('div');
  bar.id = 'rollback-banner';
  bar.style.cssText = 'position:sticky;top:0;z-index:900;background:#5a3a00;color:#ffd79a;' +
    'padding:10px 14px;font-size:13px;line-height:1.6;display:flex;gap:10px;align-items:center;flex-wrap:wrap';
  var txt = document.createElement('span');
  txt.style.flex = '1';
  txt.textContent = rollbackBannerText(rb);
  var btnCss = 'padding:4px 14px;border:0;border-radius:6px;background:#ffd79a;color:#3a2a00;cursor:pointer';
  var diagBtn = document.createElement('button');
  diagBtn.textContent = '导出诊断包';
  diagBtn.setAttribute('data-act', 'debug-bundle');   // 走全局点击分发(settings.js debugBundle)
  diagBtn.style.cssText = btnCss;
  var okBtn = document.createElement('button');
  okBtn.textContent = '知道了';
  okBtn.style.cssText = btnCss;
  okBtn.onclick = function () {
    api.post('/api/rollback_ack', {}).then(function () { bar.remove(); })
      .catch(function () { toast('确认失败,请重试'); });
  };
  bar.appendChild(txt); bar.appendChild(diagBtn); bar.appendChild(okBtn);
  var body = document.body || document.documentElement;
  body.insertBefore(bar, body.firstChild);
}

/* === v5.33.1 Enhancement Layer 1: Optical Spotlight & Control Center Bento Delegation === */
/* A restrained, pointer-following reflection, with no additional animation loop. */
(function(){
 /* Pointer-following radial-gradient disabled to avoid per-frame getBoundingClientRect style recalculation */
 /* The draggable original tab bar remains draggable; these semantics also make it keyboard-operable. */
 if (S.sel) refreshConnMini(S.sel);
 var host=document.getElementById('tabs');host.setAttribute('role','tablist');

  /* ═══ Preset Pills & Control Center Bento Tiles (Zero-Slider Discrete Architecture) ═══ */
  function syncLccFromInput(box, field) {
    if (!box || field !== 'down') return;
    var inp = box.querySelector('[data-f="down"]');
    if (!inp) return;
    var v = parseFloat(inp.value) || 0;
    $$('[data-lcc-preset]', box).forEach(function (b) {
      b.classList.toggle('on', parseFloat(b.getAttribute('data-lcc-preset')) === v);
    });
  }

  // 1. 零重排 rAF 驱动光学流转高光 (--spot-x / --spot-y) 与 Liquid 微倾张力 / Cyber 战术定位脉冲
  var spotCtx = null;
  function writeSpotFrame() {
    if (!spotCtx) return;
    spotCtx.raf = 0;
    var r = spotCtx.rect, g = spotCtx.el;
    var nx = clamp((spotCtx.cx - r.left) / Math.max(1, r.width), 0, 1);
    var ny = clamp((spotCtx.cy - r.top) / Math.max(1, r.height), 0, 1);
    g.style.setProperty('--spot-x', (nx * 100).toFixed(1) + '%');
    g.style.setProperty('--spot-y', (ny * 100).toFixed(1) + '%');
    if (spotCtx.tilt) {
      var ry = ((nx - 0.5) * 2.4).toFixed(2) + 'deg';
      var rx = ((0.5 - ny) * 1.9).toFixed(2) + 'deg';
      g.style.setProperty('--tilt-rx', rx);
      g.style.setProperty('--tilt-ry', ry);
    }
  }
  function clearSpotCtx() {
    if (!spotCtx) return;
    if (spotCtx.raf) cancelAnimationFrame(spotCtx.raf);
    var g = spotCtx.el;
    g.classList.remove('is-spotting', 'is-gliding', 'is-tilting');
    g.style.removeProperty('--tilt-rx');
    g.style.removeProperty('--tilt-ry');
    spotCtx = null;
  }

  var _spotHoldT = 0, _spotDownX = 0, _spotDownY = 0;
  function cancelPendingSpot() { if (_spotHoldT) { clearTimeout(_spotHoldT); _spotHoldT = 0; } }
  document.addEventListener('pointerdown', function (e) {
    cancelPendingSpot();
    var pt = evEl(e);
    if (!pt || !pt.closest) return;
    var mode = typeof motionTheme === 'function' ? motionTheme() : 'default';
    if ((mode === 'liquid' || mode === 'cyber') && motionOn() && !(typeof lowFx === 'function' && lowFx())) {
      var g = pt.closest('.glass:not(.seg):not(.search):not(#tabbar):not(.hbtn)');
      if (g && !g.closest('#sheet')) {
        clearSpotCtx();
        _spotDownX = e.clientX; _spotDownY = e.clientY;
        var armFn = function () {
          _spotHoldT = 0;
          var gr = g.getBoundingClientRect();
          if (mode === 'liquid') {
            var wpOn = typeof hasWpActive === 'function' && hasWpActive();
            var canTilt = !wpOn && fxOn('press') && !g.classList.contains('open') && gr.height < 240 && !pt.closest('input,textarea,select,.toggle,.seg');
            g.classList.add('is-spotting');
            if (canTilt) g.classList.add('is-tilting');
            spotCtx = { el: g, rect: gr, pid: e.pointerId, cx: e.clientX, cy: e.clientY, x0: e.clientX, y0: e.clientY, tilt: canTilt, raf: 0 };
            writeSpotFrame();
          } else {
            var px = clamp((e.clientX - gr.left) / Math.max(1, gr.width) * 100, 0, 100).toFixed(1) + '%';
            var py = clamp((e.clientY - gr.top) / Math.max(1, gr.height) * 100, 0, 100).toFixed(1) + '%';
            g.style.setProperty('--spot-x', px);
            g.style.setProperty('--spot-y', py);
            g.classList.remove('cy-card-ping');
            void g.offsetWidth;
            g.classList.add('cy-card-ping');
            clearTimeout(g._cyPingT);
            g._cyPingT = setTimeout(function () { g.classList.remove('cy-card-ping'); }, 170);
          }
        };
        if (e.pointerType === 'mouse' || mode === 'cyber') armFn();
        else _spotHoldT = setTimeout(armFn, 85);
      }
    }
  }, { passive: true });

  document.addEventListener('pointermove', function (e) {
    if (_spotHoldT && (Math.abs(e.clientX - _spotDownX) > 5 || Math.abs(e.clientY - _spotDownY) > 5)) {
      cancelPendingSpot();
    }
    if (spotCtx && e.pointerId === spotCtx.pid) {
      spotCtx.cx = e.clientX;
      spotCtx.cy = e.clientY;
      if (!spotCtx.el.classList.contains('is-gliding') && Math.hypot(e.clientX - spotCtx.x0, e.clientY - spotCtx.y0) > 6) {
        spotCtx.el.classList.add('is-gliding');
      }
      if (!spotCtx.raf) spotCtx.raf = requestAnimationFrame(writeSpotFrame);
    }
  }, { passive: true });

  function endSpotDrag() {
    cancelPendingSpot();
    clearSpotCtx();
  }
  document.addEventListener('pointerup', endSpotDrag);
  document.addEventListener('pointercancel', endSpotDrag);
  document.addEventListener('scroll', function () { cancelPendingSpot(); clearSpotCtx(); }, { capture: true, passive: true });

  // Sync manual input typing back to preset pills
  document.addEventListener('input', function (e) {
    var it = evEl(e);
    var f = it && it.getAttribute && it.getAttribute('data-f');
    if (f === 'down' && it.closest) {
      var box = it.closest('[data-dev]') || it.closest('[data-side]');
      syncLccFromInput(box, f);
    }
  });

  // Wire preset pills & Control Center 3-tile Bento toggles
  document.addEventListener('click', function (e) {
    var ct = evEl(e);
    if (!ct || !ct.closest) return;
    var jMac = ct.closest('[data-jump-mac]');
    if (jMac) {
      var targetMac = String(jMac.getAttribute('data-jump-mac') || '').trim().toLowerCase();
      if (targetMac) {
        S.filter = 'all'; S.q = ''; S.qpill = 'all';
        S.open[targetMac] = true; S.sel = targetMac;
        go('devices');
        renderDevices(false);
        setTimeout(function () {
          var selMac = (window.CSS && typeof CSS.escape === 'function') ? CSS.escape(targetMac) : targetMac.replace(/["\\]/g, '\\$&');
          var cardEl = document.querySelector('.dev[data-dev="' + selMac + '"]');
          if (cardEl) cardEl.scrollIntoView({ behavior: motionOn() ? 'smooth' : 'auto', block: 'center' });
        }, 120);
      }
      return;
    }
    var pre = ct.closest('[data-lcc-preset]');
    if (pre) {
      var box = pre.closest('[data-dev]') || pre.closest('[data-side]');
      if (!box) return;
      var v = parseFloat(pre.getAttribute('data-lcc-preset')) || 0;
      var dnInp = box.querySelector('[data-f="down"]');
      var upInp = box.querySelector('[data-f="up"]');
      if (dnInp && !dnInp.disabled) {
        dnInp.value = v > 0 ? String(v) : '';
        dnInp.dispatchEvent(new Event('input', { bubbles: true }));
      }
      if (upInp && !upInp.disabled) {
        upInp.value = v > 0 ? String(Math.max(0.2, +(v * 0.5).toFixed(1))) : '';
        upInp.dispatchEvent(new Event('input', { bubbles: true }));
      }
      box.querySelectorAll('[data-lcc-preset]').forEach(function (b) { b.classList.toggle('on', b === pre); });
      var apBtn = box.querySelector('[data-act="apply-limit"]');
      if (apBtn) apBtn.textContent = v > 0 ? ('应用限速 (' + v + ' MB/s)') : '应用（恢复不限速）';
      if (typeof haptic === 'function') haptic(8);
      return;
    }
    var cc = ct.closest('[data-cc-tog]');
    if (cc && !cc.disabled) {
      var box2 = cc.closest('[data-dev]') || cc.closest('[data-side]');
      var mac2 = box2 && (box2.getAttribute('data-dev') || box2.getAttribute('data-side'));
      if (mac2 && S.busy[mac2]) { toast('这台设备还有操作在进行'); return; }
      var dTarget = mac2 ? devBy(mac2) : null;
      if (!dTarget) return;
      var cMac = dTarget.mac, cNm = dTarget.name;
      var kind = cc.getAttribute('data-cc-tog');
      var nextOn = !cc.classList.contains('on');
      cc.classList.toggle('on', nextOn);
      if (kind === 'sqm') {
        cc.classList.toggle('sqm-on', nextOn);
        devAct(cMac, function () { return api.action('rule_sqm', { mac: cMac, enabled: String(nextOn) }); }, nextOn ? '已开启低延迟优先' : '已关闭低延迟优先', cc, {
          undo: function () { return devAct(cMac, function () { return api.action('rule_sqm', { mac: cMac, enabled: String(!nextOn) }); }, !nextOn ? '已恢复开启低延迟优先' : '已撤销开启低延迟优先'); }
        });
      } else if (kind === 'appqos') {
        cc.classList.toggle('qos-on', nextOn);
        devAct(cMac, function () { return api.action('app_qos_set', { mac: cMac, enabled: String(nextOn) }); }, nextOn ? '已开启应用级分流（约 3 秒内生效）' : '已关闭应用级分流', cc, {
          undo: function () { return devAct(cMac, function () { return api.action('app_qos_set', { mac: cMac, enabled: String(!nextOn) }); }, !nextOn ? '已恢复开启应用级分流' : '已撤销开启应用级分流'); }
        });
      } else if (kind === 'wl') {
        cc.classList.toggle('wl-on', nextOn);
        devAct(cMac, function () { return api.action('device_whitelist_set', { mac: cMac, enabled: String(nextOn) }); }, nextOn ? cNm + ' 已加入白名单' : cNm + ' 已移出白名单', cc, {
          undo: function () { return devAct(cMac, function () { return api.action('device_whitelist_set', { mac: cMac, enabled: String(!nextOn) }); }, !nextOn ? cNm + ' 已恢复加入白名单' : cNm + ' 已移出白名单'); }
        });
      }
      return;
    }
  });
 function tabState(){host.querySelectorAll('[data-tab]').forEach(function(el){var name=el.getAttribute('data-tab'),on=name===S.page;el.setAttribute('role','tab');el.setAttribute('aria-label',NAV_T[name]);el.setAttribute('aria-selected',String(on));el.setAttribute('aria-controls','p-'+name);el.tabIndex=on?0:-1;});}
 var originalSync=syncTab;syncTab=function(name,instant){originalSync(name,instant);tabState();};tabState();
 host.addEventListener('keydown',function(e){var kt=evEl(e),el=kt&&kt.closest?kt.closest('[data-tab]'):null;if(!el)return;var n=ORDER.indexOf(el.getAttribute('data-tab'));var len=ORDER.length;if(e.key==='ArrowRight')n=(n+1)%len;else if(e.key==='ArrowLeft')n=(n+len-1)%len;else if(e.key==='Home')n=0;else if(e.key==='End')n=len-1;else if(e.key!=='Enter'&&e.key!==' ')return;e.preventDefault();go(ORDER[n]);host.querySelector('[data-tab="'+ORDER[n]+'"]').focus();});
})();

/* === v5.33.1 Enhancement Layer 2: Dual RX/TX Bezier Sparkline, Filter Pills & Live Settings Search === */
(function(){
  'use strict';
  if (typeof S === 'undefined') return;

  /* ── 新增状态字段：上行历史曲线、快捷胶囊筛选、液态阀门松手即生效、设置页搜索 ── */
  S.sparkTx = S.sparkTx || [];
  S.qpill = S.qpill || 'all';
  S.lccAutoApply = S.lccAutoApply !== false;
  S.setQ = S.setQ || '';

  // 初始化预置上行速率历史，与 S.spark (下行) 同步长度（零伪造基线）
  if (!S.sparkTx.length && Array.isArray(S.spark)) {
    S.sparkTx = S.spark.map(function () { return 0; });
  }

  // 钩住 applyLive：每次轮询同时记录上行速率 tx_bps，并在 sim 状态切换时立即清空客户端信号采样缓存
  var _lastLiveSim = null;
  var _origApplyLive = window.applyLive;
  if (typeof _origApplyLive === 'function') {
    window.applyLive = function(l) {
      var curSim = Boolean((l && (l.sim || l.sim_active)) || (S.sim && S.sim.enabled));
      if (_lastLiveSim !== null && _lastLiveSim !== curSim && typeof clearSignalClientHistory === 'function') {
        clearSignalClientHistory();
      }
      _lastLiveSim = curSim;
      _origApplyLive(l);
      S.sparkTx.push(num(l && l.tx_bps));
      if (S.sparkTx.length > 30) S.sparkTx.shift();
    };
  }

  /* ── 1. 重构顶部座舱曲线：支持 RX(下行) + TX(上行) 双通道三次贝塞尔流光曲线 ── */
  window.drawSpark = function() {
    var el = $('#spark');
    if (!el) return;
    var rx = S.spark.length > 1 ? S.spark : [0, 0];
    var tx = S.sparkTx.length === rx.length ? S.sparkTx : rx.map(function(v, i){
      return S.sparkTx[i] != null ? S.sparkTx[i] : 0;
    });
    var W = Math.round(el.clientWidth) || 320, H = 52;
    var peakRx = Math.max.apply(null, rx), peakTx = Math.max.apply(null, tx);
    var mx = Math.max(peakRx, peakTx) * 1.16 || 1;
    var st = W / Math.max(1, rx.length - 1);

    function bezierPath(arr) {
      var pts = arr.map(function(v, i){ return [i * st, H - 4 - (v / mx) * (H - 10)]; });
      var d = 'M' + pts[0][0].toFixed(1) + ' ' + pts[0][1].toFixed(1);
      for (var i = 1; i < pts.length; i++) {
        var cx = (pts[i - 1][0] + pts[i][0]) / 2;
        d += ' C' + cx.toFixed(1) + ' ' + pts[i - 1][1].toFixed(1) + ',' +
                    cx.toFixed(1) + ' ' + pts[i][1].toFixed(1) + ',' +
                    pts[i][0].toFixed(1) + ' ' + pts[i][1].toFixed(1);
      }
      return { d: d, last: pts[pts.length - 1] };
    }

    var pr = bezierPath(rx), pt = bezierPath(tx);
    el.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
    el.innerHTML =
      '<defs>' +
        '<linearGradient id="sgRx" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--rx)" stop-opacity=".30"/><stop offset="1" stop-color="var(--rx)" stop-opacity="0"/></linearGradient>' +
        '<linearGradient id="sgTx" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--tx)" stop-opacity=".24"/><stop offset="1" stop-color="var(--tx)" stop-opacity="0"/></linearGradient>' +
      '</defs>' +
      '<path d="' + pr.d + ' L' + W + ' ' + H + ' L0 ' + H + ' Z" fill="url(#sgRx)"/>' +
      '<path d="' + pt.d + ' L' + W + ' ' + H + ' L0 ' + H + ' Z" fill="url(#sgTx)"/>' +
      '<path d="' + pt.d + '" fill="none" stroke="var(--tx)" stroke-width="1.5" stroke-dasharray="3 2" opacity=".85"/>' +
      '<path d="' + pr.d + '" fill="none" stroke="var(--rx)" stroke-width="2.2" stroke-linejoin="round"/>' +
      '<circle cx="' + pr.last[0].toFixed(1) + '" cy="' + pr.last[1].toFixed(1) + '" r="3.5" fill="var(--rx)" stroke="var(--card-solid)" stroke-width="2"/>';

    // 注入或更新曲线上方的双通道图例与峰值 HUD
    var hud = $('#hero-spark-hud');
    var peakBps = bps(peakRx);
    var hudHtml = '<span class="leg"><span><i style="background:var(--rx)"></i>下行实时流</span><span><i style="background:var(--tx)"></i>上行实时流</span></span>' +
                  '<span class="num">近60秒峰值 <b style="color:var(--text-1)">' + peakBps.v + ' ' + peakBps.u + '</b></span>';
    if (!hud) {
      el.insertAdjacentHTML('beforebegin', '<div class="hero-spark-hud" id="hero-spark-hud">' + hudHtml + '</div>');
    } else {
      hud.innerHTML = hudHtml;
    }
  };

  /* ── 2. 增强 visibleDevs 与快捷筛选胶囊栏 (.quick-pills) ── */
  var _origVisibleDevs = window.visibleDevs;
  window.visibleDevs = function() {
    var list = _origVisibleDevs ? _origVisibleDevs() : S.devices;
    if (S.qpill === 'online') return list.filter(function(d){ return d.online; });
    if (S.qpill === 'shaped') return list.filter(function(d){ return d.limitOn || d.down > 0 || d.up > 0; });
    if (S.qpill === 'sqm')    return list.filter(function(d){ return d.sqm || d.appQos; });
    if (S.qpill === 'blocked')return list.filter(function(d){ return d.blocked; });
    if (S.qpill === 'rmac')   return list.filter(function(d){ return d.rmac; });
    return list;
  };

  function injectQuickPills() {
    var searchEl = $('#p-devices .search');
    if (!searchEl) return;
    var baseList = _origVisibleDevs ? _origVisibleDevs() : S.devices;
    var pills = [
      ['all', '全部', baseList.length],
      ['online', '在线', baseList.filter(function(d){ return d.online; }).length],
      ['shaped', '限速中', baseList.filter(function(d){ return d.limitOn || d.down > 0 || d.up > 0; }).length],
      ['sqm', '低延迟/分流', baseList.filter(function(d){ return d.sqm || d.appQos; }).length],
      ['blocked', '已封锁', baseList.filter(function(d){ return d.blocked; }).length],
      ['rmac', '随机MAC', baseList.filter(function(d){ return d.rmac; }).length]
    ];
    var html = pills.map(function(p){
      return '<button type="button" class="qpill press' + (S.qpill === p[0] ? ' on' : '') + '" data-qpill="' + p[0] + '">' +
               p[1] + '<b>' + p[2] + '</b></button>';
    }).join('');
    var bar = $('#qpill-bar');
    if (!bar) {
      searchEl.insertAdjacentHTML('afterend', '<div class="quick-pills" id="qpill-bar">' + html + '</div>');
    } else {
      bar.innerHTML = html;
    }
  }

  var _origRenderDevices = window.renderDevices;
  window.renderDevices = function(anim1) {
    _origRenderDevices(anim1);
    injectQuickPills();
    drawSpark();
    if (typeof scheduleWpSceneSync === 'function') scheduleWpSceneSync();
  };

  var _origRenderDevList = window.renderDevList;
  window.renderDevList = function(animate) {
    _origRenderDevList(animate);
    injectQuickPills();
    if (typeof scheduleWpSceneSync === 'function') scheduleWpSceneSync();
  };

  var _origRefreshCard = window.refreshCard;
  if (typeof _origRefreshCard === 'function') {
    window.refreshCard = function(mac) {
      _origRefreshCard(mac);
      injectQuickPills();
      if (typeof scheduleWpSceneSync === 'function') scheduleWpSceneSync();
    };
  }

  /* ── 4. 增强应用页：顶部注入本机应用流量构成彩条 (.app-cat-card) ── */
  var _origAppsSub = window.appsSub;
  if (typeof _origAppsSub === 'function') {
    window.appsSub = function() {
      var html = _origAppsSub();
      if (S.appsSub === 'active') {
        var rows = appRows().filter(function(r){ return !r.a.is_system && r.bytes > 0; }).slice(0, 6);
        var tot = rows.reduce(function(s, r){ return s + r.bytes; }, 0);
        if (tot > 0) {
          var barHtml = '<div class="glass app-cat-card">' +
            '<div style="display:flex;justify-content:space-between;font-size:12px;font-weight:650"><span>本机主力应用流量占比</span><span class="num">Top ' + rows.length + ' · ' + bytes(tot) + '</span></div>' +
            '<div class="app-cat-bar">' + rows.map(function(r){
              return '<i style="width:' + (r.bytes / tot * 100).toFixed(1) + '%;background:' + appColor(r.a.pkg || r.name) + '"></i>';
            }).join('') + '</div>' +
            '<div class="app-cat-leg">' + rows.map(function(r){
              return '<span><i style="background:' + appColor(r.a.pkg || r.name) + '"></i>' + esc(r.name) + ' ' + Math.round(r.bytes / tot * 100) + '%</span>';
            }).join('') + '</div></div>';
          html = barHtml + html;
        }
      }
      return html;
    };
  }

  /* ── 5. 增强分析页 DPI 座舱：注入 SVG 环形识别覆盖率仪表盘 (.dpi-ring-svg) ── */
  var _origPaintDpi = window.paintDpi;
  if (typeof _origPaintDpi === 'function') {
    window.paintDpi = function() {
      _origPaintDpi();
      if (typeof isDpiEngineAlive === 'function' && !isDpiEngineAlive()) return;
      var slot = $('#dpi-ring-slot');
      var top = $('#dpi-hero .dpihero .top');
      var st = S.dpi && S.dpi.available && S.dpi.state;
      var ur = st && st.unidentified_ratio;
      if ((slot || top) && ur && ur.total_bytes && !$('#dpi-cov-ring')) {
        var cov = clamp(1 - num(ur.ratio), 0, 1), r = 18, c = 2 * Math.PI * r;
        var strokeCol = cov < 0.5 ? 'var(--orange)' : 'var(--green)';
        var ringHtml = '<div class="dpi-ring-wrap" id="dpi-cov-ring" data-animated="1">' +
          '<svg class="dpi-ring-svg" viewBox="0 0 44 44">' +
            '<circle cx="22" cy="22" r="' + r + '" fill="none" stroke="var(--stroke-2)" stroke-width="4.2"/>' +
            '<circle cx="22" cy="22" r="' + r + '" fill="none" stroke="' + strokeCol + '" stroke-width="4.2" stroke-dasharray="' + c.toFixed(1) + '" stroke-dashoffset="' + ((1 - cov) * c).toFixed(1) + '" stroke-linecap="round"/>' +
          '</svg>' +
          '<div class="dpi-ring-txt"><div class="num dpi-ring-pct">' + Math.round(cov * 100) + '%</div><div class="dpi-ring-lbl">识别覆盖率</div></div>' +
        '</div>';
        if (slot) slot.innerHTML = ringHtml;
        else top.lastElementChild.insertAdjacentHTML('beforebegin', ringHtml);
      }
    };
  }

  /* ── 6. 增强设置页：顶部实时搜索过滤框 (#set-q)，跨 12 张折叠卡片秒搜 ── */
  function applySetSearch() {
    var q = (S.setQ || '').trim().toLowerCase();
    $$('#p-settings .scard').forEach(function(card) {
      var match = !q || card.textContent.toLowerCase().indexOf(q) >= 0;
      card.hidden = !match;
      var fk = card.getAttribute('data-foldkey');
      if (q && match) {
        card.classList.add('open');
        placeSegs(card);
      } else if (!q && fk) {
        card.classList.toggle('open', !!S.open[fk]);
        if (S.open[fk]) placeSegs(card);
      }
    });
    $$('#p-settings [data-lv-sec]').forEach(function(sec) {
      if (q) sec.hidden = !$$('.scard:not([hidden])', sec).length;
      else sec.hidden = (S.setLv !== 'all' && sec.getAttribute('data-lv-sec') !== S.setLv);
    });
  }
  document.addEventListener('input', function(e) {
    if (e.target && e.target.id === 'app-q') {
      S.appQ = e.target.value;
      var pos = e.target.selectionStart;
      var sub = $('#apps-sub');
      if (sub && S.appsSub !== 'rules' && S.appsSub !== 'export' && S.appsSub !== 'set') {
        sub.innerHTML = appsSub();
        placeSegs(sub);
        var ni = $('#app-q');
        if (ni) { ni.focus(); try { ni.setSelectionRange(pos, pos); } catch (_) {} }
      }
    }
  });

  var _origRenderSettings = window.renderSettings;
  if (typeof _origRenderSettings === 'function') {
    window.renderSettings = function(anim1) {
      var wasFocused = document.activeElement && document.activeElement.id === 'set-q';
      var selStart = wasFocused ? document.activeElement.selectionStart : null;
      var selEnd = wasFocused ? document.activeElement.selectionEnd : null;
      _origRenderSettings(anim1);
      var bar = $('#p-settings .set-top-bar');
      if (bar && !$('#set-q')) {
        bar.insertAdjacentHTML('afterbegin',
          '<label class="glass search">' + ico('search') +
            '<input id="set-q" type="search" placeholder="搜索设置项（如：密码、定时、限速、主题、备份、自检）" value="' + esc(S.setQ) + '" autocomplete="off">' +
          '</label>'
        );
      }
      if (S.setQ && S.setQ.trim()) applySetSearch();
      if (wasFocused && $('#set-q')) {
        var inpEl = $('#set-q');
        inpEl.focus();
        try { if (selStart != null) inpEl.setSelectionRange(selStart, selEnd); } catch (_) {}
      }
      if (typeof scheduleWpSceneSync === 'function') scheduleWpSceneSync();
    };
  }

  /* ── 7. 绑定新增交互事件（快捷胶囊、设置搜索、液态滑块松手自动下发限速） ── */
  document.addEventListener('click', function(e) {
    var t2 = evEl(e);
    if (!t2 || !t2.closest) return;
    var qp = t2.closest('[data-qpill]');
    if (qp) {
      S.qpill = qp.getAttribute('data-qpill');
      renderDevList(false);
      return;
    }
    var setLvBtn = t2.closest('[data-seg="set-lv"] button');
    if (setLvBtn && S.setQ && S.setQ.trim()) {
      setTimeout(applySetSearch, 0);
    }
  });

  // 设置页实时搜索过滤
  document.addEventListener('input', function(e) {
    if (e.target && e.target.id === 'set-q') {
      S.setQ = e.target.value;
      applySetSearch();
    }
  });

  // 初次挂载立即刷新当前视图
  if (S.page === 'devices') renderDevices(false);
  else if (S.page === 'apps') renderApps(false);
  else if (S.page === 'stats') renderStats(false);
  else if (S.page === 'vector' && typeof renderVectorPage === 'function') renderVectorPage(false);
  else if (S.page === 'settings') renderSettings(false);
})();

/* === v5.33.1 Enhancement Layer 3: Custom Wallpaper Engine (Zero-Halo Micro-Capsule), Pure Digital Bandwidth & Auto Public CDN Badges === */
(function(){
  'use strict';
  if (typeof S === 'undefined') return;

  function softAnimateContainer(el) {
    if (!el || typeof motionOn !== 'function' || !motionOn()) return;
    el.classList.remove('fx-rise');
    void el.offsetWidth;
    el.classList.add('fx-rise');
  }

  /* ── 1. 自定义背景壁纸引擎（内置高折射 SVG 壁纸 + 本地图片压缩导入 + URL + 景深模糊/护眼遮罩） ── */
  function svgDataUri(svg) {
    return 'url("data:image/svg+xml;utf8,' + encodeURIComponent(svg) + '")';
  }

  var WP_PRESETS = {
    none: { label: '默认无图', thumb: 'linear-gradient(135deg,#e2ecfb,#cbd8ea)', uri: '' },
    aurora: {
      label: '深海极光',
      thumb: 'linear-gradient(135deg,#07192f,#0ea5e9 52%,#2dd4bf)',
      uri: svgDataUri('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 800"><defs><linearGradient id="g0" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#071326"/><stop offset="50%" stop-color="#0d2847"/><stop offset="100%" stop-color="#091d36"/></linearGradient><linearGradient id="g1" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#38bdf8" stop-opacity="0.75"/><stop offset="50%" stop-color="#2dd4bf" stop-opacity="0.65"/><stop offset="100%" stop-color="#818cf8" stop-opacity="0.7"/></linearGradient><linearGradient id="g2" x1="0" y1="1" x2="1" y2="0"><stop offset="0%" stop-color="#0284c7" stop-opacity="0.6"/><stop offset="100%" stop-color="#34d399" stop-opacity="0.55"/></linearGradient></defs><rect width="1200" height="800" fill="url(#g0)"/><circle cx="240" cy="180" r="280" fill="#0ea5e9" opacity="0.32"/><circle cx="980" cy="640" r="320" fill="#6366f1" opacity="0.28"/><path d="M-100 520 C 260 320, 520 680, 920 390 C 1080 280, 1200 360, 1320 260 L 1320 860 L -100 860 Z" fill="url(#g1)"/><path d="M-80 650 C 310 470, 660 740, 1300 460 L 1300 860 L -80 860 Z" fill="url(#g2)"/></svg>')
    },
    slate: {
      label: '蓝灰矩阵',
      thumb: 'linear-gradient(135deg,#0b1119,#1e3248 60%,#4a82b0)',
      uri: svgDataUri('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 800"><defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#0a1018"/><stop offset="55%" stop-color="#142232"/><stop offset="100%" stop-color="#0d1724"/></linearGradient><pattern id="grid" width="60" height="60" patternUnits="userSpaceOnUse"><path d="M 60 0 L 0 0 0 60" fill="none" stroke="#5ea4dc" stroke-opacity="0.14" stroke-width="1"/></pattern></defs><rect width="1200" height="800" fill="url(#bg)"/><rect width="1200" height="800" fill="url(#grid)"/><g stroke="#62a5dc" stroke-opacity="0.34" fill="none" stroke-width="2"><polygon points="180,140 360,90 460,250 280,320"/><polygon points="740,180 1020,120 1100,360 830,420"/><polygon points="320,520 640,410 760,670 420,730"/><line x1="360" y1="90" x2="740" y2="180"/><line x1="460" y1="250" x2="640" y2="410"/><line x1="830" y1="420" x2="640" y2="410"/></g><g fill="#5bc2b0" opacity="0.55"><circle cx="360" cy="90" r="6"/><circle cx="460" cy="250" r="6"/><circle cx="740" cy="180" r="6"/><circle cx="830" cy="420" r="6"/><circle cx="640" cy="410" r="7"/></g></svg>')
    },
    dusk: {
      label: '暮光层峦',
      thumb: 'linear-gradient(160deg,#3b82f6,#a855f7 52%,#fb7185)',
      uri: svgDataUri('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 800"><defs><linearGradient id="sky" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#1d4ed8"/><stop offset="48%" stop-color="#7e22ce"/><stop offset="85%" stop-color="#f43f5e"/><stop offset="100%" stop-color="#fb923c"/></linearGradient></defs><rect width="1200" height="800" fill="url(#sky)"/><circle cx="860" cy="230" r="95" fill="#fde047" opacity="0.72"/><path d="M0 500 L220 360 L450 470 L710 310 L960 450 L1200 340 L1200 800 L0 800 Z" fill="#311042" opacity="0.55"/><path d="M0 590 L180 480 L430 580 L690 440 L940 570 L1200 470 L1200 800 L0 800 Z" fill="#1e1b4b" opacity="0.78"/><path d="M0 680 L290 590 L580 670 L890 580 L1200 650 L1200 800 L0 800 Z" fill="#0f172a"/></svg>')
    },
    prism: {
      label: '流光棱镜',
      thumb: 'linear-gradient(135deg,#bae6fd,#e9d5ff 50%,#fecdd3)',
      uri: svgDataUri('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 800"><defs><linearGradient id="p0" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#dbeafe"/><stop offset="50%" stop-color="#f3e8ff"/><stop offset="100%" stop-color="#ffe4e6"/></linearGradient><linearGradient id="p1" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#38bdf8" stop-opacity="0.7"/><stop offset="100%" stop-color="#818cf8" stop-opacity="0.65"/></linearGradient><linearGradient id="p2" x1="1" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#f472b6" stop-opacity="0.65"/><stop offset="100%" stop-color="#fb923c" stop-opacity="0.55"/></linearGradient></defs><rect width="1200" height="800" fill="url(#p0)"/><circle cx="260" cy="240" r="240" fill="url(#p1)"/><circle cx="920" cy="260" r="260" fill="url(#p2)"/><circle cx="620" cy="600" r="290" fill="#2dd4bf" opacity="0.42"/><rect x="140" y="120" width="920" height="560" rx="64" fill="none" stroke="#ffffff" stroke-opacity="0.65" stroke-width="6"/></svg>')
    }
  };

  S.wpId = LS.get('hnc6.wp_id', 'none');
  S.wpCustom = LS.get('hnc6.wp_custom', '');
  S.wpBlur = num(LS.get('hnc6.wp_blur', '0'), 0);
  S.wpDim = num(LS.get('hnc6.wp_dim', '12'), 12);
  // v5.36.0: 默认启用无界原生透字排版 ('adaptive')，消除实心白底膏药胶囊；用 wp_text_v2 平滑升级旧缓存
  S.wpTextMode = LS.get('hnc6.wp_text_v2', '') === 'capsule' ? 'capsule' : 'adaptive';
  S.hideSharedUnk = LS.get('hnc6.hide_shared_unk', '0') === '1';

  var PRESET_TONES = {
    aurora: { tone: 'dark', top: 'dark', bot: 'dark', vivid: false },
    slate:  { tone: 'dark', top: 'dark', bot: 'dark', vivid: false },
    dusk:   { tone: 'dark', top: 'dark', bot: 'dark', vivid: true },
    prism:  { tone: 'light', top: 'light', bot: 'light', vivid: false }
  };

  function escCssUrl(u) {
    return String(u == null ? '' : u).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/[\r\n]/g, '');
  }
  function isBlockedWpUri(u) {
    var s = String(u == null ? '' : u);
    return /^\s*(https?:\/\/|data:image\/svg\+xml)/i.test(s);
  }
  function extractUrlInner(cssUri) {
    var m = /^url\(\s*["']?([\s\S]*?)["']?\s*\)$/.exec(String(cssUri || '').trim());
    return m ? m[1] : '';
  }

  // 清理历史遗留违反 CSP (img-src 'self' data: blob:) 必白板的外链 http(s):// 壁纸配置
  if (S.wpCustom && isBlockedWpUri(S.wpCustom)) {
    S.wpCustom = '';
    LS.del('hnc6.wp_custom');
    if (S.wpId === 'custom') {
      S.wpId = 'none';
      LS.set('hnc6.wp_id', 'none');
    }
  }

  if (typeof window !== 'undefined' && Array.isArray(window.__HNC_USER_WALLPAPERS)) {
    window.__HNC_USER_WALLPAPERS.forEach(function (uw) {
      if (!uw || !uw.id || !uw.src) return;
      var idStr = String(uw.id);
      var srcStr = String(uw.src).trim();
      if (!srcStr || /^\s*data:image\/svg\+xml/i.test(srcStr)) return;
      var safeCssUrl = escCssUrl(srcStr);
      WP_PRESETS[idStr] = {
        label: String(uw.label || idStr),
        thumb: 'url("' + safeCssUrl + '") center/cover no-repeat',
        uri: 'url("' + safeCssUrl + '")',
        rawSrc: srcStr
      };
      if (uw.tones) PRESET_TONES[idStr] = uw.tones;
    });
    if (!LS.get('hnc6.wp_init_v537', '') && window.__HNC_USER_WALLPAPERS[0] && WP_PRESETS[String(window.__HNC_USER_WALLPAPERS[0].id)]) {
      S.wpId = String(window.__HNC_USER_WALLPAPERS[0].id);
      S.wpDim = 10;
      LS.set('hnc6.wp_id', S.wpId);
      LS.set('hnc6.wp_dim', '10');
      LS.set('hnc6.wp_init_v537', '1');
    }
  }

  function setWpToneAttrs(tones, persist) {
    var r = document.documentElement;
    var topT = (tones && tones.top) || 'dark';
    var midT = (tones && tones.tone) || 'light';
    var botT = (tones && tones.bot) || 'dark';
    var vivid = !!(tones && tones.vivid);
    r.setAttribute('data-wp-top', topT);
    r.setAttribute('data-wp-tone', midT);
    r.setAttribute('data-wp-bot', botT);
    if (vivid) r.setAttribute('data-wp-vivid', '1');
    else r.removeAttribute('data-wp-vivid');
    if (persist) {
      try {
        LS.set('hnc6.wp_tones', topT + ',' + midT + ',' + botT);
        LS.set('hnc6.wp_vivid', vivid ? '1' : '0');
      } catch (_) {}
    }
  }

  function sampleImageTonesAndVivid(im) {
    var W = 24, H = 36, cv = document.createElement('canvas');
    cv.width = W; cv.height = H;
    var ctx = cv.getContext('2d');
    var nw = im.naturalWidth || im.width || 0, nh = im.naturalHeight || im.height || 0;
    var vw = (typeof window !== 'undefined' && window.innerWidth) || 390;
    var vh = (typeof window !== 'undefined' && window.innerHeight) || 844;
    if (nw > 0 && nh > 0 && vw > 0 && vh > 0) {
      var imgR = nw / nh, vpR = vw / vh;
      var sx = 0, sy = 0, sw = nw, sh = nh;
      if (imgR > vpR) { sw = Math.max(1, nh * vpR); sx = (nw - sw) * 0.5; }
      else if (imgR < vpR) { sh = Math.max(1, nw / vpR); sy = (nh - sh) * 0.5; }
      ctx.drawImage(im, sx, sy, sw, sh, 0, 0, W, H);
    } else {
      ctx.drawImage(im, 0, 0, W, H);
    }
    var d = ctx.getImageData(0, 0, W, H).data;
    var sumMid = 0, nMid = 0, sumTop = 0, nTop = 0, sumBot = 0, nBot = 0;
    var darkTop = 0, darkMid = 0;
    var sumSat = 0, vividCnt = 0, totPx = W * H;
    for (var y = 0; y < H; y++) {
      for (var x = 0; x < W; x++) {
        var idx = (y * W + x) * 4;
        var r8 = d[idx], g8 = d[idx + 1], b8 = d[idx + 2];
        var lum = 0.2126 * r8 + 0.7152 * g8 + 0.0722 * b8;
        var mxC = Math.max(r8, g8, b8), mnC = Math.min(r8, g8, b8);
        var sat = mxC > 12 ? (mxC - mnC) / mxC : 0;
        sumSat += sat;
        if (sat > 0.48 && mxC > 60 && lum > 25 && lum < 238) vividCnt++;
        if (y < 9) { sumTop += lum; nTop++; if (lum < 95) darkTop++; }
        else if (y < 27) { sumMid += lum; nMid++; if (lum < 95) darkMid++; }
        else { sumBot += lum; nBot++; }
      }
    }
    var avgSat = totPx ? (sumSat / totPx) : 0;
    var vividRatio = totPx ? (vividCnt / totPx) : 0;
    var nUpper = nTop + nMid;
    var darkTopRatio = nTop ? (darkTop / nTop) : 0;
    var darkMidRatio = nMid ? (darkMid / nMid) : 0;
    var darkUpperRatio = nUpper ? ((darkTop + darkMid) / nUpper) : 0;
    return {
      top: ((nTop ? sumTop / nTop : 110) < 118 || darkTopRatio > 0.24) ? 'dark' : 'light',
      tone: ((nMid ? sumMid / nMid : 128) < 108 || darkMidRatio > 0.24 || darkUpperRatio > 0.24) ? 'dark' : 'light',
      bot: (nBot ? sumBot / nBot : 110) < 108 ? 'dark' : 'light',
      vivid: avgSat >= 0.36 || vividRatio >= 0.28
    };
  }

  /* 4x4 物理像素探针：检测当前 Android WebView 2D Canvas ctx.filter 是否真实生效 */
  var _wpCtxFilterOk = null;
  function canUseCanvasFilter() {
    if (_wpCtxFilterOk !== null) return _wpCtxFilterOk;
    try {
      var c = document.createElement('canvas');
      c.width = 4; c.height = 4;
      var ctx = c.getContext('2d');
      if (!ctx || typeof ctx.filter !== 'string') { _wpCtxFilterOk = false; return false; }
      ctx.fillStyle = '#000000';
      ctx.fillRect(0, 0, 4, 4);
      ctx.filter = 'blur(1px)';
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(2, 0, 2, 4);
      var px = ctx.getImageData(1, 2, 1, 1).data;
      _wpCtxFilterOk = px[0] > 10 && px[0] < 245;
    } catch (_) {
      _wpCtxFilterOk = false;
    }
    return _wpCtxFilterOk;
  }

  /* 纯 JS 3 遍整数盒式模糊（StackBlur 近似，行主序滑动窗口 + 零 GC 缓冲复用） */
  var _wpBlurWork = { tmp: null, rAcc: null, gAcc: null, bAcc: null };
  function boxBlur3PassRGBA(data, w, h, rad) {
    rad = clamp(rad | 0, 1, 48);
    var len = w * h * 4;
    var src = new Uint8Array(data.buffer, data.byteOffset, len);
    if (!_wpBlurWork.tmp || _wpBlurWork.tmp.length < len) _wpBlurWork.tmp = new Uint8Array(len);
    if (!_wpBlurWork.rAcc || _wpBlurWork.rAcc.length < w) {
      _wpBlurWork.rAcc = new Int32Array(w);
      _wpBlurWork.gAcc = new Int32Array(w);
      _wpBlurWork.bAcc = new Int32Array(w);
    }
    var tmp = _wpBlurWork.tmp, rAcc = _wpBlurWork.rAcc, gAcc = _wpBlurWork.gAcc, bAcc = _wpBlurWork.bAcc;
    var diam = rad * 2 + 1, inv = Math.round(65536 / diam);
    for (var pass = 0; pass < 3; pass++) {
      for (var y = 0; y < h; y++) {
        var p0 = y * w * 4;
        var rS = src[p0] * (rad + 1), gS = src[p0 + 1] * (rad + 1), bS = src[p0 + 2] * (rad + 1);
        for (var i = 1; i <= rad; i++) {
          var pi = p0 + (i < w ? i : w - 1) * 4;
          rS += src[pi]; gS += src[pi + 1]; bS += src[pi + 2];
        }
        var po = p0;
        for (var x = 0; x < w; x++, po += 4) {
          tmp[po] = (rS * inv + 32768) >> 16;
          tmp[po + 1] = (gS * inv + 32768) >> 16;
          tmp[po + 2] = (bS * inv + 32768) >> 16;
          tmp[po + 3] = 255;
          var addX = x + rad + 1; if (addX >= w) addX = w - 1;
          var subX = x - rad; if (subX < 0) subX = 0;
          var pAdd = p0 + addX * 4, pSub = p0 + subX * 4;
          rS += src[pAdd] - src[pSub];
          gS += src[pAdd + 1] - src[pSub + 1];
          bS += src[pAdd + 2] - src[pSub + 2];
        }
      }
      for (var x0 = 0, pT = 0; x0 < w; x0++, pT += 4) {
        rAcc[x0] = tmp[pT] * (rad + 1);
        gAcc[x0] = tmp[pT + 1] * (rad + 1);
        bAcc[x0] = tmp[pT + 2] * (rad + 1);
      }
      for (var j = 1; j <= rad; j++) {
        var rOff = (j < h ? j : h - 1) * w * 4;
        for (var x1 = 0; x1 < w; x1++, rOff += 4) {
          rAcc[x1] += tmp[rOff]; gAcc[x1] += tmp[rOff + 1]; bAcc[x1] += tmp[rOff + 2];
        }
      }
      for (var y2 = 0; y2 < h; y2++) {
        var outOff = y2 * w * 4;
        var addY = y2 + rad + 1; if (addY >= h) addY = h - 1;
        var subY = y2 - rad; if (subY < 0) subY = 0;
        var addOff = addY * w * 4, subOff = subY * w * 4;
        for (var x2 = 0; x2 < w; x2++, outOff += 4, addOff += 4, subOff += 4) {
          src[outOff] = (rAcc[x2] * inv + 32768) >> 16;
          src[outOff + 1] = (gAcc[x2] * inv + 32768) >> 16;
          src[outOff + 2] = (bAcc[x2] * inv + 32768) >> 16;
          src[outOff + 3] = 255;
          rAcc[x2] += tmp[addOff] - tmp[subOff];
          gAcc[x2] += tmp[addOff + 1] - tmp[subOff + 1];
          bAcc[x2] += tmp[addOff + 2] - tmp[subOff + 2];
        }
      }
    }
  }

  /* 60fps 零透明闪烁双缓冲高清散景壁纸管线：
   * 1) 原图内存解码后缓存短边 540px（长边上限 1080px）等比高清缩略源图，按视口短边换算模糊半径并做边缘像素夹紧无缩放预模糊；
   * 2) A/B 双层 .wp-img 待新纹理 onload/decode() 真正就绪后在单帧切换 opacity 并置 :root[data-wp-ready="1"] 隐藏 .mesh，零透明白板帧！ */
  var _wpLayers = null, _wpActiveIdx = 0, _wpHasReadyLayer = false, _wpWasActive = null;
  var _wpLoadSeq = 0, _wpSwapSeq = 0, _wpCurKey = '', _wpCurRawSrc = '', _wpSourceReady = false, _wpTainted = false;
  var _wpThumbCv = null, _wpPadCv = null, _wpOutCv = null, _wpThumbBaseBytes = null, _wpBlurCache = {};

  function styleWpLayer(el, taintedFallback, blurPx) {
    if (!el) return;
    if (!taintedFallback) {
      el.style.setProperty('top', '0', 'important');
      el.style.setProperty('right', '0', 'important');
      el.style.setProperty('bottom', '0', 'important');
      el.style.setProperty('left', '0', 'important');
      el.style.setProperty('inset', '0', 'important');
      el.style.removeProperty('filter');
      el.style.setProperty('transform', 'translateZ(0)', 'important');
      el.style.setProperty('transition', 'none', 'important');
    } else {
      var b = clamp(Math.round(num(blurPx, 0)), 0, 24);
      var ins = b > 0 ? '-28px' : '0';
      el.style.setProperty('top', ins, 'important');
      el.style.setProperty('right', ins, 'important');
      el.style.setProperty('bottom', ins, 'important');
      el.style.setProperty('left', ins, 'important');
      el.style.setProperty('inset', ins, 'important');
      el.style.setProperty('filter', b > 0 ? ('blur(' + b + 'px)') : 'none', 'important');
      el.style.setProperty('transform', b > 0 ? 'scale(1.04) translateZ(0)' : 'translateZ(0)', 'important');
      el.style.setProperty('transition', 'none', 'important');
    }
  }

  function ensureWpLayers() {
    if (_wpLayers && _wpLayers.length === 2 && _wpLayers[0].isConnected && _wpLayers[1].isConnected) return _wpLayers;
    var host = document.getElementById('hnc-wallpaper');
    if (!host) return null;
    var scrim = host.querySelector('.wp-scrim');
    if (scrim) scrim.style.zIndex = '3';
    var imgs = Array.prototype.slice.call(host.querySelectorAll('.wp-img'));
    while (imgs.length < 2) {
      var extra = document.createElement('div');
      extra.className = 'wp-img';
      if (scrim) host.insertBefore(extra, scrim);
      else host.appendChild(extra);
      imgs.push(extra);
    }
    imgs[0].classList.add('wp-layer-a');
    imgs[1].classList.add('wp-layer-b');
    for (var i = 0; i < 2; i++) {
      styleWpLayer(imgs[i], false, 0);
      if (!_wpHasReadyLayer) {
        imgs[i].style.opacity = '0';
        imgs[i].style.zIndex = i === 0 ? '2' : '1';
      }
    }
    _wpLayers = [imgs[0], imgs[1]];
    return _wpLayers;
  }

  function decodeImgSrc(srcUrl) {
    return new Promise(function (resolve, reject) {
      if (!srcUrl) { reject(new Error('empty wallpaper src')); return; }
      var isSvg = /^\s*data:image\/svg\+xml/i.test(String(srcUrl));
      var im = new Image();
      if (/^https?:\/\//i.test(srcUrl)) im.crossOrigin = 'anonymous';
      var settled = false;
      var finishOk = function () {
        if (settled) return;
        if (!isSvg && !((im.naturalWidth || im.width) > 0 && (im.naturalHeight || im.height) > 0)) {
          settled = true;
          reject(new Error('wallpaper zero dimensions'));
          return;
        }
        settled = true;
        resolve(im);
      };
      var finishErr = function () {
        if (settled) return;
        if (isSvg) { settled = true; resolve(im); return; }
        settled = true;
        reject(new Error('wallpaper decode failed'));
      };
      im.onload = function () {
        if (typeof im.decode === 'function') {
          im.decode().then(finishOk, function () {
            if (isSvg || ((im.naturalWidth || im.width) > 0 && (im.naturalHeight || im.height) > 0)) finishOk();
            else finishErr();
          });
        } else {
          finishOk();
        }
      };
      im.onerror = finishErr;
      im.src = srcUrl;
    });
  }

  /* 边缘像素夹紧扩展画布 (CLAMP_TO_EDGE)：中心 1:1 原尺寸无缩放绘制 + 四周 1px 边缘像素外延，彻底消除切换模糊档位时的构图缩放跳变与黑边暗角 */
  function drawClampedPadCanvas(srcCv, tw, th, pad) {
    var pw = tw + pad * 2, ph = th + pad * 2;
    if (!_wpPadCv) _wpPadCv = document.createElement('canvas');
    if (_wpPadCv.width !== pw || _wpPadCv.height !== ph) {
      _wpPadCv.width = pw; _wpPadCv.height = ph;
    }
    var pctx = _wpPadCv.getContext('2d', { alpha: false });
    pctx.filter = 'none';
    pctx.drawImage(srcCv, pad, pad, tw, th);
    pctx.drawImage(srcCv, 0, 0, tw, 1, pad, 0, tw, pad);
    pctx.drawImage(srcCv, 0, th - 1, tw, 1, pad, pad + th, tw, pad);
    pctx.drawImage(srcCv, 0, 0, 1, th, 0, pad, pad, th);
    pctx.drawImage(srcCv, tw - 1, 0, 1, th, pad + tw, pad, pad, th);
    pctx.drawImage(srcCv, 0, 0, 1, 1, 0, 0, pad, pad);
    pctx.drawImage(srcCv, tw - 1, 0, 1, 1, pad + tw, 0, pad, pad);
    pctx.drawImage(srcCv, 0, th - 1, 1, 1, 0, pad + th, pad, pad);
    pctx.drawImage(srcCv, tw - 1, th - 1, 1, 1, pad + tw, pad + th, pad, pad);
    return _wpPadCv;
  }

  function buildBlurredTexUrl(blurPx) {
    var b = clamp(Math.round(num(blurPx, 0)), 0, 24);
    if (b <= 0 || !_wpThumbCv || _wpTainted) return _wpCurRawSrc;
    if (_wpBlurCache[b]) return _wpBlurCache[b];
    var tw = _wpThumbCv.width, th = _wpThumbCv.height;
    if (!_wpOutCv) _wpOutCv = document.createElement('canvas');
    if (_wpOutCv.width !== tw || _wpOutCv.height !== th) {
      _wpOutCv.width = tw; _wpOutCv.height = th;
    }
    var octx = _wpOutCv.getContext('2d', { alpha: false });
    var vw = (typeof window !== 'undefined' && window.innerWidth) || 390;
    var vh = (typeof window !== 'undefined' && window.innerHeight) || 844;
    var vpShort = clamp(Math.min(vw, vh), 320, 900);
    var rScaled = Math.max(1, b * (Math.min(tw, th) / vpShort));
    try {
      if (canUseCanvasFilter()) {
        var pad = Math.max(4, Math.ceil(rScaled * 2.5));
        var padCv = drawClampedPadCanvas(_wpThumbCv, tw, th, pad);
        octx.filter = 'none';
        octx.drawImage(_wpThumbCv, 0, 0, tw, th);
        octx.filter = 'blur(' + rScaled.toFixed(2) + 'px)';
        octx.drawImage(padCv, -pad, -pad, tw + pad * 2, th + pad * 2);
        octx.filter = 'none';
      } else {
        if (!_wpThumbBaseBytes) {
          var rawD = _wpThumbCv.getContext('2d').getImageData(0, 0, tw, th).data;
          _wpThumbBaseBytes = new Uint8ClampedArray(rawD);
        }
        var workImg = octx.createImageData(tw, th);
        workImg.data.set(_wpThumbBaseBytes);
        boxBlur3PassRGBA(workImg.data, tw, th, Math.max(1, Math.round(rScaled * 0.85)));
        octx.putImageData(workImg, 0, 0);
      }
      var outUrl = '';
      try { outUrl = _wpOutCv.toDataURL('image/webp', 0.90); } catch (_) {}
      if (!outUrl || outUrl.indexOf('data:image/webp') !== 0) {
        outUrl = _wpOutCv.toDataURL('image/jpeg', 0.92);
      }
      _wpBlurCache[b] = outUrl;
      return outUrl;
    } catch (_) {
      _wpTainted = true;
      return _wpCurRawSrc;
    }
  }

  function commitTextureToScreen(texRawSrc, skipPreDecode, blurPx) {
    if (!texRawSrc) return Promise.resolve(false);
    var swapSeq = ++_wpSwapSeq;
    var isInlineSvg = /^\s*data:image\/svg\+xml/i.test(String(texRawSrc));
    var p = isInlineSvg
      ? Promise.resolve(true)
      : (skipPreDecode
        ? Promise.resolve(true)
        : decodeImgSrc(texRawSrc).then(function (im) {
            return !!(im && (im.naturalWidth || im.width) > 0 && (im.naturalHeight || im.height) > 0);
          }, function () {
            return false;
          }));
    return p.then(function (decodedOk) {
      if (!decodedOk || swapSeq !== _wpSwapSeq) return false;
      requestAnimationFrame(function () {
        if (swapSeq !== _wpSwapSeq) return;
        var layers = ensureWpLayers();
        var r = document.documentElement;
        if (!layers) return;
        var nextIdx = _wpHasReadyLayer ? (1 - _wpActiveIdx) : 0;
        var curIdx = 1 - nextIdx;
        var nextLayer = layers[nextIdx], curLayer = layers[curIdx];
        var cssUri = 'url("' + escCssUrl(texRawSrc) + '")';
        styleWpLayer(nextLayer, _wpTainted, blurPx);
        if (_wpTainted) r.setAttribute('data-wp-css-blur', '1');
        else r.removeAttribute('data-wp-css-blur');
        nextLayer.style.backgroundImage = cssUri;
        nextLayer.style.zIndex = '2';
        nextLayer.style.opacity = '1';
        if (curLayer && curLayer !== nextLayer) {
          curLayer.style.zIndex = '1';
          curLayer.style.opacity = '0';
        }
        _wpActiveIdx = nextIdx;
        _wpHasReadyLayer = true;
        r.setAttribute('data-has-wp', '1');
        r.setAttribute('data-has-wallpaper', '1');
        r.classList.add('has-wallpaper');
        r.setAttribute('data-wp-text', S.wpTextMode === 'capsule' ? 'capsule' : 'adaptive');
        r.setAttribute('data-wp-ready', '1');
        r.style.removeProperty('--wp-image');
        if (_wpWasActive !== true) {
          _wpWasActive = true;
          if (typeof refreshHyaliteTargets === 'function') refreshHyaliteTargets();
        }
        scheduleWpSceneSync();
      });
      return true;
    });
  }

  window.__hncUpdateWpBlurTex = function (blurVal) {
    if (!_wpSourceReady || !_wpCurRawSrc) return;
    var b = clamp(Math.round(num(blurVal, 0)), 0, 24);
    var r = document.documentElement;
    if (_wpTainted) {
      r.setAttribute('data-wp-css-blur', '1');
      var layers = ensureWpLayers();
      if (layers && layers[_wpActiveIdx]) styleWpLayer(layers[_wpActiveIdx], true, b);
      scheduleWpSceneSync();
      return;
    }
    var texUrl = buildBlurredTexUrl(b);
    if (_wpTainted) {
      r.setAttribute('data-wp-css-blur', '1');
      var layers2 = ensureWpLayers();
      if (layers2 && layers2[_wpActiveIdx]) styleWpLayer(layers2[_wpActiveIdx], true, b);
      scheduleWpSceneSync();
      return;
    }
    r.removeAttribute('data-wp-css-blur');
    sampleDrawableToWpScene((b > 0 && _wpOutCv) ? _wpOutCv : _wpThumbCv);
    commitTextureToScreen(texUrl, b <= 0, b);
  };

  window.applyWallpaper = function() {
    var r = document.documentElement;
    if (S.wpCustom && isBlockedWpUri(S.wpCustom)) {
      S.wpCustom = '';
      LS.del('hnc6.wp_custom');
      if (S.wpId === 'custom') { S.wpId = 'none'; LS.set('hnc6.wp_id', 'none'); }
    }
    var rawSrc = '';
    if (S.wpId === 'custom' && S.wpCustom) {
      rawSrc = S.wpCustom;
    } else if (WP_PRESETS[S.wpId] && WP_PRESETS[S.wpId].uri) {
      rawSrc = WP_PRESETS[S.wpId].rawSrc || extractUrlInner(WP_PRESETS[S.wpId].uri);
    }
    var activeNow = !!rawSrc;
    if (!activeNow) {
      ++_wpLoadSeq; ++_wpSwapSeq;
      _wpCurKey = ''; _wpCurRawSrc = ''; _wpSourceReady = false; _wpTainted = false;
      _wpHasReadyLayer = false; _wpBlurCache = {}; _wpThumbBaseBytes = null;
      r.removeAttribute('data-wp-ready');
      r.removeAttribute('data-has-wp');
      r.removeAttribute('data-has-wallpaper');
      r.removeAttribute('data-wp-blurred');
      r.removeAttribute('data-wp-css-blur');
      r.removeAttribute('data-wp-vivid');
      r.classList.remove('has-wallpaper');
      r.removeAttribute('data-wp-text');
      r.removeAttribute('data-wp-tone');
      r.removeAttribute('data-wp-top');
      r.removeAttribute('data-wp-bot');
      r.style.removeProperty('--wp-image');
      clearWpSceneAll();
      var ls0 = ensureWpLayers();
      if (ls0) {
        for (var k = 0; k < ls0.length; k++) {
          ls0[k].style.opacity = '0';
          ls0[k].style.backgroundImage = 'none';
        }
      }
      if (_wpWasActive !== false) {
        _wpWasActive = false;
        if (typeof refreshHyaliteTargets === 'function') refreshHyaliteTargets();
      }
      return;
    }

    syncWpNumericVars();
    if (_wpHasReadyLayer) {
      r.setAttribute('data-wp-text', S.wpTextMode === 'capsule' ? 'capsule' : 'adaptive');
    } else {
      // 首张壁纸尚未解码就绪前绝不置 data-wp-ready="1"，由底层 .mesh 平稳托底杜绝全透明白板帧
      r.removeAttribute('data-wp-ready');
    }

    if (S.wpId !== 'custom' && PRESET_TONES[S.wpId] && !WP_PRESETS[S.wpId].rawSrc) {
      setWpToneAttrs(PRESET_TONES[S.wpId], true);
      if (applyPresetToWpScene(S.wpId)) scheduleWpSceneSync();
    } else {
      var cached = String(LS.get('hnc6.wp_tones', '') || '').split(',');
      var cachedVivid = LS.get('hnc6.wp_vivid', '0') === '1';
      if (cached.length === 3) {
        var cTones = { top: cached[0], tone: cached[1], bot: cached[2], vivid: cachedVivid };
        setWpToneAttrs(cTones, false);
        if (!_wpRowLum) { seedWpSceneFromTones(cTones); scheduleWpSceneSync(); }
      } else if (PRESET_TONES[S.wpId]) {
        setWpToneAttrs(PRESET_TONES[S.wpId], false);
        if (!_wpRowLum) { applyPresetOrFallbackWpScene(S.wpId, PRESET_TONES[S.wpId]); scheduleWpSceneSync(); }
      }
    }

    var wpKey = S.wpId + '|' + rawSrc.length + ':' + rawSrc.slice(0, 64);
    if (_wpCurKey === wpKey && _wpSourceReady) {
      window.__hncUpdateWpBlurTex(S.wpBlur);
      return;
    }

    _wpSourceReady = false;
    ++_wpSwapSeq;
    var seq = ++_wpLoadSeq;
    decodeImgSrc(rawSrc).then(function (im) {
      if (seq !== _wpLoadSeq) return;
      _wpCurKey = wpKey;
      _wpCurRawSrc = rawSrc;
      _wpBlurCache = {};
      _wpThumbBaseBytes = null;
      _wpTainted = false;

      var isPresetSvg = /^\s*data:image\/svg\+xml/i.test(String(rawSrc));
      var nw = Math.max(1, im.naturalWidth || im.width || (isPresetSvg ? 1200 : 800));
      var nh = Math.max(1, im.naturalHeight || im.height || (isPresetSvg ? 800 : 600));
      var shortSide = Math.min(nw, nh), longSide = Math.max(nw, nh);
      var tScale = Math.min(540 / shortSide, 1080 / longSide);
      var tw = Math.max(1, Math.round(nw * tScale)), th = Math.max(1, Math.round(nh * tScale));
      if (!_wpThumbCv) _wpThumbCv = document.createElement('canvas');
      _wpThumbCv.width = tw; _wpThumbCv.height = th;
      var tctx = _wpThumbCv.getContext('2d', { alpha: false });
      tctx.imageSmoothingEnabled = true;
      try { tctx.imageSmoothingQuality = 'high'; } catch (_) {}

      try {
        tctx.drawImage(im, 0, 0, tw, th);
        if (S.wpId === 'custom' || (WP_PRESETS[S.wpId] && WP_PRESETS[S.wpId].rawSrc)) {
          setWpToneAttrs(sampleImageTonesAndVivid(im), true);
        } else {
          // 检验内置预设画布可读性（同源 SVG DataURI 正常可读）
          tctx.getImageData(0, 0, 1, 1);
        }
      } catch (_) {
        _wpTainted = true;
      }

      _wpSourceReady = true;
      var curB = clamp(Math.round(num(S.wpBlur, 0)), 0, 24);
      var firstTex = (!_wpTainted && curB > 0) ? buildBlurredTexUrl(curB) : rawSrc;
      if (!_wpTainted) {
        if (!sampleDrawableToWpScene((curB > 0 && _wpOutCv) ? _wpOutCv : (_wpThumbCv || im))) {
          applyPresetOrFallbackWpScene(S.wpId, PRESET_TONES[S.wpId]);
        }
      } else {
        applyPresetOrFallbackWpScene(S.wpId, PRESET_TONES[S.wpId]);
      }
      commitTextureToScreen(firstTex, firstTex === rawSrc, curB);
    }).catch(function () {
      if (seq !== _wpLoadSeq) return;
      toast('壁纸图片解码失败，已恢复默认背景', 'warn');
      S.wpId = 'none';
      LS.set('hnc6.wp_id', 'none');
      window.applyWallpaper();
      syncWpUi();
    });
  };

  window.wpSettingsHtml = function() {
    var hasWp = (S.wpId === 'custom' && !!S.wpCustom) || (S.wpId !== 'none' && !!WP_PRESETS[S.wpId]);
    var preBtns = Object.keys(WP_PRESETS).map(function(k) {
      var p = WP_PRESETS[k];
      return '<button type="button" class="wp-pre press' + (S.wpId === k ? ' on' : '') + '" data-wp-pick="' + esc(k) + '">' +
        '<span class="wp-sw" style="background:' + esc(p.thumb) + '"></span>' +
        '<span>' + esc(p.label) + '</span></button>';
    }).join('');
    var customBadge = S.wpId === 'custom' && S.wpCustom ? ' · 已启用自定义图' : '';
    var curBlur = Math.round(num(S.wpBlur, 0)), curDim = Math.round(num(S.wpDim, 12));
    var svgMinus = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M5 12h14"/></svg>';
    var svgPlus = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>';
    return '<div class="wp-panel" id="wp-panel">' +
      '<div class="note" style="margin-bottom:-2px">自定义背景壁纸' + customBadge + '（液态玻璃支持实时真光学边缘折射）</div>' +
      '<div class="wp-presets">' + preBtns + '</div>' +
      '<div class="wp-actions">' +
        '<input type="file" id="wp-file" accept="image/*" hidden>' +
        '<button type="button" class="btn sec press" data-act="wp-upload">导入本地图片</button>' +
        '<span class="note" style="margin:0;flex:1">本机离线压缩存储 · 零外链请求</span>' +
      '</div>' +
      '<div class="wp-sliders" id="wp-sliders"' + (hasWp ? '' : ' hidden') + '>' +
        '<div class="wp-mode-row"><span class="note" style="margin:0">标题与分组排版（无白边膏药感）</span>' +
          '<span class="wp-mode-pills">' +
            '<button type="button" class="wp-mpill press' + (S.wpTextMode !== 'capsule' ? ' on' : '') + '" data-wp-tmode="adaptive">原生透字</button>' +
            '<button type="button" class="wp-mpill press' + (S.wpTextMode === 'capsule' ? ' on' : '') + '" data-wp-tmode="capsule">轻纱托底</button>' +
          '</span></div>' +
        '<div class="note" style="margin-bottom:-2px">背景景深模糊 · <span id="wp-blur-v">' + curBlur + ' px</span>（0 px 可最大化液态玻璃边缘折射细节）</div>' +
        '<div class="gx-step-bar" id="wp-blur" role="group" aria-label="背景景深模糊">' +
          '<button type="button" class="gx-btn press" data-wp-step="blur:-2" aria-label="减弱背景模糊">' + svgMinus + '</button>' +
          [[0, '0px'], [8, '8px'], [14, '14px'], [24, '24px']].map(function (it) {
            var on = curBlur === it[0];
            return '<button type="button" class="gx-btn press' + (on ? ' on' : '') + '" data-wp-blur="' + it[0] + '" aria-pressed="' + on + '">' + it[1] + '</button>';
          }).join('') +
          '<button type="button" class="gx-btn press" data-wp-step="blur:2" aria-label="增强背景模糊">' + svgPlus + '</button>' +
        '</div>' +
        '<div class="note" style="margin-bottom:-2px">遮罩护眼浓度 · <span id="wp-dim-v">' + curDim + '%</span>（花哨壁纸调高可保证文字锐利清晰）</div>' +
        '<div class="gx-step-bar" id="wp-dim" role="group" aria-label="遮罩护眼浓度">' +
          '<button type="button" class="gx-btn press" data-wp-step="dim:-5" aria-label="降低遮罩浓度">' + svgMinus + '</button>' +
          [[12, '12%'], [22, '22%'], [40, '40%'], [65, '65%']].map(function (it) {
            var on = curDim === it[0];
            return '<button type="button" class="gx-btn press' + (on ? ' on' : '') + '" data-wp-dim="' + it[0] + '" aria-pressed="' + on + '">' + it[1] + '</button>';
          }).join('') +
          '<button type="button" class="gx-btn press" data-wp-step="dim:5" aria-label="提高遮罩浓度">' + svgPlus + '</button>' +
        '</div>' +
      '</div>' +
    '</div>';
  };

  function syncWpUi() {
    var hasWp = (S.wpId === 'custom' && !!S.wpCustom) || (S.wpId !== 'none' && !!WP_PRESETS[S.wpId]);
    $$('[data-wp-pick]').forEach(function(b) {
      b.classList.toggle('on', b.getAttribute('data-wp-pick') === S.wpId);
    });
    var sl = $('#wp-sliders');
    if (sl) sl.hidden = !hasWp;
  }

  /* ── 2. 纯数字带宽输入实时换算与一键清空（零闪烁 + 轮询脏值联动） ── */
  function syncBwInput(box, field) {
    if (!box) return;
    var inp = box.querySelector('[data-f="' + field + '"]');
    var eq = box.querySelector('[data-bw-eq="' + field + '"]');
    var clr = box.querySelector('[data-bw-clr="' + field + '"]');
    var card = inp && inp.closest('.bw-card');
    if (!inp) return;
    var raw = String(inp.value || '').trim();
    var v = parseFloat(raw) || 0;
    if (card) card.classList.toggle('has-val', v > 0);
    if (clr) clr.hidden = !raw.length;
    if (eq) eq.textContent = v > 0 ? '≈ ' + trim0((v * 8).toFixed(1)) + ' Mbps' : '当前不限速';
    if (field === 'down') {
      $$('[data-lcc-preset]', box).forEach(function (b) {
        var pv = parseFloat(b.getAttribute('data-lcc-preset')) || 0;
        b.classList.toggle('on', (pv === 0 && !v) || (v > 0 && Math.abs(v - pv) < 0.05));
      });
    }
  }

  function restoreDirtyBwUi(root) {
    var scope = root || document;
    if (!scope || !scope.querySelectorAll) return;
    var dirtyInps = scope.querySelectorAll('[data-f="down"][data-dirty="1"], [data-f="up"][data-dirty="1"]');
    for (var i = 0; i < dirtyInps.length; i++) {
      var di = dirtyInps[i];
      var f = di.getAttribute('data-f');
      var bx = di.closest && (di.closest('[data-dev]') || di.closest('[data-side]'));
      if (bx && f) syncBwInput(bx, f);
    }
  }

  var _l3RenderDevList = window.renderDevList;
  if (typeof _l3RenderDevList === 'function') {
    window.renderDevList = function (animate) {
      _l3RenderDevList(animate);
      restoreDirtyBwUi($('#dev-list'));
      if (wide()) restoreDirtyBwUi($('#dev-side'));
    };
  }
  var _l3RenderDevices = window.renderDevices;
  if (typeof _l3RenderDevices === 'function') {
    window.renderDevices = function (anim1) {
      _l3RenderDevices(anim1);
      restoreDirtyBwUi($('#p-devices'));
    };
  }
  var _l3RefreshCard = window.refreshCard;
  if (typeof _l3RefreshCard === 'function') {
    window.refreshCard = function (mac) {
      _l3RefreshCard(mac);
      restoreDirtyBwUi($('#p-devices'));
    };
  }

  document.addEventListener('input', function(e) {
    var t = e.target;
    if (!t) return;
    var f = t.getAttribute && t.getAttribute('data-f');
    if (f === 'down' || f === 'up') {
      syncBwInput(t.closest('[data-dev]') || t.closest('[data-side]'), f);
    }
  });

  function encodeWpAtTier(img, maxSide, quality) {
    var w = img.naturalWidth || img.width || 800, h = img.naturalHeight || img.height || 600;
    if (w > maxSide || h > maxSide) {
      var scale = maxSide / Math.max(w, h);
      w = Math.max(1, Math.round(w * scale));
      h = Math.max(1, Math.round(h * scale));
    }
    var cv = document.createElement('canvas');
    cv.width = w; cv.height = h;
    var ctx = cv.getContext('2d', { alpha: false });
    ctx.imageSmoothingEnabled = true;
    try { ctx.imageSmoothingQuality = 'high'; } catch (_) {}
    ctx.drawImage(img, 0, 0, w, h);
    var dataUrl = '';
    try { dataUrl = cv.toDataURL('image/webp', quality); } catch (_) {}
    if (!dataUrl || dataUrl.indexOf('data:image/webp') !== 0) {
      dataUrl = cv.toDataURL('image/jpeg', Math.min(0.88, quality + 0.04));
    }
    return dataUrl;
  }

  function persistCustomWpWithQuotaRetry(img) {
    var tiers = [[1600, 0.84], [1280, 0.80], [960, 0.74], [720, 0.68], [540, 0.60]];
    var chosenUrl = '', savedTier = -1;
    for (var i = 0; i < tiers.length; i++) {
      var candidate = encodeWpAtTier(img, tiers[i][0], tiers[i][1]);
      if (!chosenUrl) chosenUrl = candidate;
      try {
        localStorage.setItem('hnc6.wp_custom', candidate);
        localStorage.setItem('hnc6.wp_id', 'custom');
        LS.set('hnc6.wp_custom', candidate);
        LS.set('hnc6.wp_id', 'custom');
        chosenUrl = candidate;
        savedTier = i;
        break;
      } catch (_) {
        chosenUrl = candidate;
      }
    }
    if (savedTier < 0) {
      // 极端存储配额已满：写入内存 LS 保证当前会话正常显示
      LS.set('hnc6.wp_custom', chosenUrl);
      LS.set('hnc6.wp_id', 'custom');
    }
    return { dataUrl: chosenUrl, tier: savedTier };
  }

  document.addEventListener('change', function(e) {
    var t = e.target;
    if (!t || t.id !== 'wp-file' || !t.files || !t.files[0]) return;
    var file = t.files[0];
    if (/svg/i.test(file.type || '') || /\.svg$/i.test(file.name || '')) {
      toast('不支持 SVG 格式图片作为壁纸', 'warn');
      t.value = '';
      return;
    }
    var finishDecode = function(img, cleanupUrl) {
      try {
        var res = persistCustomWpWithQuotaRetry(img);
        _wpSourceReady = false;
        ++_wpSwapSeq;
        S.wpCustom = res.dataUrl;
        S.wpId = 'custom';
        _wpCurKey = '';
        if (LS.get('hnc6.wp_blur_manual', '0') !== '1' && !(S.wpBlur > 0)) {
          setWpBlur(8);
          LS.set('hnc6.wp_blur', '8');
        }
        applyWallpaper();
        syncWpUi();
        if (res.tier === 0) toast('已应用自定义本地壁纸');
        else if (res.tier > 0) toast('本地存储空间较紧，已自动优化分辨率并保存壁纸');
        else toast('本地存储空间已满，壁纸仅本次会话生效', 'warn');
      } finally {
        if (cleanupUrl) try { URL.revokeObjectURL(cleanupUrl); } catch (_) {}
      }
    };
    if (typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
      var tmpObjUrl = URL.createObjectURL(file);
      var imgFast = new Image();
      imgFast.onload = function() { finishDecode(imgFast, tmpObjUrl); };
      imgFast.onerror = function() {
        try { URL.revokeObjectURL(tmpObjUrl); } catch (_) {}
        toast('图片格式无法解析', 'err');
      };
      imgFast.src = tmpObjUrl;
    } else {
      var reader = new FileReader();
      reader.onload = function(ev) {
        var img = new Image();
        img.onload = function() { finishDecode(img, ''); };
        img.onerror = function() { toast('图片格式无法解析', 'err'); };
        img.src = ev.target.result;
      };
      reader.readAsDataURL(file);
    }
    t.value = '';
  });

  /* ── 3. 重构 DPI 分析页「活跃设备 (#dpi-clients)」与「设备画像 (#dpi-ident)」为精致紧凑 Bento ── */
  window.paintClients = function() {
    var el = $('#dpi-clients');
    if (!el) return;
    if (typeof isDpiEngineAlive === 'function' && !isDpiEngineAlive()) {
      el.innerHTML = '<div class="empty">DPI 引擎未运行 · 暂不展示陈旧实时画像</div>';
      return;
    }
    var st = S.dpi && S.dpi.available && S.dpi.state;
    var cl = st && st.clients ? Object.keys(st.clients).map(function(k){ return st.clients[k]; }) : [];
    var nowS = Date.now() / 1000;
    cl = cl.filter(function(c) {
      if (S.dpiFilter === 'active') return nowS - num(c.last_seen) < 120;
      if (S.dpiFilter === 'high') return (c.top_apps || []).some(function(a){ return a.confidence === 'high'; });
      return true;
    }).sort(function(a, b){ return num(b.last_seen) - num(a.last_seen); });

    if (!cl.length) {
      el.innerHTML = '<div class="empty">' + (st ? '没有符合条件的设备' : '等待 dpid 数据…') + '</div>';
      return;
    }
    el.innerHTML = cl.slice(0, 30).map(function(c) {
      var d = c.client_mac ? devBy(c.client_mac) : null;
      var ips = c.client_ips && c.client_ips.length ? c.client_ips : [c.client_ip];
      var iconHtml = d ? d.icon : ico('dev');
      return '<div class="dpi-client-card">' +
        '<span class="dpi-dev-av">' + iconHtml + '</span>' +
        '<div class="dpi-dev-main">' +
          '<div class="dpi-dev-head">' +
            '<span class="dpi-dev-nm">' + esc(d ? d.name : (c.last_hostname || c.client_mac || c.client_ip)) +
              (c.sim || (d && d.sim) ? ' <span class="badge b-sim">模拟</span>' : '') +
            '</span>' +
            '<span class="pill-count">' + ago(c.last_seen) + '</span>' +
          '</div>' +
          (d && d.idText ? '<div class="dpi-dev-id">' + esc(d.idText) + '</div>' : '') +
          '<div class="dpi-meta-pills">' +
            '<span class="dpi-mpill">' + esc(ips[0] || '—') + (ips.length > 1 ? ' +' + (ips.length - 1) : '') + '</span>' +
            '<span class="dpi-mpill">DNS ' + num(c.dns_events) + ' · TLS ' + num(c.tls_events) + '</span>' +
            (c.rx_bytes || c.tx_bytes ? '<span class="dpi-mpill">↓' + bytes(c.rx_bytes) + ' ↑' + bytes(c.tx_bytes) + '</span>' : '') +
            (c.last_sni ? '<span class="dpi-mpill sni">' + esc(c.last_sni) + '</span>' : '') +
          '</div>' +
          ((c.top_apps || []).length ? '<div class="apps" style="display:flex;gap:4px;flex-wrap:wrap;margin-top:2px">' +
            c.top_apps.slice(0, 6).map(function(a) {
              return '<span class="badge ' + (a.id === TUNNEL_ID ? 'b-gray' : a.confidence === 'high' ? 'b-acc' : a.confidence === 'low' ? 'b-gray' : 'b-pur') + '">' +
                appNmH(a.id, a.name) + (a.confidence === 'low' ? '?' : '') + '</span>';
            }).join('') + '</div>' : '') +
        '</div></div>';
    }).join('');
  };

  window.paintIdent = function() {
    var el = $('#dpi-ident');
    if (!el) return;
    var ds = S.devices.filter(function(d){ return d.ident; })
      .sort(function(a, b){ return (b.online - a.online) || num(b.ident.confidence) - num(a.ident.confidence); });
    if (!ds.length) {
      el.innerHTML = '<div class="empty">还没有识别结果 · 设备重新连接热点后会通过 DHCP / mDNS 自动识别</div>';
      return;
    }
    var tot = S.devices.filter(function(d){ return d.online; }).length;
    var got = ds.filter(function(d){ return d.online; }).length;
    el.innerHTML = '<div class="note" style="padding:11px 15px 4px">在线 ' + tot + ' 台，已识别 ' + got + ' 台</div>' +
      ds.slice(0, 30).map(function(d) {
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
              d.ident.evidence.slice(0, 3).map(function(ev) {
                return '<span class="dpi-mpill">' + esc((EV_SRC[ev.src] || ev.src) + ': ' + ev.detail) + '</span>';
              }).join('') + '</div>' : '') +
          '</div></div>';
      }).join('');
  };

  /* ── 4. 升级 DPI 环形覆盖率仪表盘生长动画 ── */
  var _v8PaintDpi = window.paintDpi;
  if (typeof _v8PaintDpi === 'function') {
    window.paintDpi = function() {
      _v8PaintDpi();
      var ringProg = $('#dpi-cov-ring circle:nth-child(2)');
      if (ringProg && !ringProg.dataset.animated && typeof motionOn === 'function' && motionOn()) {
        ringProg.dataset.animated = '1';
        var targetOff = ringProg.getAttribute('stroke-dashoffset');
        var dash = ringProg.getAttribute('stroke-dasharray');
        ringProg.style.strokeDashoffset = dash;
        ringProg.classList.add('dpi-ring-anim');
        requestAnimationFrame(function() {
          requestAnimationFrame(function() {
            ringProg.style.strokeDashoffset = targetOff;
          });
        });
      }
    };
  }

  /* ── 5. 快捷胶囊、分段切换、带宽清空与壁纸交互委托 ── */
  document.addEventListener('click', function(e) {
    var t3 = evEl(e);
    if (!t3 || !t3.closest) return;
    var clr = t3.closest('[data-bw-clr]');
    if (clr) {
      e.preventDefault();
      var fld = clr.getAttribute('data-bw-clr');
      var box = clr.closest('[data-dev]') || clr.closest('[data-side]');
      var inp = box && box.querySelector('[data-f="' + fld + '"]');
      if (inp && !inp.disabled) {
        if (typeof markDirtyInput === 'function') markDirtyInput(inp);
        inp.value = '';
        inp.dispatchEvent(new Event('input', { bubbles: true }));
        inp.focus();
      }
      return;
    }
    var wpPick = t3.closest('[data-wp-pick]');
    if (wpPick) {
      var wid = wpPick.getAttribute('data-wp-pick');
      if (!wid || !WP_PRESETS[wid]) return;
      _wpSourceReady = false;
      ++_wpSwapSeq;
      S.wpId = wid;
      LS.set('hnc6.wp_id', wid);
      applyWallpaper();
      syncWpUi();
      toast(wid === 'none' ? '已恢复主题默认背景' : '已切换壁纸：「' + WP_PRESETS[wid].label + '」');
      return;
    }
    var wpUp = t3.closest('[data-act="wp-upload"]');
    if (wpUp) {
      var wf = $('#wp-file');
      if (wf) wf.click();
      return;
    }
    var qp = t3.closest('[data-qpill]');
    if (qp && typeof stagger === 'function') {
      requestAnimationFrame(function() {
        var dl = $('#dev-list');
        if (dl) stagger(dl, 8);
      });
    }
    var cc = t3.closest('.cc-tile');
    var c0 = cc && cc.closest('.dev, .swap'), m0 = c0 && (c0.getAttribute('data-dev') || c0.getAttribute('data-side'));
    if (cc && !cc.disabled && !(m0 && S.busy[m0])) {
      cc.classList.remove('pulse');
      void cc.offsetWidth;
      cc.classList.add('pulse');
    }
    var segBtn = t3.closest('.seg button');
    if (segBtn) {
      var sg = segBtn.parentNode;
      var k = sg && sg.getAttribute('data-seg');
      if (k === 'dflt') requestAnimationFrame(function(){ softAnimateContainer($('#dpi-clients')); });
      else if (k === 'hist') requestAnimationFrame(function(){ softAnimateContainer($('#dpi-hist')); softAnimateContainer($('#dpi-unk2')); });
      else if (k === 'pu-period') requestAnimationFrame(function(){ softAnimateContainer($('#pu-body')); });
      else if (k === 'range') requestAnimationFrame(function(){ softAnimateContainer($('#bars')); softAnimateContainer($('#st-apps')); });
    }
  });

  /* ── 6. 多维特征自动识别公共 CDN / 云网关 / 第三方广告统计 SDK（免手动逐个排查） ── */
  var INFRA_EXACT = {
    'alicdn.com': ['cdn', '阿里 CDN'], 'alikunlun.com': ['cdn', '阿里昆仑 CDN'], 'alikunlun.net': ['cdn', '阿里昆仑 CDN'],
    'aliyuncs.com': ['cloud', '阿里云 OSS'], 'cdngslb.com': ['cdn', 'GSLB 调度'], 'qtlcdn.com': ['cdn', '速腾 CDN'],
    'ksyuncdn.com': ['cdn', '金山云 CDN'], 'ks-cdn.com': ['cdn', '金山云 CDN'], 'wscdns.com': ['cdn', '网宿 CDN'],
    'wsglb0.com': ['cdn', '网宿 GSLB'], 'cdn20.com': ['cdn', '网宿 CDN'], 'chinanetcenter.com': ['cdn', '网宿科技'],
    'hwcdn.net': ['cdn', '华为云 CDN'], 'myhuaweicloud.com': ['cloud', '华为云'], 'bdydns.com': ['cdn', '百度云 CDN'],
    'bcebos.com': ['cloud', '百度云 BOS'], 'bdstatic.com': ['cdn', '百度静态 CDN'], 'myqcloud.com': ['cloud', '腾讯云 COS'],
    'qcloudcdn.com': ['cdn', '腾讯云 CDN'], 'dnsv1.com': ['cdn', '腾讯 DNSPod 调度'], 'dnsv1.com.cn': ['cdn', '腾讯调度'],
    'smtcdns.net': ['cdn', '腾讯智能调度'], 'tcdnvod.com': ['cdn', '腾讯点播 CDN'], 'gtimg.com': ['cdn', '腾讯静态 CDN'],
    'qpic.cn': ['cdn', '腾讯图床 CDN'], 'akamaized.net': ['cdn', 'Akamai CDN'], 'akamaiedge.net': ['cdn', 'Akamai Edge'],
    'edgekey.net': ['cdn', 'Akamai CDN'], 'edgesuite.net': ['cdn', 'Akamai CDN'], 'cloudfront.net': ['cdn', 'AWS CloudFront'],
    'amazonaws.com': ['cloud', 'AWS 云基础设施'], 'fastly.net': ['cdn', 'Fastly CDN'], 'cloudflare.net': ['cdn', 'Cloudflare CDN'],
    'gstatic.com': ['cdn', 'Google 静态 CDN'], 'googleapis.com': ['cloud', 'Google API 网关'],
    'bytecdn.com': ['cdn', '字节 CDN'], 'byteimg.com': ['cdn', '字节图床 CDN'], 'pstatp.com': ['cdn', '字节静态 CDN'],
    'volces.com': ['cloud', '火山引擎云'], 'huoshan-gw.net': ['cloud', '火山/字节共享网关'],
    'tuiaimg.com': ['sdk', '推啊互动广告 SDK'], 'tuia.cn': ['sdk', '推啊广告 SDK'],
    'umeng.com': ['sdk', '友盟统计 SDK'], 'umengcloud.com': ['sdk', '友盟云 SDK'],
    'getui.com': ['sdk', '个推推送 SDK'], 'igexin.com': ['sdk', '个推 SDK'],
    'jpush.cn': ['sdk', '极光推送 SDK'], 'jiguang.cn': ['sdk', '极光 SDK'],
    'pangle.io': ['sdk', '穿山甲广告 SDK'], 'appsflyer.com': ['sdk', 'AppsFlyer 归因 SDK'],
    'adjust.com': ['sdk', 'Adjust 归因 SDK'], 'sentry.io': ['sdk', 'Sentry 监控 SDK'],
    'bugly.qq.com': ['sdk', '腾讯 Bugly SDK']
  };

  window.classifyInfraHost = function(host) {
    var h = String(host || '').toLowerCase().replace(/^\.+|\.+$/g, '');
    if (!h) return null;
    for (var suf in INFRA_EXACT) {
      if (h === suf || h.slice(-(suf.length + 1)) === '.' + suf) {
        var inf = INFRA_EXACT[suf];
        return { kind: inf[0], label: inf[1], shared: true };
      }
    }
    var reg = typeof guessSuffix === 'function' ? guessSuffix(h) : h;
    // 词法结构启发式：自动捕获未入库的阿里 kunlun*、华为 cdnhwc*、腾讯 *dnsv*、各类 *gslb* / *cdn* / sdk.* 节点
    if (/^kunlun[a-z0-9-]*\.(com|net|cn)$/.test(reg)) return { kind: 'cdn', label: '阿里昆仑 CDN 簇', shared: true };
    if (/^cdnhwc[a-z0-9-]*\.(com|net|cn)$/.test(reg)) return { kind: 'cdn', label: '华为云 CDN 簇', shared: true };
    if (/^(t?dnsv[0-9a-z-]*|smtcdns[0-9a-z-]*)\.(com|net|cn|com\.cn)$/.test(reg)) return { kind: 'cdn', label: '腾讯 GSLB/CDN 簇', shared: true };
    if (/(gslb|cdngslb|wsglb|ksyungslb|alikunlun|qiniudns|baishan-cloud|bsclink)/.test(h)) return { kind: 'cdn', label: '公共 GSLB/CDN 调度', shared: true };
    if (/(^|\.)(cdn[0-9]*|static-cdn|imgcdn|vodcdn)\./.test(h) || /-cdn\.(com|net|cn)$/.test(reg)) return { kind: 'cdn', label: '疑似公共 CDN 节点', shared: true };
    if (/^(sdk|ads?|adx|track|telemetry|beacon|metrics|stat|crash)\./.test(h)) return { kind: 'sdk', label: '疑似通用统计/广告 SDK', shared: true };
    return { kind: 'app', label: '可归因专属域名', shared: false };
  };

  function infraBadgeHtml(info) {
    if (!info) return '';
    var prefix = info.kind === 'cdn' ? '公共 CDN · ' : info.kind === 'sdk' ? '共享 SDK · ' : info.kind === 'cloud' ? '公共云网关 · ' : '';
    return '<span class="infra-tag ' + info.kind + '">' + esc(prefix + info.label) + '</span>';
  }

  document.addEventListener('click', function(e) {
    var t4 = evEl(e);
    if (!t4 || !t4.closest) return;
    var tm = t4.closest('[data-wp-tmode]');
    if (tm) {
      S.wpTextMode = tm.getAttribute('data-wp-tmode') === 'capsule' ? 'capsule' : 'adaptive';
      LS.set('hnc6.wp_text_v2', S.wpTextMode);
      LS.set('hnc6.wp_text', S.wpTextMode);
      applyWallpaper();
      $$('[data-wp-tmode]').forEach(function(b){
        b.classList.toggle('on', b.getAttribute('data-wp-tmode') === S.wpTextMode);
      });
      toast(S.wpTextMode === 'capsule' ? '已切换：无边框轻纱微托底' : '已切换：原生无界透字排版');
      return;
    }
    var hs = t4.closest('[data-act="toggle-hide-shared"]');
    if (hs) {
      S.hideSharedUnk = !S.hideSharedUnk;
      LS.set('hnc6.hide_shared_unk', S.hideSharedUnk ? '1' : '0');
      paintUnknown();
      return;
    }
  });


  // 四模式实时速率数字过渡支持(Cyber 阶梯跳变 + 冰蓝闪烁 / Default 180ms 利落跳变 / Frosted & Liquid 柔滑过渡)
  if (typeof window.rollNum === 'function') {
    window.rollNum = function(el, str, unit) {
      if (!el) return;
      var sameUnit = (el.parentNode && el.parentNode.lastChild && el.parentNode.lastChild.textContent || '').trim() === unit;
      if (!fxOn('num') || !motionOn() || !sameUnit || !/^\d+(\.\d+)?$/.test(str) || el.textContent === str) {
        el.textContent = str;
        return;
      }
      tween(el, parseFloat(str), (str.split('.')[1] || '').length);
    };
  }

  // 初始化壁纸与主题同步，并重新渲染当前页面以立即呈现纯数字带宽面板
  if (typeof applyTheme === 'function') applyTheme();
  applyWallpaper();
  if (S.page === 'devices') renderDevices(false);
  else if (S.page === 'settings') renderSettings(false);
  else if (S.page === 'stats' && S.aseg === 'dpi') {
    paintClients();
    paintIdent();
  }
})();
