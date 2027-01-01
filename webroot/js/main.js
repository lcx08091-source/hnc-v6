/* HNC WebUI · main.js —— 页面切换、底栏液态玻璃透镜、主题切换、事件委托、轮询、启动(最后加载) */
'use strict';

/* ═════════════════════ 页面切换(方向感知 + 弹簧) ═════════════════════ */
var ORDER = ['devices', 'apps', 'vector', 'stats', 'settings'];
var vectorPlaceholder = document.querySelector('script[data-hnc-src^="js/vector_v6.js?"]');
var vectorLoad = null, vectorAttempts = 0, vectorError = '', vectorReady = !vectorPlaceholder, vectorWarmT = 0;
var refreshVectorSettings;
// 设备页先于护航脚本可用。只兑现仍停留在同一设备入口的最后一次点击。
var pendingScalpel = 0;
function requestScalpel(entry) {
  var request = ++pendingScalpel, view = S.cleanupView, session = S.dpiSession;
  var mac = entry.getAttribute('data-mac'), ip = entry.getAttribute('data-ip') || '';
  toast('正在加载连接管理…');
  ensureVectorScript().then(function () {
    if (request !== pendingScalpel || view !== S.cleanupView || session !== S.dpiSession ||
        !entry.isConnected || !entry.getClientRects().length || !backgroundReadsAllowed()) return;
    if (!vectorReady) { toast(vectorError || '连接管理加载失败，请重试', 'err'); return; }
    var device = devBy(mac);
    if (!device || S.devicesStale || !device.online || (device.ip || '') !== ip || entry.getAttribute('data-mac') !== mac) {
      toast('设备状态已变化，请刷新后重试', 'warn');
      return;
    }
    window.HNCVectorV6.openScalpelDrawer(mac, ip, device.name || '', entry.getAttribute('data-scope') || '');
  });
}
function warmVector() {
  if (!vectorPlaceholder || vectorReady || vectorLoad || vectorWarmT || vectorError || S.page === 'vector') return;
  vectorWarmT = setTimeout(function () {
    vectorWarmT = 0;
    if (backgroundReadsAllowed() && !vectorError) ensureVectorScript();
  }, 1200);
}
function renderVectorPending() {
  if (refreshVectorSettings) refreshVectorSettings();
  if (S.page !== 'vector' || hncControlBlocked()) return;
  $('#p-vector').innerHTML = '<div class="wrap" data-vector-placeholder><div class="note" role="status">' +
    (vectorError ? esc(vectorError) : '正在加载智能护航…') + '</div>' +
    (vectorError ? '<button type="button" class="btn wide" id="vector-script-retry">重新加载护航</button>' : '') + '</div>';
  var retry = $('#vector-script-retry');
  if (retry) retry.onclick = function () { onEnter('vector'); };
}
function ensureVectorScript() {
  if (vectorReady) return Promise.resolve();
  if (vectorLoad) return vectorLoad;
  vectorError = '';
  renderVectorPending();
  vectorLoad = new Promise(function (resolve, reject) {
    if (window.HNCVectorV6) { resolve(); return; }
    loadOptionalAsset(vectorPlaceholder, vectorAttempts++, function () { return !!window.HNCVectorV6; }, function (error) {
      if (error) reject(new Error('智能护航资源' + error + '，请检查连接后重试。'));
      else resolve();
    });
  }).then(function () {
    vectorReady = true;
    if (S.pendingVectorSync) {
      var snapshot = S.pendingVectorSync;
      delete S.pendingVectorSync;
      v6IngestVectorSync(snapshot, S.pendingVectorHotspotRev);
    }
    if (backgroundReadsAllowed()) v6BootInit();
    if (S.page === 'devices') v6RefreshDevicesBannerDom();
    if (refreshVectorSettings) refreshVectorSettings();
    // 预热可能在切页后、延迟的 onEnter 之前完成。只从加载任务本身挂载一次。
    if (S.page === 'vector' && !hncControlBlocked()) {
      RENDER.vector(false);
      onEnter('vector');
    }
  }, function (error) {
    vectorLoad = null;
    vectorError = errText(error);
    renderVectorPending();
  });
  return vectorLoad;
}

// HTTP postpones the two interdependent views. Local WebView and offline
// builds still execute all scripts in index order before entering main.js.
var reportAssets = ['apps','stats'].map(function (name) {
  return { stub: document.querySelector('script[data-hnc-src^="js/' + name + '.js?"]'),
    name: name, attempts: 0, task: null };
}).filter(function (asset) { return asset.stub; });
var reportsReady = !reportAssets.length, reportsLoading = false, reportsError = '';
function reportRoute(name) {
  return name === 'apps' || name === 'stats';
}
function loadReportAsset(asset) {
  if (asset.task) return asset.task;
  asset.task = new Promise(function (resolve, reject) {
    loadOptionalAsset(asset.stub, asset.attempts++, function () {
      return asset.name === 'apps' ? typeof renderApps === 'function' : typeof renderStats === 'function';
    }, function (reason) {
      if (reason) {
        asset.task = null;
        reject(new Error((asset.name === 'apps' ? '应用' : '分析') + '页面' + reason + '，请检查连接后重试。'));
      } else resolve();
    });
  });
  return asset.task;
}
function requestReports() {
  if (reportsReady || reportsLoading || !reportRoute(S.page) || document.hidden || hncControlBlocked()) return;
  reportsLoading = true;
  Promise.all(reportAssets.map(loadReportAsset)).then(function () {
    reportsReady = true;
    reportsLoading = false;
    // A late response may fill the cache, but only the current route may
    // render or start a data read. Respect the normal entry timer.
    if (!reportRoute(S.page) || hncControlBlocked()) return;
    RENDER[S.page](false);
    if (S.booted && !enterT) onEnter(S.page);
  }, function (error) {
    reportsLoading = false;
    reportsError = errText(error);
    if (reportRoute(S.page) && !hncControlBlocked()) renderReportRoute(S.page);
  });
}
function renderReportRoute(name, anim1) {
  if (reportsReady) return name === 'stats' ? renderStats(anim1) : renderApps(anim1);
  var page = $('#p-' + name);
  var title = name === 'stats' ? '分析' : '应用';
  page.innerHTML = '<div class="wrap" data-reports-placeholder><div class="glass note" role="status">' +
    (reportsError ? esc(reportsError) : '正在加载' + title + '…') + '</div>' +
    (reportsError ? '<button type="button" class="btn wide" data-reports-retry>重新加载</button>' : '') + '</div>';
  var retry = $('[data-reports-retry]', page);
  if (retry) retry.onclick = function () { reportsError = ''; renderReportRoute(name); };
  // Hidden tabs can reserve a placeholder without fetching either file.
  if (S.page === name && !reportsError) requestReports();
}
var RENDER = {
  // 筛选栏和设置搜索在脚本末尾装配。启动、跨页和断点重绘都要调用装配后的入口。
  devices: function (anim1) { renderDevices(anim1); },
  apps: function (anim1) { renderReportRoute('apps', anim1); },
  vector: function (anim1) {
    if (!vectorReady) renderVectorPending();
    else if (typeof renderVectorPage === 'function') renderVectorPage(anim1);
  },
  stats: function (anim1) { renderReportRoute('stats', anim1); },
  settings: function (anim1) { renderSettings(anim1); }
};
function onEnter(name) {
  if (S.page !== name || hncControlBlocked()) return;
  // 延迟切页、脚本到达和启动完成可能重合。只让当前页消费一次进入回调。
  clearTimeout(enterT); enterT = 0;
  if (document.hidden) { S.pendingEntry = name; return; }
  S.pendingEntry = '';
  // 主轮询负责断线恢复，不能依赖当前页的可选脚本下载成功。
  if (backgroundReadsAllowed()) schedulePoll(50);
  if (reportRoute(name) && !reportsReady) {
    if (!reportsError) requestReports();
    return;
  }
  if (name === 'vector' && !vectorReady) { ensureVectorScript(); return; }
  if (!backgroundReadsAllowed()) return;
  if (name === 'stats') statsEntryPending = false;
  var session = S.dpiSession;
  function active() {
    if (session !== S.dpiSession || S.page !== name) return false;
    if (document.hidden) S.pendingEntry = name;
    return backgroundReadsAllowed();
  }
  var syncOpticsPage = function () {
    if (S.style === 'liquid' && S.glassMode !== 'frosted' && typeof rebindHyaliteTargets === 'function') rebindHyaliteTargets();
    scheduleWpSceneSync();
  };
  if (name === 'devices') { paintHero(true); loadOnlineHours(); loadUsage(); if (typeof v6RefreshSummarySilent === 'function') v6RefreshSummarySilent(); syncOpticsPage(); }
  if (name === 'apps') loadApps().then(function () {
    if (!active()) return;
    renderApps(false);
    syncOpticsPage();
    var tile = S.hostTileFocus >= 0 && $$('.ahero [data-apps-host-jump]')[S.hostTileFocus];
    S.hostTileFocus = -1;
    if (tile && (document.activeElement === document.body || tabsEl.contains(document.activeElement))) tile.focus({ preventScroll: true });
  });
  if (name === 'vector') {
    if (typeof onEnterVectorPage === 'function') onEnterVectorPage();
    syncOpticsPage();
  }
  if (name === 'stats') { afterAseg(); syncOpticsPage(); }
  if (name === 'settings' && !window.HNCSettingsPanel) {
    if (!settingsPanelError) requestSettingsPanel();
    else renderSettings(false);
    return;
  }
  if (name === 'settings') loadSettingsData().then(function () {
    if (!active()) return;
    renderSettings(false); syncOpticsPage();
    if (S.cfg.clsact_bpf_mode === 'on' && !S.clsact) clsactCheck(true);
  });
}
var enterT = 0, statsEntryPending = false;
// 跨页由 go 在过渡后按最终子页读取。同页跳转不会再触发 go 的进入回调。
function clearSyncedFPWarnings(distill) {
  if (distill.tone !== 'ok') return;
  S.fpWarning = '';
  if (S.rpackRep && S.rpackRep.warning) {
    if (S.rpackRep.added) delete S.rpackRep.warning;
    else S.rpackRep = null;
  }
}
function goDpiStudio() {
  var here = S.page === 'stats';
  S.aseg = 'dpi';
  go('stats');
  if (!$('#dpi-hero')) RENDER.stats(false);
  if (here && !enterT) onEnter('stats');
}
function markTabBtn(name) {
  $$('#tabs [data-tab], #lens-in [data-tab]').forEach(function (el) {
    var on = el.getAttribute('data-tab') === name;
    el.classList.toggle('on', on);
    if (el.getAttribute('role') === 'presentation') return;
    el.setAttribute('aria-selected', String(on));
    el.tabIndex = on ? 0 : -1;
  });
}
function go(name) {
  if (ORDER.indexOf(name) < 0) return;
  if (S.page === 'devices') cancelActionAlign($('#gops'));
  markTabBtn(name);
  if (name === S.page) {
    if (name === 'vector' && !vectorReady) onEnter(name);
    if (name === 'settings' && !window.HNCSettingsPanel) requestSettingsPanel();
    $('#p-' + name).scrollTo({ top: 0, behavior: motionOn() ? 'smooth' : 'auto' });
    syncTab(name);
    if (name === 'apps' && typeof paintAppsDot === 'function') paintAppsDot();
    scheduleWpSceneSync();
    return;
  }
  if (holdP) holdCancel();
  if (S.page === 'devices') S.cleanupView = (S.cleanupView || 0) + 1;
  if (S.page === 'devices' && S.limitChecks) refreshLimitChecks(true);
  if (S.page === 'stats') { statsEntryPending = false; statsRefreshSeq++; }
  // 导航离开时取消尚未消费的深链，否则晚到的旧请求会抢回用户新选的子页。
  if (S.page === 'vector' && window.__pendingV6Subtab) window.__pendingV6Subtab = null;
  var from = $('#p-' + S.page), to = $('#p-' + name);
  // Hidden tabs can receive a new device snapshot without updating any
  // rows. Compare layout and policy only, never fluctuating counters.
  if (S.page === 'devices') {
    from._deviceShape = S.renderedDeviceShape || shapeOf(true);
    burstUntil = 0;
  }
  // Leave the native scroll range intact while a resting tab's subtree
  // skips style/layout. Its real content height takes over before a glide.
  var last = from && from.firstElementChild;
  if (last && last.classList.contains('wrap') && 'containIntrinsicBlockSize' in last.style) {
    last.style.containIntrinsicBlockSize = Math.ceil(last.offsetHeight) + 'px';
  }
  S.pendingEntry = '';
  if (name !== 'apps' && name !== 'vector') S.hostTileFocus = -1;
  S.page = name; closeDD();
  if (typeof v6SyncHostPollTimer === 'function') v6SyncHostPollTimer();
  if (typeof syncFocusSearch === 'function') syncFocusSearch();
  syncTab(name); LS.set('hnc6.page', name); navSync();
  to.classList.add('on'); from.classList.remove('on');
  // The hidden panes keep their scroll position, but their column layout
  // can become stale while another tab is in front during a rotation.
  var reflow = to._rebuildLayout || (name === 'devices' && !!to.querySelector('.dev-split') !== wide()) ||
      (name === 'settings' && to.querySelector('.set-lv-sec') && !!to.querySelector('.set-lv-sec > .cols') !== wide());
  if (reflow || !to.firstElementChild || (reportRoute(name) && to.querySelector('[data-reports-placeholder]')) ||
      (name === 'settings' && to.querySelector('[data-settings-placeholder]')) ||
      (name === 'vector' && to.querySelector('[data-vector-placeholder]'))) {
    to._rebuildLayout = false;
    RENDER[name](false);
  } else if (name === 'devices' && to._deviceShape !== shapeOf(true)) {
    // Reconcile by MAC before the page slides in. A second row animation
    // from positions in the old list would conflict with the page glide.
    renderDevList(false, { entering: true });
  } else {
    placeSegs(to);
  }
  if (name === 'devices' && typeof v6RefreshDevicesBannerDom === 'function') v6RefreshDevicesBannerDom();
  if (name === 'apps' && typeof paintAppsDot === 'function') paintAppsDot();
  if (S.style === 'liquid' && S.glassMode !== 'frosted' && typeof rebindHyaliteTargets === 'function') {
    rebindHyaliteTargets(null, false, true);
  }
  scheduleWpSceneSync();
  // A horizontal push preserves scroll offsets. Never cross-fade the
  // page group, which would isolate its glass from the wallpaper.
  if (typeof runPageEnterFx === 'function') runPageEnterFx(to,from);
  clearTimeout(enterT);
  enterT = setTimeout(function () { enterT = 0; if (S.page === name) onEnter(name); }, 90);
}

/* One set of live, stationary targets. The second strip is inert ink,
   seen through the moving thumb only. It shares the notification state
   of the real tabs and never intercepts a pointer or gets announced. */
var TABS = [['devices', '设备', 'dev'], ['apps', '应用', 'apps'], ['vector', '护航', 'vector'], ['stats', '分析', 'stats'], ['settings', '设置', 'gear']];
var bar = $('#tabbar'), lens = $('#lens'), lensIn = $('#lens-in'), tabsEl = $('#tabs');

function buildTabItems(filled) {
  return TABS.map(function (t) {
    var name = t[0], title = t[1];
    var role = filled ? 'role="presentation"' :
      'role="tab" id="tab-' + name + '" tabindex="-1" aria-label="' + NAV_T[name] + '" aria-controls="p-' + name + '"';
    var dot = name === 'apps' ? '<span class="dot" hidden></span>' :
      name === 'vector' ? '<span class="dot v6-tab-dot" hidden></span>' : '';
    return '<div class="tab" ' + role + ' data-tab="' + name + '">' +
      tabSvg(t[2], filled) + title + dot + '</div>';
  }).join('');
}
bar.style.setProperty('--tab-n', String(TABS.length));
tabsEl.setAttribute('role', 'tablist');
tabsEl.innerHTML = buildTabItems(false);
lensIn.innerHTML = buildTabItems(true);
// A fixed-size filter domain for the *inside* view. Filtering lensIn
// directly would move the displacement field along with the entire strip.
var lensProjection = document.createElement('div');
lensProjection.className = 'lens-projection';
lens.insertBefore(lensProjection, lensIn);
lensProjection.appendChild(lensIn);
var canCutLens = window.CSS && CSS.supports &&
  (CSS.supports('mask-composite', 'intersect') || CSS.supports('-webkit-mask-composite', 'source-in'));
TABS.forEach(function (item) {
  var pane = document.getElementById('p-' + item[0]);
  pane.setAttribute('role', 'tabpanel');
  pane.setAttribute('aria-labelledby', 'tab-' + item[0]);
});

var L = {
  x: 0, v: 0, tx: 0, contact: 0, contactV: 0, contactTo: 0,
  lift: 0, liftV: 0, liftTo: 0, startY: 0,
  down: false, drag: false, pointer: null, index: 0,
  raf: 0, last: 0, layout: null, offset: 0, start: 0, lastX: 0, lastTime: 0, speed: 0
};

function tabGeom() {
  var track = tabsEl.getBoundingClientRect(), box = bar.getBoundingClientRect();
  var w = Math.max(1, track.width / TABS.length);
  var left = track.left - box.left - bar.clientLeft;
  // Cache the search boundary at layout time, outside the spring loop.
  // offsetLeft excludes the entry scale so it stays put during a re-grab.
  var finder = bar.hasAttribute('data-has-search') && $('#device-finder');
  var end = finder && finder.offsetWidth ? Math.max(track.right + 2, finder.offsetLeft) : innerWidth;
  return { w: w, h: track.height, totalW: track.width, padL: left,
    maxX: left + (TABS.length - 1) * w, screenLeft: track.left, end: end };
}

function layoutLens() {
  var g = tabGeom(), before = L.layout;
  L.layout = g;
  lens.style.width = g.w + 'px';
  lens.style.setProperty('--dock-cap', Math.min(g.w, g.h) * .5 + 'px');
  lensIn.style.width = g.totalW + 'px';
  if (!before || (!L.down && !L.raf)) {
    L.x = L.tx = g.padL + Math.max(0, ORDER.indexOf(S.page)) * g.w;
  } else {
    var ratio = g.w / before.w;
    L.x = g.padL + (L.x - before.padL) * ratio;
    L.tx = g.padL + (L.tx - before.padL) * ratio;
    L.v *= ratio;
    // In the search layout the rail changes width after a commit. A
    // finger can catch it halfway through and hold still as it resizes.
    if (L.drag) {
      L.offset *= ratio;
      seekLens(g);
      kick();
    }
  }
  paintLens();
}

function projectTabs(g, rel, y, sx, sy, press) {
  // The glass stretches, while the five underlying slot centers stay
  // fixed. Remove that stretch in the mirror before magnifying each
  // symbol about its own center. Both neighbors can be visible at once.
  // The rail can narrow while the search button enters. In screen
  // coordinates keep both end caps circular as the waist lengthens.
  var r = Math.min(g.w, g.h * sy / sx) * .5, cx = rel + g.w * .5;
  lens.style.setProperty('--dock-cap', r.toFixed(2) + 'px');
  var capX = r * sx, gap = (g.w * .5 - r) * sx;
  var cut = tabsEl.style;
  cut.setProperty('--dock-cap-x', capX.toFixed(2) + 'px');
  cut.setProperty('--dock-cap-y', (g.h * .5 * sy).toFixed(2) + 'px');
  cut.setProperty('--dock-cap-l', (cx - gap).toFixed(2) + 'px');
  cut.setProperty('--dock-cap-r', (cx + gap).toFixed(2) + 'px');
  cut.setProperty('--dock-cap-mid', (g.h * .5 + y).toFixed(2) + 'px');
  lensIn.style.transform = 'translate3d(' + (g.w * .5 - cx / sx).toFixed(3) +
    'px,' + (-y / sy).toFixed(3) + 'px,0) scale(' + (1 / sx).toFixed(5) + ',' + (1 / sy).toFixed(5) + ')';
  lensIn.style.setProperty('--zoom', (1 + press * (motionParams.zoom - 1)).toFixed(4));
}

function paintLens() {
  var g = L.layout || tabGeom();
  var liquid = motionTheme() === 'liquid';
  var dynamic = liquid && fxOn('press') && !lowFx();
  var x = clamp(L.x, g.padL, g.maxX), y = 0, sx = 1, sy = 1, press = 0;
  if (dynamic) {
    // The lifted lens clears both lips of the rail. A travelling lens
    // lengthens along its velocity; at reversal the cross section rebounds.
    var contact = clamp(L.contact, -.10, 1.13);
    var speed = Math.tanh(L.v / (g.w * 11));
    var profile = S.lgVariant === 'dew' ? 1.15 : S.lgVariant === 'pure' ? .78 : 1;
    var strain = Math.abs(speed) * profile * motionParams.stretch;
    var compact = g.h < 48;
    press = clamp(contact, 0, 1);
    var swell = clamp(1.82 * g.h / g.w - 1, .24, .48);
    sx += Math.min(.55, swell * contact * motionParams.stretch + .11 * strain);
    sy += Math.min(compact ? .32 : .36, (compact ? .215 : .24) * contact * motionParams.stretch - .045 * strain);
    // Rubber-band the two end stops instead of clipping away overshoot.
    x += 4 * Math.tanh((L.x - x) / 4) + 2.3 * speed * Math.min(1, strain);
    var over = (sx - 1) * g.w * .5 + 2;
    x = clamp(x, g.padL - g.screenLeft + over, g.padL - g.screenLeft + g.end - g.w - over);
    y = clamp(L.lift, -4, compact ? 1.6 : 3);
  }
  lens.style.transform = 'translate3d(' + x.toFixed(2) + 'px,' + y.toFixed(2) + 'px,0) scale(' + sx.toFixed(4) + ',' + sy.toFixed(4) + ')';
  var rel = x - g.padL;
  // At rest draw the original active glyph, with no mask and no
  // displacement filter. Reduced motion keeps this path during input.
  var projecting = dynamic && canCutLens && (press > .012 || Math.abs(rel - L.index * g.w) > .1);
  bar.classList.toggle('projecting', !!projecting);
  // Hold the refraction surface while passing a slot center, including a
  // fast reversal. Release only after the lens settles close to a glyph,
  // so a long press still shows sharp SVGs without an offscreen pass.
  // At the end stops the glass can shift away from an adjacent search
  // button. Do not mistake that stationary offset for continued travel.
  var slot = Math.round(rel / g.w);
  var gap = Math.abs(rel / g.w - slot);
  var traveling = gap > .075 && Math.abs(L.x - g.padL - slot * g.w) > g.w * .075;
  var bend = gap > .12 || (lens.classList.contains('crossing') &&
    (traveling || Math.abs(L.v) > g.w * 1.25));
  lens.classList.toggle('crossing', !!projecting && bend);
  if (liquid) {
    lens.style.setProperty('--contact', press.toFixed(3));
    if (projecting) projectTabs(g, rel, y, sx, sy, press);
    else lens.style.setProperty('--dock-cap', Math.min(g.w, g.h) * .5 + 'px');
    if (window.HNCOptics) HNCOptics.lens(press, press ? {
      x: x + g.w * .5, y: y, rx: g.w * sx * .495, ry: g.h * sy * .495
    } : null);
  } else {
    tabsEl.style.setProperty('--ml', rel.toFixed(2) + 'px');
    tabsEl.style.setProperty('--mr', (rel + g.w).toFixed(2) + 'px');
    lensIn.style.transform = 'translate3d(' + (-rel).toFixed(2) + 'px,0,0)';
  }
}

function finishLens() {
  if (L.raf) cancelAnimationFrame(L.raf);
  L.raf = L.last = L.v = L.contactV = L.liftV = 0;
  L.x = L.tx;
  L.lift = L.liftTo;
  L.contact = L.contactTo;
  paintLens();
  var locked = !L.down && motionTheme() === 'cyber' && !lowFx() && fxOn('press');
  if (locked && lens.dataset.locked !== S.page) {
    lens.dataset.locked = S.page;
    lens.classList.add('cy-lens-lock');
  }
}
lens.addEventListener('animationend', function (e) {
  if (e.animationName === 'cy-latch') lens.classList.remove('cy-lens-lock');
});

function stepLens(time) {
  L.raf = 0;
  if (!motionOn() || lowFx()) return finishLens();
  var dt = L.last ? (time - L.last) / 1000 : 1 / 120;
  L.last = time;
  // While dragging use a quicker tracking spring. On release its velocity
  // carries into the slower, theme-specific detent, including interruptions.
  var p = L.drag ? { k: 8100, c: 174 } : themePhys().lens;
  var target = L.tx;
  if (L.drag && L.contactTo) {
    // Compensate part of a frame of tracking lag. Never predict through
    // a reversal or beyond a stop. L.tx remains the real finger target.
    p = { k: 12800, c: 212 };
    var drift = target - L.x;
    if (L.speed * drift > 0) {
      var bound = Math.min(.12 * L.layout.w, .38 * Math.abs(drift));
      var fresh = Math.exp(-Math.max(0, time - L.lastTime) / 20);
      var lead = clamp(L.speed * .009 * fresh, -bound, bound);
      target = clamp(target + lead, L.layout.padL - 6, L.layout.maxX + 6);
    }
  }
  var slide = advanceSpring(L.x, L.v, target, p.k, p.c, dt);
  var contact = advanceSpring(L.contact, L.contactV, L.contactTo, L.down ? 980 : 545, L.down ? 46 : 29, dt);
  var lift = advanceSpring(L.lift, L.liftV, L.liftTo, 1150, 48, dt);
  L.x = slide.x;
  L.v = slide.v;
  L.lift = lift.x;
  L.liftV = lift.v;
  L.contact = contact.x;
  L.contactV = contact.v;
  if (Math.abs(L.x - L.tx) < .08 && Math.abs(L.v) < 1.8 &&
      Math.abs(L.lift - L.liftTo) < .05 && Math.abs(L.liftV) < 1 &&
      Math.abs(L.contact - L.contactTo) < .001 && Math.abs(L.contactV) < .018) {
    finishLens();
    return;
  }
  paintLens();
  L.raf = requestAnimationFrame(stepLens);
}

function kick() {
  if (!motionOn() || lowFx()) return finishLens();
  if (!L.raf) {
    L.last = 0;
    L.raf = requestAnimationFrame(stepLens);
  }
}

function previewTab(index) {
  if (index === L.index) return;
  L.index = index;
  for (var i = 0; i < TABS.length; i++) {
    tabsEl.children[i].classList.toggle('on', i === index);
    lensIn.children[i].classList.toggle('on', i === index);
  }
  if (L.drag) haptic(6);
}

function nearestSlot(local, g, tracking) {
  var slot = local / g.w;
  // A small dead band protects the detent and haptic feedback from
  // sub-pixel jitter while both symbols are visible at the midpoint.
  if (tracking && L.contactTo && Math.abs(slot - L.index) < .53) return L.index;
  return clamp(Math.round(slot), 0, TABS.length - 1);
}
function syncTab(name, instant) {
  if (instant && L.down && name === S.page) return;
  var g = L.layout || tabGeom();
  L.index = Math.max(0, ORDER.indexOf(name));
  markTabBtn(name);
  L.tx = g.padL + L.index * g.w;
  L.contactTo = L.liftTo = 0;
  if (instant) finishLens();
  else kick();
}

bar.addEventListener('pointerdown', function (e) {
  if (L.down || e.isPrimary === false || e.button !== 0) return;
  e.preventDefault();
  if (tabsEl.contains(document.activeElement)) document.activeElement.blur();
  try { bar.setPointerCapture(e.pointerId); } catch (_) {}
  layoutLens();
  var g = L.layout, finger = e.clientX - g.screenLeft - g.w / 2;
  L.pointer = e.pointerId;
  L.down = true;
  L.drag = false;
  L.start = L.lastX = e.clientX;
  L.startY = e.clientY;
  L.lastTime = performance.now();
  L.speed = 0;
  var anchor = L.x - g.padL - finger;
  L.offset = Math.abs(anchor) <= g.w / 2 ? anchor : 0;
  bar.classList.add('pressing');
  var hit = nearestSlot(finger, g);
  previewTab(hit);
  L.tx = g.padL + hit * g.w;
  if (fxOn('press') && !lowFx() && motionTheme() === 'liquid') {
    L.contactTo = 1;
    L.liftTo = -1.2;
    // Even a tap that starts and ends between two animation frames lifts
    // the lens. Re-grabbing a moving lens keeps its existing momentum.
    L.contactV += 26 * clamp(1 - L.contact, 0, 1);
  }
  kick();
});

function followLens(e) {
  if (!L.down || e.pointerId !== L.pointer) return;
  var dx = e.clientX - L.start;
  if (!L.drag && Math.abs(dx) < 4) return;
  var now = performance.now(), elapsed = Math.max(4, now - L.lastTime);
  var sample = clamp((e.clientX - L.lastX) * 1000 / elapsed, -2800, 2800);
  L.speed += (sample - L.speed) * (1 - Math.exp(-elapsed / 20));
  L.lastX = e.clientX;
  L.lastTime = now;
  if (!L.drag) {
    L.drag = true;
    bar.classList.add('drag');
  }
  if (L.contactTo) L.liftTo = -1.2 + 3.6 * Math.tanh((e.clientY - L.startY) / 18);
  seekLens(L.layout);
  kick();
}

function seekLens(g) {
  var retained = L.offset * Math.exp(-Math.abs(L.lastX - L.start) / g.w);
  var local = L.lastX - g.screenLeft - g.w / 2 + retained;
  L.tx = clamp(g.padL + local, g.padL, g.maxX);
  if (L.contactTo) L.tx += 6 * Math.tanh((local + g.padL - L.tx) / 19);
  previewTab(nearestSlot(local, g, true));
}

function releaseLens(e) {
  if (!L.down || (e.pointerId != null && e.pointerId !== L.pointer)) return;
  var cancelled = e.type !== 'pointerup';
  if (!cancelled && e.clientX !== L.lastX) followLens(e);
  var g = L.layout, index = L.index, dragged = L.drag;
  if (dragged && !cancelled) {
    var speed = L.speed * Math.exp(-(performance.now() - L.lastTime) / 52);
    var lead = clamp(speed * .022, -.22 * g.w, .22 * g.w);
    index = nearestSlot(L.tx - g.padL + lead, g, true);
    L.v = clamp(L.v * .65 + speed * .35, -1500, 1500);
  }
  L.down = L.drag = false;
  L.pointer = null;
  bar.classList.remove('drag', 'pressing');
  if (cancelled || (dragged && TABS[index][0] === S.page)) syncTab(S.page);
  else go(TABS[index][0]);
}

window.addEventListener('pointermove', followLens, { passive: true });
window.addEventListener('pointerup', releaseLens);
window.addEventListener('pointercancel', releaseLens);
window.addEventListener('blur', releaseLens);
bar.addEventListener('lostpointercapture', releaseLens);
document.addEventListener('visibilitychange', function (e) {
  if (!document.hidden) return;
  releaseLens(e);
  finishLens();
});

tabsEl.addEventListener('keydown', function (e) {
  var target = evEl(e).closest('[data-tab]');
  if (!target) return;
  var i = ORDER.indexOf(target.dataset.tab), n = ORDER.length;
  if (e.key === 'ArrowRight') i = (i + 1) % n;
  else if (e.key === 'ArrowLeft') i = (i + n - 1) % n;
  else if (e.key === 'Home') i = 0;
  else if (e.key === 'End') i = n - 1;
  else if (e.key !== 'Enter' && e.key !== ' ') return;
  e.preventDefault();
  go(ORDER[i]);
  tabsEl.children[i].focus();
});
tabsEl.addEventListener('click', function (e) {
  // Assistive technology can dispatch a click without any pointer events.
  if (e.detail !== 0) return;
  var target = evEl(e).closest('[data-tab]');
  if (target) go(target.dataset.tab);
});
if (typeof ResizeObserver === 'function') {
  var tabObserver = new ResizeObserver(layoutLens);
  tabObserver.observe(tabsEl);
  tabObserver.observe(bar);
}

function cancelActionAlign(el) {
  if (!el) return;
  clearTimeout(el._alignFold);
  if (el._cancelAlign) el._cancelAlign();
}

/* 设备卡只为第一组操作让位，不按整个详情的高度滚动。
   标题始终留在视野内，视窗过短时优先保留设备名称。 */
function ensureAboveTabbar(el) {
  if (!el || !bar) return;
  if (el.classList && el.classList.contains('dev')) {
    var hdr = $('.dev-h', el);
    if (!hdr) return;
    var hr = hdr.getBoundingClientRect(), tabs = $('[data-seg="dev-tab"]', el);
    var edge = bar.getBoundingClientRect().top;
    var room = hr.top - $('.header').getBoundingClientRect().bottom - 10;
    var show = tabs ? Math.max(102, tabs.getBoundingClientRect().bottom - hr.bottom + 42) : 28;
    var distance = Math.min(188, room, hr.bottom + show - edge);
    if (focusLayout() && !wide()) {
      // The whole bandwidth editor is the first action in this layout.
      // Reveal it in the same scroll as the expansion, without waiting for
      // the transition to finish and moving a control out from under a tap.
      var apply = $('[data-act="apply-limit"]', el);
      if (apply && apply.offsetWidth) {
        var bottom = apply.getBoundingClientRect().bottom;
        distance = Math.min(room, Math.max(distance, bottom + 20 - edge));
      }
    }
    var pg0 = $('#p-' + S.page);
    if (pg0 && distance > 1) pg0.scrollBy({ top: distance, behavior: motionOn() ? 'smooth' : 'auto' });
    return;
  }
  var pg = $('#p-' + S.page);
  var immediate = el.closest('[data-foldkey="scard-alert"]');
  var action = el.id === 'gops' && motionTheme() === 'liquid' && $('[aria-controls=gops]');
  var start = pg && pg.scrollTop;
  function align() {
    if (!pg || !pg.contains(el) || pg.id !== 'p-' + S.page) return;
    if (!el.open && !el.classList.contains('open')) return; // 原生 details 或 HNC 折叠卡
    if (action && Math.abs(pg.scrollTop - start) > 2) return; // user already scrolled
    var er = el.getBoundingClientRect(), br = bar.getBoundingClientRect();
    var overlap = er.bottom - (br.top - 16);
    var header = $('.header');
    var top = header ? Math.max(76, header.getBoundingClientRect().bottom + 8) : 76;
    var maxUp = Math.min(320, Math.max(0, er.top - top));
    // 让展开按钮留在顶栏下方，尤其是可用高度不足以放下整张操作面板的横屏。
    if (action) maxUp = Math.max(0, Math.min(maxUp, action.getBoundingClientRect().top - top));
    if (overlap <= 0 || maxUp <= 0) return;
    var smooth = !immediate && motionOn();
    if (action && smooth) {
      // Stop only the scroll we started. Clear ownership on scrollend,
      // including a bounded fallback for WebViews without that event.
      var timeout = setTimeout(done, 1000);
      function done() {
        clearTimeout(timeout);
        pg.removeEventListener('scrollend', done);
        el._cancelAlign = null;
      }
      el._cancelAlign = function () {
        done();
        pg.scrollTo({ top: pg.scrollTop, behavior: 'auto' });
      };
      pg.addEventListener('scrollend', done);
    }
    pg.scrollBy({ top: Math.min(overlap, maxUp), behavior: smooth ? 'smooth' : 'auto' });
  }
  // 告警表单同步展开。避免聚焦输入框后再触发一次滚动。
  clearTimeout(el._alignFold);
  if (immediate) align();
  else el._alignFold = setTimeout(align, !motionOn() ? 30 : (typeof themePhys === 'function' ? themePhys().foldMs / motionParams.speed : 220));
}

/* ═══ 顶栏热点手机本机 5G-A / Wi-Fi 7 MLO 全频段实时胶囊与双轨样条波形·四维干扰诊断弹层 ═══ */
var _sigClientHist = [];
var _sigHistKey = '';
var _sigPollT = 0;
var _sigPollBusy = null;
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

function signalPowerGrade(dbm, isWifi) {
  if (!_sigValidDbm(dbm)) return 'unknown';
  var tone = rsrpTone(dbm, isWifi);
  return tone === 'is-ok' ? 'good' : tone === 'is-bad' ? 'poor' : 'fair';
}

function _sigRsrpLabel(val, isWifi, rawLbl) {
  if (!_sigValidDbm(val)) return rawLbl || '待采样';
  var v = Number(val);
  if (isWifi) {
    return v >= -58 ? '极强' : v >= -68 ? '良好' : v >= -77 ? '一般' : v >= -85 ? '偏弱' : '极弱';
  }
  return rawLbl || (v >= -85 ? '极强' : v >= -95 ? '良好' : v >= -105 ? '一般' : v >= -115 ? '偏弱' : '极弱');
}

// 与 Go 的 validSINR / validRSRQ 和 JSON 省略规则保持一致，拒绝异常哨兵数值。
function _sigHasSinr(s, isWifi) {
  if (!s || s.has_sinr === false || !Number.isFinite(s.sinr_db) || s.sinr_db < -25 || s.sinr_db > 50) return false;
  return s.has_sinr === true || !isWifi || s.sinr_db !== 0 || _sigValidDbm(s.wifi_noise_dbm);
}

function _sigHasRsrq(s, isWifi) {
  if (!s || isWifi || s.has_rsrq === false) return false;
  if (s.has_rsrq === true && s.rsrq_db === undefined) return true;
  return Number.isFinite(s.rsrq_db) && s.rsrq_db >= -30 && s.rsrq_db <= 0;
}

// PCI 0 是合法值，Go 的 omitempty 可能只留下 has_pci。兼容旧版的正整数读数。
function _sigPci(value, present, lte) {
  if (present === false) return null;
  if (present === true && value === undefined) return 0;
  if (!Number.isInteger(value) || value < 0 || value > (lte ? 503 : 1007)) return null;
  return value > 0 || present === true ? value : null;
}

function _sigNormPoint(pt, isWifiFallback, rttFallback) {
  if (!pt || typeof pt !== 'object') return null;
  var ts = Math.round(num(pt.ts, 0));
  if (!(ts > 0)) return null;
  var rsrp = _sigValidDbm(pt.rsrp_dbm) ? Math.round(Number(pt.rsrp_dbm)) : 0;
  var wrssi = _sigValidDbm(pt.wifi_rssi_dbm) ? Math.round(Number(pt.wifi_rssi_dbm)) : 0;
  var hasSinr = _sigHasSinr(pt, isWifiFallback);
  var pci = isWifiFallback ? null : _sigPci(pt.pci, pt.has_pci);
  return {
    ts: ts,
    rsrp_dbm: rsrp,
    wifi_rssi_dbm: wrssi,
    sinr_db: hasSinr ? Math.round(num(pt.sinr_db, 0)) : 0,
    has_sinr: !!hasSinr,
    rsrq_db: pt.rsrq_db != null && isFinite(Number(pt.rsrq_db)) ? Math.round(Number(pt.rsrq_db)) : 0,
    pci: pci == null ? 0 : pci,
    has_pci: pci != null,
    band: String(pt.band || ''),
    rtt_ms: num(pt.rtt_ms, num(rttFallback, 0))
  };
}

function ingestSignalSample(sig) {
  if (sig && typeof sig === 'object') _sigSyncContext(sig);
  if (!sig || typeof sig !== 'object' || !sig.available) return _sigClientHist;
  var arRaw = S.autorate || (S.cfg && S.cfg.autorate);
  var ar = (arRaw && arRaw.enabled === true) ? arRaw : {};
  var rttFb = autorateRttReading(ar).current;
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
    var curPt = _sigNormPoint({
      ts: curTs,
      rsrp_dbm: sig.rsrp_dbm,
      wifi_rssi_dbm: sig.wifi_rssi_dbm,
      sinr_db: curHasSinr ? num(sig.sinr_db, 0) : 0,
      has_sinr: curHasSinr,
      rsrq_db: sig.rsrq_db,
      pci: sig.pci,
      has_pci: sig.has_pci,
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

function _sigEffectiveQuality(sig, isWifi, dbm) {
  var q = sig && sig.quality;
  if (typeof q !== 'string' || _SIG_PILL_Q_CLS.indexOf('q-' + q) < 0) q = 'unknown';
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
  var dRat = sig.display_rat || (sig.is_5ga ? '5G-A' : (isWifi ? ((sig.wifi_gen || 'Wi-Fi') + (isMlo && String(sig.wifi_gen || '').indexOf('MLO') < 0 ? ' MLO' : '')) : (sig.rat || '制式未知')));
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

  var labelHtml = '<span class="sig-carrier">' + esc(cShort ? cShort + ' ' : '') + '</span>' + esc(dRat) + '<span class="sig-band">' + esc(bandShort) + '</span>';
  btn.setAttribute('aria-label', '信号详情 · ' + labelMain + dbmTxt);
  var mainEl = btn.querySelector ? btn.querySelector('.sig-pill-txt') : null;
  var unitEl = btn.querySelector ? btn.querySelector('.sig-unit') : null;
  if (mainEl && unitEl && btn._sigIconKey === iconKey) {
    if (mainEl.textContent !== labelMain) mainEl.innerHTML = labelHtml;
    if (unitEl.textContent !== dbmTxt) unitEl.textContent = dbmTxt;
    unitEl.hidden = !dbmTxt;
    return;
  }
  btn._sigIconKey = iconKey;
  btn.innerHTML = cellSvg(barsNorm, sig.mode) + '<span><span class="sig-pill-txt">' + labelHtml + '</span><span class="sig-unit"' + (dbmTxt ? '' : ' hidden') + '>' + esc(dbmTxt) + '</span></span>';
}

// 载波参数按行展示，长频点自动换行，不依赖横向手势或按序号猜测主载波。
function _buildSigCarrierStripHtml(sig, isWifi, combo) {
  var list = isWifi && Array.isArray(sig.mlo_links) && sig.mlo_links.length ? sig.mlo_links : sig.carriers;
  list = Array.isArray(list) ? list.filter(function (v) { return v && typeof v === 'object'; }) : [];
  if (!list.length) {
    // 没有逐载波记录时，组合名只用于顶部的概览，不能拆成多个实测小区。
    var single = Object.assign({}, sig, { is_primary:true, band:sig.band || (combo.indexOf('+') < 0 ? combo : '') });
    // NSA 的汇总 PCI/频点可能来自 NR 辅载波，不能贴到 LTE 频段。
    if (!isWifi && /^B\d/i.test(single.band) && /5G|NR|NSA/i.test(sig.rat || sig.display_rat || '')) {
      single.pci = sig.lte_pci;
      single.has_pci = sig.has_lte_pci;
      single.arfcn = null;
    }
    list = [single];
  }
  var roles = list.some(function (v) { return typeof v.is_primary === 'boolean'; });
  var rows = list.map(function (c, idx) {
    var primary = roles ? c.is_primary === true : list.length === 1;
    var role = isWifi ? (primary ? '主链路' : '辅链路') : (primary ? '主载波' : '辅载波');
    if (!primary && c.is_primary !== false) role = (isWifi ? '链路 ' : '载波 ') + (idx + 1);
    var band = c.band || c.net_type || (isWifi && primary && sig.band) || '';
    var width = num(c.bw_mhz || c.bandwidth_mhz, 0);
    var meta = [];
    if (width > 0) meta.push(Math.round(width) + ' MHz');
    if (isWifi) {
      var ch = num(c.channel || c.wifi_channel || c.arfcn || (primary && sig.channel), 0);
      if (ch > 0) meta.push('CH' + Math.round(ch));
      else if (num(c.freq_mhz) > 0) meta.push(Math.round(c.freq_mhz) + ' MHz');
      var link = num(c.link_mbps || c.tx_mbps || c.rx_mbps, 0);
      if (link > 0) meta.push(Math.round(link) + ' Mbps');
    } else {
      // 每条载波只展示自身读数。主载波不一定是顶层信号所属的小区。
      var pci = _sigPci(c.pci, c.has_pci, /LTE/i.test(c.net_type) || /^B\d/i.test(band));
      if (pci != null) meta.push('PCI ' + pci);
      var freq = num(c.arfcn, 0);
      if (freq > 0) meta.push('ARFCN ' + Math.round(freq));
    }
    var power = isWifi ? (c.rssi_dbm || c.wifi_rssi_dbm) : c.rsrp_dbm;
    var powerHtml = list.length > 1 && _sigValidDbm(power) ?
      '<span class="sg-power" data-grade="' + signalPowerGrade(power, isWifi) + '">' + Math.round(power) + ' dBm</span>' : '';
    if (!meta.length && list.length === 1) return '';
    return '<div class="sg-link" data-role="' + (primary ? 'primary' : c.is_primary === false ? 'secondary' : 'unknown') + '"><div><small>' + role + '</small><b>' + esc(band || '—') + '</b></div>' +
      '<div class="sg-values">' + meta.map(function (value) { return '<span>' + esc(value) + '</span>'; }).join('') + powerHtml + '</div></div>';
  }).join('');
  return rows ? '<div class="sg-links">' + rows + '</div>' : '';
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
    var currentPci = isWifi ? null : _sigPci(sig.pci, sig.has_pci);
    validPts.push({
      ts: Math.round(num(sig.updated_at, 0)),
      dbm: Math.round(Number(curDbm)),
      sinr: Math.round(num(curSinr, 0)),
      has_sinr: hasSinrNow,
      pci: currentPci == null ? 0 : currentPci,
      has_pci: currentPci != null,
      band: String(sig.band || sig.band_combo || '')
    });
  }

  var minDbm = 0, maxDbm = 0, avgDbm = 0, sumDbm = 0, detHandover = 0;
  if (validPts.length) {
    // 波形保留 10 分钟，变化按后端最后一次采样时间滚动统计 5 分钟。
    // 以变化后的样本时间为准。手机和浏览器的时钟可能不同。
    var asOf = num(sig.updated_at, 0) > 0 ? num(sig.updated_at) : validPts[validPts.length - 1].ts;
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
        if (withinGap && cur.ts >= asOf - 300 && cur.ts <= asOf && (pciChg || bandChg)) detHandover++;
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

  if (validPts.length < 2) {
    return {
      handoverCount: handoverCnt, jitterDb: dispJitter,
      html: '<div class="sg-wait">' + (validPts.length ? '再有一次采样即可查看趋势' : '等待有效信号采样') + '</div>'
    };
  }

  var curSvgEl = typeof document !== 'undefined' ? $('#sheet-body .sg-chart') : null;
  var sbEl = typeof document !== 'undefined' ? $('#sheet-body') : null;
  var rawW = (curSvgEl && curSvgEl.clientWidth >= 200)
    ? curSvgEl.clientWidth
    : ((sbEl && sbEl.clientWidth >= 230) ? (sbEl.clientWidth - 28) : (((typeof window !== 'undefined' && window.innerWidth) || 390) - 58));
  var W = clamp(Math.round(rawW), 260, 460);
  var H = clamp(Math.round(W * 0.23), 64, 90);
  var padL = 10, padR = 10, plotW = W - padL - padR, topY = 12, botY = H - 12, plotH = botY - topY;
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

  var rsrpCoords = validPts.map(function (pt, idx) {
    return [xIdx(idx, validPts.length), yDbm(pt.dbm)];
  });
  var firstC = rsrpCoords[0], lastC = rsrpCoords[rsrpCoords.length - 1];
  var rsrpSplineD = _sigMonotoneCubicD(rsrpCoords);
  var areaD = rsrpSplineD + ' L ' + lastC[0] + ',' + botY + ' L ' + firstC[0] + ',' + botY + ' Z';
  var rsrpSvg =
    '<path d="' + areaD + '" fill="url(#sigRsrpGrad)"/>' +
    '<path fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" d="' + rsrpSplineD + '"/>' +
    '<circle cx="' + lastC[0] + '" cy="' + lastC[1] + '" r="3.4" fill="currentColor" stroke="#ffffff" stroke-width="1.5"/>';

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
    // 缺测区间断线，不把中间缺失的信噪比拼成连续记录。
    var sCoords = [];
    sinrPts.forEach(function (pt, idx) {
      if (idx && pt.idx !== sinrPts[idx - 1].idx + 1) sCoords = [];
      sCoords.push([xIdx(pt.idx, validPts.length), ySinr(pt.val)]);
      if (sCoords.length >= 2 && (!sinrPts[idx + 1] || sinrPts[idx + 1].idx !== pt.idx + 1)) {
        sinrSvg += '<path fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" d="' + _sigMonotoneCubicD(sCoords) + '"/>';
      }
    });
  }
  var powerLabel = isWifi ? 'RSSI' : 'RSRP', noiseLabel = isWifi ? 'SNR' : 'SINR';
  return {
    handoverCount: handoverCnt,
    jitterDb: dispJitter, peak: dispMax, average: dispAvg,
    html: '<div class="sg-trend">' +
      '<svg class="sg-chart" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="近期' +
        powerLabel + (sinrSvg ? ' 与 ' + noiseLabel : '') + ' 变化趋势">' +
        '<defs><linearGradient id="sigRsrpGrad" x1="0" y1="0" x2="0" y2="1">' +
          '<stop offset="0%" stop-color="currentColor" stop-opacity=".17"/>' +
          '<stop offset="100%" stop-color="currentColor" stop-opacity="0"/>' +
        '</linearGradient></defs>' + rsrpSvg +
        (sinrSvg ? '<g class="sg-noise">' + sinrSvg + '</g>' : '') +
      '</svg>' +
      '<div class="sg-legend"><span><i></i>' + powerLabel + '</span>' +
        (sinrSvg ? '<span><i class="sg-noise"></i>' + noiseLabel + '</span>' : '') +
        '<span>波动 ' + dispJitter + ' dB</span></div></div>'
  };
}

// 只展示有依据的分项。不可用数据与零值分开，估算不再画成精确度量进度条。
function _buildSigIntfCardHtml(sig) {
  if (!Array.isArray(sig.interference_sources) || !sig.interference_sources.length) return '';
  var rows = sig.interference_sources.map(function (item) {
    if (!item || !item.name) return '';
    var value = '未上报';
    if (item.available !== false) {
      if (item.value != null && item.value !== '') value = item.value;
      else if (Number.isFinite(item.pct)) value = '估算 ' + Math.round(item.pct) + '%';
    }
    return '<div class="sg-row"><span>' + esc(item.name) + '</span><span>' + esc(String(value)) + '</span></div>';
  }).join('');
  if (!rows) return '';
  var total = sig.interference_available !== false && sig.interference_sources.some(function (item) {
    return item && item.available === true;
  }) && Number.isFinite(sig.interference_pct) && sig.interference_pct >= 0 ? ' · ' + Math.round(sig.interference_pct) + '%' : '';
  return '<h4>干扰估算' + total + '</h4>' + rows;
}

var radioEntry = '<button type="button" id="sig-radio" class="press" aria-label="蜂窝网络，评估与偏好">蜂窝网络<span aria-hidden="true">›</span></button>';
function signalSheetHtml() {
  var sig = S.signal;
  var actions = '<div class="sg-actions"><button class="btn sec press" id="sig-refresh-btn">刷新信号</button>' +
    '<button class="btn pri press" data-close>完成</button></div>';
  if (!sig || !sig.available) {
    var reason = sig && (sig.reason_cn || sig.reason || sig.error || sig.diagnosis_cn || SIG_REASON_ZH[sig.reason_code]);
    return '<section class="sg-panel"><div class="sg-head"><h3>信号暂不可用</h3>' + radioEntry + '</div>' +
      '<div class="sg-wait">' + esc(reason || '等待手机上报信号') +
        (sig && sig.reason_code && sig.reason_code !== reason ? '<br><small>' + esc(sig.reason_code) + '</small>' : '') +
      '</div>' + actions + '</section>';
  }
  var isWifi = sig.mode === 'wifi_sta';
  var isMlo = _sigIsWifiMlo(sig, isWifi);
  var carrier = isWifi ? (sig.ssid || 'Wi-Fi 中继') : (sig.carrier || '移动网络');
  var type = sig.display_rat || (isWifi ? sig.wifi_gen || 'Wi-Fi' : (sig.is_5ga ? '5G-A' : sig.rat || ''));
  if (isMlo && type.indexOf('MLO') < 0) type += ' MLO';
  var combo = String(sig.band_combo || sig.band || '');
  var bandwidth = num(sig.total_bw_mhz || (combo.indexOf('+') < 0 && (sig.bw_mhz || sig.bandwidth_mhz)), 0);
  var info = [isWifi ? '' : (sig.slot === 1 || sig.slot === 2 ? '卡 ' + sig.slot : '上网卡未确认'),
    combo, bandwidth > 0 ? Math.round(bandwidth) + ' MHz' : ''].filter(Boolean).join(' · ');
  var dbm = isWifi ? sig.wifi_rssi_dbm : sig.rsrp_dbm;
  var sinr = _sigHasSinr(sig, isWifi) ? Math.round(sig.sinr_db) : null;
  // 与 PCI 一样，RSRQ 为零时数值可能被后端省略，仍保留可用标记。
  var rsrq = _sigHasRsrq(sig, isWifi) ? Math.round(num(sig.rsrq_db, 0)) : null;
  var wave = _buildSigWaveCardHtml(sig, isWifi, dbm, sinr);
  var ar = S.autorate || (S.cfg && S.cfg.autorate);
  var reading = autorateRttReading(ar && ar.enabled ? ar : {});
  var quality = _sigEffectiveQuality(sig, isWifi, dbm);
  // 分项按 signal_rf_tables.go 中的 build4DSignalLabels 分级，独立于顶栏综合质量。
  var powerGrade = signalPowerGrade(dbm, isWifi);
  var noiseGrade = sinr >= (isWifi ? 20 : 13) ? 'good' : sinr >= (isWifi ? 12 : 3) ? 'fair' : 'poor';
  var noiseLabel = noiseGrade === 'good' ? (sinr >= (isWifi ? 30 : 20) ? '极纯净' : '纯净') :
    noiseGrade === 'fair' ? '轻度干扰' : '干扰明显';
  var rsrqGrade = rsrq >= -14 ? 'good' : rsrq >= -17 ? 'fair' : 'poor';
  var rsrqLabel = rsrq >= -10 ? '优良' : rsrqGrade === 'good' ? '正常' : rsrqGrade === 'fair' ? '偏低' : '较差';
  var warning = '';
  if (quality === 'weak' || quality === 'critical' || sig.diagnosis === 'rf_weak') {
    warning = isWifi ? '信号偏弱，试着靠近上游路由器。' : '信号偏弱，试着移到窗边后复测。';
  } else if (sinr != null && noiseGrade !== 'good') {
    warning = '信噪比偏低，建议换个位置比较延迟和丢包。';
  } else if (reading.delta > 25) {
    warning = '链路延迟升高约 ' + Math.round(reading.delta) + ' ms，建议对比空闲和带载时的延迟。';
  } else if (rsrq != null && rsrq <= -17) {
    warning = '接收质量偏低，建议结合延迟和丢包判断。';
  } else if (['rf_interference', 'congestion', 'lan_bottleneck'].indexOf(sig.diagnosis) >= 0) {
    warning = sig.diagnosis_cn || '请检查上游及热点链路。';
  }

  function metric(title, value, unit, grade, label) {
    if (value == null) { grade = 'unknown'; label = '未上报'; }
    return '<div data-grade="' + grade + '"><span>' + title + '</span><b>' +
      (value == null ? '—' : Math.round(value) + ' <small>' + unit + '</small>') +
      '</b><em class="sg-grade">' + label + '</em></div>';
  }
  function row(label, value) {
    return value ? '<div class="sg-row"><span>' + label + '</span><span>' + esc(String(value)) + '</span></div>' : '';
  }
  var lte = [];
  if (!isWifi && /\bNSA\b/i.test(sig.rat || sig.display_rat || '')) {
    var anchorPci = _sigPci(sig.lte_pci, sig.has_lte_pci, true);
    if (anchorPci != null) lte.push('PCI ' + anchorPci);
    if (_sigValidDbm(sig.lte_rsrp_dbm)) lte.push('RSRP ' + Math.round(sig.lte_rsrp_dbm) + ' dBm');
    if (Number.isFinite(sig.lte_rsrq_db) && sig.lte_rsrq_db < 0) lte.push('RSRQ ' + Math.round(sig.lte_rsrq_db) + ' dB');
    if ((sig.lte_sinr_db !== 0 || sig.has_lte_sinr) && _sigHasSinr({sinr_db:sig.lte_sinr_db,has_sinr:sig.has_lte_sinr}, false)) {
      lte.push('SINR ' + Math.round(sig.lte_sinr_db) + ' dB');
    }
  }
  var factor = num(sig.rf_ceiling_factor, 0) > 0 ? 100 * sig.rf_ceiling_factor : num(sig.speed_potential_pct, 0);
  var extra = row('协议与接口', [isWifi ? sig.wifi_gen : sig.rat, sig.upstream_iface].filter(Boolean).join(' · ')) +
    row('运营商 PLMN', !isWifi && sig.mcc_mnc) + row('共建共享', !isWifi && sig.sharing_mode) +
    row('接入点摘要', isWifi && sig.bssid_tag) +
    row('中心频率', sig.freq_mhz > 0 && (isWifi ? '' : '约 ') + sig.freq_mhz + ' MHz') +
    row('底噪', isWifi && _sigValidDbm(sig.wifi_noise_dbm) && sig.wifi_noise_dbm + ' dBm') +
    row('接收功率 RSSI', !isWifi && _sigValidDbm(sig.rssi_dbm) && sig.rssi_dbm + ' dBm') +
    row('4G 锚点', lte.join(' · ')) +
    row('信号峰值 / 均值', wave.peak && wave.peak + ' / ' + wave.average + ' dBm') +
    row('近 5 分钟' + (isWifi ? '频段变化' : 'PCI 或主频段变化') + '次数', wave.handoverCount + ' 次') +
    row('射频上限系数（调速参考）', factor > 0 && Math.round(factor) + '%') +
    row('链路延迟' + (reading.current ? '' : '（上次）'), reading.current ? reading.current.toFixed(1) + ' ms' +
      (reading.delta == null ? '' : ' (Δ ' + reading.delta.toFixed(1) + ' ms)') : reading.last && reading.last.toFixed(1) + ' ms') +
    _buildSigIntfCardHtml(sig) +
    '<small>每 2.5 秒请求刷新，系统采样可能更慢。</small>';
  var hasPower = _sigValidDbm(dbm);
  return '<section class="sg-panel">' +
    '<div class="sg-head"><div><h3>' + esc(carrier) + (type && type !== carrier ? ' <span>' + esc(type) + '</span>' : '') + '</h3>' +
      (info ? '<small>' + esc(info) + '</small>' : '') + '</div>' + radioEntry + '</div>' +
    '<div class="sg-readings">' +
      metric(isWifi ? '信号 RSSI' : '信号 RSRP', hasPower ? dbm : null, 'dBm', powerGrade, _sigRsrpLabel(dbm, isWifi)) +
      metric(isWifi ? '信噪比 SNR' : '信噪比 SINR', sinr, 'dB', noiseGrade, noiseLabel) +
      (isWifi ? metric('协商速率', Number.isFinite(sig.wifi_link_mbps) && sig.wifi_link_mbps > 0 ? sig.wifi_link_mbps : null, 'Mbps', 'unknown', '非实测速率') :
        metric('质量 RSRQ', rsrq, 'dB', rsrqGrade, rsrqLabel)) +
    '</div>' +
    (warning ? '<p class="sg-warning">' + esc(warning) + '</p>' : '') +
    wave.html + _buildSigCarrierStripHtml(sig, isWifi, combo) +
    '<details id="sig-tech-fold"' + (_sigTechFoldOpen ? ' open' : '') + '><summary>更多参数与干扰估算</summary>' + extra + '</details>' +
    actions + '</section>';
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
  if (_sigPollBusy && _sigPollBusy.button) pend(_sigPollBusy.button, false);
  _sigPollBusy = null;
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
function tickSignalSheetPoll(button) {
  if (!isSignalSheetOpen()) { stopSignalSheetPoll(); return; }
  if (!backgroundReadsAllowed()) {
    if (button) toast('等待服务重新连接后采样', 'warn');
    return;
  }
  // 手动刷新可取代在途的自动采样。旧请求即使最后才返回，也不能解锁新一轮读取。
  if (_sigPollBusy && (!button || _sigPollBusy.button)) return;
  var read = _sigPollBusy = { button: button };
  if (button) pend(button, true);
  function current() {
    return _sigPollBusy === read && isSignalSheetOpen() && backgroundReadsAllowed() && (!button || button.isConnected);
  }
  return api.get('/api/signal', { refresh: 1 }, { timeout: button ? 5000 : 4500 }).then(function (r) {
    if (!current()) return;
    if (!r || typeof r.available !== 'boolean') {
      if (button) toast('未收到有效的信号回执', 'warn');
      return;
    }
    var latest = num(S.signal && S.signal.updated_at), time = num(r.updated_at);
    _renderSignalSheetInPlace(time >= latest ? r : null, !!button);
    if (button) {
      if (time >= latest && !r.available) toast('暂未读取到有效信号', 'warn');
      else toast(time > latest ? '已收到新信号采样' : '已请求刷新，等待新采样');
    }
  }).catch(function (e) {
    if (button && current()) toast(errText(e), 'err');
  }).then(function () {
    if (_sigPollBusy !== read) return;
    if (button) pend(button, false);
    _sigPollBusy = null;
  });
}
function startSignalSheetPoll() {
  stopSignalSheetPoll();
  if (!backgroundReadsAllowed() || !isSignalSheetOpen()) return;
  _sigPollT = setInterval(tickSignalSheetPoll, 2500);
  tickSignalSheetPoll();
}
// HTTP 延迟加载，管理器直接使用本地脚本。离开加载页后不能弹回旧面板。
function openRadioPanel() {
  if (hncControlBlocked()) return;
  if (window.HNCRadio) return window.HNCRadio();
  var stub = document.querySelector('script[data-hnc-src^="js/radio.js?"]');
  if (!stub) return toast('缺少蜂窝面板，请刷新页面', 'err');
  var js = document.createElement('script'), timer, closed = false;
  function cancel() {
    closed = true;
    clearTimeout(timer);
    js.onload = js.onerror = null;
    js.remove();
  }
  sheet('<h3>蜂窝网络</h3><div class="note">正在加载…</div><div class="btns"><button class="btn sec" data-close>取消</button></div>',
    { kind: 'radio-loading', onClose: cancel });
  function done() {
    if (closed || hncControlBlocked()) return;
    if (window.HNCRadio) return window.HNCRadio();
    signalSheet();
    toast('蜂窝面板加载失败，请重试', 'err');
  }
  js.onload = js.onerror = done;
  timer = setTimeout(done, 12000);
  js.src = stub.getAttribute('data-hnc-src') + '&retry=' + Date.now();
  document.head.appendChild(js);
}
function bindSignalSheetBtn() {
  var radio = $('#sig-radio');
  if (radio) radio.onclick = openRadioPanel;
  var nf = $('#sig-tech-fold');
  if (nf && !nf.__sigBound) {
    nf.__sigBound = true;
    nf.addEventListener('toggle', function () {
      _sigTechFoldOpen = !!nf.open;
      nf.classList.toggle('open', _sigTechFoldOpen);
    });
  }
  var rb = $('#sig-refresh-btn');
  if (rb) rb.onclick = function () { tickSignalSheetPoll(rb); };
}
function signalSheet() {
  if (S.signal && S.signal.available) ingestSignalSample(S.signal);
  sheet(signalSheetHtml(), { kind: 'signal', tall: true, onClose: stopSignalSheetPoll });
  _ensureSigSheetPressGuards();
  bindSignalSheetBtn();
  startSignalSheetPoll();
}

/* ═════════════════════ 8×4 视口壁纸实景采样矩阵 & 三版本液态玻璃瞬切引擎 ═════════════════════ */
var _wpRawSceneGrid = null;
var _wpSceneGrid = null;
var _wpRowLum = null;
var _wpSceneCv = null, _wpLabelSample = null, _wpAmbient = null;
var _wpSceneRaf = 0;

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

// Use the decoded, centre-cropped wallpaper. Only the 32 cached samples
// are needed when appearance or dimming changes. Nothing runs per scroll.
// The endpoints are bounded, opaque colour tints, never a copied backdrop.
function updateLiquidEnvironment(grid, dim) {
  var style = document.documentElement.style;
  var wallpaper = document.getElementById('hnc-wallpaper');
  if (!grid) {
    _wpAmbient = null;
    if (wallpaper) wallpaper.style.removeProperty('--lg-night-dim');
    var header = document.querySelector('.header'), title = document.querySelector('.device-heading h2');
    if (header) ['--lg-header-veil','--lg-header-x','--lg-header-reach'].forEach(function (prop) {
      header.style.removeProperty(prop);
    });
    if (title) title.style.removeProperty('--lg-title-veil');
    ['--lg-sky','--lg-ground','--lg-complexity','--lg-monitor-opacity'].forEach(function (prop) {
      style.removeProperty(prop);
    });
    document.documentElement.removeAttribute('data-lg-head');
    document.documentElement.removeAttribute('data-lg-title');
    document.documentElement.removeAttribute('data-lg-monitor');
    S.lgNightDim = null;
    return;
  }
  var sum = 0, square = 0, chroma = 0, top = [0,0,0], bottom = [0,0,0];
  for (var i=0; i<grid.length; i++) {
    var p = grid[i], band = i < 16 ? top : bottom;
    band[0] += p.r; band[1] += p.g; band[2] += p.b;
    var luma = (.2126*p.r + .7152*p.g + .0722*p.b) / 255;
    sum += luma;
    square += luma*luma;
    chroma += (Math.max(p.r,p.g,p.b) - Math.min(p.r,p.g,p.b)) / 255;
  }
  function ambient(band) {
    var values = band.map(function (n) { return n/16; });
    var mid = (values[0]+values[1]+values[2])/3;
    return 'rgb(' + values.map(function (v) {
      return Math.round(clamp(108 + (v-mid)*1.1, 34, 202));
    }).join(' ') + ')';
  }
  var avg = sum / 32;
  var variation = Math.sqrt(Math.max(0,square/32 - avg*avg));
  var contrast = clamp(variation*3.1 + chroma/32*.93, 0, 1);
  // Darken a sunlit wallpaper more than a night scene. At zero dimming
  // both paths show the original photograph, including optical test charts.
  var lift = clamp((avg + .4*variation - .095)*.55,0,.32);
  var night = dim + (S.wpAutoNight ? lift * (1-dim/.75) * Math.min(1,dim/.04) : 0);
  S.lgNightDim = +night.toFixed(4);
  if (wallpaper) wallpaper.style.setProperty('--lg-night-dim', S.lgNightDim);
  style.setProperty('--lg-complexity', contrast.toFixed(3));
  style.setProperty('--lg-sky', ambient(top));
  style.setProperty('--lg-ground', ambient(bottom));
}

function rebuildEffectiveWpScene() {
  if (!_wpRawSceneGrid || _wpRawSceneGrid.length !== 32) {
    _wpSceneGrid = null;
    _wpRowLum = null;
    return;
  }
  var dimRatio = clamp(num(S.wpDim, 12), 0, 75) / 100;
  updateLiquidEnvironment(_wpAmbient ? _wpAmbient.grid : _wpRawSceneGrid, dimRatio);
  var darkNow = isDark();
  var scrimAlpha = darkNow
    ? clamp(0.46 + dimRatio * 0.60, 0.42, 0.88)
    : clamp(dimRatio, 0, 0.78);
  if (S.style === 'liquid' && S.glassMode !== 'frosted') scrimAlpha = darkNow ? S.lgNightDim : dimRatio;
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

// Reuse the wallpaper’s 32 × 64 RGBA grid for the crop under a visible
// title. Recheck the moving label after scrolling settles, with hysteresis
// near mid-grey. No per-frame readback from the viewport.
function syncLiquidLabels(page, vw, vh) {
  var root = document.documentElement;
  if (root.dataset.glass !== 'liquid' || !root.hasAttribute('data-wp-ready')) return;
  var raw = _wpLabelSample && _wpLabelSample.grid === _wpRawSceneGrid ? _wpLabelSample.pixels : null;
  var dark = isDark();
  var transmission = 1 - (dark ? S.lgNightDim : S.wpDim / 100);
  var title = page.id === 'p-devices' && page.querySelector('.device-heading h2');
  var rect = title && title.getBoundingClientRect();
  var bar = document.querySelector('.header');
  var head = bar.getBoundingClientRect();
  var brand = bar.querySelector('.brand');
  var brandBox = brand && brand.getBoundingClientRect();
  var left = brandBox ? brandBox.left : head.left + 12;
  var signal = bar.querySelector('.sig-pill');
  var signalEnd = signal && !signal.hidden ? signal.getBoundingClientRect().right : 0;
  // The full radio band can be much longer in landscape. Let the
  // feather and sampling window end at the last actual glyph.
  var end = Math.max(signalEnd,brandBox ? brandBox.right : left+92);
  bar.style.setProperty('--lg-header-x', Math.round(left-head.left-81)+'px');
  bar.style.setProperty('--lg-header-reach', Math.round(end-left+162)+'px');
  function sample(x1, y1, x2, y2) {
    var values = [];
    var width = raw ? 32 : 4, height = raw ? 64 : 8;
    var x0 = clamp(Math.floor(x1 * width / vw), 0, width-1);
    var y0 = clamp(Math.floor(y1 * height / vh), 0, height-1);
    var endX = clamp(Math.ceil(x2 * width / vw), x0+1, width);
    var endY = clamp(Math.ceil(y2 * height / vh), y0+1, height);
    for (var row=y0; row<endY; row++) {
      for (var col=x0; col<endX; col++) {
        var i = row*width + col;
        if (raw) {
          i *= 4;
          values.push((raw[i]*.2126 + raw[i+1]*.7152 + raw[i+2]*.0722)*transmission/255);
        } else values.push(_wpSceneGrid[i].lum);
      }
    }
    return values.sort(function (a,b) { return a-b; });
  }
  function label(key, name, x1, y1, x2, y2) {
    var values = sample(x1, y1, x2, y2);
    var header = key === 'head', trim = header ? .10 : .16;
    var low = values[Math.floor(values.length*trim)], high = values[Math.floor(values.length*(1-trim))];
    var median = values[values.length >> 1], threshold = dark ? .61 : .5;
    var light = median > threshold;
    if (key === 'title' && page.scrollTop > 0 && Math.abs(median-threshold) < .045 && root.dataset.lgTitle) {
      light = root.dataset.lgTitle === 'light';
    }
    var veil = light ? clamp(((header ? .59 : .56)-low)/Math.max(.01,1-low),0,header ? .42 : .33)
                     : clamp(1-(header ? .38 : .424)/Math.max(.01,high),0,header ? .53 : .4);
    var attr = 'data-lg-' + key, tone = light ? 'light' : 'dark';
    // A returning and a departing page can be visible at once.
    var owner = key === 'route' ? page : root;
    if (owner.getAttribute(attr) !== tone) owner.setAttribute(attr, tone);
    (key === 'head' ? bar : key === 'route' ? page : title).style.setProperty('--lg-' + name + '-veil', 'rgb(' +
      (light ? '255 255 255' : '7 9 14') + ' / ' + veil.toFixed(3) + ')');
  }
  label('head', 'header', left,head.top+15,end,head.bottom-9);
  // The focus layout places its readouts directly on the photo. Pick the
  // ink and a local wash from that specific strip, once in resting page
  // coordinates. Scrolling or changing the live rate must not flip the ink.
  var monitor = page.id === 'p-devices' && page.querySelector('.focus-monitor');
  if (monitor && !_wpPanTimer) {
    var box = monitor.getBoundingClientRect(), pane = page.getBoundingClientRect();
    var startX = box.left - pane.left, startY = box.top + page.scrollTop;
    var values = sample(startX, startY, startX + box.width, startY + box.height);
    var low = values[Math.floor(values.length * .07)], high = values[Math.floor(values.length * .93)];
    var bright = values[values.length >> 1] > (dark ? .71 : .58);
    var alpha = bright ? (.65 - low) / Math.max(.01, 1 - low)
                       : (high - .37) / Math.max(.01, high - .08);
    var veil = clamp(alpha, .20 + .18 * Math.min(1, 2 * (high-low)), .68);
    root.dataset.lgMonitor = bright ? 'light' : 'dark';
    root.style.setProperty('--lg-monitor-opacity', veil.toFixed(3));
  }
  if (page.id !== 'p-devices' && page.dataset.title) {
    // The large route title lives in ::before. Sample its resting line at
    // the left of the layout rail, even if this pane remembers a scroll.
    var pgStyle = getComputedStyle(page), pseudo = getComputedStyle(page, '::before');
    var h = parseFloat(pseudo.fontSize) || 29;
    var start = Math.max(parseFloat(pgStyle.paddingLeft) || 0,
                         (vw - (parseFloat(pseudo.maxWidth) || vw)) / 2);
    var top = page.getBoundingClientRect().top + (parseFloat(pgStyle.paddingTop) || 0);
    label('route', 'route', start + 5, top, start + 5 + h*page.dataset.title.length, top + h*1.25);
  }
  if (rect && rect.width && rect.bottom > head.bottom && rect.top < vh && !_wpPanTimer) {
    // During a tab change the page is translated horizontally. Choose
    // the ink for its destination, not the transient strip at the edge.
    var dx = page.hasAttribute('data-glide') ? page.getBoundingClientRect().left : 0;
    label('title', 'title', rect.left-dx,Math.max(rect.top,head.bottom),rect.right-dx,Math.min(vh,rect.bottom));
  }
}
var _wpPanTimer = 0;
document.addEventListener('scroll', function (event) {
  if (event.target.id !== 'p-devices' || document.documentElement.dataset.glass !== 'liquid' || !_wpLabelSample) return;
  clearTimeout(_wpPanTimer);
  _wpPanTimer = setTimeout(function () {
    _wpPanTimer = 0;
    if (S.page === 'devices') scheduleWpSceneSync();
  }, 105);
}, {capture:true, passive:true});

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

function readWpCrop(drawable) {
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
    return { grid:raw, pixels:data };
  } catch (_) {
    return false;
  }
}

function clearBtZoneAttrs() {
  var zoned = document.querySelectorAll('[data-bt-zone]');
  for (var i = 0; i < zoned.length; i++) {
    zoned[i].removeAttribute('data-bt-zone');
  }
}

function clearWpSceneAll() {
  _wpLabelSample = null;
  updateLiquidEnvironment(null);
  _wpRawSceneGrid = null;
  _wpSceneGrid = null;
  _wpRowLum = null;
  clearBtZoneAttrs();
}

var BT_ZONE_SEL = 'div.sec, #fresh, #apps-sub > .dsec, .set-top-meta, .foot.hnc-build-wm, #p-stats > .wrap > .note, #p-stats > .wrap > #aseg-body > .note';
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
    return;
  }
  var activePage = document.querySelector('.page.on');
  if (!activePage) return;
  var vh = Math.max(1, window.innerHeight || document.documentElement.clientHeight || 844);
  var vw = Math.max(1, window.innerWidth || document.documentElement.clientWidth || 390);
  var darkTheme = isDark();
  syncLiquidLabels(activePage, vw, vh);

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
  $$('[data-lg-variant-pick]').forEach(function (b) {
    var on = b.getAttribute('data-lg-variant-pick') === v;
    b.classList.toggle('on', on);
    b.setAttribute('aria-checked', on ? 'true' : 'false');
  });
  syncLookCaps();
  var vv = $('#lg-variant-v');
  if (vv) vv.textContent = varLbl;
  syncLookCardSub();
  if (typeof rebindHyaliteTargets === 'function') rebindHyaliteTargets(null, false, true);
  scheduleWpSceneSync();
  if (typeof haptic === 'function') haptic(6);
}
window.setLgVariant = setLgVariant;

// The optical layer already watches this attribute. The preview and the
// appearance sheet share the same selection without touching device settings.
function setLgScope(value) {
  var root = document.documentElement;
  var scope = value === 'full' ? 'full' : 'controls';
  if (root.getAttribute('data-lg-scope') === scope) return;
  root.setAttribute('data-lg-scope', scope);
  if (!window.__HNC_MOCK_PREVIEW__) LS.set('hnc6.lg_scope', scope);
  syncLookPicker();
  if (typeof drawSpark === 'function') requestAnimationFrame(drawSpark);
  if (typeof haptic === 'function') haptic(6);
}

/* ═════════════════════ 主题(圆形扩散 / 战术瞬切) ═════════════════════ */
function visibleSettingsCards() {
  return $$('#p-settings .scard[data-foldkey]').filter(function (c) {
    var sec = c.closest('[data-lv-sec]');
    return !c.hidden && (!sec || !sec.hidden);
  });
}
function syncSetFoldLabel() {
  // 搜索会临时展开匹配项，S.open 仅保存离开搜索后的展开状态。
  $$('#p-settings [data-act="fold"][data-key]').forEach(function (trigger) {
    var panel = trigger.closest('[data-foldkey]');
    if (!panel || panel.dataset.foldkey !== trigger.dataset.key) return;
    var open = panel.classList.contains('open');
    if (trigger.getAttribute('aria-expanded') !== String(open)) trigger.setAttribute('aria-expanded', String(open));
    var label = trigger.getAttribute('aria-label');
    if (label === (open ? '展开' : '收起')) trigger.setAttribute('aria-label', open ? '收起' : '展开');
  });
  var btn = $('#p-settings [data-act="set-fold-toggle"]');
  if (!btn) return;
  var anyOpen = visibleSettingsCards().some(function (c) { return c.classList.contains('open'); });
  btn.setAttribute('aria-expanded', String(anyOpen));
  btn.textContent = anyOpen ? '全部收起' : S.setLv === 'all' ? '展开基础' : '全部展开';
}
function setLookAccent(value) {
  var raw = value.trim().replace(/^#/, '').toLowerCase();
  if (raw && !/^[0-9a-f]{6}$/.test(raw)) {
    toast('请输入六位颜色值，如 #2866CD', 'warn');
    syncLookPicker();
    return;
  }
  lookAccent = raw ? '#' + raw : '';
  if (lookAccent) LS.set('hnc6.accent', lookAccent);
  else LS.del('hnc6.accent');
  applyLookAccent();
  syncLookPicker();
}
document.addEventListener('change', function (e) {
  if (e.target.id === 'look-picker-color' || e.target.id === 'look-hex') setLookAccent(e.target.value);
});
document.addEventListener('keydown', function (e) {
  if (e.target.id === 'look-hex' && e.key === 'Enter') { e.preventDefault(); e.target.blur(); }
});
// Share the same interrupted spring as the page filters. Percentage travel
// keeps each selection aligned as its sheet resizes or the keyboard opens.
function syncLookCaps() {
  if (motionTheme() !== 'liquid') return;
  $$('#sheet .look-modes,#sheet .look-tones').forEach(function (rail) {
    if (rail.hidden) return;
    var items = $$('button', rail);
    var index = items.findIndex(function (item) {
      return item.getAttribute('aria-checked') === 'true' || item.getAttribute('aria-pressed') === 'true';
    });
    if (index < 0) return;
    var cap = $('.look-cap', rail);
    if (cap && cap._choice === index) return;
    var before = cap && fxOn('press') && !lowFx() && cap.getBoundingClientRect();
    if (!cap) {
      cap = document.createElement('i');
      cap.className = 'look-cap';
      cap.setAttribute('aria-hidden','true');
      rail.prepend(cap);
    }
    cap._choice = index;
    cap.style.transform = 'translate3d(calc(' + index * 100 + '% + ' + index * 2 + 'px),0,0)';
    if (before && window.HNCLiquid && HNCLiquid.sweep) HNCLiquid.sweep(rail, cap, before);
  });
}
function syncLookPicker() {
  if (typeof syncWallState === 'function') syncWallState();
  var style = S.style === 'liquid' ? S.glassMode : S.style;
  $$('#sheet [data-style-pick],#sheet [data-theme-pick]').forEach(function (el) {
    el.setAttribute('aria-pressed', String(el.dataset.stylePick === style || el.dataset.themePick === S.theme));
  });
  var hex = $('#sheet #look-hex');
  if (!hex) return;
  hex.value = lookAccent.toUpperCase();
  var fallback = getComputedStyle(document.documentElement).getPropertyValue('--theme-accent').trim() || { liquid:'#2157d4', frosted:'#5148c4', cyber:'#016492', alpha2:'#5148c4', 'default':'#2157d4' }[style];
  hex.placeholder = fallback.toUpperCase();
  $('#look-picker-color').value = lookAccent || fallback;
  $$('#sheet [data-accent]').forEach(function (el) {
    el.setAttribute('aria-pressed', String(el.dataset.accent === lookAccent));
  });
  var custom = !!lookAccent && !$('#sheet [data-accent="' + lookAccent + '"]');
  $('#sheet .color-wheel').classList.toggle('picked', custom);
  $('#sheet .look-glass').hidden = S.style !== 'liquid' && S.style !== 'alpha2';
  $('#sheet .look-scope').hidden = style !== 'liquid';
  var layoutGroup = $('#sheet .look-layout');
  if (layoutGroup) layoutGroup.hidden = style !== 'liquid';
  setReading($('#sheet [data-lg-scope-pick="controls"] small'), fusionLayout() ? '概览与控件透光' : '仅控件透光');
  $$('#sheet [data-layout-pick]').forEach(function (el) {
    el.setAttribute('aria-pressed', String(el.dataset.layoutPick === document.documentElement.dataset.layout));
  });
  $$('#sheet [data-lg-scope-pick]').forEach(function (el) {
    el.setAttribute('aria-pressed', String(el.dataset.lgScopePick === document.documentElement.dataset.lgScope));
  });
  $('#sheet .look-formula').hidden = style !== 'liquid';
  $$('#sheet [data-lg-variant-pick]').forEach(function (b) {
    b.setAttribute('aria-checked', String(b.dataset.lgVariantPick === S.lgVariant));
  });
  $$('#sheet [data-look-tint]').forEach(function (el) {
    el.setAttribute('aria-pressed', String(glassTintLabel(+el.dataset.lookTint) === glassTintLabel(S.glassTint)));
  });
  syncLookCaps();
  $('#sheet .look-wp [data-wp-pick]').hidden = !S.wpId || S.wpId === 'none';
  $('#sheet .look-wp [data-act="wp-upload"]').textContent = S.wpId && S.wpId !== 'none' ? '更换图片' : '选择图片';
}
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
    S.style = v === 'cyber' || v === 'alpha2' ? v : 'default';
  }
  LS.set('hnc6.style', S.style);
  var activeKey = S.style === 'liquid' ? (S.glassMode === 'frosted' ? 'frosted' : 'liquid') : S.style;
  revealApply(function () {
    applyTheme();
    if (typeof refreshLiquidLayout === 'function') refreshLiquidLayout();
    syncLookPicker();
    syncLookCardSub();
    scheduleWpSceneSync();
  }, x, y);
  $$('[data-style-pick]').forEach(function (b) { b.classList.toggle('on', b.getAttribute('data-style-pick') === activeKey); });
  if (S.page === 'settings' && typeof renderSettings === 'function') setTimeout(function () { renderSettings(false); }, 70);
}
function syncLookCardSub() {
  var subTxt = typeof appearanceSubLabel === 'function'
    ? appearanceSubLabel()
    : (function () {
        var sk = S.style === 'liquid' ? (S.glassMode === 'frosted' ? 'frosted' : 'liquid') : S.style;
        var vLbl = typeof lgVariantLabel === 'function' ? lgVariantLabel(S.lgVariant) : ({ prism: '棱镜色散', dew: '凝脂水滴', pure: '纯透无框' }[S.lgVariant] || '纯透无框');
        var sn = sk === 'liquid' ? ('液态玻璃 · ' + vLbl) : ({ frosted: '经典毛玻璃', cyber: '赛博机甲', alpha2: '初代玻璃 · Alpha 2', default: '极简精密' }[sk] || '液态玻璃');
        return sn + ' · ' + ({ auto: '跟随系统', light: '浅色', dark: '深色' }[S.theme] || '浅色') + ' · 自定义壁纸与视觉引擎';
      })();
  var subEl = $('#appearance-sub') || $('#p-settings [data-foldkey="scard-look"] > .scard-h .tx small');
  if (subEl) subEl.textContent = subTxt;
}
function setTheme(t, x, y) {
  S.theme = t; LS.set('hnc6.theme', t);
  revealApply(function () {
    applyTheme();
    syncLookPicker();
    syncLookCardSub();
    rebuildEffectiveWpScene();
    scheduleWpSceneSync();
  }, x, y);
  $$('[data-theme-pick]').forEach(function (b) { b.classList.toggle('on', b.getAttribute('data-theme-pick') === t); });
  syncLookCardSub();
  rebuildEffectiveWpScene();
  scheduleWpSceneSync();
}
// Display-mode transitions use the destination theme's motion profile.
function revealApply(fn, x, y) {
  if (document.startViewTransition && motionOn() && !(typeof lowFx === 'function' && lowFx()) && x != null) {
    var r = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
    var vt = document.startViewTransition(fn);
    var isCy = S.style === 'cyber';
    vt.ready.then(function () {
      var tp = themePhys();
      var circle = { clipPath: ['circle(0px at ' + x + 'px ' + y + 'px)', 'circle(' + r + 'px at ' + x + 'px ' + y + 'px)'] };
      var effect = {
        liquid: circle,
        alpha2: circle,
        frosted: { opacity: [.12, 1] },
        cyber: { clipPath: ['inset(0 0 100% 0)', 'inset(0 0 0% 0)'] },
        default: { opacity: [0, 1] }
      }[tp.mode];
      var duration = { liquid: 420, alpha2: 335, frosted: 295, cyber: 210, default: 128 }[tp.mode];
      anim(document.documentElement, effect, { duration: duration, easing: isCy ? tp.q : tp.soft,
        pseudoElement: '::view-transition-new(root)' });
    }).catch(function () {});
    setTimeout(function () { try { vt.skipTransition(); } catch (_) {} }, 1200 / motionParams.speed);
  } else fn();
}
function isDark() { var a = document.documentElement.getAttribute('data-theme'); return a === 'dark' || (a !== 'light' && matchMedia('(prefers-color-scheme: dark)').matches); }
$('#theme-btn').addEventListener('click', function (e) { setTheme(isDark() ? 'light' : 'dark', e.clientX, e.clientY); });
$('#bell').addEventListener('click', openAlerts);
var v6NavBtnEl = $('#v6-nav-btn'); if (v6NavBtnEl) v6NavBtnEl.addEventListener('click', function () { if (typeof closeSheet === 'function' && $('#sheet') && $('#sheet').classList.contains('show')) closeSheet(0); if (typeof closeScalpelDrawer === 'function') closeScalpelDrawer(); if (typeof v6FocusPrivacyPanel === 'function') v6FocusPrivacyPanel(); else window.openV6Subtab('privacy'); });
var sigPillEl = $('#sig-pill'); if (sigPillEl) sigPillEl.addEventListener('click', signalSheet);

/* ═════════════════════ 事件委托 ═════════════════════ */
function foldToggle(el, key) {
  if (!el) return;
  if (key === 'gops') cancelActionAlign(el);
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
  if (el.closest('#p-settings')) syncSetFoldLabel();
  scheduleWpSceneSync();
  setTimeout(scheduleWpSceneSync, 240);
  return on;
}
function ctxDev(a) { var box = a.closest('[data-dev]') || a.closest('[data-side]'); return box ? { box: box, d: devBy(box.getAttribute('data-dev') || box.getAttribute('data-side')) } : { box: null, d: null }; }
function selectedDevs() { return S.devices.filter(function (x) { return S.picked[x.mac]; }); }
function runBatch(act) {
  var sel = selectedDevs(); if (!sel.length) { toast('先勾选设备', 'warn'); return; }
  if (act === 'b-tpl') { tplSheet(sel); return; }
  var label = { 'b-clear': '清除限速', 'b-cdelay': '清除弱网', 'b-block': '封锁', 'b-unblock': '解除封锁' }[act];
  var gw = act === 'b-block' ? sel.filter(looksLikeGateway) : [];
  confirmSheet('批量' + label, '将对 ' + sel.length + ' 台设备执行「' + label + '」' + (gw.length ? '<br><b style="color:var(--red)">其中 ' + gw.map(function (d) { return esc(d.name); }).join('、') + ' 看起来像网关，封锁可能让热点断网</b>' : ''), label, { safe: act === 'b-unblock' }).then(function (ok) {
    if (!ok) return;
    var counts = { complete: 0, pending: 0, partial: 0, unknown: 0, skipped: 0, failed: 0 };
    var notes = [], blocks = [];
    var remember = function (note) { if (note && notes.indexOf(note) < 0) notes.push(note); };
    var chain = Promise.resolve();
    sel.forEach(function (target) {
      chain = chain.then(function () {
        var d = devBy(target.mac);
        if (!d || !!d.sim !== !!target.sim || S.busy[d.mac] || (act === 'b-unblock' && !d.blocked)) {
          counts.skipped++; return;
        }
        setBusy(d.mac, true);
        return Promise.resolve().then(function () {
          if (act === 'b-clear') return doLimit(d, 0, 0);
          if (act === 'b-cdelay') return doDelay(d, 0, 0, 0);
          return submitDeviceBlock(d, act === 'b-block');
        }).then(function (res) {
          if (act === 'b-block' || act === 'b-unblock') { blocks.push(res); return; }
          remember(res.appNote);
          remember(res.sqmNote);
          counts[res.complete ? 'complete' : res.mode]++;
        }, function (e) {
          remember(e.limitNote);
          counts[e.body && e.body.status === 'partial' ? 'partial' : 'failed']++;
        }).then(function () { setBusy(d.mac, false); });
      });
    });
    function summary(snapshot) {
      blocks.forEach(function (item) {
        var f = deviceBlockFeedback(item, snapshot);
        counts[f.mode]++;
        if (!f.saved) remember(f.text);
      });
      var msg = label + ' ' + counts.complete + '/' + sel.length + ' 台完成';
      var text = { pending: '待同步', partial: '部分完成', unknown: '未核验', skipped: '未改动', failed: '失败' };
      Object.keys(text).forEach(function (k) { if (counts[k]) msg += ' · ' + counts[k] + ' 台' + text[k]; });
      if (notes.length) msg += ' · ' + notes.join(' · ');
      return { text: msg, tone: counts.complete === sel.length ? 'ok' : 'warn' };
    }
    return chain.then(function () {
      if (blocks.length) return globalRefresh(null, null, summary);
      var result = summary();
      return globalRefresh(result.text, result.tone);
    });
  }).catch(function (e) { toast(errText(e), 'err'); });
}
document.addEventListener('click', function (e) {
  var t = evEl(e), q;
  if (!t || !t.closest) return;
  if (!vectorReady && !window.HNCVectorV6 && (q = t.closest('[data-v6-act="open-scalpel"][data-mac]'))) {
    requestScalpel(q);
    return;
  }
  if (!t.closest('.dd')) closeDD();
  if (t.closest('[data-focus-command],.focus-action-list') && handleFocusCommand(t)) return;
  if ((q = t.closest('.seg button'))) {
    var sg = q.parentNode, k = sg.getAttribute('data-seg'), v = q.getAttribute('data-v');
    if (q.classList.contains('on') && k !== 'delay-pre') return;
    if (sg.classList.contains('pending')) return;   // 上一次切换还在提交
    // 设备下行校准按提交后的配置回读选中，失败时不能先点亮新值。
    if (k === 'qos-mode' || k === 'qos-scale') { window.HNCSettingsPanel.setQos(k === 'qos-mode' ? 'mode' : 'scale', v, q); return; }
    if (k === 'aqm-mode') { window.HNCSettingsPanel.setLeafAqm(v, q); return; }
    if (k === 'pu-ns') { puSave(q, null, v); return; }
    var sgd = ctxDev(q).d; if (sgd && S.busy[sgd.mac] && k !== 'delay-pre' && k !== 'q-act') { toast('这台设备还有操作在进行', 'warn'); return; }
    $$('button', sg).forEach(function (b) { b.classList.toggle('on', b === q); });
    sg.classList.remove('jelly'); placeSegs(sg.parentNode);
    if (k === 'apps-sub') { selectAppsView(v); if (typeof paintAppsDot === 'function') paintAppsDot(); var bx = $('#apps-sub'); morph(bx, appsSub()); placeSegs(bx); stagger(bx); if (v === 'rules') { if (typeof paintUnknown === 'function') paintUnknown(); if (S.open.fpl) loadFP(); if (S.open.rpack) loadRulepack(); } }
    else if (k === 'aseg') {
      S.aseg = v; statsRefreshSeq++;
      var ab = $('#aseg-body'); ab.innerHTML = v === 'stats' ? statsBody() : dpiBody(); placeSegs(ab); stagger(ab);
      if (!enterT && S.booted && !document.hidden) afterAseg();
    }
    else if (k === 'range') { S.statsRange = v; if (!enterT && S.booted && !document.hidden) refreshStats(); }
    else if (k === 'hist') { S.dpiDays = +v; paintDpiHist(); paintUnkTraffic(); Promise.all([loadDpiHist(S.dpiDays), loadAppUsage(S.dpiDays)]).then(paintDpiHist); loadDpiUnk(S.dpiDays).then(paintUnkTraffic); }
    else if (k === 'pu-period') { S.puPeriod = v; refreshPU(); }
    else if (k === 'dflt') { S.dpiFilter = v; paintClients(); }
    else if (k === 'fxp') { if (v === 'off') { S.motion = false; LS.set('hnc6.motion', '0'); } else { S.motion = true; LS.set('hnc6.motion', '1'); FX = Object.assign({}, FX_PRESETS[v]); saveFx(); } fxRefresh(); toast('动画效果：' + FXP_T[v]); }
    else if (k === 'guard-mode') {
      busyWhile(q, changeGuardMode(v)).then(function (result) {
        toast(result.text, result.tone);
        if (S.page === 'settings') renderSettings(false);
      }).catch(function (e) { toast(errText(e), 'err'); if (S.page === 'settings') renderSettings(false); });
    }
    else if (k === 'glass-mode') { if (typeof setGlassMode === 'function') setGlassMode(v); toast(v === 'frosted' ? '已切换：经典毛玻璃（均匀高斯柔雾）' : '已切换：iOS 27 液态玻璃（真光学边缘折射）'); }
    else if (k === 'fxspring') { FX.spring = v; saveFx(); fxRefresh(); }
    else if (k === 'connv') { S.connView = v; paintConnSheet(); }
    else if (k === 'webacc-mode') { S.webaccMode = v; }
    else if (k === 'dev-tab') {
      var ctx = ctxDev(q), d0 = ctx.d, b0 = ctx.box;
      if (d0 && b0) {
        S.devTab[d0.mac] = v;
        if (v === 'quota') atNeed(d0);
        $$('[data-dev-pane]', b0).forEach(function (pn) { pn.hidden = pn.getAttribute('data-dev-pane') !== v; });
        placeSegs(b0);
        if (v === 'conn') { paintConnMini(d0.mac); if (d0.online) refreshConnMini(d0.mac); }
      }
    }
    else if (k === 'studio-mode') {
      busyWhile(sg, api.action('self_studio_start', { mode: v, auto_stop_min: '15' }, { timeout: 22000, maxTime: 20 })).then(function (r) {
        presentStudioChange(r, studioWriteFeedback(r, v));
        return loadApps();
      }).then(function () { if (reportsReady && S.page === 'apps') renderApps(false); if (reportsReady && S.page === 'stats' && S.aseg === 'dpi') paintDpi(); }).catch(function (e2) { toast(errText(e2), 'err'); if (reportsReady && S.page === 'apps') renderApps(false); if (reportsReady && S.page === 'stats' && S.aseg === 'dpi') paintDpi(); });
    }
    else if (k === 'fgdays') { var fgd = devBy(S.fgMac); if (fgd) loadFgTl(fgd, +v); }
    else if (k === 'dns-bm') { saveDNS(sg, { block_mode: v }, 'DNS 拦截方式'); }
    else if (k === 'eval-days') { S.evalDays = +v; loadEval(S.evalDays); }
    else if (k === 'fg-engine') { busyWhile(sg, api.action('dpi_fg_engine', { engine: v })).then(function () { toast('前台应用判断已切换为「' + (v === 'classic' ? '灵敏实时' : '智能防抖') + '」· 时间线从此刻起生效'); return loadFgEngine(); }).catch(function (e) { toast(errText(e), 'err'); loadFgEngine(); }); }
    else if (k === 'set-lv') {
      S.setLv = v; LS.set('hnc6.set_lv', v);
      $$('#p-settings [data-lv-sec]').forEach(function (sec) {
        sec.hidden = (v !== 'all' && sec.getAttribute('data-lv-sec') !== v);
      });
      syncSetFoldLabel();
    }
    else if (k === 'rmode') { S.refreshMode = v; LS.set('hnc.refresh-mode', v); toast('刷新模式：' + q.textContent); schedulePoll(50); }
    else if (k === 'encdns') changeEncdns(q, v);
    else if (k === 'encdns-dev') { var ec = ctxDev(q); if (ec.d) changeEncdns(q, v, ec.d); }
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
        syncDirtyBwControls(cx.box); placeSegs(sg.parentNode);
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
    if (q.hasAttribute('data-wp-night')) {
      S.wpAutoNight = nv;
      LS.set('hnc6.wp_night', nv ? '1' : '0');
      $$('[data-wp-night]').forEach(function (el) { el.setAttribute('aria-checked', String(nv)); });
      rebuildEffectiveWpScene();
      scheduleWpSceneSync();
      if (window.HNCOptics) HNCOptics.rebind(true);
      return;
    }
    if (q.hasAttribute('data-set')) { window.HNCSettingsPanel.setToggleCfg(q.getAttribute('data-set'), q); return; }
    if (q.hasAttribute('data-selftog')) { selfToggle(q, q.getAttribute('data-selftog')); return; }
    if (q.getAttribute('data-local') === 'rmac-auto') {
      var wasAuto = q.getAttribute('data-rmac-base') === 'true';
      S.rmacAutoDraft = nv === wasAuto ? null : { value: nv, base: wasAuto };
    }
    if (q.hasAttribute('data-local')) return;   // 表单内开关, 点「保存」才提交
    if (ta === 'wl-mode') { setWhitelistMode(nv, q); return; }
    if (!tc.d) return;
    if (ta === 'sqm' || ta === 'appqos') toggleQueue(tc.d, q, ta, nv);
    if (ta === 'wl') deviceWhitelist(tc.d, nv, q);
    return;
  }
  if ((q = t.closest('[data-filter]'))) {
    closeDD();
    var choice = FILTERS.find(function (f) { return f[0] === q.dataset.filter; });
    if (!choice || S.filter === choice[0]) return;
    S.filter = choice[0];
    LS.set('hnc_device_filter', S.filter);
    // Only the menu and the roster change. Keep the closing surface,
    // chart history and in-flight row movements attached to the same DOM.
    var menu = q.closest('.dd'), trigger = $('.dd-btn', menu);
    trigger.setAttribute('aria-label', '设备过滤：' + choice[2]);
    $('span', trigger).textContent = choice[1];
    $$('[data-filter]', menu).forEach(function (row) { row.classList.toggle('on', row === q); });
    listFreezeUntil = 0;
    renderDevList(false);
    return;
  }
  if ((q = t.closest('[data-tool]'))) {
    if (hncControlBlocked()) return;
    switch (q.dataset.tool) {
      case 'radio': openRadioPanel(); break;
      case 'hotspot': quickHotspot(); break;
      case 'look':
        sheet($('#look-picker').innerHTML, {kind:'appearance'});
        syncLookPicker();
        break;
    }
    return;
  }
  if ((q = t.closest('#sheet [data-accent]'))) { setLookAccent(q.dataset.accent); return; }
  if ((q = t.closest('[data-clear-wall]'))) { toggleClearLook(); return; }
  if ((q = t.closest('[data-layout-pick]'))) { setLgLayout(q.dataset.layoutPick); return; }
  if ((q = t.closest('#sheet [data-look-tint]'))) { chooseGlassTint(q.dataset.lookTint); syncLookPicker(); return; }
  if ((q = t.closest('[data-style-pick]'))) { var rs = q.getBoundingClientRect(); setStyle(q.getAttribute('data-style-pick'), rs.left + rs.width / 2, rs.top + rs.height / 2); return; }
  if ((q = t.closest('[data-theme-pick]'))) { var r = q.getBoundingClientRect(); setTheme(q.getAttribute('data-theme-pick'), r.left + r.width / 2, r.top + r.height / 2); return; }
  if ((q = t.closest('[data-lg-scope-pick]'))) { setLgScope(q.dataset.lgScopePick); return; }
  if ((q = t.closest('[data-lg-variant-pick]'))) { setLgVariant(q.dataset ? q.dataset.lgVariantPick : q.getAttribute('data-lg-variant-pick')); return; }
  if ((q = t.closest('[data-gx-tint]'))) { chooseGlassTint(q.getAttribute('data-gx-tint')); return; }
  if ((q = t.closest('[data-wp-blur-follow]'))) {
    if (S.wpBlurManual) { resetWpBlur(); haptic(6); }
    else setWpBlur(S.wpBlur);
    return;
  }
  if ((q = t.closest('[data-wp-blur]'))) { setWpBlur(q.getAttribute('data-wp-blur')); return; }
  if ((q = t.closest('[data-wp-dim]'))) { setWpDim(q.getAttribute('data-wp-dim')); return; }
  if ((q = t.closest('[data-wp-step]'))) { var sp0 = String(q.getAttribute('data-wp-step') || '').split(':'); if (sp0[0] === 'blur') { setWpBlur(Math.round(num(S.wpBlur, 0)) + num(sp0[1], 0)); } else if (sp0[0] === 'dim') setWpDim(Math.round(num(S.wpDim, 12)) + num(sp0[1], 0)); return; }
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
    changeConnectionRule(dm, bKind, bVal, prevLbl, false, q);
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
    var cat = q.getAttribute('data-cblk'), catLbl = catLabel(cat), cen = !q.classList.contains('on'), ccnt = q.querySelector('small');
    var go2 = function () { return categoryBlock(cbd, cat, cen, q); };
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
          if (reportsReady && S.page === 'apps') renderApps(false);
        });
      });
      return loadConfig();
    }).then(function () { if (S.page === 'settings') renderSettings(false); if (reportsReady && S.page === 'apps') renderApps(false); }).catch(function (e2) { toast(errText(e2), 'err'); });
    return;
  }
  if ((q = t.closest('[data-fpdel]'))) { var fid = q.getAttribute('data-fpdel'), fall = fid === '__all'; confirmSheet(fall ? '撤销全部识别纠正？' : '撤销这条识别纠正？', '之后这类连接重新按规则库和自动学习来识别。', '撤销').then(function (ok) { if (ok) busyWhile(q, api.action('dpi_correct_del', fall ? { all: 'true' } : { id: fid })).then(function (r) {
    S.fpWarning = r.status === 'partial' ? r.detail : '';
    if (S.fpWarning) toast(S.fpWarning, 'warn');
    else toast('已撤销');
    return loadFP();
  }).catch(function (e2) { toast(errText(e2), 'err'); }); }); return; }
  if ((q = t.closest('[data-revoke]'))) { var tid = q.getAttribute('data-revoke'); confirmSheet('撤销「' + q.getAttribute('data-label') + '」的授权？', '这台设备需要重新配对才能远程访问。', '撤销').then(function (ok) { if (ok) api.action('pair_revoke', { token: tid }).then(function () { toast('已撤销'); loadTokens(); }).catch(function (e2) { toast(errText(e2), 'err'); }); }); return; }
  if ((q = t.closest('[data-pu-pre]'))) { var sl = q.getAttribute('data-slot'), gv = q.getAttribute('data-pu-pre'), inpEl = $('#pu-in-plan-' + sl); if (inpEl) { if (typeof markDirtyInput === 'function') markDirtyInput(inpEl); inpEl.value = gv === '0' ? '0' : gv; } $$('[data-pu-pre][data-slot="' + sl + '"]').forEach(function (b) { b.classList.toggle('on', b === q); }); return; }
  var a = t.closest('[data-act]'); if (!a || a.disabled) return;
  var act = a.getAttribute('data-act'), cx2 = ctxDev(a), d = cx2.d, box = cx2.box;
  switch (act) {
    case 'dd': toggleDD(a); break;
    case 'set-fold-toggle':
      var visibleCards = visibleSettingsCards();
      var hasOpen = visibleCards.some(function (c) { return c.classList.contains('open'); });
      visibleCards.forEach(function (c) {
        var k2 = c.getAttribute('data-foldkey'), shouldOpen = !hasOpen && (S.setLv !== 'all' || !!c.closest('[data-lv-sec="basic"]'));
        c.classList.toggle('open', shouldOpen); S.open[k2] = shouldOpen; saveFolds(k2);
        if (shouldOpen) placeSegs(c);
      });
      syncSetFoldLabel();
      break;
    case 'fold': var key = a.getAttribute('data-key'), selKey = (window.CSS && CSS.escape) ? CSS.escape(key) : String(key || '').replace(/["\\]/g, '\\$&'), fw = a.closest('[data-foldkey="' + selKey + '"]') || document.getElementById(key); var opened = foldToggle(fw, key);
      if (key === 'gops' || a.hasAttribute('aria-expanded')) a.setAttribute('aria-expanded', String(opened));
      if (opened && key === 'scard-v6' && !vectorReady && !vectorError) ensureVectorScript();
      if (opened && key === 'scard-dpv' && typeof dpvLoadSilent === 'function' && (!DPV_STATE.lastData || !DPV_STATE.lastData.sampled_ok)) dpvLoadSilent();
      if (opened && (key === 'logs' || key === 'scard-diag') && S.open.logs) loadLog();
      if (opened && (key === 'tokens' || key === 'scard-rem') && S.open.tokens) loadTokens();
      if (opened && key === 'dnst') loadDNS(); if (opened && key === 'fpl') loadFP(); if (opened && key === 'pwr') loadPower(false);
      if (opened && key === 'deval') loadEval();
      if (opened && key === 'fgeng') loadFgEngine();
      if (opened && key === 'rpack') loadRulepack();
      if (opened && /^(at|cb)-/.test(key)) loadAppTime(key.slice(3));
      break;
    case 'toggle-dev':
      if (!d) break;
      if (S.batch) {
        if (S.picked[d.mac]) delete S.picked[d.mac];
        else S.picked[d.mac] = 1;
        box.classList.toggle('picked', !!S.picked[d.mac]);
        a.setAttribute('aria-pressed', String(!!S.picked[d.mac]));
        var pn = $('#picked-n');
        if (pn) pn.textContent = Object.keys(S.picked).length;
        anim(box, [{ transform: 'scale(.97)' }, { transform: 'none' }], { duration: 260, easing: 'ease-out' });
        break;
      }
      if (wide()) {
        var same = S.sel === d.mac; S.sel = d.mac;
        $$('.dev.sel').forEach(function (x) {
          x.classList.remove('sel');
          var previous = $('[data-act=toggle-dev]', x);
          if (previous) previous.setAttribute('aria-current', 'false');
        });
        box.classList.add('sel');
        a.setAttribute('aria-current', 'true');
        var sd = $('#dev-side');
        if (same) morph(sd, devSide());
        else {
          // 换设备先显示它的名称和地址。不能把上一台的操作区留在指尖下方。
          retainDeviceDrafts(sd);
          sd.innerHTML = devSide();
          restoreDeviceDrafts(sd);
          syncDirtyBwControls(sd);
          sd.scrollTop = 0;
        }
        placeSegs(sd); if (d.online && S.devTab[d.mac] === 'conn') refreshConnMini(d.mac);
      }
      else {
        var fi = $('.fold-in', box); if (!S.open[d.mac]) { fi.innerHTML = devBody(d); }
        foldToggle(box, d.mac);
        a.setAttribute('aria-expanded', String(!!S.open[d.mac]));
        // A child section may stay expanded while its enclosing device is
        // folded. Hide that whole subtree from keyboard navigation as well.
        var detail = $(':scope > .fold', box);
        if (detail) detail.toggleAttribute('inert', !S.open[d.mac]);
        placeSegs(box);
        if (S.open[d.mac] && d.online && S.devTab[d.mac] === 'conn') refreshConnMini(d.mac);
        if (!S.open[d.mac]) {
          // 调试时慢放也必须在收拢完成后才能替换内容、恢复排序。
          var holdFold = Math.max(800, themePhys().foldMs / motionParams.speed + 80);
          var now = Date.now(), closing = S.closingUntil || (S.closingUntil = Object.create(null));
          Object.keys(closing).forEach(function (mac) { if (closing[mac] <= now) delete closing[mac]; });
          closing[d.mac] = now + holdFold;
          freezeList(holdFold + 100);
        }
      }
      break;
    case 'verify-limit': if (d && box) verifyDeviceLimit(d); break;
    case 'conn-retry':
      if (!d || !d.online || S.devicesStale || S.rulesStale || !backgroundReadsAllowed() || a.getAttribute('aria-disabled') === 'true') break;
      if (api.writeInFlight) toast('正在保存规则，请稍后重试', 'warn');
      else refreshConnMini(d.mac, true);
      break;
    case 'conns': if (d) connSheet(d); break;
    case 'ident-edit': if (d) identSheet(d); break;
    case 'fg-tl': if (d) fgTimelineSheet(d); break;
    case 'merge-yes': if (d && d.merge) doMerge(d.mac, d.merge.old_mac, d.merge.old_name || d.merge.old_mac, false); break;
    case 'merge-no': if (d && d.merge) dismissMerge(d.mac, d.merge.old_mac, d.merge.old_name || d.merge.old_mac); break;
    case 'device-unmerge': if (d) unmergeSheet(d.mergedInto || d.mac, d.mergedInto ? d.mac : (d.mergedFrom || '')); break;
    case 'fx-demo': fxDemo(a.getAttribute('data-demo')); break;
    case 'fx-perf': setLowFx(!PERF.low, false); fxRefresh(); toast(PERF.low ? '已切到简化动画' : '已恢复完整动画'); break;
    case 'self-conns': selfConnSheet(); break;
    case 'quick-health': openQuickHealthSheet(false); break;
    case 'qh-refresh': openQuickHealthSheet(true); break;
    case 'qh-set-balanced':
      S.refreshMode = 'balanced'; LS.set('hnc.refresh-mode', 'balanced');
      toast('已切回均衡刷新模式 · 降低前台轮询耗电'); schedulePoll(50);
      if ($('#sheet') && $('#sheet').dataset.kind === 'quick-health') renderQuickHealthSheet(S.quickHealth, true);
      if (S.page === 'settings') renderSettings(false);
      break;
    case 'apply-limit': case 'clear-limit': case 'apply-delay': case 'clear-delay':
      if (d && box) deviceControl(d, box, a, act.indexOf('delay') >= 0, act.indexOf('clear-') === 0);
      break;
    case 'unblock':
      if (d && box) changeDeviceBlock(d, false, a);
      break;
    case 'rename': if (!d || !box) break; renameSheet(d.mac, d.manual || d.name !== d.mac ? d.name : ''); break;
    case 'copy-mac': if (!d || !box) break; copyText(d.mac).then(function (ok) { toast(ok ? '已复制 ' + d.mac : '复制失败', ok ? 'ok' : 'err'); }); break;
    case 'trend': if (!d || !box) break; busyWhile(a, loadTrend(d, box)); break;
    case 'applim-reload':
      if (d) { clearDirtyInputs(a.closest('[data-app]')); refreshCard(d.mac); }
      break;
    case 'applim-save': case 'applim-clear':
      if (!d || !box) break;
      var row2 = a.closest('[data-app]'); if (!row2) break;
      (function () {
        var app = row2.getAttribute('data-app'), input = $('input', row2);
        var current = appLimitRate(d.mac, app), edited = input.hasAttribute('data-dirty');
        if (Number(input.dataset.limitMbps) !== current) {
          refreshCard(d.mac);
          toast('该应用限速已变化，请核对最新配置', 'warn');
          return;
        }
        if (act === 'applim-save' && !edited && input.value === input.defaultValue) {
          toast(S.appLimitsStale ? '应用限速尚未读到，请刷新核对' : '应用限速没有变化', 'warn');
          return;
        }
        var lim = act === 'applim-clear' ? 0 : mbsToMbps(fieldNumber(input));
        var issue = rateIssue(lim, 0, 'app') || (lim > 0 && queueConflict(d, 'app'));
        if (issue) { toast(issue, 'err'); return; }
        saveAppLimit(d.mac, app, lim, a, row2);
      })();
      break;
    case 'refresh':
      busyWhile(a, api.action('refresh', {}, { timeout: 15000, maxTime: 13 }).catch(function (e) {
        if (e.body && e.body.steps && e.body.steps.scan) return e.body;
        throw e;
      }).then(function (r) {
        var steps = r.steps || {};
        if (r.ok === true && r.status === 'verified' && steps.scan === 'verified') {
          return globalRefresh(function () { return '已刷新 · ' + S.devices.filter(function (x) { return x.online; }).length + ' 台在线'; });
        }
        var observed = Number.isFinite(r.observed_at) && r.observed_at > 0 ? ' · 原名单最近观测 ' + ago(r.observed_at) : '';
        if (steps.scan === 'failed' || r.status === 'failed') return globalRefresh('设备扫描请求失败，请重试' + observed, 'err');
        var msg = steps.scan === 'pending' ? '等待设备扫描回执' : '设备扫描未确认';
        if (steps.fallback === 'verified') msg = '已读取备用邻居表，' + msg;
        else if (steps.fallback === 'failed') msg = '备用邻居表读取失败，' + msg;
        return globalRefresh(msg + observed, 'warn');
      })).catch(function (e2) { toast('刷新失败 · ' + errText(e2), 'err'); });
      break;
    case 'clear-all':
      confirmSheet('暂时撤销运行中的规则？', '仅撤销 HNC 当前下发的规则，已保存的配置和设备列表会保留。10 分钟后可自动恢复，重启服务也可能提前恢复。', '暂时撤销').then(function (ok) {
        if (!ok) return;
        return busyWhile(a, api.action('cleanup_rules', {}).then(function (r) {
          if (r.status !== 'applied' && r.status !== 'verified') return globalRefresh('撤销未确认，请核对规则状态', 'warn');
          return globalRefresh('已暂时撤销 · 10 分钟后或服务重启时可恢复');
        }, function (e2) {
          return globalRefresh((e2.body && e2.body.status === 'partial' ? '撤销未完整执行' : e2.status ? '撤销失败' : '撤销结果未确认') + ' · ' + errText(e2), 'err');
        }));
      });
      break;
    case 'clean-offline': doCleanOffline(); break;
    case 'release': doRelease(); break;
    case 'open-vector': go('vector'); break;
    case 'batch': S.batch = !S.batch; S.picked = {}; renderDevices(false); break;
    case 'b-all': visibleDevs().forEach(function (x) { S.picked[x.mac] = 1; }); renderDevices(false); break;
    case 'b-none': S.picked = {}; renderDevices(false); break;
    case 'b-tpl': case 'b-clear': case 'b-cdelay': case 'b-block': case 'b-unblock': runBatch(act); break;
    case 'tpl':
      // 卡片入口只操作该卡。多台设备必须从批量选择进入。
      var tg = box ? [d].filter(Boolean) : S.batch ? selectedDevs() : wide() && S.sel ? [devBy(S.sel)].filter(Boolean) : [];
      if (!box && !S.batch && !wide()) {
        var expanded = S.devices.filter(function (x) { return S.open[x.mac]; });
        if (expanded.length === 1) tg = expanded;
      }
      tplSheet(tg, true); break;
    case 'quota-reload':
      if (!d || !box || S.busy[d.mac]) break;
      var qGroup = a.closest('[data-foldkey]');
      if (!qGroup || S.devicesStale || S.rulesStale || !d.quotaRevision) { toast('请先刷新设备和配额', 'warn'); break; }
      if (qGroup.contains(document.activeElement)) document.activeElement.blur();
      clearDirtyInputs(qGroup);
      placeSegs(morphOuter(qGroup, quotaFold(d, false, true)));
      break;
    case 'quota-save':
      if (!d || !box) break;
      var qd = readNum(box, 'q-daily'), qm = readNum(box, 'q-month'), qt = mbsToMbps(readNum(box, 'q-thr')), qu = mbsToMbps(readNum(box, 'q-thr-up')), qab = $('[data-seg="q-act"] button.on', box), qa = qab ? qab.getAttribute('data-v') : 'throttle';
      if (!isFinite(qd) || !isFinite(qm) || qd > 1000000 || qm > 10000000 ||
          (qd > 0 && qd * GB < 1) || (qm > 0 && qm * GB < 1)) {
        toast('配额应为 0 或至少 1 字节，每日不超过 100 万 GB，每月不超过 1000 万 GB', 'err'); break;
      }
      if (!(qd > 0) && !(qm > 0)) { toast('每日或每月至少填一个上限', 'warn'); break; }
      var qi = rateIssue(qt, qu, 'policy');
      if (qi) { toast(qi, 'err'); break; }
      var qScopeS = a.closest('[data-foldkey]') || box;
      var qAck = acknowledgeInputs(qScopeS), qRevision = quotaFormRevision(qScopeS, d);
      devAct(d.mac, function () {
        var qp = { mac: d.mac, daily_gb: String(qd), monthly_gb: String(qm), action: qa };
        if (qt > 0) qp.throttle_mbps = trim0(qt.toFixed(3));
        if (qu > 0) qp.throttle_up_mbps = trim0(qu.toFixed(3));
        return api.action('quota_set', policyParams(qp, qRevision)).then(function (res) {
          if (res.status !== 'partial') qAck({ complete: true });
          return res;
        });
      }, '已保存 ' + d.name + ' 的流量配额', a); break;
    case 'quota-clear': if (!d || !box) break; (function () { var qScopeC = a.closest('[data-foldkey]') || box; devAct(d.mac, function () { return api.action('quota_clear', policyParams({ mac: d.mac }, quotaFormRevision(qScopeC, d))).then(function (res) { if (typeof clearDirtyInputs === 'function') clearDirtyInputs(qScopeC); return res; }); }, '已删除流量配额', a); })(); break;
    case 'sched-edit': if (!d || !box) break; schedSheet(d); break;
    case 'sched-clear': if (!d || !box) break; confirmSheet('清除分时段？', '删除 ' + esc(d.name) + ' 的全部时段，恢复手动限速。', '清除').then(function (ok) { if (ok) devAct(d.mac, function () { return api.action('schedule_clear', policyParams({ mac: d.mac }, d.scheduleRevision)); }, '已删除时段配置'); }); break;
    case 'pu-reload': busyWhile(a, refreshPU(true)); break;
    case 'pu-save': puSave(a); break;
    case 'sim-off': simSet(false).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'sim-add': simAddSheet(); break;
    case 'sim-clear': confirmSheet('清空模拟设备？', '删除全部模拟设备（不影响真实设备）。', '清空').then(function (ok) { if (ok) { if (typeof pruneSimPicked === 'function') pruneSimPicked(true); api.action('sim_clear', {}).then(simAfter('已清空模拟设备')).then(function () { if (typeof pruneSimPicked === 'function') pruneSimPicked(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); } }); break;
    case 'offload-dismiss': SS.set('hnc.hw-dismiss', offloadPresentation().key); renderOffloadBanner(); break;
    case 'svc-pause': confirmPause(); break;
    case 'bridge-retry': boot(true); break;
    case 'bridge-start': runLocalControl('resume'); break;
    // 应用页
    case 'export-build': buildExport(a); break;
    case 'export-list': busyWhile(a, loadExports()); break;
    case 'self-purge': confirmSheet('清理自学习明细？', '删除 run/self_attrib.*.jsonl 明细（已学到的规则保留）。', '清理').then(function (ok) { if (ok) api.action('self_attrib_purge').then(function (r3) { toast('已清理 · ' + (r3.detail || '')); }).catch(function (e2) { toast(errText(e2), 'err'); }); }); break;
    // 分析页
    case 'dpi-refresh':
      busyWhile(a, loadDpi(true, true)).then(function (read) {
        var obs = dpiObservation();
        toast(read && obs.active ? '已更新 DPI 状态' : obs.reason, read && obs.active ? 'ok' : 'warn');
      }).catch(function (e2) { toast(errText(e2), 'err'); });
      break;
    case 'disc-open': case 'disc-back': case 'disc-manage': case 'disc-scan': case 'disc-probe': case 'disc-ignore': case 'disc-confirm': discAct(act); break;
    case 'dpi-rebind': rebindDpi(a); break;
    case 'rules-export': case 'rules-import': case 'rules-reset': case 'rules-update': rulesAct(act); break;
    // 设置页
    case 'log-refresh': S.logFile = $('#log-file').value; loadLog(); break;
    case 'log-copy':
      if (!S.logText) { toast('当前没有可复制的日志', 'warn'); break; }
      copyText(S.logText).then(function (ok) { toast(ok ? '日志已复制' : '复制失败', ok ? 'ok' : 'err'); });
      break;
    case 'hs-save': busyWhile(a, window.HNCSettingsPanel.hsSave()); break;
    case 'hs-start': busyWhile(a, window.HNCSettingsPanel.hsStart()); break;
    case 'hs-stop': confirmSheet('关闭热点？', '已连接的设备会立即断开。', '关闭').then(function (ok) { if (ok) busyWhile(a, window.HNCSettingsPanel.hsStart(true)); }); break;
    case 'iface-save': busyWhile(a, window.HNCSettingsPanel.hsSaveIface()); break;
    case 'settings-vector-retry': ensureVectorScript(); break;
    case 'cfg-retry': window.HNCSettingsActions.retrySettingsRead(a, false); break;
    case 'alert-retry': window.HNCSettingsActions.retrySettingsRead(a, true); break;
    case 'ud-save':
      var udSw = $('[data-set="ud"]'), udOn = udSw ? udSw.getAttribute('aria-checked') === 'true' : !(S.alertCfg && S.alertCfg.unknown_device && S.alertCfg.unknown_device.enabled === false);
      window.HNCSettingsPanel.saveAlertSetting(a, 'ud', udOn); break;
    case 'aq-save': window.HNCSettingsPanel.saveAlertSetting(a, 'aq', true); break;
    case 'ar-save': window.HNCSettingsPanel.applyBandwidth(a, true, true); break;
    case 'pu-sim-edit':
      var targetSlot = Math.round(num(a.getAttribute('data-slot'), 0));
      S.puEditSlot = (S.puEditSlot === targetSlot) ? 0 : targetSlot;
      paintPU(); break;
    case 'pu-inline-save': puSave(a, Number(a.getAttribute('data-slot'))); break;
    case 'go-rules-hub':
      S.appsSub = 'rules'; closeSheet(); go('apps'); RENDER.apps(false); break;
    case 'go-dpi-studio':
      closeSheet(); goDpiStudio(); break;
    case 'rmac-save': window.HNCSettingsPanel.saveRMACChange(a); break;
    case 'aa-save': window.HNCSettingsPanel.saveAlertSetting(a, 'aa', true); break;
    case 'gs-apply': window.HNCSettingsPanel.gsApply(a); break;
    case 'sched-save': busyWhile(a, window.HNCSettingsPanel.hsSaveSchedule()); break;
    case 'ttl-save': busyWhile(a, window.HNCSettingsPanel.saveStaleTTL()); break;
    case 'fw-add': var fwScope = a.closest('.set-body, .fold-in, .rows') || document, fwEl = $('input[data-fw-inp], #fw-pkg', fwScope), pkg = (fwEl ? fwEl.value : '').trim(); if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/.test(pkg)) { toast('包名格式不对', 'err'); break; }
      busyWhile(a, api.action('flywheel_exclude_set', { op: 'add', pkg: pkg })).then(function () {
        if (fwEl) fwEl.value = '';
        undoToast('已排除 ' + pkg + ' · 约 5 分钟内生效', function () {
          return api.action('flywheel_exclude_set', { op: 'remove', pkg: pkg }).then(function () {
            toast('已撤销排除 ' + pkg);
            return loadConfig();
          }).then(function () {
            if (S.page === 'settings') renderSettings(false);
            if (reportsReady && S.page === 'apps') renderApps(false);
          });
        });
        return loadConfig();
      }).then(function () { if (S.page === 'settings') renderSettings(false); if (reportsReady && S.page === 'apps') renderApps(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'mm-retry': busyWhile(a, loadMacMerge()).then(function () { if (S.page === 'settings') renderSettings(false); }); break;
    case 'encdns-retry': busyWhile(a, loadEncdns()).then(function () { if (S.page === 'settings') renderSettings(false); }); break;
    case 'webacc-save': window.HNCSettingsPanel.saveWebUIAccess(a); break;
    case 'url-copy': copyText(remoteUrl()).then(function (ok) { toast(ok ? '已复制访问地址' : '复制失败', ok ? 'ok' : 'err'); }); break;
    case 'url-share': if (navigator.share) navigator.share({ title: 'HNC', url: remoteUrl() }).catch(function () {}); else copyText(remoteUrl()).then(function () { toast('已复制访问地址'); }); break;
    case 'pair-new': busyWhile(a, pairNew()); break;
    case 'svc-restart': restartService(a); break;
    case 'cache-clear': busyWhile(a, api.action('cache_clear')).then(function (r3) { toast('缓存已清理' + (r3.detail ? ' · ' + r3.detail : '')); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'eval-enable':
      busyWhile(a, api.post('/api/self/toggle', { enabled: true })).then(function (r) {
        var feedback = studioWriteFeedback(r, true);
        toast(feedback.text, feedback.tone);
        return loadEval(S.evalDays, true);
      }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'eval-refresh': busyWhile(a, loadEval(S.evalDays, true)); break;
    case 'go-self-studio': goDpiStudio(); break;
    case 'studio-recipe': S.studioRecipeOpen = !S.studioRecipeOpen; if (reportsReady && S.page === 'stats' && S.aseg === 'dpi') paintDpi(); else if (reportsReady && S.page === 'apps') renderApps(false); break;
    case 'studio-start':
      busyWhile(a, api.action('self_studio_start', { mode: 'full', auto_stop_min: '15' }, { timeout: 20000, maxTime: 18 })).then(function (r) {
        var feedback = studioWriteFeedback(r, 'full');
        toast(feedback.text, feedback.tone);
        return loadApps();
      }).then(function () { if (reportsReady && S.page === 'apps') renderApps(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'studio-stop':
      busyWhile(a, api.action('self_studio_start', { mode: 'stop' }, { timeout: 25000, maxTime: 22 }).then(function (r) {
        var feedback = studioWriteFeedback(r, 'stop');
        return api.action('self_studio_distill', {}, { timeout: 25000, maxTime: 22 }).then(function (r2) {
          var distill = studioDistillFeedback(r2);
          clearSyncedFPWarnings(distill);
          toast(feedback.text + ' · ' + distill.text, feedback.ok ? distill.tone : 'warn');
        }, function (e) { toast(feedback.text + ' · 蒸馏失败 · ' + errText(e), 'warn'); });
      })).then(loadApps).then(function () { if (reportsReady && S.page === 'apps') renderApps(false); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'studio-distill':
    case 'dpi-distill-now':
      busyWhile(a, api.action('self_studio_distill', {}, { timeout: 25000, maxTime: 22 })).then(function (r3) {
        var distill = studioDistillFeedback(r3);
        clearSyncedFPWarnings(distill);
        toast(distill.text, distill.tone);
        return Promise.all([loadApps(), S.page === 'settings' ? Promise.all([loadFP(), loadEval(S.evalDays, true), loadRulepack()]) : null]);
      }).then(function () {
        if (reportsReady && S.page === 'apps') renderApps(false);
        if (reportsReady && S.page === 'stats' && S.aseg === 'dpi') paintDpi();
      }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'studio-export': busyWhile(a, api.action('self_studio_export', { note: '本机真值自训练规则包' }, { timeout: 25000, maxTime: 22 })).then(function (r3) { var dj = detailJSON(r3), nm = String(dj.name || ''); if (nm && /^[A-Za-z0-9._-]+$/.test(nm)) { if (KSU) return shell('mkdir -p /sdcard/Download && cp ' + sq(HNC_DIR + '/exports/' + nm) + ' /sdcard/Download/ && echo ok').then(function () { toast('已蒸馏并存到 /sdcard/Download/' + nm); }); downloadExport(nm, '/api/exports/' + encodeURIComponent(nm)); toast('已蒸馏并导出 ' + nm); } else toast('规则包已生成'); }).catch(function (e2) { toast(errText(e2), 'err'); }); break;
    case 'startup-list': busyWhile(a, toggleStartupList()); break;
    case 'rpack-recover': downloadRuleFile(a, a.getAttribute('data-part')); break;
    case 'rpack-export': rulepackExport(a); break;
    case 'rpack-import': rulepackImport(a); break;
    case 'rpack-clear': confirmSheet('清除已导入的规则包？', '删除从别人那里导入的全部域名规则、指纹和启动指纹，含无法读取的分包。请先保留需要的原件。这台手机自己学到的和你自己加的不受影响。', '清除').then(function (ok) { if (ok) busyWhile(a, api.action('dpi_rulepack_clear')).then(function (r) {
      S.rpackRep = r.status === 'partial' ? { warning: r.detail } : null;
      if (S.rpackRep) toast(r.detail, 'warn');
      else toast('已清除导入的规则');
      return loadRulepack();
    }).catch(function (e2) { toast(errText(e2), 'err'); }); }); break;
    case 'eval-clear': clearEvalSamples(a); break;
    case 'rules-json': busyWhile(a, window.HNCSettingsPanel.exportRulesJson()); break;
    case 'json-health': location.href = 'json-health.html'; break;
    case 'debug-bundle': window.HNCSettingsActions.debugBundle(a); break;
    case 'sc-open': window.HNCSettingsPanel.scSheet(); break;
    case 'sc-run': window.HNCSettingsPanel.scRun(); break;
    case 'sc-export': window.HNCSettingsPanel.scExport(a); break;
    case 'compat-report': window.HNCSettingsPanel.compatExport(a); break;
    case 'rec-start': window.HNCSettingsPanel.recStart(a); break;
    case 'rec-stop': window.HNCSettingsPanel.recStop(a); break;
    case 'clsact-check': busyWhile(a, clsactCheck()); break;
    case 'clsact-repair': busyWhile(a, repairClsact()); break;
    case 'module-update': window.HNCSettingsPanel.showModuleUpdate(); break;
    case 'changelog': window.HNCSettingsPanel.showChangelog(); break;
    case 'pwr-refresh': busyWhile(a, loadPower(true)); break;
    case 'dns-read': busyWhile(a, loadDNS()); break;
    case 'dns-log-open':
      api.get('/api/dns/log', { limit: 60 }).then(function (r) {
        // 退出前的读取可能晚于撤销回执。替换告警会触发它的 onClose。
        if (S.logoutPending || S.logoutNotice) return;
        var es = Array.isArray(r.entries) ? r.entries : [];
        var rows = es.length ? es.map(function (x) {
          return '<div class="row" style="padding:7px 0;min-height:0"><span class="tx"><div class="t mono">' + esc(x.qname || x.domain || '—') + '</div><div class="s">' + esc((x.mac || x.ip || '') + (x.qtype ? ' · ' + x.qtype : '') + (x.rcode ? ' · ' + x.rcode : '')) + '</div></span>' + val(x.blocked ? '已拦截' : (x.ms != null ? x.ms + 'ms' : '放行'), x.blocked ? 'warn' : 'ok') + '</div>';
        }).join('') : '<div class="note">暂无查询记录（确认热点设备正在通过网关发起明文 DNS 查询）</div>';
        sheet('<h3>最近 DNS 查询日志</h3><div class="sub">来自 /api/dns/log（最多显示最近 60 条）</div><div class="rows">' + rows + '</div><div class="btns" style="margin-top:12px"><button class="btn sec wide press" data-close>关闭</button></div>', { tall: true });
      }).catch(function (e) { if (!S.logoutPending && !S.logoutNotice) toast('读取 DNS 日志失败：' + errText(e), 'err'); });
      break;
    case 'logout':
      if (!S.logoutPending) confirmSheet('退出登录？', '这台设备需要重新配对才能访问。', '退出', { keepOpen: true })
        .then(function (ok) { if (ok) logoutCurrentSession(); });
      break;
  }
});
document.addEventListener('change', function (e) {
  if (e.target.id === 'log-file') { S.logFile = e.target.value; loadLog(); }
});
document.addEventListener('input', function (e) {
  if (e.target.id === 'q') { S.q = e.target.value; renderDevList(false); }
  if (e.target.id === 'rules-text') invalidateRulesRead(e.target);
});
// Only visual values are continuously adjustable. Numeric control rules use
// their original input, validation and explicit confirmation paths.
function appearanceRange(key, label, value, limit) {
  return '<input type="range" class="appearance-range" id="appearance-' + key +
    '" style="--range-fill:' + Math.min(1, Math.max(0, value / limit)) +
    '" aria-label="' + label + '" min="0" max="' + limit + '" step="1" value="' + value + '">';
}
function syncAppearanceRange(key, value) {
  var range = document.getElementById('appearance-' + key);
  if (!range) return;
  if (+range.value !== value) range.value = value;
  if (range.style && range.max > 0) range.style.setProperty('--range-fill', String(range.value / range.max));
}
document.addEventListener('input', function (event) {
  var input = event.target;
  if (input.id === 'appearance-tint') setGlassTint(input.value, true, input);
  if (input.id === 'appearance-blur') setWpBlur(input.value, true);
  if (input.id === 'appearance-dim') setWpDim(input.value, true);
});
// A named preset can coordinate the two layers. Dragging a single parameter,
// importing a recipe and changing theme must never clear unrelated preferences.
var lastClearLook = null;
function wallState() {
  var liquid = S.style === 'liquid' && S.glassMode !== 'frosted';
  var photo = !!S.wpId && S.wpId !== 'none';
  var blur = Math.round(num(S.wpBlur)), dim = Math.round(num(S.wpDim));
  var undo = !!(lastClearLook && lastClearLook.id === S.wpId && !blur && !dim && !S.glassTint);
  var message = blur || dim
    ? '壁纸模糊 ' + blur + ' px · 遮罩 ' + dim + '%'
    : '壁纸保持原图清晰度';
  if (!blur && !dim && document.documentElement.dataset.lgScope === 'controls') {
    message = focusLayout() ? '壁纸清晰 · 列表保留底色' : '壁纸清晰 · 仅控件透光';
  }
  return { hidden:!liquid || !photo, message:message, undo:undo,
    action:undo ? '撤销清透' : blur || dim || S.glassTint ? '一键清透' : '' };
}
function wallStateHtml() {
  var state = wallState();
  return '<div class="wall-state" data-wall-state' + (state.hidden ? ' hidden' : '') + '>' +
    '<span aria-live="polite">' + esc(state.message) + '</span>' +
    '<button type="button" data-clear-wall' + (!state.action ? ' hidden' : '') + '>' +
    state.action + '</button></div>';
}
function syncWallState() {
  var rows = $$('[data-wall-state]');
  if (!rows.length) return;
  var state = wallState();
  rows.forEach(function (row) {
    row.hidden = state.hidden;
    var label = row.querySelector('span'), action = row.querySelector('button');
    if (label.textContent !== state.message) label.textContent = state.message;
    if (action.textContent !== state.action) action.textContent = state.action;
    action.hidden = !state.action;
  });
}
function chooseGlassTint(value) {
  if (+value !== 0 || S.style !== 'liquid' || S.glassMode === 'frosted' || !S.wpId || S.wpId === 'none') {
    setGlassTint(value);
    return;
  }
  // Never replace a pending device undo with a cosmetic one. The old value
  // lives beside the control, including whether blur followed the theme.
  if (S.glassTint || S.wpBlur || S.wpDim) {
    lastClearLook = { id:S.wpId, tint:S.glassTint, blur:S.wpBlur, manual:S.wpBlurManual, dim:S.wpDim };
    if (S.wpBlur || S.wpBlurManual) resetWpBlur();
    if (S.wpDim) setWpDim(0, false, true);
  }
  setGlassTint(0);
  syncWallState();
}
function toggleClearLook() {
  if (wallState().undo) {
    var prev = lastClearLook;
    lastClearLook = null;
    if (prev.manual) setWpBlur(prev.blur, false, false, true);
    else resetWpBlur();
    setWpDim(prev.dim, false, true);
    setGlassTint(prev.tint);
  } else chooseGlassTint(0);
  syncLookPicker();
  syncWallState();
}
function setGlassTint(rawVal, continuous, input) {
  if (+rawVal !== 0) lastClearLook = null;
  var v = clamp(Math.round(num(rawVal, 50)), 0, 100);
  S.glassTint = v;
  if (typeof syncWallState === 'function') syncWallState();
  syncAppearanceRange('tint', v);
  LS.set('hnc6.glass_tint', String(v));
  if (typeof HNCOptics === 'undefined' || !HNCOptics.adjust('tint', continuous, input)) applyGlassTint(v);
  var lbl = glassTintLabel(v);
  var lb = $('#glass-tint-v');
  if (lb && lb.textContent !== lbl) lb.textContent = lbl;
  $$('#glass-tint [data-gx-tint]').forEach(function (b) {
    var on = glassTintLabel(num(b.getAttribute('data-gx-tint'), 50)) === lbl;
    b.classList.toggle('on', on);
    b.setAttribute('aria-pressed', String(on));
  });
  if (!continuous && typeof haptic === 'function') haptic(6);
}
function syncWpNumericVars() {
  var r = document.documentElement;
  var blurPx = clamp(num(S.wpBlur, 0), 0, 24);
  var dimRatio = (clamp(num(S.wpDim, 12), 0, 75) / 100).toFixed(2);
  var wall = document.getElementById('hnc-wallpaper') || r;
  wall.style.setProperty('--wp-blur', blurPx + 'px');
  wall.style.setProperty('--wp-dim', dimRatio);
  if (blurPx > 0 && S.wpId !== 'none') r.setAttribute('data-wp-blurred', '1');
  else r.removeAttribute('data-wp-blurred');
}
// Alpha 2 used a softer wallpaper. Only apply its default until the first
// manual choice, including an explicit zero. Never persist theme defaults.
function defaultWpBlur() { return S.style === 'alpha2' ? 8 : 0; }
function syncStyleWpBlur() {
  if (S.wpBlurManual || S.wpBlur == null || S.wpBlur === defaultWpBlur()) return;
  setWpBlur(defaultWpBlur(), true, true);
}
function resetWpBlur() {
  clearTimeout(S._wpBlurT);
  LS.del('hnc6.wp_blur');
  S.wpBlurManual = false;
  setWpBlur(defaultWpBlur(), true, true);
}
function setWpBlur(rawVal, continuous, fromStyle, silent) {
  var v = clamp(Math.round(num(rawVal, 0)), 0, 24);
  S.wpBlur = v;
  if (v) lastClearLook = null;
  if (typeof syncWallState === 'function') syncWallState();
  syncAppearanceRange('blur', v);
  syncWpNumericVars();
  if (typeof HNCOptics !== 'undefined') HNCOptics.adjust('blur', continuous && !fromStyle);
  if (!fromStyle) {
    S.wpBlurManual = true;
    clearTimeout(S._wpBlurT);
    if (continuous) S._wpBlurT = setTimeout(function () { LS.set('hnc6.wp_blur', String(v)); }, 180);
    else LS.set('hnc6.wp_blur', String(v));
  }
  if (typeof window !== 'undefined' && typeof window.__hncUpdateWpBlurTex === 'function') {
    window.__hncUpdateWpBlurTex(v);
  }
  $$('[data-wp-blur-follow]').forEach(function (button) {
    button.classList.toggle('on', !S.wpBlurManual);
    button.setAttribute('aria-pressed', String(!S.wpBlurManual));
  });
  var bv = $('#wp-blur-v');
  if (bv) bv.textContent = v + ' px';
  $$('#wp-blur [data-wp-blur]').forEach(function (b) {
    var on = Math.round(num(b.getAttribute('data-wp-blur'), -1)) === v;
    b.classList.toggle('on', on);
    b.setAttribute('aria-pressed', String(on));
  });
  if (!continuous && !silent && typeof haptic === 'function') haptic(6);
}
function setWpDim(rawVal, continuous, silent) {
  var v = clamp(Math.round(num(rawVal, 12)), 0, 75);
  S.wpDim = v;
  if (v) lastClearLook = null;
  if (typeof syncWallState === 'function') syncWallState();
  if (typeof HNCOptics !== 'undefined') HNCOptics.adjust('dim', continuous);
  syncAppearanceRange('dim', v);
  syncWpNumericVars();
  clearTimeout(S._wpDimT);
  if (continuous) S._wpDimT = setTimeout(function () { LS.set('hnc6.wp_dim', String(v)); }, 180);
  else LS.set('hnc6.wp_dim', String(v));
  var dv = $('#wp-dim-v');
  if (dv) dv.textContent = v + '%';
  $$('#wp-dim [data-wp-dim]').forEach(function (b) {
    var on = Math.round(num(b.getAttribute('data-wp-dim'), -1)) === v;
    b.classList.toggle('on', on);
    b.setAttribute('aria-pressed', String(on));
  });
  if (typeof rebuildEffectiveWpScene === 'function') rebuildEffectiveWpScene();
  if (typeof scheduleWpSceneSync === 'function') scheduleWpSceneSync();
  if (!continuous && !silent && typeof haptic === 'function') haptic(6);
}
// Flush committed gestures before the document can be frozen by the browser.
document.addEventListener('change', function (e) {
  if (e.target.id === 'appearance-tint' && window.HNCOptics) HNCOptics.adjust('tint', false);
  if (e.target.id === 'appearance-dim') {
    clearTimeout(S._wpDimT);
    LS.set('hnc6.wp_dim', String(S.wpDim));
  }
  if ((e.target.id === 'appearance-blur' || e.target.id === 'lab-wall-blur') && S.wpBlurManual) {
    clearTimeout(S._wpBlurT);
    LS.set('hnc6.wp_blur', String(S.wpBlur));
  }
});
document.addEventListener('keydown', function (e) {
  var el = e.target; if (e.key !== 'Enter' || !el.closest) return;
  var box = el.closest('[data-dev],[data-side]'); if (!box || el.tagName !== 'INPUT') return;
  var f = el.getAttribute('data-f'), ba = { down: 'apply-limit', up: 'apply-limit', delay: 'apply-delay', jitter: 'apply-delay', loss: 'apply-delay', 'q-daily': 'quota-save', 'q-month': 'quota-save', 'q-thr': 'quota-save', 'q-thr-up': 'quota-save' }[f];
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
document.addEventListener('pointerdown', function () {
  swallowClick = false;
  if (holdP) holdCancel();
}, true);
function holdCancel() { clearTimeout(holdT); holdT = 0; holdP = null; $$('.hold.run').forEach(function (b) { b.classList.remove('run'); }); }
document.addEventListener('pointerdown', function (e) {
  var hb = e.target.closest('[data-act="hold"]');
  if (!hb || hb.disabled || e.isPrimary === false || e.button !== 0) return;
  var d = ctxDev(hb).d; if (!d) return;
  hb.classList.add('run');
  var contact = holdP = { id: e.pointerId, x: e.clientX, y: e.clientY, mac: d.mac };
  holdT = setTimeout(function () {
    if (holdP !== contact) return;
    holdT = 0; holdP = null; hb.classList.remove('run');
    // 按下与触发之间，可能已经切页、换设备、打开抽屉或失去焦点。
    if (document.hidden || !hb.isConnected || hb.disabled || S.page !== 'devices') return;
    var current = ctxDev(hb).d;
    if (!current || current.mac !== contact.mac || hb.dataset.act !== 'hold' ||
        !hb.contains(document.elementFromPoint(contact.x, contact.y))) return;
    // 长按触发后吞掉松手时的那次 click —— 封锁后卡片就地重绘, 同一位置变成「解除封锁」,
    // 手指多按一会儿再松开会点中它 → 刚封锁就被解封(网关确认弹窗时则会点到遮罩关掉弹窗)
    swallowClick = true;
    if (typeof canVib === 'function' && canVib()) try { navigator.vibrate(15); } catch (_) {}
    blockDevice(current);
  }, 800);
});
document.addEventListener('pointermove', function (e) {
  if (holdP && e.pointerId === holdP.id && Math.hypot(e.clientX - holdP.x, e.clientY - holdP.y) > 10) holdCancel();
}, true);
['pointerup', 'pointercancel'].forEach(function (ev) { document.addEventListener(ev, function (e) { if (holdP && e.pointerId === holdP.id) holdCancel(); }, true); });
document.addEventListener('scroll', function () { if (holdP) holdCancel(); }, true);
window.addEventListener('blur', function () { if (holdP) holdCancel(); });
window.addEventListener('pagehide', function () { if (holdP) holdCancel(); });
document.addEventListener('visibilitychange', function () { if (document.hidden && holdP) holdCancel(); });

/* ═════════════════════ 轮询 ═════════════════════
 * 主循环 setTimeout 链; 页面不可见时停, 回前台立刻补一次。
 * 非省电模式下设备签名变化后 5 秒内 250ms 快轮询。省电模式仍响应事件，但不追加连续快轮询。 */
var pollT = 0, pollBusy = false, burstUntil = 0, tickN = 0;
/* 远程浏览器用 /api/events 实时推送(设备接入/离开/规则变化), 空闲时轮询放缓到 15~30 秒 */
var es = null, esRetryT = 0, esBackoff = 3000;
function startSSE() {
  if (KSU || typeof EventSource === 'undefined' || es || document.hidden || hncControlBlocked() || !S.booted || !S.connected) return;
  clearTimeout(esRetryT); esRetryT = 0;
  try {
    var curEs = new EventSource('/api/events');
    es = curEs;
    curEs.onopen = function () { if (es === curEs) { S.sse = true; esBackoff = 3000; } };
    curEs.addEventListener('changed', function () {
      if (es !== curEs || document.hidden || hncControlBlocked()) return;
      S.devRefreshPending = (S.devRefreshPending || 0) + 1;
      // 连接回执和纯计数写入也会触发 changed。先补读，确认设备有变化再加速。
      schedulePoll(0);
    });
    curEs.onerror = function () {
      if (es !== curEs) return;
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
  if (S.page === 'devices' && S.refreshMode !== 'powersave' && Date.now() < burstUntil) return 250;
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
  var prevSig = S.sig, prevShape = S.renderedDeviceShape || shapeOf(true), wasOk = S.connected;
  var hasAnyOn = num((S.live || {}).online) > 0 || S.devices.some(function (x) { return x.online; });
  // 单台速率、变更事件和定期回读都能提前确定是否需要完整名册。
  var wantDev = !S.devLoaded || (S.page === 'devices' && hasAnyOn && (S.refreshMode === 'realtime' || tickN % 2 === 0));
  var syncedDevs = false, fullAttempted = false;
  var needsRefresh = S.devRefreshPending;
  function dueForList() {
    var interval = S.refreshMode === 'powersave' ? 60000 : 20000;
    return S.devicesStale || S.rulesStale || !S.devLoaded ||
      (S.page === 'devices' && S.fullDevicesAt && Date.now() - S.fullDevicesAt >= interval);
  }
  var legacyLive = function () {
    var due = !(S.devRetryAt > Date.now()) && dueForList();
    var full = wantDev || needsRefresh || due;
    // 向量签名可能含完整行，只向实时接口回传它自己签发的短指纹。
    if (!full && (S.devRetryAt > Date.now() || !/^[0-9a-f]{40}$/.test(prevSig))) return loadLive(pollGen);
    return loadLiveAndDevices(pollGen, stopped, full ? { checkControls: due } : { ifChanged: prevSig }).then(function (l0) {
      fullAttempted = syncedDevs = !!full || !!(l0 && Array.isArray(l0.devices));
      return l0;
    });
  };
  var useVector = S.vectorSyncState === 'supported' && typeof loadVectorSync === 'function' && !(S.vectorRetryAt > Date.now());
  var syncOrLive = useVector
    ? loadVectorSync(null, pollGen).then(function (sr) {
        if (sr && sr.stale) return null;
        syncedDevs = !!(sr && sr.got && sr.got.devices);
        fullAttempted = !!(sr && sr.got && sr.got.fullDevices);
        return sr && sr.live;
      }, function (err) {
        if (stopped() || pollGen !== api.writeGen || api.writeInFlight > 0) return null;
        if (err && (err.status === 0 || err.status === 401 || err.status === 403)) throw err;
        // 独立聚合接口出错时保留普通查询能力，稍后自动复测。
        if (!err || !err.isVectorSyncUnsupported) S.vectorRetryAt = Date.now() + 15000;
        return legacyLive();
      })
    : legacyLive();
  syncOrLive.then(function (l) {
    if (stopped() || pollGen !== api.writeGen || api.writeInFlight > 0 || !l) return;
    var sigChanged = l.devices_sig && l.devices_sig !== prevSig;
    // 简版列表不含策略、弱网、DPI 和队列状态。即使设备签名未变也要定期读取完整配置。
    var mustFetchFullDevs = !fullAttempted && !(S.devRetryAt > Date.now()) &&
      (dueForList() || needsRefresh || sigChanged || (wantDev && !syncedDevs));
    return (mustFetchFullDevs ? loadDevices(pollGen) : Promise.resolve()).then(function () {
      if (stopped() || pollGen !== api.writeGen || api.writeInFlight > 0) return;
      // 完整名册返回后才消费本轮事件。慢读取期间新到的事件留给下一轮。
      if (needsRefresh && needsRefresh === S.devRefreshPending && (mustFetchFullDevs || fullAttempted)) S.devRefreshPending = 0;
      if (l.devices_sig && S.devLoaded && !S.devicesStale && !S.rulesStale && (fullAttempted || mustFetchFullDevs)) S.sig = l.devices_sig;
      if (!wasOk) { S.bootErr = ''; if (S.page === 'devices') renderDevices(false); }
      if (S.page === 'devices') {
        paintHero(false); drawSpark(); paintFresh();
        if (shapeOf(true) !== (S.renderedDeviceShape || prevShape)) {
          if (prevSig && sigChanged && S.refreshMode !== 'powersave' && !S.devicesStale && !S.rulesStale) burstUntil = Date.now() + 5000;
          renderDevList(false);
        } else if (syncedDevs || wantDev || mustFetchFullDevs || fullAttempted) patchRates();
      }
      if (S.page === 'stats' && S.aseg === 'stats') updateStatsCounters();
      if (S.page === 'settings') {
        var fr = $('#fresh-row .v'), bad = S.devicesStale || S.rulesStale;
        if (fr) { fr.textContent = bad ? '设备或规则暂不可读' : '刚刚'; fr.className = bad ? 'v warn' : 'v ok'; }
      }
    });
  }).catch(function (e) {
    if (stopped() || pollGen !== api.writeGen || api.writeInFlight > 0) return;
    if (S.connected && ((e && (e.status === 401 || e.status === 403)) || Date.now() - S.lastOk > 8000)) {
      S.connected = false; S.bootErr = errText(e); stopSSE(); stopSlowPolls();
      invalidateDpiSession('已断开连接，等待重新读取');
      if (typeof v6OnVisibility === 'function') v6OnVisibility(true);
      if (S.page === 'devices') renderDevices(false);
    } else if (S.page === 'devices' && (S.devicesStale || S.rulesStale)) {
      paintHero(false); drawSpark(); renderDevList(false);
    }
    paintFresh();
  }).then(function () {
    pollBusy = false;
    if (stopped()) return;
    if (!S.connected || pollGen !== api.writeGen || api.writeInFlight > 0) {
      schedulePoll(S.connected && S.devRefreshPending ? 300 : undefined);
      return;
    }
    if (!api.writeInFlight && typeof v6OnPollTick === 'function') v6OnPollTick(tickN);
    if (reportsReady && S.page === 'stats' && S.aseg === 'dpi' && tickN % 3 === 0 && !enterT && !statsEntryPending) {
      // 刚进入时已全量加载。避免同一轮或紧接着的聚合轮询重复发起，后续周期照常刷新。
      var justEntered = S.dpiEntryAt != null && tickN <= S.dpiEntryTick + 1 && performance.now() - S.dpiEntryAt < 1000;
      if (!justEntered) loadDpi(tickN % 12 === 0);
    }
    // 设备页 —— 每 5 轮刷新各设备连接数; 展开着的在线设备卡每 3 轮刷新连接摘要(弹层开着时由弹层自己 2s 刷)
    if (S.page === 'devices' && !S.devicesStale && !S.rulesStale && (num((S.live || {}).online) > 0 || S.devices.some(function (x) { return x.online; }))) {
      if (tickN % 5 === 1) loadConnCounts();
      if (tickN % 3 === 0 && !S.connMac) S.devices.forEach(function (x) { if (x.online && S.devTab[x.mac] === 'conn' && (wide() ? S.sel === x.mac : S.open[x.mac])) refreshConnMini(x.mac); });
    }
    if (reportsReady && S.page === 'apps' && tickN % 5 === 0) loadApps().then(function () {
      if (S.page === 'apps' && !stopped() && S.connected) paintAppsObservation();
    });
    schedulePoll(S.devRefreshPending && S.devRefreshPending !== needsRefresh ? 0 : undefined);
  });
}
// 断连时废弃全部实时读取。已经发出的旧请求即使在重连之后返回，也不再持有当前读取槽。
function invalidateDpiSession(reason) {
  // 同一帧在断线重试时仍可能从缓存返回，只有新快照才能恢复健康判定。
  if (S.coreSnap && !S.connected) S.coreSnap.offline = true;
  if (typeof paintUpdateNotice === 'function') paintUpdateNotice();
  S.dpiSession = (S.dpiSession || 0) + 1;
  S.spark.length = S.sparkTx.length = 0;
  S.sparkFrame = '';
  var banner = $('#rollback-banner');
  if (banner) banner.remove();
  if (typeof syncFeaturePanel === 'function') syncFeaturePanel(false);
  if (typeof v6InvalidateReads === 'function') v6InvalidateReads();
  // 测量和二次确认只属于当前连接。复用退出时的清空、取消与迟到回执处理。
  var modal = $('#sheet');
  if (modal && (modal.dataset.kind === 'radio' || modal.dataset.kind === 'radio-loading' || modal.dataset.kind === 'v6-host-app')) closeSheet(0);
  stopSignalSheetPoll();
  S.signal = null;
  clearSignalClientHistory();
  _renderSignalSheetInPlace(null, true);
  if (window.HNCSettingsPanel) window.HNCSettingsPanel.resetSelfcheck();
  deviceRead = S.onlineRead = null;
  delete S.pendingVectorSync;
  invalidateReportReads();
  (S.devices || []).forEach(clearDeviceActivity);
  resetConnectionReads(null, true);
  S.devRefreshPending = (S.devRefreshPending || 0) + 1;
  var timeline = $('#fgtl-body');
  if (timeline) { timeline.style.opacity = ''; timeline.textContent = reason || '等待重新连接'; }
  dpiRead = studioRead = dpiProbeRead = null;
  S.studio = S.selfCfg = S.selfIfaces = S.probe = S.proc = null;
  S.studioReadAt = 0;
  ingestDpiState(null, reason);
  refreshObservationAge();
}

// 仅比较有限状态；画像列表的下一个到期点由绘制时计算。这里不读接口，也不新增定时器。
function observationKey() {
  var obs = dpiObservation(), attr = selfAttribution(), report = studioStatus();
  return [obs.status, obs.usable, obs.hasStats, obs.reason, attr.status, report.v, report.cls].join('|');
}
function refreshObservationAge() {
  if (!document.hidden && S.page === 'vector' && typeof v6RefreshHealthAge === 'function') v6RefreshHealthAge();
  if (!reportsReady || document.hidden) return;
  if (S.page === 'stats' && S.aseg === 'dpi') {
    if (S.dpiPainted !== observationKey()) paintDpi(true);
    else if (S.dpiClientExpiry && dpiServerNow() >= S.dpiClientExpiry) paintClients();
  } else if (S.page === 'apps' && S.appsPainted !== observationKey()) {
    paintAppsObservation();
  }
}

var freshT = 0, slowT = [];
function startFreshTick() {
  clearInterval(freshT); freshT = 0;
  if (S.booted && !document.hidden) freshT = setInterval(function () {
    if (document.hidden) return;
    if (S.page === 'devices') paintFresh();
    else refreshObservationAge();
  }, 1000);
}
function stopSlowPolls() {
  clearTimeout(vectorWarmT); vectorWarmT = 0;
  clearInterval(freshT); freshT = 0;
  slowT.forEach(clearInterval); slowT = [];
}
// 归因样本仅在 10 秒内有效。前台使用轻量快照，避免跟随 SSE 空闲时的慢轮询。
function refreshActiveDpi() {
  var page = S.page, gen = api.writeGen, rev = S.hotspotRev, session = S.dpiSession, timers = slowT;
  function visible() {
    return reportsReady && backgroundReadsAllowed() && !api.writeInFlight && S.refreshMode !== 'powersave' &&
      !enterT && S.page === page && (page === 'apps' || (page === 'stats' && S.aseg === 'dpi' && !statsEntryPending));
  }
  if (!visible() || !(S.self && S.self.enabled === true || S.studio && S.studio.capture && S.studio.capture.capture_requested === true)) return;
  if (dpiRead && dpiRead.gen === gen && dpiRead.rev === rev) return;
  return loadDpiState().then(function () {
    if (timers !== slowT || gen !== api.writeGen || rev !== S.hotspotRev || session !== S.dpiSession || !visible()) return;
    if (page === 'apps') paintAppsObservation();
    else paintDpi(true);
  });
}
function startSlowPolls() {
  stopSlowPolls();
  if (!backgroundReadsAllowed()) return;
  warmVector();
  startFreshTick();
  slowT = [setInterval(refreshActiveDpi, 5000),
    setInterval(function () { if (!document.hidden) loadAlerts(); }, 60000),
    setInterval(function () { if (!document.hidden) loadOffload(); }, 60000),
    setInterval(function () { if (!document.hidden && S.page !== 'apps' && S.page !== 'stats') loadDpiState().then(paintAppsDot); }, 25000),
    setInterval(function () { if (!document.hidden && S.page === 'devices') { loadOnlineHours(); loadUsage(); } }, 600000),
    setInterval(function () { if (reportsReady && !document.hidden && S.page === 'stats' && S.aseg === 'stats') { refreshBilling(true); } }, 300000)];
}
document.addEventListener('visibilitychange', function () {
  if (hncControlBlocked()) return;
  if (typeof v6OnVisibility === 'function') v6OnVisibility(document.hidden);
  if (document.hidden) {
    burstUntil = 0;
    if (S.limitChecks) refreshLimitChecks(true);
    stopSignalSheetPoll();
    clearTimeout(pollT); stopSSE(); stopSlowPolls();
  } else {
    if (S.booted && S.connected) {
      if (isSignalSheetOpen()) startSignalSheetPoll();
      // 后台收到的响应可能先更新了内存，TTL 也可能已过。按上次实际绘制的行核对。
      if (S.page === 'devices' && S.renderedDeviceShape && S.renderedDeviceShape !== shapeOf(true)) renderDevList(false, { entering: true });
      if (S.pendingEntry === S.page || (S.page === 'stats' && statsEntryPending)) onEnter(S.page);
      else {
        if (reportsReady && S.page === 'stats' && S.aseg === 'stats' && billingNeedsRead()) refreshBilling(true);
        refreshObservationAge();
      }
      startSlowPolls();
      if (S.dpiReadAt && Date.now() - S.dpiReadAt >= 5000) refreshActiveDpi();
      schedulePoll(0); loadAlerts(); startSSE();
    }
    else if (!booting) { boot(true); }
  }
});

/* ═════════════════════ 启动 ═════════════════════
 * 旧版 bug: health 失败后重试成功只恢复了设备轮询, 配置/能力/告警/offload 全停在默认值。
 * 这里 boot() 每次都走完整初始化。 */
var booting = null, restartPending = false, rollbackReadSeq = 0;
// 直接使用管理器本机桥接。后端已停止时仍能读取状态和恢复服务。
var controlBusy = false, controlPaused = false;
function hncControlBlocked() { return controlBusy || controlPaused || !!S.logoutNotice; }
function logoutCurrentSession() {
  if (S.logoutPending) return Promise.resolve(false);
  S.logoutPending = true;
  // 在同一层历史记录里展示进度和结果，避免上一个弹窗迟到的 popstate 关闭告警。
  sheet('<h3 role="status">正在退出…</h3>', { kind: 'logout-pending' });
  var releaseBack = holdModalBack();
  function closePending() { if ($('#sheet').dataset.kind === 'logout-pending') closeSheet(0); }
  function returnToPair() { leaveModalPage('/pair'); }
  return api.post('/api/logout', {}).then(function (r) {
    if (!r || r.ok !== true) throw HttpError(r && r.error || '未收到退出确认', 200, r);
    releaseBack();
    invalidateDpiSession('已退出登录');
    closePending();
    returnToPair();
    return true;
  }).catch(function (e) {
    releaseBack();
    var body = e && e.body;
    if (body && body.error === 'revoke_persist_failed') {
      // 服务端已清除本机 Cookie。暂停会话轮询，避免并发 401 抢在告警前跳转。
      S.logoutNotice = true;
      invalidateDpiSession('当前会话已停用');
      clearTimeout(pollT); stopSSE(); stopSlowPolls();
      if (typeof v6OnVisibility === 'function') v6OnVisibility(true);
      sheet('<h3>当前会话已停用</h3><div class="note warn">' +
        esc(body.detail || '撤销记录未能保存，重启后会话可能恢复。请在本机检查存储并重试撤销。') +
        '</div><button type="button" class="btn pri wide press" data-close>前往配对</button>',
        { kind: 'logout-warning', onClose: returnToPair });
    } else {
      S.logoutPending = false;
      closePending();
      toast('退出未确认，请重试 · ' + errText(e), 'err');
    }
    return false;
  });
}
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
  invalidateDpiSession('本机服务正在切换');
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
function restartService(button) {
  if (!backgroundReadsAllowed() || restartPending) return toast('请等待后端重新连接', 'warn');
  var session = S.dpiSession;
  return confirmSheet('重启 HNC 服务？', '将停止后台服务并清理运行中的规则，保留已保存的配置。清理失败时不会自动重启，请在本机查看服务日志。', '重启').then(function (ok) {
    if (!ok || session !== S.dpiSession || !backgroundReadsAllowed() || restartPending) return;
    restartPending = true;
    return busyWhile(button, api.action('restart_service', {}, { timeout: 20000, maxTime: 18 })).then(function () {
      if (session !== S.dpiSession || hncControlBlocked()) { restartPending = false; return; }
      // 后端只确认已提交。保留页面，用断线时的初始化流程验证连接并重读全部数据。
      S.booted = S.connected = false;
      S.bootErr = '';
      stopSSE(); stopSlowPolls();
      invalidateDpiSession('等待后端重新连接');
      if (typeof v6OnVisibility === 'function') v6OnVisibility(true);
      if (KSU) { secret = ''; secretAt = 0; }
      toast('已提交重启请求，正在等待后端重新连接…');
      schedulePoll(2000);
    }, function (err) {
      restartPending = false;
      if (session === S.dpiSession) toast(errText(err), 'err');
    });
  });
}
function boot(retry) {
  function stopped() { return document.hidden || hncControlBlocked(); }
  if (stopped()) return Promise.resolve();
  if (booting) return booting;
  var bootHealth = null, receiptSeq = ++rollbackReadSeq;
  S.cleanupView = (S.cleanupView || 0) + 1;
  S.booted = false;
  S.vectorRetryAt = 0;
  if (S.vectorSyncState === 'unsupported') S.vectorSyncState = 'unknown';
  if (retry) {
    S.bootErr = ''; S.connected = false;
    invalidateDpiSession('正在重新连接');
    if (S.page === 'devices') renderDevices(false);
    if (KSU) { secret = ''; secretAt = 0; }
  }
  var bootDevices = function (gen) {
    if (stopped()) return Promise.resolve();
    return loadDevices(gen).catch(function (e) {
      if (e && (e.status === 401 || e.status === 403)) throw e;
      return S.devices;
    });
  };
  var bootLiveDevices = function () {
    return loadLiveAndDevices(undefined, stopped, { fallback: bootDevices });
  };
  var legacyBootChain = function () {
    if (stopped()) return Promise.resolve();
    return api.get('/api/health', null, { timeout: 6000 }).then(function (h) {
      if (stopped()) return;
      if (h && typeof h === 'object') S.lastHealth = h;
      bootHealth = h || {};
      return Promise.all([bootLiveDevices(), loadConfig().catch(function () {}), loadCaps(), loadTemplates(), loadAppLimits()]);
    });
  };
  var fastBootChain = function () {
    if (S.vectorSyncState === 'unsupported' || typeof loadVectorSync !== 'function') return legacyBootChain();
    return loadVectorSync({ boot: 1, devices: 1 }).then(function (sr) {
      if (stopped()) return;
      var g = sr.got || {};
      var raw = sr.raw || {};
      if (raw.health && Object.prototype.hasOwnProperty.call(raw.health, 'rollback')) bootHealth = raw.health;
      else if (Object.prototype.hasOwnProperty.call(raw, 'rollback')) bootHealth = raw;
      var rest = [];
      if (!g.live) rest.push(g.fullDevices ? loadLive() : bootLiveDevices());
      if (!g.cfg) rest.push(loadConfig().catch(function () {}));
      if (!g.caps) rest.push(loadCaps());
      if (!g.templates) rest.push(loadTemplates());
      if (!g.appLimits) rest.push(loadAppLimits());
      return Promise.all(rest).then(function () {
        return g.fullDevices || !g.live ? S.devices : bootDevices();
      });
    }, function (err) {
      if (err && (err.status === 0 || err.status === 401 || err.status === 403)) throw err;
      if (!err || !err.isVectorSyncUnsupported) { S.vectorSyncState = 'supported'; S.vectorRetryAt = Date.now() + 15000; }
      return legacyBootChain();
    });
  };
  booting = fastBootChain().then(function () {
    if (stopped()) return;
    if (!S.connected) throw new Error('未能确认当前连接状态');
    S.booted = true; S.bootErr = '';
    checkBootRollback(bootHealth, receiptSeq);
    if (typeof paintUpdateNotice === 'function') paintUpdateNotice();
    if (typeof syncFeaturePanel === 'function') syncFeaturePanel(true);
    $('#mode-pill').hidden = false; $('#mode-pill').textContent = IS_LOCAL ? '本机' : '远程';
    if (typeof rebindHyaliteTargets === 'function' && !window.Hyalite) rebindHyaliteTargets(null, false, true);
    RENDER[S.page](!retry); onEnter(S.page);
    if (isSignalSheetOpen()) startSignalSheetPoll();
    setTimeout(function () {
      ORDER.forEach(function (pName, idx) {
        if (pName !== S.page) {
          setTimeout(function () {
            var pg = $('#p-' + pName);
            if (backgroundReadsAllowed() && pg && !pg.firstElementChild) RENDER[pName](false);
          }, (idx + 1) * 90);
        }
      });
    }, 220);
    loadAlerts(); loadOffload();
    // 设备和分析页已由 onEnter 加载本页所需的数据。
    startSlowPolls(); startSSE();
    if (typeof v6BootInit === 'function') v6BootInit();
    loadEncdns().then(function (e) { if (e) S.devices.forEach(function (x) { if (S.open[x.mac] || S.sel === x.mac) refreshCard(x.mac); }); });   // 设备卡的按设备加密 DNS
    loadAlertConfig().then(paintUsage, paintUsage);
    if (retry || restartPending) toast('已连接 HNC 后端');
    restartPending = false;
  }).catch(function (e) {
    if (hncControlBlocked()) return;
    S.connected = false; S.bootErr = errText(e); stopSSE(); stopSlowPolls();
    invalidateDpiSession('已断开连接，等待重新读取');
    if (typeof v6OnVisibility === 'function') v6OnVisibility(true);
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
if (typeof syncFocusSearch === 'function') syncFocusSearch();
$$('.page').forEach(function (p) { p.classList.toggle('on', p.getAttribute('data-page') === S.page); });
function startPanel() {
  controlBusy = false;
  if (document.hidden) return;
  RENDER[S.page](true);
  if (S.page === 'vector' && vectorPlaceholder) onEnter('vector');
  if (S.page === 'settings' && !window.HNCSettingsPanel) requestSettingsPanel();
  boot(false);
}
if (typeof navSync === 'function') navSync();
layoutLens(); syncTab(S.page, true);
// 底栏采用实时页面背景，壁纸窗口由独立渲染器管理。
if (typeof rebindHyaliteTargets === 'function') rebindHyaliteTargets(null, false);
onMQChange(wideMQ, function () { RENDER[S.page](false); scheduleWpSceneSync(); });
addEventListener('resize', function () { layoutLens(); syncTab(S.page, true); placeSegs(document); drawSpark(); scheduleWpSceneSync(); });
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
function checkBootRollback(health, seq) {
  // 聚合快照通常只有 healthy 布尔量。仅在本次连接建立后补读一次，不阻塞启动或周期轮询。
  var session = S.dpiSession;
  Promise.resolve().then(function () {
    return health || api.get('/api/health', null, { timeout: 6000 });
  }).then(function (h) {
    if (seq !== rollbackReadSeq || session !== S.dpiSession || !S.booted || !S.connected || hncControlBlocked()) return;
    if (h && Object.prototype.hasOwnProperty.call(h, 'rollback')) showRollbackBanner(h.rollback, h.version_code);
  }).catch(function () { /* 回滚提示不可用不影响已验证的连接。 */ });
}
function rollbackBannerText(rb, runtimeCode) {
  var bad = rb.from_name || rb.from;
  var head = '检测到 ' + (bad && bad !== 'unknown' && bad !== '0' ? 'v' + bad : '新版本') + ' 启动失败。';
  if (rb.action === 'recorded_only') return head + '自动回滚已关闭，本次只记录未回滚。';
  if (rb.action === 'no_snapshot') return head + '没有可用快照，无法自动退回。';
  var code = /^0*[1-9]\d{0,8}$/;
  if (rb.action !== 'rolled_back' || !code.test(rb.from) || !code.test(rb.to) || Number(rb.to) === Number(rb.from)) {
    return head + '回滚结果未确认，请核对运行版本和配置。';
  }
  if (code.test(runtimeCode) && Number(runtimeCode) !== Number(rb.to)) {
    return head + '运行版本与回滚记录不一致，回退结果未确认。请核对版本和配置。';
  }
  var target = 'v' + (rb.to_name || rb.to);
  var current = rb.pinned && code.test(runtimeCode) && Number(runtimeCode) === Number(rb.to) ? '已固定运行 ' + target : '记录显示已退回 ' + target;
  var text = head + current + '，管理器可能仍显示安装版本。';
  var reason = String(rb.reason || '').split(/\s+/);
  if (reason.indexOf('config_restore=skipped') >= 0) return text + '跳过了配置恢复，保留了原有配置。';
  if (reason.indexOf('config_restore=absent') >= 0) return text + '没有配置快照，请核对配置。';
  if (reason.indexOf('config_restore=restored') >= 0) return text + '已恢复配置快照。';
  return text + '记录未注明配置恢复结果，请核对配置。';
}
function showRollbackBanner(rb, runtimeCode) {
  var old = document.getElementById('rollback-banner');
  if (old) old.remove();
  if (!rb || !rb.rolled || rb.acknowledged) return;
  var bar = document.createElement('div');
  bar.id = 'rollback-banner';
  bar.setAttribute('role', 'status');
  bar.style.cssText = 'position:sticky;top:0;z-index:900;background:#5a3a00;color:#ffd79a;' +
    'padding:10px 14px;font-size:13px;line-height:1.6;display:flex;gap:10px;align-items:center;flex-wrap:wrap';
  var txt = document.createElement('span');
  txt.style.cssText = 'flex:1 1 180px;min-width:0;overflow-wrap:anywhere';
  txt.textContent = rollbackBannerText(rb, runtimeCode);
  var btnCss = 'padding:4px 14px;border:0;border-radius:6px;background:#ffd79a;color:#3a2a00;cursor:pointer';
  var diagBtn = document.createElement('button');
  diagBtn.textContent = '导出诊断包';
  diagBtn.setAttribute('data-act', 'debug-bundle');   // 走全局点击分发(settings.js debugBundle)
  diagBtn.style.cssText = btnCss;
  var okBtn = document.createElement('button');
  // 旧服务无法绑定具体回执，只允许在当前页面隐藏，避免误确认后来的回退。
  var recordID = typeof rb.record_id === 'string' ? rb.record_id : '';
  okBtn.textContent = recordID ? '知道了' : '本次隐藏';
  okBtn.style.cssText = btnCss;
  okBtn.onclick = function () {
    if (okBtn.disabled || bar !== document.getElementById('rollback-banner')) return;
    if (!recordID) { bar.remove(); return; }
    okBtn.disabled = true;
    api.post('/api/rollback_ack', {record_id:recordID}).then(function (reply) {
      if (!reply || reply.acknowledged !== true || reply.record_id !== recordID) throw new Error('未收到回滚确认，请重试');
      if (bar !== document.getElementById('rollback-banner')) return;
      rollbackReadSeq++;
      bar.remove();
    }).catch(function (e) {
      okBtn.disabled = false;
      if (bar !== document.getElementById('rollback-banner')) return;
      toast(errText(e), 'err');
      if (e && e.status === 409) checkBootRollback(null, ++rollbackReadSeq);
    });
  };
  bar.appendChild(txt); bar.appendChild(diagBtn); bar.appendChild(okBtn);
  var body = document.body || document.documentElement;
  body.insertBefore(bar, body.firstChild);
}

/* One pressure spring per touched element. Native controls, long press and
   scroll arbitration still own the pointer. Layout and hit targets stay
   fixed on refracting surfaces and list rows throughout a gesture. */
(function bindPressure() {
  var active, live = new Set(), passive = { passive: true, capture: true };
  var reduceGlass = matchMedia('(prefers-reduced-transparency: reduce)');
  var root = document.documentElement;
  var off = new MutationObserver(function () {
    live.forEach(function (p) {
      if (!fxOn('press') || lowFx() || motionTheme() !== p.mode) clear(p);
    });
  });
  var releases = {
    liquid: { k: 625, c: 27 }, alpha2: { k: 595, c: 32 },
    frosted: { k: 575, c: 48 }, cyber: { k: 1780, c: 84 }, default: { k: 1550, c: 79 }
  };
  var compression = { k: 1900, c: 83 };
  function clear(p) {
    if (active === p) active = null;
    p.spring.stop();
    live.delete(p);
    if (!live.size) off.disconnect();
    if (p.el._hncContact === p) delete p.el._hncContact;
    p.el.removeAttribute('data-pressure');
    ['--contact-load', '--contact-u', '--contact-v', '--contact-lens',
     '--contact-translation', '--contact-scale'].forEach(function (name) {
      p.el.style.removeProperty(name);
    });
  }
  function kind(el) {
    if (el.matches('.hbtn,.device-actions button,.dd-btn,.sig-pill,.sample,#device-finder')) return 'cap';
    if (el.matches('.dev-h,.row-h,.card-h,.dfold-h,.scard-h,.row,[data-tool],.v6-app-row,.hbar,.dd-menu button,.disc-entry,.dg,.v6-dev-banner-l,.v6-dev-banner-r,.cn,[data-apps-host-jump]')) return 'row';
    if (el.matches('.search,.box')) return 'field';
    if (el.matches('.bcol')) return 'bar';
    if (el.matches('.qpill')) return 'pill';
    return 'key';
  }
  function create(el, mode) {
    var liquid = mode === 'liquid';
    var p = { el: el, mode: mode, kind: liquid ? kind(el) : 'key' };
    // Reuse the existing displacement maps only on the control in contact.
    // No screenshot, live-list filter or additional WebGL context is needed.
    if (p.kind === 'cap' && !root.hasAttribute('data-optics-lite') &&
        !reduceGlass.matches && window.HNCLiquid && HNCLiquid.contactFilter) {
      var shape = el.matches('.hbtn,.sample,#device-finder') ? 'knob' : 'segment';
      if (HNCLiquid.contactFilter(shape)) p.lens = 'url(#hnc-fluid-' + shape + ')';
    }
    p.sync = function () {
      el.setAttribute('data-pressure', p.kind);
      if (p.lens) el.style.setProperty('--contact-lens', p.lens);
      paint(p.spring.x);
    };
    function paint(f) {
      if (!el.isConnected) return clear(p);
      var force = clamp(f, -.16, 1.08);
      if (liquid) {
        el.style.setProperty('--contact-load', force.toFixed(3));
        el.style.setProperty('--contact-u', p.u.toFixed(3));
        el.style.setProperty('--contact-v', p.v.toFixed(3));
      }
      if (p.kind !== 'key') return;
      var soft = mode === 'frosted' || mode === 'alpha2';
      var shift = liquid ? 1.7 : soft ? .62 : 0;
      var scale = liquid ? .049 : soft ? .023 : .008;
      var x = shift * p.u * force;
      var y = force * (mode === 'cyber' ? 1.3 : .55 + shift * p.v);
      var sx = 1 - force * Math.min(1,90 / p.rect.width) * scale;
      var sy = 1 - force * Math.min(1,60 / p.rect.height) * scale * (liquid ? 1.24 : 1);
      el.style.setProperty('--contact-translation', x.toFixed(2) + 'px ' + y.toFixed(2) + 'px');
      el.style.setProperty('--contact-scale', sx.toFixed(4) + ' ' + sy.toFixed(4));
    }
    p.spring = new Spring(compression, paint, function () { if (!p.spring.to) clear(p); });
    p.spring.eps = .003;
    el._hncContact = p;
    if (!live.size) off.observe(root, {attributes: true, attributeFilter: ['class','data-style','data-glass']});
    live.add(p);
    return p;
  }
  function aim(p, x, y) {
    p.u = clamp((x - p.rect.left) * 2 / p.rect.width - 1, -1, 1);
    p.v = clamp((y - p.rect.top) * 2 / p.rect.height - 1, -1, 1);
  }
  function release(e) {
    if (!active || (e.pointerId != null && e.pointerId !== active.id)) return;
    var p = active;
    active = null;
    var tap = e.type === 'pointerup' || e.type === 'keyup';
    var profile = p.mode === 'liquid' && FX.spring === 'bouncy' ? { k: 595, c: 23 } : releases[p.mode];
    // A tap can finish before the first frame. Give it enough initial speed
    // to be felt, while scroll cancellation settles without a second bounce.
    var kick = tap && p.spring.x < .35 ? Math.max(p.spring.v, (p.mode === 'liquid' ? 31 : 20) - p.spring.x * 24) : null;
    p.spring.go(0, tap ? kick : 0, tap ? profile : compression);
  }
  function start(e) {
    if (!fxOn('press') || lowFx() || e.isPrimary === false || e.button > 0) return;
    var key = e.type === 'keydown', mode = motionTheme(), liquid = mode === 'liquid';
    var target = evEl(e);
    if (!target || !target.closest || target.closest('textarea,select,.grab,.tabbar,[contenteditable=true],:disabled,[aria-disabled=true],.pending,[inert]')) return;
    if (target.closest('input') && (!liquid || key || !target.closest('.search,.box'))) return;
    if (liquid && target.closest('.toggle,.seg button,.appearance-range')) return;
    var el = target.closest('button,.press,[role=button],summary,a[href]' + (liquid ? ',.search,.box,.bcol' : ''));
    if (!el || (el._hncContact && !el._hncContact.spring)) return;
    var rect = el.getBoundingClientRect();
    // A device row can exceed 158px on a narrow screen as its badges wrap.
    if (!rect.width || !rect.height || (!liquid && rect.height > 158)) return;
    if (active) release({});
    var p = active = el._hncContact || create(el, mode);
    p.id = key ? e.key : e.pointerId;
    p.x = key ? rect.left + rect.width / 2 : e.clientX;
    p.y = key ? rect.top + rect.height / 2 : e.clientY;
    p.rect = rect;
    aim(p, p.x, p.y);
    p.sync();
    p.spring.go(1, null, liquid ? { k: 1670, c: 55 } : compression);
  }
  document.addEventListener('pointerdown', start, passive);
  document.addEventListener('pointermove', function (e) {
    if (!active || active.id !== e.pointerId) return;
    if (Math.hypot(e.clientX - active.x, e.clientY - active.y) > 10) return release(e);
    if (active.mode !== 'liquid') return;
    aim(active, e.clientX, e.clientY);
    // A held press sleeps at rest. Wake it only for a new contact position.
    if (!active.spring.raf) active.spring.go(1);
  }, passive);
  document.addEventListener('keydown', function (e) {
    if (!e.repeat && !e.altKey && !e.metaKey && !e.ctrlKey && (e.key === 'Enter' || e.key === ' ')) start(e);
  }, passive);
  document.addEventListener('keyup', function (e) {
    if (active && active.id === e.key) release(e);
  }, passive);
  window.addEventListener('pointerup', release, passive);
  window.addEventListener('pointercancel', release, passive);
  document.addEventListener('scroll', release, passive);
  function reset() { live.forEach(clear); }
  document.addEventListener('visibilitychange', reset);
  window.addEventListener('pagehide', reset);
  window.addEventListener('blur', reset);
})();

(function () {
  if (S.sel && S.devTab[S.sel] === 'conn' && (devBy(S.sel) || {}).online) refreshConnMini(S.sel);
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
        upInp.value = v > 0 ? String(presetUp(v)) : '';
        upInp.dispatchEvent(new Event('input', { bubbles: true }));
      }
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
      var kind = cc.getAttribute('data-cc-tog');
      var nextOn = !cc.classList.contains('on');
      cc.classList.toggle('on', nextOn);
      if (kind === 'sqm' || kind === 'appqos') {
        cc.classList.toggle(kind === 'sqm' ? 'sqm-on' : 'qos-on', nextOn);
        toggleQueue(dTarget, cc, kind, nextOn);
      } else if (kind === 'wl') {
        cc.classList.toggle('wl-on', nextOn);
        deviceWhitelist(dTarget, nextOn, cc);
      }
      return;
    }
  });
})();

/* === v5.33.1 Enhancement Layer 2: Dual RX/TX Bezier Sparkline, Filter Pills & Live Settings Search === */
(function(){
  'use strict';
  if (typeof S === 'undefined') return;

  /* ── 新增状态字段：上行历史曲线、快捷胶囊筛选、液态阀门松手即生效、设置页搜索 ── */
  S.qpill = S.qpill || 'all';
  S.lccAutoApply = S.lccAutoApply !== false;
  S.setQ = S.setQ || '';

  // 切换模拟状态时清空信号采样。
  var _lastLiveSim = null;
  var _origApplyLive = window.applyLive;
  if (typeof _origApplyLive === 'function') {
    window.applyLive = function(l) {
      var curSim = Boolean((l && (l.sim || l.sim_active)) || (S.sim && S.sim.enabled));
      if (_lastLiveSim !== null && _lastLiveSim !== curSim && typeof clearSignalClientHistory === 'function') {
        clearSignalClientHistory();
      }
      _lastLiveSim = curSim;
      return _origApplyLive.apply(this, arguments);
    };
  }

  /* ── 2. 增强 visibleDevs 与快捷筛选胶囊栏 (.quick-pills) ── */
  function injectQuickPills() {
    var fusion = fusionLayout();
    if (focusLayout()) {
      paintFocusRoster();
      if (!fusion) return;
    }
    var pills = deviceViewCounts(S.filter);
    var bar = $('#qpill-bar');
    if (fusion) {
      if (!bar) return;
      // The last slot also shows a less common view chosen in the sheet.
      // Keep its button mounted so the selection spring and keyboard focus
      // survive count updates, searching and changes of time range.
      var tail = S.qpill === 'sqm' || S.qpill === 'rmac' ? S.qpill : 'blocked';
      pills = pills.filter(function (p) {
        return p[0] === 'all' || p[0] === 'online' || p[0] === 'shaped' || p[0] === tail;
      });
    }
    if (!bar) {
      var searchEl = $('#p-devices .search');
      if (!searchEl) return;
      searchEl.insertAdjacentHTML('afterend','<div class="quick-pills" id="qpill-bar" role="group" aria-label="筛选设备"></div>');
      bar=$('#qpill-bar');
    }
    // The server-state template contains only the empty mount point. This
    // presenter owns the six labels and updates their counts below. Keep
    // focus, pointer capture and the moving lens through full-page morphs.
    if (!bar.hasAttribute('data-keep')) bar.setAttribute('data-keep', '');
    if (bar.childElementCount!==pills.length) {
      bar.innerHTML=pills.map(function(p) {
        return '<button type="button" class="qpill press" data-qpill="'+p[0]+'">'+
          '<span class="qpill-fill" aria-hidden="true"></span>'+(fusion ? '<span class="qpill-label"></span>' : p[1])+'<b></b></button>';
      }).join('');
    }
    var previous=bar.querySelector('.qpill.on');
    var animate=previous && previous.dataset.qpill!==S.qpill &&
      motionTheme()==='liquid' && motionOn() && !lowFx() && fxOn('press');
    var start=animate && previous.firstElementChild.getBoundingClientRect();
    pills.forEach(function(p,i){
      var title=(p[0]==='sqm'?'低延迟优先或应用分流':p[1])+' '+p[2]+' 台';
      var btn=bar.children[i], selected=S.qpill===p[0];
      if (fusion && btn.dataset.fusionView !== p[0]) {
        btn.dataset.fusionView = btn.dataset.qpill = p[0];
        setReading(btn.children[1], p[0] === 'sqm' ? '优先/分流' : p[0] === 'rmac' ? '随机 MAC' : p[1]);
      }
      if (btn.title!==title) {
        btn.setAttribute('aria-label',title);
        btn.title=title;
        setReading(btn.lastElementChild,p[2]);
      }
      if (btn.getAttribute('aria-pressed')!==String(selected)) {
        btn.classList.toggle('on',selected);
        btn.setAttribute('aria-pressed',String(selected));
      }
    });
    if (window.HNCLiquid) HNCLiquid.observeFilters(bar);
    if (animate && start.width && window.HNCLiquid) {
      var selected=bar.querySelector('.qpill.on');
      if (!selected) return;
      var box=HNCLiquid.sweep(bar,selected.firstElementChild,start);
      if (!box.width) return;
      var rail=bar.getBoundingClientRect();
      if (box.left<rail.left || box.right>rail.right) {
        bar.scrollBy({left:box.left<rail.left?box.left-rail.left-4:box.right-rail.right+4,behavior:'smooth'});
      }
    }
  }

  var _origRenderDevices = window.renderDevices;
  window.renderDevices = function(anim1) {
    _origRenderDevices(anim1);
    injectQuickPills();
    if (typeof scheduleWpSceneSync === 'function') scheduleWpSceneSync();
  };

  var _origRenderDevList = window.renderDevList;
  window.renderDevList = function(animate, options) {
    _origRenderDevList(animate, options);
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

  /* ── 6. 增强设置页：顶部实时搜索过滤框 (#set-q)，跨 12 张折叠卡片秒搜 ── */
  // HTTP 下两段脚本独立加载。只替换护航行，避免中断其他卡片中的输入或重复发出读取请求。
  refreshVectorSettings = function () {
    var card = $('#p-settings [data-foldkey="scard-v6"]');
    if (!card || !window.HNCSettingsPanel || hncControlBlocked()) return;
    var rows = $('.scard-rows', card), privacy = $('[data-vector-privacy]', card);
    if (rows) rows.innerHTML = HNCSettingsPanel.vectorRows();
    if (privacy && typeof v6SettingsPrivacyLabel === 'function') privacy.textContent = v6SettingsPrivacyLabel();
    if (S.setQ) applySetSearch();
  };
  function applySetSearch() {
    var q = (S.setQ || '').trim().toLowerCase();
    var rack = $('#p-settings .tool-rack'), empty = $('#set-empty');
    var terms = {radio:'锁频 锁频段 锁频点 锁小区 锁pci 基站 邻区 频段锁定 小区锁定 信号 5g偏好 时延 4g切换 5g切换',notify:'消息 通知栏 提醒 shell',hotspot:'usb共享 usb自动共享 rps 热点增强 共享',look:'外观主题 自定义 强调色 配色 壁纸 深色 浅色 液态玻璃 标准布局 聚焦布局 融合布局 分层玻璃 全域玻璃 毛玻璃 极简精密 赛博机甲 初代玻璃 alpha2'};
    if (rack) {
      rack.classList.toggle('searching', !!q);
      $$('[data-tool]',rack).forEach(function (b) {
        b.hidden = !!q && (b.textContent + terms[b.dataset.tool]).toLowerCase().replace(/\s/g,'').indexOf(q.replace(/\s/g,'')) < 0;
      });
      rack.hidden = !rack.querySelector('button:not([hidden])');
    }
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
    syncSetFoldLabel();
    if (empty) empty.hidden = !q || !rack || !rack.hidden || !!$('#p-settings .scard:not([hidden])');
  }
  document.addEventListener('input', function(e) {
    if (e.target && e.target.id === 'app-q') {
      S.appQ = e.target.value;
      var sub = $('#apps-sub');
      if (sub && S.appsSub === 'active') {
        morph(sub, appsSub());
        placeSegs(sub);
      }
    }
  });

  // 某些全屏 WebView 上报 0，而其他宿主已经避让了状态栏。仅在本机设置顶端留白下限。
  var topInsets = ['0', '24', '32', '40', '48'];
  var topInset = LS.get('hnc6.top_inset', '0');
  function setTopInset(value) {
    topInset = topInsets.indexOf(value) < 0 ? '0' : value;
    if (topInset === '0') document.documentElement.style.removeProperty('--hnc-top-min');
    else document.documentElement.style.setProperty('--hnc-top-min', topInset + 'px');
  }
  setTopInset(topInset);
  document.addEventListener('change', function (e) {
    if (e.target && e.target.id === 'top-inset') {
      setTopInset(e.target.value);
      LS.set('hnc6.top_inset', topInset);
    }
  });
  var _origRenderSettings = window.renderSettings;
  if (typeof _origRenderSettings === 'function') {
    window.renderSettings = function(anim1) {
      var wasFocused = document.activeElement && document.activeElement.id === 'set-q';
      var selStart = wasFocused ? document.activeElement.selectionStart : null;
      var selEnd = wasFocused ? document.activeElement.selectionEnd : null;
      _origRenderSettings(anim1);
      var look = $('#p-settings [data-foldkey="scard-look"] .scard-rows');
      if (look && !$('#top-inset')) {
        look.insertAdjacentHTML('beforeend',
          '<label class="row"><span class="tx"><span class="t">顶部安全区</span><span class="s" style="display:block">状态栏挡住按钮时，调高最小留白。仅此浏览器生效。</span></span>' +
          '<span class="box"><select id="top-inset" aria-label="顶部安全区">' + topInsets.map(function (v) {
            return '<option value="' + v + '"' + (v === topInset ? ' selected' : '') + '>' + (v === '0' ? '自动' : v + ' px') + '</option>';
          }).join('') + '</select></span></label>');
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
      var next = qp.getAttribute('data-qpill');
      if (next === S.qpill) return;
      S.qpill = next;
      // Choose either stagger or FLIP for this update. Never move a
      // header and its parent card independently in the same frame.
      renderDevList(fxOn('list') && !lowFx() && !(S.scrollBusyUntil > performance.now()));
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
  else if (reportRoute(S.page)) RENDER[S.page](false);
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

  /* ── 1. 背景壁纸引擎（内置高折射 SVG 壁纸 + 本地图片压缩导入 + URL + 景深模糊/护眼遮罩） ── */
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
  var savedBlur = LS.get('hnc6.wp_blur', null);
  S.wpBlurManual = savedBlur != null;
  S.wpBlur = S.wpBlurManual ? num(savedBlur, 0) : defaultWpBlur();
  S.wpDim = num(LS.get('hnc6.wp_dim', '12'), 12);
  S.wpAutoNight = LS.get('hnc6.wp_night', '1') !== '0';
  // v5.36.0: 默认启用无界自适应排版 ('adaptive')，消除实心白底膏药胶囊；用 wp_text_v2 平滑升级旧缓存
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
    r.toggleAttribute('data-wp-texture', !!(tones && tones.texture));
    if (vivid) r.setAttribute('data-wp-vivid', '1');
    else r.removeAttribute('data-wp-vivid');
    if (persist) {
      try {
        LS.set('hnc6.wp_tones', topT + ',' + midT + ',' + botT);
        LS.set('hnc6.wp_vivid', vivid ? '1' : '0');
        LS.set('hnc6.wp_texture', tones && tones.texture ? '1' : '0');
      } catch (_) {}
    }
  }

  // Use the same cover crop already read for the header and material grid.
  // A second canvas read here used to stall the compositor on every input.
  function sampleImageTonesAndVivid(d) {
    var W = 32, H = 64;
    var sumMid = 0, nMid = 0, sumTop = 0, nTop = 0, sumBot = 0, nBot = 0;
    var darkTop = 0, darkMid = 0;
    // Adjacent luminance changes in the visible crop, independent of saturation.
    var last = new Float32Array(W), edges = 0, left;
    var sumSat = 0, vividCnt = 0, totPx = W * H;
    for (var y = 0; y < H; y++) {
      for (var x = 0; x < W; x++) {
        var idx = (y * W + x) * 4;
        var r8 = d[idx], g8 = d[idx + 1], b8 = d[idx + 2];
        var lum = 0.2126 * r8 + 0.7152 * g8 + 0.0722 * b8;
        if (x && Math.abs(lum - left) > 55) edges++;
        if (y && Math.abs(lum - last[x]) > 55) edges++;
        last[x] = left = lum;
        var mxC = Math.max(r8, g8, b8), mnC = Math.min(r8, g8, b8);
        var sat = mxC > 12 ? (mxC - mnC) / mxC : 0;
        sumSat += sat;
        if (sat > 0.48 && mxC > 60 && lum > 25 && lum < 238) vividCnt++;
        if (y < H/4) { sumTop += lum; nTop++; if (lum < 95) darkTop++; }
        else if (y < 3*H/4) { sumMid += lum; nMid++; if (lum < 95) darkMid++; }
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
      texture: edges > (2 * totPx - W - H) * .17,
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

  /* Keep one decoded wallpaper and at most two working rasters. The layer
     being painted is never the one currently behind the glass. Each slider
     frame has one producer shared by CSS, colour sampling and the GPU. */
  var _wpLayers = null, _wpActiveIdx = 0, _wpHasReadyLayer = false, _wpWasActive = null;
  var _wpLoadSeq = 0, _wpSwapFrame = 0, _wpCurKey = '', _wpCurRawSrc = '', _wpSourceReady = false, _wpTainted = false;
  var _wpOriginal = null, _wpThumbCv = null, _wpPadCv = null, _wpThumbBaseBytes = null;
  var _wpVisibleRaster = null, _wpVisibleRadius = 0;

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

  function blurRadius(b) {
    if (!b || !_wpThumbCv) return 0;
    var w = window.innerWidth || 390, h = window.innerHeight || 844;
    // Preserve the short-side sizing of the original Alpha 2 material.
    // A manually chosen radius is measured in CSS px across all themes.
    if (S.style === 'alpha2' && !S.wpBlurManual) {
      return Math.max(1, b * Math.min(_wpThumbCv.width, _wpThumbCv.height) / clamp(Math.min(w, h),320,900));
    }
    return Math.max(.5,Math.round(b / Math.max(w/_wpThumbCv.width,h/_wpThumbCv.height) * 10) / 10);
  }

  // Lower frequencies need fewer samples. Keep a single downsampled
  // derivative, reused across nearby radii. The display, soft edge and
  // optical sampler all use the same resulting raster and cover crop.
  var _wpSoftBase;
  function blurSource(radius) {
    var step = radius >= 7 ? 4 : radius >= 2.8 ? 2 : 1;
    if (step === 1) return _wpThumbCv;
    var small = _wpSoftBase || (_wpSoftBase = document.createElement('canvas'));
    if (small._wpGeneration !== _wpLoadSeq || small._step !== step) {
      small.width = Math.max(1, Math.round(_wpThumbCv.width/step));
      small.height = Math.max(1, Math.round(_wpThumbCv.height/step));
      var ctx = small.getContext('2d', {alpha:false});
      ctx.imageSmoothingQuality = 'high';
      ctx.drawImage(_wpThumbCv,0,0,small.width,small.height);
      small._wpGeneration = _wpLoadSeq;
      small._step = step;
    }
    return small;
  }

  function paintWallpaperLayer(layer, radius) {
    var cv = layer.firstElementChild;
    if (!radius || _wpTainted) {
      if (cv) cv.hidden = true;
      return null;
    }
    try {
      if (!cv) cv = layer.appendChild(document.createElement('canvas'));
      cv.hidden = false;
      if (cv._wpGeneration === _wpLoadSeq && cv._wpRadius === radius) return cv;
      var source = blurSource(radius);
      var w = source.width, h = source.height;
      var sigma = radius * w / _wpThumbCv.width;
      if (cv.width !== w || cv.height !== h) { cv.width = w; cv.height = h; }
      var ctx = cv.getContext('2d', {alpha:false});
      if (canUseCanvasFilter()) {
        var pad = Math.max(4, Math.ceil(sigma * 2.5));
        var padded = drawClampedPadCanvas(source,w,h,pad);
        ctx.filter = 'none';
        ctx.drawImage(source,0,0);
        ctx.filter = 'blur(' + sigma.toFixed(2) + 'px)';
        ctx.drawImage(padded,-pad,-pad);
        ctx.filter = 'none';
      } else {
        if (!_wpThumbBaseBytes || _wpThumbBaseBytes.length !== 4*w*h) {
          _wpThumbBaseBytes = source.getContext('2d').getImageData(0,0,w,h).data;
        }
        var pixels = ctx.createImageData(w,h);
        pixels.data.set(_wpThumbBaseBytes);
        boxBlur3PassRGBA(pixels.data,w,h,Math.max(1,Math.round(sigma*.85)));
        ctx.putImageData(pixels,0,0);
      }
      cv._wpGeneration = _wpLoadSeq;
      cv._wpRadius = radius;
      return cv;
    } catch (_) {
      if (cv) cv.hidden = true;
      _wpTainted = true;
      return null;
    }
  }

  function sampleVisibleWallpaper(persist) {
    if (_wpTainted || !_wpVisibleRaster) return false;
    // Keep paper tints tied to the image crop throughout a blur gesture.
    // Only the moving labels and their veils need the newly softened pixels.
    var stamp = [_wpLoadSeq,innerWidth,innerHeight].join('/');
    if (!_wpAmbient || _wpAmbient.stamp !== stamp) {
      var raw = readWpCrop(_wpThumbCv);
      if (!raw) return false;
      _wpAmbient = {stamp:stamp, grid:raw.grid, sample:raw};
    }
    var visible = _wpVisibleRaster === _wpThumbCv ? _wpAmbient.sample : readWpCrop(_wpVisibleRaster);
    if (!visible) return false;
    _wpLabelSample = visible;
    _wpRawSceneGrid = visible.grid;
    rebuildEffectiveWpScene();
    if (S.wpId === 'custom' || (WP_PRESETS[S.wpId] && WP_PRESETS[S.wpId].rawSrc)) {
      setWpToneAttrs(sampleImageTonesAndVivid(_wpLabelSample.pixels),persist);
    } else if (PRESET_TONES[S.wpId]) {
      setWpToneAttrs(PRESET_TONES[S.wpId], persist);
    }
    return true;
  }

  function scheduleWallpaperCommit(blurPx) {
    if (!_wpSourceReady || !_wpCurRawSrc) return;
    var b = clamp(Math.round(num(blurPx,0)),0,24);
    cancelAnimationFrame(_wpSwapFrame);
    _wpSwapFrame = requestAnimationFrame(function () {
      _wpSwapFrame = 0;
      var layers = ensureWpLayers(), root = document.documentElement;
      if (!layers || !_wpSourceReady) return;
      var next = _wpHasReadyLayer ? 1 - _wpActiveIdx : 0;
      var layer = layers[next], previous = layers[1-next];
      var radius = blurRadius(b);
      if (_wpHasReadyLayer && previous._wpGeneration === _wpLoadSeq && _wpVisibleRadius === radius) {
        scheduleWpSceneSync();
        return;
      }
      var sourceChanged = !_wpHasReadyLayer || previous._wpGeneration !== _wpLoadSeq;
      var raster = paintWallpaperLayer(layer, radius);
      _wpVisibleRadius = radius;
      _wpVisibleRaster = _wpTainted ? null : raster || _wpThumbCv;
      if (!sampleVisibleWallpaper(sourceChanged)) {
        applyPresetOrFallbackWpScene(S.wpId, PRESET_TONES[S.wpId]);
      }
      styleWpLayer(layer,_wpTainted,b);
      if (_wpTainted) root.setAttribute('data-wp-css-blur','1');
      else root.removeAttribute('data-wp-css-blur');
      layer._wpGeneration = _wpLoadSeq;
      layer.style.backgroundImage = raster ? 'none' : 'url("' + escCssUrl(_wpCurRawSrc) + '")';
      layer.style.zIndex = '2';
      layer.style.opacity = '1';
      previous.style.zIndex = '1';
      previous.style.opacity = '0';
      if (previous._wpGeneration !== _wpLoadSeq) previous.style.backgroundImage = 'none';
      _wpActiveIdx = next;
      _wpHasReadyLayer = true;
      if (!root.hasAttribute('data-wp-ready')) {
        root.setAttribute('data-has-wp','1');
        root.setAttribute('data-has-wallpaper','1');
        root.classList.add('has-wallpaper');
        root.setAttribute('data-wp-text',S.wpTextMode === 'capsule' ? 'capsule' : 'adaptive');
      }
      // Keep the previous image visible while decoding. Notify appearance
      // observers on source changes, once per image, never per blur step.
      if (sourceChanged) root.setAttribute('data-wp-ready','1');
      if (window.HNCOptics) HNCOptics.wallpaper(_wpTainted ? '' : raster || _wpCurRawSrc,_wpOriginal);
      root.style.removeProperty('--wp-image');
      if (_wpWasActive !== true) {
        _wpWasActive = true;
        if (typeof refreshHyaliteTargets === 'function') refreshHyaliteTargets();
      }
      scheduleWpSceneSync();
    });
  }

  // On an orientation change post the new crop before the first full
  // frame. Keep coalescing size changes during a keyboard or inset slide.
  var _wpCropTimer, _wpWideCrop = innerWidth > innerHeight;
  function recropWallpaper() {
    if (!_wpSourceReady || _wpTainted || !_wpThumbCv) return;
    if (S.wpBlur && _wpVisibleRadius !== blurRadius(S.wpBlur)) {
      window.__hncUpdateWpBlurTex(S.wpBlur);
    } else if (sampleVisibleWallpaper(false)) {
      scheduleWpSceneSync();
      if (window.HNCOptics) HNCOptics.tune({});
    }
  }
  window.addEventListener('resize', function () {
    clearTimeout(_wpCropTimer);
    var wide = innerWidth > innerHeight;
    if (wide !== _wpWideCrop) {
      _wpWideCrop = wide;
      recropWallpaper();
    } else _wpCropTimer = setTimeout(recropWallpaper,120);
  });

  window.__hncUpdateWpBlurTex = scheduleWallpaperCommit;

  // A file chooser first has to decode the raw file, *before* it becomes
  // a wallpaper source. A later selection supersedes that stage as well.
  var wpImportSeq = 0;
  window.applyWallpaper = function(keepImport) {
    if (keepImport !== true) ++wpImportSeq;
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
      ++_wpLoadSeq; cancelAnimationFrame(_wpSwapFrame);
      _wpCurKey = ''; _wpCurRawSrc = ''; _wpSourceReady = false; _wpTainted = false;
      _wpHasReadyLayer = false; _wpOriginal = _wpThumbBaseBytes = _wpSoftBase = null;
      _wpVisibleRaster = null; _wpVisibleRadius = 0;
      r.removeAttribute('data-wp-ready');
      r.removeAttribute('data-has-wp');
      r.removeAttribute('data-has-wallpaper');
      r.removeAttribute('data-wp-blurred');
      r.removeAttribute('data-wp-css-blur');
      r.removeAttribute('data-wp-vivid');
      r.removeAttribute('data-wp-texture');
      r.classList.remove('has-wallpaper');
      r.removeAttribute('data-wp-text');
      r.removeAttribute('data-wp-tone');
      r.removeAttribute('data-wp-top');
      r.removeAttribute('data-wp-bot');
      r.style.removeProperty('--wp-image');
      clearWpSceneAll();
      if (window.HNCOptics && HNCOptics.wallpaper) HNCOptics.wallpaper('');
      var ls0 = ensureWpLayers();
      if (ls0) {
        for (var k = 0; k < ls0.length; k++) {
          ls0[k].style.opacity = '0';
          ls0[k].style.backgroundImage = 'none';
          if (ls0[k].firstElementChild) ls0[k].firstElementChild.remove();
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

    if (!_wpHasReadyLayer && S.wpId !== 'custom' && PRESET_TONES[S.wpId] && !WP_PRESETS[S.wpId].rawSrc) {
      setWpToneAttrs(PRESET_TONES[S.wpId], true);
      if (applyPresetToWpScene(S.wpId)) scheduleWpSceneSync();
    } else if (!_wpHasReadyLayer) {
      var cached = String(LS.get('hnc6.wp_tones', '') || '').split(',');
      var cachedVivid = LS.get('hnc6.wp_vivid', '0') === '1';
      if (cached.length === 3) {
        var cTones = { top: cached[0], tone: cached[1], bot: cached[2], vivid: cachedVivid, texture: LS.get('hnc6.wp_texture', '0') === '1' };
        setWpToneAttrs(cTones, false);
        if (!_wpRowLum) { seedWpSceneFromTones(cTones); scheduleWpSceneSync(); }
      } else if (PRESET_TONES[S.wpId]) {
        setWpToneAttrs(PRESET_TONES[S.wpId], false);
        if (!_wpRowLum) { applyPresetOrFallbackWpScene(S.wpId, PRESET_TONES[S.wpId]); scheduleWpSceneSync(); }
      }
    }

    var wpKey = S.wpId + '|' + rawSrc.length + ':' + rawSrc.slice(0, 64);
    if (_wpCurKey === wpKey && _wpCurRawSrc === rawSrc && _wpSourceReady) {
      window.__hncUpdateWpBlurTex(S.wpBlur);
      return;
    }

    _wpSourceReady = false;
    cancelAnimationFrame(_wpSwapFrame);
    var seq = ++_wpLoadSeq;
    decodeImgSrc(rawSrc).then(function (im) {
      if (seq !== _wpLoadSeq) return;
      _wpCurKey = wpKey;
      _wpCurRawSrc = rawSrc;
      _wpOriginal = im;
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
        tctx.getImageData(0, 0, 1, 1);
      } catch (_) {
        _wpTainted = true;
      }

      _wpSourceReady = true;
      scheduleWallpaperCommit(S.wpBlur);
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
      '<div class="note" style="margin-bottom:-2px">背景壁纸' + customBadge + '</div>' +
      '<div class="wp-presets">' + preBtns + '</div>' +
      '<div class="wp-actions">' +
        '<button type="button" class="btn sec press" data-act="wp-upload">导入本地图片</button>' +
        '<span class="note" style="margin:0;flex:1">图片保存在本机</span>' +
      '</div>' +
      '<div class="wp-sliders" id="wp-sliders"' + (hasWp ? '' : ' hidden') + '>' +
        '<div class="wp-mode-row"><span class="note" style="margin:0">标题背景</span>' +
          '<span class="wp-mode-pills">' +
            '<button type="button" class="wp-mpill press' + (S.wpTextMode !== 'capsule' ? ' on' : '') + '" data-wp-tmode="adaptive">自适应</button>' +
            '<button type="button" class="wp-mpill press' + (S.wpTextMode === 'capsule' ? ' on' : '') + '" data-wp-tmode="capsule">半透明</button>' +
          '</span></div>' +
        '<div class="wp-mode-row"><span class="note">背景景深模糊 · <span id="wp-blur-v">' + curBlur + ' px</span></span>' +
          '<button type="button" class="wp-mpill press' + (S.wpBlurManual ? '' : ' on') + '" data-wp-blur-follow aria-pressed="' + !S.wpBlurManual + '" aria-label="壁纸模糊随主题切换">随主题</button></div>' +
        appearanceRange('blur', '背景景深模糊', curBlur, 24) +
        '<div class="gx-step-bar" id="wp-blur" role="group" aria-label="背景景深模糊">' +
          '<button type="button" class="gx-btn press" data-wp-step="blur:-2" aria-label="减弱背景模糊">' + svgMinus + '</button>' +
          [[0, '0px'], [8, '8px'], [14, '14px'], [24, '24px']].map(function (it) {
            var on = curBlur === it[0];
            return '<button type="button" class="gx-btn press' + (on ? ' on' : '') + '" data-wp-blur="' + it[0] + '" aria-pressed="' + on + '">' + it[1] + '</button>';
          }).join('') +
          '<button type="button" class="gx-btn press" data-wp-step="blur:2" aria-label="增强背景模糊">' + svgPlus + '</button>' +
        '</div>' +
        '<div class="wp-mode-row wp-auto-night"><span class="note">深色模式下随壁纸亮度自动调暗</span>' +
          '<button type="button" class="toggle" data-wp-night role="switch" aria-label="夜间自动调暗壁纸" aria-checked="' + String(S.wpAutoNight) + '"></button></div>' +
        '<div class="note" style="margin-bottom:-2px">遮罩护眼浓度 · <span id="wp-dim-v">' + curDim + '%</span></div>' +
        appearanceRange('dim', '遮罩护眼浓度', curDim, 75) +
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
    if ($('#sheet #look-hex')) syncLookPicker();
    var hasWp = (S.wpId === 'custom' && !!S.wpCustom) || (S.wpId !== 'none' && !!WP_PRESETS[S.wpId]);
    $$('[data-wp-pick]').forEach(function(b) {
      b.classList.toggle('on', b.getAttribute('data-wp-pick') === S.wpId);
    });
    var sl = $('#wp-sliders');
    if (sl) sl.hidden = !hasWp;
  }

  /* ── 2. 纯数字带宽输入实时换算与一键清空（零闪烁 + 轮询脏值联动） ── */
  document.addEventListener('input', function (e) {
    var input = evEl(e), f = input && input.getAttribute && input.getAttribute('data-f');
    if (['down', 'up', 'delay', 'jitter', 'loss'].indexOf(f) < 0) return;
    var box = input.closest('[data-dev]') || input.closest('[data-side]');
    if (!box) return;
    syncDirtyBwControls(box);
    if (f !== 'down' && f !== 'up') placeSegs(input.closest('[data-foldkey]') || box);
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
    var imageKey = 'hnc6.wp_custom', idKey = 'hnc6.wp_id';
    for (var i = 0; i < tiers.length; i++) {
      var candidate = encodeWpAtTier(img, tiers[i][0], tiers[i][1]);
      if (!chosenUrl) chosenUrl = candidate;
      try {
        var previous = localStorage.getItem(imageKey);
        localStorage.setItem(imageKey, candidate);
        try {
          localStorage.setItem(idKey, 'custom');
        } catch (selectionError) {
          // Keep the old pair intact if even the new selection cannot fit.
          if (previous == null) localStorage.removeItem(imageKey);
          else localStorage.setItem(imageKey, previous);
          throw selectionError;
        }
        chosenUrl = candidate;
        savedTier = i;
        break;
      } catch (error) {
        // A blocked store will reject every size. Only retry for real quotas.
        if (!error || (error.name !== 'QuotaExceededError' && error.name !== 'NS_ERROR_DOM_QUOTA_REACHED')) break;
      }
    }
    _memLS[imageKey] = chosenUrl;
    _memLS[idKey] = 'custom';
    return { dataUrl: chosenUrl, tier: savedTier };
  }

  document.addEventListener('change', function(e) {
    var t = e.target;
    if (!t || t.id !== 'wp-file' || !t.files || !t.files[0]) return;
    var file = t.files[0], entry = ++wpImportSeq;
    if (/svg/i.test(file.type || '') || /\.svg$/i.test(file.name || '')) {
      toast('不支持 SVG 格式图片作为壁纸', 'warn');
      t.value = '';
      return;
    }
    var finishDecode = function(img, cleanupUrl) {
      try {
        if (entry !== wpImportSeq) return;
        var res = persistCustomWpWithQuotaRetry(img);
        _wpSourceReady = false;
        cancelAnimationFrame(_wpSwapFrame);
        lastClearLook = null;
        S.wpCustom = res.dataUrl;
        S.wpSessionOnly = res.tier < 0;
        S.wpId = 'custom';
        _wpCurKey = '';
        applyWallpaper();
        syncWpUi();
        if (res.tier === 0) toast('已应用自定义本地壁纸');
        else if (res.tier > 0) toast('本地存储空间较紧，已自动优化分辨率并保存壁纸');
        else toast('本地存储不可用，壁纸仅本次打开有效', 'warn');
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
        if (entry === wpImportSeq) toast('图片格式无法解析', 'err');
      };
      imgFast.src = tmpObjUrl;
    } else {
      var reader = new FileReader();
      reader.onerror = function() { if (entry === wpImportSeq) toast('无法读取图片', 'err'); };
      reader.onload = function(ev) {
        if (entry !== wpImportSeq) return;
        var img = new Image();
        img.onload = function() { finishDecode(img, ''); };
        img.onerror = function() { if (entry === wpImportSeq) toast('图片格式无法解析', 'err'); };
        img.src = ev.target.result;
      };
      reader.readAsDataURL(file);
    }
    t.value = '';
  });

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
      cancelAnimationFrame(_wpSwapFrame);
      if (S.wpId !== wid) lastClearLook = null;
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
      applyWallpaper(true);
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


  // 初始化壁纸与主题同步，并重新渲染当前页面以立即呈现纯数字带宽面板
  if (typeof applyTheme === 'function') applyTheme();
  applyWallpaper();
  if (S.page === 'devices') renderDevices(false);
  else if (S.page === 'settings') renderSettings(false);
  else if (reportsReady && S.page === 'stats' && S.aseg === 'dpi') {
    paintClients();
    paintIdent();
  }
})();
