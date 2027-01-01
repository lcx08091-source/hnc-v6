/* HNC WebUI · sheets.js —— 弹层: 打开/关闭(分主题可打断弹簧 + 共享元素展开)、亚像素跟手下拉与橡皮筋阻尼、确认框、告警列表 */
'use strict';

var sheetOnClose = null;

function sheetBodyEl() { return $('#sheet-body') || $('#sheet'); }
function sheetScrollBlocked(targetEl, sh) {
  var sb = $('#sheet-body');
  if (sb && sb.scrollTop > 0) return true;
  var el = targetEl && targetEl.nodeType === 1 ? targetEl : (targetEl && targetEl.parentElement ? targetEl.parentElement : null);
  var stop = sh || $('#sheet');
  while (el && el !== stop && el !== document.body && el !== document.documentElement) {
    if (el.scrollTop > 0) return true;
    el = el.parentElement;
  }
  return !!(stop && stop.scrollTop > 0);
}

/* 统一轻量模态历史栈控制器（供 #v6-scalpel-drawer 与 #sheet 共用，微任务合并防孤儿帧与误退 WebView） */
var _mh = { curDepth: 0, inFlight: false, pending: false, scheduled: false, timer: 0 };
function _mhModalFlags() {
  var sh = document.getElementById('sheet');
  var dr = document.getElementById('v6-scalpel-drawer');
  var sheetOpen = !!(sh && sh.classList.contains('show') && !SM.closing);
  var drawerOpen = (typeof V6 === 'object' && V6 && V6.scalpel && typeof V6.scalpel.open === 'boolean')
    ? V6.scalpel.open
    : !!(dr && dr.classList.contains('show') && !dr.hidden);
  return { sheetOpen: sheetOpen, drawerOpen: drawerOpen, target: (drawerOpen ? 1 : 0) + (sheetOpen ? 1 : 0) };
}
function _mhSyncRootClass() {
  var f = _mhModalFlags(), r = document.documentElement;
  if (r && r.classList) r.classList.toggle('modal-open', f.target > 0);
  return f;
}
function _mhClearFlight() {
  if (_mh.timer) { clearTimeout(_mh.timer); _mh.timer = 0; }
  _mh.inFlight = false;
  if (_mh.pending) {
    _mh.pending = false;
    syncModalHistory();
  }
  if (_mh.settle) {
    _mh.settle();
    _mh.settle = _mh.settled = null;
  }
}
// closeSheet 会在微任务中安排 history.go。若 onClose 立即导航，回退可能
// 取消这次跳转。先等调度，再等 popstate 或已有的 WebView 超时兜底。
function afterModalHistory(fn) {
  if (_mh.scheduled) {
    Promise.resolve().then(function () { afterModalHistory(fn); });
  } else if (_mh.inFlight) {
    if (!_mh.settled) _mh.settled = new Promise(function (resolve) { _mh.settle = resolve; });
    _mh.settled.then(function () { afterModalHistory(fn); });
  } else {
    fn();
  }
}
// 关闭弹窗后要离开应用时，直接用目标页替换刚关闭的那一层。部分
// WebView 在兜底定时器到期之后才执行 history.go，会取消已经发起的导航。
function leaveModalPage(url) {
  if (!_mh.inFlight && _mh.curDepth > 0 && typeof location.replace === 'function') {
    var target = _mhModalFlags().target;
    if (_mh.curDepth === target + 1) {
      _mh.curDepth = target;
      location.replace(url);
      return;
    }
  }
  afterModalHistory(function () { location.href = url; });
}
// 等待回执时允许手动收起进度框。暂缓主动回退，避免迟到的 popstate
// 误关下一张告警。浏览器自身的返回操作仍由 popstate 正常处理。
function holdModalBack() {
  _mh.holdBack = true;
  return function () {
    _mh.holdBack = false;
    syncModalHistory();
  };
}
function _mhFlush() {
  _mh.scheduled = false;
  var f = _mhSyncRootClass();
  if (!window.history || typeof window.history.pushState !== 'function') return;
  if (_mh.inFlight) {
    _mh.pending = true;
    return;
  }
  try {
    if (_mh.curDepth === 0 && f.target > 0 && window.history.state && (window.history.state.hncScalpel || window.history.state.hncModalDepth)) {
      _mh.curDepth = 1;
    }
  } catch (_) {}
  var delta = f.target - _mh.curDepth;
  if (delta > 0) {
    try {
      while (_mh.curDepth < f.target) {
        window.history.pushState({ hncModalDepth: _mh.curDepth + 1 }, '');
        _mh.curDepth++;
      }
    } catch (_) {}
  } else if (delta < 0) {
    if (_mh.holdBack) return;
    _mh.curDepth = f.target;
    _mh.inFlight = true;
    if (_mh.timer) clearTimeout(_mh.timer);
    _mh.timer = setTimeout(_mhClearFlight, 340);
    try {
      if (typeof window.history.go === 'function') window.history.go(delta);
      else window.history.back();
    } catch (_) {
      _mhClearFlight();
    }
  }
}
function syncModalHistory() {
  _mhSyncRootClass();
  if (_mh.scheduled) return;
  _mh.scheduled = true;
  Promise.resolve().then(_mhFlush);
}
window.__hncSyncModalHistory = syncModalHistory;

function sheetHeight(sh) {
  var height = sh.offsetHeight || 520;
  return motionTheme() === 'liquid' ? height : Math.max(260, height);
}

// A tap during the origin reveal reverses the same edge and translation.
// Cancelling first would briefly expose the full rectangular sheet.
function directSheetMorph(sh, open) {
  var a = sh && sh._morphAnim;
  if (!a || motionTheme() !== 'liquid' || !sheetFxOn() || a.playState === 'idle') return false;
  SM.open = open; SM.closing = !open;
  sh.classList.toggle('closing', !open);
  SM.h = sheetHeight(sh);
  if ((a.playbackRate > 0) !== open) {
    if (!open && !a.currentTime) {
      a.cancel();
      sh._morphAnim = null;
      SM.closing = false;
      clearSheetMotion(sh, $('#scrim'));
      return true;
    }
    a.playbackRate = open ? motionParams.speed : -motionParams.speed;
    a.play();
  }
  return true;
}

// If a shared-origin reveal is interrupted, inherit its displayed position
// before cancelling the compositor animation.
function takeSheetPosition(sh) {
  if (!sh || !sh._morphAnim) return;
  var y = 0, css = getComputedStyle(sh), edge = css.clipPath;
  try { y = new DOMMatrixReadOnly(css.transform).m42; } catch (_) {}
  sh._morphAnim.cancel();
  sh._morphAnim = null;
  if (motionTheme() === 'liquid') {
    SM.floor = Math.min(-20, y - 16);
    if (edge && edge !== 'none' && sheetFxOn()) {
      anim(sh, [{clipPath:edge}, {clipPath:'inset(0 round ' + css.borderRadius + ')'}],
        {duration:125, easing:'ease-out'});
    }
  }
  shSpring.set(y);
}
function sheetOpenFx(already) {
  var sh = $('#sheet'), sc = $('#scrim');
  if (directSheetMorph(sh, true)) return true;
  var resuming = !!(sh && (shSpring.raf || sh._morphAnim || sh.classList.contains('is-dragging')));
  takeSheetPosition(sh);
  if (!sh || !sheetFxOn()) {
    SM.open = false; SM.closing = false;
    shSpring.stop();
    clearSheetMotion(sh, sc);
    return false;
  }
  SM.closing = false;
  sh.classList.remove('closing', 'is-dragging');
  if (sc && !resuming) sc.style.transition = sc.style.opacity = '';
  SM.h = sheetHeight(sh);
  SM.open = true;
  var mor = !already && !resuming && fxOn('morph') && !lowFx() && morphFrom();
  if (mor) {
    sh.classList.add('is-spring');
    shSpring.stop();
    shSpring.x = shSpring.to = 0;
    shSpring.v = 0;
    sh.style.transform = 'translate3d(-50%,0,0)';
    void sh.offsetWidth;
    morphSheet(sh, mor);
    return true;
  }
  if (already && !resuming) {
    sh.classList.remove('is-spring');
    shSpring.set(0);
    sh.style.transform = 'translate3d(-50%,0,0)';
    return true;
  }
  sh.classList.add('is-spring');
  if (!resuming) {
    shSpring.set(Math.max(1, window.innerHeight - sh.offsetTop + 8));
  } else if (motionTheme() === 'liquid') paintSheetY(shSpring.x);
  shSpring.go(0, null, springP());
  return true;
}

function sheetCloseFx(v) {
  var sh = $('#sheet'), sc = $('#scrim');
  if (sh && SM.closing && (shSpring.raf || sh._morphAnim)) return true;
  if (directSheetMorph(sh, false)) return true;
  takeSheetPosition(sh);
  if (!sh || !SM.open || !sheetFxOn()) {
    SM.open = false; SM.closing = false;
    shSpring.stop();
    clearSheetMotion(sh, sc);
    return false;
  }
  SM.open = false;
  SM.closing = true;
  sh.classList.remove('is-dragging');
  sh.classList.add('closing', 'is-spring');
  SM.h = sheetHeight(sh);
  if (motionTheme() === 'liquid') paintSheetY(shSpring.x);
  else if (sc) sc.style.transition = sc.style.opacity = '';
  var outY = Math.max(SM.h, window.innerHeight - sh.offsetTop) + 12;
  // Stop once the leading edge has passed the viewport. The scrim still
  // owns touches until its own fade ends, including interrupted gestures.
  shSpring.go(outY, v || null, springP(), outY - 8);
  return true;
}

/* 共享元素展开: 记下刚点的那一行/按钮, 650ms 内打开的弹层从它的位置和大小"长"出来(禁止穿透命中超大父容器 .glass / #v6-host-list-card) */
var lastTap = null;
document.addEventListener('pointerdown', function (e) {
  var t0 = evEl(e);
  var el = t0 && t0.closest && t0.closest('.chip, .btn, .cn, .dg, .row, .sni-row, .v6-app-row, [data-v6-act], .client, .dev-h, .cc-tile, [data-act]');
  if (!el && t0 && t0.closest && motionTheme() === 'liquid') el = t0.closest('.hbtn, #sig-pill, [data-tool]');
  if (!el || el.id === 'v6-host-list-card' || el.classList.contains('glass') || el.classList.contains('scard') || (el.closest('#sheet') && !el.closest('.cn, .row, .dg, .btn, .v6-app-row, [data-v6-act]'))) { lastTap = null; return; }
  var r = el.getBoundingClientRect();
  if (r.height > Math.max(320, (window.innerHeight || 800) * 0.5)) { lastTap = null; return; }
  lastTap = { r: r, t: performance.now(), rad: parseFloat(getComputedStyle(el).borderRadius) || 14 };
}, true);

function morphFrom() { return lastTap && performance.now() - lastTap.t < 650 && lastTap.r.width > 20 ? lastTap : null; }
function morphSheet(sh, from) {
  if (sh._morphAnim) { try { sh._morphAnim.cancel(); } catch (_) {} sh._morphAnim = null; }
  sh.classList.add('is-spring');
  sh.style.transform = 'translate3d(-50%,0,0)';
  void sh.offsetWidth;
  var fr = sh.getBoundingClientRect(), s = from.r, dy = s.top - fr.top;
  SM.h = sheetHeight(sh);
  var l = Math.max(0, s.left - fr.left), rgt = Math.max(0, fr.right - s.right), b = Math.max(0, fr.height - s.height);
  var endRad = getComputedStyle(sh).borderRadius || '24px 24px 0 0';
  var tp = typeof themePhys === 'function' ? themePhys() : { mode: 'default', q: EASE.q, page: { dur: 260 } };
  var dur = tp.mode === 'cyber' ? 160 : tp.mode === 'default' ? 220 : tp.mode === 'frosted' ? 320 : 380;
  var a = anim(sh, [
    { transform: 'translate3d(-50%,' + dy.toFixed(1) + 'px,0)', clipPath: 'inset(0 ' + rgt.toFixed(1) + 'px ' + b.toFixed(1) + 'px ' + l.toFixed(1) + 'px round ' + from.rad + 'px)' },
    { transform: 'translate3d(-50%,0,0)', clipPath: 'inset(0 0 0 0 round ' + endRad + ')' }
  ], { duration: dur, easing: tp.q, fill:tp.mode === 'liquid' ? 'both' : 'none' });
  if (a) {
    sh._morphAnim = a;
    var doneMorph = function () {
      if (sh._morphAnim !== a) return;
      sh._morphAnim = null;
      if (a.playState === 'finished') a.cancel();
      if (SM.closing && !shSpring.raf) {
        SM.closing = false;
        clearSheetMotion(sh, $('#scrim'));
      } else if (!shSpring.raf && !sh.classList.contains('is-dragging')) {
        sh.classList.remove('is-spring');
      }
    };
    a.onfinish = doneMorph;
    a.oncancel = doneMorph;
  } else if (!shSpring.raf && !SM.closing && !sh.classList.contains('is-dragging')) {
    sh.classList.remove('is-spring');
  }
  anim($('#sheet-body'), [{ opacity: tp.mode === 'liquid' ? .28 : 0 }, { opacity: 1 }], { duration: Math.round(dur * 0.58), delay: Math.round(dur * 0.16), easing: 'ease-out', fill: 'backwards' });
  lastTap = null;
  return a;
}

// The sheet already owns modal history. Keep keyboard navigation inside that
// same surface, including transitions from a menu to a confirmation. Focusing
// the dialog itself avoids opening the IME or preselecting a destructive row.
var sheetOpener = null;
function focusSheet(sh, firstOpen, trigger) {
  if (firstOpen) {
    var source = trigger || document.activeElement;
    sheetOpener = source && source !== document.body && !sh.contains(source) ? source : null;
  }
  var heading = $('h3, h2, [role=heading]', sh);
  sh.setAttribute('aria-label', heading && heading.textContent.trim() || '操作面板');
  if (!sh.contains(document.activeElement)) sh.focus({preventScroll:true});
}
function releaseSheetFocus(sh) {
  var source = sheetOpener;
  sheetOpener = null;
  if (!source || !source.isConnected || source.disabled || !sh.contains(document.activeElement)) return;
  if (source.closest('.page:not(.on)') || source.closest('[hidden]')) return;
  // A dismissed keyboard is intentional. Do not reopen it on a text field.
  if (!source.matches('input,textarea,[contenteditable]')) source.focus({preventScroll:true});
}
document.addEventListener('keydown', function (event) {
  if (event.key !== 'Tab' || event.defaultPrevented) return;
  var sh = $('#sheet.show');
  if (!sh || (event.target.closest && event.target.closest('#visual-lab'))) return;
  var controls = $$('button,input,select,textarea,a[href],[tabindex]',sh).filter(function (node) {
    return node.tabIndex >= 0 && !node.disabled && !node.closest('[hidden],[inert]') &&
      node.getClientRects().length && getComputedStyle(node).visibility === 'visible';
  });
  var selected = controls.indexOf(document.activeElement);
  if (selected >= 0 && (event.shiftKey ? selected > 0 : selected < controls.length - 1)) return;
  event.preventDefault();
  (controls[event.shiftKey ? controls.length - 1 : 0] || sh).focus();
});

function sheet(html, opt) {
  opt = opt || {};
  var sh = $('#sheet'), sb = sheetBodyEl(), sc = $('#scrim');
  if (sc._releaseExit) sc._releaseExit();
  var already = sh.classList.contains('show') && !SM.closing;
  var oldHeight = (already || SM.closing) && motionTheme() === 'liquid' && sheetFxOn() ? sh.offsetHeight : 0;
  if (sh._resizeAnim) sh._resizeAnim.cancel();
  sh.style.height = '';
  sh.classList.toggle('tall', !!opt.tall); sh.dataset.kind = opt.kind || '';
  // 关闭时立即失效业务标记，视觉布局保留至下次打开，避免收起前改变高度。
  sh.dataset.sheetVisual = sh.dataset.kind;
  sh.classList.toggle('is-appearance', opt.kind === 'appearance');
  var prevClose = sheetOnClose; sheetOnClose = null;
  if (already && prevClose) { try { prevClose(); } catch (_) {} }
  sb.innerHTML = html; sheetOnClose = opt.onClose || null;
  SM.closing = false;
  sc.classList.add('show'); sh.classList.add('show');
  sb.scrollTop = 0;
  focusSheet(sh, !already, opt.trigger);
  syncModalHistory();
  placeSegs(sh);
  var usedSpring = sheetOpenFx(already);
  // A loading view, a detail view and its confirmation share the same
  // bottom edge. Fit the shell to the new content without scaling glyphs.
  if (oldHeight && Math.abs(oldHeight - SM.h) > 2) {
    var fit = sh._resizeAnim = anim(sh, [{height:oldHeight + 'px'}, {height:SM.h + 'px'}],
      {duration:290, easing:'cubic-bezier(.21,.85,.3,1)'});
    if (fit) fit.onfinish = fit.oncancel = function () {
      if (sh._resizeAnim === fit) sh._resizeAnim = null;
    };
  }
  if (already && motionOn()) {
    var tp = typeof themePhys === 'function' ? themePhys() : { mode: 'default' };
    var dur = tp.mode === 'cyber' ? 130 : tp.mode === 'default' ? 170 : 230;
    anim(sb, [
      { opacity: tp.mode === 'liquid' ? .65 : 0, transform: tp.mode === 'liquid' || tp.mode === 'frosted' ? 'translate3d(0,6px,0)' : 'translate3d(0,3px,0)' },
      { opacity: 1, transform: 'none' }
    ], { duration: dur, easing: tp.soft || 'ease-out' });
  } else if (!usedSpring && !already && motionOn() && typeof themePhys === 'function' && themePhys().mode === 'cyber') {
    sh.classList.remove('cy-sheet-lock'); void sh.offsetWidth; sh.classList.add('cy-sheet-lock');
  }
  return sh;
}

/* 弹层收起动画还在跑时, 背后的页面先别重绘(否则卡片在半透明遮罩下跳一下)。 */
var sheetCloseAt = 0;
function sheetSettled(v) {
  var tp = typeof themePhys === 'function' ? themePhys() : { mode: 'default' };
  var holdMs = !motionOn() ? 0 : tp.mode === 'cyber' ? 160 : tp.mode === 'default' ? 210 : tp.mode === 'frosted' ? 320 : 380;
  var left = sheetCloseAt + holdMs / motionParams.speed - performance.now();
  if ($('#sheet').classList.contains('show') || left <= 0) return Promise.resolve(v);
  return new Promise(function (res) { setTimeout(function () { res(v); }, Math.min(1600, left)); });
}

// 业务与历史栈立即关闭。退场中的第二次按下仍归遮罩，避免点中下面的设备操作。
// 弹簧与共享元素在结束或中断时清除 .closing，连接抽屉用 hidden 结束。再等 CSS 过渡。
function shieldPanelExit(panel, sc, drawer) {
  var observer, fadeFrame, deadline;
  if (sc._releaseExit) sc._releaseExit();
  if (!motionOn()) return;
  sc.classList.add('dismissing');
  function release() {
    if (sc._releaseExit !== release) return;
    sc._releaseExit = null;
    if (observer) observer.disconnect();
    if (fadeFrame) cancelAnimationFrame(fadeFrame);
    sc.classList.remove('dismissing');
  }
  sc._releaseExit = release;
  // Older engines lack transition promises. Check the actual remaining
  // fade after the panel leaves instead of imposing a second full delay.
  function followFade() {
    if (sc._releaseExit !== release) return;
    if (!motionOn() || panel.classList.contains('show') || performance.now() >= deadline) return release();
    var hidden = panel.hidden || getComputedStyle(panel).visibility === 'hidden';
    if (hidden && Number(getComputedStyle(sc).opacity) === 0) return release();
    fadeFrame = requestAnimationFrame(followFade);
  }
  function waitForFade() {
    if (panel.classList.contains('show') || !motionOn()) return release();
    if (drawer ? !panel.hidden : panel.classList.contains('closing')) {
      if (!observer) {
        observer = new MutationObserver(waitForFade);
        observer.observe(panel, { attributes: true, attributeFilter: ['class', 'hidden'] });
      }
      return;
    }
    if (observer) observer.disconnect();
    if (!sc.getAnimations || !panel.getAnimations || typeof CSSTransition === 'undefined' ||
        !('finished' in CSSTransition.prototype)) {
      // Bound polling even if the host never applies the last CSS state.
      deadline = performance.now() + (drawer ? 350 : 820) / Math.min(1, motionParams.speed);
      followFade();
      return;
    }
    var effects = sc.getAnimations().concat(panel.getAnimations()).filter(function (a) {
      return a instanceof CSSTransition && /^(opacity|transform|visibility)$/.test(a.transitionProperty);
    });
    if (!effects.length) return release();
    Promise.all(effects.map(function (a) { return a.finished.catch(function () {}); })).then(release);
  }
  waitForFade();
}
function closeSheet(v, fromPop) {
  var sh = $('#sheet'), sc = $('#scrim'), wasOpen = sh.classList.contains('show');
  if (wasOpen) { sheetCloseAt = performance.now(); releaseSheetFocus(sh); }
  sc.classList.remove('show');
  sh.classList.remove('show'); sh.dataset.kind = '';
  if (sh._resizeAnim) {
    sh.style.height = sh.offsetHeight + 'px';
    sh._resizeAnim.cancel();
  }
  sheetCloseFx(typeof v === 'number' ? v : 0);
  if (wasOpen) shieldPanelExit(sh, sc, false);
  syncModalHistory(fromPop);
  var f = sheetOnClose; sheetOnClose = null; if (f) try { f(); } catch (_) {}
}
function guardExitTouch(e) {
  // 按下时仍在退场、松手时遮罩已消失，移动浏览器可能在松手坐标补发 click。
  if (this._releaseExit && !this.classList.contains('show') && e.cancelable) e.preventDefault();
}
$('#scrim').addEventListener('touchstart', guardExitTouch, { passive: false });
$('#scrim').addEventListener('click', function () {
  if (this.classList.contains('show')) closeSheet(0);
});

/* 弹层跟手下拉与拉手拖拽关闭 —— 亚像素 1:1 跟手 + 向上橡皮筋阻尼 + #scrim 联动渐隐 + 松手速度继承 */
(function () {
  var sh = $('#sheet'), sc = $('#scrim'), st = null;

  function rubberUp(negDy) {
    var mode = typeof motionTheme === 'function' ? motionTheme() : 'default';
    var a = Math.abs(negDy);
    if (mode === 'cyber') return -Math.min(4, a * 0.12);
    if (mode === 'default') return -Math.min(8, Math.pow(a, 0.62) * 0.9);
    return -Math.min(16, Math.pow(a, 0.68) * 1.35);
  }

  function applyDragY(dy) {
    var y = dy >= 0 ? dy : rubberUp(dy);
    if (st.js && st.startY < 0 && motionTheme() === 'liquid') {
      y = dy >= st.startY ? dy : st.startY + rubberUp(dy - st.startY);
    }
    if (st.js) {
      shSpring.x = shSpring.to = y;
      shSpring.v = 0;
      if (motionTheme() === 'liquid') return paintSheetY(y);
    }
    sh.style.transform = 'translate3d(-50%,' + y.toFixed(2) + 'px,0)';
    if (sc && motionOn()) {
      var p = y > 0 ? clamp(1 - y / Math.max(240, (SM.h || 520) * 0.92), 0.08, 1) : 1;
      sc.style.opacity = p.toFixed(3);
    }
  }

  function beginDrag(y, onGrab, pid, targetEl) {
    if (!sh.classList.contains('show') || SM.closing) return false;
    if (!onGrab && sheetScrollBlocked(targetEl, sh)) return false;
    SM.h = sheetHeight(sh);
    var useJs = sheetFxOn();
    st = {
      y0: y, ly: y, dy: 0, v: 0, startY: 0,
      t0: performance.now(), lt: performance.now(),
      onGrab: !!onGrab, active: !!onGrab, js: useJs, pid: pid, target: targetEl || null
    };
    if (onGrab) activateDrag();
    return true;
  }

  // A touch on a button or the scroll view must not stop an opening sheet.
  // Claim the spring only once we actually start dragging.
  function activateDrag() {
    if (st.js) {
      takeSheetPosition(sh);
      st.startY = shSpring.x;
      shSpring.stop();
      SM.open = true;
    }
    sh.classList.add('is-dragging');
  }

  function moveDrag(cy, ev) {
    if (!st) return;
    if (SM.closing || !sh.classList.contains('show')) { st = null; return; }
    var now = performance.now(), dt = Math.max(1, now - st.lt);
    st.v = st.v * 0.32 + ((cy - st.ly) / dt * 1000) * 0.68;
    st.ly = cy; st.lt = now;
    st.dy = cy - st.y0;

    if (!st.active) {
      if (st.dy < -5 || sheetScrollBlocked(st.target, sh)) {
        st = null;
        return;
      }
      if (st.dy < 5) return;
      st.active = true;
      activateDrag();
    }
    applyDragY(st.startY + st.dy);
    if (ev && ev.cancelable) ev.preventDefault();
  }

  function endDrag(event) {
    if (!st) return;
    var cancelled = event && /cancel|lostpointercapture/.test(event.type);
    var wasActive = st.active, dy = st.dy, useJs = st.js;
    var v = performance.now() - st.lt < 100 ? st.v : 0;
    var elapsed = Math.max(1, performance.now() - st.t0);
    st = null;
    sh.classList.remove('is-dragging');
    if (!wasActive || SM.closing || !sh.classList.contains('show')) return;
    if (cancelled) v = 0;
    v = clamp(v, -2400, 2400);

    var thresh = Math.min(96, Math.max(64, (SM.h || 520) * 0.22));
    var flick = (v > 560 && dy > 18) || (dy > 32 && dy / elapsed > 0.62);
    var shouldClose = !cancelled && (dy > thresh || flick);

    if (useJs) {
      if (shouldClose) {
        if (typeof haptic === 'function') haptic(6);
        closeSheet(Math.max(v, 180));
      } else {
        sh.classList.add('is-spring');
        shSpring.go(0, v, springP());
      }
      return;
    }
    if (shouldClose) {
      closeSheet(0);
    } else {
      sh.style.transform = 'translate3d(-50%,0,0)';
      if (sc) sc.style.opacity = '';
    }
  }

  // 触屏整卡顶部下拉关闭
  sh.addEventListener('touchstart', function (e) {
    if (e.touches.length !== 1) return;
    var te = evEl(e);
    if (te && te.closest && te.closest('input,textarea,select,.seg,.toggle')) return;
    var onGrab = !!(te && te.closest && te.closest('.grab'));
    beginDrag(e.touches[0].clientY, onGrab, null, te);
  }, { passive: true });
  sh.addEventListener('touchmove', function (e) {
    if (!st || e.touches.length !== 1) return;
    moveDrag(e.touches[0].clientY, e);
  }, { passive: false });
  sh.addEventListener('touchend', endDrag);
  sh.addEventListener('touchcancel', endDrag);

  // 桌面 / 触控笔按住顶部 .grab 拉手拖拽关闭
  sh.addEventListener('pointerdown', function (e) {
    if (e.pointerType === 'touch' || (e.button != null && e.button !== 0)) return;
    var pe = evEl(e);
    var grab = pe && pe.closest && pe.closest('.grab');
    if (!grab) return;
    e.preventDefault();
    try { grab.setPointerCapture(e.pointerId); } catch (_) {}
    beginDrag(e.clientY, true, e.pointerId, pe);
  });
  sh.addEventListener('pointermove', function (e) {
    if (!st || st.pid == null || e.pointerId !== st.pid) return;
    moveDrag(e.clientY, e);
  });
  function endPointerDrag(e) {
    if (st && st.pid != null && e.pointerId === st.pid) endDrag(e);
  }
  sh.addEventListener('pointerup', endPointerDrag);
  sh.addEventListener('pointercancel', endPointerDrag);
  sh.addEventListener('lostpointercapture', endPointerDrag);
})();

$('#sheet').addEventListener('click', function (e) { var t = evEl(e); if (t && t.closest && t.closest('[data-close]')) closeSheet(0); });
document.addEventListener('keydown', function (e) {
  if (e.key !== 'Escape') return;
  var cancel = $('#sheet.show[data-kind="alerts"] #al-clear-cancel');
  if (cancel) { cancel.click(); return; }
  closeSheet(0); closeDD();
});
function confirmSheet(title, desc, okText, opt) {
  opt = opt || {};
  return new Promise(function (resolve) {
    var settled = false;
    sheet('<h3>' + esc(title) + '</h3><div class="sub">' + desc + '</div>' + (opt.extra || '') +
      '<div class="btns"><button class="btn sec press" data-close>取消</button><button class="btn ' + (opt.safe ? 'pri' : 'dan') + ' press" id="cf-ok">' + esc(okText || '确定') + '</button></div>',
      { onClose: function () { if (!settled) { settled = true; resolve(false); } } });
    $('#cf-ok').onclick = function () {
      var extra = opt.read ? opt.read() : true;
      settled = true;
      if (!opt.keepOpen) closeSheet(0);
      resolve(extra);
    };
  });
}
function copyText(t) {
  return new Promise(function (resolve) {
    try { if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(t).then(function () { resolve(true); }, fb); return; } } catch (_) {}
    fb();
    function fb() { try { var ta = document.createElement('textarea'); ta.value = t; ta.style.position = 'fixed'; ta.style.opacity = '0'; document.body.appendChild(ta); ta.select(); var ok = document.execCommand('copy'); ta.remove(); resolve(ok); } catch (_) { resolve(false); } }
  });
}
function closeDD() {
  $$('.dd.open').forEach(function (d) {
    d.classList.remove('open');
    $('.dd-btn', d).setAttribute('aria-expanded', 'false');
  });
}

// Keep the same capsule-to-menu motion even when a safe area or the dock
// leaves no room underneath. Measure once on open, never during the reveal.
function toggleDD(button) {
  var dd = button.closest('.dd'), wasOpen = dd.classList.contains('open');
  closeDD();
  if (wasOpen) return;
  if (motionTheme() === 'liquid') {
    var menu = $('.dd-menu', dd), rect = dd.getBoundingClientRect();
    var top = $('.header').getBoundingClientRect().bottom + 6;
    var bottom = $('#tabbar').getBoundingClientRect().top - 6;
    var above = rect.top - top - 6, below = bottom - rect.bottom - 6;
    var height = menu.scrollHeight, limit = 240, shift = '0px', drop = '52px';
    if (below < height) {
      if (above >= height) {
        drop = 'calc(-100% - 6px)';
      } else if (rect.left >= Math.max(rect.width, 180) + 12) {
        limit = Math.min(limit, bottom - top);
        var half = Math.min(limit, height) / 2;
        var y = clamp(rect.top + rect.height / 2, top + half, bottom - half);
        shift = 'calc(100% + 6px)';
        drop = 'calc(' + (y - rect.top) + 'px - 50%)';
      } else {
        limit = Math.max(above, below);
        if (above > below) drop = 'calc(-100% - 6px)';
      }
    }
    dd.style.setProperty('--dd-limit', Math.max(54, limit) + 'px');
    dd.style.setProperty('--dd-shift', shift);
    dd.style.setProperty('--dd-drop', drop);
  }
  button.setAttribute('aria-expanded', 'true');
  dd.classList.add('open');
}

// 系统通知、共享与性能的弹层可跨越后台和重连。只保留一个当前面板，
// 暂停时废弃在途读取，恢复只做一次 GET，绝不重放保存或试发。
var activeFeaturePanel = null;
function syncFeaturePanel(online) {
  if (activeFeaturePanel) activeFeaturePanel(online && backgroundReadsAllowed());
}
document.addEventListener('visibilitychange', function () { syncFeaturePanel(!document.hidden); });
function bindFeaturePanel(panel, pause, resume) {
  var ready, session, generation = 0;
  function update(on) {
    if (ready === on && session === S.dpiSession) return;
    generation++; session = S.dpiSession; ready = on;
    if (ready) resume(); else pause();
  }
  function active() {
    return ready && activeFeaturePanel === update && panel.isConnected &&
      session === S.dpiSession && backgroundReadsAllowed();
  }
  activeFeaturePanel = update;
  return {
    active: active,
    current: function () {
      var id = generation;
      return function () { return id === generation && active(); };
    },
    close: function () { if (activeFeaturePanel === update) activeFeaturePanel = null; }
  };
}

/* 切换弹层后，旧请求不得重绘新面板或重发通知。 */
(function () {
  var path = '/api/notifications', writing = null;
  var categories = {
    unknown: '新设备接入', anomaly: '异常流量', quota: '流量配额',
    online: '设备上线', offline: '设备离线', network: '网络卡顿', security: '隐私预警'
  };
  var switches = ['enabled'].concat(Object.keys(categories));
  var modes = { auto: '自动 · 优先 Shell', shell: '仅 Shell', root: '仅 Root' };
  function validHour(h) { return Number.isInteger(h) && h >= 0 && h <= 23; }
  function valid(data) {
    var c = data && data.config;
    return c && data.ok === true && typeof data.local === 'boolean' && typeof data.revision === 'string' && data.revision.trim() &&
      Object.keys(c).length === switches.length + 3 &&
      Object.keys(modes).indexOf(c.mode) >= 0 && validHour(c.quiet_start) && validHour(c.quiet_end) &&
      switches.every(function (key) { return typeof c[key] === 'boolean'; });
  }
  function same(c, saved) { return Object.keys(c).every(function (k) { return c[k] === saved[k]; }); }
  function resultText(r) {
    if (!r) return '暂无发送记录';
    if (!Number.isSafeInteger(r.ts) || r.ts <= 0 || r.ts > 8640000000000) return '发送记录未确认';
    // 不展示任意命令输出、告警正文或原始接口错误。
    var source = r.via === 'shell' ? 'Shell' : r.via === 'root' ? 'Root' : '';
    var label = r.category === 'test' ? '测试通知' : Object.keys(categories).indexOf(r.category) >= 0 ? categories[r.category] : '系统通知';
    var number = r.category === 'test' && typeof r.detail === 'string' && /^HNC 通知测试 · ([0-9]{4}) · /.exec(r.detail);
    if (number) label += ' ' + number[1];
    var status = r.status === 'posted' && source ? '查到系统记录，请下拉查看' :
      r.status === 'unavailable' ? '发送方式不可用' : r.status === 'failed' ? '发送失败' : '系统未确认投递，请下拉查看';
    if (r.status === 'failed' && r.detail === (number ? number[0] : '') + '系统拒绝通知请求。') {
      status = '发送失败，系统拒绝通知请求，请检查发送方式和通知权限';
    }
    return [label, source, new Date(r.ts * 1000).toLocaleString(), status].filter(Boolean).join(' · ');
  }
  function hourSelect(id, title, hour) {
    var options = '';
    for (var i = 0; i < 24; i++) options += '<option value="' + i + '"' + (hour === i ? ' selected' : '') + '>' + pad2(i) + ':00</option>';
    return '<label class="field">' + title + '<select class="selbox" id="notify-' + id + '">' + options + '</select></label>';
  }
  function form(data) {
    var c = data.config;
    function row(k, label) {
      return '<div class="notify-choice"><span>' + label + '</span>' +
        toggle(c[k], 'data-local="notify-' + k + '" aria-label="' + label + '"') + '</div>';
    }
    return (data.local ? '' : '<div class="note warn">远程只读。请在运行 HNC 的手机上修改或试发。</div>') +
      row('enabled', '发送系统通知') +
      '<label class="field">发送方式<select id="notify-mode" class="selbox">' + Object.keys(modes).map(function (k) {
        return '<option value="' + k + '"' + (c.mode === k ? ' selected' : '') + '>' + modes[k] + '</option>';
      }).join('') + '</select></label>' +
      '<div class="notify-categories">' +
        Object.keys(categories).map(function (k) { return row(k, categories[k]); }).join('') + '</div>' +
      '<div class="note">各项检测和原有免打扰规则仍然生效。网络卡顿来自黑匣子，最多每 15 分钟提醒一次。</div>' +
      '<div class="grid2">' + hourSelect('start', '免打扰开始', c.quiet_start) + hourSelect('end', '免打扰结束', c.quiet_end) + '</div>' +
      '<div class="note">起止相同表示全天允许。手动试发使用已保存的方式，忽略通知开关与免打扰时段。</div>' +
      '<div id="notify-last" class="note" role="status">' + (data.last ? '最近记录 · ' : '') + esc(resultText(data.last)) + '</div>' +
      (data.local ? '<div class="btns"><button class="btn sec press" id="notify-test">试发一条</button>' +
        '<button class="btn pri press" id="notify-save">保存设置</button></div>' : '');
  }
  function open() {
    sheet('<h3>系统通知</h3><div class="sub">通知仅提示事件，不显示设备和隐私详情。来源可能显示为 Shell，横幅由系统决定。</div>' +
      '<div id="notify-panel"><div id="notify-fields"></div>' +
      '<div class="note" role="status" id="notify-status" style="margin:10px 0"></div>' +
      '<div class="btns"><button class="btn sec press" data-close>关闭</button>' +
      '<button class="btn sec press" id="notify-read" hidden>重新读取</button></div></div>',
      { kind: 'notifications', tall: true, onClose: function () { life.close(); } });
    var panel = $('#notify-panel'), fields = $('#notify-fields'), retry = $('#notify-read'), state = null;
    var life = bindFeaturePanel(panel, pause, resume), draft, verification, stateSession;
    function status(text, warn) {
      var hint = $('#notify-status', panel);
      hint.className = warn ? 'note warn' : 'note';
      hint.textContent = text;
    }
    function lock(busy) {
      panel.setAttribute('aria-busy', String(busy));
      $$('select,button', fields).forEach(function (el) { el.disabled = busy || !state || !state.local; });
      retry.disabled = busy;
    }
    function selection() {
      var c = { mode: $('#notify-mode', fields).value, quiet_start: Number($('#notify-start', fields).value), quiet_end: Number($('#notify-end', fields).value) };
      switches.forEach(function (k) { c[k] = $('[data-local="notify-' + k + '"]', fields).getAttribute('aria-checked') === 'true'; });
      return c;
    }
    function pause() {
      if (state && state.local && !writing && !verification) {
        var c = selection();
        if (!same(c, state.config)) draft = { session: stateSession, revision: state.revision, base: state.config, config: c };
      }
      state = null; fields.innerHTML = ''; retry.hidden = true;
      lock(false);
      status('等待恢复连接后重新读取通知设置。', true);
    }
    function resume() {
      if (!writing) return read();
      var current = life.current();
      lock(true);
      status('等待上次操作完成…');
      writing.then(function () { if (current()) read(); });
    }
    function read() {
      if (!life.active()) return;
      var current = life.current(), attempt = verification;
      if (attempt && attempt.session !== S.dpiSession) attempt = { warning: '上次操作结果待确认' };
      lock(true);
      status(attempt ? '正在核对结果…' : '正在读取通知设置…');
      return api.get(path).then(function (data) {
        if (!current()) return;
        if (!valid(data)) throw Error('invalid notification response');
        state = data; stateSession = S.dpiSession; verification = null;
        // 只在同一会话、相同的本机配置上恢复草稿。比较和试发仍以真实读回值为准。
        var keep = draft && draft.session === stateSession && state.local &&
          draft.revision === state.revision && same(draft.base, state.config);
        fields.innerHTML = form(keep ? Object.assign({}, state, { config: draft.config }) : state);
        retry.hidden = state.local;
        lock(false);
        if (draft) {
          draft = null;
          return status(keep ? '已保留尚未保存的更改。' : '会话、设置或权限已变化，未套用旧草稿。', true);
        }
        if (!attempt) return status('');
        if (attempt.ack && state.local && state.revision === attempt.ack && same(attempt.config, state.config)) {
          return status('已保存并核对通知设置');
        }
        status((attempt.warning || (state.local ? '保存结果与预期不符' : '保存结果待确认')) + '，现已显示后端设置。', true);
      }).catch(function (e) {
        if (!current()) return;
        state = null; verification = null;
        if (e.status === 401 || e.status === 403) draft = null;
        fields.innerHTML = '';
        retry.hidden = false;
        lock(false);
        var message = e.status === 401 || e.status === 403 ? '授权失效，请重新登录后读取' :
          e.status === 404 ? '当前后端未提供系统通知接口' : '未能读取通知设置，请检查连接后重新读取';
        status((attempt ? (attempt.warning || '保存结果待确认') + '。' : '') + message, true);
      });
    }
    function submit(test) {
      if (!life.active() || !state || !state.local || writing || panel.getAttribute('aria-busy') === 'true') return;
      var c = selection(), current = life.current(), session = S.dpiSession;
      if (test && !same(c, state.config)) return status('请先保存更改，再试发通知。', true);
      lock(true);
      status(test ? '正在试发…' : '正在保存…');
      writing = api.post(test ? path + '/test' : path, test ? { revision: state.revision } : { revision: state.revision, config: c }, { maxTime: 12, timeout: 15000 })
        .then(function (data) {
          if (test) {
            if (!data || data.ok !== true || !data.result || data.result.category !== 'test') return { warning: '试发结果待确认' };
            return { receipt: data.result };
          }
          return { config: c, ack: valid(data) && data.local && same(c, data.config) && data.revision };
        }, function (e) {
          var warning = test ? '试发结果待确认，请检查通知栏' : '保存结果待确认';
          if (e.status === 409) warning = '设置已变更或有操作正在进行，请核对后再操作';
          if (e.status === 429) warning = test ? '试发过于频繁，请稍后再试' : '操作频繁，请稍后再试';
          if (e.status === 401 || e.status === 403) warning = '无权操作，请检查本机授权';
          return { warning: warning };
        }).then(function (result) {
          writing = null;
          if (result.receipt && current()) {
            $('#notify-last', fields).textContent = resultText(result.receipt);
            status(''); lock(false);
            return;
          }
          verification = result.receipt ? { warning: '请核对最近一条试发记录' } : result;
          verification.session = session;
          if (current()) read();
        });
    }
    retry.onclick = function () { if (!retry.disabled) read(); };
    fields.onclick = function (e) {
      var t = evEl(e);
      if (t.id === 'notify-save' || t.id === 'notify-test') submit(t.id === 'notify-test');
      else if (t.hasAttribute('data-local') && !t.disabled) status('');
    };
    fields.onchange = function () { status(''); };
    syncFeaturePanel(true);
  }
  document.addEventListener('click', function (e) {
    var target = evEl(e);
    if (target && target.closest && target.closest('[data-act="notifications-open"],[data-tool="notify"]')) open();
  });
})();

/* ═════════════════════ 告警 ═════════════════════ */
var ALERT_KIND = {
  unknown_device: ['新设备接入', 'var(--orange)', devSvg('router', 'mini')],
  anomaly_traffic: ['流量异常', 'var(--red)', uiSvg('trend')],
  monthly_quota: ['月度配额', 'var(--purple)', uiSvg('chart')],
  device_quota: ['设备超出流量配额', 'var(--red)', uiSvg('traffic')],
  phone_quota: ['本机流量套餐', 'var(--orange)', devSvg('phone', 'mini')],
  app_time_warn: ['应用时长快用完', 'var(--orange)', uiSvg('hourglass')],
  app_time_exhausted: ['应用时长已用完', 'var(--red)', uiSvg('hourglass')],
  mac_merge_suggest: ['疑似同一设备换了 MAC', 'var(--orange)', uiSvg('merge')],
  mac_merge_auto: ['随机 MAC 无感自动继承', 'var(--green)', uiSvg('merge')],
  mac_merge_unmerge_auto: ['双胞胎同时在线 · 已自动拆分', 'var(--orange)', uiSvg('isolate')],
  leakguard: ['隐私明文预警', 'var(--red)', uiSvg('warn')],
  block_hit: ['命中连接封禁', 'var(--orange)', uiSvg('ban')],
  dns_takeover_failopen: ['DNS 接管降级', 'var(--orange)', uiSvg('warn')],
  auth_bruteforce: ['配对防爆破拦截', 'var(--red)', uiSvg('ban')],
  watchdog_stall: ['守护自愈告警', 'var(--orange)', uiSvg('bolt')]
};
function alertTitle(a) { return (ALERT_KIND[a.kind] || [a.kind || '告警'])[0]; }
function groupAlertsForSheet(list) {
  var map = new Map(), groups = [];
  list.forEach(function (a) {
    var ex = a.extra || {}, subj = a.mac || ex.pkg || ex.app_name || ex.uid || ex.origin || '';
    if (!subj && a.kind === 'leakguard' && a.detail) subj = String(a.detail).split(' 向 ')[0] || '';
    if (!subj && a.kind === 'auth_bruteforce') subj = a.ip || '';
    // 同一设备可能同时触发日、月配额或多款应用的提醒。旧记录缺少细分字段时按编号分开。
    var key = [a.kind || 'alert', subj];
    if (a.kind === 'phone_quota') key.push(ex.slot || a.id, ex.cycle_start || a.id);
    if (a.kind === 'device_quota') key.push(ex.period || a.id, ex.period_key || a.id);
    if (a.kind === 'monthly_quota') key.push(ex.month || a.id);
    if (a.kind === 'app_time_warn' || a.kind === 'app_time_exhausted') key.push(ex.app_id || a.id);
    var gk = JSON.stringify(key), g = map.get(gk);
    if (!g) {
      g = { key: gk, items: [], unread: 0 };
      map.set(gk, g);
      groups.push(g);
    }
    g.items.push(a);
    if (!a.seen) g.unread++;
  });
  return groups;
}
// A built-in patch bulletin, independent of the server alert log. Use
// only an aggregate of existing OS labels. Never request device data,
// compare versions, single out a client or forward a local reminder.
var updateNoticeKey = 'hnc.notice.CVE-2026-114015', updateNoticeClosed = false;
function showUpdateNotice() {
  if (updateNoticeClosed || !IS_LOCAL || window.__HNC_MOCK_PREVIEW__ || !S.connected || S.logoutNotice ||
      !S.devLoaded || S.devicesStale || S.rulesStale || S.hotspot.active !== true ||
      LS.get(updateNoticeKey, '') === 'seen') return false;
  return S.devices.some(function (d) {
    var id = d && d.ident;
    return !!(id && d.online === true && !d.sim && (id.manual === true ||
      (Number.isFinite(id.confidence) && id.confidence >= 70)) && typeof id.os === 'string' &&
      /^(?:iOS|iPadOS|macOS|watchOS|tvOS|visionOS|HomePod OS|HomeView OS)$/i.test(id.os.trim()));
  });
}
function paintUpdateNotice() {
  var dot = $('#bell-update'), bell = $('#bell');
  if (!dot || !bell) return;
  var show = showUpdateNotice();
  if (dot.hidden === show) {
    dot.hidden = !show;
    bell.setAttribute('aria-label', show ? '告警，有系统更新提醒' : '告警');
    if ($('#sheet').dataset.kind === 'alerts') renderAlertsSheet(true);
  }
}
function updateNoticeHtml() {
  return '<div class="alrow update-note" id="al-update"><i style="background:var(--orange)"></i><div>' +
    '<strong>请提醒 Apple 设备用户检查更新</strong>' +
    '<div class="s">在线设备中有 Apple 系统标签。Apple 已修复证书验证问题，请在设备上检查软件更新，安装适用的最新补丁。</div>' +
    '<div class="s">CVE-2026-114015 · 仅本机提示。系统标签可能有误，HNC 未核实补丁状态。</div>' +
    '<div class="acts"><button type="button" class="linkish" id="al-copy-update">复制公告链接</button>' +
    '<button type="button" class="linkish" id="al-hide-update">不再提醒此条</button></div></div></div>';
}
function renderAlertsSheet(keep) {
  if (keep && !alertFooter()) return;
  var showUpdate = showUpdateNotice();
  var list = (S.alerts.list || []).slice().sort(function (a, b) { return num(b.ts) - num(a.ts); });
  var groups = groupAlertsForSheet(list);
  var expanded = keep && $('#al-body').dataset.expanded === '1';
  var openGroups = keep && $('#al-body')._openGroups || new Set();
  var shown = expanded ? groups : groups.slice(0, 60), unread = new Set();
  var loading = S.alerts.loading, failed = !loading && S.alerts.failed;
  var subTxt = list.length
    ? '未读 ' + S.alerts.unread + ' · 共 ' + list.length + ' 条' + (groups.length < list.length ? ' · 共 ' + groups.length + ' 组' : '')
    : showUpdate ? '1 条系统更新提醒' : loading || failed ? '' : '暂时没有告警';
  var hint = loading ? '正在读取告警…' : failed ? '告警读取失败' : '';
  if (hint && list.length) hint += '，以下为上次读取的记录';
  function rowHtml(a, g, head, open) {
    var ex = a.extra || {};
    var k = ALERT_KIND[a.kind] || ['告警', 'var(--blue)'], d = a.mac ? devBy(a.mac) : null, nm = d ? d.name : (a.mac || '');
    var isHostOrigin = ex.origin === 'host' || (a.kind === 'leakguard' && !a.mac && /^198\.1[89]\./.test(a.ip || ''));
    var showIp = (!isHostOrigin && a.ip && String(a.detail || '').indexOf(a.ip) < 0) ? a.ip : '';
    var isUnread = !a.seen, acts = '', badge = '';
    // 每行只携带自己的编号。只有实际渲染、明确未读的有效记录才进入自动已读名单。
    if (a.seen === false && typeof a.id === 'string' && a.id.trim() && !a.id.includes(',')) unread.add(a.id);
    if (a.kind === 'unknown_device' && a.mac) acts += '<button class="linkish" data-al="rename">起名</button><button class="linkish" data-al="known">认识它</button><button class="linkish danger" data-al="block">拉黑</button>';
    if (a.kind === 'mac_merge_suggest' && a.mac) acts += '<button class="linkish" data-al="merge">查看建议</button>';
    if (a.kind === 'mac_merge_auto' && a.mac) acts += '<button class="linkish" data-al="unmerge">拆分恢复</button>';
    if (isUnread && a.id) acts += '<button class="linkish" data-al="seen">已读</button>';
    if (head && g.items.length > 1) {
      badge = ' <span class="badge b-gray" style="vertical-align:1px">×' + g.items.length + '</span>';
      var hiddenUnread = g.unread - (isUnread ? 1 : 0);
      var label = open ? '收起' : '展开其余 ' + (g.items.length - 1) + ' 条' + (hiddenUnread ? '（' + hiddenUnread + ' 条未读）' : '');
      acts += '<button type="button" class="linkish" data-mkey="group" data-al-group="' + esc(g.key) + '" aria-expanded="' + open + '">' + label + '</button>';
    }
    var dim = !isUnread && !alertFresh[a.id] && !(head && !open && g.unread);
    return '<div class="alrow' + (dim ? ' seen' : '') + '"' + (head ? ' data-al-head' : '') + ' data-mkey="' + esc(JSON.stringify([g.key,a.id])) + '" data-alid="' + esc(a.id || '') + '" data-almac="' + esc(a.mac || '') + '"><i style="background:' + k[1] + '"></i><div style="min-width:0">' +
      '<div style="font-weight:700;font-size:14px">' + (k[2] ? '<span class="al-ic" style="color:' + k[1] + '">' + k[2] + '</span> ' : '') + esc(alertTitle(a)) + (nm ? ' · ' + esc(nm) : '') + badge + '</div>' +
      '<div class="s">' + esc(a.detail || '') + (showIp ? ' · ' + esc(showIp) : '') + ' · ' + ago(a.ts) + '</div>' + (acts ? '<div class="acts">' + acts + '</div>' : '') + '</div></div>';
  }
  var html = (hint ? '<div role="status" class="note' + (failed ? ' warn' : '') + '">' + hint +
      (failed ? ' <button type="button" class="linkish" id="al-retry">重试</button>' : '') + '</div>' : '') +
    (subTxt ? '<div class="sub">' + subTxt + '</div>' : '') +
    '<button type="button" class="btn sec wide press notify-entry" data-act="notifications-open">系统通知' + ico('right') + '</button>' +
    (showUpdate ? updateNoticeHtml() : '') +
    (groups.length ? '<div data-mkey="alert-rows">' + shown.map(function (g) {
      var open = openGroups.has(g.key), rows = open ? g.items : [g.items[0]];
      return rows.map(function (a, i) { return rowHtml(a, g, i === 0, open); }).join('');
    }).join('') + '</div>' : showUpdate || hint ? '' : '<div class="empty">' + uiSvg('check') + ' 一切正常</div>');
  if (shown.length < groups.length) html += '<button type="button" class="btn sec wide press" id="al-more">显示剩余 ' + (groups.length - shown.length) + ' 项</button>';
  // 回读和本机提醒只更新内容区。确认按钮和焦点属于本次打开的面板。
  if (keep) {
    var body = sheetBodyEl(), y = body.scrollTop;
    morph($('#al-body'), html);
    body.scrollTop = y;
  } else sheet('<h3>告警</h3><div id="al-body">' + html + '</div><div id="al-actions" class="al-foot-btns"></div>',
    { kind: 'alerts', tall: true });
  var content = $('#al-body');
  content._shownUnread = unread;
  content._openGroups = openGroups;
  if (failed) alertFooter()._autoCancelled = true;
  content.onclick = function (e) {
    var toggle = evEl(e).closest('[data-al-group]');
    if (!toggle) return;
    var key = toggle.dataset.alGroup;
    if (openGroups.has(key)) openGroups.delete(key);
    else openGroups.add(key);
    renderAlertsSheet(true);
  };
  var retry = $('#al-retry');
  if (retry) retry.onclick = function () {
    if (!retry.isConnected || S.alerts.loading) return;
    S.alerts.loading = true;
    renderAlertsSheet(true);
    readAlertsForSheet();
  };
  var more = $('#al-more');
  if (more) more.onclick = function () {
    $('#al-body').dataset.expanded = '1';
    renderAlertsSheet(true);
    var next = $$('#al-body [data-al-head]')[shown.length];
    if (next) { next.tabIndex = -1; next.focus({preventScroll:true}); }
  };
  renderAlertActions();
  if (showUpdate) {
    $('#al-copy-update').onclick = function () {
      copyText('https://www.cve.org/CVERecord?id=CVE-2026-114015').then(function (ok) {
        toast(ok ? '已复制公告链接' : '请搜索 CVE-2026-114015', ok ? 'ok' : 'err');
      });
    };
    $('#al-hide-update').onclick = function () {
      // LS can fall back to memory in private WebViews. Acknowledge
      // persistent dismissal only when storage can return the marker.
      updateNoticeClosed = true;
      LS.set(updateNoticeKey, 'seen');
      var saved = false;
      try { saved = localStorage.getItem(updateNoticeKey) === 'seen'; } catch (_) { /* session only */ }
      paintUpdateNotice();
      if ($('#al-update')) renderAlertsSheet(true);
      toast(saved ? '本机不再提醒此条公告' : '仅本次关闭，存储不可用');
    };
  }
}
// 清空写入跨面板互斥，确认本身只在当前面板有效。
var alertClearBusy = false;
function alertFooter() { return $('#sheet.show[data-kind="alerts"] #al-actions'); }
function renderAlertActions(ask) {
  var foot = alertFooter();
  if (!foot) return;
  var hasAlerts = S.alerts.list.length > 0, focused = foot.contains(document.activeElement);
  function active(btn) { return !alertClearBusy && foot === alertFooter() && foot.contains(btn); }
  var canClear = hasAlerts && !alertClearBusy;
  if (canClear && ask == null && $('#al-clear-confirm', foot)) return;
  if (canClear && ask) {
    var session = S.dpiSession;
    // 原来有三个按钮时，确认仅占最左一格，避免原位连点直接清空。
    var limit = $('#al-all', foot) ? ' style="max-width:33%"' : '';
    morph(foot, '<div class="note warn" id="al-clear-scope">将清空全部告警，包括已读、未读、折叠和未显示的记录，无法恢复。告警设置和系统更新提醒将保留。</div>' +
      '<div class="btns" role="group" aria-label="清空全部告警" style="margin-top:8px">' +
      '<button type="button" class="btn dan press" id="al-clear-confirm" aria-describedby="al-clear-scope"' + limit + '>确认清空</button>' +
      '<button type="button" class="btn sec press" id="al-clear-cancel" aria-describedby="al-clear-scope">取消</button></div>');
    var cancel = $('#al-clear-cancel'), ok = $('#al-clear-confirm');
    cancel.onclick = function () {
      if (!active(cancel)) return;
      renderAlertActions(false);
      ($('#al-clear') || $('#al-close')).focus({preventScroll:true});
    };
    ok.onclick = function () {
      if (!active(ok)) return;
      if (session !== S.dpiSession || !S.connected || !S.alerts.list.length) {
        cancel.click();
        toast('告警或连接已变化，请重新核对', 'warn');
        return;
      }
      submitAlertClear(foot, session);
    };
    cancel.focus({preventScroll:true});
    return;
  }
  var busy = alertClearBusy ? ' disabled aria-busy="true"' : '';
  morph(foot, '<div class="btns"><button type="button" class="btn sec press" id="al-close" data-close>关闭</button>' +
    (hasAlerts ? '<button type="button" class="btn dan press" id="al-clear"' + busy + '>' + (busy ? '清空中…' : '清空告警') + '</button>' : '') +
    (S.alerts.unread ? '<button type="button" class="btn pri press" id="al-all"' + busy + '>全部已读</button>' : '') + '</div>');
  if (focused && !foot.contains(document.activeElement)) $('#al-close').focus({preventScroll:true});
  var all = $('#al-all'), clr = $('#al-clear');
  if (all) all.onclick = function () {
    if (!active(all) || all.disabled) return;
    busyWhile(all, alertAction('all'));
  };
  if (clr) clr.onclick = function () { if (active(clr)) renderAlertActions(true); };
}
function submitAlertClear(foot, session) {
  alertClearBusy = true;
  foot._autoCancelled = true;
  renderAlertActions();
  api.action('alert_clear', {}).then(function () {
    alertClearBusy = false;
    if (session !== S.dpiSession) { renderAlertActions(); return; }
    S.alerts = { unread: 0, list: [], loading: true };
    alertFresh = {};
    $('#bell-n').hidden = true;
    renderAlertsSheet(true);
    toast('已清空全部告警');
    return readAlertsForSheet();
  }, function (e) {
    alertClearBusy = false;
    renderAlertActions();
    if (session !== S.dpiSession) return;
    if (foot === alertFooter() && document.activeElement === $('#al-close') && $('#al-clear')) $('#al-clear').focus({preventScroll:true});
    if (e && e.body && e.body.status === 'partial') toast('告警清空只完成了一部分，正在重新读取', 'warn');
    else toast(errText(e), 'err');
    // 清空回执失败也可能已有部分改动。重新核对磁盘状态，不猜测哪些行还在。
    S.alerts.loading = true;
    renderAlertsSheet(true);
    return readAlertsForSheet();
  });
}
function readAlertsForSheet() {
  var foot = alertFooter(), session = S.dpiSession;
  return loadAlerts().then(function (ok) {
    // 写入期间被丢弃的回包不能让本次面板一直停在加载中。
    if (ok === false && S.alerts.loading && foot === alertFooter() && session === S.dpiSession) applyAlertSnapshot(null);
    return ok;
  });
}
var alertFresh = {};   // 打开面板时还未读的告警，本次面板里保持高亮，不因为自动标已读而立刻变灰。
function openAlerts() {
  var reliable = !S.alerts.failed && (S.alerts.session == null || S.alerts.session === (S.dpiSession || 0));
  alertFresh = {}; S.alerts.list.forEach(function (a) { if (!a.seen) alertFresh[a.id] = 1; });
  S.alerts.loading = true;
  renderAlertsSheet(false);
  var opened = alertFresh, foot = alertFooter(), session = S.dpiSession;
  // 首次显示就冻结名单。首读期间新到的、折叠的、分页外的详情都不能补进来。
  var initial = reliable ? Array.from($('#al-body')._shownUnread).slice(0, 60) : [];
  function active() {
    return opened === alertFresh && session === S.dpiSession && S.connected && foot && foot === alertFooter() && !foot._manualAll && !foot._autoCancelled;
  }
  readAlertsForSheet().then(function (ok) {
    if (ok === false || !active()) return;
    var shown = $('#al-body')._shownUnread;
    var pending = initial.filter(function (id) { return shown.has(id); });
    if (!pending.length) return;
    setTimeout(function () {
      if (!active() || document.hidden || SM.closing || alertClearBusy || $('#al-clear-confirm')) return;
      var visible = $('#al-body')._shownUnread;
      var ids = pending.filter(function (id) { return visible.has(id) && !(foot._manualIds && foot._manualIds.has(id)); });
      if (ids.length) alertAction('auto', ids.join(','));
    }, 800);
  });
}
function alertAction(kind, id, mac) {
  var session = S.dpiSession, foot = alertFooter();
  // 手动提交失败时，自动已读不能替用户重试。其他分组仍按原窗口处理。
  if (foot && kind === 'all') foot._manualAll = true;
  else if (foot && kind !== 'auto') {
    if (!foot._manualIds) foot._manualIds = new Set();
    String(id).split(',').forEach(function (key) { foot._manualIds.add(key); });
  }
  if (!S.connected) { toast('尚未连接，请稍后重试', 'warn'); return; }
  var firstId = String(id || '').split(',')[0];
  var d = devBy(mac) || { mac: mac, name: mac, ip: '' };
  function current() { return S.connected && session === S.dpiSession; }
  function seen() {
    var write = kind === 'all' ? api.action('alert_dismiss_all', {}) : api.action('alert_mark_seen', { ids: String(id) });
    return write.then(function () {
      if (!current()) return;
      if (kind === 'all') toast('已全部标为已读');
      return loadAlerts().then(function (ok) {
        if (ok === false && current() && foot === alertFooter()) toast('已标为已读，刷新失败，请重新核对', 'warn');
      });
    }, function (e) {
      var saved = kind === 'known' || kind === 'rename' ? '已记为认识的设备，' : kind === 'block' ? '已封锁，' : '';
      if (current() && (kind !== 'auto' || foot === alertFooter())) toast(saved + '已读未确认 · ' + errText(e), 'warn');
    });
  }
  function known() {
    if (!current()) return;
    return api.action('alert_mark_known', { mac: mac }).then(function () {
      if (!current()) return;
      if (kind === 'known') toast('已记为认识的设备');
      return seen();
    }, function (e) {
      if (current()) toast((kind === 'rename' ? '备注已保存，' : '') + '认识状态未确认 · ' + errText(e), 'warn');
    });
  }
  if (kind === 'seen' || kind === 'auto' || kind === 'all') return seen();
  if (kind === 'merge') { var al = (S.alerts.list || []).filter(function (x) { return String(x.id) === firstId; })[0], ex = al && al.extra && typeof al.extra === 'object' ? al.extra : null; seen(); mergeSheet(mac, ex && ex.old_mac, ex); return; }
  if (kind === 'unmerge') {
    var alU = (S.alerts.list || []).filter(function (x) { return String(x.id) === firstId; })[0];
    var exU = alU && alU.extra && typeof alU.extra === 'object' ? alU.extra : null;
    seen();
    if (typeof unmergeSheet === 'function') unmergeSheet(mac, (exU && (exU.old_mac || exU.from_mac)) || d.mergedFrom || '', (exU && exU.old_name) || d.mergedFromName || '');
    return;
  }
  if (kind === 'known') return known();
  if (kind === 'rename') return renameSheet(mac, d.name === mac ? '' : d.name, known);
  if (kind === 'block') {
    closeSheet(0);
    return blockDevice(d).then(function (ok) { if (ok && current()) return seen(); });
  }
}

/* v6 连接抽屉跟手下拉关闭（上拉橡皮筋阻尼 + 实时测速甩出 + 弹簧回弹）与 Android 侧滑返回统一历史栈拦截 */
function drawerExitDelay() {
  return motionTheme() === 'liquid' ? (appleSheet() ? 260 / motionParams.speed : 0) : 260;
}
(function () {
  var dr = document.getElementById('v6-scalpel-drawer'), sc = document.getElementById('v6-scalpel-scrim'), ds = null;
  var drClosing = false, drH = 460, drCleanT = 0;

  function clearDrInline() {
    if (drCleanT) { clearTimeout(drCleanT); drCleanT = 0; }
    drClosing = false;
    if (dr) {
      dr.classList.remove('is-dragging', 'is-spring');
      dr.style.transition = '';
      dr.style.transform = '';
      dr.style.clipPath = '';
      if (dr.lastElementChild) dr.lastElementChild.style.opacity = '';
      dr.style.pointerEvents = '';
    }
    if (sc) {
      sc.style.transition = '';
      sc.style.opacity = '';
    }
  }

  function onDrSpringFrame(curY) {
    if (!dr) return;
    paintPanelY(dr, curY, drH);
    if (motionTheme() === 'liquid' && sc && motionOn()) {
      sc.style.opacity = clamp(1 - curY / drH, 0, 1).toFixed(3);
    } else if (!drClosing && sc && motionOn()) {
      if (curY > 0) {
        var op = clamp(1 - curY / Math.max(240, drH * 0.92), 0.08, 1);
        sc.style.opacity = op.toFixed(3);
      } else {
        sc.style.opacity = '1';
      }
    }
  }

  function onDrSpringRest() {
    clearDrInline();
  }

  var drSpring = new Spring({ k: 340, c: 32.5 }, onDrSpringFrame, onDrSpringRest);

  function dampScalpelY(dy) {
    if (dy < 0 && motionTheme() === 'liquid') return -Math.min(16, Math.pow(-dy, .68) * 1.35);
    return dy < 0 ? dy * 0.22 : dy;
  }

  function canDragScalpelFrom(targetEl, onGrab) {
    if (onGrab) return true;
    var listEl = dr ? dr.querySelector('.v6-tuple-list') : null;
    if (listEl && listEl.scrollTop > 2) return false;
    var cur = targetEl && targetEl.nodeType === 1 ? targetEl : (targetEl && targetEl.parentElement ? targetEl.parentElement : null);
    while (cur && cur !== dr && cur !== document.body && cur !== document.documentElement) {
      if (cur.scrollTop > 2) return false;
      cur = cur.parentElement;
    }
    return true;
  }

  function beginDrDrag(startY, onGrab, pid, targetEl) {
    if (!dr || !dr.classList.contains('show') || drClosing) return false;
    if (!canDragScalpelFrom(targetEl, onGrab)) return false;
    drH = Math.max(260, dr.offsetHeight || 460);
    var baseY = 0;
    if (drSpring.raf && motionTheme() !== 'liquid') {
      baseY = drSpring.x || 0;
      drSpring.stop();
    }
    var now = performance.now();
    ds = {
      pid: pid,
      y0: startY,
      ly: startY,
      baseY: baseY,
      dy: baseY,
      y: baseY,
      vy: 0,
      lt: now,
      onGrab: !!onGrab,
      drag: !!onGrab || Math.abs(baseY) > 0.5,
      cap: false,
      target: targetEl || null
    };
    if (ds.drag) activateDrDrag();
    return true;
  }

  function activateDrDrag() {
    var liquid = motionTheme() === 'liquid';
    if (liquid) {
      // A second pull can interrupt either the entry transition or the
      // rebound. Capture the presented position before cancelling either.
      var y = drSpring.raf ? drSpring.x : 0;
      try { y = new DOMMatrixReadOnly(getComputedStyle(dr).transform).m42; } catch (_) {}
      drSpring.stop();
      ds.baseY = ds.dy = ds.y = y;
    }
    dr.classList.add('is-dragging');
    dr.style.transition = 'none';
    if (sc) sc.style.transition = 'none';
    if (liquid) onDrSpringFrame(ds.baseY);
  }

  function moveDrDrag(cy, ev, capId) {
    if (!ds) return;
    var now = performance.now(), dt = Math.max(1, now - ds.lt);
    var instVy = (cy - ds.ly) / dt;
    ds.vy = ds.vy * 0.32 + instVy * 0.68;
    ds.ly = cy;
    ds.lt = now;
    var rawDy = ds.baseY + (cy - ds.y0);
    if (!ds.drag) {
      if (!ds.onGrab && (rawDy < -6 || !canDragScalpelFrom(ds.target, false))) {
        ds = null;
        return;
      }
      if (Math.abs(rawDy) < (ds.onGrab ? 4 : 6)) return;
      if (!ds.onGrab && rawDy < 6) return;
      ds.drag = true;
      activateDrDrag();
      rawDy = ds.baseY + (cy - ds.y0);
      if (capId != null && typeof dr.setPointerCapture === 'function') {
        try { dr.setPointerCapture(capId); ds.cap = true; } catch (_) {}
      }
    }
    ds.dy = rawDy;
    var y = dampScalpelY(rawDy);
    ds.y = y;
    drSpring.x = drSpring.to = y;
    drSpring.v = 0;
    if (motionOn()) onDrSpringFrame(y);
    else {
      dr.style.transform = 'translate3d(-50%,' + y.toFixed(2) + 'px,0)';
      if (sc) sc.style.opacity = y > 0 ? String(Math.max(0.15, 1 - y / 320)) : '1';
    }
    if (ev && ev.cancelable) ev.preventDefault();
  }

  function endDrDrag(capId, cancelled) {
    if (!ds) return;
    if (capId !== undefined && ds.pid != null && capId !== ds.pid) return;
    var wasDrag = ds.drag, dy = ds.dy, y = ds.y, pid = ds.pid, hadCap = ds.cap;
    var vy = (performance.now() - ds.lt < 100) ? ds.vy : 0;
    if (motionTheme() === 'liquid') {
      dy -= ds.baseY;
      vy = clamp(vy, -2.4, 2.4);
    }
    ds = null;
    if (hadCap && pid != null && typeof dr.releasePointerCapture === 'function') {
      try { if (!dr.hasPointerCapture || dr.hasPointerCapture(pid)) dr.releasePointerCapture(pid); } catch (_) {}
    }
    if (dr) dr.classList.remove('is-dragging');
    if (!wasDrag) return;
    if (!dr.classList.contains('show')) { clearDrInline(); return; }

    if (cancelled) vy = 0;
    var shouldClose = !cancelled && ((vy > 0.55 && dy > 0) || dy > 88);
    if (!motionOn() || (motionTheme() === 'liquid' && !sheetFxOn())) {
      drSpring.stop();
      if (shouldClose && typeof closeScalpelDrawer === 'function') {
        clearDrInline();
        closeScalpelDrawer(false);
      } else {
        dr.style.transition = 'none';
        dr.style.transform = 'translate3d(-50%,0,0)';
        void dr.offsetWidth;
        clearDrInline();
      }
      return;
    }

    var sp = typeof springP === 'function' ? springP() : { k: 340, c: 32.5 };
    if (shouldClose && typeof closeScalpelDrawer === 'function') {
      if (typeof haptic === 'function') haptic(6);
      drClosing = true;
      var outY = Math.max(280, dr.offsetHeight || drH || 460) + 48;
      var outV = Math.max(vy * 1000, 280);
      if (sc && motionTheme() !== 'liquid') { sc.style.transition = ''; sc.style.opacity = ''; }
      dr.classList.add('is-spring');
      dr.style.transition = 'opacity .18s ease';
      dr.style.pointerEvents = 'none';
      closeScalpelDrawer(false);
      drSpring.x = y;
      drSpring.go(outY, outV, sp);
      if (drCleanT) clearTimeout(drCleanT);
      drCleanT = setTimeout(function () { drSpring.stop(); clearDrInline(); }, Math.max(0, drawerExitDelay() - 5));
      return;
    }

    drClosing = false;
    dr.classList.add('is-spring');
    dr.style.transition = 'none';
    if (sc) sc.style.transition = 'none';
    drSpring.x = y;
    drSpring.go(0, vy * 1000, sp);
  }

  if (dr) {
    if (sc) sc.addEventListener('touchstart', guardExitTouch, { passive: false });
    if (typeof MutationObserver === 'function') {
      try {
        new MutationObserver(function () {
          if (dr.classList.contains('show') && drClosing) {
            drSpring.stop();
            clearDrInline();
          }
          syncModalHistory();
        }).observe(dr, { attributes: true, attributeFilter: ['class', 'hidden'] });
      } catch (_) {}
    }

    // 触屏单指手势：支持列表到顶下拉、上拉橡皮筋阻尼与主动 preventDefault 防 WebView 抢走手势
    dr.addEventListener('touchstart', function (e) {
      if (e.touches.length !== 1) return;
      var te = evEl(e);
      if (te && te.closest && te.closest('input, select, textarea, button, a, .seg, .toggle')) return;
      var onGrab = !!(te && te.closest && te.closest('.grab, .v6-drawer-head'));
      beginDrDrag(e.touches[0].clientY, onGrab, null, te);
    }, { passive: true });
    dr.addEventListener('touchmove', function (e) {
      if (!ds || ds.pid != null || e.touches.length !== 1) return;
      moveDrDrag(e.touches[0].clientY, e, null);
    }, { passive: false });
    dr.addEventListener('touchend', function () {
      if (ds && ds.pid == null) endDrDrag(undefined);
    });
    dr.addEventListener('touchcancel', function () {
      if (ds && ds.pid == null) endDrDrag(undefined, true);
    });

    // 桌面鼠标 / 触控笔拖拽
    dr.addEventListener('pointerdown', function (e) {
      if (e.pointerType === 'touch' || (e.button != null && e.button !== 0)) return;
      if (!dr.classList.contains('show')) return;
      var de = evEl(e);
      if (de && de.closest && de.closest('input, select, textarea, button, a, .seg, .toggle')) return;
      var onGrab = !!(de && de.closest && de.closest('.grab, .v6-drawer-head'));
      if (onGrab) {
        e.preventDefault();
        if (beginDrDrag(e.clientY, true, e.pointerId, de) && typeof dr.setPointerCapture === 'function') {
          try { dr.setPointerCapture(e.pointerId); ds.cap = true; } catch (_) {}
        }
      } else {
        beginDrDrag(e.clientY, false, e.pointerId, de);
      }
    });
    dr.addEventListener('pointermove', function (e) {
      if (!ds || ds.pid == null || e.pointerId !== ds.pid) return;
      moveDrDrag(e.clientY, e, e.pointerId);
    });
    dr.addEventListener('pointerup', function (e) {
      if (ds && ds.pid != null && e.pointerId === ds.pid) endDrDrag(e.pointerId);
    });
    dr.addEventListener('pointercancel', function (e) {
      if (ds && ds.pid != null && e.pointerId === ds.pid) endDrDrag(e.pointerId, true);
    });
    dr.addEventListener('lostpointercapture', function (e) {
      if (ds && ds.pid != null && e.pointerId === ds.pid) endDrDrag(e.pointerId, true);
    });
  }
  window.addEventListener('popstate', function () {
    if (_mh.inFlight) {
      _mhClearFlight();
      return;
    }
    if (window.__hncSkipNextPop) {
      if (typeof window.__hncSkipNextPop === 'number' && window.__hncSkipNextPop > 1) window.__hncSkipNextPop--;
      else window.__hncSkipNextPop = false;
      return;
    }
    if (_mh.curDepth > 0) _mh.curDepth--;
    var shEl = document.getElementById('sheet');
    if (shEl && shEl.classList.contains('show') && !SM.closing) {
      closeSheet(0, true);
      return;
    }
    var drOpen = (dr && dr.classList.contains('show')) || (typeof V6 === 'object' && V6 && V6.scalpel && V6.scalpel.open);
    if (drOpen && typeof closeScalpelDrawer === 'function') {
      closeScalpelDrawer(true);
    }
  });
})();

/* ═════════════════════ v6.1.0-rc.1 一句话热点省电与健康体检单（按需拉取 · 平时 0 轮询） ═════════════════════ */
var QH_DEF_META = {
  hotspot_forward: { title: '热点与转发设置', icon: 'wifi', color: 'blue', target: 'scard-hs', targetLabel: '热点设置' },
  zero_wakeup_power: { title: '守护进程后台负载', icon: 'bolt', color: 'green', target: 'pwr', targetLabel: '功耗自测' },
  shaping_offload: { title: '限速与加速规则一致性', icon: 'shield', color: 'orange', target: 'scard-dpv', targetLabel: '限速检验' },
  tmpfs_config: { title: '内存空间与配置完整性', icon: 'cpu', color: 'purple', target: 'json-health', targetLabel: '配置健康' }
};
var QH_FIX_LABELS = {
  hotspot_start: '一键开启热点',
  restart_service: '一键重启恢复服务',
  self_studio_start: '关闭后台自训采样',
  dataplane_verify_run: '一键重下发修复限速',
  self_attrib_purge: '一键清理运行空间',
  json_doctor_repair: '一键修复损坏配置',
  refresh: '重新扫描设备',
  clsact_mode_set: '一键切为始终兜底',
  cache_clear: '一键释放运行空间'
};
function qhNormStatus(raw) {
  var s = String(raw || '').toLowerCase().trim();
  if (s === 'fail' || s === 'error' || s === 'bad' || s === 'critical') return 'fail';
  if (s === 'warn' || s === 'warning' || s === 'degraded' || s === 'bypass' || s === 'bypass_offload') return 'warn';
  if (s === 'unavailable' || s === 'unknown' || s === 'pending' || s === 'skipped' || s === 'n/a' || !s) return 'unavailable';
  if (s === 'info' || s === 'idle') return 'info';
  if (s === 'ok' || s === 'pass' || s === 'healthy' || s === 'good') return 'ok';
  return 'info';
}
function qhPickCards(r) {
  if (!r || typeof r !== 'object') return [];
  var cards = [r.cards, r.items, r.checks, r.dimensions].find(Array.isArray);
  return cards && cards.every(function (c) {
    return c && typeof c === 'object' && (c.id || c.key || c.title || c.label || c.name);
  }) ? cards : [];
}
function qhAppPending(c) {
  return !!c && c.id === 'shaping_offload' && (c.reason_code === 'app_limits_pending' || !!c.metrics && c.metrics.app_limits_pending === true);
}
// 设置摘要与弹层使用相同结论，避免总评正常掩盖待同步或不可读的分项。
function qhSummaryState(raw) {
  var cards = qhPickCards(raw);
  var declared = raw.overall || raw.status || raw.overall_status || raw.level || raw.grade;
  var initial = declared ? qhNormStatus(declared) : 'ok';
  var worst = cards.length ? initial : 'unavailable';
  var rank = { ok: 0, info: 1, unavailable: 2, warn: 3, fail: 4 };
  cards.forEach(function (c) {
    var st = qhNormStatus(c.status || c.level || c.state);
    if (rank[st] > rank[worst]) worst = st;
  });
  var fallback = { ok: '当前检查项未见异常', fail: '有异常项，请查看下方原因', warn: '部分设置需要核对',
    unavailable: '部分状态暂不可读，请稍后复测', info: '请查看各项检查结果' };
  var summary = raw.summary && typeof raw.summary === 'object' ? raw.summary : null;
  var headline = worst === initial && (raw.headline || raw.one_liner || raw.summary_text ||
    (typeof raw.summary === 'string' && raw.summary) || (summary && (summary.headline || summary.text)));
  if (worst !== 'fail' && initial === 'ok' && cards.some(qhAppPending)) {
    worst = 'warn';
    headline = '应用限速待同步，请稍后复测';
  }
  return { status: worst, headline: String(headline || fallback[worst]) };
}
function qhParseActionSpec(specStr, extraParams) {
  var raw = String(specStr || '').trim();
  if (!raw) return null;
  var parts = raw.split(/\s+/).filter(Boolean);
  var act = parts[0] || '';
  if (!act || act.length > 48 || !/^[a-z][a-z0-9_]+$/.test(act)) return null;
  var p = {};
  if (extraParams && typeof extraParams === 'object') {
    Object.keys(extraParams).forEach(function (k) {
      if (extraParams[k] !== undefined && extraParams[k] !== null) p[k] = String(extraParams[k]);
    });
  }
  for (var i = 1; i < parts.length; i++) {
    var tok = parts[i], eqIdx = tok.indexOf('=');
    if (eqIdx > 0) p[tok.slice(0, eqIdx)] = tok.slice(eqIdx + 1);
    else if (act === 'self_studio_start' && !p.mode) p.mode = tok;
    else if (act === 'clsact_mode_set' && !p.mode) p.mode = tok;
  }
  if (act === 'self_studio_start' && !p.mode) p.mode = 'off';
  if (act === 'clsact_mode_set') {
    if (!p.mode || p.mode === 'always') p.mode = 'on';
  }
  if (act === 'dataplane_verify_run' && p.resync == null && p.repair == null) { p.resync = '1'; p.check_goroutineleak = '0'; }
  return { name: act, params: p };
}
function renderQuickHealthSheet(raw, keepScroll) {
  var sh = $('#sheet');
  var bodyHtml = '';
  var heading = '<h3>一句话省电与健康体检</h3>' +
    '<div class="sub">按需检查转发设置、后台负载、限速规则和运行空间。实际联网与速率请在客户端验证。</div>';
  if (!raw) {
    bodyHtml = heading +
      '<div class="dbox" style="text-align:center;padding:24px 14px"><span class="spin" style="margin-right:8px;vertical-align:-2px"></span>正在读取实时健康状态…</div>' +
      '<div class="btns" style="margin-top:12px"><button type="button" class="btn sec wide press" data-close>关闭</button></div>';
  } else if (raw._err) {
    bodyHtml = heading +
      '<div class="qh-hero is-warn">' +
        '<span class="qh-hero-ic">' + ico('warn') + '</span>' +
        '<div class="qh-hero-txt"><div class="qh-hero-t">暂未获取到实时体检结果</div><div class="qh-hero-s">' + esc(raw._err) + '</div></div>' +
      '</div>' +
      (S.refreshMode === 'realtime'
        ? '<div class="qh-card is-warn"><div class="qh-card-top"><span class="qh-card-l">' + gi('orange', 'bolt') + '<span>前台刷新模式耗电提示</span></span><span class="badge b-warn">可省电</span></div>' +
          '<div class="qh-card-sum">当前处于「实时刷新」高频模式</div><div class="qh-card-det">日常挂机使用建议切回「均衡刷新」，在保持流畅度的同时减少前台桥接唤醒。</div>' +
          '<div class="qh-card-acts"><button type="button" class="btn pri press" data-act="qh-set-balanced">一键切回均衡刷新</button></div></div>'
        : '') +
      '<div class="btns" style="margin-top:12px"><button type="button" class="btn sec press" data-act="qh-refresh">' + ico('refresh') + '<span>重试体检</span></button><button type="button" class="btn pri press" data-close>关闭</button></div>';
  } else {
    var cards = qhPickCards(raw);
    var outcome = qhSummaryState(raw), worst = outcome.status, headline = outcome.headline;
    var sumObj = raw.summary && typeof raw.summary === 'object' ? raw.summary : null;
    var subline = String(raw.subline || raw.subtitle || raw.detail || (sumObj && sumObj.detail) || ('本机按需快照检测 · 平时后台 0 额外轮询' + (raw.checked_at ? ' · ' + ago(raw.checked_at) : '')));
    var heroCls = worst === 'fail' ? ' is-fail' : (worst === 'ok' ? '' : ' is-warn');
    var heroIc = worst === 'fail' ? 'warn' : (worst === 'warn' || worst === 'unavailable' || worst === 'info' ? 'info' : 'shield');
    var shownPowerBtn = false;

    var cardsHtml = cards.map(function (c, idx) {
      c = c || {};
      var cid = String(c.id || c.key || ('item_' + idx));
      var meta = QH_DEF_META[cid] || { title: '健康检查项', icon: 'check', color: 'blue', target: '', targetLabel: '查看详情' };
      var st = qhNormStatus(c.status || c.level || c.state);
      var appPending = qhAppPending(c), wasOK = st === 'ok';
      if (appPending && wasOK) st = 'warn';
      var isPowerCard = cid === 'zero_wakeup_power' || /省电|唤醒|功耗/.test(String(c.title || c.label || meta.title));
      if (isPowerCard && S.refreshMode === 'realtime' && st === 'ok') st = 'warn';
      var bdgCls = st === 'fail' ? 'b-red' : (st === 'warn' ? 'b-warn' : (st === 'unavailable' ? 'b-gray' : (st === 'info' ? 'b-acc' : 'b-ok')));
      var bdgTxt = String(c.status_label || c.badge || c.state_cn || (st === 'fail' ? '需修复' : st === 'warn' ? '可优化' : st === 'unavailable' ? '暂不可读' : st === 'info' ? '提示' : '健康'));
      var cTitle = String(c.title || c.label || c.name || meta.title);
      var cSum = String(c.verdict || c.summary || c.headline || c.value || c.text_cn || '');
      var cDet = String(c.detail || c.desc || c.message || c.reason || '');
      if (appPending) {
        if (wasOK) { bdgTxt = '待同步'; cSum = '应用限速待同步'; cDet = '请稍后复测。'; }
        else if (c.reason_code !== 'app_limits_pending' || !cSum) {
          cDet += (cDet ? ' · ' : '') + '应用限速待同步';
        }
      }
      var fixRaw = String(c.fix_action || (c.fix && c.fix.action) || '').trim();
      var fixParams = (c.fix_params && typeof c.fix_params === 'object') ? c.fix_params : ((c.fix && typeof c.fix.params === 'object') ? c.fix.params : null);
      var spec = c.fix_kind === 'nav' ? null : qhParseActionSpec(fixRaw, fixParams);
      var fixLbl = String(c.fix_label || c.fix_text || (c.fix && c.fix.label) || (spec && QH_FIX_LABELS[spec.name]) || '一键修复');
      // 兼容旧服务端把 refresh 标成恢复转发的回包。
      if (spec && spec.name === 'refresh') {
        fixLbl = QH_FIX_LABELS.refresh;
        if (c.reason_code === 'ip_forward_disabled' || /恢复.*转发/.test(cDet)) {
          cDet = '请在系统设置中核对网络共享。重新扫描只更新设备列表，不会更改转发开关。';
        }
      }
      var jumpTo = String(c.jump_target || c.target || c.nav_target || meta.target || '');
      var jumpLbl = String((c.fix_kind === 'nav' && c.fix_label) ? c.fix_label : (c.jump_label || c.target_label || meta.targetLabel || '前往设置'));
      var acts = '';
      if (spec) {
        acts += '<button type="button" class="btn ' + (st === 'fail' ? 'dan' : 'pri') + ' press" data-qh-fix="' + esc(fixRaw) + '" data-qh-params="' + esc(fixParams ? JSON.stringify(fixParams) : '') + '">' + ico('tool') + '<span>' + esc(fixLbl) + '</span></button>';
      }
      if (isPowerCard && S.refreshMode === 'realtime') {
        shownPowerBtn = true;
        acts += '<button type="button" class="btn pri press" data-act="qh-set-balanced">' + ico('bolt') + '<span>一键切回均衡刷新</span></button>';
      }
      if (jumpTo) {
        acts += '<button type="button" class="btn sec press" data-qh-jump="' + esc(jumpTo) + '"><span>' + esc(jumpLbl) + '</span>' + ico('right') + '</button>';
      }
      var giCol = st === 'fail' ? 'red' : (st === 'warn' ? 'orange' : (st === 'unavailable' ? 'gray' : (st === 'ok' ? 'green' : meta.color)));
      var iconKey = st === 'unavailable' ? 'info' : meta.icon;
      return '<div class="qh-card' + (st === 'fail' ? ' is-fail' : st === 'warn' ? ' is-warn' : '') + '" data-qh-id="' + esc(cid) + '">' +
        '<div class="qh-card-top"><span class="qh-card-l">' + gi(giCol, iconKey) + '<span>' + esc(cTitle) + '</span></span><span class="badge ' + bdgCls + '">' + esc(bdgTxt) + '</span></div>' +
        (cSum ? '<div class="qh-card-sum">' + esc(cSum) + '</div>' : '') +
        (cDet ? '<div class="qh-card-det">' + esc(cDet) + '</div>' : '') +
        (isPowerCard && S.refreshMode === 'realtime' ? '<div class="qh-card-det" style="color:var(--badge-warn)">当前前台处于「实时刷新」档位，切回「均衡刷新」可进一步降低亮屏轮询开销。</div>' : '') +
        (acts ? '<div class="qh-card-acts">' + acts + '</div>' : '') +
      '</div>';
    }).join('');

    if (!shownPowerBtn && S.refreshMode === 'realtime') {
      cardsHtml += '<div class="qh-card is-warn" data-qh-id="realtime_mode_hint">' +
        '<div class="qh-card-top"><span class="qh-card-l">' + gi('orange', 'bolt') + '<span>前台轮询省电建议</span></span><span class="badge b-warn">可省电</span></div>' +
        '<div class="qh-card-sum">当前设备页为「实时刷新」高频档位</div>' +
        '<div class="qh-card-det">切回「均衡刷新」后按在线状态智能降频，日常看管更省电。</div>' +
        '<div class="qh-card-acts"><button type="button" class="btn pri press" data-act="qh-set-balanced">' + ico('bolt') + '<span>一键切回均衡刷新</span></button></div>' +
      '</div>';
    }

    bodyHtml = heading +
      '<div class="qh-hero' + heroCls + '">' +
        '<span class="qh-hero-ic">' + ico(heroIc) + '</span>' +
        '<div class="qh-hero-txt"><div class="qh-hero-t">' + esc(headline) + '</div><div class="qh-hero-s">' + esc(subline) + '</div></div>' +
      '</div>' +
      '<div class="qh-list">' + (cardsHtml || '<div class="empty">暂无体检分项明细</div>') + '</div>' +
      '<div class="btns" style="margin-top:12px"><button type="button" class="btn sec press" data-act="qh-refresh">' + ico('refresh') + '<span>重新体检</span></button><button type="button" class="btn pri press" data-close>完成</button></div>';
  }

  if (keepScroll && sh && sh.classList.contains('show') && sh.dataset.kind === 'quick-health') {
    var sbQh = sheetBodyEl(), topY = sbQh.scrollTop;
    sbQh.innerHTML = bodyHtml;
    sbQh.scrollTop = topY;
  } else {
    sheet(bodyHtml, { kind: 'quick-health', tall: true });
  }
}
function openQuickHealthSheet(forceRefresh) {
  var isOpen = function () {
    var sh = $('#sheet');
    return sh && sh.classList.contains('show') && sh.dataset.kind === 'quick-health';
  };
  if (S.quickHealthFixBusy) {
    if (!isOpen()) renderQuickHealthSheet({ _err: '体检操作仍在进行，请稍后重新检查' }, false);
    else toast('体检操作仍在进行，请稍候', 'warn');
    return Promise.resolve(null);
  }
  var seq = S.quickHealthSeq = (S.quickHealthSeq || 0) + 1, session = S.dpiSession;
  renderQuickHealthSheet(null, isOpen());
  return api.get('/api/health_check', forceRefresh ? { refresh: 1 } : null, { timeout: 12000 }).then(function (r) {
    if (!qhPickCards(r).length) throw new Error('未收到完整体检结果');
    return r;
  }).catch(function (e) {
    return { _err: errText(e) };
  }).then(function (r) {
    if (seq !== S.quickHealthSeq || session !== S.dpiSession) return null;
    S.quickHealth = r;
    if (isOpen()) renderQuickHealthSheet(r, true);
    if (S.page === 'settings' && typeof renderSettings === 'function') renderSettings(false);
    return r;
  });
}
function execQuickHealthFix(fixActRaw, fixParamsObj, btnEl) {
  var parsedParams = fixParamsObj;
  if (typeof fixParamsObj === 'string' && fixParamsObj) {
    try { parsedParams = JSON.parse(fixParamsObj); }
    catch (_) { toast('体检参数不可读，请刷新后重试', 'err'); return Promise.resolve(false); }
  }
  var spec = qhParseActionSpec(fixActRaw, parsedParams);
  if (!spec || (!Object.prototype.hasOwnProperty.call(QH_FIX_LABELS, spec.name) && spec.name !== 'conn_block_del')) {
    toast('不支持的修复动作', 'err');
    return Promise.resolve(false);
  }
  var label = QH_FIX_LABELS[spec.name] || '解除连接封锁';
  var repair = isDataplaneRepair(spec.name, spec.params);
  var verify = spec.name === 'dataplane_verify_run';
  if (api.syncBusy) { toast(errText(repairConflict()), 'warn'); return Promise.resolve(false); }
  if (S.quickHealthFixBusy || S.quickRepairBusy || api.repairBusy ||
      (verify && typeof DPV_STATE !== 'undefined' && (DPV_STATE.loading || DPV_STATE.reading)) ||
      (repair && (api.queuedActions || api.writeInFlight))) {
    toast('有其他操作正在执行，本次未提交，请稍后重试', 'warn');
    return Promise.resolve(false);
  }
  // 从提交到复测共用同一代次。旧快照和旧会话不能覆盖本次结果或继续执行下一步。
  var seq = S.quickHealthSeq = (S.quickHealthSeq || 0) + 1, session = S.dpiSession;
  var current = function () { return seq === S.quickHealthSeq && session === S.dpiSession; };
  S.quickHealthFixBusy = true;
  if (verify) S.quickRepairBusy = true;
  if (repair) toast('正在修复限速，最长约 3 分钟。其他修改请在完成后提交。', 'warn');
  var feedback = function (r) {
    var status = r && r.status;
    if (spec.name === 'hotspot_start' && r && r.ok === true && status === 'queued') {
      return { ok: true, text: '热点启动请求已提交，等待系统确认', tone: 'warn' };
    }
    var ok = !!r && r.ok === true && (!status || status === 'applied' || status === 'verified');
    if (spec.name === 'json_doctor_repair') {
      var report = r && r.json_repair;
      if (!report || !Number.isInteger(report.repaired_count) || report.repaired_count < 0 || !Array.isArray(report.remaining_files)) {
        return { ok: false, text: '未收到配置修复明细，请核对复测结果', tone: 'warn' };
      }
      var remaining = report.remaining_files;
      var summary = '已修复 ' + report.repaired_count + ' 项，剩余异常 ' + remaining.length + ' 项';
      if (remaining.length) summary += '（' + remaining.join('、') + '）';
      if (status === 'unsupported') summary += '，无可自动恢复的同名备份';
      ok = ok && status === 'verified' && !remaining.length;
      return { ok: ok, text: summary, tone: ok ? 'ok' : status === 'failed' ? 'err' : 'warn' };
    }
    if (ok && spec.name === 'refresh') return { ok: true, text: '已请求重新扫描设备，不会更改转发开关', tone: 'ok' };
    var state = status === 'partial' ? '仅部分完成' : status === 'pending_sync' ? '待同步' :
      !ok ? '执行未确认' : status === 'verified' ? '已核验' : '请求已下发';
    var text = label + ' · ' + state;
    if (r && typeof r.detail === 'string' && r.detail && r.detail.length < 100 && r.detail.charAt(0) !== '{') text += ' · ' + r.detail;
    return { ok: ok, text: text, tone: ok ? 'ok' : status === 'failed' ? 'err' : 'warn' };
  };
  var runChain = function () {
    if (spec.name === 'clsact_mode_set') return changeGuardMode(spec.params.mode);
    return api.action(spec.name, spec.params).then(function (res) {
      if (!current()) return null;
      if (spec.name === 'self_studio_start') return studioWriteFeedback(res, spec.params.mode);
      var first = feedback(res);
      var next = spec.name === 'self_attrib_purge' ? 'cache_clear' : spec.name === 'cache_clear' ? 'self_attrib_purge' : '';
      if (!next || !first.ok) return first;
      var incomplete = function (why) {
        return { ok: false, text: label + '仅部分完成 · ' + QH_FIX_LABELS[next] + '未确认 · ' + why, tone: 'warn' };
      };
      return api.action(next, {}).then(function (r) {
        return feedback(r).ok ? first : incomplete(r.detail || r.status || '回包无效');
      }, function (e) { return incomplete(errText(e)); });
    });
  };
  var run = runChain().catch(function (e) {
    if (e.body && e.body.error === 'diagnostic busy') {
      return { ok: false, text: '限速核验正在进行，本次操作未提交，请稍后重试', tone: 'warn' };
    }
    if (e.body && (e.body.status === 'partial' || e.body.status === 'pending_sync' ||
        (spec.name === 'json_doctor_repair' && e.body.json_repair))) return feedback(e.body);
    return { ok: false, text: label + '未确认 · ' + errText(e), tone: 'err' };
  }).then(function (result) {
    if (!current()) return false;
    toast(result.text, result.tone);
    var waitMs = !result.ok ? 0 : spec.name === 'restart_service' ? 2200 : spec.name === 'hotspot_start' ? 1500 : 250;
    return new Promise(function (resolve) { setTimeout(resolve, waitMs); }).then(function () {
      if (!current()) return null;
      return Promise.all([
        api.get('/api/health_check', { refresh: 1 }, { timeout: 12000 }).then(function (hr) {
          if (!hr || !qhPickCards(hr).length) throw new Error('未收到完整体检结果');
          return Object.assign({}, hr, { subline: result.text + (hr.subline ? ' · ' + hr.subline : '') });
        }).catch(function (e) { return { _err: result.text + ' · 复测失败 · ' + errText(e) }; }),
        typeof loadLive === 'function' ? loadLive().catch(function () {}) : Promise.resolve(),
        typeof loadConfig === 'function' ? loadConfig().catch(function () {}) : Promise.resolve()
      ]);
    }).then(function (values) {
      if (!values || !current()) return false;
      var hr = values[0];
      S.quickHealth = hr;
      var sh = $('#sheet');
      if (sh && sh.classList.contains('show') && sh.dataset.kind === 'quick-health') renderQuickHealthSheet(hr, true);
      if (hr._err) toast(hr._err, 'warn');
      if (S.page === 'settings' && typeof renderSettings === 'function') renderSettings(false);
      else if (S.page === 'devices' && typeof renderDevices === 'function') renderDevices(false);
      if (repair && qhPickCards(hr).some(qhAppPending)) {
        toast('应用限速待同步，请稍后复测', 'warn');
        return false;
      }
      return result.ok && !hr._err;
    });
  }).catch(function (e) {
    if (current()) toast(errText(e), 'err');
    return false;
  });
  var release = function () {
    S.quickHealthFixBusy = false;
    if (verify) S.quickRepairBusy = false;
  };
  run = run.then(function (ok) { release(); return ok; }, function (e) { release(); throw e; });
  return btnEl && typeof busyWhile === 'function' ? busyWhile(btnEl, run) : run;
}
function jumpQuickHealthTarget(target, cardId) {
  var t = String(target || '').trim();
  var cid = String(cardId || '').trim();
  closeSheet(0);
  if (!t) return;
  if (t === 'json-health' || t === 'json_health') { location.href = 'json-health.html'; return; }
  if (t === 'devices') { if (typeof go === 'function') go('devices'); return; }
  if (t === 'vector') { if (typeof go === 'function') go('vector'); return; }
  if (t === 'stats') {
    var isPowerJump = cid === 'zero_wakeup_power' || (!cid && S && S.quickHealth && qhPickCards(S.quickHealth).some(function (x) {
      return x && x.id === 'zero_wakeup_power' && (x.nav_target === 'stats' || x.target === 'stats');
    }));
    if (isPowerJump) {
      S.setLv = 'all'; S.open['scard-maint'] = true; S.open.pwr = true;
      if (typeof go === 'function') go('settings');
      if (typeof renderSettings === 'function') renderSettings(false);
      if (typeof loadPower === 'function') loadPower(false);
    } else {
      if (typeof go === 'function') go('stats');
    }
    return;
  }
  if (t === 'settings') {
    S.setLv = 'all'; S.open['scard-diag'] = true;
    if (typeof go === 'function') go('settings');
    if (typeof renderSettings === 'function') renderSettings(false);
    return;
  }
  if (t === 'dpi-studio' || t === 'self_studio') {
    goDpiStudio();
    return;
  }
  if (t === 'hotspot' || t === 'hotspot_forward' || t === 'scard-hs') {
    S.setLv = 'all'; S.open['scard-hs'] = true;
    if (typeof go === 'function') go('settings');
    if (typeof renderSettings === 'function') renderSettings(false);
    return;
  }
  if (t === 'power' || t === 'pwr' || t === 'zero_wakeup_power' || t === 'scard-maint' || t === 'tmpfs_config' || t === 'maint') {
    S.setLv = 'all'; S.open['scard-maint'] = true;
    if (t === 'power' || t === 'pwr' || t === 'zero_wakeup_power') S.open.pwr = true;
    if (typeof go === 'function') go('settings');
    if (typeof renderSettings === 'function') renderSettings(false);
    if (S.open.pwr && typeof loadPower === 'function') loadPower(false);
    return;
  }
  if (t === 'dpv' || t === 'shaping_offload' || t === 'scard-dpv' || t === 'offload') {
    S.setLv = 'all'; S.open['scard-dpv'] = true;
    if (typeof go === 'function') go('settings');
    if (typeof renderSettings === 'function') renderSettings(false);
    if (typeof dpvLoadSilent === 'function') dpvLoadSilent();
    return;
  }
  if (t === 'guard' || t === 'scard-guard') {
    S.setLv = 'all'; S.open['scard-guard'] = true;
    if (typeof go === 'function') go('settings');
    if (typeof renderSettings === 'function') renderSettings(false);
    return;
  }
  if (t.indexOf('scard-') === 0) {
    S.setLv = 'all'; S.open[t] = true;
    if (typeof go === 'function') go('settings');
    if (typeof renderSettings === 'function') renderSettings(false);
  }
}

