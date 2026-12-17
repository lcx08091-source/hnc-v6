/* Motion preferences, route transitions, shared spring dynamics and appearance. */
'use strict';

var motionParams = { speed: 1, stiffness: 1, damping: 1, stretch: 1, zoom: 1.08 };
var liveEffects = new Set();
var cssPlayback = typeof document.getAnimations === 'function' &&
  typeof CSSAnimation !== 'undefined' && typeof CSSTransition !== 'undefined';

function syncPlaybackRate(effect) {
  if (effect.updatePlaybackRate) effect.updatePlaybackRate(motionParams.speed);
  else effect.playbackRate = motionParams.speed;
}
function syncCssRates(host) {
  if (!cssPlayback || !host || !host.getAnimations) return;
  host.getAnimations().forEach(function (effect) {
    if (effect instanceof CSSAnimation || effect instanceof CSSTransition) syncPlaybackRate(effect);
  });
}
function onCssStart(event) {
  if (motionParams.speed !== 1) syncCssRates(event.target);
}
if (cssPlayback) {
  document.addEventListener('animationstart', onCssStart, true);
  document.addEventListener('transitionrun', onCssStart, true);
}
window.HNCMotion = (function () {
  var limits = { speed: [.25, 2.5], stiffness: [.3, 2], damping: [.3, 2], stretch: [0, 2], zoom: [1, 1.25] };
  var defaults = Object.assign({}, motionParams);
  function get() { return Object.assign({}, motionParams); }
  function set(values) {
    var oldRate = motionParams.speed;
    Object.keys(limits).forEach(function (key) {
      var value = values && values[key], bounds = limits[key];
      if (typeof value === 'number' && isFinite(value)) motionParams[key] = clamp(value, bounds[0], bounds[1]);
    });
    if (oldRate !== motionParams.speed) {
      liveEffects.forEach(syncPlaybackRate);
      syncCssRates(document);
    }
    applyMotion();
    if (typeof paintLens === 'function' && typeof L !== 'undefined' && L) paintLens();
    return get();
  }
  return { get: get, set: set, reset: function () { return set(defaults); } };
})();

/* Exact unit-mass spring solution, valid for all three damping regimes. A new
   destination is just a change of origin. The current velocity is preserved.
   All coordinates use CSS pixels (or a normalized fraction) and seconds. */
function advanceSpring(x, v, to, k, c, dt) {
  k *= motionParams.stiffness;
  var half = c * motionParams.damping * .5;
  var d = x - to, q = half * half - k, a, b;
  var t = clamp(dt, 0, .25) * motionParams.speed;
  if (q > 1e-6) {
    var gap = Math.sqrt(q);
    var slow = Math.exp((-half + gap) * t), fast = Math.exp((-half - gap) * t);
    a = (slow + fast) * .5;
    b = (slow - fast) / (2 * gap);
  } else {
    var decay = Math.exp(-half * t), w = Math.sqrt(Math.max(0, -q));
    a = decay * Math.cos(w * t);
    b = decay * (w < .001 ? t : Math.sin(w * t) / w);
  }
  return { x: to + d * a + (v + d * half) * b, v: v * a - (d * k + v * half) * b };
}

var _HAS_LINEAR = false;
try { _HAS_LINEAR = !!(window.CSS && CSS.supports && CSS.supports('transition-timing-function', 'linear(0, 1)')); } catch (_) {}
var _CY_EASE = _HAS_LINEAR ? 'linear(0, .17 12%, .78 47%, .86 65%, 1)' : 'cubic-bezier(.2,.8,.26,1)';
var EASE = { q: 'ease-out', soft: 'ease-out' };

function motionTheme() {
  var r = document.documentElement;
  if (!r || !r.getAttribute) return 'default';
  var g = r.getAttribute('data-glass');
  if (g === 'liquid') return 'liquid';
  if (g === 'frosted') return 'frosted';
  if (r.getAttribute('data-style') === 'cyber') return 'cyber';
  return 'default';
}

function themePhys(mode) {
  var m = mode || motionTheme(), bouncy = typeof FX !== 'undefined' && FX.spring === 'bouncy';
  var profiles = {
    liquid: {
      q: bouncy ? 'cubic-bezier(.19,1.12,.36,1)' : 'cubic-bezier(.2,1.04,.33,1)',
      soft: 'cubic-bezier(.2,.83,.27,1)',
      lens: { k: bouncy ? 500 : 670, c: bouncy ? 34 : 43 },
      sheet: { k: bouncy ? 350 : 425, c: bouncy ? 31 : 38 },
      foldMs: 330, page: { dur: 310, step: 17, y: 12 },
      stagger: { max: 9, delay: 21, dur: 340, y: 10 },
      seg: { dur: 290 }, numDur: 375
    },
    frosted: {
      q: 'cubic-bezier(.22,.95,.34,1)', soft: 'cubic-bezier(.28,.83,.25,1)',
      lens: { k: 525, c: 46 }, sheet: { k: 355, c: 38.5 },
      foldMs: 345, page: { dur: 295, step: 12, y: 7 },
      stagger: { max: 8, delay: 18, dur: 290, y: 6 },
      seg: { dur: 265 }, numDur: 300
    },
    cyber: {
      q: _CY_EASE, soft: 'cubic-bezier(.12,.86,.17,1)',
      lens: { k: 1740, c: 83.5 }, sheet: { k: 1260, c: 71 },
      foldMs: 170, page: { dur: 156, step: 9, y: 4 },
      stagger: { max: 12, delay: 14, dur: 145, y: 3 },
      seg: { dur: 145 }, numDur: 155, numSteps: 5
    },
    default: {
      q: 'cubic-bezier(.17,.85,.25,1)', soft: 'cubic-bezier(.16,.82,.3,1)',
      lens: { k: 1280, c: 72 }, sheet: { k: 885, c: 59.5 },
      foldMs: 180, page: { dur: 155, step: 0, y: 3 },
      stagger: { max: 8, delay: 10, dur: 145, y: 3 },
      seg: { dur: 140 }, numDur: 150
    }
  };
  var p = profiles[m] || profiles.default;
  p.mode = m;
  p.seg.ease = p.q;
  if (m === 'liquid') {
    var variant = document.documentElement.getAttribute('data-lg-variant');
    if (variant === 'pure') { p.lens.k *= 1.18; p.lens.c *= 1.15; }
    if (variant === 'dew') { p.lens.k *= .85; p.lens.c *= .86; }
  }
  return p;
}

// 实时响应系统级「减少动态效果」切换，无需刷新页面即刻降级/恢复
try {
  var _rmMQ = matchMedia('(prefers-reduced-motion: reduce)');
  var _syncCalm = function (e) {
    calm = !!e.matches;
    if (typeof applyMotion === 'function') applyMotion();
  };
  if (_rmMQ.addEventListener) _rmMQ.addEventListener('change', _syncCalm);
  else if (_rmMQ.addListener) _rmMQ.addListener(_syncCalm);
} catch (_) {}

function motionOn() {
  return !calm && !document.documentElement.classList.contains('calm') && (typeof S === 'undefined' || S.motion !== false);
}
function anim(el, frames, opt) {
  if (!el || !el.animate || !motionOn()) return null;
  var tp = themePhys();
  try {
    var a = el.animate(frames, Object.assign({ duration: tp.page.dur, easing: tp.q }, opt));
    a.playbackRate = motionParams.speed;
    liveEffects.add(a);
    function clear() { liveEffects.delete(a); }
    a.addEventListener('finish', clear, { once: true });
    a.addEventListener('cancel', clear, { once: true });
    return a;
  } catch (_) { return null; }
}

/* Use individual translate to leave transform-based layout and optical layers
   intact. Only opaque themes use a reveal mask on groups of controls. */
function enterItem(el, p, i, tp) {
  var active = el._entrance && el._entrance.playState === 'running';
  var move = '0px ' + p.y + 'px', fade = tp.mode === 'frosted' ? .63 : .72, cut = 'inset(0 0 85% 0)';
  if (active) {
    var css = getComputedStyle(el);
    move = css.translate || move;
    fade = css.opacity;
    cut = css.clipPath;
    el._entrance.cancel();
  }
  var frames;
  switch (tp.mode) {
    case 'liquid':
      frames = [{ translate: move }, { translate: '0px 0px' }];
      break;
    case 'cyber':
      frames = [{ translate: move, clipPath: cut }, { translate: '0px 0px', clipPath: 'inset(0)' }];
      break;
    case 'frosted':
      frames = [{ translate: move, opacity: fade }, { translate: '0px 0px', opacity: 1 }];
      break;
    default:
      frames = [{ opacity: fade }, { opacity: 1 }];
  }
  el._entrance = anim(el, frames, {
    duration: p.dur, delay: active ? 0 : i * (p.step || p.delay || 0), fill: 'backwards', easing: tp.q
  });
}

function stagger(root, max) {
  if (!root || !fxOn('list') || lowFx()) return;
  var tp = themePhys(), count = 0;
  var cap = Math.min(max || tp.stagger.max, tp.stagger.max);
  for (var i = 0; i < root.children.length && count < cap; i++) {
    var child = root.children[i];
    if (!child.hidden) enterItem(child, tp.stagger, count++, tp);
  }
}
var _scrollBusyUntil = 0;
function tween(el, to, dec) {
  if (!el) return;
  var busyUntil = Math.max(_scrollBusyUntil, (typeof S !== 'undefined' && S && S.scrollBusyUntil) || 0);
  if (typeof performance !== 'undefined' && performance.now() < busyUntil) {
    if (el._twRaf) { cancelAnimationFrame(el._twRaf); el._twRaf = 0; }
    el._v = to;
    var fastTxt = to.toFixed(dec);
    if (el.textContent !== fastTxt) el.textContent = fastTxt;
    return;
  }
  if (el._twRaf) { cancelAnimationFrame(el._twRaf); el._twRaf = 0; }
  var numOn = typeof fxOn !== 'function' || fxOn('num');
  var tp = themePhys();
  var from = parseFloat(el.textContent) || 0, t0 = performance.now();
  var dur = motionOn() && numOn && !(typeof PERF !== 'undefined' && PERF.low) ? tp.numDur / (typeof motionParams === 'undefined' ? 1 : motionParams.speed) : 0;
  if (!dur || Math.abs(to - from) < Math.pow(10, -dec)) {
    el.textContent = Number(to).toFixed(dec);
    return;
  }
  if (tp.numSteps > 0) {
    // Cyber 战术终端阶梯跳变 + 冰蓝微闪指示
    if (el.classList) {
      el.classList.remove('cy-num-tick');
      void el.offsetWidth;
      el.classList.add('cy-num-tick');
      clearTimeout(el._cyTickT);
      el._cyTickT = setTimeout(function () { el.classList.remove('cy-num-tick'); }, 160);
    }
    var lastStep = -1;
    (function stepCy(t) {
      var k = Math.min(1, (t - t0) / dur);
      var qk = k >= 1 ? 1 : Math.floor(k * tp.numSteps) / tp.numSteps;
      if (qk !== lastStep) {
        lastStep = qk;
        var e = 1 - Math.pow(1 - qk, 2);
        el.textContent = (from + (to - from) * e).toFixed(dec);
      }
      if (k < 1) el._twRaf = requestAnimationFrame(stepCy);
      else { el._twRaf = 0; el.textContent = Number(to).toFixed(dec); }
    })(t0);
    return;
  }
  var pwr = tp.mode === 'liquid' ? 5 : tp.mode === 'frosted' ? 4 : 3;
  (function step(t) {
    var k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, pwr);
    el.textContent = (from + (to - from) * e).toFixed(dec);
    if (k < 1) el._twRaf = requestAnimationFrame(step);
    else el._twRaf = 0;
  })(t0);
}

/* 解析元素当前实时视觉 translateX（优先 DOMMatrix，回退 matrix3d / matrix 正则） */
function readTranslateX(el, fallback) {
  if (!el || typeof getComputedStyle !== 'function') return fallback;
  try {
    var raw = getComputedStyle(el).transform;
    if (!raw || raw === 'none') return fallback;
    var DM = typeof DOMMatrixReadOnly === 'function' ? DOMMatrixReadOnly
      : (typeof DOMMatrix === 'function' ? DOMMatrix
      : (typeof WebKitCSSMatrix === 'function' ? WebKitCSSMatrix : null));
    if (DM) {
      var dm = new DM(raw);
      if (isFinite(dm.m41)) return dm.m41;
    }
    var m3 = raw.match(/^matrix3d\((.+)\)$/);
    if (m3) {
      var x3 = parseFloat(m3[1].split(',')[12]);
      if (isFinite(x3)) return x3;
    }
    var m2 = raw.match(/^matrix\((.+)\)$/);
    if (m2) {
      var x2 = parseFloat(m2[1].split(',')[4]);
      if (isFinite(x2)) return x2;
    }
  } catch (_) {}
  return fallback;
}

/* ── 四模式分段控制器滑块物理覆写 (实时在途坐标起跳 + data-spring="1" 屏蔽 CSS transition 抢控制权) ── */
function placeSegs(root) {
  $$('.seg', root || document).forEach(function (s) {
    var on = $('button.on', s), th = $('.thumb', s);
    if (!th || !on || !on.offsetWidth) { if (th) th.style.width = '0px'; return; }
    var nx = on.offsetLeft, nw = on.offsetWidth, w = nw + 'px', tf = 'translate3d(' + nx + 'px,0,0)';
    var prevX = th._lx;
    var first = prevX == null || !th.style.transform || th.style.width === '0px';
    if (!first && !th._segAnim && th.style.width === w && th.style.transform === tf) return;
    // 连点打断时在 cancel() 前读取当前实时合成帧 translateX，杜绝跳回旧终点 th._lx
    var startX = first ? nx : readTranslateX(th, prevX);
    var prevW = first ? nw : (th.offsetWidth || parseFloat(th.style.width) || nw);
    th._lx = nx;
    th.setAttribute('data-spring', '1');
    if (th._segAnim) { try { th._segAnim.cancel(); } catch (_) {} th._segAnim = null; }
    if (first || !motionOn()) {
      th.style.transition = 'none';
      th.style.width = w;
      th.style.transform = tf;
      return;
    }
    var dx = nx - startX, adx = Math.abs(dx), dw = Math.abs(nw - prevW), tp = themePhys();
    s.style.setProperty('--seg-dir', dx >= 0 ? '1' : '-1');
    th.style.transition = 'none';
    th.style.width = w;
    th.style.transform = tf;
    if (tp.mode === 'cyber') {
      s.classList.remove('cy-seg-lock');
      void s.offsetWidth;
      s.classList.add('cy-seg-lock');
      clearTimeout(s._cySegT);
      s._cySegT = setTimeout(function () { s.classList.remove('cy-seg-lock'); }, 150);
    }
    if ((adx <= 1.5 && dw <= 1.5) || (typeof PERF !== 'undefined' && PERF.low) || !th.animate) return;
    var startW = prevW + 'px';
    var frames;
    if (tp.mode === 'liquid' && adx > 4) {
      var stretch = Math.min(1.10, 1 + adx / 380), squash = Math.max(0.92, 1 - (stretch - 1) * 0.52);
      var midX = startX + dx * 0.50, overX = nx + (dx > 0 ? 1.2 : -1.2);
      frames = [
        { width: startW, transform: 'translate3d(' + startX.toFixed(2) + 'px,0,0) scale(1,1)' },
        { width: ((prevW + nw) * 0.5).toFixed(1) + 'px', transform: 'translate3d(' + midX.toFixed(1) + 'px,0,0) scale(' + stretch.toFixed(3) + ',' + squash.toFixed(3) + ')', offset: 0.40 },
        { width: w, transform: 'translate3d(' + overX.toFixed(1) + 'px,0,0) scale(0.986,1.014)', offset: 0.80 },
        { width: w, transform: tf + ' scale(1,1)' }
      ];
    } else if (tp.mode === 'frosted' && adx > 4) {
      var midF = startX + dx * 0.52;
      frames = [
        { width: startW, transform: 'translate3d(' + startX.toFixed(2) + 'px,0,0) scale(1,1)' },
        { width: ((prevW + nw) * 0.5).toFixed(1) + 'px', transform: 'translate3d(' + midF.toFixed(1) + 'px,0,0) scale(1.018,0.992)', offset: 0.45 },
        { width: w, transform: tf + ' scale(1,1)' }
      ];
    } else {
      frames = [
        { width: startW, transform: 'translate3d(' + startX.toFixed(2) + 'px,0,0)' },
        { width: w, transform: tf }
      ];
    }
    try {
      var segAnim = anim(th, frames, { duration: tp.seg.dur, easing: tp.seg.ease });
      th._segAnim = segAnim;
      var clearSegAnim = function () { if (th._segAnim === segAnim) th._segAnim = null; };
      segAnim.onfinish = clearSegAnim;
      segAnim.oncancel = clearSegAnim;
    } catch (_) {}
  });
  if (typeof lgOn !== 'undefined' && lgOn && typeof rebindHyaliteTargets === 'function') {
    rebindHyaliteTargets(null, false);
  }
}

function pageEnterTargets(pg) {
  if (!pg) return [];
  var out = [];
  var splitMain = pg.querySelector('.dev-split > .wrap');
  var host = splitMain || pg.querySelector(':scope > .wrap') || pg;
  var kids = host.children;
  for (var i = 0; i < kids.length && out.length < 6; i++) {
    var k = kids[i];
    if (k.hidden || k.style.display === 'contents') continue;
    out.push(k);
  }
  var side = pg.querySelector('#dev-side');
  if (side && !side.hidden) out.push(side);
  return out;
}

function runPageEnterFx(to) {
  if (!to || !fxOn('page') || lowFx()) return;
  var tp = themePhys();
  pageEnterTargets(to).forEach(function (el, i) { enterItem(el, tp.page, i, tp); });
}

/* A slow launch or a backgrounded tab must never change the user's choice. */
var PERF = { low: LS.get('hnc6.lowfx', '') === '1' && LS.get('hnc6.lowfx_manual', '') === '1' };
function lowFx() { return PERF.low; }
function setLowFx(on, temporary) {
  PERF.low = !!on;
  if (!temporary) {
    LS.set('hnc6.lowfx_manual', on ? '1' : '0');
    LS.set('hnc6.lowfx', on ? '1' : '0');
  }
  document.documentElement.classList.toggle('lowfx', PERF.low);
  if (typeof liquidGlass === 'function') liquidGlass();
  applyMotion();
}
document.documentElement.classList.toggle('lowfx', PERF.low);

function Spring(p, onFrame, onRest) {
  this.k = p.k;
  this.c = p.c;
  this.x = this.v = this.to = this.raf = this.last = 0;
  this.onFrame = onFrame;
  this.onRest = onRest;
  this.eps = .3;
  this.tick = this.step.bind(this);
}
Spring.prototype.set = function (x) {
  this.stop();
  this.x = this.to = x;
  this.v = 0;
  this.onFrame(x);
};
Spring.prototype.stop = function () {
  if (this.raf) cancelAnimationFrame(this.raf);
  this.raf = this.last = 0;
};
Spring.prototype.go = function (to, v, p) {
  this.to = to;
  if (v != null) this.v = v;
  if (p) { this.k = p.k; this.c = p.c; }
  if (!motionOn()) {
    this.set(to);
    if (this.onRest) this.onRest();
  } else if (!this.raf) this.raf = requestAnimationFrame(this.tick);
};
Spring.prototype.step = function (t) {
  var next = advanceSpring(this.x, this.v, this.to, this.k, this.c, this.last ? (t - this.last) / 1000 : 1 / 120);
  this.last = t;
  this.x = next.x;
  this.v = next.v;
  if (!motionOn() || (Math.abs(this.x - this.to) < this.eps && Math.abs(this.v) < this.eps * 10)) {
    this.set(this.to);
    if (this.onRest) this.onRest();
  } else {
    this.raf = requestAnimationFrame(this.tick);
    this.onFrame(this.x);
  }
};
function springP() { return themePhys().sheet; }
function appleSheet() { return motionOn() && !lowFx(); }
var SM = { open: false, closing: false, h: 520 };
var shSpring = new Spring({ k: 340, c: 32.5 }, function (y) {
  var sh = $('#sheet');
  if (!sh) return;
  y = Math.max(-20, y);
  sh.style.transform = 'translate3d(-50%,' + y.toFixed(2) + 'px,0)';
  if (SM.open && !SM.closing) {
    var sc = $('#scrim');
    if (sc && y > 0) sc.style.opacity = String(clamp(1 - y / Math.max(240, SM.h * 0.95), 0, 1).toFixed(3));
    else if (sc) sc.style.opacity = '';
  }
}, function () {
  var sh = $('#sheet'), sc = $('#scrim');
  if (SM.closing) {
    SM.closing = false;
    if (sh) { sh.classList.remove('closing', 'is-spring', 'is-dragging'); sh.style.transform = ''; sh.style.opacity = ''; sh.style.transition = ''; }
    if (sc) sc.style.opacity = '';
  } else if (sh) {
    sh.classList.remove('is-spring');
    if (SM.open && Math.abs(shSpring.x) < .5) sh.style.transform = 'translate3d(-50%,0,0)';
    if (sc) sc.style.opacity = '';
  }
});

/* ═════════════════════ 动画效果(可逐项选择) ═════════════════════
   title/haptic 不算"动画"(滚动驱动 / 震动), 不受「界面动画」总开关和系统「减少动态效果」影响;
   其余效果在总开关关闭或系统要求减少动态效果时一律停用。 */
var FX_LIST = [
  ['title', '大标题收起', '滚动时将页面标题收进顶栏（液态玻璃 / 毛玻璃）'],
  ['page', '页面切换', '切换标签时按当前主题动效语言原地浮现'],
  ['sheet', '弹层跟手物理', '弹层支持跟手下拉阻尼与速度继承丝滑收起'],
  ['morph', '共享元素展开', '弹层从点击位置平滑展开'],
  ['press', '按压回弹', '按主题材质呈现水滴微鼓、阻尼软压或战术锁定'],
  ['list', '列表浮现', '进入页面或筛选时逐行错开浮现'],
  ['num', '数字滚动', '速率、流量数字平滑过渡（赛博模式为阶梯跳变）'],
  ['haptic', '触感反馈', '开关、长按、确认时轻震一下']
];
var FX_PRESETS = {
  calm: { title: true, page: false, sheet: true, morph: false, press: false, list: false, num: false, haptic: true, spring: 'light' },
  std: { title: true, page: true, sheet: true, morph: false, press: true, list: false, num: true, haptic: true, spring: 'light' },
  lively: { title: true, page: true, sheet: true, morph: true, press: true, list: true, num: true, haptic: true, spring: 'bouncy' }
};
var FX = (function () {
  var d = Object.assign({}, FX_PRESETS.std), o = null;
  try { o = JSON.parse(LS.get('hnc6.fx', '') || 'null'); } catch (_) {}
  if (o && typeof o === 'object') FX_LIST.forEach(function (x) { if (typeof o[x[0]] === 'boolean') d[x[0]] = o[x[0]]; });
  if (o && (o.spring === 'light' || o.spring === 'bouncy')) d.spring = o.spring;
  return d;
})();
function saveFx() { LS.set('hnc6.fx', JSON.stringify(FX)); }
function fxOn(k) { if (k === 'title' || k === 'haptic') return FX[k] !== false; return motionOn() && FX[k] !== false; }
function fxPreset() {
  if (!S.motion) return 'off';
  for (var n in FX_PRESETS) { var p = FX_PRESETS[n], same = p.spring === FX.spring; FX_LIST.forEach(function (x) { if (p[x[0]] !== FX[x[0]]) same = false; }); if (same) return n; }
  return 'custom';
}
function canVib() { return !!(navigator.vibrate && (!navigator.userActivation || navigator.userActivation.hasBeenActive)); }
function haptic(ms) { if (fxOn('haptic') && canVib()) try { navigator.vibrate(ms || 10); } catch (_) {} }
function applyMotion() {
  var r = document.documentElement, tp = themePhys();
  EASE.q = tp.q; EASE.soft = tp.soft;
  r.style.setProperty('--q', tp.q);
  r.style.setProperty('--q-soft', tp.soft);
  // Engines without CSSAnimation fall back to scaling durations in CSS.
  var cssTime = cssPlayback ? 1 : 1 / motionParams.speed;
  r.style.setProperty('--motion-time', cssTime.toFixed(4));
  r.style.setProperty('--fold-ms', (motionOn() && !lowFx() ? Math.round(tp.foldMs * cssTime) : 0) + 'ms');
  r.style.setProperty('--fold-ease', tp.soft);
  r.style.setProperty('--fold-lift', tp.mode === 'liquid' ? '-7px' : '-3px');
  r.classList.toggle('fx-nopress', !fxOn('press'));
  r.classList.toggle('fx-nopage', !fxOn('page'));
  r.classList.toggle('fx-nofold', !motionOn() || lowFx());
  if (!motionOn()) {
    if (typeof resetScrollVel === 'function') resetScrollVel();
    liveEffects.forEach(function (a) { a.cancel(); });
    if (typeof L !== 'undefined' && L && typeof finishLens === 'function') finishLens();
  }
  // 弹层打开或收起途中若关闭动画 / 开启低配简化: 立即清理弹簧与内联属性，交回静态 CSS
  if ((SM.open || SM.closing) && !appleSheet()) {
    SM.open = false; SM.closing = false;
    shSpring.stop();
    var sh = document.getElementById('sheet'), sc = document.getElementById('scrim');
    if (sh) { sh.classList.remove('closing', 'is-spring', 'is-dragging'); sh.style.transform = ''; sh.style.opacity = ''; sh.style.transition = ''; }
    if (sc) sc.style.opacity = '';
  }
  if (typeof navSync === 'function' && typeof NAV_T !== 'undefined') navSync();
}
S.glassMode = LS.get('hnc6.glass_mode', 'liquid') === 'frosted' ? 'frosted' : 'liquid';
function currentGlassAttr() {
  if (S.style === 'liquid') return S.glassMode === 'frosted' ? 'frosted' : 'liquid';
  return '';
}
function resolveEffectiveTheme(mode) {
  if (mode === 'light' || mode === 'dark') return mode;
  var sysDark = false;
  try { sysDark = typeof matchMedia === 'function' && matchMedia('(prefers-color-scheme: dark)').matches; } catch (_) {}
  return sysDark ? 'dark' : 'light';
}
var LG_VARIANTS = [
  { id: 'pure',  name: '纯透无框', desc: '轻微柔化背景，边缘较薄，透镜快速归位' },
  { id: 'prism', name: '棱镜色散', desc: '在支持的浏览器上分别折射红、绿、蓝通道，高对比边缘更明显' },
  { id: 'dew',   name: '凝脂水滴', desc: '较宽的圆弧边缘，柔和散焦与略慢的回弹' }
];
function lgVariantLabel(v) {
  var id = typeof normLgVariant === 'function' ? normLgVariant(v) : ((v === 'prism' || v === 'dew' || v === 'pure') ? v : 'pure');
  for (var i = 0; i < LG_VARIANTS.length; i++) {
    if (LG_VARIANTS[i].id === id) return LG_VARIANTS[i].name;
  }
  return '纯透无框';
}
function lgVariantDesc(v) {
  var id = typeof normLgVariant === 'function' ? normLgVariant(v) : ((v === 'prism' || v === 'dew' || v === 'pure') ? v : 'pure');
  for (var i = 0; i < LG_VARIANTS.length; i++) {
    if (LG_VARIANTS[i].id === id) return LG_VARIANTS[i].desc;
  }
  return LG_VARIANTS[0].desc;
}
// 用户选色只影响界面强调色，读数、错误和安全状态仍使用原本的语义色。
// 根据当前明暗模式为控件派生可读色。保留用户选取的原始值，切换模式可逆。
var lookAccent = LS.get('hnc6.accent', '');
if (!/^#[0-9a-f]{6}$/i.test(lookAccent)) lookAccent = '';
function applyLookAccent() {
  var root = document.documentElement;
  if (!lookAccent) {
    root.style.removeProperty('--ink-brand');
    root.removeAttribute('data-accent');
    return;
  }
  var dark = root.getAttribute('data-theme') === 'dark';
  var rgb = lookAccent.slice(1).match(/../g).map(function (s) { return parseInt(s, 16); });
  function linear(n) {
    var v = n / 255;
    return v <= .04045 ? v / 12.92 : Math.pow((v + .055) / 1.055, 2.4);
  }
  for (var i = 0; i < 24; i++) {
    var lum = .2126 * linear(rgb[0]) + .7152 * linear(rgb[1]) + .0722 * linear(rgb[2]);
    if (dark ? lum >= .49 : lum <= .124) break;
    rgb = rgb.map(function (v) { return Math.round(v * .92 + (dark ? 20.4 : 0)); });
  }
  root.style.setProperty('--ink-brand', 'rgb(' + rgb.join(',') + ')');
  root.setAttribute('data-accent', 'custom');
}
function applyTheme() {
  var r = document.documentElement, ga = currentGlassAttr();
  var tMode = (S.theme === 'light' || S.theme === 'dark') ? S.theme : 'auto';
  r.setAttribute('data-theme', resolveEffectiveTheme(tMode));
  r.setAttribute('data-theme-mode', tMode);
  if (typeof applyLookAccent === 'function') applyLookAccent();
  r.setAttribute('data-lg-variant', typeof normLgVariant === 'function' ? normLgVariant(S.lgVariant) : 'pure');
  if (S.style === 'liquid') r.setAttribute('data-style', 'apple');
  else if (S.style === 'cyber') r.setAttribute('data-style', 'cyber');
  else r.removeAttribute('data-style');
  if (ga) r.setAttribute('data-glass', ga); else r.removeAttribute('data-glass');
  var hdr0 = typeof document.querySelector === 'function' ? document.querySelector('.header') : null;
  if (hdr0) hdr0._navKey = '';
  applyGlassTint();
  if (typeof liquidGlass === 'function') liquidGlass();
  r.classList.toggle('calm', !S.motion);
  applyMotion();
  if (typeof drawSpark === 'function') {
    requestAnimationFrame(function () {
      drawSpark();
      if (typeof layoutLens === 'function') layoutLens();
      if (S.page) placeSegs(document.getElementById('p-' + S.page));
      var sheetEl = document.querySelector('#sheet.show');
      if (sheetEl) placeSegs(sheetEl);
    });
  }
}
function setGlassMode(mode) {
  S.glassMode = mode === 'frosted' ? 'frosted' : 'liquid';
  LS.set('hnc6.glass_mode', S.glassMode);
  if (S.style !== 'liquid') { S.style = 'liquid'; LS.set('hnc6.style', 'liquid'); }
  applyTheme();
  if (typeof refreshHyaliteTargets === 'function') refreshHyaliteTargets();
}
/* 玻璃浓度(液态玻璃专用, 0 清透 … 50 标准 … 100 着色) → <html> 上的 --gx-up / --gx-dn(liquid.css 头注释);
   标准档两个都删掉 = 旧版数值。严守 v530_frontend.js 单测契约 */
function glassTintVars(v) { v = clamp(num(v, 50), 0, 100); return { up: v > 50 ? (v - 50) / 50 : 0, dn: v < 50 ? (50 - v) / 50 : 0 }; }
function applyGlassTint(v) {
  var r = document.documentElement, g = glassTintVars(v == null ? S.glassTint : v);
  if (g.up) r.style.setProperty('--gx-up', g.up.toFixed(3)); else r.style.removeProperty('--gx-up');
  if (g.dn) r.style.setProperty('--gx-dn', g.dn.toFixed(3)); else r.style.removeProperty('--gx-dn');
  if (typeof syncHyaliteTint === 'function') syncHyaliteTint(g);
}
var GX_T = [[10, '清透'], [40, '偏清透'], [60, '标准'], [90, '偏着色'], [101, '着色']];
function glassTintLabel(v) { for (var i = 0; i < GX_T.length; i++) if (v < GX_T[i][0]) return GX_T[i][1]; return '着色'; }
function apple() { return S.style === 'liquid'; }

function hasWpActive() {
  if (typeof S !== 'undefined' && S && S.wpId && S.wpId !== 'none') return true;
  var r = typeof document !== 'undefined' ? document.documentElement : null;
  if (!r || !r.getAttribute) return false;
  return r.getAttribute('data-has-wp') === '1' || r.getAttribute('data-has-wallpaper') === '1' || !!(r.classList && r.classList.contains('has-wallpaper'));
}

// HTTP 索引才有占位符。重试保留内容版本，独立地址避免再次等同一条挂起的请求。
function loadOptionalAsset(stub, attempt, ready, done) {
  var el = document.createElement('script'), timer;
  function finish(reason) {
    if (!el) return;
    clearTimeout(timer);
    el.onload = el.onerror = null;
    if (reason) el.remove();
    el = null;
    done(reason);
  }
  el.src = stub.getAttribute('data-hnc-src') + (attempt ? '&retry=' + attempt : '');
  el.onload = function () { finish(ready() ? '' : '加载不完整'); };
  el.onerror = function () { finish('加载失败'); };
  timer = setTimeout(function () { finish('加载超时'); }, 12000);
  document.head.appendChild(el);
}

/* 标题直接跟随页面滚动位置。--lt 控制页面大标题，--st 控制顶栏小标题。
   关闭动态效果时只切换两个端点。关掉标题收起时，顶栏保留品牌。 */
var NAV_T = { devices: '设备', apps: '应用', vector: '智能护航', stats: '分析', settings: '设置' }, navRaf = 0;
function navSync() {
  var hdr = document.querySelector('.header'), ht = document.getElementById('htitle'); if (!hdr || !ht) return;
  var curTitle = NAV_T[S.page] || '';
  if (ht.textContent !== curTitle) ht.textContent = curTitle;
  var pg = document.getElementById('p-' + S.page), y = pg ? pg.scrollTop : 0, isAp = apple(), tOn = fxOn('title'), on = isAp && tOn;
  document.documentElement.classList.toggle('fx-notitle', isAp && !tOn);
  var travel = clamp(y / 56, 0, 1);
  var smooth = on && (typeof motionOn !== 'function' || motionOn());
  var st = !on ? 0 : smooth ? travel * travel * (3 - 2 * travel) : (y >= 42 ? 1 : 0);
  var lt = smooth ? clamp((y - 3) / 21, 0, 1) : st, hp = on ? clamp((y - 4) / 26, 0, 1) : 1;
  var hs = clamp((y - (on ? 56 : 8)) / 20, 0, 1), sp = travel;
  var ltS = lt.toFixed(3), stS = st.toFixed(3), hpS = hp.toFixed(3), hsS = hs.toFixed(3), spS = sp.toFixed(3);
  var nk = (S.page || '') + '|' + (on ? 1 : 0) + '|' + ltS + '|' + stS + '|' + hpS + '|' + hsS + '|' + spS;
  if (hdr._navKey === nk && (!pg || pg._ltVal === ltS)) return;
  hdr._navKey = nk;
  if (pg && pg._ltVal !== ltS) { pg._ltVal = ltS; pg.style.setProperty('--lt', ltS); }
  hdr.style.setProperty('--st', stS); hdr.style.setProperty('--hp', hpS);
  hdr.style.setProperty('--hs', hsS);
  hdr.style.setProperty('--scroll-p', spS);
  hdr.classList.toggle('hs-on', hs > 0);
}

/* ── 连续平滑滚速追踪（单 rAF 衰减，0.02 步长量化写入 --scroll-vy / --scroll-vy-abs，静止自动停表） ── */
var _svEl = null, _svLastY = 0, _svLastEv = 0, _svVy = 0, _svQuant = 0, _svRaf = 0, _svRafTs = 0;

function writeScrollVelVars(vyVal, absVal) {
  var r = typeof document !== 'undefined' ? document.documentElement : null;
  if (!r || !r.style || typeof r.style.setProperty !== 'function') return;
  r.style.setProperty('--scroll-vy', vyVal === 0 ? '0' : vyVal.toFixed(2));
  r.style.setProperty('--scroll-vy-abs', absVal === 0 ? '0' : absVal.toFixed(2));
}

function resetScrollVel() {
  var hadQuant = _svQuant !== 0;
  if (_svRaf && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(_svRaf);
  _svRaf = 0;
  _svRafTs = 0;
  _svVy = 0;
  _svQuant = 0;
  writeScrollVelVars(0, 0);
  if (hadQuant && typeof window !== 'undefined' && typeof window.scheduleWpSceneSync === 'function') {
    window.scheduleWpSceneSync();
  }
}

function stepScrollVel(ts) {
  var now = (typeof performance !== 'undefined' && performance.now) ? performance.now() : ts;
  var fdt = _svRafTs ? Math.min(0.05, Math.max(0.004, (ts - _svRafTs) / 1000)) : (1 / 60);
  _svRafTs = ts;
  var idleMs = now - _svLastEv;
  var decayRate = idleMs > 20 ? 14 : 3.5;
  _svVy *= Math.exp(-decayRate * fdt);
  if (Math.abs(_svVy) < 0.01 && idleMs > 32) {
    resetScrollVel();
    return;
  }
  var qAbs = Math.min(1, Math.round(Math.abs(_svVy) * 50) / 50);
  var qVy = qAbs === 0 ? 0 : (_svVy < 0 ? -qAbs : qAbs);
  if (qVy !== _svQuant) {
    _svQuant = qVy;
    writeScrollVelVars(qVy, qAbs);
  }
  _svRaf = requestAnimationFrame(stepScrollVel);
}

document.addEventListener('scroll', function (e) {
  var t = e.target;
  if (t && t.classList && t.classList.contains('page') && t.classList.contains('on')) {
    var now = (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
    _scrollBusyUntil = now + 170;
    if (typeof S !== 'undefined' && S) S.scrollBusyUntil = _scrollBusyUntil;
    var curY = t.scrollTop || 0;
    if (motionOn() && !lowFx() && typeof requestAnimationFrame === 'function') {
      if (_svEl !== t || now - _svLastEv > 180) {
        _svEl = t;
        _svLastY = curY;
        _svLastEv = now;
      } else {
        var dy = curY - _svLastY;
        var dt = Math.max(4, now - _svLastEv);
        _svLastY = curY;
        _svLastEv = now;
        var instVy = clamp((dy / dt) * (1000 / 1600), -1, 1);
        _svVy = clamp(_svVy * 0.48 + instVy * 0.52, -1, 1);
        if (!_svRaf) {
          _svRafTs = 0;
          _svRaf = requestAnimationFrame(stepScrollVel);
        }
      }
    } else if (_svQuant !== 0 || _svRaf) {
      resetScrollVel();
    }
    if (apple() && !navRaf) navRaf = requestAnimationFrame(function () { navRaf = 0; navSync(); });
  }
}, { capture: true, passive: true });

/* WebView 可能缩放布局、只缩小可视区域，或让软键盘直接覆盖内容。
   编辑时保留底栏几何尺寸以免打断透镜定位，不改变输入法或窗口的工作模式。 */
(function bindEditingViewport() {
  if (typeof window === 'undefined' || typeof document === 'undefined' ||
      !window.addEventListener || !window.requestAnimationFrame) return;
  var root = document.documentElement, vv = window.visualViewport;
  var vk = window.navigator && window.navigator.virtualKeyboard;
  var feedback = document.querySelector('.input-feedback');
  var coarse = window.matchMedia && window.matchMedia('(pointer: coarse)');
  var frame = 0, tracking = false, shrunk = false, hidden = false;
  var width = window.innerWidth, baseline = height();

  function height() {
    return Math.min(window.innerHeight, vv && vv.height || window.innerHeight);
  }
  function editor(el) {
    if (!el || el.readOnly || el.disabled || el.inputMode === 'none') return false;
    return el.isContentEditable || el.tagName === 'TEXTAREA' ||
      (el.tagName === 'INPUT' && /^(text|search|email|url|tel|password|number)$/.test(el.type));
  }
  function hide(on) {
    if (hidden === on) return;
    hidden = on;
    root.classList.toggle('ime-open', on);
    if (!on && feedback) {
      feedback.classList.remove('below');
      feedback.style.removeProperty('--ime-start');
      feedback.style.removeProperty('--ime-end');
    }
  }
  function reveal(el, bottom) {
    var host = el.closest('#sheet-body, .page');
    if (!host) return;
    var rect = el.getBoundingClientRect(), area = host.getBoundingClientRect();
    var head = host.id === 'sheet-body' ? null : document.querySelector('.header');
    var top = Math.max(area.top, vv && vv.offsetTop || 0, head ? head.getBoundingClientRect().bottom : 0) + 16;
    var limit = Math.min(area.bottom, bottom) - 18;
    if (limit <= top) return;
    var delta = rect.bottom > limit ? rect.bottom - limit : Math.min(0, rect.top - top);
    if (Math.abs(delta) >= 1) host.scrollTop += delta;
    if (feedback) {
      var start = vv && vv.offsetTop || 0;
      feedback.classList.toggle('below', (rect.top + rect.bottom) / 2 - delta < (start + bottom) / 2);
      feedback.style.setProperty('--ime-start', start + 'px');
      feedback.style.setProperty('--ime-end', Math.max(0, window.innerHeight - bottom) + 'px');
    }
  }
  function sync() {
    frame = 0;
    var el = document.activeElement, h = height();
    if (!editor(el)) {
      tracking = shrunk = false;
      width = window.innerWidth;
      baseline = h;
      hide(false);
      return;
    }
    if (Math.abs(width - window.innerWidth) > 40) {
      // 横竖切换后，宿主可能直接给出扣掉键盘的高度。保留本次编辑和原屏幕的短边/长边。
      var turned = Math.abs(window.innerWidth - baseline) < Math.max(100, baseline * .18);
      baseline = turned ? Math.max(width, h) : h;
      width = window.innerWidth;
    }
    var box = vk && vk.boundingRect, overlay = box && box.height > 0;
    if (vv && vv.scale > 1.05 && !overlay) return;
    if (!tracking && !overlay) return;
    if (overlay || baseline - h > Math.max(80, baseline * .15)) {
      shrunk = true;
      hide(true);
      reveal(el, overlay ? box.top : (vv && vv.offsetTop || 0) + h);
    } else if (shrunk && h >= baseline - 48) {
      // 系统返回键通常只收键盘，输入框依旧有焦点。
      shrunk = false;
      hide(false);
    }
  }
  function schedule() {
    if (!frame) frame = window.requestAnimationFrame(sync);
  }
  function start(e) {
    if (!editor(e.target)) return;
    if (e.pointerType === 'touch' || (coarse && coarse.matches)) {
      tracking = true;
      hide(true);
    }
    schedule();
  }
  document.addEventListener('focusin', start);
  document.addEventListener('focusout', schedule);
  document.addEventListener('pointerdown', function (e) {
    if (e.target === document.activeElement) start(e);
  }, true);
  window.addEventListener('resize', schedule);
  window.addEventListener('pageshow', schedule);
  if (vv && vv.addEventListener) vv.addEventListener('resize', schedule);
  if (vk && vk.addEventListener) vk.addEventListener('geometrychange', schedule);
})();

writeScrollVelVars(0, 0);
if (typeof window !== 'undefined' && window.__HNC_MOCK_META && !S.sel) S.sel = '1e:52:a8:0c:77:3d';

applyTheme();
