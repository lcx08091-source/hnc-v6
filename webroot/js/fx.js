/* Motion preferences, route transitions, shared spring dynamics and appearance. */
'use strict';

var motionParams = { speed: 1, stiffness: 1, damping: 1, stretch: 1, zoom: 1.12 };
var liveEffects = new Set();
var cssPlayback = typeof document.getAnimations === 'function' &&
  typeof CSSAnimation !== 'undefined' && typeof CSSTransition !== 'undefined';

function syncPlaybackRate(effect) {
  // 持续按住进度表示真实的 800ms，不跟随可调的视觉动画速度。
  var target = effect.effect && effect.effect.target;
  if (target && target.matches && target.matches('.hold .fill')) return;
  var rate = effect.playbackRate < 0 ? -motionParams.speed : motionParams.speed;
  if (effect.updatePlaybackRate) effect.updatePlaybackRate(rate);
  else effect.playbackRate = rate;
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
  if (r.getAttribute('data-style') === 'alpha2') return 'alpha2';
  return 'default';
}

function themePhys(mode) {
  var m = mode || motionTheme(), bouncy = typeof FX !== 'undefined' && FX.spring === 'bouncy';
  var profiles = {
    liquid: {
      q: bouncy ? 'cubic-bezier(.19,1.12,.36,1)' : 'cubic-bezier(.2,1.04,.33,1)',
      soft: 'cubic-bezier(.2,.83,.27,1)',
      lens: { k: bouncy ? 580 : 760, c: bouncy ? 31 : 38 },
      sheet: { k: bouncy ? 440 : 510, c: bouncy ? 32 : 37 },
      foldMs: 330, page: { dur: 310, step: 17, y: 12 },
      stagger: { max: 9, delay: 21, dur: 340, y: 10 },
      seg: { dur: 290 }, numDur: 375
    },
    // Preserve the 6.3.0 Alpha 2 lens and sheet timing on the current spring solver.
    alpha2: {
      q: bouncy ? 'cubic-bezier(.22,1.34,.36,1)' : 'cubic-bezier(.22,1.26,.36,1)',
      soft: 'cubic-bezier(.20,.96,.32,1)',
      lens: { k: bouncy ? 480 : 550, c: bouncy ? 34 : 39.5 },
      sheet: { k: bouncy ? 290 : 340, c: bouncy ? 27 : 32.5 },
      foldMs: 320, page: { dur: 250, step: 18, y: 9 },
      stagger: { max: 10, delay: 24, dur: 350, y: 11 },
      seg: { dur: 320 }, numDur: 380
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
    case 'alpha2':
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
// 保留文本节点，避免读数每一帧都触发容器的 childList 监听器。
function setReading(el, value) {
  if (!el) return;
  var txt = String(value);
  if (el.textContent === txt) return;
  var n = el.firstChild;
  if (n && !n.nextSibling && n.nodeType === 3) n.data = txt;
  else el.textContent = txt;
}
var _scrollBusyUntil = 0;
function tween(el, to, dec) {
  if (!el) return;
  function allowed(t) {
    var busy = Math.max(_scrollBusyUntil, (typeof S !== 'undefined' && S && S.scrollBusyUntil) || 0);
    return t >= busy && !(typeof PERF !== 'undefined' && PERF.low) &&
      (typeof fxOn === 'function' ? fxOn('num') : motionOn());
  }
  // 只合并仍在播放且显示精度相同的目标。滚动和动效降级必须先截停旧帧。
  var t0 = performance.now(), target = to.toFixed(dec), animate = allowed(t0);
  if (el._twRaf) {
    if (animate && el.isConnected !== false && el._twTarget === target) return;
    cancelAnimationFrame(el._twRaf);
    el._twRaf = 0;
  }
  if (el.isConnected === false) return;
  var from = parseFloat(el.textContent) || 0;
  if (!animate || Math.abs(to - from) < Math.pow(10, -dec)) {
    setReading(el, target);
    return;
  }
  var tp = themePhys(), dur = tp.numDur / (typeof motionParams === 'undefined' ? 1 : motionParams.speed);
  if (!dur) { setReading(el, target); return; }
  el._twTarget = target;
  if (tp.numSteps > 0 && el.classList) {
    el.classList.add('cy-num-tick');
    clearTimeout(el._cyTickT);
    el._cyTickT = setTimeout(function () { el.classList.remove('cy-num-tick'); }, 160);
  }
  // 赛博主题量化进度，其余主题连续移动，两者共用中断和收尾逻辑。
  var lastStep = -1, pwr = tp.numSteps > 0 ? 2 : tp.mode === 'liquid' ? 5 : tp.mode === 'frosted' ? 4 : 3;
  (function step(t) {
    el._twRaf = 0;
    if (el.isConnected === false) return;
    if (t - t0 >= dur || !allowed(t)) { setReading(el, target); return; }
    var k = Math.max(0, (t - t0) / dur);
    if (tp.numSteps > 0) k = Math.floor(k * tp.numSteps) / tp.numSteps;
    if (k !== lastStep) {
      lastStep = k;
      setReading(el, (from + (to - from) * (1 - Math.pow(1 - k, pwr))).toFixed(dec));
    }
    el._twRaf = requestAnimationFrame(step);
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

/* 分段控制器。data-spring="1" 避免 CSS transition 和当前动画抢控制权。 */
function placeSegs(root) {
  $$('.seg', root || document).forEach(function (s) {
    var on = $('button.on', s), th = $('.thumb', s);
    if (!th || !on || !on.offsetWidth) { if (th) th.style.width = '0px'; return; }
    var nx = on.offsetLeft, nw = on.offsetWidth, w = nw + 'px', tf = 'translate3d(' + nx + 'px,0,0)';
    var prevX = th._lx;
    var first = prevX == null || !th.style.transform || th.style.width === '0px';
    if (motionTheme() === 'liquid' && window.HNCLiquid) {
      s.toggleAttribute('data-slide',HNCLiquid.canSlide(s));
      if (!th.hasAttribute('data-spring')) th.setAttribute('data-spring', '1');
      if (!first && prevX === nx && th.style.width === w) return;
      var before = !first && fxOn('press') && !lowFx() && th.getBoundingClientRect();
      if (th._segAnim) th._segAnim.cancel();
      th._lx = nx;
      th.style.width = w;
      th.style.transform = tf;
      if (before) HNCLiquid.sweep(s, th, before);
      return;
    }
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
    if (tp.mode === 'alpha2' && adx > 4) {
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

/* Keep both scroll positions and the wallpaper alive during a tab change.
   The visible pages move as one strip. Re-grabbing the rail can reverse
   the strip or bring in a third page without resetting visible positions. */
var gliding=[];
function endGlide() {
  var group=gliding;
  gliding=[];
  group.forEach(function(part){
    if (part.effect) part.effect.cancel();
    part.el.removeAttribute('data-glide');
    if (part.wasInteractive) part.el.removeAttribute('inert');
  });
}
function glidePages(from,to) {
  var width=to.offsetWidth;
  if (!from || !width || !to.animate) return false;
  var dir=ORDER.indexOf(to.dataset.page)>ORDER.indexOf(from.dataset.page)?1:-1;
  var strip=gliding.map(function(part){
    return {el:part.el,x:part.el.getBoundingClientRect().left/width};
  }).filter(function(part){return Math.abs(part.x)<.9999});
  endGlide();
  if (!strip.length) strip.push({el:from,x:0});
  var target=strip.find(function(part){return part.el===to});
  if (!target) {
    var edge=strip.reduce(function(a,p){return Math.max(a,dir*p.x)},0);
    target={el:to,x:dir*(edge+1)};
    strip.push(target);
  }
  if (Math.abs(target.x)<.001) return true;
  var duration=clamp(318*Math.sqrt(Math.abs(target.x)),135,390);
  function pos(x) {return {transform:'translate3d('+(100*x)+'%,0,0)'}}
  var complete=function(){
    if (gliding!==strip) return;
    endGlide();
    if (window.HNCOptics) HNCOptics.rebind(true);
  };
  gliding=strip;
  for (var i=0;i<strip.length;i++) {
    var part=strip[i];
    part.el.setAttribute('data-glide','');
    if (part.el!==to && !part.el.hasAttribute('inert')) {
      part.wasInteractive=true;
      part.el.setAttribute('inert','');
    }
    part.effect=anim(part.el,[pos(part.x),pos(part.x-target.x)],{
      duration:duration,fill:'both',easing:'cubic-bezier(.28,.08,.17,1)'
    });
    if (!part.effect) {endGlide();return false}
    if (part===target) part.effect.onfinish=part.effect.oncancel=complete;
  }
  return true;
}
function runPageEnterFx(to,from) {
  if (!to || !fxOn('page') || lowFx()) return;
  var tp = themePhys();
  if (tp.mode==='liquid' && glidePages(from,to)) return;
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
Spring.prototype.go = function (to, v, p, offscreenAt) {
  this.to = to;
  // Retargeting a closing panel must restore its full travel immediately.
  this.offscreenAt = offscreenAt == null ? Infinity : offscreenAt;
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
  if (!motionOn() || this.x >= this.offscreenAt ||
      (Math.abs(this.x - this.to) < this.eps && Math.abs(this.v) < this.eps * 10)) {
    this.set(this.to);
    if (this.onRest) this.onRest();
  } else {
    this.raf = requestAnimationFrame(this.tick);
    this.onFrame(this.x);
  }
};
function springP() { return themePhys().sheet; }
function appleSheet() { return motionOn() && !lowFx(); }
// One decision for the JS motion and its CSS fallback, including a theme
// change while the sheet is open. A second transition after the spring
// settles keeps the transparent scrim in front of the next tap.
function sheetFxOn() { return appleSheet() && fxOn('sheet'); }
// Move the shell and reveal its contents at full resolution. Only the last
// part of the travel narrows the leading edge; keep the resting shadow clear.
function paintPanelY(el, y, height) {
  el.style.transform = 'translate3d(-50%,' + y.toFixed(2) + 'px,0)';
  var p = clamp(y / Math.max(1, height), 0, 1);
  var liquid = motionTheme() === 'liquid' && appleSheet();
  // Keep the labels clear of the converging corners at the bottom edge.
  var content = el.lastElementChild;
  if (content) content.style.opacity = liquid && p > .63 ? clamp((.87 - p) / .24, 0, 1).toFixed(3) : '';
  if (p < .08 || !liquid) {
    el.style.clipPath = '';
    return;
  }
  var outside = Math.max(0, .30 - p) * 160;
  var side = 'calc(' + (Math.pow(p, 5)*32).toFixed(2) + '% - ' + outside.toFixed(1) + 'px)';
  el.style.clipPath = 'inset(' + (-outside).toFixed(1) + 'px ' + side + ' round calc(var(--r-lg) + 5px))';
}
function clearSheetMotion(sh, sc) {
  SM.floor = -20;
  if (sh) {
    // Switching to simplified motion can leave WAAPI running over static CSS.
    if (sh._morphAnim) { sh._morphAnim.cancel(); sh._morphAnim = null; }
    if (sh._resizeAnim) { sh._resizeAnim.cancel(); sh._resizeAnim = null; }
    sh.classList.remove('closing', 'is-spring', 'is-dragging');
    sh.style.transform = sh.style.opacity = sh.style.transition = sh.style.clipPath = sh.style.height = '';
    if (sh.lastElementChild) sh.lastElementChild.style.opacity = '';
  }
  if (sc) sc.style.transition = sc.style.opacity = '';
}
var SM = { open: false, closing: false, h: 520, floor: -20 };
function paintSheetY(y) {
  var sh = $('#sheet'), sc = $('#scrim');
  if (!sh) return;
  y = Math.max(SM.floor, y);
  paintPanelY(sh, y, SM.h);
  if (!sc) return;
  if (motionTheme() === 'liquid' && (SM.open || SM.closing)) {
    // The finger/spring is the clock. A CSS fade on every frame lags
    // behind a reversal, and can leave the scrim up after a short flick.
    sc.style.transition = 'none';
    sc.style.opacity = clamp(1 - y / SM.h, 0, 1).toFixed(3);
  } else if (SM.open && !SM.closing) {
    sc.style.opacity = y > 0 ? clamp(1 - y / Math.max(240, SM.h * .95), 0, 1).toFixed(3) : '';
  }
}
var shSpring = new Spring({ k: 340, c: 32.5 }, paintSheetY, function () {
  var sh = $('#sheet'), sc = $('#scrim');
  SM.floor = -20;
  if (SM.closing) {
    SM.closing = false;
    clearSheetMotion(sh, sc);
  } else if (sh) {
    sh.classList.remove('is-spring');
    if (SM.open && Math.abs(shSpring.x) < .5) sh.style.transform = 'translate3d(-50%,0,0)';
    if (sc) sc.style.transition = sc.style.opacity = '';
  }
});

/* ═════════════════════ 动画效果(可逐项选择) ═════════════════════
   title/haptic 不算"动画"(滚动驱动 / 震动), 不受「界面动画」总开关和系统「减少动态效果」影响;
   其余效果在总开关关闭或系统要求减少动态效果时一律停用。 */
var FX_LIST = [
  ['title', '大标题收起', '玻璃主题滚动时将页面标题收进顶栏'],
  ['page', '页面切换', '液态玻璃横向滑动，其他主题按各自的动效切换'],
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
  if ((lowFx() || !fxOn('list')) && typeof stopDeviceMoves === 'function') stopDeviceMoves();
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
  if (gliding.length && (tp.mode!=='liquid' || !fxOn('page') || lowFx())) {
    endGlide();
    if (window.HNCOptics) HNCOptics.rebind(true);
  }
  r.classList.toggle('fx-nofold', !motionOn() || lowFx());
  r.classList.toggle('fx-sheet-spring', sheetFxOn());
  if (!motionOn()) {
    liveEffects.forEach(function (a) { a.cancel(); });
    if (typeof L !== 'undefined' && L && typeof finishLens === 'function') finishLens();
  }
  // 弹层打开或收起途中若关闭动画 / 开启低配简化: 立即清理弹簧与内联属性，交回静态 CSS
  if ((SM.open || SM.closing) && !sheetFxOn()) {
    SM.open = false; SM.closing = false;
    shSpring.stop();
    clearSheetMotion(document.getElementById('sheet'), document.getElementById('scrim'));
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
  if (typeof window !== 'undefined' && window.hncSyncSystemBar) window.hncSyncSystemBar();
  if (typeof applyLookAccent === 'function') applyLookAccent();
  r.setAttribute('data-lg-variant', typeof normLgVariant === 'function' ? normLgVariant(S.lgVariant) : 'pure');
  if (S.style === 'liquid') r.setAttribute('data-style', 'apple');
  else if (S.style === 'cyber' || S.style === 'alpha2') r.setAttribute('data-style', S.style);
  else r.removeAttribute('data-style');
  if (ga) r.setAttribute('data-glass', ga); else r.removeAttribute('data-glass');
  if (typeof syncStyleWpBlur === 'function') syncStyleWpBlur();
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
/* 玻璃浓度(液态玻璃、经典毛玻璃与初代玻璃共用, 0 清透 … 50 标准 … 100 着色) → <html> 上的 --gx-up / --gx-dn(liquid.css 头注释);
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
function apple() { return S.style === 'liquid' || S.style === 'alpha2'; }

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

/* Chromium sends a range input at touchstart, before it knows whether
   the page will scroll. Defer that proposal upstream of form tracking
   and storage. Leave drag geometry, rounding and change to the browser. */
(function guardRangeTouch() {
  var held = new Map(), capture = { capture: true, passive: true };
  function clear() { held.clear(); }
  window.addEventListener('touchstart', function (e) {
    var el = e.target;
    if (!held.size && el.type !== 'range') return;
    var finger = e.changedTouches && e.changedTouches[0];
    if (!finger || !e.touches) return;
    var multiple = e.touches.length > 1;
    if (multiple) held.forEach(function (p) { p.canceled = true; });
    else clear();
    if (el.type !== 'range' || el.disabled) return;
    held.set(el, { x: finger.clientX, y: finger.clientY, before: el.value, canceled: multiple });
  }, capture);
  window.addEventListener('input', function (e) {
    var p = held.get(e.target);
    if (!p || !e.isTrusted) return;
    p.tap = e.target.value;
    e.target.value = p.before;
    e.stopImmediatePropagation();
  }, capture);
  function track(e) {
    var el = e.target, p = held.get(el);
    if (!p) return;
    var finger = e.changedTouches && e.changedTouches[0];
    if (!finger || e.type === 'touchcancel') { held.delete(el); return; }
    var dx = Math.abs(finger.clientX - p.x), dy = Math.abs(finger.clientY - p.y);
    if (dy >= 6 && dy * 1.25 >= dx) p.canceled = true;
    if (e.type === 'touchmove') {
      // Hand off before the first native drag update. If the finger lands
      // on the original stop, the browser correctly emits no event.
      if (!p.canceled && dx >= 7 && dx > dy * 1.25) held.delete(el);
      return;
    }
    held.delete(el);
    // A tap has no second input. Replay it once, before the native change.
    if (p.canceled || p.tap == null || p.tap === p.before ||
        !el.isConnected || el.disabled || el.value !== p.before) return;
    el.value = p.tap;
    el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
  }
  ['touchmove', 'touchend', 'touchcancel'].forEach(function (type) {
    window.addEventListener(type, track, capture);
  });
  window.addEventListener('keydown', clear, capture);
  window.addEventListener('blur', clear);
  window.addEventListener('pagehide', clear);
})();

/* 标题直接跟随页面滚动位置。--lt 控制页面大标题，--st 控制顶栏小标题。
   关闭动态效果时只切换两个端点。关掉标题收起时，顶栏保留品牌。 */
var NAV_T = { devices: '设备', apps: '应用', vector: '智能护航', stats: '分析', settings: '设置' }, navRaf = 0;
// A short scroll can stop with two translucent titles. Finish that handoff
// on the header alone. Keep the last painted position as the new anchor
// when a finger interrupts, without snapping the actual scroll offset.
var navRest = { timer:0, raf:0, page:null, origin:0, value:0, held:false, pending:null };
function trackTitleTouch(e) {
  navRest.held = !!(e.touches && e.touches.length);
  if (!navRest.held && navRest.pending) navRest.pending();
}
['touchstart','touchend','touchcancel'].forEach(function(type) {
  document.addEventListener(type,trackTitleTouch,{capture:true,passive:true});
});
window.addEventListener('blur',trackTitleTouch);
function paintTitleProgress(hdr, pg, small, large) {
  hdr.style.setProperty('--st', small.toFixed(3));
  if (!pg || pg.id === 'p-devices') return;
  // The compact title appears at 1/3. On reversal after settling its
  // progress no longer equals raw scroll, so fade the large one with it.
  var value = clamp(Math.max(large,(small-.13) / .20),0,1).toFixed(3);
  if (pg._ltVal !== value) {
    pg._ltVal = value;
    pg.style.setProperty('--lt',value);
  }
}
function navTitleProgress(hdr, pg, position, smooth, large) {
  clearTimeout(navRest.timer);
  cancelAnimationFrame(navRest.raf);
  navRest.timer = navRest.raf = 0;
  navRest.pending = null;
  if (!smooth || !pg || position <= 0 || position >= 1) {
    navRest.page = null;
    return position;
  }
  var value = position;
  if (navRest.page === pg) {
    var x = navRest.origin, p = navRest.value;
    value = position < x ? p * position/x : p + (1-p) * (position-x)/(1-x);
  } else navRest.page = null;
  var target = position >= .5 ? 1 : 0;
  if (Math.abs(target-value) < .001) return value;
  var y = pg.scrollTop;
  function settle() {
    navRest.pending = null;
    if (navRest.held) { navRest.pending = settle; return; }
    var start = 0, frames = 0;
    var duration = 155 / Math.max(.25,motionParams.speed);
    function tick(now) {
      if (pg.scrollTop !== y || !pg.classList.contains('on') || !motionOn() || !fxOn('title')) return;
      // A slow compositor must not read a missed frame as a stopped pan.
      if (++frames < 3) { navRest.raf = requestAnimationFrame(tick); return; }
      if (!start) start = now;
      var t = clamp((now-start)/duration,0,1);
      navRest.page = pg;
      navRest.origin = position;
      navRest.value = value + (target-value) * (1-Math.pow(1-t,3));
      paintTitleProgress(hdr,pg,navRest.value,large);
      navRest.raf = t < 1 ? requestAnimationFrame(tick) : 0;
    }
    navRest.raf = requestAnimationFrame(tick);
  }
  navRest.timer = setTimeout(settle,155);
  return value;
}
function navSync() {
  var hdr = document.querySelector('.header'), ht = document.getElementById('htitle'); if (!hdr || !ht) return;
  var curTitle = NAV_T[S.page] || '';
  if (ht.textContent !== curTitle) ht.textContent = curTitle;
  var pg = document.getElementById('p-' + S.page), y = pg ? pg.scrollTop : 0, isAp = apple(), tOn = fxOn('title'), on = isAp && tOn;
  document.documentElement.classList.toggle('fx-notitle', isAp && !tOn);
  var travel = clamp(y / 56, 0, 1);
  var smooth = on && (typeof motionOn !== 'function' || motionOn());
  var st = !on ? 0 : smooth ? travel * travel * (3 - 2 * travel) : (y >= 42 ? 1 : 0);
  var lt = smooth ? clamp((y - 3) / 21, 0, 1) : st;
  var hs = clamp((y - (on ? 56 : 8)) / 20, 0, 1);
  var ltS = lt.toFixed(3), stS = st.toFixed(3), hsS = hs.toFixed(3);
  var nk = (S.page || '') + '|' + (smooth ? 2 : on ? 1 : 0) + '|' + ltS + '|' + stS + '|' + hsS;
  if (hdr._navKey === nk) return;
  hdr._navKey = nk;
  paintTitleProgress(hdr, pg, navTitleProgress(hdr, pg, st, smooth, lt), lt);
  hdr.style.setProperty('--hs', hsS);
  hdr.classList.toggle('hs-on', hs > 0);
}

// 滚动期间立即显示新读数，标题由实际滚动位置驱动。无需逐帧改写整页的继承属性。
document.addEventListener('scroll', function (e) {
  var t = e.target;
  if (t && t.classList && t.classList.contains('page') && t.classList.contains('on')) {
    var now = (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
    _scrollBusyUntil = now + 170;
    if (typeof S !== 'undefined' && S) S.scrollBusyUntil = _scrollBusyUntil;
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
  var pages = document.getElementById('pages'), dock = document.getElementById('tabbar');
  var devices = document.getElementById('p-devices');
  if (!pages || !dock || !devices) return;
  var feedback = document.querySelector('.input-feedback');
  var coarse = window.matchMedia && window.matchMedia('(pointer: coarse)');
  var scrollHost = '#sheet-body, #v6-scalpel-body, #dev-side, .page';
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
    if (!on && feedback) feedback.classList.remove('below');
  }
  function pixels(node, key, value) {
    var px = value > 0 ? Math.ceil(value) + 'px' : '';
    if (node.style.getPropertyValue(key) !== px) node.style.setProperty(key, px);
  }
  function reveal(el, start, bottom) {
    var host = el.closest(scrollHost);
    if (!host) return;
    var field = el.closest('.box,.search,.fd-search,.lgd-search-mini,.roster-search label') || el;
    var rect = field.getBoundingClientRect(), area = host.getBoundingClientRect();
    var top = Math.max(area.top, start), limit = Math.min(area.bottom, bottom);
    if (host.id === 'dev-side') {
      var label = host.querySelector('.side-head');
      if (label) top = Math.max(top, label.getBoundingClientRect().bottom);
    }
    if (limit <= top || (!hidden && (rect.bottom <= top || rect.top >= limit))) return;
    // 优先露出完整控件。余量足够时，把同一表单末行的应用或保存按钮一起带入视区。
    if (rect.height > limit - top) rect = el.getBoundingClientRect();
    var end = rect.bottom;
    var form = el.closest('.set-body,.ctrl,.dfold-in');
    var action = form && form.querySelector(':scope > .btn.pri, :scope > .btns > .btn.pri');
    if (action) {
      var button = action.getBoundingClientRect();
      if (button.height && button.bottom - rect.top + 2 <= limit - top) end = Math.max(end, button.bottom);
    }
    var margin = Math.max(0, Math.min(12, (limit - top - (end - rect.top)) / 2));
    top += margin;
    limit -= margin;
    // 搜索后还要看见首条结果。横屏高度不足时，仍以完整露出输入框为先。
    if (el.id === 'q' || el.id === 'app-q') {
      limit = Math.min(limit, Math.max(top + rect.height, limit - (el.id === 'q' ? 168 : 126)));
    }
    var delta = end > limit ? end - limit : Math.min(0, rect.top - top);
    var before = host.scrollTop;
    if (Math.abs(delta) >= 1) host.scrollTop += delta;
    if (hidden && feedback) {
      var center = (rect.top + rect.bottom) / 2 - (host.scrollTop - before);
      feedback.classList.toggle('below', center < (start + bottom) / 2);
    }
  }
  function sync() {
    frame = 0;
    var el = document.activeElement, active = editor(el), h = height(), wasShrunk = shrunk, atEnd;
    var box = vk && vk.boundingRect;
    var overlay = box && box.height > 0 && box.top > 0 && box.top < window.innerHeight;
    if (!active) {
      tracking = shrunk = false;
      width = window.innerWidth;
      baseline = h;
      hide(false);
    } else if (Math.abs(width - window.innerWidth) > 40) {
      // 横竖切换后，宿主可能直接给出扣掉键盘的高度。保留本次编辑和原屏幕的短边/长边。
      var turned = Math.abs(window.innerWidth - baseline) < Math.max(100, baseline * .18);
      baseline = turned ? Math.max(width, h) : h;
      width = window.innerWidth;
    }
    if (active && vv && vv.scale > 1.05 && !overlay) return;
    if (active && (tracking || overlay || shrunk)) {
      if (overlay || baseline - h > Math.max(80, baseline * .15)) {
        shrunk = true;
        hide(true);
      } else if (shrunk && h >= baseline - 48) {
        // 系统返回键通常只收键盘，输入框依旧有焦点。
        var host = el.closest(scrollHost);
        if (host && host.scrollTop > 0 && host.scrollTop + host.clientHeight >= host.scrollHeight - 1) atEnd = host;
        shrunk = false;
        hide(false);
      }
    }
    // 坐标都相对布局视口。可视区平移不等于下方被遮住，两种键盘信号同时到达时取交集。
    var start = hidden && vv ? Math.max(0, vv.offsetTop || 0) : 0;
    var bottom = Math.min(window.innerHeight, start + h, overlay ? box.top : Infinity);
    var area = pages.getBoundingClientRect(), nav = dock.getBoundingClientRect();
    // 宽屏侧栏从滚动容器的内容起点停靠，不能把页首内边距再分给侧栏。
    var style = getComputedStyle(devices), contentTop = area.top + (parseFloat(style.paddingTop) || 0);
    // 底部安全区可能单独更新而不触发 resize，留给 CSS 实时相加。
    var safe = parseFloat(style.getPropertyValue('--hnc-safe-bottom')) || 0;
    pixels(pages, '--dock-cover', area.bottom - nav.top - safe);
    pixels(devices, '--page-height', area.bottom - contentTop);
    pixels(devices, '--page-cut', start && devices.contains(el) ? start - contentTop : 0);
    pixels(root, '--ime-start', start);
    pixels(root, '--ime-end', hidden ? window.innerHeight - bottom : 0);
    // 横屏可视区若曾向下平移，导航回来时有可能比键盘多占一截。保持已滚到底的末行可见。
    if (atEnd) atEnd.scrollTop = atEnd.scrollHeight;
    else if (active && (shrunk || wasShrunk)) {
      if (!hidden && pages.contains(el)) bottom = Math.min(bottom, nav.top);
      reveal(el, start, bottom);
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
  if (vv && vv.addEventListener) {
    vv.addEventListener('resize', schedule);
    vv.addEventListener('scroll', schedule);
  }
  if (vk && vk.addEventListener) vk.addEventListener('geometrychange', schedule);
  if (typeof ResizeObserver === 'function') {
    var observer = new ResizeObserver(schedule);
    observer.observe(pages);
    observer.observe(dock);
  }
  schedule();
})();

applyTheme();
