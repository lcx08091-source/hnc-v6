/* HNC WebUI · Liquid Glass
 * 元素决定光学表面，配方决定折射截面。背景帧由 Blink 合成器提供，
 * JS 只在几何或光学参数改变时生成法线场，不保存页面或壁纸的像素。
 * CSS 标记 data-optic 可显式指定材质或用 off 排除。data-material 由本模块管理。 */
'use strict';

var lgOn = false;
var HNCOptics = (function () {
  //                           边宽  厚度  柔化  色散   反射  折射  主光方位
  // 长度为 CSS px。柔化为相对于标准 2px 的系数，色散为单通道相对绿色的最大偏移。
  var surfaces = {
    panel:  [13,  12, 1.00,  .80, .60, .79, -23],
    device: [10,   9, 1.15,  .60, .40, .70,  29],
    round:  [10,  10,  .72,  .82, .88, .94, -46],
    pill:   [ 8,   8,  .81,  .65, .59, .85,  17],
    tabbar: [13,  14, 1.82,  .88, .80, .88, -30],
    lens:   [11,  12,  .35,  .70, .83, .94,  49],
    sheet:  [16,  14, 1.87,  .85, .62, .76,  18],
    track:  [ 7,   6,  .85,  .45, .48, .69, -31],
    thumb:  [ 8,   8,  .45,  .55, .89, .92,  32],
    toggle: [ 6,   6,  .55,  .42, .53, .71, -26],
    toast:  [10,  10, 1.65,  .69, .61, .84, -14],
    digit:  [ 8,   9,  .64,  .48, .58, .91,  12]
  };
  var recipes = {
    pure:  { shape: 'squircle', bevel: .58, thickness: .54, refraction: .46, blur: .69, spread: .09, rim: .43, sat: 1.015 },
    prism: { shape: 'squircle', bevel: 1, thickness: 1, refraction: 1, blur: 1, spread: 1, rim: .81, sat: 1.065 },
    dew:   { shape: 'circle', bevel: 1.28, thickness: 1.35, refraction: .90, blur: 1.61, spread: .29, rim: .65, sat: 1.02 }
  };
  var params = { blur: 2, thickness: 1, refraction: 1, dispersion: 1, highlight: 1,
    fresnel: 1, edge: 1, saturation: 1, brightness: 1, curvature: 1 };

  // 顺序有意义，.glass 是最后一级。底栏本体不可设滤镜，否则会截断子层的背景。
  var rules = [
    ['tabbar', '#tabbar > .tabbar-bg'],
    ['lens', '#lens'],
    ['sheet', '.sheet,.v6-drawer,.dd-menu'],
    ['toast', '.toast,.undo-pill'],
    ['round', '.hbtn'],
    ['track', '.seg,.page input[type="range"],.sheet input[type="range"],.v6-drawer input[type="range"]'],
    ['thumb', '.seg .thumb'],
    ['toggle', '.toggle,.dpv-switch'],
    ['pill', '.chip,.search,.dd-btn,.sample'],
    ['device', '.dev'],
    ['panel', '.glass,.hero,.ahero,.pu,.dpihero']
  ];
  var selector = '[data-optic],' + rules.map(function (rule) { return rule[1]; }).join(',');
  function material(el) {
    if (el.hasAttribute('data-optic')) {
      var key = el.getAttribute('data-optic');
      return Object.prototype.hasOwnProperty.call(surfaces, key) ? key : '';
    }
    for (var i = 0; i < rules.length; i++) if (el.matches(rules[i][1])) return rules[i][0];
    return '';
  }

  function options(kind) {
    var recipe = recipes[normLgVariant(S.lgVariant)] || recipes.pure;
    var a = surfaces[kind], dark = document.documentElement.getAttribute('data-theme') === 'dark';
    var tint = glassTintVars(S.glassTint);
    var blur = params.blur * a[2] * recipe.blur * (1 + tint.up * .46 - tint.dn * .16);
    // 保留薄边内的纹理，在承载正文的中心区域逐步增加柔化。
    // 在 1× 屏幕上，Skia 会把小于一个物理像素的核量化为近邻采样。
    // 稍宽的边缘核抑制锯齿，高分屏保留约 0.8 CSS px 的精细薄边。
    var edgeFactor = Math.max(.39, .58 / Math.max(1, window.devicePixelRatio || 1));
    var edgeBlur = Math.min(blur, params.blur * edgeFactor * Math.sqrt(recipe.blur));
    return {
      shape: kind === 'lens' || kind === 'round' ? 'circle' : recipe.shape,
      bevel: a[0] * recipe.bevel * params.edge,
      thickness: a[1] * recipe.thickness * params.thickness,
      curvature: params.curvature,
      refraction: params.refraction * recipe.refraction * a[5],
      slope: 1.13,
      blur: +blur.toFixed(2), edgeBlur: +edgeBlur.toFixed(2),
      dispersion: a[3] * recipe.spread * params.dispersion,
      light: a[6], edgeW: a[0] * .69,
      rim: a[4] * recipe.rim * params.highlight * (dark ? .80 : 1),
      fresnel: params.fresnel, shade: a[4] * .14,
      saturation: params.saturation * recipe.sat,
      brightness: params.brightness,
      live: kind === 'lens',
      materialize: ((kind === 'sheet' || kind === 'toast') && motionOn() && fxOn('sheet')) ? 208 / motionParams.speed : 0
    };
  }

  var entries = new Map(), mutations, viewport;
  var frame = 0, requested = false, attempts = 0, force = false, energy = 0;
  function release(el, state) {
    if (state.active) {
      Hyalite.detach(el);
      state.active = false;
      el.__lgSig = '';
    }
    el.style.removeProperty('--hyalite');
    el.removeAttribute('data-material');
  }
  function show(el, state, refresh) {
    if (el.getAttribute('data-material') !== state.kind) el.setAttribute('data-material', state.kind);
    if (!state.active) {
      if (window.Hyalite && Hyalite.supported()) {
        try {
          Hyalite.attach(el, Object.assign({ alreadyShown: state.started }, state.options));
          state.started = true;
          state.active = true;
          el.__lgSig = state.sig;
          if (state.kind === 'lens' && energy) Hyalite.drive(el, energy);
        } catch (_) {
          // Canvas 分配失败等情况下仍可查看与操作界面。
          Hyalite.detach(el);
        }
      }
      if (!state.active) {
        var o = state.options;
        el.style.setProperty('--hyalite', 'blur(' + o.blur + 'px) saturate(' + o.saturation + ') brightness(' + o.brightness + ')');
      }
    } else if (refresh || !el.style.getPropertyValue('--hyalite')) {
      // morphAttrs 会将行内变量还原到业务模板。用同一份法线场恢复引用。
      Hyalite.refresh(el);
    }
    if (state.active && state.options.materialize) {
      var closing = el.classList.contains('closing');
      if (state.closing !== undefined && state.closing !== closing) Hyalite.transition(el, !closing);
      state.closing = closing;
    }
  }
  function stop() {
    if (frame) cancelAnimationFrame(frame);
    if (mutations) mutations.disconnect();
    if (viewport) viewport.disconnect();
    mutations = viewport = null;
    frame = energy = 0;
    lgOn = force = false;
    entries.forEach(function (state, el) { release(el, state); });
    entries.clear();
  }
  function scan() {
    frame = 0;
    if (!lgOn) return;
    var next = new Set(), cache = {};
    document.querySelectorAll(selector).forEach(function (el) {
      if (el.closest('[hidden],.page:not(.on),.sheet:not(.show):not(.closing),.toast:not(.show),.dd:not(.open) .dd-menu')) return;
      var kind = material(el);
      if (!kind) return;
      // Backdrop Root 会截断父层背后的采样。嵌套面板、检索框与标签
      // 共用外层玻璃，不对同一块背景重复滤色。可动滑块等只读本地轨道。
      if (!el.hasAttribute('data-optic') && (kind === 'panel' || kind === 'device' || kind === 'pill')) {
        for (var parent = el.parentElement; parent; parent = parent.parentElement) {
          if (next.has(parent)) return;
        }
      }
      next.add(el);
      if (!cache[kind]) {
        var o = options(kind);
        cache[kind] = { options: o, sig: kind + ':' + JSON.stringify(o) };
      }
      var state = entries.get(el);
      if (!state) {
        state = { near: !viewport || kind === 'tabbar' || kind === 'lens' };
        entries.set(el, state);
        if (viewport) viewport.observe(el);
      }
      if (state.sig !== cache[kind].sig) {
        if (state.sig) release(el, state);
        state.sig = cache[kind].sig;
        state.options = cache[kind].options;
        state.kind = kind;
      }
      if (state.near) show(el, state, force);
    });
    entries.forEach(function (state, el) {
      if (next.has(el)) return;
      if (viewport) viewport.unobserve(el);
      release(el, state);
      entries.delete(el);
    });
    force = false;
  }
  function request(refresh) {
    force = force || refresh;
    if (!frame && lgOn) frame = requestAnimationFrame(scan);
  }
  function relevant(node) {
    if (node.nodeType !== 1 || node.namespaceURI !== 'http://www.w3.org/1999/xhtml') return false;
    return entries.has(node) || node.matches(selector) || !!node.querySelector(selector);
  }
  function observe() {
    if (window.IntersectionObserver) {
      viewport = new window.IntersectionObserver(function (changes) {
        changes.forEach(function (change) {
          var el = change.target, state = entries.get(el);
          if (!state) return;
          state.near = change.isIntersecting || state.kind === 'tabbar' || state.kind === 'lens';
          if (state.near) show(el, state, false);
          else release(el, state);
        });
      }, { rootMargin: '160px' });
    }
    mutations = new MutationObserver(function (changes) {
      for (var i = 0; i < changes.length; i++) {
        var c = changes[i];
        if (c.type === 'attributes') {
          if (c.attributeName === 'data-material') {
            var entry = entries.get(c.target);
            if (!entry || !entry.near || c.target.getAttribute('data-material') === entry.kind) continue;
          } else if (!relevant(c.target)) continue;
        } else if (!Array.prototype.some.call(c.addedNodes, relevant) && !Array.prototype.some.call(c.removedNodes, relevant)) continue;
        request(false);
        break;
      }
    });
    mutations.observe(document.body, { childList: true, subtree: true, attributes: true,
      attributeFilter: ['class', 'hidden', 'data-optic', 'data-material'] });
    document.body.addEventListener('transitionend', radiusSettled);
  }
  function radiusSettled(e) {
    if (e.propertyName.indexOf('radius') < 0) return;
    var state = entries.get(e.target);
    if (state && state.active) Hyalite.refresh(e.target);
  }
  function rebind(refresh, retry) {
    if (S.style !== 'liquid' || S.glassMode === 'frosted' || (typeof lowFx === 'function' && lowFx())) {
      document.body.removeEventListener('transitionend', radiusSettled);
      if (lgOn) stop();
      return;
    }
    if (!lgOn) {
      lgOn = true;
      observe();
    }
    // HTTP 模式下仅在使用液态玻璃时获取可选引擎。离线版在入口已内联。
    if (!window.Hyalite && !requested && (!attempts || retry)) {
      var stub = document.querySelector('script[data-hnc-src^="hyalite.js?"]');
      if (stub) {
        requested = true;
        loadOptionalAsset(stub, attempts++, function () { return !!window.Hyalite; }, function (error) {
          requested = false;
          if (!error && lgOn) request(true);
        });
      }
    }
    request(refresh);
  }
  function tune(values) {
    Object.keys(params).forEach(function (key) {
      var v = values && values[key];
      if (typeof v !== 'number' || !Number.isFinite(v)) return;
      params[key] = Math.max(0, Math.min(key === 'blur' ? 32 : 5, v));
    });
    if (lgOn) request(true);
  }
  function lens(value) {
    energy = Math.min(1, Math.max(0, +value || 0));
    if (!lgOn || !window.Hyalite) return;
    var el = document.getElementById('lens');
    if (el && entries.has(el)) Hyalite.drive(el, energy);
  }
  return { tune: tune, lens: lens, rebind: rebind };
})();

// 与主控制器、壁纸及历史设置入口保持一致。
function rebindHyaliteTargets(g, forceRefresh, retry) { HNCOptics.rebind(!!forceRefresh, retry); }
function refreshHyaliteTargets() { HNCOptics.rebind(true); }
function syncHyaliteTint() { HNCOptics.rebind(false); }
function liquidGlass() { HNCOptics.rebind(false, true); }
