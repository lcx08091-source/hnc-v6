/*! Hyalite v0.5.0 · HNC optical adaptation
 * https://github.com/VII-Cae/hyalite--liquid-glass
 * MIT License
 *
 * Copyright (c) 2026 VII-Cae (VII)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
/* 针对 HNC 的近场光学实现，保留上游的尺寸观测、几何缓存、圆角 SDF 和挂载协议。
 * 1. 法线贴图仅存位移方向与边缘权重。滤镜的 SourceGraphic 始终是合成器提供的
 *    背景，滚动、壁纸、叠层变化无需重画贴图，也不会采样玻璃前景的数字和图标。
 * 2. 反射光来自局部大尺度背景颜色。相邻像素都是同一种颜色时不会凭空生成亮边。
 * 3. 交互透镜有独立滤镜，拖动时只修改几个 SVG 数值。普通等尺寸表面共享滤镜。
 *    用法为 backdrop-filter:var(--hyalite,blur(2px))，不支持的引擎保留 CSS 方案。 */
(function (root) {
  'use strict';
  if (root.Hyalite) return;

  const VAR = '--hyalite', N_GLASS = 1.5;
  const DEFAULTS = { bevel: 13, thickness: 12, slope: 1.13, shape: 'squircle', blur: 2,
    edgeBlur: null, dispersion: .75, refraction: 1, curvature: 1, shade: .08, rim: .48,
    edgeW: 9, fresnel: 1, light: -24, saturation: 1, brightness: 1,
    materialize: 0, settle: 0, live: false };
  const LIMITS = { bevel: [1, 160], thickness: [0, 160], slope: [.2, 4], blur: [0, 64],
    dispersion: [0, 8], refraction: [0, 5], curvature: [0, 5], shade: [0, 2], rim: [0, 4],
    edgeW: [.5, 64], fresnel: [0, 5], light: [-180, 180], saturation: [0, 5], brightness: [0, 5],
    materialize: [0, 10000], settle: [0, 10000] };
  const Hc = t => Math.sqrt(Math.max(0, 1 - (1 - t) * (1 - t)));
  const Hs = t => Math.pow(Math.max(0, 1 - Math.pow(1 - t, 4)), .25);
  const SHAPES = { circle: Hc, squircle: Hs };
  const LIVE_MIN_MS = 90;          // live mode: at most one rebuild per this many ms while the size keeps moving
  const MAX_MAP_PX = 320000;       // ≈ 565×565: larger elements get a downsampled map
  const MAX_IDLE_MAPS = 24;        // maps nobody uses stay warm this many deep, then go oldest-first

  let host = null;                 // hidden <svg> holding every <filter>
  let seq = 0, optsGen = 0, lastInfo = null;
  const filters = new Map();       // filterKey → { id, refs, el, mapKey }
  const maps = new Map();          // mapKey → { url, maxd, refs, key }
  const idleMaps = new Map();      // the subset of `maps` with refs === 0, in eviction order
  const bound = new Map();         // element → state
  const watchers = new Set();

  /* Light direction from an angle: 0° = straight above, positive = clockwise (screen y points down) */
  const lightOf = (deg) => { const a = deg * Math.PI / 180; return [Math.sin(a), -Math.cos(a)]; };
  // 小型控件在高分屏保留半像素曲率。大表面按像素预算等比例生成。
  const density = () => Math.max(1, Math.min(2, root.devicePixelRatio || 1));
  function sanitize(o) {
    const s = Object.assign({}, o);
    for (const k in LIMITS) if (k in s) {
      const v = +s[k], lim = LIMITS[k];
      s[k] = Number.isFinite(v) ? Math.min(lim[1], Math.max(lim[0], v)) : DEFAULTS[k];
    }
    if ('edgeBlur' in s) {
      if (s.edgeBlur === null || s.edgeBlur === undefined || s.edgeBlur === '') s.edgeBlur = null;
      else {
        const eb = +s.edgeBlur;
        s.edgeBlur = Number.isFinite(eb) ? Math.min(64, Math.max(0, eb)) : null;
      }
    }
    if ('live' in s) s.live = !!s.live;
    if ('shape' in s) {
      if (!Object.prototype.hasOwnProperty.call(SHAPES, s.shape)) s.shape = DEFAULTS.shape;
    }
    return s;
  }

  function ensureHost() {
    if (host) return host;
    host = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    host.setAttribute('aria-hidden', 'true');
    // must not be display:none — Blink ignores <filter>s inside a display:none <svg>
    host.style.cssText = 'position:absolute;width:0;height:0;overflow:hidden;pointer-events:none';
    document.body.appendChild(host);
    return host;
  }

  /* Signed distance to a rounded rect with per-corner radii (negative inside). r = [tl, tr, br, bl] */
  function makeSDF(W, H, r) {
    const cx = W / 2, cy = H / 2;
    return (x, y) => {
      const dx = x - cx, dy = y - cy;
      const R = dx < 0 ? (dy < 0 ? r[0] : r[3]) : (dy < 0 ? r[1] : r[2]);
      const qx = Math.abs(dx) - (W / 2 - R), qy = Math.abs(dy) - (H / 2 - R);
      const ox = Math.max(qx, 0), oy = Math.max(qy, 0);
      return Math.min(Math.max(qx, qy), 0) + Math.hypot(ox, oy) - R;
    };
  }

  function heightFn(shape) {
    return Object.prototype.hasOwnProperty.call(SHAPES, shape) ? SHAPES[shape] : Hs;
  }
  /* Fresnel reflectance, unpolarised average: → 1 at grazing incidence, 0.04 head-on. */
  function fresnel(a) {
    a = Math.abs(a);
    const st = Math.sin(a) / N_GLASS;
    if (st >= 1) return 1;
    if (a < 1e-4) return 0.04;
    const b = Math.asin(st);
    const rs = Math.sin(a - b) / Math.sin(a + b), rp = Math.tan(a - b) / Math.tan(a + b);
    return Math.min(1, (rs * rs + rp * rp) / 2);
  }
  /* 轴向截面。法线倾角 α = atan(dh/dx)，Snell 角 β = asin(sin(α)/n)。
     控制厚度改变玻璃中传播距离，控制曲率改变表面导数。最后用斜率上限
     限制高曲率处的反向折叠，防止形成厚的重复条带。 */
  function profile(d, width, thickness, curve, curvature) {
    const x = Math.min(1, d / width);
    const hi = Math.min(1, x + .001), lo = Math.max(0, x - .001);
    const alpha = Math.atan(curvature * (curve(hi) - curve(lo)) / (hi - lo));
    const beta = Math.asin(Math.sin(alpha) / N_GLASS);
    return { offset: thickness * (.72 + .35 * Hc(x)) * Math.tan(alpha - beta), alpha };
  }

  function buildMap(W, H, radii, o) {
    const bevel = Math.max(1, Math.min(o.bevel, Math.min(W, H) * .5 - 1));
    const n = Math.ceil(bevel * 8), step = bevel / n;
    const m = new Float64Array(n + 1), shade = new Float64Array(n + 1);
    const reflected = new Float64Array(n + 1);
    const curve = heightFn(o.shape);
    for (let i = n - 1; i >= 0; --i) {
      const d = i * step;
      const p = profile(d, bevel, o.thickness, curve, o.curvature);
      m[i] = Math.min(p.offset, m[i + 1] + o.slope * step);
      const ratio = 1 + (m[i + 1] - m[i]) / step;
      const loss = 1 - Math.pow(Math.max(.02, ratio), 1 / 2.2);
      const F = fresnel(p.alpha) * o.fresnel;
      const win = Math.exp(-2.85 * d / o.edgeW);
      shade[i] = (.56 * loss + .67 * F) * o.shade * win;
      reflected[i] = (F + .30 * Math.pow(Math.sin(p.alpha), 3.5)) * o.rim * win;
    }
    const maxd = m[0];
    const sdf = makeSDF(W, H, radii);
    const cap = Math.min(W, H) / 2 - .5;
    const normal = makeSDF(W, H, radii.map(r => Math.min(r + bevel * .45, cap)));
    const light = lightOf(o.light);
    const k = Math.min(density(), Math.sqrt(MAX_MAP_PX / (W * H)));
    const mw = Math.max(2, Math.round(W * k)), mh = Math.max(2, Math.round(H * k));
    const canvas = document.createElement('canvas');
    canvas.width = mw; canvas.height = mh;
    const ctx = canvas.getContext('2d');
    const field = ctx.createImageData(mw, mh), lighting = ctx.createImageData(mw, mh);
    const projection = o.live ? ctx.createImageData(mw, mh) : null;
    const vec = field.data, env = lighting.data;
    const size = Math.max(W, H);
    // 中央区域不偏移采样点，只有底栏移动透镜另有可驱动的近轴放大场。
    for (let y = 0; y < mh; ++y) {
      const py = (y + .5) * H / mh;
      for (let x = 0; x < mw; ++x) {
        const px = (x + .5) * W / mw;
        const idx = (y * mw + x) * 4;
        if (projection) {
          projection.data[idx] = 128 + (W / 2 - px) / size * 254;
          projection.data[idx + 1] = 128 + (H / 2 - py) / size * 254;
          projection.data[idx + 3] = 255;
        }
        vec[idx] = vec[idx + 1] = 128;
        vec[idx + 3] = env[idx + 3] = 255;
        const d = Math.max(0, -sdf(px, py));
        if (d >= bevel) continue;
        const f = d / step, a = Math.min(n - 1, Math.floor(f)), b = f - a;
        const lerp = table => table[a] + (table[a + 1] - table[a]) * b;
        let nx = normal(px + .5, py) - normal(px - .5, py);
        let ny = normal(px, py + .5) - normal(px, py - .5);
        const mag = Math.hypot(nx, ny) || 1;
        nx /= mag; ny /= mag;
        const amp = maxd ? lerp(m) / maxd : 0;
        vec[idx] = 128 - nx * amp * 127;
        vec[idx + 1] = 128 - ny * amp * 127;
        const t = Math.max(0, (d / bevel - .24) / .76);
        vec[idx + 2] = 255 * (1 - t * t * (3 - 2 * t));
        const dot = nx * light[0] + ny * light[1];
        const incidence = .18 + .82 * Math.max(0, dot) + .31 * Math.max(0, -dot);
        env[idx] = 255 * lerp(shade);
        env[idx + 1] = 255 * lerp(reflected) * incidence;
      }
    }
    function imageData(img) {
      ctx.putImageData(img, 0, 0);
      return canvas.toDataURL('image/png');
    }
    const result = { url: imageData(field), environment: imageData(lighting), maxd,
      zoom: projection ? imageData(projection) : null, size };
    // canvas 的 GPU backing store 不需要留到 GC。
    canvas.width = canvas.height = 1;
    lastInfo = { maxDisplacement: maxd * o.refraction, bevel, mapSize: [mw, mh], radii: radii.slice(),
      map: result.url, lightMap: result.environment, profile: { step, m: Array.from(m),
        shade: Array.from(shade), reflected: Array.from(reflected) } };
    return result;
  }

  const SVG = 'http://www.w3.org/2000/svg';
  function prim(name, attrs) {
    const el = document.createElementNS(SVG, name);
    for (const k in attrs) el.setAttribute(k, attrs[k]);
    return el;
  }
  const ONLY = { R: '1 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 0 1 0',
                 G: '0 0 0 0 0  0 1 0 0 0  0 0 0 0 0  0 0 0 1 0',
                 B: '0 0 0 0 0  0 0 0 0 0  0 0 1 0 0  0 0 0 1 0' };

  /* SVG 滤镜范围跟随真实元素。primitiveUnits 保持 CSS px，DPR 由 Blink 换算。
     先分别柔化中心和薄边。三通道分离仅作用于薄边，中心不参与混色。 */
  function buildFilter(id, map, o) {
    const f = prim('filter', { id, filterUnits: 'objectBoundingBox', primitiveUnits: 'userSpaceOnUse',
      x: 0, y: 0, width: 1, height: 1, 'color-interpolation-filters': 'sRGB' });
    function node(name, attrs) { return f.appendChild(prim(name, attrs)); }
    function image(url, result) {
      const img = node('feImage', { preserveAspectRatio: 'none', result });
      img.setAttribute('href', url);
      img.setAttributeNS('http://www.w3.org/1999/xlink', 'xlink:href', url);
    }
    function matrix(input, values, result) {
      node('feColorMatrix', { in: input, type: 'matrix', values, result });
    }
    // RGB 分离前钉住不透明度，否则预乘通道相加会在贴图边界产生白色细线。
    // 最后一遍用原 SourceAlpha 裁切，兼容父玻璃内部的半透明 Backdrop Root。
    function blur(input, radius, result) {
      let source = input;
      if (radius > 0) {
        source = result + 'Blur';
        node('feGaussianBlur', { in: input, stdDeviation: radius, edgeMode: 'duplicate', result: source });
      }
      matrix(source, '1 0 0 0 0  0 1 0 0 0  0 0 1 0 0  0 0 0 0 1', result);
    }
    const project = (input, field, scale, result) => node('feDisplacementMap', {
      in: input, in2: field, xChannelSelector: 'R', yChannelSelector: 'G',
      scale: scale.toFixed(3), result
    });
    const composite = (a, b, operator, result) => node('feComposite', { in: a, in2: b, operator, result });
    const add = (a, b, result) => node('feComposite', { in: a, in2: b, operator: 'arithmetic',
      k1: 0, k2: 1, k3: 1, k4: 0, result });

    image(map.url, 'field');
    image(map.environment, 'env');
    let incident = 'SourceGraphic';
    if (map.zoom) {
      image(map.zoom, 'projection');
      project(incident, 'projection', map.size * .014 * o.refraction, 'magnified');
      incident = 'magnified';
    }
    blur(incident, o.blur, 'center');
    const eb = o.edgeBlur == null ? o.blur : Math.min(o.edgeBlur, o.blur);
    if (eb !== o.blur) blur(incident, eb, 'edge');
    const sharp = eb !== o.blur ? 'edge' : 'center';
    const base = 2 * map.maxd * o.refraction;
    // 通道偏移沿局部法线，随表面斜率平滑归零。偏移量有上限，以免
    // 调低折射时红色通道反向越过贴图边界，产生固定红蓝边。
    const delta = Math.min(2 * o.dispersion, base * .64);
    if (delta > .03) {
      ['R', 'G', 'B'].forEach((ch, i) => {
        project(sharp, 'field', base + (i - 1) * delta, 'ray' + ch);
        matrix('ray' + ch, ONLY[ch], 'channel' + ch);
      });
      add('channelR', 'channelG', 'rg');
      add('rg', 'channelB', 'bent');
    } else {
      project(sharp, 'field', base, 'bent');
    }
    matrix('field', '0 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 1 0 0', 'ring');
    composite('bent', 'ring', 'in', 'rim');
    composite('rim', 'center', 'over', 'transmitted');

    // 微弱的能量损失和反射分开计算。反射取半径更大的入射环境色，
    // 方向和角度由法线贴图决定，不绘制白色描边、渐变或固定高光。
    matrix('env', '0 0 0 0 0  0 0 0 0 0  0 0 0 0 0  1 0 0 0 0', 'shade');
    composite('shade', 'transmitted', 'over', 'shaded');
    matrix('env', '0 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 1 0 0 0', 'reflectivity');
    blur('SourceGraphic', Math.max(3, o.blur * 2.2), 'ambient');
    composite('ambient', 'reflectivity', 'in', 'localReflection');
    composite('localReflection', 'shaded', 'over', 'glass');
    let color = 'glass';
    if (o.saturation !== 1) {
      node('feColorMatrix', { in: color, type: 'saturate', values: o.saturation, result: 'tint' });
      color = 'tint';
    }
    if (o.brightness !== 1) {
      const v = o.brightness;
      matrix(color, [v,0,0,0,0, 0,v,0,0,0, 0,0,v,0,0, 0,0,0,1,0].join(' '), 'light');
      color = 'light';
    }
    composite(color, 'SourceAlpha', 'in', 'surface');
    return f;
  }

  // 交互时只改变取样距离。材料图和背景本身不经 JS，适用于拖动和弹簧回位。
  function drive(el, energy) {
    const st = bound.get(el);
    if (!st || !st.opts.live) return;
    st.energy = Math.max(0, Math.min(+energy || 0, 1));
    const rec = filters.get(st.key);
    if (!rec) return;
    if (!rec.rays) {
      const green = rec.el.querySelector('[result="rayG"]');
      const center = green ? +green.getAttribute('scale') : null;
      rec.rays = Array.from(rec.el.querySelectorAll('feDisplacementMap')).map(n => {
        const s = +n.getAttribute('scale');
        const zoom = n.getAttribute('result') === 'magnified';
        const variation = zoom ? s * 3.1 : s * .14 + (center === null ? 0 : (s - center) * .36);
        return { n, s, variation };
      });
    }
    for (const ray of rec.rays) {
      const scale = (ray.s + ray.variation * st.energy).toFixed(3);
      if (ray.n.getAttribute('scale') !== scale) ray.n.setAttribute('scale', scale);
    }
  }

  /* Corner radii in px. Computed values may be "16px", "50%" or "16px 20px" (elliptical — the
     horizontal one is used); percentages resolve against the shorter side.
     CSS shrinks radii by one *shared* factor when two of them do not fit on the edge they share; it
     does not clamp each corner on its own. Clamping each to half the short side gets a 320×40 card
     with `border-radius: 24px 24px 0 0` wrong — those corners really are 24px. */
  function radiiOf(el, W, H) {
    const cs = getComputedStyle(el);
    const one = (v) => {
      const t = String(v).trim().split(/\s+/)[0] || '0';
      const n = parseFloat(t);
      if (!Number.isFinite(n)) return 0;
      return Math.max(0, t.endsWith('%') ? n / 100 * Math.min(W, H) : n);
    };
    const r = [cs.borderTopLeftRadius, cs.borderTopRightRadius, cs.borderBottomRightRadius, cs.borderBottomLeftRadius].map(one);
    let f = 1;
    for (const [len, sum] of [[W, r[0] + r[1]], [H, r[1] + r[2]], [W, r[2] + r[3]], [H, r[3] + r[0]]])
      if (sum > len) f = Math.min(f, len / sum);
    return f < 1 ? r.map((v) => v * f) : r;
  }
  function sizeOf(el) {        // layout box (transform-proof); fall back to the rect for inline / SVG elements
    let W = el.offsetWidth, H = el.offsetHeight;
    if (!W || !H) { const r = el.getBoundingClientRect(); W = r.width; H = r.height; }
    return [Math.round(W), Math.round(H)];
  }

  // 精确共享同尺寸的法线场，修改色散、模糊或亮度时可直接复用。
  function acquireMap(W, H, radii, o) {
    const br = radii.map(r => +r.toFixed(2));
    const key = [W, H, density(), br.join(','), o.bevel, o.thickness, o.slope, o.shape,
      o.shade, o.rim, o.edgeW, o.light, o.curvature, o.fresnel, o.live].join('|');
    let rec = maps.get(key);
    if (rec) idleMaps.delete(key);
    else {
      rec = buildMap(W, H, br, o);
      rec.refs = 0; rec.key = key;
      maps.set(key, rec);
      lastInfo.radii = radii.slice();
      if (typeof o.onBuild === 'function') o.onBuild(lastInfo);
    }
    rec.refs++;
    return rec;
  }
  function releaseMap(key) {
    const rec = maps.get(key);
    if (!rec || --rec.refs > 0) return;
    idleMaps.set(key, rec);                    // keep it warm: a retune or a resize back usually wants it again
    for (const k of idleMaps.keys()) {
      if (idleMaps.size <= MAX_IDLE_MAPS) break;
      idleMaps.delete(k); maps.delete(k);
    }
  }

  function acquire(key, W, H, radii, o) {
    let rec = filters.get(key);
    if (!rec) {
      const id = 'hyalite-' + (++seq);
      const map = acquireMap(W, H, radii, o);
      try {
        rec = { id, refs: 0, el: buildFilter(id, map, o), mapKey: map.key };
        ensureHost().appendChild(rec.el);
        filters.set(key, rec);
      } catch (error) {
        releaseMap(map.key);
        throw error;
      }
    }
    rec.refs++;
    return rec;
  }
  function release(key) {
    const rec = filters.get(key);
    if (!rec) return;
    if (--rec.refs <= 0) { rec.el.remove(); filters.delete(key); releaseMap(rec.mapKey); }
  }

  const setFallback = (el, st) => el.style.setProperty(VAR, `blur(${st.opts.blur}px)`);
  const reducedMotion = () => { try { return matchMedia('(prefers-reduced-motion: reduce)').matches; } catch (e) { return false; } };

  /* (Re)build for the current geometry and point the element at its filter. `ramp` > 0 animates in. */
  function apply(el, ramp) {
    const st = bound.get(el);
    if (!st) return;
    const [W, H] = sizeOf(el);
    st.w = W; st.h = H;
    // 极长日志等只使用浏览器原生柔化，避免合成器分配超出单张纹理上限的多遍中间表面。
    const scale = root.devicePixelRatio || 1;
    if (W < 4 || H < 4 || Math.max(W, H) * scale > 8192 || W * H * scale * scale > 16777216) {
      if (st.key) release(st.key);
      st.key = '';
      setFallback(el, st);
      return;
    }
    const radii = radiiOf(el, W, H);
    const o = st.opts;
    const eb = (o.edgeBlur !== null && o.edgeBlur !== undefined) ? o.edgeBlur : o.blur;
    const key = [W, H, density(), radii.join(','), o.bevel, o.thickness, o.slope, o.shape, o.shade,
      o.rim, o.edgeW, o.curvature, o.fresnel, o.refraction, o.blur, eb, o.dispersion,
      o.light, o.saturation, o.brightness, (o.live || o.materialize) ? st.uid : 'shared'].join('|');
    let rec;
    if (key === st.key) rec = filters.get(key);       // same geometry (e.g. back from a settle): just re-point
    else { rec = acquire(key, W, H, radii, o); if (st.key) release(st.key); st.key = key; }
    if (!rec) return;
    if (o.live) drive(el, st.energy);
    el.style.setProperty(VAR, `url(#${rec.id})`);
    if (ramp > 0) transition(el, true);
    else if (o.materialize && st.phase !== 1) renderPhase(rec, st.phase);
  }

  // 弹层滤镜独立于同尺寸卡片。中断时从当前样本的折射率和柔化范围继承。
  function renderPhase(rec, k) {
    if (!rec.optics) {
      rec.optics = Array.from(rec.el.querySelectorAll('feDisplacementMap,feGaussianBlur')).map(n => {
        const ray = n.hasAttribute('scale');
        const name = ray ? 'scale' : 'stdDeviation';
        return { n, name, ray, value: +n.getAttribute(name) };
      });
    }
    for (const { n, name, ray, value } of rec.optics) {
      n.setAttribute(name, (value * (ray ? k : .73 + .27 * k)).toFixed(3));
    }
  }
  function transition(el, reveal) {
    const st = bound.get(el);
    if (!st || !st.opts.materialize) return;
    if (st.frame) cancelAnimationFrame(st.frame);
    const from = st.phase, to = reveal ? 1 : 0;
    const ms = reducedMotion() ? 0 : st.opts.materialize * Math.abs(to - from);
    const start = performance.now();
    const step = now => {
      if (bound.get(el) !== st) return;
      const t = ms ? Math.max(0, Math.min(1, (now - start) / ms)) : 1;
      st.phase = to + (from - to) * Math.pow(1 - t, 3);
      const rec = filters.get(st.key);
      if (rec) renderPhase(rec, st.phase);
      st.frame = t < 1 ? requestAnimationFrame(step) : 0;
    };
    step(start);
  }

  /* Size changes (the region follows the element, so the
     current map is stretched until the rebuild). settle > 0 coalesces: one rebuild, `settle` ms
     after the last change. settle = 0 is live: the first change of a burst rebuilds right here,
     inside the ResizeObserver callback — that runs after layout and before paint, so the frame that
     shows the new size already shows the new map; while changes keep coming they are throttled to
     one rebuild per LIVE_MIN_MS, and a trailing one lands after the last of them. */
  function onResize(el) {
    const st = bound.get(el);
    if (!st) return;
    const [W, H] = sizeOf(el);
    if (W === st.w && H === st.h) return;            // the observer's initial notification, or no real change
    if (st.opts.settle > 0) {
      clearTimeout(st.timer);
      st.timer = setTimeout(() => { st.timer = 0; apply(el, 0); }, st.opts.settle);
    } else schedule(el);
  }
  function schedule(el) {
    const st = bound.get(el);
    if (!st) return;
    if (st.timer) { st.pending = true; return; }
    const wait = Math.max(0, LIVE_MIN_MS - (performance.now() - (st.last || 0)));
    const run = () => {
      st.timer = 0; st.last = performance.now();
      apply(el, 0);
      if (st.pending) { st.pending = false; schedule(el); }
    };
    if (wait === 0) return run();                    // synchronous: before this frame paints
    st.timer = setTimeout(run, wait);
  }

  function attach(el, opts, watcher) {
    if (bound.has(el) || !supported()) return;      // unsupported: write nothing, the CSS fallback wins
    const st = { key: '', uid: ++seq, energy: 0, opts: sanitize(Object.assign({}, DEFAULTS, opts || {})), ro: null, timer: 0, pending: false,
                 last: 0, w: 0, h: 0, watcher: watcher || null };
    st.phase = st.opts.materialize && !st.opts.alreadyShown ? 0 : 1;
    bound.set(el, st);
    apply(el, st.phase === 0 ? st.opts.materialize : 0);
    st.ro = new ResizeObserver(() => onResize(el));
    st.ro.observe(el);
  }
  function detach(el) {
    const st = bound.get(el);
    if (!st) return;
    if (st.ro) st.ro.disconnect();
    if (st.frame) cancelAnimationFrame(st.frame);
    if (st.timer) clearTimeout(st.timer);
    if (st.key) release(st.key);
    el.style.removeProperty(VAR);
    bound.delete(el);
  }
  /* Force a rebuild (e.g. after a border-radius change that did not change the size) */
  function refresh(el) {
    const st = bound.get(el);
    if (!st) return;
    const old = st.key;
    st.key = ''; st.w = st.h = 0;
    apply(el, 0);
    if (old) release(old);
    if (!st.key) setFallback(el, st);
  }

  /* Which watcher owns an element *right now*: the first one whose container still contains it and
     whose selector it still matches. Insertion order breaks ties, which is what "whoever attached
     first keeps it" already meant. */
  function ownerOf(el) {
    if (!el.isConnected) return null;
    for (const w of watchers) if (w.container.contains(el) && el.matches(w.selector)) return w;
    return null;
  }
  /* Reconcile one element against that answer. A move between two observed containers produces two
     records in the same microtask — an addition in the new container, a removal from the old — and
     they arrive in observer-creation order, which has nothing to do with what happened. Acting on
     each record on its own loses the element whenever the addition lands first: the new watcher's
     attach is skipped because it is still bound to the old one, and then the old watcher's detach
     unbinds it for good, with nothing left watching it. Deciding from where the element *is* makes
     the order irrelevant — which matters for drag and drop, remounts and reordered lists. */
  function reconcile(el) {
    const st = bound.get(el);
    if (st && !st.watcher) return;                  // attached by hand: watchers never touch it
    const owner = ownerOf(el);
    if (!owner) { if (st) detach(el); return; }
    if (!st) { attach(el, owner.opts, owner); return; }
    if (st.watcher !== owner) { detach(el); attach(el, owner.opts, owner); }   // handover
  }

  /* Watch a container: matching elements present now, added later, or gaining the class later are
     attached; removed ones or ones losing the class are detached. Returns { stop }. Several watchers
     can coexist, and an element can move between them. */
  function watch(container, selector, opts) {
    const w = { container, selector, opts: sanitize(Object.assign({}, DEFAULTS, opts || {})), mo: null };
    const matches = (node) => {
      const out = [];
      if (node.nodeType !== 1) return out;
      if (node.matches(selector)) out.push(node);
      out.push(...node.querySelectorAll(selector));
      return out;
    };
    w.mo = new MutationObserver((muts) => {
      const touched = new Set();
      for (const m of muts) {
        if (m.type === 'attributes') { touched.add(m.target); continue; }
        m.addedNodes.forEach((n) => matches(n).forEach((el) => touched.add(el)));
        m.removedNodes.forEach((n) => matches(n).forEach((el) => touched.add(el)));
      }
      touched.forEach(reconcile);
    });
    w.mo.observe(container, { childList: true, subtree: true, attributes: true, attributeFilter: ['class'] });
    watchers.add(w);
    container.querySelectorAll(selector).forEach((el) => { if (!bound.has(el)) attach(el, w.opts, w); });
    return { stop: () => stopWatcher(w) };
  }
  function stopWatcher(w) {
    if (!watchers.has(w)) return;
    w.mo.disconnect();
    watchers.delete(w);
    // Hand anything it owned to a watcher that still covers it, rather than stripping the glass off
    // an element some other watcher is also watching.
    Array.from(bound.entries()).filter(([, st]) => st.watcher === w).forEach(([el]) => { detach(el); reconcile(el); });
  }
  function unwatch() { Array.from(watchers).forEach(stopWatcher); }   // stop every watcher; manual attaches survive

  /* Retune every attached element, a few per frame (≤ 8 ms). A newer call supersedes an older one. */
  function setOpts(opts) {
    const s = sanitize(opts || {});
    watchers.forEach((w) => Object.assign(w.opts, s));
    const els = Array.from(bound.keys());
    els.forEach((el) => Object.assign(bound.get(el).opts, s));
    const gen = ++optsGen;
    return new Promise((resolve) => {
      let i = 0;
      const step = () => {
        if (gen !== optsGen) return resolve();
        const t0 = performance.now();
        while (i < els.length && performance.now() - t0 < 8) apply(els[i++], 0);
        if (i < els.length) requestAnimationFrame(step); else resolve();
      };
      step();
    });
  }
  const info = () => lastInfo;

  /* CSS.supports 只验证语法。Safari、Firefox 和 iOS 包壳浏览器不能可靠
     合成 SVG 背景滤镜，退回原生 blur。content:// 中 userAgentData 可能为空。 */
  let supportedMemo = null, forced = null;
  const supported = () => {
    if (forced !== null) return forced;
    if (supportedMemo !== null) return supportedMemo;
    try {
      const flag = document.documentElement.getAttribute('data-hyalite');
      if (flag === 'force' || flag === 'off') return (supportedMemo = flag === 'force');
      const css = CSS.supports('backdrop-filter', 'url(#x)') || CSS.supports('-webkit-backdrop-filter', 'url(#x)');
      const data = navigator.userAgentData;
      const blink = (data && data.brands && data.brands.some(b => /Chromium/i.test(b.brand)))
        || /(?:Chrome|Chromium|EdgA?)\/\d+/.test(navigator.userAgent);
      supportedMemo = !!(css && blink && root.ResizeObserver);
    } catch (_) { supportedMemo = false; }
    return supportedMemo;
  };
  function force(v) { forced = (v === null || v === undefined) ? null : !!v; supportedMemo = null; return supported(); }

  const API = { drive, transition, watch, unwatch, attach, detach, refresh, setOpts, info, supported, force, DEFAULTS, version: '0.5.0' };
  root.Hyalite = API;
  if (typeof module !== 'undefined' && module.exports) module.exports = API;
})(typeof window !== 'undefined' ? window : globalThis);
