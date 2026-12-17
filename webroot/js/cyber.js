/* 机甲仪表。只接收已验证的速率样本，不轮询，不改写设备和图表数据。 */
(function (global) {
  'use strict';

  // 把不满量程的读数上取至相邻的 1、1.5、2、3、5、8 刻度。
  function ceiling(peak) {
    if (peak <= 0) return 1;
    var base = Math.pow(10, Math.floor(Math.log10(peak)));
    return base * ([1, 1.5, 2, 3, 5, 8, 10].find(function (n) { return n * base >= peak; }) || 10);
  }
  // 锁定到离手指最近的采样点，移动分度线时不触发额外的网络轮询。
  var scopes = new WeakMap();
  function listen(el) {
    var scope = { pointer: null, x: null };
    scopes.set(el, scope);
    function move(evt) {
      if (evt.pointerId !== scope.pointer || !el.querySelector('#cy-rx')) return;
      var rect = el.getBoundingClientRect();
      scope.x = Math.max(0, Math.min(1, (evt.clientX - rect.left - 12) / Math.max(rect.width - 18, 1)));
      drawSpark();
    }
    function release(evt) {
      if (evt.pointerId !== scope.pointer) return;
      scope.pointer = scope.x = null;
      if (el.querySelector('#cy-rx')) drawSpark();
    }
    el.addEventListener('pointerdown', function (evt) {
      if (!evt.isPrimary || !el.querySelector('#cy-rx')) return;
      scope.pointer = evt.pointerId;
      if (el.setPointerCapture && evt.isTrusted) el.setPointerCapture(evt.pointerId);
      move(evt);
    });
    el.addEventListener('pointermove', move);
    el.addEventListener('pointerup', release);
    el.addEventListener('pointercancel', release);
    el.addEventListener('lostpointercapture', release);
    return scope;
  }
  function spark(el, hud, rx, tx) {
    var cursor = (scopes.get(el) || listen(el)).x;
    var peak = Math.max.apply(null, rx), max = ceiling(Math.max(peak, Math.max.apply(null, tx)));
    var w = Math.max(90, Math.round(el.clientWidth)), end = w - 6;
    var unit = max >= 1000000 ? 1000000 : (max >= 1000 ? 1000 : 1);
    var label = +(max / unit).toFixed(2) + (unit === 1 ? ' B/s' : unit === 1000 ? ' KB/s' : ' MB/s');
    var x0 = 12, dx = (end - x0) / (rx.length - 1);
    function x(i) { return +(x0 + i * dx).toFixed(1); }
    function y(v) { return +(123 - v / max * 112).toFixed(1); }
    function trace(samples, name) {
      // 缺失不补零。上行时间窗短时，与最新一个下行样本右对齐。
      if (samples.length < 2) return '';
      var offset = rx.length - samples.length;
      var path = samples.map(function (v, i) { return (i ? 'L' : 'M') + x(i + offset) + ' ' + y(v); }).join('');
      var last = y(samples[samples.length - 1]);
      return '<g class="line-' + name + '">' +
        '<path d="' + path + 'V123H' + x(offset) + 'Z" fill="url(#cy-' + name + ')"/>' +
        '<path d="' + path + '" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="bevel"/>' +
        '<rect x="' + (end - 2.6) + '" y="' + (last - 2.6) + '" width="5.2" height="5.2" stroke="#161a1d" stroke-width="1" fill="currentColor"/></g>';
    }
    var ticks = '', grid = '';
    for (var i = 0; i < rx.length; i++) {
      ticks += 'M' + x(i) + ' 130v-' + (i % 5 === 0 ? 6 : 3);
      if (i % 5 === 0) grid += 'M' + x(i) + ' 6V123';
    }
    for (i = 0; i <= 12; i++) {
      ticks += 'M3 ' + y(i * max / 12) + 'h' + (i % 3 === 0 ? 6 : 3);
      if (i % 3 === 0) grid += 'M' + x0 + ' ' + y(i * max / 12) + 'H' + end;
    }
    var probe = '';
    if (cursor !== null) {
      var index = Math.round(cursor * (rx.length - 1)), up = index + tx.length - rx.length;
      function mark(u, v, color) {
        return '<rect x="' + (u - 3) + '" y="' + (v - 3) + '" width="6" height="6" fill="#15191a" stroke="' + color + '" stroke-width="2"/>';
      }
      probe = '<path d="M' + x(index) + ' 3V130" stroke="#ffffffa8" stroke-dasharray="3 2"/>' +
        mark(x(index), y(rx[index]), 'var(--line-in)') + (up < 0 ? '' : mark(x(index), y(tx[up]), 'var(--line-out)'));
      hud.innerHTML = '<span>采样 ' + (index + 1) + '/' + rx.length + '</span>' +
        '<b class="line-rx">↓ ' + bpsTxt(rx[index]) + '</b><b class="line-tx">↑ ' + (up < 0 ? '—' : bpsTxt(tx[up])) + '</b>';
    } else {
      hud.innerHTML = '<span>采样 ' + rx.length + ' 次</span><span>量程 ' + label +
        '</span><span>下行峰值 <b>' + bpsTxt(peak) + '</b></span>';
    }
    el.setAttribute('viewBox', '0 0 ' + w + ' 132');
    el.innerHTML = '<defs>' + ['rx', 'tx'].map(function (key) {
      return '<linearGradient class="line-' + key + '" id="cy-' + key + '" x1="0" x2="0" y1="0" y2="1">' +
        '<stop stop-color="currentColor" stop-opacity=".27"/><stop offset="1" stop-color="currentColor" stop-opacity=".03"/></linearGradient>';
    }).join('') + '</defs>' +
      '<path d="' + grid + '" fill="none" stroke="#a9bbbf" stroke-opacity=".22" stroke-dasharray="2 2"/>' +
      '<path d="' + ticks + '" fill="none" stroke="#8d9c9f" stroke-opacity=".6"/>' +
      trace(rx, 'rx') + trace(tx, 'tx') + probe;
    return true;
  }

  // 独立导航图标与机身标识。图标无事件处理，保留 tabs 和 lens 的可访问名称。
  var symbols = {
    brand: 'M3 20V9L9 3V10H15V7L21 1V15L15 21V14H9V17L3 23Z',
    devices: 'M3 14V6L6 3H21V14L18 17H3Z M12 17V21M7 21H17M7 8H12M7 12H16M16 8H18',
    apps: 'M3 10V6L6 3H10V10ZM3 14H10V21H3ZM14 3H21V10H14ZM14 14H21V18L18 21H14Z',
    vector: 'M4 4L12 2L20 4V13L12 22L4 13Z M4 8L12 13L20 8M12 13V21',
    stats: 'M3 19V5M3 19H21M6 14L11 9L14 12L21 5M16 5H21V10',
    settings: 'M12 2L21 7V17L12 22L3 17V7Z M9 10L12 8L15 10V14L12 16L9 14ZM12 2V8M3 17L9 14M15 14L21 17'
  };
  function icons() {
    if (document.documentElement.getAttribute('data-style') !== 'cyber') {
      document.querySelectorAll('.cy-glyph').forEach(function (icon) { icon.remove(); });
      return;
    }
    document.querySelectorAll('#tabbar [data-tab], .brand-title').forEach(function (node) {
      var key = node.getAttribute('data-tab') || 'brand';
      if (!symbols[key] || node.querySelector('.cy-glyph')) return;
      node.insertAdjacentHTML('afterbegin', '<svg aria-hidden="true" class="cy-glyph" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="miter" stroke-linecap="square"><path d="' + symbols[key] + '"/></svg>');
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', icons, { once: true });
  else icons();
  var appearance = new MutationObserver(icons);
  appearance.observe(document.documentElement, { attributes: true, attributeFilter: ['data-style'] });
  global.HNCCyber = { spark: spark };
})(window);
