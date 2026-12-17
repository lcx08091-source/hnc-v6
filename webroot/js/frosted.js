/* 经典毛玻璃 · 两条独立量程的趋势图。横轴使用相同采样点，缺失的上行段保持空白。 */
var HNCFrosted = (function () {
  'use strict';
  // 保形 Hermite 插值。局部极值处切线为零，平稳区间不会多出峰谷。
  function trace(points, step, x0) {
    function slope(i) {
      if (!i || i === points.length - 1) return 0;
      var a = points[i] - points[i - 1], b = points[i + 1] - points[i];
      return a * b > 0 ? 2 * a * b / (a + b) : 0;
    }
    var d = 'M' + x0 + ',' + points[0], dx = step / 3;
    for (var i = 1; i < points.length; ++i) {
      var x = x0 + i * step;
      d += 'C' + (x - 2 * dx) + ',' + (points[i - 1] + slope(i - 1) / 3) +
        ' ' + (x - dx) + ',' + (points[i] - slope(i) / 3) + ' ' + x + ',' + points[i];
    }
    return d;
  }

  function rateText(n) {
    if (n == null) return '—';
    var rate = bps(n);
    return rate.v + ' ' + rate.u;
  }

  // 保留指针捕获、读屏焦点及键盘位置。监听器只挂在本图内的透明 SVG 触点上。
  function attachCursor(el) {
    el.innerHTML = '<g class="satin-data"></g><g class="satin-hairline" pointer-events="none"></g>' +
      '<rect class="satin-cursor" role="slider" tabindex="0" aria-label="上下行采样点" ' +
      'aria-valuemin="1" width="100%" height="100%" fill="transparent"/>';
    var cursor = el.lastElementChild;
    function select(e) {
      if (cursor._pointer !== e.pointerId) return;
      var bounds = el.getBoundingClientRect();
      cursor._inspect(Math.round(((e.clientX - bounds.left) * cursor._width / bounds.width - 6) / cursor._step));
    }
    function reset() {
      cursor._pointer = null;
      cursor.removeAttribute('data-tracking');
      cursor._inspect(null);
    }
    cursor.addEventListener('pointerdown', function (e) {
      if (!e.isPrimary || e.button !== 0) return;
      cursor._pointer = e.pointerId;
      cursor.setAttribute('data-tracking', 'true');
      if (e.isTrusted && cursor.setPointerCapture) cursor.setPointerCapture(e.pointerId);
      select(e);
    });
    cursor.addEventListener('pointermove', select);
    cursor.addEventListener('lostpointercapture', reset);
    cursor.addEventListener('pointerup', reset);
    cursor.addEventListener('pointercancel', reset);
    cursor.addEventListener('blur', reset);
    cursor.addEventListener('keydown', function (e) {
      var i = cursor._index == null ? cursor._last : cursor._index;
      if (e.key === 'ArrowLeft' || e.key === 'ArrowDown') --i;
      else if (e.key === 'ArrowRight' || e.key === 'ArrowUp') ++i;
      else if (e.key === 'Home') i = 0;
      else if (e.key === 'End') i = cursor._last;
      else if (e.key === 'Escape') i = null;
      else return;
      e.preventDefault();
      cursor._inspect(i);
    });
    return cursor;
  }

  function spark(el, hud, samplesRx, samplesTx) {
    if (document.documentElement.getAttribute('data-glass') !== 'frosted' || samplesRx.length < 2) return false;
    var cursor = el.querySelector('.satin-cursor') || attachCursor(el);
    var rx = samplesRx.slice(), tx = samplesTx.slice(-rx.length);
    var w = Math.max(el.clientWidth, 76), step = (w - 12) / (rx.length - 1);
    var last = cursor._rx;
    var shift = last && last.length === rx.length && last[1] === rx[0] &&
      last[last.length - 1] === rx[rx.length - 2] && last[last.length - 1] !== rx[rx.length - 1];
    var lanes = {};
    function lane(samples, direction, y) {
      if (!samples.length) return '';
      var peak = Math.max.apply(null, samples) || 1, first = rx.length - samples.length;
      var start = 6 + first * step;
      var points = samples.map(function (v) { return y - 42 * v / peak; });
      var d = trace(points, step, start), id = 'satin-' + direction;
      var tip = points[points.length - 1], end = w - 6;
      lanes[direction] = { points: points, first: first };
      return '<g class="satin-lane line-' + direction + '">' +
        '<defs><linearGradient id="' + id + '" x2="0" y2="1">' +
        '<stop stop-color="currentColor" stop-opacity=".36"/><stop offset="1" stop-color="currentColor" stop-opacity=".025"/>' +
        '</linearGradient></defs>' +
        '<path d="M6,' + y + 'H' + end + '" stroke="currentColor" opacity=".18"/>' +
        '<g' + (shift ? ' class="satin-move" style="--fr-step:' + step + 'px"' : '') + '>' +
        '<path fill="url(#' + id + ')" d="' + d + 'V' + y + 'H' + start + 'Z"/>' +
        '<path fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" d="' + d + '"/>' +
        '<circle cx="' + end + '" cy="' + tip + '" r="5.8" fill="currentColor" opacity=".15"/>' +
        '<circle cx="' + end + '" cy="' + tip + '" r="2.8" fill="currentColor"/></g></g>';
    }
    el.setAttribute('viewBox', '0 0 ' + w + ' 132');
    el.firstElementChild.innerHTML = lane(rx, 'rx', 57) + lane(tx, 'tx', 123);
    cursor._rx = rx;
    cursor._width = w;
    cursor._step = step;
    cursor._last = rx.length - 1;
    cursor.setAttribute('aria-valuemax', rx.length);
    cursor._inspect = function (index) {
      if (cursor.parentNode !== el || !cursor.previousElementSibling || !el.isConnected) return;
      var i = index == null ? cursor._last : Math.min(cursor._last, Math.max(0,index));
      var txAt = tx[i - (rx.length - tx.length)];
      var down = rateText(rx[i]), up = rateText(txAt);
      var hint = '采样 ' + (i + 1) + '/' + rx.length;
      cursor._index = index == null ? null : i;
      cursor.setAttribute('aria-valuenow', i + 1);
      cursor.setAttribute('aria-valuetext', hint + '，下行 ' + down + '，上行 ' + up);
      el.firstElementChild.classList.toggle('satin-inspect', index != null);
      var markers = '';
      if (index == null) {
        hint = '近 ' + rx.length + ' 次峰值';
        down = rateText(Math.max.apply(null,rx));
        up = tx.length ? rateText(Math.max.apply(null,tx)) : '待采样';
      } else {
        var x = 6 + step * i;
        markers = '<path d="M' + x + ',6V126" stroke="var(--text-3)" opacity=".64" stroke-dasharray="3 3"/>';
        Object.keys(lanes).forEach(function (k) {
          var data = lanes[k];
          if (i >= data.first) markers += '<circle class="line-' + k + '" cx="' + x + '" cy="' +
            data.points[i - data.first] + '" r="4.4" fill="currentColor" stroke="var(--card-solid)" stroke-width="2"/>';
        });
      }
      cursor.previousElementSibling.innerHTML = markers;
      hud.innerHTML = '<span>' + hint + '</span><span>↓ <b>' + down + '</b></span><span>↑ <b>' + up + '</b></span>';
    };
    cursor._inspect(cursor._index);
    return true;
  }
  return { spark: spark };
})();
