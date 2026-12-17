/* 极简精密 · 原始采样图。沿用 devices.js 的有效性判定、采样顺序和速率单位。 */
(function () {
  'use strict';

  // 不保存业务数据副本，重绘时更新当前视图参数。页面重建后 SVG 和监听器一同释放。
  var charts = new WeakMap();

  function rate(bytes) {
    var value = bps(bytes);
    return value.v + ' ' + value.u;
  }

  function inspect(el, chart, fraction) {
    var probe = el.querySelector('.pr-probe');
    if (!probe) {
      chart.fraction = null; // 已换主题或数据源失效。
      chart.pointer = null;
      return;
    }
    var hud = chart.hud;
    chart.fraction = fraction;
    if (fraction == null) {
      probe.setAttribute('visibility', 'hidden');
      hud.innerHTML = '<span>最近 ' + chart.rx.length + ' 次采样</span><span>下行峰值 <b>' + rate(chart.peak) + '</b></span>';
      return;
    }
    var i = Math.round(fraction * (chart.rx.length - 1));
    var j = i + chart.tx.length - chart.rx.length;
    probe.setAttribute('visibility', 'visible');
    probe.setAttribute('transform', 'translate(' + chart.x(i) + ' 0)');
    probe.innerHTML = '<path d="M0 4V96"/><circle cy="' + chart.y(chart.rx[i]) + '" r="3.5"/>' +
      (j < 0 ? '' : '<circle class="pr-send" cy="' + chart.y(chart.tx[j]) + '" r="3.5"/>');
    hud.innerHTML = '<span>采样 ' + (i + 1) + ' / ' + chart.rx.length + '</span><b>↓ ' + rate(chart.rx[i]) +
      '</b><b>↑ ' + (j < 0 ? '—' : rate(chart.tx[j])) + '</b>';
  }

  function bind(el) {
    function update(event) {
      var chart = charts.get(el);
      if (chart.pointer !== event.pointerId) return;
      var rect = el.getBoundingClientRect();
      if (!rect.width) return;
      var x = (event.clientX - rect.left) * chart.width / rect.width;
      inspect(el, chart, Math.max(0, Math.min(1, (x - 4) / (chart.width - 8))));
    }
    function release(event) {
      var chart = charts.get(el);
      if (chart.pointer !== event.pointerId) return;
      chart.pointer = null;
      inspect(el, chart, null);
    }
    el.addEventListener('pointerdown', function (event) {
      if (!event.isPrimary || event.button !== 0 || !el.querySelector('.pr-probe')) return;
      charts.get(el).pointer = event.pointerId;
      if (el.hasPointerCapture && !el.hasPointerCapture(event.pointerId) && event.isTrusted) {
        el.setPointerCapture(event.pointerId);
      }
      update(event);
    });
    el.addEventListener('pointermove', update);
    el.addEventListener('lostpointercapture', release);
    el.addEventListener('pointercancel', release);
    el.addEventListener('pointerup', release);
  }

  function spark(el, hud, rx, tx) {
    if (document.documentElement.hasAttribute('data-style')) return false;
    var chart = charts.get(el);
    if (!chart) {
      chart = {};
      charts.set(el, chart);
      bind(el);
    }
    if (!el.querySelector('.pr-probe')) { chart.pointer = null; chart.fraction = null; }
    if (tx.length > rx.length) tx = tx.slice(-rx.length);
    var width = Math.max(80, Math.round(el.clientWidth));
    var peak = Math.max.apply(null, rx);
    var max = Math.max(peak, Math.max.apply(null, tx)) || 1;
    var dx = (width - 8) / (rx.length - 1);
    var x = function (i) { return +(4 + dx * i).toFixed(2); };
    var y = function (v) { return +(93 - 85 * v / max).toFixed(2); };
    var grid = '';
    for (var i = 0; i <= 4; i++) {
      grid += 'M4 ' + y(i / 4 * max) + 'H' + (width - 4);
    }
    // 纵向标尺跟随实际采样索引，不假定轮询严格为一秒一次。
    var every = Math.max(1, Math.ceil(24 / dx));
    for (i = rx.length - 1; i >= 0; i -= every) grid += 'M' + x(i) + ' 8V93';

    function trace(series, direction) {
      var start = rx.length - series.length;
      if (!series.length) return '';
      var d = series.map(function (sample, index) {
        return (index ? 'L' : 'M') + x(index + start) + ' ' + y(sample);
      }).join('');
      return '<g class="pr-line ' + direction + '">' +
        '<path class="pr-area" d="' + d + 'V93H' + x(start) + 'Z"/>' +
        '<path d="' + d + '"/><circle cx="' + (width - 4) + '" cy="' +
        y(series[series.length - 1]) + '" r="2.5"/></g>';
    }

    el.setAttribute('viewBox', '0 0 ' + width + ' 100');
    el.innerHTML = '<path class="pr-grid" d="' + grid + '"/>' +
      trace(rx, 'pr-receive') + trace(tx, 'pr-send') + '<g class="pr-probe"/>';
    Object.assign(chart, { rx: rx, tx: tx, x: x, y: y, peak: peak, width: width, hud: hud });
    inspect(el, chart, chart.fraction);
    return true;
  }

  window.HNCPrecision = { spark: spark };
})();
