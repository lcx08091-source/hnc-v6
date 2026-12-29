// node test/js/tween650.cjs
// 用可控帧时钟验证连续与阶梯读数，独立于设备轮询和浏览器帧率。
'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const { load } = require('./extract_fns.js');

for (const mode of ['liquid', 'cyber']) {
  let now = 0, serial = 0, enabled = true;
  const pending = new Map(), el = {textContent:'0', isConnected:true};
  const fx = load(path.resolve(__dirname, '../../webroot/js/fx.js'), ['setReading','tween'], {
    _scrollBusyUntil:0, S:{}, PERF:{low:false},
    themePhys:() => ({mode, numDur:200, numSteps:mode === 'cyber' ? 5 : 0}),
    fxOn:key => key === 'num' && enabled,
    performance:{now:() => now},
    requestAnimationFrame(fn) { pending.set(++serial, fn); return serial; },
    cancelAnimationFrame(id) { assert(pending.delete(id)); }
  });
  function frame(dt) {
    assert.equal(pending.size, 1);
    const step = pending.get(el._twRaf);
    pending.clear();
    step(now += dt);
  }
  function stopped(value) {
    assert.equal(el.textContent, value);
    assert.equal(el._twRaf, 0);
    assert.equal(pending.size, 0);
  }
  fx.tween(el, 20, 2);
  frame(50);
  const id = el._twRaf;
  assert(+el.textContent > 0 && +el.textContent < 20);
  fx.tween(el, 20.0001, 2);
  assert.equal(el._twRaf, id, '相同显示目标应延续原帧');
  frame(150);
  stopped('20.00');

  fx.tween(el, 50, 1);
  const before = el._twRaf;
  fx.tween(el, 50, 2);
  assert.notEqual(el._twRaf, before, '精度变化必须撤下旧帧');
  frame(200);
  stopped('50.00');
  fx.tween(el, 5, 2);
  fx.tween(el, 10, 2);
  frame(200);
  stopped('10.00');

  for (const key of ['num', 'low', 'scroll']) {
    for (const repeat of [false, true]) {
      fx.tween(el, 90, 2);
      frame(50);
      enabled = key !== 'num';
      fx.PERF.low = key === 'low';
      fx.S.scrollBusyUntil = key === 'scroll' ? now + 100 : 0;
      if (repeat) fx.tween(el, 90, 2);
      else frame(16);
      stopped('90.00');
      fx.tween(el, 10, 2);
      stopped('10.00');
      enabled = true;
      fx.PERF.low = false;
      fx.S.scrollBusyUntil = 0;
    }
  }
  fx.tween(el, 30, 0);
  const old = el.textContent;
  el.isConnected = false;
  frame(80);
  stopped(old);
  console.log('PASS',mode,'读数去重、精度切换、降级、滚动与移除节点');
}
