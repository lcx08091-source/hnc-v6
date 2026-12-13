'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { checkGlobals } = require('./check-globals.cjs');

function check(panel) {
  checkGlobals(new Map([
    ['settings.js', 'function alertText(k) {\n  return SC_ST[k];\n}'],
    ['panel.js', panel]
  ]));
}
test('拒绝越过闭包读取设置面板局部状态', () => {
  assert.throws(() => check('(function () { var SC_ST = {}; })();'), /settings\.js:2 SC_ST/);
  assert.throws(() => check('/* window.SC_ST = {} */ function f(window) { window.SC_ST = {}; }'), /SC_ST/);
});
test('接受经典脚本顶层及显式导出的名字', () => {
  check('var SC_ST = {};');
  check('(function () { var SC_ST = {}; window.SC_ST = SC_ST; })();');
  assert.throws(() => checkGlobals(new Map()), /没有/);
});
