// node test/js/device_rate_input650.cjs [core.js]
// 在完整画像与原位更新之间切换，缺测、离线和已确认静止各自保留含义。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const ctx = vm.createContext({window:{}, matchMedia:() => ({})});
vm.runInContext(fs.readFileSync(process.argv[2] || path.resolve(__dirname, '../../webroot/js/core.js'), 'utf8'), ctx);
ctx.S.hotspot.active = true;
ctx.S.devLoaded = true;
const row = {mac:'02:12:34:56:78:9a', online:true, ip:'192.0.2.1'};
const samples = [
  [0, 0], ['0', 0], [35.5, 35.5], [' 42.75 ', 42.75], ['1.2e3', 1200],
  [undefined, null], [null, null], [-1, null], ['-0.5', null], [false, null], [true, null],
  [NaN, null], [Infinity, null], ['', null], ['  ', null], ['99x', null], ['0x20', null], [[7], null], [{}, null]
];
function check(d, rx, tx) {
  assert.equal(d.rx, rx);
  assert.equal(d.tx, tx);
}
for (const [v, expected] of samples) {
  const full = ctx.mapDevice({...row, rx_bps:v, tx_bps:7});
  check(full, expected, 7);
  ctx.S.devices = [full];
  assert.equal(ctx.patchVectorDevicesInPlace([{...row, rx_bps:'0', tx_bps:v}]), true);
  assert.equal(ctx.S.devices[0], full);
  check(full, 0, expected);
  const offline = {...row, online:false, rx_bps:77, tx_bps:v};
  assert.equal(ctx.patchVectorDevicesInPlace([offline]), true);
  check(full, 0, 0);
  check(ctx.mapDevice(offline), 0, 0);
  assert.equal(ctx.patchVectorDevicesInPlace([row]), true);
  check(full, null, null);
}
console.log('PASS 完整设备与简版速率的缺测、真实零值、旧版数字、离线与重连');
