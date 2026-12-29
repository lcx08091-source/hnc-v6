// node test/js/dpi_quic650.cjs
'use strict';
const assert = require('node:assert/strict');
const {test} = require('node:test');
const path = require('node:path');
const {load} = require('./extract_fns');
const {dpiQuicHtml} = load(path.resolve(__dirname, '../../webroot/js/stats.js'), ['dpiQuicHtml']);

function state(n) {
  return {quic_available:true, udp_443_visibility:'partial',
    stats:{packets:20000, tls_events:15000, quic_handshakes:n}};
}

test('只展示本次热点已识别的握手，真零与大数均不缩写', () => {
  for (const n of [0, 3, 12345]) {
    const text = dpiQuicHtml(state(n)).replace(/<[^>]+>/g, '');
    assert.ok(text.includes('QUIC 握手 ' + n + ' 次'), text);
    assert.match(text, /本次热点会话.*TLS 事件中/);
    assert.match(text, /UDP 443.*部分.*无法据此推算总连接数或总流量/);
  }
});

test('未采集、旧接口、异常值或相互矛盾的计数不能显示为零或沿用旧值', () => {
  const s = state(3);
  const invalid = [null, {}, {stats:s.stats}, {...s, quic_available:false}, {...s, quic_available:1},
    {...s, udp_443_visibility:undefined}, {...s, udp_443_visibility:'full'},
    {...s, stats:{...s.stats, tls_events:2}}, {...s, stats:{...s.stats, packets:2}},
    ...[undefined, null, '0', false, -1, 1.5, NaN, Infinity, 2**53].map(state)];
  for (const item of invalid) {
    const html = dpiQuicHtml(item);
    assert.match(html, /QUIC 握手计数暂不可用/);
    assert.doesNotMatch(html, /class="num"|\d+ 次/);
  }
});
