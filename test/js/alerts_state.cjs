// node test/js/alerts_state.cjs
'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const { load } = require('./extract_fns');

const pending = [];
const bell = { hidden: false, textContent: '' };
const sheet = { dataset: { kind: '' } };
const S = { alerts: { unread: 0, list: [] }, dpiSession: 1 };
const api = {
  writeGen: 0, writeInFlight: 0,
  getSafe: () => new Promise(resolve => pending.push(resolve))
};
let renders = 0;
const ctx = load(path.resolve(__dirname, '../../webroot/js/core.js'), ['statusReader', 'loadAlerts'], {
  S, api, statusReadSeq: 0, $: selector => selector === '#bell-n' ? bell : sheet,
  renderAlertsSheet: () => { renders++; }, hncControlBlocked: () => false
});

(async () => {
  sheet.dataset.kind = 'alerts';
  const beforeClear = ctx.loadAlerts();
  api.writeGen++;
  S.alerts = { unread: 0, list: [] };
  const afterClear = ctx.loadAlerts();
  pending[1]({ ok: true, unread: 0, alerts: [] });
  await afterClear;
  pending[0]({ ok: true, unread: 3, alerts: [{ id: '已删除' }] });
  await beforeClear;
  assert.equal(S.alerts.unread, 0, '清空前的晚到快照不能恢复旧告警');
  assert.equal(bell.hidden, true);
  assert.equal(renders, 1);

  const older = ctx.loadAlerts();
  const newer = ctx.loadAlerts();
  pending[3]({ ok: true, unread: 1, alerts: [{ id: '新告警' }] });
  await newer;
  pending[2]({ ok: true, unread: 5, alerts: [{ id: '旧告警' }] });
  await older;
  assert.equal(S.alerts.list[0].id, '新告警', '较早读取不能覆盖较新快照');
  assert.equal(bell.textContent, 1);

  const malformed = ctx.loadAlerts();
  pending[4]({ ok: true, unread: 0, alerts: null });
  await malformed;
  assert.equal(S.alerts.list[0].id, '新告警', '损坏回包不能被当作没有告警');
  assert.equal(renders, 2);
  console.log('PASS 告警晚到读取、请求次序和损坏回包');
})().catch(e => { console.error(e); process.exitCode = 1; });
