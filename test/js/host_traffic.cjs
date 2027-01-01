// node test/js/host_traffic.cjs
// 用合成流量响应走真实读取、列表与总览，禁止将缺测、预热和有效零值混为一谈。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { extract } = require('./extract_fns.js');
const read = name => fs.readFileSync(path.join(__dirname, '../../webroot/js', name + '.js'), 'utf8');
const noop = () => '';
let clock = 20000;
const ui = vm.createContext({
  Date: { now: () => clock }, window: {}, S: { page: 'fixture' }, LS: { get: (_, d) => d }, api: { writeGen: 0 },
  gi: noop, ico: noop, toggle: noop, seg: noop, errText: e => e.message
});
const core = read('core');
vm.runInContext(['num', 'clamp', 'bps', 'bytes'].map(n => extract(core, n)).join('\n'), ui);
vm.runInContext(read('vector_v6'), ui);
const text = html => html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();

async function check(source, warm, state, conns, rate, label, count, display) {
  const app = { uid: 10123, app_name: '样本', package: 'sample.mobile', active_conns: conns,
    rx_bps: rate, tx_bps: 0, total_bps: rate, current_state: state, total_bytes: 8192 };
  ui.api.get = async () => ({
    ok: true, available: true, rate_source: source, rate_warming_up: warm, apps: [app],
    summary: { total_rx_bps: rate, total_tx_bps: 0, total_bytes: 8192 }
  });
  assert.ok(await ui.v6LoadHostTraffic(false));
  const row = text(ui.v6RenderHostLiveListHtml());
  const overview = text(ui.v6RenderHostSubviewHtml().split('后台活跃联网')[0]);
  const full = text(ui.v6RenderHostSubviewHtml());
  assert.ok(row.includes(label), row);
  assert.ok(full.includes('后台活跃联网 ' + count + ' 款'), full);
  if (typeof display === 'string') {
    assert.ok(row.includes(display) && overview.includes(display), row + ' / ' + overview);
    assert.doesNotMatch(row + overview, /↓\s*\d/);
  } else {
    assert.ok(row.includes('↓ ' + rate + ' B/s') && overview.includes('↓' + rate + 'B/s'), row + ' / ' + overview);
  }
}

async function checkSharedIP() {
  const uid = 10125, owners = ['test.ab', 'test.sibling'];
  const results = [];
  for (const clear of [false, true]) {
    for (const stale of [false, true]) {
      const ip = '203.0.113.188', targets = [ip, '203.0.113.189'];
      const rule = { uid, mode: 'allow', pkg: stale ? owners[0] : owners[1], packages: owners, block_targets: targets };
      const writes = [], notes = [];
      const paint = () => ui.v6ApplyHostFirewallData({uid_rules: [rule], blocked_domains: []});
      ui.V6.host.fwLoadedAt = clock;
      paint();
      const html = ui.v6HostAppSheetIpTargetsInnerHtml(uid, owners[0], '样本', owners);
      const action = clear ? 'host-uid-ip-clear' : 'host-ip-unblock';
      const button = html.match(new RegExp('<button[^>]+data-v6-act="' + action + '"[^>]*>'))[0];
      const trigger = { getAttribute: k => (button.match(new RegExp(' ' + k + '="([^"]*)"')) || [])[1] || '' };
      ui.toast = msg => notes.push(msg);
      ui.busyWhile = (_, op) => op;
      ui.v6LoadLeakGuard = noop;
      ui.v6LoadHostFirewall = async () => { paint(); return {ok: true}; };
      ui.api.post = async (_, p) => {
        writes.push([p.pkg, p.packages.join()]);
        rule.block_targets = rule.block_targets.filter(t => t !== p.dst_host);
        return {ok: true};
      };
      ui.api.action = async (_, p) => {
        writes.push([p.pkg, JSON.parse(p.packages).join()]);
        rule.block_targets = JSON.parse(p.block_targets);
        return {ok: true};
      };
      if (stale) {
        rule.packages = [owners[0], 'test.extra'];
        paint();
      }
      const pkg = trigger.getAttribute('data-pkg');
      const ok = clear ? await ui.v6ClearHostUidIps(uid, pkg, '样本', trigger)
        : await ui.v6UnblockHostUidIp(uid, trigger.getAttribute('data-ip'), pkg, '样本', trigger);
      const expected = stale ? [] : [[owners[1], owners.join()]];
      console.log(action, stale ? '成员变更' : '同组不同主包', {ok, writes, notes});
      results.push([ok, writes, rule.block_targets.length, expected, stale, clear]);
    }
  }
  for (const [ok, writes, count, expected, stale, clear] of results) {
    assert.equal(ok, !stale);
    assert.deepEqual(writes, expected);
    assert.equal(count, stale ? 2 : (clear ? 0 : 1));
  }
}

(async () => {
  await check('unavailable', false, 'unknown', 1, 0, '状态未知', 0, '速率不可用');
  await check('ebpf_uid_map', true, 'foreground', 1, 0, '前台', 0, '等待速率采样');
  await check('ebpf_uid_map', false, 'foreground', 1, 0, '前台', 0);
  await check('ebpf_uid_map', false, 'background', 1, 0, '后台', 1);
  await check('ebpf_uid_map', false, 'background', 0, 0, '后台', 0);
  await check('unavailable', false, 'background', 0, 42, '后台', 0, '速率不可用');
  await check('ebpf_uid_map', true, 'background', 0, 42, '后台', 0, '等待速率采样');
  await check('ebpf_uid_map', false, 'background', 0, 42, '后台', 1);
  await check('ebpf_uid_map', false, 'unknown', 1, 42, '状态未知', 0);
  ui.api.get = async () => ({
    ok: true, available: true, rate_source: 'ebpf_uid_map', rate_valid_for_ms: 4000,
    history_source: 'netstats_boot_limited', history_limited: true,
    apps: [{ uid: 10123, current_state: 'background', active_conns: 1, rx_bps: 77, tx_bps: 0 }],
    summary: { total_rx_bps: 77, total_tx_bps: 0 }
  });
  await ui.v6LoadHostTraffic(false);
  assert.match(text(ui.v6RenderHostSubviewHtml()), /仅提供开机以来/);
  clock += 4000;
  const expired = text(ui.v6RenderHostSubviewHtml());
  assert.match(expired, /速率不可用/);
  assert.match(expired, /状态未知/);
  assert.doesNotMatch(expired, /77|后台活跃联网 1 款/);
  ui.api.get = async () => ({
    ok: true, available: true, rate_source: 'ebpf_uid_map', rate_warming_up: true,
    history_source: 'ebpf_boot_total_only', history_reason_code: 'netstats_too_large', apps: [], summary: {}
  });
  await ui.v6LoadHostTraffic(false);
  assert.match(text(ui.v6RenderHostSubviewHtml()), /32 MiB.*未能完整读取/);
  await checkSharedIP();
  console.log('PASS 本机守护实时来源、预热、真零速率、前后台、恢复与共享 UID 目标归属');
})().catch(err => { console.error(err); process.exitCode = 1; });
