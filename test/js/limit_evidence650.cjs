// node test/js/limit_evidence650.cjs
// 固定时钟，逐项撤掉设备核验所需的证据。浏览器与 Go 联测见 device_verify650_contract.cjs。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
const now = 1780000000;
const ctx = vm.createContext({window:{}, matchMedia:()=>({}), Date:class extends Date {static now(){return now * 1000;}}});
for (const file of ['core','devices']) {
  vm.runInContext(fs.readFileSync(path.resolve(__dirname,'../../webroot/js',file + '.js'),'utf8'),ctx);
}
const d = {mac:'aa:bb:cc:dd:ee:01',ip:'192.0.2.5',iface:'wlan2',online:true,mark:1,
  limitOn:true,down:8,up:4,targetUp:0};
const row = {mac:d.mac.toUpperCase(),ip:d.ip,online:true,mark_id:1,class_id:'1:100',down_limit_mbps:8,up_limit_mbps:4,
  verdict:'hit',down_kernel_ceil_kbps:8000,up_kernel_ceil_kbps:4000,
  down_sent_bytes:192000,down_delta_bytes:65536,down_observed_kbps_ready:true,down_observed_kbps:262.14,
  up_sent_bytes:14720,up_delta_bytes:0,up_observed_kbps_ready:true,up_observed_kbps:0};
Object.assign(ctx.S,{hotspot:{active:true,iface:d.iface},connected:true,booted:true,devLoaded:true,devices:[d]});
function render(item={}, report={}, dev={}) {
  return ctx.limitEvidenceHtml({...d,...dev}, {ok:true,checked_at:now,iface:d.iface,hotspot_active:true,
    summary:{overall_status:'ok'},devices:[{...row,...item}], ...report});
}
const plain = html => html.replace(/<[^>]*>/g,' ').replace(/\s+/g,' ');
const text = (...args) => plain(render(...args));
const hit = /命中|\+64 KB|已生效/;
const valid = text();
assert.match(text({coverage_pending:true}),/覆盖率待定/);
assert.match(text({coverage_pending:true}),/命中.*\+64 KB/);
assert.match(text({verdict:'bypass',coverage_direction:'上行'}),/上行队列计数偏低/);
assert.match(valid,/下行.*配置 1 MB\/s.*队列.*1 MB\/s.*命中.*\+64 KB/);
assert.match(valid,/上行.*配置 0\.5 MB\/s.*队列.*0\.5 MB\/s.*增量 0 B/);
assert.doesNotMatch(valid.split('上行')[1],hit);
assert.match(valid,/wlan2.*\d\d:\d\d:\d\d/);
assert.doesNotMatch(valid,/已生效/);
assert.match(text({down_scale_percent:85,down_calibrated_kbps:6800,down_kernel_ceil_kbps:6800}),
  /校准.*85%.*0\.85 MB\/s.*命中/);
assert.match(text({down_kernel_ceil_kbps:8160}),hit);
assert.match(text({verdict:'idle',reason_code:'baseline'}),/再次核验/);
assert.match(text({up_limit_mbps:0}, {}, {up:0,targetUp:4,limitMode:'down_only'}),/上行.*待同步/);
assert.match(text({up_limit_mbps:0}, {}, {up:0}),/上行.*未设限/);
assert.match(text({verdict:'missing_rule',reason_code:'htb_down_rate_mismatch',down_kernel_ceil_kbps:4000}),
  /下行.*队列上限.*0\.5 MB\/s.*不符/);
assert.match(text({verdict:'unavailable',reason_code:'police_counter_unavailable'}),/上行.*规则已核对.*增量不可读/);
for (const checked_at of [undefined, null, 0, now - 16, now - 0.5, now + 1, String(now)]) {
  assert.doesNotMatch(text({}, {checked_at}),hit,'时间无效 ' + checked_at);
}
for (const report of [
  {ok:false}, {stale:true}, {sampled_ok:false}, {hotspot_active:false}, {iface:''}, {iface:'wlan3'}, {devices:null}, {summary:null},
  {reason_code:'diagnostic_incomplete'}, {summary:{overall_status:'unavailable',reason_code:'interface_changed'}},
  {devices:[]}, {devices:[row,row]}, {devices:[row,{...row,mac:'aa:bb:cc:dd:ee:02',ip:'192.0.2.6'}]}
]) assert.doesNotMatch(text({},report),hit,JSON.stringify(report));
for (const item of [
  {mac:'aa:bb:cc:dd:ee:aa'}, {stale:true}, {online:false}, {ip:''}, {ip:'192.0.2.10'}, {mark_id:2}, {class_id:'1:1'}, {iface:'ap1'},
  {down_limit_mbps:1}, {up_limit_mbps:0}, {down_limit_mbps:undefined}, {evidence:'rule_ready'}, {blacklisted:true},
  {limit_pending_sync:true}, {reason_code:'pending_sync'}, {verdict:'idle',reason_code:'baseline'},
  {verdict:'unavailable'}, {verdict:'missing_rule'}, {verdict:'missing_class'}, {verdict:'bypass'}, {verdict:undefined},
  {down_kernel_ceil_kbps:undefined}, {down_kernel_ceil_kbps:8161}, {down_calibrated_kbps:8000,down_scale_percent:85},
  {down_observed_kbps_ready:false}, {down_observed_kbps_ready:'true'}, {down_observed_kbps:-1}, {down_observed_kbps:null},
  {down_delta_bytes:65536.5}, {down_delta_bytes:'65536'}, {down_delta_bytes:0,down_observed_kbps:0}, {down_sent_bytes:65535}
]) assert.doesNotMatch(text(item),hit,JSON.stringify(item));
for (const dev of [
  {iface:''},{iface:'wlan3'}, {ip:''}, {sim:true}, {blocked:true}, {online:false}, {limitPending:true},
  {mark:2}, {mark:0}, {limitOn:false}, {limitMode:'failed'}, {eff:{observation_available:false}}, {eff:{pending_sync:true}}
]) assert.doesNotMatch(text({}, {}, dev),hit,JSON.stringify(dev));
for (const flag of ['devicesStale','rulesStale']) {
  ctx.S[flag] = true;
  assert.doesNotMatch(text(),hit,flag);
  ctx.S[flag] = false;
}
ctx.S.hotspot.active = false;
assert.doesNotMatch(text(),hit);
ctx.S.hotspot = {active:true,iface:'wlan3'};
assert.doesNotMatch(text(),hit);
console.log('PASS 设备限速核验的方向、目标、校准、增量、身份与时效');
