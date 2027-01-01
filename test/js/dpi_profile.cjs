// node test/js/dpi_profile.cjs [预览 HTML]。只使用内嵌模拟接口和受控的 DPI 快照。
'use strict';
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const {chromium} = require('playwright');
const pausePreview = require('./preview_idle.cjs');

async function verify(page, html) {
  const url = 'http://dpi-profile.invalid/', errors = [];
  page.setDefaultTimeout(9000);
  page.on('pageerror', e => errors.push(e.stack || e.message));
  await page.route('**/*', r => r.request().url() === url
    ? r.fulfill({path:html,contentType:'text/html; charset=utf-8'}) : r.abort());
  await page.goto(url);
  await pausePreview(page);
  await page.evaluate(() => {
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('需要隔离预览');
    const now = Math.floor(Date.now() / 1000);
    const old = '02:5a:00:00:00:05', next = '02:5a:00:00:00:06';
    // 旧热点的地址被不同 MAC 复用。保留旧画像的累计应用，并验证其高置信筛选。
    const snapshot = {
      available:true, capture_status:'active', capture_available:true,
      state:{interface:'ap-br0', generated_at:now, capture_checked_at:now, stats_sampled_at:now,
        last_capture_event_at:now, stats:{packets:5,dns_events:5}, client_count:2, clients:{
          [old]:{client_mac:old,client_ip:'',last_seen:now-7,last_hostname:'foxtt.hnc.test',dns_events:23,
            top_apps:[{id:'old_app',name:'曾经识别',confidence:'high'}]},
          [next]:{client_mac:next,client_ip:'192.168.43.5',client_ips:['192.168.43.5'],
            last_seen:now-1,last_hostname:'golfx.hnc.test',dns_events:5}
        }}
    };
    const get = api.get;
    api.get = function (path, ...args) {
      return path === '/api/dpi_state' ? Promise.resolve(snapshot) : get.call(this, path, ...args);
    };
    goDpiStudio();
  });
  const clients = page.locator('#dpi-clients');
  const tapFilter = key => page.locator('[data-seg="dflt"] [data-v="'+key+'"]').tap();
  await clients.getByText('golfx.hnc.test', {exact:true}).waitFor();
  // 切页会重新启动聚合轮询。等它结束再插入带旧 IP 的设备缓存，防止错误地从此处补绑定。
  await pausePreview(page);
  await page.evaluate(() => {
    S.devices.unshift({...S.devices[0],mac:'02:5a:00:00:00:05',name:'foxtt.hnc.test',ip:'192.168.43.5',online:true,sim:false});
  });
  await tapFilter('active');
  assert.doesNotMatch(await clients.innerText(), /foxtt|曾经识别/, '上一代无地址画像不可充当活跃客户端');
  assert.match(await clients.innerText(), /192\.168\.43\.5/);
  assert.match(await page.locator('#dpi-hero').innerText(), /累计画像 2/);
  await tapFilter('all');
  const oldCard = clients.locator('.dpi-client-card').filter({hasText:'foxtt.hnc.test'});
  assert.match(await oldCard.innerText(), /历史画像/);
  assert.match(await oldCard.innerText(), /累计应用/);
  assert.doesNotMatch(await oldCard.innerText(), /192\.168\.43\.5/);
  await tapFilter('high');
  assert.match(await clients.innerText(), /曾经识别/);
  assert.doesNotMatch(await clients.innerText(), /golfx/);
  console.log('PASS 换热点、IP 复用、累计画像和高置信筛选');

  await tapFilter('active');
  await page.evaluate(() => {
    // 远程浏览器壁钟领先手机整整一天。这里仅改变设备的时钟字段。
    const now = Math.floor(Date.now()/1000)-86400;
    const when = {generated_at:now,capture_checked_at:now,stats_sampled_at:now,last_capture_event_at:now};
    const clients = {
      v6:{last_hostname:'v6.example',client_ips:['无效','2001:db8:1234:5678:1234:abcd:aaaa:bbbb'],last_seen:now-15},
      v4:{last_hostname:'v4.example',client_ip:'192.168.4.5',last_seen:now-3},
      stale:{last_hostname:'stale.example',client_ip:'192.168.4.7',last_seen:now-120},
      bad:{last_hostname:'bad.example',client_ip:'::1',last_seen:now-10},
      future:{last_hostname:'future.example',client_ip:'192.168.4.8',last_seen:now+100}
    };
    ingestDpiState({...S.dpi,state:{...S.dpi.state,...when,clients,client_count:5}});
    paintDpi();
  });
  const text = await clients.innerText();
  assert.match(text, /v6\.example/);
  assert.match(text, /v4\.example/);
  assert.doesNotMatch(text, /stale\.example|bad\.example|future\.example|无效|天前/);
  assert.equal(await clients.evaluate(el => el.scrollWidth <= el.clientWidth + 1), true);
  await tapFilter('all');
  assert.match(await clients.locator('.dpi-client-card').filter({hasText:'future.example'}).innerText(), /时间未知/);
  const check = await page.evaluate(() => {
    const at = 10000;
    const recent = (ip, age, now=at) => dpiClientRecent({client_ip:ip,last_seen:at-age},now);
    const invalid = [null,{},['192.168.1.9'],'','host','1.2.3','01.2.3.4','256.0.0.1','0.0.0.0','127.0.0.1','224.0.0.1',
      '255.255.255.255','::','::1','ff02::1','2001:::a','fe80::1%wlan0','::ffff:127.0.0.1','::1]/path'];
    return {
      acceptedInvalid:invalid.filter(ip => recent(ip, 1)),
      rejectedValid:['192.168.1.10','fe80::1','2001:db8::7','::ffff:192.168.4.7'].filter(ip => !recent(ip,119.99)),
      tolerable:recent('::2',-5), future:recent('::2',-5.01), expired:recent('::2',120), unknown:recent('::2',1,0)
    };
  });
  assert.deepEqual(check, {acceptedInvalid:[],rejectedValid:[],tolerable:true,future:false,expired:false,unknown:false});
  assert.deepEqual(errors, []);
  console.log('PASS 服务器时间、过期与未来边界、双栈地址和窄屏显示');
  // 受控回执。候选获批不等于识别服务已采用，保存部分特征仍可能 ok=true。
  const detail = '已保存: 域名 media.hnc-sample.example; 局域网地址不保存 IP 规则';
  await page.evaluate(detail => {
    window.receiptCalls = [];
    api.action = async (op, params) => {
      receiptCalls.push(op);
      if (op === 'candidate_promote') return {ok:true,detail:'approved ' + params.apex};
      if (op === 'dpi_correct') { window.lastCorrection = params; return {ok:true,detail}; }
      throw Error('意外写入 ' + op);
    };
    candAct('promote', 'hnc-sample.example');
  }, detail);
  await page.waitForFunction(()=>document.querySelector('#toast-t').textContent.includes('hnc-sample.example'));
  assert.match(await page.locator('#toast-t').textContent(), /已批准.*等待/);
  await page.evaluate(() => {
    dpiFixSheet({live:[],apps:[],mac:'00:11:22:33:44:55'},
      {dst:'192.168.10.5',dport:443,name:'media.hnc-sample.example'}, () => { window.fixReturned = true; });
  });
  await page.locator('#fix-name').fill('sample');
  await page.locator('#fix-ok').tap();
  await page.locator('#fix-detail').waitFor();
  assert.equal(await page.locator('#fix-detail').textContent(), detail);
  await page.locator('#fix-done').tap();
  assert.equal(await page.evaluate(()=>window.fixReturned), true);
  assert.deepEqual(await page.evaluate(()=>window.receiptCalls), ['candidate_promote','dpi_correct']);
  assert.equal(await page.evaluate(()=>!lastCorrection.app_id && lastCorrection.app_name === 'sample' && lastCorrection.kinds === 'domain,ip'), true);
  await page.evaluate(() => {
    dpiFixSheet({live:[{id:'douyin',name:'抖音'}],apps:[],mac:'00:11:22:33:44:55'},
      {src:'192.168.43.11',sport:40100,dst:'203.0.113.117',dport:8443,proto:'tcp',
       name:'asset.alicdn.com',hotspot_session_ns:'1797200000000000001'}, () => {});
  });
  const scope = page.locator('#fix-device');
  assert.equal(await scope.isChecked(),false);
  assert.match(await page.locator('#fix-scope').innerText(), /共享.*203\.0\.113\.117:8443.*7 天.*所有设备/);
  await scope.check();
  await page.locator('#fix-pick [data-fix="douyin"]').tap();
  await page.locator('#fix-ok').tap();
  await page.locator('#fix-detail').waitFor();
  assert.deepEqual(await page.evaluate(()=>window.lastCorrection),{
    app_id:'douyin', app_name:'抖音', mac:'00:11:22:33:44:55', src_ip:'192.168.43.11', src_port:'40100',
    dst_ip:'203.0.113.117', dst_port:'8443', proto:'tcp', hotspot_session_ns:'1797200000000000001',
    scope:'device', kinds:'ip'
  });
  await page.evaluate(() => {
    dpiFixSheet({live:[],apps:[],mac:'00:11:22:33:44:55'},
      {src:'2001:db8::2',sport:40101,dst:'2001:db8::7',dport:443,proto:'udp',
       name:'stream.example',ja4:'q13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb',hotspot_session_ns:'1797200000000000002'}, () => {});
  });
  assert.match(await page.locator('#fix-scope').innerText(), /\[2001:db8::7\]:443.*7 天.*所有设备/);
  await page.locator('#fix-name').fill('阅读笔记');
  await page.locator('#fix-ok').tap();
  await page.locator('#fix-detail').waitFor();
  assert.deepEqual(await page.evaluate(()=>window.lastCorrection), {
    app_name:'阅读笔记', mac:'00:11:22:33:44:55', src_ip:'2001:db8::2', src_port:'40101', dst_ip:'2001:db8::7',
    dst_port:'443', proto:'udp', hotspot_session_ns:'1797200000000000002', name:'stream.example',ja4:'q13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb'
  });
  console.log('PASS 手填名称交给后端分配标识，共享域的地址范围和设备选项可见，保留会话和五元组');
  const fp = await page.evaluate(() => {
    const box = document.createElement('div');
    box.innerHTML = fpFold();
    document.body.prepend(box);
    S.fpl = {user_rules:null, user_rules_error:'纠正原件无法读取', learned:[]};
    paintFP();
    const error = box.querySelector('#fp-body').textContent;
    S.fpl = {user_rules:[{value:'2001:db8::7',kind:'ip',scope:'device',mac:'00:11:22:33:44:55',
      id:'t1',port:443,app_name:'阅读笔记'}],learned:[]};
    paintFP();
    const active = box.querySelector('#fp-body').textContent;
    box.remove();
    return {error,active};
  });
  assert.match(fp.error, /纠正原件无法读取/);
  assert.doesNotMatch(fp.error, /你纠正过的（0）/);
  assert.match(fp.active, /\[2001:db8::7\]:443.*阅读笔记.*仅 00:11:22:33:44:55.*撤销/);
  console.log('PASS 设置页显示读取异常和单设备作用范围');
  assert.deepEqual(errors, []);
  console.log('PASS 规则批准等待确认，纠正结果保留已保存与跳过项目，返回连接不重复写入');
}

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'hnc-dpi-profile-'));
  let browser;
  try {
    const html = process.argv[2] || path.join(dir,'preview.html');
    if (!process.argv[2]) execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),html]);
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    await verify(await browser.newPage({viewport:{width:360,height:800}, isMobile:true, hasTouch:true,
      locale:'zh-CN',reducedMotion:'reduce'}),html);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e => { console.error(e); process.exitCode=1; });
