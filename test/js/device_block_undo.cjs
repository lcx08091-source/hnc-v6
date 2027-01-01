// 离线预览。交错控制器重算、页面读回和用户的撤销与编辑操作。
'use strict';
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { chromium } = require('playwright');
const path = require('node:path'), fs = require('node:fs'), os = require('node:os');
const pause = require('./preview_idle.cjs');

async function check(page, html) {
  const base = 'http://localhost/', errors = [];
  page.on('pageerror', error => errors.push(String(error)));
  await page.route('**/*', route => route.request().url() === base ?
    route.fulfill({ path:html, contentType:'text/html; charset=utf-8' }) : route.abort());
  await page.goto(base);
  await pause(page);
  assert.equal(await page.evaluate(()=>wide()),page.viewportSize().width===1152);
  const mac = '02:13:44:88:10:01';
  await page.evaluate(async mac => {
    await api._q;
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('需要离线预览');
    S.page = 'devices';
    S.connected = true;
    window.originalReq = req;
    window.nextUndo = null;
    window.undoToast = (msg, fn) => { window.nextUndo = fn; window.undoMessage = msg; };
    window.toast = () => {};
    window.device = { mac, ip:'192.168.43.61', online:true };
    window.roster = row => ({ devices_available:true, rules_available:true, hotspot_active:true,
      hotspot_iface:'ap13', devices:[{...device,...row}] });
  }, mac);

  for (const [origin, manual, order] of [
    ['schedule',false,'later'], ['quota',false,'later'], ['schedule',false,'refreshed'],
    ['quota',false,'before-read'], ['manual',true,'later'], ['schedule',true,'refreshed'],
    ['quota',true,'before-read'], ['manual',true,'unreadable'], ['manual',true,'changed'], ['manual',true,'legacy']
  ]) {
    const out = await page.evaluate(async ({origin,manual,order}) => {
      const sent = [];
      const row = (blocked, base) => ({ status:blocked?'blocked':'allowed', effective:{
        observation_available:true, manual_blocked:base, blocked,
        reason:base?'block':origin, schedule_blocked:origin==='schedule', quota_blocked:origin==='quota'
      }});
      const snap = row(order==='before-read',false);
      if (order==='unreadable') delete snap.effective.manual_blocked;
      const reply = { ok:true,status:'verified',steps:{rules:'verified',v4_block:'verified',v6_block:'verified'} };
      window.req = async function(method,url,body) {
        if (method==='GET' && url==='/api/devices') return roster(sent.length===1?snap:row(true,true));
        if (method==='POST' && url==='/api/action') {
          sent.push(body);
          if (sent.length===1 && manual && order!=='legacy') return {...reply,undo_token:'device-undo'};
          return reply;
        }
        return originalReq(...arguments);
      };
      window.nextUndo = null;
      applyDevices(roster(row(true,manual)));
      const d=S.devices[0], text=badges(d);
      await changeDeviceBlock(d,false,null);
      if (order==='refreshed') applyDevices(roster(row(true,false)));
      if (order==='changed') applyDevices(roster(row(true,true)));
      const offered = typeof nextUndo==='function', note = window.undoMessage;
      if (nextUndo) await nextUndo();
      return {sent,text,offered,note};
    }, {origin,manual,order});
    const expected = [{action:'bl_del',params:{mac}}];
    assert.equal(out.offered,manual && !['unreadable','legacy'].includes(order));
    if (out.offered && order!=='changed') expected.push({action:'bl_add',params:{mac,undo_token:'device-undo'}});
    assert.deepEqual(out.sent,expected,[origin,manual,order].join('/'));
    if (!manual) assert.doesNotMatch(out.text,/黑名单/);
    if (origin!=='manual') {
      const source = origin==='quota'?/配额断网/:/时段断网/;
      assert.match(out.text,source);
      if (out.offered) assert.match(out.note,source,'移出手动名单时需告知仍有自动策略');
    }
  }
  console.log('PASS 设备封锁按手动值和回执撤销，临时策略重算不会转为手动封锁');

  for (const [owner,legacy,overlap] of [
    ['update_leash',false],['leakguard',false],['',false],['update_leash',true],
    ['',false,'category'],['leakguard',false,'app_time']
  ]) {
    const sent = await page.evaluate(async ({owner,legacy,overlap}) => {
      const sent=[];
      applyDevices(roster({status:'allowed'}));
      const block = {kind:'domain', value:'updates.cdn-apple.com', owner, label:'UpdateLeash 暂停更新'};
      if (owner==='leakguard') block.owner_id='guard-01';
      const derived = overlap ? [{kind:block.kind,value:block.value,source:overlap,ref:'updates'}] : [];
      window.nextUndo = null;
      window.req = async function(method,url,body) {
        if (method==='GET' && url.startsWith('/api/connections?')) return {mac:device.mac,ip:device.ip,
          readable:true, sampled_at:Math.floor(Date.now()/1000), blocks_available:true, conns:[],
          blocks:sent.length===1?derived:[block,...derived]};
        if (method==='POST' && url==='/api/action') {
          sent.push(body);
          return {ok:true,status:'verified',steps:{config:'verified',firewall:'verified'},undo_token:legacy?undefined:'connection-undo'};
        }
        return originalReq(...arguments);
      };
      await loadConns(device.mac);
      const slot=document.createElement('div');
      slot.id='cn-body';
      document.body.append(slot);
      S.connMac=device.mac;
      paintConnSheet();
      const change=changeConnectionRule;
      let submitted;
      window.changeConnectionRule=function(...args){return submitted=change(...args);};
      try {slot.querySelector('[data-cbdel]').click();} finally {window.changeConnectionRule=change;}
      await submitted;
      if (overlap) {
        if (!nextUndo || !undoMessage.includes('仍有应用策略')) throw Error('未提示同目标应用策略仍在');
        if (!slot.querySelector('.badge') || slot.querySelector('[data-cbdel]')) throw Error('只应剩下应用策略');
        if (await change(device.mac,block.kind,block.value,'',true,null)) throw Error('普通新增不应覆盖应用策略');
      }
      const undo=nextUndo;
      if (undo) await undo();
      if (overlap) {
        if (!slot.querySelector('.badge') || slot.querySelectorAll('[data-cbdel]').length!==1) throw Error('撤销后应只允许删除恢复的规则');
        if (await undo()) throw Error('已有独立规则时不可重复恢复');
      }
      S.connMac=null;
      slot.remove();
      return sent;
    },{owner,legacy,overlap});
    const p = {mac,kind:'domain',value:'updates.cdn-apple.com'};
    const remove = {...p,expected_owner:owner};
    if (owner==='leakguard') remove.expected_owner_id='guard-01';
    const expected = [{action:'conn_block_del',params:remove}];
    if (!legacy) expected.push({action:'conn_block_add',params:{...p,undo_token:'connection-undo'}});
    assert.deepEqual(sent,expected,overlap || owner);
  }
  console.log('PASS 从实际连接页解除再撤销只回传目标和服务端凭据');
  for (const drafted of [false,true]) {
    const sent = await page.evaluate(async drafted => {
      const {mac}=device, sent=[];
      const snapshot = revision => roster({status:'allowed',quota_revision:revision,
        quota:{daily_gb:1,monthly_gb:10,action:'block'},effective:{observation_available:true}});
      S.open={[mac]:true,['q-'+mac]:true}; S.sel=mac; S.devTab={[mac]:'quota'};
      S.filter='all'; S.q=''; S.batch=false;
      applyDevices(snapshot('q1'));
      renderDevices(false);
      const edit = (value='12') => {
        const input=document.querySelector('[data-f="q-month"]');
        input.value=value;
        input.dispatchEvent(new Event('input',{bubbles:true}));
      };
      if (drafted) {
        edit();
        const down=document.querySelector('[data-f="down"]');
        down.value='0.75';
        down.dispatchEvent(new Event('input',{bubbles:true}));
        document.querySelector('[data-seg="q-act"] [data-v="throttle"]').click();
      }
      window.req=async function(method,url,body) {
        if (method==='POST' && url==='/api/action') {
          sent.push(body);
          if (body.params.revision!=='q2') throw HttpError('已更新',409,{error:'conflict',detail:'配置已更新，请刷新后重新编辑'});
          return {ok:true,status:'verified'};
        }
        if (method==='GET' && url==='/api/devices') return snapshot('q2');
        if (method==='GET' && url.startsWith('/api/live?')) return {...snapshot('q2'),app_controls_available:true};
        if (method==='GET' && url==='/api/app_limits') return {items:[]};
        return originalReq(...arguments);
      };
      S.vectorSyncState='supported'; S.vectorRetryAt=0;
      window.loadVectorSync=async () => {
        applyDevices(snapshot('q2'));
        return {got:{devices:true,fullDevices:true},live:S.live};
      };
      const idle=async busy => {
        for (let i=0; i<250 && busy(); i++) await new Promise(resolve=>setTimeout(resolve,10));
        if (busy()) throw Error('设备操作未结束');
      };
      pollOnce();
      await idle(()=>pollBusy);
      clearTimeout(pollT);
      if (devBy(mac).quotaRevision!=='q2') throw Error('未收到新一轮完整配额');
      if (!drafted) {
        if (document.querySelector('[data-act="quota-reload"]')) throw Error('新编辑不应显示旧草稿冲突');
        edit();
      }
      const save=async () => {
        document.querySelector('[data-act="quota-save"]').click();
        await idle(()=>S.busy[mac]);
      };
      await save();
      if (drafted) {
        if (!await globalRefresh()) throw Error('刷新设备失败');
        if (document.querySelector('[data-f="q-month"]').value!=='12' ||
          !document.querySelector('[data-seg="q-act"] [data-v="throttle"].on')) throw Error('配置冲突时不应自动放弃草稿');
        const reload=document.querySelector('[data-act="quota-reload"]');
        if (!reload || !reload.getClientRects().length) throw Error('配额冲突后未提供可见的局部重载');
        const bounds=reload.getBoundingClientRect();
        if (bounds.left<0 || bounds.right>innerWidth) throw Error('放弃配额草稿按钮超出可视宽度');
        S.devicesStale=true;
        reload.click();
        S.devicesStale=false;
        if (document.querySelector('[data-f="q-month"]').value!=='12') throw Error('读回失效时不能丢弃草稿');
        reload.click();
        if (document.querySelector('[data-f="down"]').value!=='0.75') throw Error('重载配额不能清空限速草稿');
        if (document.querySelector('[data-f="q-month"]').value!=='10' ||
          !document.querySelector('[data-seg="q-act"] [data-v="block"].on') ||
          document.querySelector('[data-act="quota-reload"]')) throw Error('未采用读回的最新配额');
        edit('13');
        await save();
      }
      return sent;
    }, drafted);
    const expected=[{action:'quota_set',params:{mac,daily_gb:'1',monthly_gb:'12',
      action:drafted?'throttle':'block',revision:drafted?'q1':'q2'}}];
    if (drafted) expected.push({action:'quota_set',params:{mac,daily_gb:'1',monthly_gb:'13',action:'block',revision:'q2'}});
    assert.deepEqual(sent,expected,drafted?'刷新并采用新配置后可再次编辑':'新编辑采用轮询读回的同值新版本');
  }
  console.log('PASS 配额同值重建后新编辑用最新版本，旧草稿冲突可单独重载并重试');
  assert.deepEqual(errors,[]);
}

async function main() {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hnc-block-'));
  const html=process.argv[2] || path.join(dir,'preview.html');
  let browser;
  try {
    if (!process.argv[2]) execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),'--sealed',html]);
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    for (const width of [390,1152]) {
      const page=await browser.newPage({viewport:{width,height:844},isMobile:width===390,hasTouch:width===390,
        locale:'zh-CN',reducedMotion:'reduce',offline:true});
      console.log(width===390?'设备卡片':'桌面侧栏');
      await check(page,html);
      await page.close();
    }
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
}
main().catch(e=>{console.error(e);process.exitCode=1;});
