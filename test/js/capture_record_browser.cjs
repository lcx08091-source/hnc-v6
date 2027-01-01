'use strict';
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const {execFileSync} = require('node:child_process');
const panel = require('./reports_http.cjs');
const pausePreview = require('./preview_idle.cjs');

async function expectHint(page, word) {
  await page.waitForFunction(w => document.querySelector('#sheet.show #rec-hint')?.textContent.includes(w),word,{timeout:6000});
  console.log(await page.locator('#sheet.show #rec-hint').textContent());
}

async function preview(browser) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(),'hnc-record-preview-'));
  const page = await browser.newPage({offline:true, serviceWorkers:'block', reducedMotion:'reduce'});
  const html = path.join(tmp,'preview.html');
  try {
    execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),'--sealed',html]);
    const url = 'http://localhost/';
    await page.route('**/*', r => r.request().url() === url
      ? r.fulfill({path:html,contentType:'text/html;charset=utf-8'}) : r.abort());
    await page.goto(url);
    await pausePreview(page);
    await page.evaluate(() => { S.page = 'settings'; HNCSettingsPanel.scSheet(); });
    await expectHint(page,'未在录制');
    await page.locator('#sheet.show [data-act="rec-start"]').click();
    await expectHint(page,'录制中');
    const active = await page.evaluate(async () => {
      await api.action('capture_record',{minutes:2});
      return (await api.get('/api/health')).capture_rec;
    });
    assert.equal(active.recording,true);
    assert.equal(active.minutes,10);
    await page.locator('#sheet.show [data-act="rec-stop"]').click();
    await expectHint(page,'已保存');
    const states = await page.evaluate(async () => {
      const read = async () => (await api.get('/api/health')).capture_rec;
      const saved = await read();
      await api.action('capture_record_stop');
      const again = await read();
      await api.action('capture_record',{minutes:1});
      const clock = Date.now;
      Date.now = () => clock() + 61000;
      try {
        const expired = await read();
        await api.action('capture_record',{minutes:10});
        Date.now = () => clock() + 561000;
        const files = (await api.get('/api/exports')).exports.filter(e => e.name.endsWith('.pcap'));
        const full = await read();
        return {saved,again,expired,full,files};
      } finally { Date.now = clock; }
    });
    const names = states.files.map(e => e.name);
    console.log('离线预览手动停止、到期和写满保存',names);
    assert.equal(states.saved?.state,'saved');
    assert.deepEqual(states.again,states.saved);
    assert.equal(states.expired?.state,'saved');
    assert.notEqual(states.expired.name,states.saved.name);
    assert.equal(states.full?.state,'saved');
    assert.equal(states.files[0].size,20 * 1048576);
    assert.equal(states.full.bytes,states.files[0].size - 24);
    assert.deepEqual(names,[states.full.name,states.expired.name,states.saved.name]);
  } finally { await page.context().close(); fs.rmSync(tmp,{recursive:true,force:true}); }
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {
    await preview(browser);
    let state = {recording:false,state:'idle'}, offline = false, release;
    const actions = [], gate = new Promise(resolve => {release = resolve;});
    const {page,origin,errors} = await panel(browser,'settings',async (url,req) => {
      if (url.pathname === '/api/vector_sync') return offline ? {status:403,json:{error:'离线'}} :
        {json:{live:{hotspot_active:false,rx_bps:0,tx_bps:0}}};
      if (url.pathname === '/api/health') return {json:{status:'ok',capture_rec:state}};
      if (url.pathname === '/api/action') {
        const action = req.postDataJSON().action;
        actions.push(action);
        if (action === 'capture_record') {
          await gate;
          state = {recording:true,state:'recording',minutes:10,bytes:12};
          return {json:{ok:true,detail:JSON.stringify({recording:false,state:'queued',requested:true})}};
        }
        if (action === 'capture_record_stop') {
          state = {recording:false,state:'saved',name:'rec-20261231-120000-1.pcap'};
          return {json:{ok:true,detail:JSON.stringify({recording:true,state:'stopping',stopping:true})}};
        }
        errors.push('未预期的动作 '+action);
      }
    });
    try {
      await page.goto(origin+'/');
      await page.waitForFunction(() => S.booted && !booting && S.sc);
      await page.evaluate(() => HNCSettingsPanel.scSheet());
      const hint = page.locator('#sheet.show #rec-hint');
      await expectHint(page,'未在录制');
      const sent = page.waitForRequest(req => new URL(req.url()).pathname === '/api/action');
      await page.locator('#sheet.show [data-act="rec-start"]').tap();
      await sent;
      await page.evaluate(() => { closeSheet(0); HNCSettingsPanel.scSheet(); });
      release();
      await page.waitForFunction(() => !api.queuedActions);
      await expectHint(page,'录制中');
      await page.locator('#sheet.show [data-act="rec-stop"]').tap();
      await expectHint(page,'已保存');
      assert.deepEqual(actions,['capture_record','capture_record_stop']);
      offline = true;
      await page.evaluate(() => { clearTimeout(pollT); return boot(true); });
      assert.equal(await page.evaluate(() => S.connected),false);
      console.log('断开后',await hint.textContent());
      assert.match(await hint.textContent(),/未知/);
      state = {recording:true,state:'recording',minutes:3,bytes:12};
      offline = false;
      await page.evaluate(() => boot(false));
      assert.equal(await page.evaluate(() => S.connected),true);
      await expectHint(page,'录制中');
      assert.deepEqual(errors,[]);
      assert.deepEqual(actions,['capture_record','capture_record_stop']);
    } finally { release(); await page.context().close(); }
  } finally { await browser.close(); }
})().catch(e => { console.error(e); process.exitCode=1; });
