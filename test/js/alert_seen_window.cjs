// 页面单测。跑真实的面板渲染和 800 ms 计时，不把预览回执计入网络验收。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { chromium } = require('playwright');
const pausePreview = require('./preview_idle.cjs');

(async () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'hnc-alert-window-'));
  let browser;
  try {
    const html = path.join(temp, 'preview.html');
    execFileSync(process.execPath, [path.resolve(__dirname, '../../tools/ui_mock/build.js'), html]);
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH, headless:true, args:['--no-sandbox']});
    const page = await browser.newPage({viewport:{width:390,height:780}});
    const errors = [];
    page.on('pageerror', err => errors.push(err.message));
    await page.route('**/*', route => {
      if (route.request().url() === 'http://localhost/') return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
      errors.push('unexpected request');
      return route.abort();
    });
    await page.goto('http://localhost/');
    await pausePreview(page);
    const sequences = await page.evaluate(async () => {
      await api._q;
      const marks = [], result = [];
      window.loadAlerts = () => Promise.resolve();
      api.action = (name, data) => {
        if (name !== 'alert_mark_seen') throw new Error('unexpected action ' + name);
        marks.push(data.ids);
        return Promise.resolve();
      };
      const show = (ids, read) => {
        // 这里用独立主体检验 60 条上限。同组折叠和展开另见 alert_details.cjs。
        const list = ids.map((id,index) => ({id, seen:id === read, kind:'watchdog_stall', extra:{uid:id}, ts:500-index, detail:id}));
        S.alerts = {unread:list.filter(a=>!a.seen).length, list};
      };
      const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
      const record = async () => { await pause(950); result.push(marks.splice(0)); };
      show(['first','read-later','removed']);
      openAlerts();
      await pause(50);
      show(['late','first','read-later'],'read-later');
      renderAlertsSheet(true);
      await record();
      show([]);
      openAlerts();
      await pause(50);
      show(['new-only']);
      renderAlertsSheet(true);
      await record();
      show(['closed']);
      openAlerts();
      await pause(50);
      closeSheet(0,true);
      await record();
      show(['old-open']);
      openAlerts();
      await pause(50);
      show(['next-open']);
      openAlerts();
      await record();
      show(Array.from({length:64},(_,i)=>'id-'+i));
      openAlerts();
      await record();
      const groups = () => {
        const list = Array.from({length:61},(_,i) => ({
          id:'row-'+i, seen:i<59, ts:1000-i, kind:'watchdog_stall', extra:{uid:100+i}
        })).reverse();
        S.alerts = {unread:2, list};
      };
      groups();
      openAlerts();
      await record();
      if ($$('#al-body .alrow').length !== 60 || $('[data-alid="row-60"]')) throw Error('首屏分组上限');
      $('#al-more').click();
      renderAlertsSheet(true);
      if (!$('#al-body [data-alid="row-60"] [data-al="seen"]') || $('#al-more')) throw Error('展开后应可手动已读');
      groups();
      openAlerts();
      await pause(50);
      S.alerts.list.push({id:'later',seen:false,ts:2000,kind:'watchdog_stall',extra:{uid:1}});
      renderAlertsSheet(true);
      await record();
      show(['old-session']);
      openAlerts();
      await pause(50);
      S.dpiSession++;
      await record();
      show(['old-snapshot']);
      window.loadAlerts = () => Promise.resolve(false);
      openAlerts();
      await record();
      return result;
    });
    assert.deepEqual(sequences,[['first'],[],[],['next-open'],[Array.from({length:60},(_,i)=>'id-'+i).join(',')],
      ['row-59'],[],[],[]]);
    assert.deepEqual(errors,[]);
    console.log('PASS 新增、移除、手动已读、关闭重开、60 条上限、隐藏分组、重连与回读失败');
  } finally {
    if (browser) await browser.close();
    fs.rmSync(temp,{recursive:true,force:true});
  }
})().catch(err=>{console.error(err);process.exitCode=1;});
