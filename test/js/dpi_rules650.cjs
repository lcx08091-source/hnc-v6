// node test/js/dpi_rules650.cjs
// 只向临时目录导入规则。浏览器用隔离预览，回执取自真实脚本的最后一行。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const {execFileSync, spawnSync} = require('node:child_process');
const {chromium} = require('playwright');
const pausePreview = require('./preview_idle.cjs');
const repo = path.resolve(__dirname, '../..');
const rules = id => JSON.stringify({rules_version:'user-test', rules:[{id, suffixes:[id+'.example']}]});

function importReceipts(dir) {
  const bin = path.join(dir, 'bin'), flag = path.join(dir, 'run/dpi_rules.reload');
  const dst = path.join(dir, 'etc/dpi_rules.d/99-user-custom.json');
  fs.mkdirSync(bin);
  fs.copyFileSync(path.join(repo, 'bin/dpi_rebind.sh'), path.join(bin, 'dpi_rebind.sh'));
  function run(args, input, state) {
    const res = spawnSync('sh', [path.join(repo,'bin/dpi_rules_import.sh'), ...args], {
      input, encoding:'utf8', env:{...process.env, HNC_TEST_MODE:'1', HNC_DIR:dir, MODDIR:repo,
        HNC_DPI_RULES_NO_REBIND: state === 'skipped' ? '1' : '0'}
    });
    assert.equal(res.status, state === 'failed' ? 1 : 0, res.stderr);
    const detail = (res.stderr || res.stdout).trim().split('\n').at(-1);
    assert.ok(detail.endsWith('reload_notification='+state+'; activation=pending'), detail);
    const note = JSON.parse(fs.readFileSync(path.join(dir,'run/dpi_rules_last_import.json')));
    assert.ok(note.message.endsWith('reload_notification='+state+'; activation=pending'), note.message);
    assert.doesNotMatch(detail+note.message, /curated rules active/);
    return {ok:res.status === 0, detail};
  }
  const sent = run(['--stdin'],rules('first'),'sent');
  assert.ok(fs.statSync(flag).size > 0);
  fs.unlinkSync(flag);
  const skipped = run(['--merge','--stdin'],rules('second'),'skipped');
  assert.equal(fs.existsSync(flag), false);
  assert.deepEqual(JSON.parse(fs.readFileSync(dst)).rules.map(r=>r.id), ['first','second']);
  fs.mkdirSync(flag);
  const failed = run(['--stdin'],rules('third'),'failed');
  assert.equal(fs.readFileSync(dst,'utf8'), rules('third'));
  const resetFailed = run(['--reset'],'','failed');
  assert.equal(fs.existsSync(dst), false);
  fs.rmdirSync(flag);
  const reset = run(['--reset'],'','sent');
  assert.ok(fs.statSync(flag).size > 0);
  return {sent,skipped,failed,reset,resetFailed};
}

async function verify(page, html, receipts) {
  const errors = [], url = 'http://rules650.invalid/';
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', r => r.request().url() === url
    ? r.fulfill({path:html,contentType:'text/html; charset=utf-8'}) : r.abort());
  await page.goto(url);
  await pausePreview(page);
  await page.evaluate(() => {
    S.appsSub = 'rules'; S.open.rules = true; go('apps'); RENDER.apps(false);
  });
  const field = page.locator('#rules-text'), save = page.locator('[data-act=rules-import]');
  await field.waitFor();
  await pausePreview(page);
  assert.equal(await save.textContent(), '保存并请求重载');
  assert.ok(await save.evaluate(e => e.getBoundingClientRect().right <= innerWidth && e.scrollWidth <= e.clientWidth+1));
  await field.fill(rules('first'));
  await page.evaluate(sent => {
    window.writeCount = 0;
    api.post = async (url, body) => {
      if (url !== '/api/dpi_rules' || body.merge !== false) throw Error('意外提交');
      writeCount++;
      return sent;
    };
  }, receipts.sent);
  await save.tap();
  await page.locator('#cf-ok').waitFor();
  assert.doesNotMatch(await page.locator('#sheet').innerText(), /自动重载/);
  await page.locator('#cf-ok').tap();
  await page.waitForFunction(() => window.writeCount === 1 && $('#rules-out').textContent.includes('生效待确认'));
  const out = page.locator('#rules-out');
  assert.match(await out.textContent(), /已保存.*重载通知已发出.*生效待确认/);
  assert.match(await page.locator('#toast-t').textContent(), /生效待确认/);
  const cases = await page.evaluate(async ({r, body}) => {
    const ta = $('#rules-text'), results = {};
    confirmSheet = async () => true;
    async function submit(name, reply, reset, reject) {
      ta.value = body;
      const send = async () => {
        writeCount++;
        if (reject) throw HttpError('请求失败', 400, reply);
        return reply;
      };
      api.post = api.action = send;
      await rulesAct(reset ? 'rules-reset' : 'rules-import');
      results[name] = {text:$('#rules-out').textContent, toast:$('#toast-t').textContent, value:ta.value};
    }
    await submit('skipped', r.skipped);
    await submit('failed', r.failed, false, true);
    await submit('resetFailed', r.resetFailed, true, true);
    await submit('reset', r.reset, true);
    await submit('old', {ok:true, detail:'ok: imported DPI rules to old file'});
    await submit('oldFailure', {ok:false, detail:'ERR: rules saved but reload notification failed'});
    await submit('invalid', {ok:false,error:'invalid rules',detail:'没有可用规则'}, false, true);
    await submit('empty', {});
    return results;
  }, {r:receipts,body:rules('draft')});
  for (const [name, notice] of Object.entries({skipped:'未发送重载通知',failed:'重载通知失败',resetFailed:'重载通知失败',
    reset:'重载通知已发出',old:'重载通知待确认',oldFailure:'重载通知失败'})) {
    const v = cases[name], reset = name.startsWith('reset');
    assert.match(v.text, reset ? /自定义规则已删除/ : /已保存/);
    assert.ok(v.text.includes(notice), v.text);
    assert.match(v.text, /生效待确认/);
    assert.match(v.toast, /生效待确认/);
    assert.doesNotMatch(v.text+v.toast, /已重载|已生效|已保存并重载/);
    assert.equal(v.value, reset ? '' : rules('draft'));
  }
  for (const name of ['invalid','empty']) {
    assert.doesNotMatch(cases[name].text+cases[name].toast, /已保存|已发出|已生效/);
    assert.equal(cases[name].value, rules('draft'));
  }
  assert.equal(await page.evaluate(()=>window.writeCount), 9);
  const pending = await page.evaluate(async ({r,one,two,three}) => {
    const ta = $('#rules-text'), label = () => $('#rules-out').textContent;
    let started, finish;
    const start = () => new Promise(resolve => { started = resolve; });
    const delayed = () => new Promise(resolve => { finish = resolve; started(); });
    ta.value = one;
    api.post = delayed;
    const firstStarted = start(), first = rulesAct('rules-import');
    await firstStarted;
    ta.value = two;
    api.post = async () => r.skipped;
    await rulesAct('rules-import');
    const latest = label();
    finish(r.sent);
    await first;
    const after = label();
    api.action = delayed;
    const resetStarted = start(), reset = rulesAct('rules-reset');
    await resetStarted;
    ta.value = three;
    finish(r.reset);
    await reset;
    return {latest, after, draft:ta.value, label:label()};
  }, {r:receipts, one:rules('first'), two:rules('second'), three:rules('third')});
  assert.match(pending.latest,/未发送重载通知/);
  assert.equal(pending.latest, pending.after);
  assert.equal(pending.draft, rules('third'));
  assert.match(pending.label, /已删除.*生效待确认.*当前草稿未提交/);
  const drafts = await page.evaluate(async () => {
    const field = $('#rules-text');
    const a = {id:'user_cloud_backup_test', suffixes:['cloud-backup.test'], app:'甲', category:'video'};
    const existing = {rules:[a]};
    field.value = '';
    field.blur();
    api.getSafe = async () => ({rules:JSON.stringify(existing)});
    ruleTemplate('cloud--backup.test');
    await Promise.resolve();
    const first = JSON.parse(field.value).rules;
    ruleTemplate('cloud---backup.test');
    ruleTemplate('cloud--backup.test');
    const second = JSON.parse(field.value).rules;
    field.value = '';
    api.getSafe = async () => null;
    ruleTemplate('cloud--backup.test');
    await Promise.resolve();
    const draft = JSON.parse(field.value);
    draft.rules[0].app = '乙';
    field.value = JSON.stringify(draft);
    let submitted;
    api.post = async (_, body) => { submitted = JSON.parse(body.rules).rules; return {ok:true}; };
    await rulesAct('rules-import');
    if (submitted || field.value !== JSON.stringify(draft)) throw Error('未能读取旧库时应保留草稿并停止提交');
    const prior = {id:'user_cloud_backup_test', app:'人工确认', suffixes:['cloud--backup.test']};
    api.getSafe = async () => ({rules:{rules:[prior]}});
    await rulesAct('rules-import');
    if (submitted || !$('#rules-out').textContent.includes('核对') || field.value !== JSON.stringify(draft)) {
      throw Error('首次保存前发现已有同域人工规则，应提示核对并保留草稿');
    }
    api.getSafe = async () => ({rules:JSON.stringify(existing)});
    let start, finish, resubmitted;
    const sent = new Promise(resolve => { start = resolve; });
    api.post = (_, body) => new Promise(resolve => {
      submitted = JSON.parse(body.rules).rules;
      finish = resolve;
      start();
    });
    const saving = rulesAct('rules-import');
    await sent;
    draft.rules[0].app = '丙';
    field.value = JSON.stringify(draft);
    finish({ok:true});
    await saving;
    if (field.value !== JSON.stringify(draft)) throw Error('回执覆盖未提交的修改');
    const current = JSON.parse(JSON.stringify(submitted));
    current[1].suffixes.push('alias.example');
    api.getSafe = async () => ({rules:JSON.stringify({rules:current})});
    api.post = async (_, body) => { resubmitted = JSON.parse(body.rules).rules; return {ok:true}; };
    await rulesAct('rules-import');
    return {first,second,submitted,resubmitted};
  });
  for (const [key, draft] of Object.entries(drafts)) {
    assert.deepEqual(draft.map(r=>r.suffixes[0]), key === 'second'
      ? ['cloud-backup.test','cloud--backup.test','cloud---backup.test'] : ['cloud-backup.test','cloud--backup.test']);
    assert.equal(new Set(draft.map(r=>r.id)).size,draft.length);
    assert.equal(draft[0].app, '甲');
  }
  assert.equal(drafts.submitted[1].app,'乙');
  assert.equal(drafts.resubmitted[1].id,drafts.submitted[1].id);
  assert.equal(drafts.resubmitted[1].app,'丙');
  assert.deepEqual(drafts.resubmitted[1].suffixes,['cloud--backup.test','alias.example']);
  console.log('PASS 模板首域冲突、重复添加、读取失败后重试和保存中继续编辑');

  const discovery = await page.evaluate(async () => {
    const text = $('#rules-text'), disk = JSON.parse(text.value);
    const confirmed = {id:'user_shelf_example', app:'书架', suffixes:['shelf.example']};
    S.disc = {groups:[{id:'shelf', suffixes:confirmed.suffixes}], user_rules:[confirmed]};
    loadDisc = async () => {};
    api.action = async name => {
      if (name === 'discover_confirm') disk.rules.push(confirmed);
      if (name === 'user_rule_del') disk.rules.pop();
      return {ok:true};
    };
    api.get = api.getSafe = async () => ({rules:JSON.stringify(disk)});
    discSheet();
    discOpenDetail('shelf');
    $('#dc-name').value = confirmed.app;
    await discAct('disc-confirm');
    const afterAdd = JSON.parse(text.value).rules.map(r => r.app);
    discAct('disc-manage');
    $('[data-urdel]').click();
    await new Promise(resolve => setTimeout(resolve, 0));
    const afterDelete = JSON.parse(text.value).rules.map(r => r.app);
    closeSheet();
    return {afterAdd,afterDelete};
  });
  assert.deepEqual(discovery.afterAdd, ['甲','丙','书架']);
  assert.deepEqual(discovery.afterDelete, ['甲','丙']);
  console.log('PASS 已保存的编辑器跟随发现页确认和删除同步');

  await page.evaluate(() => { S.open['scard-maint'] = true; go('settings'); renderSettings(false); });
  await pausePreview(page);
  for (const mode of ['object','legacy','draft','pending']) {
    const legacy = mode === 'legacy';
    const doc = JSON.parse(rules('reader-'+mode));
    if (mode === 'draft' || mode === 'pending') await field.evaluate((el, raw) => { el.value = raw; }, rules('unsaved'));
    if (mode === 'pending') await page.evaluate(async () => {
      confirmSheet = async () => true;
      const sent = new Promise(resolve => {
        api.post = () => new Promise(ack => { window.ackSave = ack; resolve(); });
      });
      window.saving = rulesAct('rules-import');
      await sent;
    });
    await page.evaluate(() => {
      window.restoreResult = null;
      let confirmed = false;
      confirmSheet = async () => { confirmed = true; return true; };
      toast = message => { if (!restoreResult) window.restoreResult = {message}; };
      api.post = async (url, body) => { window.restoreResult = {confirmed,url,body}; return {ok:true}; };
    });
    const dialog = page.waitForEvent('filechooser');
    await page.locator('[data-set-vault=domains-import]:visible').first().tap();
    await (await dialog).setFiles({name:'domains.json', mimeType:'application/json',
      buffer:Buffer.from(JSON.stringify(legacy ? doc.rules : doc))});
    await page.waitForFunction(() => window.restoreResult);
    const restored = await page.evaluate(() => window.restoreResult);
    assert.equal(restored.confirmed, true, restored.message);
    assert.equal(restored.url,'/api/dpi_rules');
    assert.equal(restored.body.merge,false);
    assert.deepEqual(JSON.parse(restored.body.rules).rules,doc.rules);
    if (mode === 'pending') await page.evaluate(async () => {
      ackSave({ok:true});
      await saving;
    });
    if (mode === 'draft' || mode === 'pending') {
      assert.equal(await field.inputValue(), rules('unsaved'));
      assert.match(await out.textContent(), /草稿/);
      const message = await page.evaluate(async () => {
        let description;
        confirmSheet = async (_, text) => { description = text; return false; };
        await rulesAct('rules-import');
        return description;
      });
      assert.match(message, /设置页已恢复.*覆盖最新内容/);
      assert.deepEqual(await page.evaluate(() => restoreResult), restored);
      assert.equal(await field.inputValue(), rules('unsaved'));
    } else {
      assert.deepEqual(JSON.parse(await field.inputValue()).rules, doc.rules);
    }
  }
  console.log('PASS 设置页恢复后保留未提交草稿，迟到的保存回执不清除覆盖提示');
  const roundTrip = await page.evaluate(async raw => {
    api.get = async () => ({rules:raw});
    confirmSheet = async () => true;
    let sent;
    api.post = async (_, body) => { sent = body; return {ok:true}; };
    await rulesAct('rules-export');
    await rulesAct('rules-import');
    return sent;
  }, JSON.stringify(JSON.parse(rules('legacy')).rules));
  assert.ok(roundTrip, '编辑器未提交刚导出的旧数组');
  assert.deepEqual(JSON.parse(roundTrip.rules).rules, JSON.parse(rules('legacy')).rules);
  assert.equal(roundTrip.merge, false);
  console.log('PASS 编辑器导出的旧数组可直接保存');
  for (const act of ['rules-import','rules-append','rules-reset']) {
    const writes = await page.evaluate(async ({act, fresh}) => {
      let decide, writes = 0;
      confirmSheet = () => new Promise(resolve => { decide = resolve; });
      api.post = api.action = async () => { writes++; return {ok:true}; };
      const pending = rulesAct(act);
      rulesChangedElsewhere(fresh);
      decide(true);
      await pending;
      return writes;
    }, {act, fresh:rules('restored-'+act)});
    assert.equal(writes, 0, act + ' 不应覆盖确认期间刚刚恢复的规则');
    assert.equal(await field.inputValue(), rules('restored-'+act));
  }
  console.log('PASS 确认期间设置页完成恢复时，过期的保存、追加及删除均不提交');
  assert.deepEqual(errors, []);
}

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'hnc-dpi-rules650-'));
  let browser;
  try {
    const receipts = importReceipts(dir);
    console.log('PASS 导入、追加、重置的落盘和重载通知状态');
    const html = path.join(dir,'preview.html');
    execFileSync(process.execPath,[path.join(repo,'tools/ui_mock/build.js'),html]);
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    await verify(await browser.newPage({viewport:{width:320,height:720}, isMobile:true, hasTouch:true,
      locale:'zh-CN', reducedMotion:'reduce'}), html, receipts);
    console.log('PASS 窄屏规则编辑器区分已保存、已通知、未通知、通知失败和生效待确认');
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e => { console.error(e); process.exitCode=1; });
