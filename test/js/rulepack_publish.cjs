// node test/js/rulepack_publish.cjs
// Chromium 使用真实文件选择器、页面渲染和委托事件。接口只在当前预览页内替代。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const {execFileSync} = require('node:child_process');
const {chromium} = require('playwright');
const vm = require('node:vm');
const pausePreview = require('./preview_idle.cjs');

async function verify(page, html) {
  const errors = [], url = 'http://pack.invalid/';
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', r => r.request().url() === url
    ? r.fulfill({path:html, contentType:'text/html; charset=utf-8'}) : r.abort());
  await page.goto(url);
  await pausePreview(page);
  await page.evaluate(() => {
    window.requests = [];
    window.downloads = [];
    window.summary = {storage_errors:{domains:'旧件超过 1 MiB', fingerprints:'旧件无法解析', startup:'文件不可读'}};
    downloadExport = (name, link) => downloads.push(link);
    const get = api.get;
    api.get = async (url, ...args) => {
      if (url !== '/api/dpi_rulepack') return get.call(api, url, ...args);
      if (window.failSummary) throw Error('规则摘要暂不可用');
      return summary;
    };
    api.action = async () => ({ok:false, error:'域名后缀超过 5000 条'});
    api.post = async (url, body) => {
      requests.push({url, body});
      if (url === '/api/dpi_rules') return {ok:true};
      if (url !== '/api/dpi_rulepack') throw Error('意外提交');
      const inactive = Array.from({length:387}, (_, i) => 'imp_book_'+(i+613));
      const activation = {stored:1000, active:613, inactive};
      summary = {activation, imported:{domain_rules:1000, suffixes:1000}};
      return {ok:true, added:summary.imported, preview:{...activation, displaced:['old_rule']}};
    };
    S.appsSub = 'rules'; S.open.rpack = true; go('apps'); RENDER.apps(false);
    return loadRulepack();
  });
  await pausePreview(page);
  const body = page.locator('#rpack-body');
  await body.waitFor();
  assert.doesNotMatch(await body.innerText(), /已导入 0 个域名/);
  assert.match(await body.innerText(), /无法确认完整数量/);
  assert.equal(await body.locator('[data-act=rpack-clear]').count(), 1);
  for (const key of ['domains','fingerprints','startup']) {
    await body.locator('[data-part='+key+']').tap();
    assert.equal(await page.evaluate(() => downloads.at(-1)), '/api/dpi_rulepack?recover='+key);
  }
  // 预览构建移除了宿主桥。将同一下载函数移到无外部访问的独立上下文，只核对命令和状态判断。
  const download = await page.evaluate(() => downloadRuleFile.toString());
  let shellCapture = '';
  await vm.runInNewContext('(' + download + ')({}, "startup")', {
    API_BASE: 'http://127.0.0.1:8444', KSU:true, loadSecret: async () => '',
    shell: async cmd => { shellCapture = cmd; }, sq: JSON.stringify, busyWhile: (_, p) => p, toast: () => {}
  }, {timeout:1000});
  assert.match(shellCapture, /curl -q .*127\.0\.0\.1:8444\/api\/dpi_rulepack\?recover=startup/);
  assert.match(shellCapture, /_status" = 200 .*&& mv .*\.part/);
  console.log('PASS 旧件异常有告警和三种原件下载，保留清除入口');
  const raw = JSON.stringify({format:'hnc-rulepack', note:'个人备注'});
  await body.locator('#rpack-file').setInputFiles({name:'sample.json', mimeType:'application/json', buffer:Buffer.from(raw)});
  await body.locator('#rpack-note').fill('个人备注');
  await body.locator('#rpack-text').fill('保留这份草稿');
  const checkDraft = async () => {
    assert.equal(await body.locator('#rpack-file').evaluate(x => x.files[0]?.name), 'sample.json');
    assert.equal(await body.locator('#rpack-note').inputValue(), '个人备注');
    assert.equal(await body.locator('#rpack-text').inputValue(), '保留这份草稿');
  };
  await page.evaluate(async () => { RENDER.apps(false); await loadRulepack(); });
  await checkDraft();
  await page.locator('[data-seg=apps-sub] [data-v=active]').tap();
  assert(await body.isHidden());
  await page.locator('[data-seg=apps-sub] [data-v=rules]').tap();
  await body.locator('#rpack-text').waitFor();
  await checkDraft();
  await page.evaluate(() => { window.failSummary = true; return loadRulepack(); });
  assert.match(await body.innerText(), /规则摘要暂不可用/);
  await page.evaluate(() => { window.failSummary = false; });
  await body.locator('[data-act=rpack-retry]').tap();
  await body.locator('#rpack-file').waitFor();
  await checkDraft();
  console.log('PASS 切换子页、摘要失败再重读后保留备注、粘贴草稿及可提交的原文件');
  await body.locator('[data-act=rpack-import]').tap();
  await page.waitForFunction(() => $('#rpack-rep').textContent.includes('新增 1000'));
  assert.equal(await body.locator('#rpack-file').evaluate(x => x.files.length), 0);
  assert.equal(await body.locator('#rpack-text').inputValue(), '保留这份草稿');
  assert.deepEqual(await page.evaluate(() => requests), [{url:'/api/dpi_rulepack', body:{pack:raw}}]);
  assert.match(await body.innerText(), /已存 1000 .*可采用 613 .*实际重载待确认/);
  assert.match(await body.innerText(), /因容量限制未采用 387 条/);
  await body.locator('details summary').first().tap();
  assert.match(await body.innerText(), /imp_book_613 .*imp_book_999/);
  assert.match(await body.textContent(), /本次被替换 1 条old_rule/);
  await body.locator('[data-act=rpack-export]').tap();
  await page.waitForFunction(() => $('#toast-t').textContent.includes('5000'));
  assert.equal(await page.evaluate(() => downloads.length), 3);
  console.log('PASS 已存、可采用、未采用和被替换的规则均可查，导出失败不下载');
  await page.evaluate(() => {
    summary.activation.shadowed = ['imp_book_613'];
    summary.activation.excluded = ['imp_book_614','other_app'];
    summary.source_error = '源文件暂不可读';
    return loadRulepack();
  });
  assert.match(await body.innerText(), /源文件暂不可读/);
  assert.match(await body.innerText(), /因容量限制未采用 386 条/);
  assert.match(await body.innerText(), /无效或被同名规则覆盖 1 条/);
  assert.match(await body.textContent(), /其他容量外应用 1 条other_app/);
  await page.evaluate(() => {
    S.open['scard-maint'] = true; go('settings'); renderSettings(false);
  });
  await pausePreview(page);
  const exp = page.locator('[data-set-vault=domains-export]:visible').first();
  await exp.waitFor();
  assert.match(await page.locator('body').innerText(), /配置快照不含自定义域名规则（含发现页确认项）/);
  await exp.tap();
  assert.equal(await page.evaluate(() => downloads.at(-1)), '/api/dpi_rules?download=1');
  const picker = page.waitForEvent('filechooser');
  await page.locator('[data-set-vault=domains-import]:visible').first().tap();
  const custom = JSON.stringify({rules:[{id:'book', app:'阅读', suffixes:['notes.example.test']}]}, null, 2)+'\n';
  await (await picker).setFiles({name:'user.json', mimeType:'application/json', buffer:Buffer.from(custom)});
  await page.locator('#cf-ok').waitFor();
  assert.match(await page.locator('#sheet').innerText(), /替换当前自定义域名规则，包括发现页确认项/);
  assert.equal(await page.evaluate(() => requests.length), 1);
  await page.locator('#cf-ok').tap();
  await page.waitForFunction(() => requests.length === 2);
  assert.deepEqual(await page.evaluate(() => requests[1]), {url:'/api/dpi_rules', body:{rules:custom, merge:false}});
  assert.deepEqual(errors, []);
  console.log('PASS 保险箱明确列出排除项，单独导出，确认后按原始内容恢复');
  const message = '变更已保存，采集器指纹未刷新。请检查 <原件> 后点击「立即蒸馏并同步热点」。';
  await page.evaluate(msg => {
    const get = api.get;
    summary = {imported:{fingerprints:1}};
    api.get = async (url, ...args) => url === '/api/dpi_fp'
      ? {user_rules:[{kind:'ja4', value:'测试特征', id:'entry', app_name:'阅读'}]} : get.call(api, url, ...args);
    api.action = async name => {
      if (name === 'self_studio_distill') return {ok:true,detail:JSON.stringify({exclusive_fps:1,startup_usable:0,dpi_synced:window.synced})};
      if (!['dpi_rulepack_clear','dpi_correct_del'].includes(name)) throw Error('意外操作 ' + name);
      return window.partial ? {ok:true,status:'partial',detail:msg} : {ok:true};
    };
    api.post = async () => ({ok:true,added:{fingerprints:1},warning:window.partial ? msg : ''});
    S.open.fpl = true;
    S.open.rpack = true;
    S.appsSub = 'rules';
    go('apps'); RENDER.apps(false);
    return Promise.all([loadFP(), loadRulepack()]);
  }, message);
  const notices = [], expected = [];
  for (const partial of [true,false]) {
    await page.evaluate(flag => { window.partial = flag; }, partial);
    for (const [selector, result, success] of [
      ['[data-act=rpack-import]', '#rpack-rep', '规则包已保存，等待重载'],
      ['[data-act=rpack-clear]', '#rpack-rep', '已清除导入的规则'],
      ['[data-fpdel=entry]', '#fp-body', '已撤销']
    ]) {
      await page.evaluate(() => { $('#toast-t').textContent = ''; });
      if (selector.includes('import')) await body.locator('#rpack-text').fill(raw);
      await page.locator(selector).tap();
      if (!selector.includes('import')) await page.locator('#cf-ok').tap();
      await page.waitForFunction(() => $('#toast-t').textContent !== '');
      const notice = await page.evaluate(sel => ({
        text:$('#toast-t').textContent,
        warn:$('#toast-ic').style.color.includes('orange'),
        inline:$(sel).textContent.includes('<原件>')
      }), result);
      notices.push(notice);
      expected.push({text:partial ? message : success, warn:partial, inline:partial});
    }
    if (partial) {
      await page.evaluate(() => {
        const box = document.createElement('div');
        box.id = 'retry-panel';
        box.innerHTML = selfStudioCardHtml();
        document.body.prepend(box);
        loadApps = async () => {};
      });
      for (const synced of [false, true]) {
        await page.evaluate(value => { window.synced = value; $('#toast-t').textContent = ''; }, synced);
        await page.locator('#retry-panel [data-act=studio-distill]').evaluate(btn => btn.click());
        await page.waitForFunction(() => $('#toast-t').textContent.includes('蒸馏完成'));
        await page.evaluate(() => { paintFP(); paintRulepack(); });
        for (const panel of ['#fp-body','#rpack-rep']) {
          assert.equal((await page.locator(panel).textContent()).includes('<原件>'), !synced, panel);
        }
      }
      await page.evaluate(() => $('#retry-panel').remove());
    }
  }
  assert.deepEqual(notices, expected);
  assert.deepEqual(errors, []);
  console.log('PASS 导入、清除和撤销遇采集器刷新失败均提示恢复方式，正常回执不留误报');
  await page.evaluate(() => {
    api.post = () => new Promise((resolve, reject) => {
      window.ackImport = fail => fail ? reject(Error('导入失败')) : resolve({ok:true,added:{domain_rules:1,suffixes:1}});
    });
    api.action = async name => {
      if (name !== 'dpi_rulepack_clear') throw Error(name);
      summary = {imported:{}};
      return {ok:true};
    };
  });
  for (const fail of [false,true]) {
    await page.evaluate(() => {
      window.ackImport = null;
      summary = {imported:{domain_rules:1}};
      return loadRulepack();
    });
    await body.locator('#rpack-text').fill(raw);
    await body.locator('[data-act=rpack-import]').tap();
    await page.waitForFunction(() => !!window.ackImport);
    await page.evaluate(() => loadRulepack());
    assert(await body.locator('[data-act=rpack-import]').isDisabled());
    await body.locator('[data-act=rpack-clear]').tap();
    await page.locator('#cf-ok').tap();
    await body.locator('[data-act=rpack-clear]').waitFor({state:'detached'});
    await page.evaluate(fail => ackImport(fail),fail);
    await page.waitForFunction(() => !document.querySelector('[data-act=rpack-import]').disabled);
    assert.equal(await body.locator('#rpack-rep').innerText(),'');
    assert.equal(await page.locator('#toast-t').innerText(),'已清除导入的规则');
    assert.equal(await body.locator('#rpack-text').inputValue(),raw);
  }
  console.log('PASS 迟到的导入回执不覆盖清除结果，不清空草稿');

  const write=async clear=>{
    await body.locator('[data-act=rpack-'+(clear?'clear':'import')+']').tap();
    if (clear) await page.locator('#cf-ok').tap();
  };
  for (const clearFirst of [false,true]) {
    await page.evaluate(() => {
      summary={imported:{domain_rules:1,suffixes:1}};
      window.packWrites=[];
      window.resumePack=null;
      const commit=async clear=>{
        packWrites.push(clear);
        if (packWrites.length===1) await new Promise(resolve=>{window.resumePack=resolve;});
        const count=clear?0:summary.imported.domain_rules+1;
        summary={imported:{domain_rules:count,suffixes:count}};
        return clear?{ok:true}:{ok:true,added:{domain_rules:1,suffixes:1}};
      };
      api.post=()=>commit(false);
      api.action=()=>commit(true);
      return loadRulepack();
    });
    await body.locator('#rpack-text').fill(raw);
    await write(clearFirst);
    await page.waitForFunction(()=>!!window.resumePack);
    await write(!clearFirst);
    await page.waitForFunction(clear=>S.rpack.imported.domain_rules===(clear?2:0),clearFirst);
    await page.evaluate(()=>resumePack());
    await page.waitForFunction(()=>!document.querySelector('#rpack-body [aria-busy=true]'));
    assert.deepEqual(await page.evaluate(()=>packWrites),[clearFirst,!clearFirst]);
    assert.match(await body.locator('#rpack-rep').innerText(),/冲突/);
    assert.match(await page.locator('#toast-t').innerText(),/冲突/);
    assert.equal(await body.locator('[data-act=rpack-clear]').isVisible(),!clearFirst);
    assert.equal(await body.locator('#rpack-text').inputValue(),raw);
    assert.match(await body.innerText(),clearFirst?/已导入 0 个域名/:/已导入 1 个域名/);
  }
  console.log('PASS 服务端反序执行导入和清除时，按最新摘要提示冲突，保留草稿且不重放');

  await page.evaluate(()=>{
    api.post=async()=>{
      summary={imported:{domain_rules:1,suffixes:1}};
      window.failSummary=true;
      return {ok:true,added:summary.imported};
    };
  });
  await write(false);
  await body.locator('[data-act=rpack-retry]').waitFor();
  assert.match(await page.locator('#toast-t').innerText(),/未确认/);
  await page.evaluate(()=>{window.failSummary=false;});
  await body.locator('[data-act=rpack-retry]').tap();
  await body.locator('[data-act=rpack-clear]').waitFor();
  assert.equal(await body.locator('#rpack-text').inputValue(),raw);
  await page.evaluate(()=>{
    api.action=async()=>{
      summary={imported:{domain_rules:0,suffixes:0}};
      throw Error('清除回执中断');
    };
  });
  await write(true);
  await page.waitForFunction(()=>!document.querySelector('#rpack-body [aria-busy=true]'));
  assert.match(await body.locator('#rpack-rep').innerText(),/清除回执中断/);
  assert.equal(await body.locator('[data-act=rpack-clear]').count(),0);
  assert.equal(await body.locator('#rpack-text').inputValue(),raw);
  console.log('PASS 写回执中断后按摘要显示存量，读回失败可原地重试，保留草稿');
  assert.deepEqual(errors, []);
}

(async () => {
  const repo = path.resolve(__dirname, '../..');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hnc-rulepack-ui-'));
  let browser;
  try {
    const html = path.join(dir,'preview.html');
    execFileSync(process.execPath, [path.join(repo,'tools/ui_mock/build.js'), html]);
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    await verify(await browser.newPage({viewport:{width:360,height:760}, isMobile:true, hasTouch:true,
      locale:'zh-CN', reducedMotion:'reduce'}), html);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir, {recursive:true,force:true});
  }
})().catch(e => { console.error(e); process.exitCode=1; });
