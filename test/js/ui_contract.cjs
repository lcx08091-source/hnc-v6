// 触控页面与真实 Go 处理函数联测。每次仅在临时目录编译 -race overlay。
// Playwright 只用被拦截的本地页面。处理函数通过 Go 测试进程的标准输入输出传递请求，无需监听端口。
'use strict';
const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const { chromium } = require('playwright');
const root = path.resolve(__dirname, '../..');
const serverDir = path.resolve(process.argv[2] || root, 'daemon/hnc_httpd');

function bridge(dir, name, source) {
  const overlay = path.join(dir,'overlay.json'), extra = path.join(dir,'contract_test.go');
  // 单独运行时使用本用例的 overlay。归档验收共用同一份 -race 构建，每个测试仍启动新进程。
  const compiled = process.argv[2] === '--contract-bin';
  const bin = compiled ? path.resolve(process.argv[3]) : path.join(dir,'hnc-httpd-contract-test');
  if (!compiled) {
    fs.writeFileSync(extra,source);
    fs.writeFileSync(overlay, JSON.stringify({Replace:{[path.join(serverDir,'webui_'+name.toLowerCase()+'_contract_test.go')]:extra}}));
    execFileSync('go',['test','-c','-race','-overlay='+overlay,'-o',bin,'.'],{cwd:serverDir,stdio:'inherit'});
  }
  const testName = 'TestWebUI'+name+'Contract';
  const proc = spawn(bin,['-test.run=^'+testName+'$', '-test.timeout=90s', '-test.v'],{cwd:dir,stdio:['pipe','pipe','inherit']});
  const done = new Promise((resolve,reject) => {proc.once('error',reject);proc.once('close',resolve);});
  const output = readline.createInterface({input:proc.stdout});
  const lines = output[Symbol.asyncIterator]();
  const events = [];
  let replies = 0;
  // 只看这个 Go 子进程的运行事件。选择器匹配零项、跳过和仅打印页面日志都不能通过。
  output.on('line', line => {
    if (line === '=== RUN   '+testName) events.push('run');
    if (line.startsWith('--- PASS: '+testName+' (')) events.push('pass');
  });
  let queue = Promise.resolve();
  const call = (op,fields={}) => {
    const task = queue.then(async()=>{
      proc.stdin.write(JSON.stringify({op,...fields})+'\n');
      for (;;) {
        const {done,value} = await lines.next();
        if (done) throw Error('Go 联动进程提前退出');
        if (!value.startsWith('{')) { console.error(value); continue; }
        const data = JSON.parse(value);
        assert(data.contract);
        replies++;
        return data;
      }
    });
    queue = task.catch(()=>{});
    return task;
  };
  return {call, async close() {
    proc.stdin.end();
    assert.equal(await done,0);
    assert.deepEqual(events,['run','pass'],testName);
    assert(replies > 0,'联动未收到 Go 回执 '+testName);
    return testName;
  }};
}

module.exports = async function runContract(name,source,verify) {
  if (process.argv[2] === '--emit-contract-go') {
    process.stdout.write(source);
    return;
  }
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hnc-'+name.toLowerCase()+'-contract-'));
  const html=path.join(dir,'preview.html');
  let worker,browser,completed;
  const finishGo = async () => {
    if (!worker) return;
    const current = worker;
    worker = null;
    completed = await current.close();
  };
  try {
    execFileSync(process.execPath,[path.join(root,'tools/ui_mock/build.js'),html]);
    worker=bridge(dir,name,source);
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    const newMobilePage=()=>browser.newPage({viewport:{width:390,height:844},isMobile:true,hasTouch:true,
      locale:'zh-CN',reducedMotion:'reduce'});
    await verify(await newMobilePage(),html,worker.call,newMobilePage,finishGo);
  } finally {
    try {
      if(browser) await browser.close();
    } finally {
      try { await finishGo(); }
      finally { fs.rmSync(dir,{recursive:true,force:true}); }
    }
  }
  if (process.env.HNC_CONTRACT_RESULT) {
    fs.appendFileSync(process.env.HNC_CONTRACT_RESULT, completed+'\n');
  }
};
