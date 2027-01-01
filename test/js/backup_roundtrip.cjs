// node test/js/backup_roundtrip.cjs
// 在临时目录运行实际管理器保存命令，PATH 只有本地工具和读写夹具的假 curl。
'use strict';
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const vm = require('node:vm'), assert = require('node:assert/strict');
const {spawnSync} = require('node:child_process');
const read = file => fs.readFileSync(path.resolve(__dirname, '../../webroot/js', file), 'utf8');
const core = read('core.js'), settings = read('settings_panel.js');
const section = settings.slice(settings.indexOf('function setVaultSyncMeta('), settings.indexOf('function setVaultOpenImportSheet('));
const receipt = '{"ok":true,"restored_count":1,"dataplane_reloaded":true}';

async function run(manager, raw, next, scenario="") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hnc-vault-'));
  const download = path.join(dir, 'Download'), runDir = path.join(dir, 'run');
  try {
    for (const file of ['cat','mkdir','rm','mv']) fs.symlinkSync('/bin/'+file, path.join(dir, file));
    fs.writeFileSync(path.join(dir, 'curl'), [
      '#!/bin/sh', 'set -eu', 'out=""', 'while [ "$#" -gt 0 ]; do', 'case "$1" in',
      ' -o) shift; out=$1 ;;',
      ' --data-raw) shift; printf "%s" "$1" > posted ;;',
      ' --data-binary) shift; cat "${1#@}" > posted ;;',
      'esac', 'shift', 'done',
      'if [ -e posted ]; then printf "%s\\n" "$RECEIPT" "__HNC_HTTP__200"; exit 0; fi',
      'if [ -z "$out" ]; then cat source; printf "\\n__HNC_HTTP__200"; exit 0; fi',
      'cat source > "$out"',
      'case "$SCENARIO" in',
      '  redirect) printf "HTTP/1.1 302 Found\\r\\n\\r\\n\\n__HNC_HTTP__302"; exit 0 ;;',
      '  failed) printf "HTTP/1.1 200 OK\\r\\n\\r\\n\\n__HNC_HTTP__200"; exit 23 ;;',
      '  legacy) printf "HTTP/1.1 200 OK\\r\\n\\r\\n\\n__HNC_HTTP__200"; exit 0 ;;',
      '  refresh) if [ "$READS" = 1 ]; then printf "HTTP/1.1 401 Unauthorized\\r\\n\\r\\n\\n__HNC_HTTP__401"; exit 22; fi ;;',
      'esac',
      'printf "HTTP/1.1 200 OK\\r\\nX-Hnc-Backup-Sha256: %s\\r\\nX-Hnc-Backup-Count: %s\\r\\n\\r\\n\\n__HNC_HTTP__200" "$SHA" "$COUNT"'
    ].join('\n'), {mode:0o700});
    let reads=0, blob, posted;
    const messages=[], expected=JSON.parse(raw);
    const ctx=vm.createContext({window:{}, Blob, AbortController, setTimeout:(f,n)=>setTimeout(f,n).unref(), clearTimeout, matchMedia:()=>({})});
    vm.runInContext(core,ctx);
    Object.assign(ctx,{
      KSU:manager, HNC_UI_VER:'test', S:{page:'test'}, SET_VAULT:{}, num:Number, esc:String,
      toast:msg=>messages.push(msg), confirmSheet:async()=>true, loadSecret:async()=>'',
      URL:{createObjectURL:b=>{blob=b;return 'blob:fixture'}, revokeObjectURL(){}},
      document:{body:{appendChild(){}},createElement:()=>({click(){},remove(){}})},
      fetch:async(url,init)=>{
        assert.equal(url,'/api/backup');
        if(init.method==='POST') posted=init.body;
        return {ok:true,status:200,text:async()=>init.method==='POST'?receipt:reads++?next:raw};
      },
      execRaw:async cmd=>{
        const local=cmd.replaceAll('/sdcard/Download',download).replaceAll('/data/local/hnc/run',runDir);
        assert(!local.includes('/sdcard/')&&!local.includes('/data/local/'));
        if(cmd.includes('/api/backup') && !cmd.includes('-X POST')) {
          fs.writeFileSync(path.join(dir,'source'),reads++?next:raw);
        }
        const source=JSON.parse(fs.readFileSync(path.join(dir,'source'),'utf8'));
        const r=spawnSync('/bin/sh',['-c',local],{cwd:dir,encoding:'utf8',timeout:3000,
          env:{PATH:dir,SCENARIO:scenario,READS:String(reads),RECEIPT:receipt,SHA:source.sha256,COUNT:String(source.file_count)}});
        if(r.error) throw r.error;
        return {code:r.status,out:r.stdout.replace(runDir,'/data/local/hnc/run'),err:r.stderr};
      }
    });
    vm.runInContext(section,ctx);
    if (scenario) {
      ctx.setVaultSyncMeta('old',7,null);
      const save=ctx.setVaultManagerSave('fixture.json',false);
      if(scenario==='legacy'||scenario==='refresh') {
        await save;
        assert.deepEqual(fs.readdirSync(download),['fixture.json']);
        assert.equal(reads,scenario==='legacy'?1:2);
        assert.equal(ctx.SET_VAULT.lastCount,scenario==='legacy'?0:JSON.parse(next).file_count);
        assert.equal(ctx.SET_VAULT.lastSha,scenario==='legacy'?'':JSON.parse(next).sha256);
        assert.equal(fs.readFileSync(path.join(download,'fixture.json'),'utf8'),scenario==='legacy'?raw:next);
      } else {
        await assert.rejects(save);
        assert.deepEqual(fs.readdirSync(download),[],'下载失败后不应留下临时或正式文件');
        assert.deepEqual(messages,[]);
      }
      return;
    }
    await ctx.setVaultExport();
    assert.equal(reads,1,'导出只能读取同一份快照');
    let saved;
    if(manager) {
      const names=fs.readdirSync(download);
      assert.equal(names.length,1,messages.join('\n'));
      assert.match(names[0],/^hnc-backup-.*\.json$/);
      saved=fs.readFileSync(path.join(download,names[0]),'utf8');
    } else {
      assert(blob,messages.join('\n'));
      saved=await blob.text();
    }
    assert(saved===raw,'下载文件改写了原始 JSON');
    assert.equal(ctx.SET_VAULT.lastCount,expected.file_count);
    assert.equal(ctx.SET_VAULT.lastSha,expected.sha256);
    assert(messages[0].includes(expected.sha256.slice(0,8)), messages.join('\n'));
    assert(await ctx.setVaultConfirmAndRestore(ctx.setVaultParseBundle(saved),'备份文件'), messages.join('\n'));
    if(manager) posted=fs.readFileSync(path.join(dir,'posted'),'utf8');
    assert(posted===raw,'恢复时重新序列化了快照');
    return posted;
  } finally {fs.rmSync(dir,{recursive:true,force:true});}
}

async function test() {
  if(process.argv[2]==='--stdio') {
    const {a,b}=JSON.parse(fs.readFileSync(0,'utf8'));
    process.stdout.write(JSON.stringify({browser:await run(false,a,b),manager:await run(true,a,b)}));
    return;
  }
  for(const manager of [false,true]) for(const rate of ['8','8.0','8.50']) {
    const text=rate==='8.50'?'长文本'.repeat(15000):"短文本'含单引号";
    const raw='{"files":{"templates.json":{"下行":{"down_mbps":'+rate+',"large":9007199254740993,"note":"'+text+'"}}},"file_count":1,"sha256":"'+'a'.repeat(64)+'"}\n';
    const next=JSON.stringify({files:{'templates.json':{},'device_names.json':{}},file_count:2,sha256:'b'.repeat(64)});
    await run(manager,raw,next);
    if(manager && rate==='8') for(const scenario of ['failed','redirect','legacy','refresh']) await run(true,raw,next,scenario);
  }
  console.log('PASS 浏览器与管理器只取一次备份，整数、小数、尾零、大整数及分段回传原文均未变化');
}
test().catch(e=>{console.error(e);process.exitCode=1;});
