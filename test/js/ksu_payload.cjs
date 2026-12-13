// node test/js/ksu_payload.cjs [可选压缩后的 core.js]
// 真实 /bin/sh 的 argv、重定向和文件恢复。仅在临时目录执行，将 curl 替换成只写测试文件的桩。
'use strict';
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), vm = require('node:vm');
const source = fs.readFileSync(process.argv[2] || path.resolve(__dirname,'../../webroot/js/core.js'),'utf8');

async function check(dir) {
  const run=path.join(dir,'run'), result=path.join(dir,'result');
  // PATH 中没有真实 curl，不监听端口。文件名均由此测试生成。
  for (const bin of ['mkdir','cat','rm']) fs.symlinkSync('/bin/'+bin,path.join(dir,bin));
  fs.writeFileSync(path.join(dir,'curl'),[
    '#!/bin/sh','set -eu','while [ "$#" -gt 0 ]; do',
    'case "$1" in',
    ' --data-binary) shift; cat "${1#@}" > result; break ;;',
    ' --data-raw) shift; printf "%s" "$1" > result; break ;;',
    'esac','shift','done',
    'printf "%s\\n" \'{"ok":true}\' "__HNC_HTTP__200"'
  ].join('\n'),{mode:0o700});
  const ctx=vm.createContext({window:{},setTimeout,clearTimeout,matchMedia:()=>({})});
  vm.runInContext(source,ctx);
  let maximum=0, total=0, scenario, calls=0, chunks=0;
  ctx.execRaw=async cmd=>{
    const command=cmd.replaceAll('/data/local/hnc/run',run);
    if (command.includes('/data/local/hnc/')) throw Error('禁止使用设备文件系统');
    const bytes=Buffer.byteLength(command)+1;
    maximum=Math.max(maximum,bytes);total+=bytes;
    let actual=command;
    if (command.startsWith('curl ')) {
      if (command.includes('--data-binary')) {
        const parts=fs.readdirSync(run);
        assert.equal(parts.length,1);
        assert.equal(fs.statSync(path.join(run,parts[0])).mode & 0o777,0o600);
      }
      calls++;
      if (scenario==='send') actual='exit 28';
    } else if (command.includes("printf '%s'")) {
      chunks++;
      if (scenario==='append' && chunks===2) actual='exit 1';
      if (scenario==='first' && chunks===1) actual=command.replace("printf '%s'","false '%s'");
    }
    try {
      const out=execFileSync('/bin/sh',['-c',actual],{cwd:dir,env:{PATH:dir},encoding:'utf8',stdio:['ignore','pipe','pipe']});
      return {code:0,out:out.replace(run,'/data/local/hnc/run'),err:''};
    } catch(e) {
      if (e.code==='E2BIG') throw Error('E2BIG · 单个命令参数共 '+bytes+' 字节');
      return {code:e.status||1,out:e.stdout||'',err:e.stderr||e.message};
    }
  };
  const send=async (text,fault='')=>{
    fs.rmSync(result,{force:true});
    scenario=fault;calls=chunks=0;
    const body={files:{'fixture.json':text},sha256:'0'.repeat(64)};
    const r=await ctx.ksuBridge('POST','/api/backup',body,'f'.repeat(64),{timeout:430000,maxTime:425});
    if (fault) {
      assert.notEqual(r.code,0);
      assert.equal(calls,fault==='send'?1:0);
      assert(!fs.existsSync(result));
    } else {
      assert.equal(r.code,0);
      assert.equal(calls,1);
      assert(fs.readFileSync(result).equals(Buffer.from(JSON.stringify(body))), '传出字节发生变化');
    }
    assert.deepEqual(fs.existsSync(run)?fs.readdirSync(run):[],[], '暂存目录残留文件');
  };
  await send('测'.repeat(60000));
  await send("单引号 ' $(echo test) ? ; \\ | "+'a'.repeat(128*1024));
  await send("'".repeat(64000));
  await send('短文本 '+"a'b"+' \n %s');
  const list=['𠀀','你','a',"'",'\n'];
  for (let i=0;i<5;i++) await send('a'.repeat(98304-i-28)+list[i]+('𠀀中文'+"'").repeat(22000));
  const large=('ABC中文𠀀'+"'").repeat(280000);
  await send(large);
  for (const scenario of ['first','append','send']) await send(large,scenario);
  assert(maximum<112*1024,'需保留至少 16KiB 管理器包装余量');
  console.log('PASS 本机 sh 命令参数最大 '+maximum+' 字节，累计 '+total+' 字节。原始文本、代理对和转义无损，三个故障点无残留');
}

const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hnc-ksu-arg-'));
check(dir).catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>fs.rmSync(dir,{recursive:true,force:true}));
