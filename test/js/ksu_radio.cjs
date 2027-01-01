// Exercise the real curl config reader on an isolated Unix socket. Only
// synthetic radio parameters and fake credentials. No TCP listener or device.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const http = require('node:http'), vm = require('node:vm');
const { execFile } = require('node:child_process');
const run = require('node:util').promisify(execFile);

async function verify(dir) {
  const ctx = vm.createContext({window:{},setTimeout,clearTimeout,matchMedia:()=>({})});
  const src = process.argv[2] || path.join(__dirname,'../../webroot/js/core.js');
  vm.runInContext(fs.readFileSync(src,'utf8'), ctx);
  // Linux Unix 套接字名有长度上限。即使临时目录很深，也与 curl 共用同一相对路径。
  const socket = 'radio.sock', previous = process.cwd();
  const seen = [];
  const server = http.createServer((req,res)=>{
    let data='';
    req.setEncoding('utf8');
    req.on('data',s=>{data+=s;});
    req.on('end',()=>{
      seen.push({method:req.method,path:req.url,data,headers:req.headers});
      res.end('{"ok":true}');
    });
  });
  process.chdir(dir);
  try {
    await new Promise((resolve,reject)=>server.once('error',reject).listen(socket,resolve));
  } finally { process.chdir(previous); }
  const secret='01'.repeat(32), token='83'.repeat(16);
  try {
    for (const [endpoint,body] of [
      ['/api/radio/lock',{op:'apply',slot:1,family:'nr_pci',band:78,channel:630048,scs:30,pci:0,token}],
      ['/api/radio/preference',{op:'allow_nr',token}],
      // Even invalid JSON fields cannot add curl options or shell commands.
      ['/api/radio/lock',{op:'invalid',key:"a'\nheader = x-mock:escaped\n$(touch marker)\"\\",token}],
    ]) {
      ctx.execRaw=async command=>{
        const pipe=command.lastIndexOf(' | curl -q ');
        assert(pipe>0);
        const child=command.slice(pipe);
        for(const s of [secret,token,'630048','data-raw','x-mock','X-HNC-Local-Admin']) assert(!child.includes(s));
        const cmd=command.slice(0,pipe)+child.replace('curl -q ', 'curl -q --unix-socket radio.sock ');
        const {stdout,stderr}=await run('/bin/sh',['-c',cmd],{
          cwd:dir,timeout:5000,env:{PATH:'/usr/bin:/bin',HOME:dir}
        });
        assert(!stderr && stdout.endsWith('__HNC_HTTP__200'));
        return {code:0,out:stdout};
      };
      const n=seen.length;
      const answer=await ctx.ksuBridge('POST',endpoint,body,secret,{maxTime:3});
      assert.equal(answer.code,0);
      assert.equal(seen.length,n+1);
      const v=seen[n];
      assert.equal(v.method,'POST');
      assert.equal(v.path,endpoint);
      assert.equal(v.data,JSON.stringify(body));
      assert.equal(v.headers['x-hnc-csrf'],'1');
      assert.equal(v.headers['x-hnc-local-admin'],secret);
      assert(!v.headers['x-mock']);
      assert.deepEqual(fs.readdirSync(dir),['radio.sock']);
    }
    console.log('PASS 本机蜂窝桥接，真实 curl 与独立 Unix 套接字，参数未进入 curl 命令行，无落盘、重发或额外请求');
  } finally { await new Promise(resolve=>server.close(resolve)); }
}
const dir=fs.mkdtempSync(path.resolve(os.tmpdir(),'hnc-radio-bridge-'));
verify(dir).catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>fs.rmSync(dir,{recursive:true,force:true}));
