// Test-only transport. Chromium uses minified UI, the actual bridge and curl
// on a private Unix socket. Only /api/radio/preference crosses the ADB pipe.
// No TCP listener and no device selection other than the disposable emulator.
'use strict';
const fs=require('node:fs'), http=require('node:http'), path=require('node:path');
const {spawn,execFile}=require('node:child_process');
const {chromium}=require('playwright-core');
const pausePreview=require('../../test/js/preview_idle.cjs');
const vm=require('node:vm');
const check=(ok,label)=>{if(!ok)throw Error(label)};
async function main(){
  const api=process.argv[2], dir=process.argv[3], html=path.join(dir,'ui.html');
  check(['36','37'].includes(api) && process.env.GITHUB_REF==='refs/heads/codex/kvm-virtual-sim' &&
    process.env.ANDROID_ADB_SERVER_PORT==='5071' && fs.existsSync(html),'invalid setup');
  let failure=false, browser, ready=false;
  const states=[];
  const guest=spawn('adb',['-s','emulator-5578','shell','-T',
    'cd /data/local/tmp/hnc-kvm && HNC_TEST_API='+api+' HNC_AVD_TRIAL=fresh-guest-only HNC_AVD_FAULT=test-browser TMPDIR=$PWD ./hnc.test -test.v -test.run "^TestRadioAVDVirtualTrial$" -test.timeout=165s'],
    {stdio:['pipe','pipe','ignore']});
  const done=new Promise(r=>guest.once('exit',r));
  const lines=require('node:readline').createInterface({input:guest.stdout})[Symbol.asyncIterator]();
  let success=false, passed=false;
  async function next(){
    for(;;){
      const {value:v,done}=await lines.next();
      if(done)return '';
      if(v==='BROWSER_READY')return 'ready';
      if(v.startsWith('BROWSER_JSON '))return v.slice('BROWSER_JSON '.length);
      if(/^BROWSER_STEP \d [a-z_]+ [a-z_]+ readback-ok$/.test(v))console.log(v);
      if(v.includes('Browser and disposable virtual SIM returned to baseline (API '+api+')'))success=true;
      if(v.startsWith('--- PASS: TestRadioAVDVirtualTrial '))passed=true;
      if(/HTTP (state|allow_nr|disable_nr|restore|keep) failed with status [0-9]{3}|step [1-6] unexpected state [a-z_]+|USER or independent cmd phone mismatch|journal mismatch/.test(v))
        console.error(v.slice(v.indexOf('.go:')+4));
    }
  }
  const secret='01'.repeat(32);
  const server=http.createServer(async (req,res)=>{
    try{
      let body='';
      for await(const chunk of req)body+=chunk;
      const h=req.headers, op=JSON.parse(body).op;
      check(req.method==='POST' && req.url==='/api/radio/preference' && h['x-hnc-local-admin']===secret &&
        h['x-hnc-csrf']==='1' && h['content-type']==='application/json','curl contract');
      guest.stdin.write(JSON.stringify({body,csrf:h['x-hnc-csrf'],content:h['content-type'],admin:h['x-hnc-local-admin']})+'\n');
      const json=await next();
      const obj=JSON.parse(json);
      check(obj.ok && obj.preference,'bad response');
      states.push([op,obj.preference.state]);
      console.log('HTTP_OK',op,obj.preference.state);
      res.writeHead(200,{'Content-Type':'application/json'});res.end(json);
    }catch{failure=true;res.writeHead(500);res.end('{}')}
  });
  try {
    check(await next()==='ready','no verified AVD');
    ready=true;
    await new Promise((resolve,reject)=>server.once('error',reject).listen(path.join(dir,'bridge.sock'),resolve));
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    const page=await browser.newPage({viewport:{width:360,height:780},isMobile:true,hasTouch:true,locale:'zh-CN',reducedMotion:'reduce'});
    page.setDefaultTimeout(24000);
    const bad=[];
    await page.route('**/*',route=>{
      if(route.request().url()==='http://localhost/')return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
      bad.push('unexpected request');return route.abort();
    });
    page.on('pageerror',()=>bad.push('page error'));
    // Parse the exact generated curl argv. Never evaluate shell code supplied
    // by a page. Only forward the original two config lines to a fixed socket.
    // The isolated preview intentionally strips the privileged bridge. Load
    // the minified core separately and connect only the preference endpoint.
    const ctx=vm.createContext({window:{},setTimeout,clearTimeout,matchMedia:()=>({})});
    vm.runInContext(fs.readFileSync('webroot/js/core.js','utf8'),ctx);
    ctx.loadSecret=async()=>secret;
    ctx.execRaw=async cmd=>{
      const match=/^printf '%s' '([^']+)' \| curl -q --noproxy '\*' --config - -g -sS --connect-timeout 1 --max-time 21 -w '\\n__HNC_HTTP__%\{http_code\}' -X POST -H 'Content-Type: application\/json' -H 'X-HNC-CSRF: 1' -H 'Cache-Control: no-cache' 'http:\/\/127\.0\.0\.1:8444\/api\/radio\/preference'$/.exec(cmd);
      if(!match){console.error('unexpected curl format');failure=true;throw Error('curl format')}
      const cfg=match[1];
      const fields=cfg.split('\n');
      check(fields.length===3&&fields[2]===''&&fields[0].startsWith('data-raw = "')&&
        fields[1]==='header = "X-HNC-Local-Admin: '+secret+'"','bad config');
      return new Promise((resolve,reject)=>{
        const p=execFile('curl',['-q','--unix-socket','bridge.sock','--noproxy','*','--config','-','-g','-sS','--connect-timeout','1','--max-time','21','-w','\\n__HNC_HTTP__%{http_code}','-X','POST','-H','Content-Type: application/json','-H','X-HNC-CSRF: 1','-H','Cache-Control: no-cache','http://127.0.0.1:8444/api/radio/preference'],
          {cwd:dir,timeout:23000,env:{PATH:'/usr/bin:/bin'}},(e,out)=>e?reject(Error('curl exit')):resolve({code:0,out,err:''}));
        p.stdin.end(cfg);
      });
    };
    await page.exposeFunction('viaKSU',async(method,url,body,opt)=>{
      check(method==='POST' && url==='/api/radio/preference','unexpected endpoint');
      return ctx.bridgeReq(method,url,body,opt);
    });
    await page.goto('http://localhost/');
    await pausePreview(page);
    await page.evaluate(()=>{
      if(!window.__HNC_MOCK_PREVIEW__)throw Error('preview only');
      const old=window.req;
      window.req=function(method,url,body,opt){
        if(url==='/api/radio/preference')return window.viaKSU(method,url,body,opt);
        if(url.startsWith('/api/signal'))return Promise.resolve({available:false});
        return old(...arguments);
      };
      S.signal={available:false};signalSheet();
    });
    const tap=id=>page.locator('#radio-'+id).tap();
    const idle=()=>page.locator('#radio-panel[aria-busy="false"]').waitFor();
    const state=async()=>{
      await idle();check(!failure && states.at(-1)?.join('/')==='state/ready','expected ready');
      check(await page.locator('#radio-try-1').isVisible()&&!await page.locator('#radio-try-2').isVisible(),'wrong slot');
      check(await page.locator('#radio-pref').evaluate(el=>el.scrollWidth<=el.clientWidth+1),'panel overflow');
    };
    await page.locator('#sig-radio').tap();
    await state();
    const initial=states.length;
    await tap('try-1');await tap('cancel');
    check(initial===states.length,'cancel issued a request');
    const confirm=async(id,op,expected)=>{
      const n=states.length;
      await tap(id);
      await page.locator('#radio-confirm').waitFor();
      check(n===states.length,'request before consent');
      await tap('confirm');await idle();
      check(!failure&&states.length===n+1&&states[n].join('/')===op+'/'+expected,'state '+op);
    };
    for(const [op,action,result] of [['disable_nr','keep','kept'],['allow_nr','restore','restored'],['allow_nr','keep','kept']]){
      await confirm('try-1',op,'trial');
      await confirm(action,action,result);
      await tap('state');await state();
    }
    check(!failure && !bad.length,'browser errors');
    guest.stdin.end('END\n');
    check(await next()==='' && await done===0 && success && passed,'incomplete teardown');
    console.log('PASS KVM mobile WebUI virtual SIM API '+api+' six actions and original USER mask');
  }finally{
    if(browser)await browser.close();
    server.close();
    if(ready&&!guest.stdin.destroyed)guest.stdin.end();
    if(guest.exitCode===null)guest.kill();
  }
}
main().catch(e=>{console.error('Browser trial failed at',String(e.stack).split('\n').filter(s=>s.includes('browser.cjs:')).slice(0,2).join(' '));process.exitCode=1});
