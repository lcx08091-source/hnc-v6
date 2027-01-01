// node test/js/merge_contract.cjs [后端仓库根目录]
// Chromium 触控 + Go httptest。真实配置/别名/归档存储，规则通过仓库已有 fakeMergeOps 执行。
// 仅临时目录，不联网，不执行设备命令。断链、过期回包和内容不符在传输层单独注入。
'use strict';
const pausePreview = require('./preview_idle.cjs');
const assert=require('node:assert/strict'),runContract=require('./ui_contract.cjs');
const source=String.raw`package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestWebUIMergeContract(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	input := bufio.NewScanner(os.Stdin)
	output := json.NewEncoder(os.Stdout)
	var dir string
	var s *server
	var ops *fakeMergeOps
	for input.Scan() {
		var in struct{ Op, Method, Path, Body, CSRF, ContentType, Scenario string }
		if err := json.Unmarshal(input.Bytes(), &in); err != nil { t.Fatal(err) }
		out := map[string]any{"contract": true}
		switch in.Op {
		case "reset":
			dir, s, ops = mmFixture(t)
			f := loadMacMergeFile(dir)
			f.Bootstrapped = true
			f.Profiles[mmOld] = &macProfile{FirstSeen:1, LastSeen:2, DHCPName:"Xiaoming-Mi-10"}
			f.Profiles[mmNew] = &macProfile{FirstSeen:3, LastSeen:4, New:true}
			f.Suggestions[mmNew] = []macMergeCand{{OldMAC:mmOld, Score:90}}
			if err := saveMacMergeFile(dir, f); err != nil { t.Fatal(err) }
			if in.Scenario == "conflict" {
				names := mmRead(t,dir,"data/device_names.json")
				names[mmNew] = "另一台手机"
				mmWrite(t,dir,"data/device_names.json",names)
			}
			out["from"], out["to"] = mmOld, mmNew
		case "stack":
			const extra = "02:00:11:22:33:44"
			result := dispatchAction(s, "device_merge", map[string]string{"from_mac":extra, "to_mac":mmNew}, false)
			if !result.OK { t.Fatal(result) }
			out["latest"] = extra
		case "review":
			f := loadMacMergeArchives(dir)
			if len(f.Archives)!=1 { t.Fatal("missing archive") }
			f.Archives[0].AutoTarget = ""
			raw,err := json.Marshal(f)
			if err!=nil { t.Fatal(err) }
			filterWrite(t,macMergeArchivesPath(dir),string(raw))
			filterWrite(t,rmacStatePath(dir),"{\"guarded\":{\""+mmOld+"\":{}}}")
			filterWrite(t,rmacPolicyPath(dir),"{")
		case "restart":
			s = newServer(dir)
		case "request":
			req := httptest.NewRequest(in.Method,in.Path,strings.NewReader(in.Body))
			req.Header.Set("X-HNC-CSRF",in.CSRF)
			req.Header.Set("Content-Type",in.ContentType)
			req.RemoteAddr = "127.0.0.1:4100"
			w := httptest.NewRecorder()
			if in.Method == http.MethodGet {
				switch in.Path {
				case "/api/mac_merge": s.apiMacMerge(w,req)
				case "/api/devices": s.apiDevices(w,req)
				case "/api/app_limits": s.apiAppLimits(w,req)
				default: t.Fatal("unexpected read")
				}
			} else {
				var a actionReq
				if in.Path!="/api/action" || in.Method!=http.MethodPost || json.Unmarshal([]byte(in.Body), &a)!=nil ||
					(a.Action!="device_merge" && a.Action!="device_unmerge") || a.Params["from_mac"]!=mmOld || a.Params["to_mac"]!=mmNew {
					t.Fatal("unexpected request")
				}
				macMergeFailStep = ""
				ops.failOn = map[string]bool{}
				switch in.Scenario {
				case "partial": ops.failOn["rule_clear "+mmOld]=true
				case "split-fail": ops.failOn["persist_offline_rule "+mmOld]=true
				case "rollback-fail":
					macMergeFailStep = "device_names"
					ops.failOn["rule_clear "+mmNew]=true
				}
				s.handleAction(w,req)
			}
			out["status"],out["body"]=w.Code,w.Body.String()
		default: t.Fatal("unexpected operation")
		}
		if err:=output.Encode(out);err!=nil { t.Fatal(err) }
	}
	if err:=input.Err();err!=nil { t.Fatal(err) }
}
`;

async function verify(page,html,call) {
  const base='http://localhost',errors=[],writes=[],reads=[];
  let scenario,hold,release;
  page.setDefaultTimeout(9000);
  page.on('pageerror',e=>errors.push(String(e)));
  await page.route('**/*',async route=>{
    const req=route.request(),endpoint=req.url().slice(base.length),method=req.method(),mode=scenario;
    if(req.url()===base+'/')return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    if(!req.url().startsWith(base+'/api/')) { errors.push('未预期的请求 '+req.url());return route.abort(); }
    const headers=req.headers(),answer=await call('request',{method,path:endpoint,body:req.postData()||'',
      csrf:headers['x-hnc-csrf'],contentType:headers['content-type'],scenario:mode});
    const r=JSON.parse(answer.body);
    if(method==='POST'){
      writes.push({mode,status:answer.status,r,body:req.postDataJSON()});
      if(mode==='drop')return route.abort('failed');
      if(mode==='legacy'){delete r.status;delete r.steps;}
      if(mode==='wait-post')await hold();
    } else {
      reads.push(endpoint);
      if(endpoint==='/api/mac_merge'){
        if(mode==='wait-read')await hold();
        if(mode==='fail-read')return route.fulfill({status:503,json:{ok:false,error:'unavailable',detail:'别名不可读'}});
        if(mode==='mismatch'){r.aliases={};r.merged_list=[];}
        if(mode==='ambiguous'){
          const [record]=r.suggestions;
          r.aliases={[record.old_mac]:record.new_mac,'02:00:11:22:33:44':record.new_mac};
        }
        if(mode==='cycle'){
          const [record]=r.suggestions;
          r.aliases={[record.old_mac]:record.new_mac,[record.new_mac]:record.old_mac};
        }
      }
      if(mode==='rules-damaged' && endpoint==='/api/devices')r.rules_available=false;
    }
    return route.fulfill({status:answer.status,json:r});
  });
  await page.addInitScript(()=>{window.testFetch=window.fetch.bind(window);});
  await page.goto(base+'/');
  await pausePreview(page);
  await page.evaluate(async()=>{
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('仅允许隔离预览');
    await api._q;
    const fake=req,show=toast;
    window.fetch=window.testFetch;window.notices=[];
    window.toast=function(text,tone){notices.push([text,tone]);return show(...arguments);};
    window.req=function(method,url,body,opt){
      if(['/api/mac_merge','/api/devices','/api/app_limits'].includes(url) ||
        (url==='/api/action' && ['device_merge','device_unmerge'].includes(body.action)))return fetchReq(method,url,body,opt);
      return fake(...arguments);
    };
    S.page='devices';S.encdns=null;
  });
  let pair;
  const reset=async mode=>{
    scenario=mode;
    pair=await call('reset',{scenario});
    await page.evaluate(async p=>{
      window.pair=p;notices=[];closeSheet(0);
      await Promise.all([loadDevices(),loadAppLimits(),loadMacMerge()]);renderDevList(false);
      if(S.mm?.suggestions?.[0]?.new_mac!==p.to) throw Error('建议未载入');
      mergeSheet(p.to,p.from);
    },pair);
  };
  const tap=async selector=>{
    const b=page.locator(selector);
    await b.evaluate(e=>e.scrollIntoView({block:'center',behavior:'instant'}));await b.tap();
  };
  const completed=async (count,expected,tone)=>{
    await page.waitForFunction(()=>notices.length && !api.syncBusy && !S.busy[pair.from] && !S.busy[pair.to]);
    const result=await page.evaluate(()=>({notices,alias:S.mm?.aliases?.[pair.from],kind:document.getElementById('sheet').dataset.kind}));
    assert.equal(writes.length,count);
    assert.match(result.notices.at(-1)[0],expected);
    assert.equal(result.notices.at(-1)[1],tone);
    return result;
  };
  const submit=async (mode,expected,tone,selector='#mm-yes')=>{
    scenario=mode;
    const before=writes.length,r0=reads.length;
    await page.evaluate(()=>{notices=[];});await tap(selector);
    const r=await completed(before+1,expected,tone);
    for (const endpoint of ['/api/devices','/api/app_limits','/api/mac_merge'])assert(reads.slice(r0).includes(endpoint),endpoint+' 未回读');
    return r;
  };
  const split=async()=>{
    await page.evaluate(()=>sheetSettled());
    await page.evaluate(()=>unmergeSheet(pair.to,pair.from));
    await page.waitForSelector('#mm-unmerge-ok');
  };
  await reset('partial');
  let r=await submit('partial',/合并.*已保存.*(待核验|未完成).*rule_clear/,'warn');
  assert.equal(writes.at(-1).r.status,'partial');assert.equal(r.alias,pair.to);
  await call('restart');await split();
  r=await submit('split-fail',/拆分.*(未核实|未完成).*原绑定/,'err','#mm-unmerge-ok');
  assert.equal(writes.at(-1).r.steps.config,'unknown');assert.equal(r.alias,pair.to);
  await split();
  r=await submit('repaired',/已拆分.*别名/,'ok','#mm-unmerge-ok');
  assert.equal(r.alias,undefined);assert.equal(writes.at(-1).r.status,'applied');
  console.log('PASS 旧规则未清理显示部分提交，重建服务后拆分出错保留别名与归档，明确重试可成功');
  await reset('ok');
  assert.match(await page.locator('#sheet-body').textContent(),/历史建议.*手动确认/);
  assert.match(await page.evaluate(()=>mergeScoreTxt({score:100,manual_review:true})),/100 分.*需人工确认/);
  await submit('ok',/已合并.*别名/,'ok');
  const {latest}=await call('stack'),count=writes.length;
  await page.evaluate(()=>sheetSettled());
  await page.evaluate(()=>unmergeSheet(pair.to,pair.from));
  await page.waitForSelector('#mm-latest');
  assert((await page.locator('#sheet-body').textContent()).includes('请先拆分 '+latest));
  assert((await page.evaluate(()=>mergeSettingsHtml())).includes('请先拆分 '+latest));
  assert.equal(await page.locator('#mm-unmerge-ok').count(),0);
  await tap('#mm-latest');await page.waitForSelector('#mm-unmerge-ok');
  assert((await page.locator('#sheet-body').textContent()).includes(latest));
  assert.equal(writes.length,count);
  console.log('PASS 历史与相近建议提示手动确认，乱序拆分只引导查看最后一笔，不代替用户提交');
  await reset('rollback-fail');
  r=await submit('rollback-fail',/回滚.*未核实/,'err');
  assert.equal(writes.at(-1).r.steps.rollback,'failed');assert.equal(r.alias,undefined);
  await reset('conflict');
  const old=writes.length;
  await tap('#mm-yes');await page.waitForSelector('#cf-ok');
  assert.equal(writes.at(-1).status,409);
  assert.equal(writes.length,old+1);
  await tap('#cf-ok');
  r=await completed(old+2,/已合并.*别名/,'ok');
  assert.equal(writes.at(-1).body.params.force,'true');assert.equal(r.alias,pair.to);
  await call('review');await split();
  assert.match(await page.locator('#sheet-body').textContent(),/手动核对.*覆盖合并后/);
  assert.match(await page.evaluate(()=>mergeSettingsHtml()),/自动继承已暂停.*旧版保护记录.*需手动核对/);
  await page.evaluate(()=>closeSheet(0));
  assert.equal(await page.evaluate(()=>doMerge(pair.to,pair.from,'旧设备',false)),false);
  assert.equal(writes.at(-1).status,409);assert.equal(await page.locator('#cf-ok:visible').count(),0);
  console.log('PASS 回滚失败不报成功，仅可覆盖的设置冲突弹二次确认，重复合并不会误提示强制覆盖');
  for(const [mode,reason] of [['drop',/回执.*(未确认|中断).*别名.*(已更新|已绑定)/],
    ['mismatch',/别名.*不一致/],['fail-read',/别名.*(不可用|未核实)/],['legacy',/旧版.*未核验/],
    ['rules-damaged',/规则.*(不可用|未核实)/]]){
    await reset('ok');r=await submit(mode,reason,'warn');
    assert.equal(writes.at(-1).r.status,mode==='legacy'?undefined:'applied');
    if(mode==='fail-read')assert.match(await page.evaluate(()=>mergeSettingsHtml()),/别名不可读.*mm-retry/);
  }
  console.log('PASS 断链仅回读一次，回读不一致、不可用、旧回执与规则缺失均保守呈现');
  const wait=async mode=>{
    let entered;
    const held=new Promise((res,rej)=>{
      const timer=setTimeout(()=>rej(Error('未收到 '+mode+' 请求')),9000);
      entered=()=>{clearTimeout(timer);res();};
    });
    hold=()=>new Promise(res=>{release=res;entered();});
    scenario=mode;
    return {held};
  };
  for(const mode of ['wait-post','wait-read']){
    await reset('ok');
    const n=writes.length,{held}=await wait(mode);
    await tap('#mm-yes');await held;
    assert.deepEqual(await page.evaluate(async()=>{
      const before=[!!S.busy[pair.to],!!S.busy[pair.from]];
      const second=await doUnmerge(pair.to,pair.from,'旧设备');
      sheet('<h3>其他设备</h3>',{kind:'elsewhere'});
      return [...before,second];
    }),[true,true,false]);
    release();r=await completed(n+1,/已合并.*别名/,'ok');assert.equal(r.kind,'elsewhere');
  }
  await reset('ok');
  const {held}=await wait('wait-read');
  await page.evaluate(()=>{window.slow=loadMacMerge();});await held;
  scenario='fail-read';await page.evaluate(()=>loadMacMerge());release();
  assert.match(await page.evaluate(async()=>{await slow;return mergeSettingsHtml();}),/别名不可读/);
  scenario='ambiguous';
  await page.evaluate(()=>unmergeSheet(pair.to,''));
  assert.match(await page.locator('#sheet-body').innerText(),/未找到唯一/);
  assert.equal(await page.locator('#mm-unmerge-ok').count(),0);
  scenario='cycle';
  await page.evaluate(()=>unmergeSheet(pair.to,pair.from));
  assert.match(await page.locator('#sheet-body').innerText(),/相互指向/);
  assert.equal(await page.locator('#mm-unmerge-ok').count(),0);
  scenario='ok';
  await page.evaluate(()=>loadMacMerge());
  assert.deepEqual(errors,[]);
  console.log('PASS 提交与回读期间双端互斥，旧回执不关闭新弹层，过期成功不会覆盖后续读取失败，GET '+reads.length+'，POST '+writes.length);
}
runContract('Merge',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
