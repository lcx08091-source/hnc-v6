// node test/js/alert_contract.cjs [后端仓库根目录]
// 不监听端口。Playwright 只放行告警 GET/POST 到 httptest，其他业务接口由隔离预览提供。
// Go overlay 仅在临时目录中编译。使用真实的 API 处理函数、落盘、检测器读取与手动故障注入。
// 这里不覆盖外层鉴权中间件、Android 权限或设备通知投递。
'use strict';
const pausePreview = require('./preview_idle.cjs');
const assert = require('node:assert/strict');
const runContract = require('./ui_contract.cjs');

const source = String.raw`package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hnc.io/dpid/alert"
)

func TestWebUIAlertContract(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"etc", "data", "logs", "run"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	initServer := func() *http.ServeMux {
		s := newServer(dir)
		mux := http.NewServeMux()
		mux.HandleFunc("/api/action", s.handleAction)
		mux.HandleFunc("/api/alert_config", s.apiAlertConfig)
		return mux
	}
	mux := initServer()
	file := alertConfigPath(dir)
	var backup []byte
	input := bufio.NewScanner(os.Stdin)
	output := json.NewEncoder(os.Stdout)
	for input.Scan() {
		var in struct{ Op, Method, Path, Body, CSRF, ContentType string }
		if err := json.Unmarshal(input.Bytes(), &in); err != nil {
			t.Fatal(err)
		}
		out := map[string]any{"contract": true}
		switch in.Op {
		case "restart":
			mux = initServer()
		case "legacy":
			data := "{\"enabled\":true,\"monthly_quota\":{\"enabled\":true,\"limit_bytes\":5368709,\"warn_at_pct\":80},\"anomaly_traffic\":{\"enabled\":true,\"ratio_threshold\":3,\"min_bytes\":1234567},\"unknown_device\":{\"enabled\":true,\"quiet_hour_start\":23,\"quiet_hour_end\":7,\"min_interval_sec\":75},\"future\":{\"id\":9007199254740993}}"
			if err := os.WriteFile(file, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
		case "corrupt":
			var err error
			backup, err = os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(file, []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
		case "restore":
			if len(backup) == 0 {
				t.Fatal("missing backup")
			}
			if err := os.WriteFile(file, backup, 0600); err != nil {
				t.Fatal(err)
			}
		case "read":
		case "request":
			if in.Path == "/api/action" && in.Method == http.MethodPost {
				var a actionReq
				if json.Unmarshal([]byte(in.Body), &a) != nil || a.Action != "alert_config_set" {
					t.Fatal("unexpected action")
				}
			} else if in.Path != "/api/alert_config" || in.Method != http.MethodGet {
				t.Fatal("unexpected path")
			}
			req := httptest.NewRequest(in.Method, in.Path, strings.NewReader(in.Body))
			req.RemoteAddr = "127.0.0.1:4100"
			req.Header.Set("X-HNC-CSRF", in.CSRF)
			req.Header.Set("Content-Type", in.ContentType)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			out["status"], out["body"] = w.Code, w.Body.String()
		default:
			t.Fatal("unexpected operation")
		}
		if b, err := os.ReadFile(file); err == nil {
			out["raw"] = string(b)
			stat, err := os.Stat(file)
			if err != nil {
				t.Fatal(err)
			}
			out["mode"] = int(stat.Mode().Perm())
		}
		out["detector"] = alert.LoadConfig(file)
		if err := output.Encode(out); err != nil {
			t.Fatal(err)
		}
	}
	if err := input.Err(); err != nil {
		t.Fatal(err)
	}
}
`;

async function verify(page, html, call) {
  const base = 'http://localhost', errors=[], writes=[];
  let reads = 0, duringSave, dropRead;
  page.setDefaultTimeout(10000);
  page.on('pageerror',e=>errors.push(String(e)));
  await page.route('**/*', async route => {
    const req=route.request(), url=req.url();
    if (url===base+'/') return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    if (![base+'/api/alert_config',base+'/api/action'].includes(url)) {
      errors.push('非法测试请求 ' + url);
      return route.abort();
    }
    const method=req.method(), headers=req.headers();
    const data=await call('request',{method,path:url.slice(base.length),body:req.postData()||'',
      csrf:headers['x-hnc-csrf'],contentType:headers['content-type']});
    if (method==='GET') {
      reads++;
      if (dropRead) {
        dropRead=false;
        return route.fulfill({status:503,json:{error:'回读中断'}});
      }
      if (data.status===200) assert.deepEqual(JSON.parse(data.body),data.detector);
    } else {
      assert.equal(headers['x-hnc-csrf'],'1');
      writes.push({params:req.postDataJSON().params,status:data.status});
      if (duringSave) {
        const edit=duringSave;
        duringSave=null;
        if (await edit()==='drop') return route.fulfill({status:503,json:{error:'写回执中断'}});
      }
    }
    return route.fulfill({status:data.status,body:data.body,contentType:'application/json'});
  });
  await page.addInitScript(()=>{window.testFetch=window.fetch.bind(window);});
  await page.goto(base+'/');
  await pausePreview(page);
  await page.evaluate(async()=>{
    if(!window.__HNC_MOCK_PREVIEW__)throw Error('仅允许隔离预览');
    await api._q;
    const local=req;
    window.fetch=window.testFetch;
    window.req=function(method,url,body,opt) {
      if (url==='/api/alert_config' || (url==='/api/action' && body.action==='alert_config_set')) return fetchReq(method,url,body,opt);
      return local(...arguments);
    };
    S.alertCfg=null;
    go('settings');
    // 展开后首个触摸立即保存，防止触摸命中按钮、合成 click 却落到相邻输入框。
    window.aaSaveTargets=[];
    for (const type of ['pointerdown','click']) {
      document.addEventListener(type,e=>{
        if (e.target.closest('[data-act="aa-save"]')) aaSaveTargets.push(type);
      },true);
    }
  });
  await page.waitForFunction(()=>S.alertCfg && S.alertCfg.monthly_quota && !S.alertCfgError);
  const open = async k => {
    const card=page.locator('[data-foldkey="'+k+'"]');
    const header=card.locator('[data-key="'+k+'"]').first();
    if (!await card.evaluate(el=>el.classList.contains('open'))) await header.tap();
    return card;
  };
  const refresh=()=>page.evaluate(async()=>{await loadAlertConfig().catch(()=>{});renderSettings(false);});
  const submit=async (button,count=1)=>{
    const before=writes.length;
    const completed=page.waitForResponse(r=>r.url()===base+'/api/action');
    await button.tap();
    await completed;
    await page.waitForFunction(()=>!document.querySelector('[data-foldkey="scard-alert"] [aria-busy="true"]'));
    assert.equal(writes.length,before+count);
    const disk=await call('read');
    assert.equal(disk.mode,0o600);
    return {disk, ...writes.at(-1)};
  };
  const alarm=await open('scard-alert');
  const aq=await open('aq');
  const gb=aq.locator('#aq-gb'), pct=aq.locator('#aq-pct');
  const aqOn=aq.locator('[data-set="aq"]');
  for (const [text,bytes] of [['0.01',10737418],['0.09',96636764],['1.25',1342177280]]) {
    await gb.fill(text); await pct.fill('88');
    const result=await submit(text==='0.01' ? aqOn : aq.locator('[data-act="aq-save"]'));
    assert.equal(result.status,200);
    assert.deepEqual(result.params,{enabled:'true',section:'monthly_quota',limit_gb:text,warn_pct:'88'});
    assert.equal(result.disk.detector.monthly_quota.limit_bytes,bytes);
    await call('restart'); await refresh();
    assert.equal(await page.evaluate(()=>S.alertCfg.monthly_quota.limit_bytes),bytes);
    assert.equal(await gb.inputValue(),text);
    assert.equal(await aqOn.getAttribute('aria-checked'),'true');
  }
  console.log('PASS 真实告警写入、0600 文件、检测器和重建服务后额度一致');
  const saveQuota=aq.locator('[data-act="aq-save"]');
  await gb.fill('12'); await pct.fill('77');
  duringSave=async()=>{await gb.fill('15'); await pct.fill('82');};
  const first=await submit(saveQuota);
  duringSave=null;
  assert.equal(first.disk.detector.monthly_quota.limit_bytes,12*1073741824);
  assert.equal(first.disk.detector.monthly_quota.warn_at_pct,77);
  assert.deepEqual([await gb.inputValue(),await pct.inputValue()],['15','82']);
  const next=await submit(saveQuota);
  assert.deepEqual(next.params,{section:'monthly_quota',enabled:'true',limit_gb:'15',warn_pct:'82'});
  assert.equal(next.disk.detector.monthly_quota.limit_bytes,15*1073741824);
  assert.equal(next.disk.detector.monthly_quota.warn_at_pct,82);
  console.log('PASS 告警保存时修改容量再移焦修改百分比，两项新输入都能保存');
  for (const mode of ['drop','retry','toggle']) {
    await gb.fill('13'); await pct.fill('76');
    duringSave=async()=>{
      await gb.fill('33'); await pct.fill('89');
      if (mode==='retry') dropRead=true;
      if (mode==='toggle') await aqOn.tap();
      return mode;
    };
    await submit(saveQuota,mode==='toggle'?2:1);
    if (mode==='retry') {
      await alarm.locator('[data-act="alert-retry"]').tap();
      await gb.waitFor();
    }
    const saved=(await call('read')).detector.monthly_quota;
    assert.equal(saved.limit_bytes,13*1073741824);
    assert.equal(saved.enabled,mode!=='toggle');
    assert.deepEqual([await gb.inputValue(),await pct.inputValue()],['33','89'],mode);
    const again=await submit(saveQuota);
    assert.deepEqual(again.params,{section:'monthly_quota',enabled:'true',limit_gb:'33',warn_pct:'89'});
  }
  console.log('PASS 写回执丢失、回读失败后重试及关闭告警均保留新阈值');
  const an=await open('aa');
  assert.equal(await an.locator('#aa-mb').inputValue(),'52');
  await an.locator('#aa-mb').fill('0');
  const zero=await submit(an.locator('[data-act="aa-save"]'));
  assert.deepEqual(await page.evaluate(()=>window.aaSaveTargets),['pointerdown','click']);
  assert.equal(zero.status,200); assert.equal(zero.disk.detector.anomaly_traffic.min_bytes,0);
  const ud=await open('ud');
  assert.equal(await ud.locator('#ud-qs').inputValue(),'23');
  assert.equal(await ud.locator('#ud-qe').inputValue(),'7');
  assert.equal(await ud.locator('#ud-iv').inputValue(),'30');
  const off=await submit(alarm.locator('[data-set="amaster"]'));
  assert.equal(off.status,200); assert.equal(off.disk.detector.enabled,false);
  assert.equal(off.disk.detector.anomaly_traffic.min_bytes,0);
  console.log('PASS 默认 52 MiB、显式 0 MB、23 至 7 点、1800 秒及总开关');
  await call('legacy'); await refresh();
  for (const [section,k] of [['monthly_quota','aq'],['anomaly_traffic','aa'],['unknown_device','ud']]) {
    const sw=alarm.locator('[data-set="'+k+'"]');
    for (const enabled of [false,true]) {
      const changed=await submit(sw);
      assert.equal(changed.status,200); assert.deepEqual(changed.params,{section,enabled:String(enabled)});
      assert.equal(changed.disk.detector[section].enabled,enabled);
      assert.equal(changed.disk.detector.monthly_quota.limit_bytes,5368709);
      assert.equal(changed.disk.detector.anomaly_traffic.min_bytes,1234567);
      assert.equal(changed.disk.detector.unknown_device.min_interval_sec,75);
      assert.match(changed.disk.raw,/9007199254740993/);
    }
  }
  console.log('PASS 三种开关保留旧版非整单位阈值、75 秒与未知大整数字段');
  await call('corrupt');
  const damaged=await submit(alarm.locator('[data-set="amaster"]'));
  assert(damaged.status>=400); assert.equal(damaged.disk.raw,'{');
  const retry=alarm.locator('[data-act="alert-retry"]');
  await retry.waitFor();
  assert.equal(await alarm.locator('[data-set="amaster"]').count(),0);
  const count=writes.length;
  await call('restore'); await retry.tap();
  await alarm.locator('[data-set="amaster"]').waitFor();
  assert.equal(writes.length,count);
  assert.deepEqual(await page.evaluate(()=>S.alertCfg),(await call('read')).detector);
  assert.deepEqual(errors,[]);
  console.log('PASS 损坏时拒写、未替换原数据、恢复后只读，GET',reads,'POST',writes.length);
}

runContract('Alert',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
