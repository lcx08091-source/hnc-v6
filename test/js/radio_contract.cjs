// node test/js/radio_contract.cjs [后端仓库根目录]
// Chromium 触控 → Go 蜂窝 API。评估缓存、建连、系统设置与临时偏好均由设备替身提供。
// 所有请求经标准输入传给 httptest，绝不外连、切网或触碰实际电话服务。
'use strict';
const assert = require('node:assert/strict');
const pausePreview = require('./preview_idle.cjs');
const runContract = require('./ui_contract.cjs');

const source = String.raw`package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc_httpd/internal/qmibands"
)

func TestWebUIRadioContract(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"etc", "data", "logs", "run"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	type request struct {
		Op, Method, Path, Body, CSRF, ContentType, Mode string
		Remote                                          bool
	}
	var in request
	nr, trial, before, changes := true, false, false, 0
	dual, verifying := false, false
	var phone *cardPhone
	var rig *lockRig
	var owner *server
	start := func() *http.ServeMux {
		s := newServer(dir)
		owner = s
		dualBands := func(radio bool) radioCapabilities {
			all := &qmibands.BandSelection{Missing: []int{}}
			primary := qmibands.DualClient{Binding:"observed",Mode:"lte_nr", LTE:all, SA:all, NSA:all, LTELock:"empty",NRLock:"unknown",Cells:"unavailable"}
			secondary := primary
			secondary.SA = &qmibands.BandSelection{Missing: []int{20,38,40,66}}
			secondary.NSA = &qmibands.BandSelection{Missing: []int{1,8,28,77}}
			if radio {
				count := 0
				primary.Cells, primary.LTEServing, primary.Neighbors = "observed", true, &count
				secondary.Cells, secondary.NRServing = "observed", true
			}
			if in.Mode == "noBind" || in.Mode == "unboundConflict" {
				secondary = qmibands.DualClient{Binding:"denied", Mode:"unknown", LTELock:"unknown", NRLock:"unknown",Cells:"unavailable"}
			}
			if in.Mode == "reportedLock" { secondary.NRLock = "locked" }
			if in.Mode == "lteConflict" || in.Mode == "staleLTEPreview" {
				primary.LTE, primary.LTEConflict = nil, true
			}
			return radioCapabilities{
				Platform:"qualcomm", Access:decodeRadioAccess("HNC-POLICY-1 1 LTE_NR LTE UNKNOWN",true),
				Bands:&radioBandReport{Hardware:"observed", LTE:[]int{1,3,66}, NR:[]int{1,3,5,8,20,28,38,40,41,66,77,78}, Policy:"observed", LTEPolicy:true, SAPolicy:true, NSAPolicy:true,
					Radio:radio, Clients:[]qmibands.DualClient{primary,secondary}},
			}
		}
		s.radioAPI.cellCapabilitiesHook = func(_ context.Context) radioCapabilities {
			if in.Mode == "locationOff" {
				return radioCapabilities{Platform:"unknown", Access:radioAccess{State:"location_off"}}
			}
			r := dualBands(true)
			switch in.Mode {
			case "workerTimeout","workerLeak":
				r.Bands = &radioBandReport{Hardware:"timeout", Policy:"unavailable"}
			case "workerUnavailable":
				r.Bands = &radioBandReport{Hardware:"unavailable", Policy:"unavailable"}
			case "workerNoClients":
				r.Bands.Radio, r.Bands.Clients = false,nil
			}
			return r
		}
		s.radioAPI.capabilitiesHook = func(_ context.Context) radioCapabilities {
			r := radioCapabilities{
				Platform: "qualcomm",
				Access: decodeRadioAccess("HNC-POLICY-1 1 LTE_NR LTE DENIED", true),
				Bands: &radioBandReport{Hardware:"observed", LTE:[]int{1,3,66}, NR:[]int{41,78}, Policy:"observed", LTEPolicy:true, SAPolicy:true},
			}
			switch in.Mode {
			case "dualBands","noBind","badMode","badSubset","badLock","unsolicited","absentMode","badPreview","badScope","oldPreview","reportedLock",
				"lteConflict","staleLTEPreview","mixedConflict","unboundConflict","badConflictType","noHardwareConflict":
				return dualBands(false)
			case "unsupported":
				return radioCapabilities{Platform:"unknown",Access:radioAccess{State:"unsupported"}}
			case "mtk":
				r.Platform, r.Bands = "mediatek",nil
			case "qmiBusy":
				r.Bands = &radioBandReport{Hardware:"ambiguous", Policy:"unavailable"}
			case "locked":
				r.Access, r.Platform, r.Bands = radioAccess{State:"locked"}, "unknown", nil
			}
			return r
		}
		s.radioAPI.survey.runHook = func(_ context.Context, kind string) (radioSurveyResult, string) {
			if in.Mode == "surveyDenied" {
				return radioSurveyResult{}, "LOCATION_OFF"
			}
			header := "HNC-CELL-1 refresh COMPLETE 2 "
			if kind == "scan" {
				header = "HNC-CELL-1 scan PARTIAL 2 "
			}
			r, valid := decodeRadioSurvey(header+"10000 10200 3 0\nLTE 3 1750 0 1 1 -85 -11 10100\nNR 78 625000 990 0 0 -98 -10 10100\nNR 78 625000 983 0 0 -76 -9 9000", kind, 10200*time.Millisecond)
			if !valid { t.Fatal("invalid synthetic frame") }
			return r, ""
		}
		s.radioAPI.assessHook = func(context.Context) (radioAssessment, error) {
			if in.Mode == "empty" {
				return radioEmpty("ambiguous", "cellular"), nil
			}
			a := radioEmpty("ok", "cellular")
			a.Available, a.Slot, a.Detail, a.Advice = true, 1, "当前记录 <img>", "不要仅凭强度切换制式"
			dbm, age := -83, 2
			level := radioLevel{RAT: "NR", RSRP: &dbm}
			a.Levels = []radioLevel{level}
			a.Serving = []radioCell{{radioLevel: level, Band: "n78", ARFCN: 625000, PCI: 321, Role: "serving", Age: &age, Samples: 1}}
			if in.Mode == "other" {
				a.Slot = 2
				a.Serving[0].PCI, a.Serving[0].Age = 0, nil
			}
			return a, nil
		}
		s.radioAPI.qualityHook = func(context.Context) (radioQualityResult, error) {
			if in.Mode == "empty" {
				return radioQualityResult{Detail: "成功样本不足，无法估计延迟", Attempts: 10, Failed: 8}, nil
			}
			return radioQualityResult{Available: true, Slot: 1, TS: time.Now().Unix(), Attempts: 10, Failed: 1,
				P50MS: 32.5, P90MS: 88.5, Detail: "连接失败不代表丢包", Comparison: "同卡上轮比较 <img>"}, nil
		}
		s.radioAPI.preferenceHook = func(_ context.Context, op, token string) (radioPreferenceStatus, error) {
			p := radioPreferenceStatus{State: "readonly", Detail: "仅可查看用户偏好", Known: true, Slot: 1, NRAllowed: nr, CanSettings: true}
			if dual || in.Mode == "other" {
				p.Slot = 2
			}
			p.CanCheck = dual && !trial
			if op == "check" && p.CanCheck && token == "" {
				if strings.HasPrefix(in.Mode,"legacy") {
					controller := radioTrialController{settings:true}
					frame := "HNC-PREFERRED-1 2 LTE_NR"
					if in.Mode == "legacyLTE" { frame = "HNC-PREFERRED-1 1 LTE" }
					v, _ := controller.typedCheck(frame,true)
					if in.Mode == "legacyToken" { v.Token = "TEST_OFFER" }
					if in.Mode == "legacyConflict" { v.Check.Slots[0].Known = true }
					return v,nil
				}
				if strings.HasPrefix(in.Mode,"refused") {
					controller := radioTrialController{settings:true}
					v, _ := controller.typedCheck("DENIED",false)
					if in.Mode=="refusedToken" { v.Token = "TEST_VERIFY" }
					if in.Mode=="refusedState" { v.State = "readonly" }
					return v,nil
				}
				p.Check = &radioPreferenceCheck{
					Slots: [2]radioSlotPreference{
						{Slot: 1, Known: true, LTE: true},
						{Slot: 2, Known: true, LTE: true, NR: nr},
					},
					Syntax: true, Idle: true, Paired: true, Exact: true,
				}
				if strings.HasPrefix(in.Mode,"manual") {
					p.Check.Typed, p.Check.Exact, p.Check.Paired = true,false,false
					p.Detail = "当前仅允许手动调整。"
					switch in.Mode {
					case "manualAfter":
						p.NRAllowed, p.Check.Slots[1].NR = false,false
					case "manualOther":
						p.Slot, p.NRAllowed = 1,false
					}
				} else if in.Mode == "singleRead" {
					p.Known, p.NRAllowed, p.Slot = false, false, 0
					p.Check.Slots[1] = radioSlotPreference{Slot: 2}
					p.Check.Exact, p.Check.Paired = false, false
				} else if in.Mode != "unqualified" {
					p.Check.Qualified = true
					p.CanVerify, p.State, p.Detail, p.Token = true, "ready", "可进行临时验证", "TEST_VERIFY"
				}
				return p, nil
			}
			if op == "settings" {
				p.State, p.Detail = "settings", "已请求打开系统网络设置"
				return p, nil
			}
			if op != "state" {
				valid := (!trial && token == "TEST_OFFER" && ((op == "disable_nr" && nr) || (op == "allow_nr" && !nr))) ||
					(!trial && dual && op == "verify_nr" && nr && token == "TEST_VERIFY") ||
					(trial && token == "TEST_TRIAL" && ((!verifying && op == "keep") || op == "restore"))
				if !valid || in.Mode == "conflict" {
					return radioPreferenceStatus{State: "conflict", Detail: "条件已变化，请重读"}, errors.New("unconfirmed")
				}
				changes++
				if trial {
					trial, verifying = false, false
					// 与控制器 finish 一致，清除待恢复记录后再报告可用操作。
					p.CanCheck = dual
					p.State, p.Detail = "kept", "已保留临时偏好"
					if op == "restore" {
						nr, p.State, p.Detail = before, "restored", "已恢复原偏好"
					}
					p.NRAllowed = nr
					return p, nil
				}
				trial, before, nr, verifying = true, nr, !nr, op == "verify_nr"
			}
			if trial {
				p.State, p.Detail, p.NRAllowed, p.Seconds = "trial", "临时偏好已回读", nr, 60
				p.CanSettings, p.CanRestore, p.CanKeep, p.Token = false, true, !verifying, "TEST_TRIAL"
				p.CanCheck, p.Verifying = false, verifying
				if verifying {
					p.Seconds = 30
				}
			} else if in.Mode == "ready" {
				p.State, p.Detail, p.CanTrial, p.Token = "ready", "只切换是否允许 5G", true, "TEST_OFFER"
			}
			return p, nil
		}
		if phone!=nil {
			s.radioAPI.preferenceHook=nil
			s.radioTrial.settings=true
			s.radioTrial.bridge=phone.run
		}
		if rig!=nil {rig.install(s)}
		mux := http.NewServeMux()
		mux.HandleFunc("/api/radio/lock", s.apiRadioLock)
		mux.HandleFunc("/api/radio/preference", s.apiRadioPreference)
		mux.HandleFunc("/api/radio/assess", s.apiRadioAssess)
		mux.HandleFunc("/api/radio/capabilities", s.apiRadioCapabilities)
		mux.HandleFunc("/api/radio/survey", s.apiRadioSurvey)
		mux.HandleFunc("/api/radio/quality", s.apiRadioQuality)
		return mux
	}
	mux := start()
	input, output := bufio.NewScanner(os.Stdin), json.NewEncoder(os.Stdout)
	for input.Scan() {
		in = request{}
		if err := json.Unmarshal(input.Bytes(), &in); err != nil {
			t.Fatal(err)
		}
		out := map[string]any{"contract": true}
		switch in.Op {
		case "nrOnly":
			rig=testModem(t)
			phone=rig.phone
			phone.masks=[2]int{radioNR,radioNR}
			mux=start()
		case "lteOnly":
			rig=testModem(t)
			phone=rig.phone
			phone.masks[0] &^= radioNR
			mux=start()
		case "earlyCardRestore":
			c:=owner.radioTrial
			if c.trial==nil || !c.trial.Bridge {t.Fatal("缺少按卡试用")}
			// 验证试用期间第一次核对超时。控制器已提前恢复，页面的写入回执仍可能在路上。
			phone.intercept=func(op string) string {
				if op=="CHECK" {phone.intercept=nil; return "TIMEOUT"}
				return ""
			}
			if c.inspectCards(context.Background(),false).State!="restored" {t.Fatal("未提前恢复")}
		case "expireLock":
			c:=owner.radioTrial
			if c.trial==nil||c.trial.Modem==nil {t.Fatal("no modem trial")}
			c.deadline=time.Time{}
			c.monitorLock()
		case "externalCall":
			rig.phone.guard="CALL"
		case "externalIdle":
			rig.phone.guard="OK"
		case "dropClearReply":
			rig.dropAck=true
		case "checkClear":
			rig.dropAck=false
			c:=owner.radioTrial
			for i:=0; i<=modemRecheckLimit; i++ {
				if c.monitorLock()==0 {break}
			}
		case "modemRig","nasLTE","nasNR","nasD7","rfOff","rfMany","servingAck","servingLTE","servingDown","servingOnly","rangeRisk":
			rig=testModem(t)
			if in.Op=="servingAck" || in.Op=="servingLTE" || in.Op=="servingOnly" {
				// Slot 2 uses NAS client 1. Its NR readback is receipt-only.
				rig.now.NRKeys[0], rig.now.NRAckOnly[0] = "unknown", true
				if in.Op!="servingLTE" {
					// No manual expert targets. The band picker must still offer a guided read.
					rig.now.Profiles[0].Mode[0]=0x40
					if in.Op=="servingOnly" {rig.now.BandsWrite=false}
				} else {
					rig.servingRAT="LTE"
				}
				rig.stock=rig.now
			}
			if in.Op=="servingDown" {rig.phone.links[1]="DOWN"}
			if in.Op=="rangeRisk" {rig.ranges[1]="1:1,12:-;2:1,8:-;3:1,3,41:-;6:41,78:-"}
			if in.Op=="rfOff" {rig.rfGuard="LOCATION_OFF"}
			if in.Op=="rfMany" {
				// Synthetic dual-SIM profiles, deliberately different by slot.
				rig.now.NR=[]int{1,3,5,8,20,28,38,40,41,66,77,78}
				for i:=range rig.now.Profiles {
					p:=&rig.now.Profiles[i]
					for _,b:=range rig.now.NR {
						if i==0 && (b==20||b==38||b==40||b==66){continue}
						p.SA[(b-1)/8]|=1<<((b-1)%8)
					}
					if i==0 {p.SA[2]&^=8}
					p.NSA=p.SA
				}
				rig.stock=rig.now
			}
			if in.Op=="nasLTE" {rig.now.Profiles[1].Mode[0]=0x10}
			if in.Op=="nasNR" {rig.now.Profiles[1].Mode[0]=0x40}
			if in.Op=="nasD7" {rig.now.LTEFull=false}
			phone=rig.phone
			mux=start()
		case "cards":
			phone=testPhone(t)
			phone.masks[1]=266247
			mux=start()
		case "restart":
			mux = start()
		case "dual":
			dual, nr = true, true
			mux = start()
		case "request":
			r := httptest.NewRequest(in.Method, in.Path, strings.NewReader(in.Body))
			r.RemoteAddr = "127.0.0.1:4100"
			if in.Remote {
				r.RemoteAddr = "192.0.2.9:4100"
			}
			r.Header.Set("X-HNC-CSRF", in.CSRF)
			r.Header.Set("Content-Type", in.ContentType)
			w := httptest.NewRecorder()
			if in.Mode=="controllerBusy" {owner.radioTrial.mu.Lock()}
			mux.ServeHTTP(w, r)
			if in.Mode=="controllerBusy" {owner.radioTrial.mu.Unlock()}
			out["status"], out["body"] = w.Code, w.Body.String()
		default:
			t.Fatal("unexpected operation")
		}
		if rig!=nil {out["lockWrites"]=len(rig.writes);out["rfReads"]=rig.rfReads;out["servingReads"]=rig.servingReads}
		out["changes"], out["nr"], out["trial"] = changes, nr, trial
		if phone!=nil {
			out["writes"]=len(phone.writes)
			out["allowed"]=[]bool{phone.masks[0]&radioNR!=0,phone.masks[1]&radioNR!=0}
		}
		if err := output.Encode(out); err != nil {
			t.Fatal(err)
		}
	}
	if err := input.Err(); err != nil {
		t.Fatal(err)
	}
}
`;

async function verify(page, html, call, guided) {
  const base='http://localhost', prefix='/api/radio/', errors=[], events=[];
  let mode='', remote=false, hold, release, drop=false, externalFields, externalFailure;
  let delayedPreference;
  page.setDefaultTimeout(8000);
  page.on('pageerror',e=>errors.push(String(e)));
  await page.route('**/*',async route=>{
    const req=route.request(), url=req.url();
    if (url===base+'/') return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    if (!url.startsWith(base+prefix)) {
      errors.push('unexpected request '+url);
      return route.abort();
    }
    const method=req.method(), headers=req.headers(), path=url.slice(base.length);
    const body=req.postData()||'';
    const data=await call('request',{method,path,body,remote,mode,
      csrf:headers['x-hnc-csrf'],contentType:headers['content-type']});
    if (mode==='controllerBusy') mode='';
    const event={...data,method,path,input:JSON.parse(body)};
    event.op=event.input.op || path.slice(prefix.length);
    events.push(event);
    if (hold && event.op===hold.op) {
      if (hold.arrived) hold.arrived();
      await hold.until;
    }
    if (externalFields && event.op==='state' && data.status===200) {
      const response=JSON.parse(data.body);
      Object.assign(response.preference.lock,externalFields);
      data.body=JSON.stringify(response);
    }
    // Only corrupt a refused, stale challenge. The success path below
    // uses the real controller with the original challenge.
    if (externalFailure && event.op==='finish_external' && data.status===409) {
      data.status=externalFailure.state==='recovering'?409:200;
      data.body=JSON.stringify({ok:data.status===200,lock:externalFailure});
    }
    if (drop && (event.op==='disable_nr' || event.op==='apply')) {
      drop=false;
      return route.abort();
    }
    if (mode==='badCards' && data.status===200 && event.op==='state') {
      const response=JSON.parse(data.body);
      response.preference.cards.slots[1].token=response.preference.cards.slots[0].token;
      data.body=JSON.stringify(response);
    }
    if (event.op==='state' && path===prefix+'preference' && data.status===200) {
      if (delayedPreference) { data.body=delayedPreference; delayedPreference=null; }
      if (mode==='noticeReadLost') return route.abort();
      if (['legacyNotice','noNotice','badNotice','noticeMismatch'].includes(mode)) {
        const response=JSON.parse(data.body), p=response.preference;
        if (mode==='noticeMismatch') p.slot=1;
        else if (mode==='badNotice') p.lock.notice='invalid';
        else delete p.lock.notice;
        if (mode==='legacyNotice') { p.recent_lock=p.lock; delete p.lock; }
        data.body=JSON.stringify(response);
      }
    }
    // Only a primary physical carrier can carry the downlink relation.
    // Exercise the WebUI with a deliberately conflicting service/peer record.
    if (event.op==='assess' && data.status===200 && mode==='carrierCheck') {
      const response=JSON.parse(data.body), a=response.assessment;
      const test={...a.serving[0],role:'primary',downlink_check:'compatible'};
      a.serving=[test];
      a.carriers=[test, {...test,band:'n41',downlink_check:'conflict'}, {...test,downlink_check:'unverified'},
        {...test,role:'secondary'}, {...test,band:''}, {...test,arfcn:-1}, {...test,downlink_check:'unexpected'}];
      data.body=JSON.stringify(response);
    }
    // 模拟中间层返回残缺字段，不能从本次无效结果推断正常状态。
    if (mode==='partial' && data.status===200) {
      const response=JSON.parse(data.body);
      if (response.assessment) delete response.assessment.serving[0].pci;
      if (response.quality) delete response.quality.p90_ms;
      if (response.capabilities) response.capabilities.bands.nr=[78,78];
      if (response.survey) delete response.survey.networks;
      data.body=JSON.stringify(response);
    }
    if (event.op==='capabilities' && data.status===200 &&
        ['badPreview','badScope','oldPreview','staleLTEPreview'].includes(mode)) {
      const response=JSON.parse(data.body), c=response.capabilities;
      if (mode==='oldPreview') delete c.lock_preview;
      if (mode==='badPreview') c.lock_preview.groups[4].bands.push(20);
      if (mode==='badScope') c.lock_preview.mode='write';
      if (mode==='staleLTEPreview') c.lock_preview.groups.unshift({client:0,family:'lte',bands:[1,3,66]});
      data.body=JSON.stringify(response);
    }
    if (event.op==='capabilities' && data.status===200 &&
        ['badMode','badSubset','badLock','unsolicited','absentMode','radioMismatch','workerLeak',
          'mixedConflict','unboundConflict','badConflictType','noHardwareConflict'].includes(mode)) {
      const response=JSON.parse(data.body), bands=response.capabilities.bands;
      if (mode==='mixedConflict') bands.clients[0].lte_conflict=true;
      if (mode==='unboundConflict') bands.clients[1].lte_conflict=true;
      if (mode==='badConflictType') bands.clients[1].lte_conflict='false';
      if (mode==='noHardwareConflict') {
        bands.lte=[];
        bands.lte_policy=false;
        for (const client of bands.clients) delete client.lte;
        bands.clients[1].lte_conflict=true;
        delete response.capabilities.lock_preview;
      }
      if (mode==='badMode') bands.clients[0].mode='<img>';
      if (mode==='badSubset') bands.clients[1].sa.missing=[2];
      if (mode==='badLock') bands.clients[0].nr_lock='empty';
      if (mode==='unsolicited') Object.assign(bands.clients[0],{cells:'observed',neighbors:3});
      if (mode==='absentMode') delete bands.clients[1].mode;
      if (mode==='radioMismatch') bands.radio=false;
      if (mode==='workerLeak') bands.neighbors=1;
      data.body=JSON.stringify(response);
    }
    if (mode==='lockEnd' && event.op==='apply') {
      const response=JSON.parse(data.body);
      response.lock.seconds=2; // UI clock only, expireLock drives the real controller separately.
      data.body=JSON.stringify(response);
    }
    if (mode && event.op==='serving' && data.status===200) {
      const response=JSON.parse(data.body), lock=response.lock;
      if (mode==='shortSample') lock.seconds=1;
      if (mode==='wrongSampleSlot') lock.slot=1;
      if (mode==='missingReceipt') delete lock.receipt_only;
      if (mode==='leakedSample') lock.channel=630048;
      data.body=JSON.stringify(response);
    }
    if (mode==='trialEnd' && event.op==='state') {
      const response=JSON.parse(data.body);
      response.preference.seconds=2;
      data.body=JSON.stringify(response);
    }
    if (event.op==='check' && mode==='mismatch') {
      const response=JSON.parse(data.body);
      response.preference.check.slots[1].slot=1;
      data.body=JSON.stringify(response);
    }
    if (event.op==='check' && mode==='notPaired') {
      const response=JSON.parse(data.body);
      response.preference.check.paired=false;
      data.body=JSON.stringify(response);
    }
    if (mode==='invalidKeep' && event.op==='state') {
      const response=JSON.parse(data.body);
      response.preference.can_keep=true;
      data.body=JSON.stringify(response);
    }
    return route.fulfill({status:data.status,body:data.body,contentType:'application/json'});
  });
  await page.addInitScript(()=>{window.testFetch=window.fetch.bind(window);});
  await page.goto(base+'/');
  await pausePreview(page);
  await page.evaluate(async()=>{
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('仅允许隔离预览');
    await api._q;
    const mock=req;
    window.fetch=window.testFetch;
    window.req=function(method,url,body,opt) {
      if (url.startsWith('/api/radio/')) return fetchReq(method,url,body,opt);
      if (url.startsWith('/api/signal') && window.noSignal) return Promise.resolve({available:false});
      return mock(...arguments);
    };
  });
  const panel=page.locator('#radio-panel'), pref=page.locator('#radio-pref');
  const latency=page.locator('#radio-latency'), observation=page.locator('#radio-observation');
  const status=page.locator('#radio-status'), entry=page.locator('#sig-radio');
  const button=op=>page.locator('#radio-'+op);
  // A real trial performs several timed readbacks. Check the visible
  // panel on the next frame instead of backing off between locator polls.
  const idle=()=>page.waitForFunction(()=>{
    const el=document.querySelector('#radio-panel[aria-busy="false"]');
    return !!el && el.getClientRects().length>0;
  });
  const tap=async op=>{await button(op).tap();await idle();};
  const open=async noSignal=>{
    await page.evaluate(empty=>{
      window.noSignal=empty;
      if (empty) S.signal={available:false};
      signalSheet();
    },noSignal);
    await entry.tap();
    await idle();
  };
  const ops=n=>events.slice(n).map(e=>e.op);
  const latest=()=>events[events.length-1];
  const unavailable=async op=>!await button(op).isVisible() || await button(op).isDisabled();
  const confirm=async op=>{
    const n=events.length;
    await button(op).tap();
    await button('confirm').waitFor();
    if (op==='allow_nr' || op==='disable_nr') {
      const message=await page.locator('#radio-prompt').textContent();
      assert.match(message,/保留 4G 和其他制式/);
      if (op==='allow_nr') assert.match(message,/不能保证接入 5G/);
      assert.doesNotMatch(message,/仅允许 5G/);
    }
    assert.equal(events.length,n);
    await tap('confirm');
    assert.equal(events[n].op,op);
    assert.equal(ops(n).filter(x=>x!=='state').length,1);
    assert.doesNotMatch(await panel.textContent(),/TEST_OFFER|TEST_TRIAL|TEST_VERIFY/);
    return events[n];
  };
  const limits=page.locator('#radio-limits'), family=button('lock-family');
  const fits=async()=>assert(await limits.evaluate(el=>el.scrollWidth<=el.clientWidth+1 && el.clientWidth>0), 'lock editor overflow');
  const bands=limits.locator('.radio-bands button');
  const snapshot=async path=>{
    await fits();
    if (path) {
      await limits.evaluate(el=>el.scrollIntoView({block:'start'}));
      await page.screenshot({path});
    }
  };
  if (guided) {
    await page.setViewportSize({width:320,height:710});
    await open(true);
    await verifyCurrent();
    assert(events.every(e=>e.method==='POST'));
    assert.deepEqual(errors,[]);
    return;
  }
  await page.evaluate(async()=>{S.signal=await api.get('/api/signal');});
  assert(await page.evaluate(()=>S.signal.available));
  await open(false);
  assert.deepEqual(ops(0),['state']);
  assert.match(await pref.textContent(),/卡 1.*允许 5G.*仅可查看用户偏好/);
  for (const op of ['disable_nr','allow_nr','keep','restore','check','verify_nr']) assert(await unavailable(op));
  await tap('assess');
  assert.match(await observation.textContent(),/不要仅凭强度切换制式/);
  assert.match(await observation.textContent(),/625000/);
  assert.match(await observation.textContent(),/321/);
  assert.match(await observation.textContent(),/卡 1/);
  await tap('quality');
  assert.deepEqual(ops(0),['state','assess','quality']);
  assert.match(await latency.textContent(),/32\.5.*88\.5/);
  assert.match(await latency.textContent(),/连接失败不代表丢包/);
  assert.match(await latency.textContent(),/同卡上轮比较/);
  assert.equal(await panel.locator('img').count(),0);
  assert.deepEqual(events.map(e=>e.input),[{op:'state'},{},{}]);
  await page.setViewportSize({width:320,height:640});
  assert(await panel.evaluate(el=>el.scrollWidth<=el.clientWidth));
  await tap('quality');
  assert.equal(latest().status,429);
  assert.doesNotMatch(await latency.textContent(),/32\.5|88\.5/);
  assert.match(await status.textContent(),/15 秒/);
  mode='carrierCheck';
  await call('restart');
  await tap('assess');
  const carrierText=await observation.textContent();
  assert.match(carrierText,/主 · 下行频点与频段相符.*主 · 下行频点与频段不符.*主 · 下行频点待核/);
  assert.equal(carrierText.match(/下行频点/g).length,3);
  assert.doesNotMatch(carrierText,/已锁定|可锁定|已驻留|unexpected/);
  mode='';
  // 刷新偏好确认换卡时，旧卡的服务小区及测量结果必须同时清空。
  await call('restart');
  await tap('quality');
  mode='other';
  await tap('state');
  assert.match(await pref.textContent(),/卡 2/);
  assert.doesNotMatch(await observation.textContent(),/625000/);
  assert.doesNotMatch(await latency.textContent(),/32\.5/);
  await tap('assess');
  assert.match(await observation.innerText(),/n78.*625000.*PCI 0/);
  assert.match(await observation.innerText(),/时效未知/);
  mode='';
  await call('restart');
  await tap('quality');
  assert.match(await latency.textContent(),/32\.5/);
  assert.doesNotMatch(await observation.textContent(),/625000/);
  assert.doesNotMatch(await pref.textContent(),/卡 2/);
  await tap('state');
  await tap('assess');
  await call('restart');
  await tap('quality');
  assert.match(await observation.innerText(),/625000/);
  assert.match(await latency.textContent(),/32\.5/);
  await tap('settings');
  assert.doesNotMatch(await observation.textContent(),/625000/);
  assert.doesNotMatch(await latency.textContent(),/32\.5/);
  assert.match(await pref.textContent(),/已请求打开系统网络设置/);
  console.log('PASS 偏好换卡、测量换卡、跳系统设置清理旧读数，PCI 0 和时效未知保留');

  await call('restart');
  mode='partial';
  await tap('assess');
  assert.match(await observation.innerText(),/频点 625000.*PCI —/);
  assert.doesNotMatch(await observation.textContent(),/undefined|null/);
  await tap('quality');
  assert.match(await status.textContent(),/结果不完整/);
  assert.doesNotMatch(await latency.textContent(),/32\.5|同卡上轮比较|中位数/);
  await call('restart');
  mode='empty';
  await tap('quality');
  assert.match(await latency.textContent(),/成功样本不足/);
  assert.doesNotMatch(await latency.textContent(),/32\.5|88\.5|\b0\s*ms/);
  await tap('assess');
  assert.match(await observation.textContent(),/上网卡/);
  assert.doesNotMatch(await observation.textContent(),/625000/);
  await tap('settings');
  assert.equal(latest().op,'settings');
  assert.match(await panel.textContent(),/已请求打开系统网络设置/);
  console.log('PASS 手动入口、只读、暂缺数据、时延与小区区分、系统设置请求');

  mode='ready';
  await tap('state');
  let n=events.length;
  await button('disable_nr').tap();
  await button('cancel').tap();
  assert.equal(events.length,n);
  mode='conflict';
  assert.equal((await confirm('disable_nr')).status,409);
  assert.equal(latest().changes,0);
  assert.doesNotMatch(await panel.textContent(),/临时偏好已回读/);
  mode='ready';
  await tap('state');
  assert.equal((await confirm('disable_nr')).nr,false);
  assert.match(await pref.textContent(),/临时偏好已回读/);
  // 模拟试用最后两秒发起评估，网络回执在倒计时结束后才抵达。
  mode='trialEnd';
  await call('restart');
  await tap('state');
  let resume;
  hold={op:'assess',until:new Promise(r=>{resume=r;})};
  const trialRead=page.waitForRequest(base+prefix+'assess');
  await button('assess').tap();
  await trialRead;
  try {
    await page.waitForFunction(()=>document.querySelector('#radio-pref').textContent.includes('试用时间已到'));
  } finally {
    resume(); hold=null;
  }
  await idle();
  assert.doesNotMatch(await observation.textContent(),/625000/);
  assert.match(await status.textContent(),/重新采样/);
  mode='ready';
  await tap('state');
  assert.equal((await confirm('restore')).nr,true);
  await tap('state');
  await call('restart');
  await tap('assess');
  await tap('quality');
  assert.match(await observation.innerText(),/625000/);
  assert.match(await latency.textContent(),/32\.5/);
  drop=true;
  const lost=await confirm('disable_nr');
  assert.equal(lost.trial,true);
  assert.equal(lost.changes,3);
  assert.doesNotMatch(await observation.textContent(),/625000/);
  assert.doesNotMatch(await latency.textContent(),/32\.5/);
  await tap('state');
  assert.equal(latest().changes,3);
  assert.equal((await confirm('keep')).trial,false);
  await tap('state');
  assert.equal((await confirm('allow_nr')).nr,true);
  assert.equal((await confirm('restore')).nr,false);
  console.log('PASS 试用、到期迟到回执隔离、保留、恢复、取消、冲突、回执中断只重读，电话服务为替身');

  // 旧会话的敏感回执不得污染下一张面板。重新打开时模拟远程请求。
  await call('restart');
  hold={op:'assess',until:new Promise(r=>{release=r;})};
  n=events.length;
  const waiting=page.waitForRequest(base+prefix+'assess');
  await button('assess').tap();
  await waiting;
  assert.equal(await button('assess').isDisabled(),true);
  await button('assess').evaluate(el=>el.click());
  remote=true;
  await open(true);
  release(); hold=null;
  await page.waitForFunction(()=>!api.writeInFlight);
  assert.deepEqual(ops(n),['assess','state']);
  assert.equal(latest().status,403);
  assert.match(await status.textContent(),/本机/);
  assert.doesNotMatch(await panel.textContent(),/625000|临时偏好已回读/);
  assert(await unavailable('allow_nr'));
  await page.setViewportSize({width:320,height:640});
  assert(await panel.evaluate(el=>el.scrollWidth<=el.clientWidth));
  remote=false;
  await page.evaluate(()=>{
    closeSheet(0);
    S.signal={available:false};
    paintSignalPill();
    S.open['scard-hs']=true;
    go('settings');
  });
  await page.waitForFunction(()=>S.cfg && S.alertCfg && document.querySelector('#sig-pill').hidden);
  n=events.length;
  await page.locator('#p-settings [data-act="radio-open"]').tap();
  await idle();
  assert.deepEqual(ops(n),['state']);
  // API 的空闲回执可能早于弹层首帧，额外核对按钮在打开动画内变为可见。
  await button('assess').waitFor({state:'visible',timeout:1200});
  assert(await button('assess').isVisible());
  const lock=panel.locator('.radio-lock summary');
  await lock.locator('.badge').waitFor({state:'visible',timeout:1200});
  assert.match(await lock.innerText(),/频段.*频点.*PCI 诊断[\s\S]*只读/);
  assert(await lock.evaluate(el=>{
    const box=el.getBoundingClientRect(), view=el.closest('#sheet-body').getBoundingClientRect();
    return box.top>=view.top && box.bottom<=view.bottom;
  }));
  assert.equal(await panel.locator('#radio-limits:visible').count(),0, 'legacy preference cannot grant lock control');
  await lock.tap();
  assert.match(await panel.innerText(),/锁频段、锁频点和锁 PCI/);
  assert.deepEqual(ops(n),['state']);
  console.log('PASS 无信号入口、远程拒绝、旧评估回执隔离、窄屏');

  const caps = panel.locator('#radio-caps');
  const mutations = latest().changes;
  n=events.length;
  await tap('capabilities');
  assert.deepEqual(ops(n),['capabilities']);
  assert.deepEqual(latest().input,{});
  assert(await unavailable('modem'));
  assert.match(await caps.innerText(), /卡 1[\s\S]*设备能力.*4G、5G[\s\S]*用户偏好.*4G[\s\S]*运营商策略.*拒绝读取/);
  assert.match(await caps.innerText(), /B1、B3、B66[\s\S]*n41、n78[\s\S]*LTE、NR SA[\s\S]*未绑定卡槽/);
  assert.doesNotMatch(await caps.innerText(), /NR NSA|已锁定|可锁定/);
  assert(await panel.evaluate(e=>e.scrollWidth<=e.clientWidth+1));
  await tap('capabilities');
  assert.equal(latest().status,429);
  assert.match(await status.textContent(), /30 秒/);
  assert.equal(await caps.textContent(),'');
  for (const [variant,pattern] of [['mtk',/联发科/],['qmiBusy',/无法确认唯一来源/],['locked',/解锁/],['unsupported',/系统移动网络设置/]]) {
    await call('restart');
    mode=variant;
    await tap('capabilities');
    assert.match(await caps.innerText(),pattern);
    assert(await unavailable('modem'));
    assert.equal(await caps.locator('.radio-preview').count(),0);
    assert.doesNotMatch(await caps.innerText(),/B66|n78|已锁定/);
  }
  mode='partial';
  await call('restart');
  await tap('capabilities');
  assert.match(await status.textContent(), /核对结果不完整/);
  assert.equal(await caps.textContent(),'');
  assert.equal(latest().changes,mutations);
  const readDual=async variant=>{
    await call('restart');
    mode=variant;
    const k=events.length;
    await tap('capabilities');
    assert.deepEqual(ops(k),['capabilities']);
    assert.deepEqual(latest().input,{});
  };
  await readDual('dualBands');
  assert(await button('modem').isVisible());
  assert.match(await panel.innerText(),/读取邻区需要定位权限/);
  const summary=await caps.textContent();
  assert.match(summary,/主订阅.*NR SA.*12\/12.*NR NSA.*12\/12.*LTE 返回空列表.*NR 未确认/);
  assert.match(summary,/副订阅.*NR SA.*8\/12.*未选 n20、n38、n40、n66.*NR NSA.*8\/12.*未选 n1、n8、n28、n77/);
  assert.doesNotMatch(summary,/主订阅.*卡 [12]|已解锁|已锁定|服务制式|LTE 邻区/);
  assert(await panel.evaluate(e=>e.scrollWidth<=e.clientWidth+1));
  const preview=caps.locator('.radio-preview'), families=preview.locator('select');
  const chips=preview.locator('.radio-bands button'), markers=preview.locator('[role="status"]');
  n=events.length;
  assert.match(await preview.innerText(),/状态未确认[\s\S]*不更改网络/);
  assert.match(await preview.innerText(),/预览不代表支持试用/);
  assert.doesNotMatch(await preview.innerText(),/回到上方按卡选择/);
  assert.deepEqual(await families.locator('option').allTextContents(),
    ['主订阅 · LTE','主订阅 · NR SA','主订阅 · NR NSA','副订阅 · LTE','副订阅 · NR SA','副订阅 · NR NSA']);
  assert.deepEqual(await chips.allTextContents(),['B1','B3','B66']);
  await chips.nth(2).tap();
  assert.match(await markers.textContent(),/保留 2\/3.*排除 B66/);
  await chips.nth(1).tap();
  await chips.nth(0).tap();
  assert.equal(await preview.locator('[aria-pressed=true]').count(),1);
  assert.match(await markers.textContent(),/至少保留/);
  await preview.getByRole('button',{name:'重置预览'}).tap();
  assert.match(await markers.textContent(),/保留 3\/3/);
  await families.selectOption('4');
  assert.deepEqual(await chips.allTextContents(),['n1','n3','n5','n8','n28','n41','n77','n78']);
  await chips.last().tap();
  assert.match(await markers.textContent(),/保留 7\/8.*排除 n78/);
  await families.selectOption('5');
  assert.deepEqual(await chips.allTextContents(),['n3','n5','n20','n38','n40','n41','n66','n78']);
  assert.match(await markers.textContent(),/保留 8\/8/);
  assert.equal(events.length,n);
  assert.equal(latest().changes,mutations);
  assert(await panel.evaluate(e=>e.scrollWidth<=e.clientWidth+1));
  await readDual('lteConflict');
  assert.match(await caps.textContent(),/主订阅 · 制式偏好.*LTE 新旧字段不一致，已暂停该项预览.*NR SA.*12\/12.*副订阅 · 制式偏好.*LTE　3\/3/);
  assert.deepEqual(await families.locator('option').allTextContents(),
    ['主订阅 · NR SA','主订阅 · NR NSA','副订阅 · LTE','副订阅 · NR SA','副订阅 · NR NSA']);
  assert.equal(await chips.count(),12);
  await families.selectOption('2');
  assert.deepEqual(await chips.allTextContents(),['B1','B3','B66']);
  assert.equal(latest().changes,mutations);
  await readDual('oldPreview');
  assert.doesNotMatch(await caps.textContent(),/LTE 新旧字段不一致/);
  assert.equal(await preview.count(),0);
  assert.match(await caps.textContent(),/主订阅.*NR SA.*12\/12/);
  for (const variant of ['badPreview','badScope','staleLTEPreview']) {
    await readDual(variant);
    assert.match(await status.textContent(),/预览与核对结果不一致/);
    assert.equal(await caps.textContent(),'');
    assert(await unavailable('modem'));
  }
  await readDual('reportedLock');
  assert.match(await preview.innerText(),/基带报告已有锁定/);
  console.log('PASS 主副订阅支持的频段预览、至少保留一个、缺读降级、只读回执校验与无额外请求');
  n=events.length;
  await tap('modem');
  assert.equal(await preview.count(),0);
  assert.deepEqual(ops(n),['capabilities']);
  assert.deepEqual(latest().input,{radio:true});
  assert.match(await caps.textContent(),/主订阅.*服务制式.*LTE.*LTE 邻区.*0 条候选.*副订阅.*服务制式.*NR.*LTE 邻区.*未返回列表/);
  assert.doesNotMatch(await caps.textContent(),/PCI|ARFCN|dBm|625000/);
  await tap('modem');
  assert.equal(latest().status,429);
  assert.equal(await caps.textContent(),'');
  await readDual('noBind');
  assert.equal(await families.locator('option').count(),3);
  assert.match(await caps.textContent(),/副订阅.*未确认绑定.*系统拒绝读取/);
  assert.doesNotMatch(await caps.textContent(),/副订阅.*未选/);
  mode='locationOff';
  await tap('modem');
  assert.match(await caps.textContent(),/开启系统定位/);
  assert.doesNotMatch(await caps.textContent(),/主订阅|卡 [12]/);
  assert(await unavailable('modem'));
  for (const variant of ['badMode','badSubset','badLock','unsolicited','absentMode',
    'mixedConflict','unboundConflict','badConflictType','noHardwareConflict']) {
    await readDual(variant);
    assert.match(await status.textContent(),/核对结果不完整/);
    assert.equal(await caps.textContent(),'');
    assert(await unavailable('modem'));
  }
  for (const [variant,pattern] of [['workerTimeout',/响应超时/],['workerUnavailable',/未取得读数/]]) {
    await readDual('dualBands');
    mode=variant;
    await tap('modem');
    assert.equal(await status.textContent(),'');
    assert.match(await caps.textContent(),pattern);
    assert.doesNotMatch(await caps.textContent(),/主订阅|副订阅|LTE 邻区|服务制式/);
    assert(await unavailable('modem'));
  }
  for (const variant of ['radioMismatch','workerNoClients','workerLeak']) {
    await readDual('dualBands');
    mode=variant;
    await tap('modem');
    assert.match(await status.textContent(),/核对结果不完整/);
    assert.equal(await caps.textContent(),'');
  }
  console.log('PASS 高通邻区子进程超时与不可用保留原因，拒绝无订阅的成功回执和夹带小区数据的失败回执');
  await readDual('dualBands');
  hold={op:'capabilities',until:new Promise(r=>{release=r;})};
  try {
    await Promise.all([page.waitForRequest(base+prefix+'capabilities'),button('modem').tap()]);
    await page.evaluate(()=>{
      Object.defineProperty(document,'hidden',{configurable:true,value:true});
      document.dispatchEvent(new Event('visibilitychange'));
      delete document.hidden;
    });
  } finally {
    release(); hold=null;
  }
  await idle();
  assert.equal(await caps.textContent(),'');
  assert(await unavailable('modem'));
  assert.equal(latest().changes,mutations);
  console.log('PASS 高通主副订阅、频段差异、锁状态、主动读取定位门、缺失与零邻区区分、回执隔离');
  await lock.tap();
  mode='';
  console.log('PASS 只读能力、无卡绑定的频段、平台降级、拒绝读取、冷却、残缺数据与窄屏');

  // 双卡状态不会在开面板时自动采集。单槽缺读仍可查看另一槽，不将未知当成关闭。
  const baseline=latest().changes;
  await call('dual');
  n=events.length;
  await tap('state');
  assert.deepEqual(ops(n),['state']);
  assert(await button('check').isVisible());
  for (const [variant,pattern] of [['legacyLTE',/默认数据卡 1.*LTE\) 包含.*NR\) 未包含/],
      ['legacyNR',/默认数据卡 2.*LTE\) 包含.*NR\) 包含/]]) {
    mode=variant;
    await tap('check');
    assert.match(await pref.textContent(),pattern);
    assert.match(await pref.textContent(),/系统首选制式.*Android 10 \/ 11/);
    assert.doesNotMatch(await pref.textContent(),/允许 [45]G|上网卡槽|卡槽 [12]|之前　/);
    for (const op of ['disable_nr','allow_nr','verify_nr','restore','keep']) assert(await unavailable(op));
    await tap('settings');
    assert.doesNotMatch(await pref.textContent(),/核对前后变化/);
    assert.equal(await button('check').innerText(),'核对首选制式');
  }
  for (const variant of ['legacyToken','legacyConflict']) {
    mode=variant;
    await tap('check');
    assert.match(await status.textContent(),/系统首选制式读数不完整/);
    assert.equal(await pref.textContent(),'');
    await tap('state');
  }
  assert.equal(latest().changes,baseline);
  console.log('PASS Android 10/11 默认数据卡首选制式独立显示、无写入与双卡对比、拒绝冲突回执');
  mode='singleRead';
  await tap('check');
  assert.deepEqual(latest().input,{op:'check'});
  assert.match(await pref.textContent(),/卡 1 · 允许 4G · 未允许 5G.*卡 2 · 偏好未知/);
  assert.doesNotMatch(await pref.textContent(),/卡 2 · 未允许/);
  assert(await unavailable('verify_nr'));
  for (const testMode of ['unqualified','notPaired','mismatch']) {
    mode=testMode;
    await tap('check');
    assert(await unavailable('verify_nr'));
    if (mode==='mismatch') {
      assert.match(await status.textContent(),/读数不完整/);
      assert.doesNotMatch(await pref.textContent(),/卡 2/);
      await tap('state');
    } else {
      assert.match(await pref.textContent(),/卡 2 · 允许 4G · 允许 5G/);
    }
  }
  assert.equal(latest().changes,baseline);
  assert(await panel.evaluate(el=>el.scrollWidth<=el.clientWidth));
  console.log('PASS 双卡手动核对、缺读、未验收、映射不一致和重复槽位均不开启验证');

  // Explicit read → Android settings → explicit read. The first snapshot
  // never turns into a write credential and only survives in this sheet.
  const manual=async final=>{
    mode='manualBefore';
    const offset=events.length;
    await tap('check');
    assert.match(await pref.textContent(),/上网卡槽 2.*按卡槽对比/);
    assert(await unavailable('verify_nr'));
    await tap('settings');
    assert.match(await button('check').innerText(),/核对前后变化/);
    await page.evaluate(()=>{
      Object.defineProperty(document,'hidden',{configurable:true,value:true});
      document.dispatchEvent(new Event('visibilitychange'));
      delete document.hidden;
      document.dispatchEvent(new Event('visibilitychange'));
    });
    assert.deepEqual(ops(offset),['check','settings']);
    mode=final;
    await tap('check');
    assert.deepEqual(events.slice(offset).map(e=>e.input),[{op:'check'},{op:'settings'},{op:'check'}]);
    assert(await unavailable('verify_nr'));
    assert.equal(latest().changes,baseline);
    assert.match(await button('check').innerText(),/核对双卡偏好/);
    return pref.textContent();
  };
  const changed=await manual('manualAfter');
  assert.match(changed,/若中途换卡请忽略结果.*卡槽 1 · 读数未变.*卡槽 2 · 读数已变.*之前.*允许 5G.*现在.*未允许 5G/);
  assert(await panel.evaluate(e=>e.scrollWidth<=e.clientWidth+1));
  await tap('check');
  assert.doesNotMatch(await pref.textContent(),/读数已变|之前　/);
  assert.match(await manual('manualOther'),/上网卡槽已变化.*变化未确认/);
  assert.match(await manual('singleRead'),/上网卡未核实.*卡槽 2 · 变化未确认.*现在　偏好未知/);
  const refusal=await manual('refused');
  assert.equal(await status.textContent(),'');
  assert.match(refusal,/系统拒绝读取双卡偏好/);
  assert.doesNotMatch(refusal,/之前|卡槽 [12]|允许 5G/);
  assert(!await unavailable('settings'));
  assert(!await unavailable('check'));
  for (const op of ['disable_nr','allow_nr','keep','restore','verify_nr']) assert(await unavailable(op));
  mode='manualAfter';
  await tap('check');
  assert.doesNotMatch(await pref.textContent(),/读数已变|之前　/);
  for (const variant of ['refusedToken','refusedState']) {
    mode=variant;
    await tap('check');
    assert.match(await status.textContent(),/双卡读数不完整/);
    assert.equal(await pref.textContent(),'');
    await tap('state');
  }
  assert.equal(latest().changes,baseline);
  console.log('PASS 双卡核对被拒保留原因、重试和设置，清掉旧对比，拒绝无读数却状态矛盾的回执');
  mode='manualBefore';
  await tap('check');
  await tap('settings');
  await page.evaluate(()=>closeSheet(0));
  await open(true);
  mode='manualAfter';
  await tap('check');
  assert.doesNotMatch(await pref.textContent(),/读数已变|之前　/);
  assert.equal(latest().changes,baseline);
  console.log('PASS 系统设置往返只手动按槽对比，缺读或换槽不判定，面板关闭后无旧结果');

  mode='qualified';
  await tap('check');
  assert.match(await button('verify_nr').innerText(),/验证关闭 5G · 30 秒/);
  assert(await unavailable('disable_nr'));
  n=events.length;
  await button('verify_nr').tap();
  assert.match(await page.locator('#radio-prompt').textContent(),/卡 2.*30 秒.*无法保留/);
  assert.doesNotMatch(await page.locator('#radio-prompt').textContent(),/60 秒/);
  await button('cancel').tap();
  assert.equal(events.length,n);
  mode='conflict';
  assert.equal((await confirm('verify_nr')).status,409);
  assert.equal(latest().changes,baseline);
  assert(await unavailable('verify_nr'));
  mode='qualified';
  await tap('state');
  await tap('check');
  const test=await confirm('verify_nr');
  assert.deepEqual(test.input,{op:'verify_nr',token:'TEST_VERIFY'});
  assert.equal(test.nr,false);
  assert.equal(test.changes,baseline+1);
  assert.match(await pref.textContent(),/卡 2.*未允许 5G.*秒后尝试恢复/);
  for (const op of ['verify_nr','check','keep','allow_nr']) assert(await unavailable(op));
  mode='invalidKeep';
  await tap('state');
  assert(await unavailable('keep'));
  mode='qualified';
  const restored=await confirm('restore');
  assert.deepEqual(restored.input,{op:'restore',token:'TEST_TRIAL'});
  assert.equal(restored.changes,baseline+2);
  assert.equal(restored.nr,true);
  assert.match(await pref.textContent(),/已恢复原偏好/);
  assert(await unavailable('verify_nr'));
  assert(await button('check').isVisible());
  hold={op:'check',until:new Promise(r=>{release=r;})};
  try {
    const [checking]=await Promise.all([page.waitForRequest(base+prefix+'preference'),button('check').tap()]);
    assert.deepEqual(checking.postDataJSON(),{op:'check'});
    assert(await button('state').isDisabled());
    await page.evaluate(()=>closeSheet(0));
  } finally {
    release(); hold=null;
  }
  await page.waitForFunction(()=>!api.writeInFlight);
  await open(true);
  assert.equal(latest().op,'state');
  assert(await unavailable('verify_nr'));
  assert.doesNotMatch(await pref.textContent(),/可进行临时验证/);
  // Opening the panel and cancelling a scan prompt must not query the modem.
  mode='';
  n=events.length;
  await button('scan').tap();
  await button('start-scan').waitFor();
  assert.match(await panel.innerText(),/可能短暂影响联网/);
  await button('cancel').tap();
  assert.equal(events.length,n);
  await tap('refresh');
  assert.deepEqual(ops(n),['prepare','run']);
  assert.deepEqual(events[n].input,{op:'prepare',kind:'refresh'});
  assert.deepEqual(latest().input,{op:'run',token:JSON.parse(events[n].body).token});
  assert.match(await observation.textContent(),/卡 2.*邻区刷新.*旧读数或时间异常 1 条.*PCI 0.*邻区.*PCI 990/);
  assert.doesNotMatch(await observation.textContent(),/983|搜索到的信号/);
  await tap('refresh');
  assert.equal(latest().status,429);
  assert.match(await status.textContent(),/15 秒/);
  assert.doesNotMatch(await observation.textContent(),/PCI/);
  await call('restart');
  n=events.length;
  await button('scan').tap();
  assert.equal(events.length,n);
  await tap('start-scan');
  assert.deepEqual(ops(n),['prepare','run']);
  assert.deepEqual(events[n].input,{op:'prepare',kind:'scan'});
  assert.match(await observation.textContent(),/部分搜索结果.*搜索到的信号.*PCI 0.*PCI 990/);
  assert.doesNotMatch(await observation.textContent(),/服务与载波|983|邻区/);
  assert(await panel.evaluate(el=>el.scrollWidth<=el.clientWidth));
  await call('restart');
  mode='surveyDenied';
  await tap('refresh');
  assert.match(await status.textContent(),/系统定位已关闭/);
  assert.doesNotMatch(await observation.textContent(),/PCI/);
  await call('restart');
  mode='partial';
  await tap('refresh');
  assert.match(await status.textContent(),/不完整/);
  assert.doesNotMatch(await observation.textContent(),/PCI/);
  mode='';
  for (const scenario of ['stop','hide','close','disconnect']) {
    await call('restart');
    n=events.length;
    hold={op:'run',until:new Promise(r=>{release=r;})};
    try {
      const [running]=await Promise.all([
        page.waitForRequest(r=>r.url()===base+prefix+'survey' && r.postDataJSON().op==='run'),
        button('refresh').tap()
      ]);
      assert(await button('assess').isDisabled());
      const [stop]=await Promise.all([
        page.waitForRequest(r=>r.url()===base+prefix+'survey' && r.postDataJSON().op==='cancel'),
        scenario==='stop' ? button('stop').tap() : page.evaluate(kind=>{
          if (kind==='disconnect') {
            invalidateDpiSession('连接已中断');
            if (document.querySelector('#sheet').dataset.kind==='radio') throw Error('断线后蜂窝面板仍在使用旧会话');
            return;
          }
          if (kind==='close') { closeSheet(0); return; }
          Object.defineProperty(document,'hidden',{configurable:true,value:true});
          document.dispatchEvent(new Event('visibilitychange'));
          delete document.hidden;
        },scenario)
      ]);
      assert.deepEqual(stop.postDataJSON(),{op:'cancel',token:running.postDataJSON().token});
    } finally {
      release(); hold=null;
    }
    await page.waitForFunction(()=>!api.writeInFlight);
    assert.deepEqual(ops(n),['prepare','run','cancel']);
    if (scenario==='close' || scenario==='disconnect') await open(true);
    else await idle();
    assert.doesNotMatch(await observation.textContent(),/PCI/);
  }
  console.log('PASS 仅手动刷新、搜索确认与部分结果、冷却、定位关闭、取消与迟到回执隔离');
  // Real per-card state machine and journal. Only the Binder pipe is stubbed.
  await call('cards');
  await page.setViewportSize({width:320,height:710});
  mode='';
  await tap('state');
  assert.match(await pref.textContent(),/卡 1默认数据.*试用 4G.*卡 2活动数据.*允许 5G/);
  assert.match(await pref.textContent(),/活动卡与默认卡不同/);
  const tickets=JSON.parse(latest().body).preference.cards.slots.map(v=>v.token);
  assert(tickets.every(t=>t.length===32));
  assert(!tickets.some(t=>latest().input.token===t));
  const markup=await pref.innerHTML();
  assert(!tickets.some(t=>markup.includes(t)));
  assert(await pref.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
  if(process.env.HNC_RADIO_SCREEN) await page.screenshot({path:process.env.HNC_RADIO_SCREEN});
  const beforeChoose=events.length;
  await button('try-1').tap();
  assert.match(await page.locator('#radio-prompt').textContent(),/卡 1.*暂停 5G/);
  await button('cancel').tap();
  assert.equal(events.length,beforeChoose);
  await button('try-2').tap();
  assert.match(await page.locator('#radio-prompt').textContent(),/卡 2.*允许 5G/);
  assert.match(await page.locator('#radio-prompt').textContent(),/保留 4G 和其他制式.*不能保证接入 5G/);
  assert.doesNotMatch(await page.locator('#radio-prompt').textContent(),/仅允许 5G/);
  await tap('confirm');
  assert.deepEqual(latest().input,{op:'allow_nr',token:tickets[1]});
  assert.deepEqual(latest().allowed,[true,true]);
  assert.match(await pref.textContent(),/卡 2.*已读回试用偏好/);
  for (const op of ['keep','restore']) {
    const start=events.length;
    mode='controllerBusy';
    await confirm(op);
    assert.deepEqual(ops(start),[op,'state']);
    assert.equal(events[start].status,409);
    assert.equal(JSON.parse(events[start].body).error,'busy');
    assert.equal(latest().writes,1);
    assert.match(await status.textContent(),op==='keep'?/保留未执行/:/手动恢复未执行/);
    assert.match(await pref.textContent(),/卡 2.*秒后尝试恢复/);
  }
  await confirm('restore');
  assert.deepEqual(latest().allowed,[true,false]);
  assert.match(await pref.textContent(),/原始用户偏好/);
  await tap('state');
  await button('try-1').tap();
  await tap('confirm');
  assert.deepEqual(latest().allowed,[false,false]);
  assert.equal(latest().writes,3);
  await confirm('keep');
  await tap('state');
  assert.equal(latest().writes,3);
  assert.match(await button('try-1').innerText(),/允许 5G/);
  mode='badCards';
  await tap('state');
  assert(await unavailable('try-1') && await unavailable('try-2'));
  assert.match(await status.textContent(),/卡槽读数不完整/);
  assert.equal(latest().writes,3);
  console.log('PASS 双卡角色分离、按卡允许与暂停 5G、取消、恢复、保留、拒绝复用票据，真实 Go 恢复记录，替身电话服务');
  mode='';
  for (const scenario of ['late','visible','pagehide','close']) {
    await call('cards');
    await tap('state');
    const start=events.length;
    await button('try-2').tap();
    try {
      if (scenario==='visible' || scenario==='pagehide') {
        await tap('confirm');
        assert(await button('keep').isVisible());
      } else {
        let arrived;
        const pending=new Promise(r=>{arrived=r;});
        hold={op:'allow_nr',until:new Promise(r=>{release=r;}),arrived};
        await button('confirm').tap();
        await pending;
      }
      const restored=await call('earlyCardRestore');
      assert.equal(restored.writes,2);
      assert.deepEqual(restored.allowed,[true,false]);
      await page.evaluate(kind=>{
        if (kind==='close') { closeSheet(0); return; }
        if (kind==='pagehide') { window.dispatchEvent(new Event('pagehide')); return; }
        Object.defineProperty(document,'hidden',{configurable:true,value:true});
        document.dispatchEvent(new Event('visibilitychange'));
        delete document.hidden;
        document.dispatchEvent(new Event('visibilitychange'));
      },scenario);
    } finally {
      if (hold) { release(); hold=null; }
    }
    await page.waitForFunction(()=>!api.writeInFlight);
    if (scenario!=='close') await idle();
    assert(await unavailable('keep') && await unavailable('restore'),scenario);
    assert.deepEqual(ops(start),['allow_nr']);
    if (scenario==='close') await open(true);
    else await tap('state');
    assert(await unavailable('keep') && await unavailable('restore'));
    assert.deepEqual(ops(start),['allow_nr','state']);
    assert.equal(latest().writes,2);
  }
  console.log('PASS 按卡试用提前恢复，离开后清除保留入口、忽略迟到回执，返回时只读重查');
  await call('modemRig');
  await tap('state');
  assert(await limits.isVisible(),await pref.textContent());
  assert.match(await button('lock-probe-1').innerText(),/默认数据卡/);
  assert.match(await button('lock-probe-2').innerText(),/当前数据卡/);
  const startProbe=events.length;
  await tap('lock-probe-1');
  assert.deepEqual(latest().input,{op:'probe',slot:1});
  assert(await unavailable('lock-serving'));
  assert.equal(latest().lockWrites,0);
  assert.match(await limits.innerText(),/卡 1.*高通/);
  assert.equal(await family.locator('option[value=nr_pci]').count(),0);
  assert.match(await limits.innerText(),/5G 锁状态未知/);
  await family.selectOption('sa');
  assert.deepEqual(await bands.allTextContents(),['n41','n78']);
  assert.equal(await limits.locator('.radio-bands [aria-pressed=true]').count(),0);
  await tap('lock-review');
  assert(await unavailable('lock-apply'));
  await bands.last().tap();
  await tap('lock-review');
  assert.match(await limits.innerText(),/仅保留 n78/);
  await tap('lock-edit');
  await tap('lock-clear');
  await tap('lock-all');
  assert.equal(await limits.locator('.radio-bands [aria-pressed=true]').count(),2);
  await tap('lock-review');
  assert(await unavailable('lock-apply'));
  await fits();
  await bands.first().tap();
  await bands.last().tap();
  assert.match(await limits.innerText(),/至少保留/);
  await tap('lock-review');
  assert.match(await limits.innerText(),/仅保留 n78/);
  await tap('lock-edit');
  await tap('lock-review');
  assert.equal(events.length,startProbe+1);
  await tap('lock-apply');
  assert.deepEqual(latest().input,{op:'apply',slot:1,family:'sa',bands:[78],token:JSON.parse(events[startProbe].body).lock.token});
  assert.equal(latest().lockWrites,1);
  assert(await button('lock-restore').isVisible(),await limits.innerText());
  assert(await unavailable('try-2'));
  await tap('state');
  assert(await button('lock-restore').isVisible(),await panel.innerText());
  assert.equal(await status.textContent(),'');
  assert.equal(latest().lockWrites,1);
  await tap('lock-restore');
  assert.equal(latest().lockWrites,2);
  assert.match(await limits.innerText(),/两次读回所选卡原始策略/);
  await tap('lock-cancel');
  await tap('lock-probe-2');
  assert.match(await limits.innerText(),/5G SA|仅调整 4G/);
  assert.equal(await family.locator('option[value=nr_pci]').count(),0);
  await tap('lock-expert');
  await family.selectOption('nr_pci');
  await button('lock-band').selectOption('41');
  assert.deepEqual(await button('lock-scs').locator('option').allTextContents(),['请选择','15 kHz','30 kHz']);
  await button('lock-channel').fill('510030');
  await button('lock-scs').selectOption('15');
  await button('lock-pci').fill('11');
  await button('lock-band').selectOption('78');
  assert.equal(await button('lock-channel').inputValue(),'');
  assert.equal(await button('lock-pci').inputValue(),'');
  assert.deepEqual(await button('lock-scs').locator('option').allTextContents(),['30 kHz']);
  await button('lock-channel').fill('630048');
  await button('lock-scs').selectOption('30');
  await tap('lock-review');
  assert.match(await limits.innerText(),/完整的整数/);
  assert.equal(latest().lockWrites,2);
  await button('lock-pci').fill('0');
  assert.doesNotMatch(await limits.innerText(),/完整的整数/);
  await fits();
  await limits.evaluate(el=>el.scrollIntoView({block:'center'}));
  if (process.env.HNC_LOCK_SCREEN) await page.screenshot({path:process.env.HNC_LOCK_SCREEN});
  await button('lock-channel').fill('630049');
  await tap('lock-review');
  assert.equal(latest().input.op,'review');
  assert.equal(latest().status,409);
  assert.equal(latest().lockWrites,2);
  assert.doesNotMatch(latest().body,/630049/);
  assert.match(await button('lock-info').textContent(),/SSB/);
  assert.equal(await button('lock-channel').inputValue(),'630049');
  assert.equal(await button('lock-pci').inputValue(),'0');
  assert(await unavailable('lock-apply'));
  await button('lock-channel').fill('630048');
  await tap('lock-review');
  assert.equal(latest().status,200);
  assert.equal(latest().lockWrites,2);
  assert.doesNotMatch(latest().body,/630048/);
  assert.match(await limits.innerText(),/SSB 630048 · 30 kHz · PCI 0/);
  await tap('lock-apply');
  assert.equal(latest().lockWrites,3);
  assert.equal(latest().input.pci,0);
  assert.equal(latest().input.slot,2);
  assert.doesNotMatch(latest().body,/630048|[a-f0-9]{64}/);
  assert.doesNotMatch(await limits.textContent(),/630048/);
  // A real 409 busy means the operation did not run. Recover the
  // current countdown read-only and leave any retry to the user.
  for (const op of ['extend','restore']) {
    const start=events.length;
    mode='controllerBusy';
    await tap('lock-'+op);
    assert.deepEqual(ops(start),[op,'state']);
    assert.equal(events[start].status,409);
    assert.equal(JSON.parse(events[start].body).error,'busy');
    assert.equal(latest().lockWrites,3);
    assert.match(await limits.innerText(),op==='extend'?/延长未执行/:/手动恢复未执行/);
    assert.match(await button('lock-left').innerText(),/后尝试恢复/);
    assert(await button('lock-restore').isVisible());
    assert(await button('lock-extend').isVisible());
  }
  await tap('lock-extend');
  assert.match(await limits.innerText(),/30 分钟/);
  assert.equal(latest().lockWrites,3);
  assert(await unavailable('lock-extend'));
  await tap('lock-restore');
  assert.equal(latest().lockWrites,4);
  await tap('lock-cancel');
  await tap('lock-probe-1');
  await tap('lock-android');
  assert.equal(latest().input.backend,'android');
  assert.equal(latest().lockWrites,4);
  assert.equal(await family.locator('option[value$=_pci]').count(),0);
  await tap('lock-expert');
  assert.equal(await family.locator('option[value$=_pci]').count(),0);
  await family.selectOption('lte_channel');
  await button('lock-band').selectOption('1');
  await button('lock-channel').fill('0');
  await tap('lock-review');
  assert.match(await limits.innerText(),/EARFCN 0/);
  await tap('lock-apply');
  assert.equal(latest().lockWrites,5);
  assert.equal(latest().input.channel,0);
  assert.match(await limits.innerText(),/系统选网/);
  await tap('lock-restore');
  assert.equal(latest().lockWrites,6);
  await tap('lock-cancel');
  remote=true;
  await tap('lock-probe-2');
  assert.equal(latest().status,403);
  assert.equal(latest().lockWrites,6);
  assert.match(await limits.innerText(),/仅限热点手机/);
  remote=false;
  await call('lteOnly');
  await tap('state');
  await tap('lock-probe-1');
  assert.equal(await family.locator('option[value=sa]').count(),0);
  await tap('lock-android');
  assert.deepEqual(await family.locator('option').allTextContents(),['4G 频段']);
  await tap('lock-expert');
  assert.deepEqual(await family.locator('option').allTextContents(),['4G 频点']);
  await family.selectOption('lte_channel');
  await button('lock-channel').fill('10');
  await tap('lock-review');
  drop=true;
  const lostReply=events.length;
  await tap('lock-apply');
  assert.deepEqual(ops(lostReply),['apply']);
  assert.equal(latest().lockWrites,1);
  assert.match(await limits.innerText(),/勿重复写入/);
  assert(await unavailable('lock-apply'));
  await tap('lock-state');
  assert(await button('lock-restore').isVisible());
  assert.equal(latest().lockWrites,1);
  await page.evaluate(()=>{
    Object.defineProperty(document,'hidden',{configurable:true,value:true});
    document.dispatchEvent(new Event('visibilitychange'));
    delete document.hidden;
    document.dispatchEvent(new Event('visibilitychange'));
  });
  assert.equal(await limits.textContent(),'');
  assert.match(await pref.innerText(),/刷新偏好/);
  await tap('state');
  await tap('lock-restore');
  assert.deepEqual(ops(lostReply),['apply','state','state','restore']);
  assert.equal(latest().lockWrites,2);
  await tap('lock-cancel');
  hold={op:'probe',until:new Promise(r=>{release=r;})};
  try {
    await Promise.all([page.waitForRequest(base+prefix+'lock'),button('lock-probe-2').tap()]);
    await page.evaluate(()=>{
      Object.defineProperty(document,'hidden',{configurable:true,value:true});
      document.dispatchEvent(new Event('visibilitychange'));
      delete document.hidden;
    });
  } finally { release(); hold=null; }
  await idle();
  assert.equal(await limits.textContent(),'');
  assert.equal(latest().lockWrites,2);
  await call('nrOnly');
  await tap('state');
  assert(await unavailable('try-1') && await unavailable('try-2'));
  assert.match(await pref.innerText(),/未允许 4G/);
  await tap('lock-probe-1');
  assert.deepEqual(await family.locator('option').allTextContents(),['5G SA 频段']);
  assert.equal(latest().lockWrites,0);
  await call('modemRig');
  await tap('state');
  await tap('lock-probe-1');
  await family.selectOption('sa');
  await bands.first().tap();
  await tap('lock-review');
  assert(await button('lock-apply').isVisible());
  const beforeSwitch=events.length;
  await tap('try-2');
  assert(await unavailable('lock-apply'));
  assert.match(await page.locator('#radio-prompt').innerText(),/卡 2/);
  assert.deepEqual(ops(beforeSwitch),[]);
  await tap('cancel');
  await call('modemRig');
  await tap('state');
  await tap('lock-probe-1');
  await family.selectOption('sa');
  await bands.first().tap();
  await tap('lock-review');
  await tap('assess'); // fake phone active=2, observation now attached to 1
  assert.match(await pref.innerText(),/上网卡已变化/);
  assert(await unavailable('lock-apply') && await unavailable('try-2'));
  assert.equal(latest().lockWrites,0);
  await tap('state');
  await page.evaluate(()=>{
    const orig=window.req;
    window.req=function(method,path) {
      if (path==='/api/radio/lock') {
        window.req=orig;
        return Promise.reject(HttpError('401',401));
      }
      return orig(...arguments);
    };
  });
  await tap('lock-probe-1');
  assert.match(await limits.innerText(),/本机授权/);
  assert(await unavailable('lock-apply'));
  await call('nasNR');
  const readOffset=events.length;
  mode='controllerBusy';
  await tap('state');
  assert.deepEqual(ops(readOffset),['state','state']);
  assert.equal(events[readOffset].status,409);
  assert.equal(JSON.parse(events[readOffset].body).error,'busy');
  await tap('lock-probe-1');
  assert.deepEqual(await family.locator('option').allTextContents(),['5G SA 频段']);
  assert(await unavailable('lock-expert'));
  await call('nasD7');
  await tap('state');
  await tap('lock-probe-1');
  assert.deepEqual(await bands.allTextContents(),['B1','B3','B41','B66']);
  await tap('lock-expert');
  assert.deepEqual(await family.locator('option').allTextContents(),['4G 频点 + PCI']);
  assert.deepEqual(await button('lock-band').locator('option').allTextContents(),['B1','B3','B41']);
  await button('lock-band').selectOption('3');
  await button('lock-channel').fill('1220');
  await button('lock-pci').fill('0');
  await tap('lock-review');
  assert.match(await button('lock-info').textContent(),/16 位/);
  assert(await unavailable('lock-apply'));
  await tap('lock-simple');
  assert.equal(await button('lock-channel').count(),0);
  await call('nasLTE');
  await tap('state');
  await tap('lock-probe-1');
  assert.deepEqual(await family.locator('option').allTextContents(),['4G 频段']);
  await bands.last().tap();
  await tap('lock-review');
  const applyOffset=events.length;
  mode='lockEnd';
  await tap('lock-apply');
  assert.equal(latest().lockWrites,1);
  assert.deepEqual(latest().input.bands,[66]);
  // 页面倒计时独立运行，到期查询可能早于 expireLock 的回执。
  mode='controllerBusy';
  await call('expireLock');
  await limits.getByText(/两次读回所选卡原始策略/).waitFor();
  await idle();
  assert.deepEqual(ops(applyOffset),['apply','state','state']);
  assert.equal(latest().lockWrites,2);
  assert.equal(events[applyOffset+1].status,409);
  await tap('state');
  assert.match(await limits.innerText(),/上次试用.*卡 1.*4G 频段.*两次读回所选卡原始策略/);
  assert(await button('lock-probe-2').isVisible());
  assert.equal(latest().lockWrites,2);
  await call('rfOff');
  await tap('state');
  await tap('lock-probe-1');
  assert.equal(latest().rfReads,0);
  await tap('lock-observe');
  assert.equal(latest().status,409);
  assert.match(await button('lock-sample').textContent(),/定位/);
  assert.equal(latest().rfReads,0);
  assert.equal(latest().lockWrites,0);
  await bands.first().tap();
  await tap('lock-review');
  assert(await button('lock-apply').isVisible());
  await call('rfMany');
  await tap('state');
  await tap('lock-probe-1');
  await family.selectOption('sa');
  assert.equal(await bands.count(),12);
  assert.match(await limits.innerText(),/5G 频段可选。5G 锁状态未知/);
  assert.equal(await bands.last().evaluate(el=>getComputedStyle(el).textAlign),'center');
  assert.equal(latest().rfReads,0);
  await snapshot(process.env.HNC_BANDS_SCREEN);
  // The cyber theme has a compact global button rule. It must not
  // reduce the tap targets on the trial sheet, even at 320px.
  assert.deepEqual(await limits.evaluate(el=>{
    const root=document.documentElement, saved=[root.getAttribute('data-style'),root.getAttribute('data-glass')];
    try {
      root.removeAttribute('data-glass');
      root.setAttribute('data-style','cyber');
      const actions=['radio-lock-review','radio-lock-cancel'].map(id=>el.querySelector('#'+id));
      return actions.map(node=>node.offsetHeight>=44 && node.offsetWidth>=44);
    } finally {
      ['data-style','data-glass'].forEach((k,i)=>{
        if(saved[i]===null) root.removeAttribute(k);
        else root.setAttribute(k,saved[i]);
      });
    }
  }),[true,true]);
  const rfStart=events.length;
  await tap('lock-observe');
  assert.deepEqual(ops(rfStart),['observe']);
  assert.equal(latest().rfReads,1);
  assert.equal(latest().lockWrites,0);
  assert.doesNotMatch(latest().body,/channel|token|slot_index|[a-f0-9]{64}/i);
  assert.match(await button('lock-sample').textContent(),/4G B3.*5G n78.*辅助载波/);
  assert.equal(await limits.locator('.radio-bands [aria-pressed=true]').count(),0);
  await snapshot(process.env.HNC_RF_SCREEN);
  await bands.last().tap();
  await tap('lock-review');
  assert.match(await limits.innerText(),/仅保留 n78/);
  assert.doesNotMatch(await limits.textContent(),/4G B3/);
  assert.equal(latest().lockWrites,0);
  await snapshot(process.env.HNC_REVIEW_SCREEN);
  await tap('lock-edit');
  await tap('lock-expert');
  assert(await unavailable('lock-observe'));
  assert.equal(await family.locator('option[value=nr_pci]').count(),0);
  await tap('lock-android');
  assert(await unavailable('lock-observe'));
  assert.equal(latest().rfReads,1);
  assert.equal(latest().lockWrites,0);
  console.log('PASS 手动查看频段、拒绝时仍可编辑、按卡范围、结果不预选不保留、不自动切换通道');

  console.log('PASS 单制式、D7 重叠、拒绝保留草稿、更换频段清空参数、忙时仅读回、返回后保留结果');
  console.log('PASS 限时试用与恢复，角色交叉、频段子集、NR SSB+PCI 0、未知锁拒绝、系统选网 EARFCN 0、远程拒绝，替身基带');
  assert(events.every(e=>e.method==='POST'));
  assert.deepEqual(errors,[]);
  console.log('PASS 30 秒验证二次确认、取消、冲突、仅恢复、迟到回执隔离，电话服务为替身');

  async function verifyCurrent() {
    // Run against the real controller. Only its Binder and NAS pipes use fixtures.
    const probeData=async rig=>{
      mode='';
      await call(rig);
      const start=events.length;
      await tap('state');
      await tap('lock-probe-2');
      assert.deepEqual(ops(start),['state','probe']);
      assert.equal(latest().servingReads,0);
      assert.equal(latest().rfReads,0);
      assert.equal(latest().lockWrites,0);
      const offer=JSON.parse(latest().body).lock;
      assert.equal(offer.state,'ready',await limits.innerText());
      assert.equal(await button('lock-serving').isVisible(),offer.can_measure===true);
      return offer;
    };
    const guidedRead=async (offer,rat,receipt=false)=>{
      const start=events.length;
      await tap('lock-serving');
      assert.deepEqual(ops(start),['serving']);
      assert.deepEqual(latest().input,{op:'serving',slot:2,token:offer.token});
      const v=JSON.parse(latest().body).lock;
      assert.equal(v.state,'measured',await limits.innerText());
      assert.equal(v.rat,rat);
      assert.equal(!!v.receipt_only,receipt);
      assert.match(v.sample,/^[a-f0-9]{32}$/);
      assert(v.seconds>0 && v.seconds<=30);
      assert(!['channel','band','scs','pci','bands','token','targets','rf'].some(k=>k in v));
      assert.equal(latest().lockWrites,0);
      assert(latest().servingReads>0);
      assert.equal(latest().rfReads,0);
      const markup=await limits.innerHTML();
      assert(!markup.includes(v.sample) && !markup.includes(offer.token));
      assert.doesNotMatch(await limits.innerText(),/630048|1789|989|246/);
      assert.equal(await button('lock-current-channel').isVisible(),rat==='nr');
      assert(await button('lock-current-pci').isVisible(),await limits.innerText());
      assert(await unavailable('lock-apply'));
      return {slot:2,token:offer.token,sample:v.sample};
    };
    const guidedReview=async (keys,family,receipt=false)=>{
      const start=events.length, reads=latest().servingReads;
      await tap(family==='nr_channel'?'lock-current-channel':'lock-current-pci');
      assert.deepEqual(ops(start),['review']);
      assert.deepEqual(latest().input,{op:'review',...keys,family});
      assert.equal(latest().status,200,await limits.innerText());
      assert.equal(latest().lockWrites,0);
      assert.equal(latest().servingReads,reads);
      const markup=await limits.innerHTML();
      assert(!markup.includes(keys.sample) && !markup.includes(keys.token));
      assert.equal(await button('lock-accept').isVisible(),receipt);
      assert.equal(await button('lock-apply').isDisabled(),receipt);
      if (receipt) assert(!await button('lock-accept').isChecked());
    };
    // Toggle the same five CSS themes on the live 320px sheet. Include
    // the full checkbox label in the target size check.
    const fitsThemes=async()=>assert.deepEqual(await limits.evaluate(el=>{
      const root=document.documentElement, keys=['data-style','data-glass','data-theme'];
      const saved=keys.map(k=>root.getAttribute(k)), failures=[];
      const set=values=>keys.forEach((k,i)=>{
        if (values[i]) root.setAttribute(k,values[i]); else root.removeAttribute(k);
      });
      try {
        for (const theme of ['light','dark']) {
          for (const [style,glass] of [['apple','liquid'],['apple','frosted'],['alpha2'],['cyber'],[null]]) {
            set([style,glass,theme]);
            for (const node of [el,...el.querySelectorAll('button,select,summary,.radio-caution label')]) {
              if (!node.getClientRects().length) continue;
              const r=node.getBoundingClientRect();
              if (node.scrollWidth>node.clientWidth+1 || r.left<0 || r.right>innerWidth || r.width<44 || r.height<44)
                failures.push([theme,style,glass,node.id||node.tagName,r.width,r.height]);
            }
          }
        }
      } finally { set(saved); }
      return failures;
    }),[]);
    await probeData('rangeRisk');
    assert.match(await button('lock-android').innerText(),/4G 单频点.*仅限搜索范围/);
    await tap('lock-android');
    assert.equal(JSON.parse(latest().body).lock.state,'unavailable');
    assert.match(await limits.innerText(),/2G 频段/);
    assert(await unavailable('lock-apply') && await unavailable('lock-serving'));
    assert.equal(latest().lockWrites,0);
    const only=await probeData('servingOnly');
    assert(await unavailable('lock-family') && await unavailable('lock-review'));
    await guidedReview(await guidedRead(only,'nr',true),'nr_pci',true);
    await button('lock-accept').check();
    const newProbe=events.length;
    await tap('state');
    assert.deepEqual(ops(newProbe),['state']);
    assert(await unavailable('lock-apply') && await unavailable('lock-accept'));
    assert.equal(latest().lockWrites,0);
    const disconnected=await probeData('servingDown');
    assert(!disconnected.can_measure && await unavailable('lock-serving'));
    await probeData('rfOff');
    await tap('lock-expert');
    await family.selectOption('nr_pci');
    await button('lock-channel').fill('510030');
    await button('lock-pci').fill('0');
    await tap('lock-serving');
    assert.equal(latest().status,409);
    assert.match(await button('lock-serving-info').innerText(),/定位/);
    assert.equal(latest().servingReads,0);
    assert.equal(latest().lockWrites,0);
    assert.equal(await button('lock-channel').inputValue(),'510030');
    assert.equal(await button('lock-pci').inputValue(),'0');
    for (const bad of ['wrongSampleSlot','missingReceipt','leakedSample','shortSample']) {
      await probeData('servingAck');
      mode=bad;
      await tap('lock-serving');
      assert.equal(latest().status,200);
      if (bad==='shortSample') {
        await button('lock-serving-info').filter({hasText:/已过期/}).waitFor();
      } else assert.match(await button('lock-serving-info').innerText(),/未能核对/);
      assert(await unavailable('lock-apply') && await unavailable('lock-current-channel'));
      assert.equal(latest().lockWrites,0);
      assert.doesNotMatch(await limits.innerText(),/630048/);
    }
    const draft=await probeData('modemRig');
    await family.selectOption('sa');
    await bands.last().tap();
    await family.selectOption('lte');
    assert.equal(await limits.locator('.radio-bands [aria-pressed=true]').count(),0);
    await family.selectOption('sa');
    await tap('lock-expert');
    await tap('lock-simple');
    assert.equal(await family.inputValue(),'sa');
    assert.equal(await bands.last().getAttribute('aria-pressed'),'true');
    await guidedRead(draft,'nr');
    await tap('lock-manual');
    assert.equal(await family.inputValue(),'sa');
    assert.equal(await bands.last().getAttribute('aria-pressed'),'true');
    assert(await unavailable('lock-current-pci'));
    await tap('lock-review');
    assert.match(await limits.innerText(),/仅保留 n78/);
    assert.equal(latest().op,'serving');
    assert.equal(latest().lockWrites,0);
    const stale=await probeData('servingAck');
    const staleKeys=await guidedRead(stale,'nr',true);
    await guidedReview(staleKeys,'nr_channel',true);
    await button('lock-accept').check();
    const staleStart=events.length;
    await page.evaluate(()=>{
      const now=Date.now;
      try {
        Date.now=()=>now()+31000;
        document.getElementById('radio-lock-apply').click(); // a timer tick has not run yet
      } finally { Date.now=now; }
    });
    assert.deepEqual(ops(staleStart),[]);
    assert(await unavailable('lock-apply') && await unavailable('lock-accept'));
    assert.match(await limits.innerText(),/已过期/);
    const delayed=await probeData('modemRig');
    await guidedRead(delayed,'nr');
    hold={op:'review',until:new Promise(r=>{release=r;})};
    try {
      await Promise.all([page.waitForRequest(base+prefix+'lock'),button('lock-current-channel').tap()]);
      await page.evaluate(()=>window.dispatchEvent(new Event('pagehide')));
    } finally { release(); hold=null; }
    await idle();
    assert.equal(await limits.textContent(),'');
    assert.equal(latest().lockWrites,0);
    const reopening=await probeData('servingAck');
    await guidedRead(reopening,'nr',true);
    const beforeClose=events.length;
    await page.evaluate(()=>closeSheet(0));
    await page.locator('#sheet.show').waitFor({state:'hidden'});
    await open(true);
    assert.deepEqual(ops(beforeClose),['state']);
    assert(await unavailable('lock-current-pci') && await unavailable('lock-apply'));
    console.log('PASS 当前小区按需读取，离线、定位关闭、异常回执、倒计时、后台迟到核对均不授权，保留手动草稿');

    const ack=await probeData('servingAck');
    assert(ack.can_measure && ack.receipt_only);
    assert.equal(ack.options.nr_cell,false);
    assert.deepEqual(ack.targets.nr,[]);
    assert(await unavailable('lock-expert'));
    assert.equal(await family.locator('option[value^="nr_"]').count(),0);
    await fitsThemes();
    await snapshot(process.env.HNC_SERVING_SCREEN);
    const ackKeys=await guidedRead(ack,'nr',true);
    await fitsThemes();
    await snapshot(process.env.HNC_TARGET_SCREEN);
    await guidedReview(ackKeys,'nr_channel',true);
    await button('lock-accept').check();
    assert(await button('lock-apply').isEnabled());
    await tap('lock-edit');
    await guidedReview(ackKeys,'nr_pci',true); // consent must not carry over to a different family
    await fitsThemes();
    await snapshot(process.env.HNC_CONSENT_SCREEN);
    const ackStart=events.length;
    await button('lock-apply').evaluate(b=>{ b.disabled=false; b.click(); b.disabled=true; });
    await button('lock-accept').check();
    assert.deepEqual(ops(ackStart),[]);
    await tap('lock-apply');
    assert.deepEqual(latest().input,{op:'apply',...ackKeys,family:'nr_pci',accept_unknown:true});
    assert.equal(latest().status,200,await limits.innerText());
    assert.equal(latest().lockWrites,1);
    assert.equal(JSON.parse(latest().body).lock.service_match,true);
    assert((await limits.innerText()).includes(JSON.parse(latest().body).lock.detail));
    assert.match(await limits.innerText(),/后续仍可能切换小区/);
    assert(await unavailable('lock-extend'));
    assert(await button('lock-restore').isVisible());
    await snapshot(process.env.HNC_MATCH_SCREEN);
    await tap('lock-restore');
    assert.deepEqual(ops(ackStart),['apply','restore']);
    assert.equal(latest().status,409);
    assert.equal(latest().lockWrites,2);
    const end=JSON.parse(latest().body).lock;
    assert.equal(end.state,'unconfirmed');
    assert(!end.token);
    assert.match(end.notice,/^[a-f0-9]{32}$/);
    const unresolved=async canClose=>{
      const text=await limits.innerText();
      assert.match(text,/上次试用 · 卡 2 · 5G 频点[\s\S]*解除状态未确认/);
      assert.match(text,/其他试用、回滚和卸载暂停/);
      assert.match(text,/不会改动网络，也不能证明已解锁/);
      for (const name of ['lock-restore','lock-extend','lock-apply','lock-probe-2','try-1','try-2','restore']) {
        assert(await unavailable(name),name);
      }
      assert.equal(await button('lock-acknowledge').isVisible(),canClose);
      assert(await button('lock-cancel').isVisible());
      assert.equal(latest().lockWrites,2);
      assert.equal(latest().writes,0);
      assert.doesNotMatch(await panel.innerHTML(),/[a-f0-9]{32}/);
    };
    await unresolved(true);
    assert((await limits.innerText()).includes(end.detail));
    await fitsThemes();
    await snapshot(process.env.HNC_UNCONFIRMED_SCREEN);
    const noticeStart=events.length;
    await button('lock-acknowledge').evaluate(el=>el.click()); // no synthetic dismissals
    await tap('lock-cancel');
    const pending=JSON.parse(latest().body).preference;
    assert.equal(pending.state,'readonly');
    assert(!pending.cards && !pending.can_trial && !pending.can_restore && !pending.token);
    assert.equal(pending.lock.notice,end.notice);
    assert.equal(pending.lock.slot,pending.slot);
    assert.deepEqual(ops(noticeStart),['state']);
    await unresolved(true);
    for (mode of ['noticeReadLost','noNotice','legacyNotice','badNotice','noticeMismatch']) {
      await tap('state');
      await unresolved(false);
    }
    mode='';
    await tap('state');
    await unresolved(true);
    assert(ops(noticeStart).every(op=>op==='state'));
    // The inert warning survives restart, its old in-memory ID does not.
    await call('restart');
    const staleAck=events.length;
    await tap('lock-acknowledge');
    assert.deepEqual(ops(staleAck),['acknowledge']);
    assert.deepEqual(latest().input,{op:'acknowledge',notice:end.notice});
    assert.equal(latest().status,409);
    await unresolved(false);
    assert.match(await limits.innerText(),/请刷新偏好/);
    await tap('lock-cancel');
    await unresolved(true);
    const current=JSON.parse(latest().body).preference.lock;
    assert.notEqual(current.notice,end.notice);
    assert.equal(current.family,'nr_pci');
    assert.match(await limits.innerText(),/上次试用 · 卡 2 · 5G 频点 \+ PCI/);
    const closeWarning=async (id,background)=>{
      const start=events.length;
      hold={op:'acknowledge',until:new Promise(r=>{release=r;})};
      try {
        await Promise.all([page.waitForRequest(base+prefix+'lock'),button('lock-acknowledge').tap()]);
        assert(await unavailable('lock-acknowledge') && await unavailable('state'));
        await button('lock-acknowledge').evaluate(el=>el.click());
        if (background) await page.evaluate(()=>window.dispatchEvent(new Event('pagehide')));
      } finally { release(); hold=null; }
      await idle();
      assert.deepEqual(ops(start),['acknowledge']);
      assert.deepEqual(latest().input,{op:'acknowledge',notice:id});
      assert.equal(latest().status,200);
      assert.equal(latest().lockWrites,2);
      assert.equal(latest().writes,0);
      const closed=JSON.parse(latest().body).lock;
      assert.equal(closed.state,'idle');
      if (background) assert.equal(await limits.textContent(),'');
      else {
        assert((await pref.innerText()).includes(closed.detail));
        assert(await limits.isHidden());
        assert.equal(await panel.getByRole('button',{name:'刷新偏好',exact:true}).count(),1);
        assert(await button('state').isVisible());
        assert(await unavailable('lock-acknowledge') && await unavailable('lock-probe-2'));
      }
    };
    await closeWarning(current.notice,false);
    await tap('state');
    assert(await button('lock-probe-2').isVisible());
    assert.equal(latest().lockWrites,2);
    console.log('PASS 未确认解除提醒跨重启保留，旧凭据、缺失回执及刷新失败不开放写入，本机主动关闭只发一次且不改网络');
    // The same uncertain outcome comes back with HTTP 200 on a state read
    // after the independent timer has already attempted the restoration.
    const auto=await probeData('servingAck');
    await guidedReview(await guidedRead(auto,'nr',true),'nr_channel',true);
    await button('lock-accept').check();
    await tap('lock-apply');
    assert.equal(latest().lockWrites,1);
    const autoStart=events.length;
    await call('expireLock');
    await tap('lock-state');
    assert.deepEqual(ops(autoStart),['state']);
    assert.equal(latest().status,200);
    assert.equal(latest().lockWrites,2);
    await unresolved(true);
    await closeWarning(JSON.parse(latest().body).lock.notice,true);
    console.log('PASS 320px 五种外观双色，5G 仅回执不开放手填，独立确认、无法延长、到期提醒与后台迟到回执隔离');
    for (const [rig,rat,target] of [['modemRig','nr','nr_channel'],['servingLTE','lte','lte_pci']]) {
      const offer=await probeData(rig);
      const keys=await guidedRead(offer,rat);
      await guidedReview(keys,target);
      const start=events.length;
      drop=rat==='lte';
      await tap('lock-apply');
      assert.deepEqual(latest().input,{op:'apply',...keys,family:target});
      assert.deepEqual(ops(start),['apply']);
      assert.equal(latest().status,200,await limits.innerText());
      assert.equal(latest().lockWrites,1);
      if (rat==='lte') {
        assert.match(await limits.innerText(),/勿重复写入/);
        await tap('lock-state');
        assert.deepEqual(ops(start),['apply','state']);
        assert.equal(latest().lockWrites,1);
      }
      assert(await button('lock-restore').isVisible(),await limits.innerText());
      await tap('lock-restore');
      assert.equal(latest().lockWrites,2);
      assert.equal(JSON.parse(latest().body).lock.state,'restored');
    }
    console.log('PASS 当前 5G 单频点与 4G 频点 + PCI，核对和试用均只传凭据，丢失回执不重发');

    // Lose only the simulated modem's CLEAR reply. A recovering token
    // alone cannot offer manual closure while rechecks are outstanding.
    const lost=await probeData('servingAck');
    await guidedReview(await guidedRead(lost,'nr',true),'nr_pci',true);
    await button('lock-accept').check();
    await tap('lock-apply');
    await call('dropClearReply');
    await tap('lock-restore');
    assert.equal(latest().status,409);
    assert.equal(JSON.parse(latest().body).lock.state,'recovering');
    const section=button('lock-external'), summary=section.locator('summary');
    const agreed=button('lock-external-check'), stop=button('lock-finish-external');
    assert.equal(await section.count(),0);
    assert.equal(latest().lockWrites,2);
    const afterClear=events.length;
    await call('checkClear');
    await tap('lock-state');
    const exhausted=JSON.parse(latest().body).lock;
    assert.equal(exhausted.state,'recovering');
    assert.equal(exhausted.receipt_only,true);
    assert.match(exhausted.external_review,/^[a-f0-9]{32}$/);
    assert.notEqual(exhausted.token,exhausted.external_review);
    assert(await summary.isVisible());
    assert(!await stop.isVisible());
    for (externalFields of [{external_review:undefined},{external_review:'invalid'},{external_review:exhausted.token},{can_recheck_external:true},
      {token:undefined},{receipt_only:false},{backend:'android'},{family:'lte_pci'},{state:'trial',seconds:60}]) {
      await tap('state');
      assert.equal(await section.count(),0);
      assert(await unavailable('lock-recheck-external'));
    }
    const reveal=async fields=>{
      externalFields=fields;
      await tap('state');
      externalFields=undefined;
      assert(await summary.isVisible());
      assert(!await stop.isVisible());
      assert(await button('lock-restore').isVisible());
      assert.doesNotMatch(await panel.innerHTML(),/[a-f0-9]{32}/);
      await summary.tap();
      assert.match(await limits.innerText(),/厂商工具.*不能解锁/);
      assert(!await agreed.isChecked());
      assert(await stop.isDisabled());
    };
    await reveal({family:'nr_channel'});
    await agreed.check();
    assert(await stop.isEnabled());
    await summary.tap();
    await summary.tap();
    assert(!await agreed.isChecked());
    await page.evaluate(()=>window.dispatchEvent(new Event('pagehide')));
    assert(await limits.isHidden());
    assert(ops(afterClear).every(op=>op==='state'));
    const expired=(exhausted.external_review[0]==='0'?'1':'0')+exhausted.external_review.slice(1);
    // Reject a plausible end receipt if it belongs to the other SIM, another
    // action or still carries credentials, even when the HTTP result is OK.
    const wrongEnd={state:'ended_external',slot:exhausted.slot,backend:'qmi',family:exhausted.family,detail:'无效结果'};
    assert.equal(wrongEnd.family,'nr_pci');
    for (externalFailure of [undefined,exhausted,{state:'ended_external',token:exhausted.token,detail:'无效结果'},
      {state:'ended_external'}, {...wrongEnd,slot:3-exhausted.slot}, {...wrongEnd,family:'nr_channel'},
      {...wrongEnd,external_review:expired}, {...wrongEnd,unrecognized:true}]) {
      await reveal({external_review:expired});
      await agreed.check();
      const start=events.length;
      await tap('lock-finish-external');
      assert.deepEqual(ops(start),['finish_external']);
      assert.equal(latest().status,409);
      assert.deepEqual(latest().input,{op:'finish_external',token:expired});
      assert.equal(await section.count(),0);
      assert.doesNotMatch(await panel.innerText(),/无效结果/);
      if (externalFailure===exhausted) assert(await button('lock-restore').isVisible());
      else assert.match(await pref.innerText(),/请刷新偏好/);
    }
    externalFailure=undefined;
    // Interrupt a genuine local review, after all scheduled checks have stopped.
    // A passive refresh must not re-arm it or send a modem command.
    await reveal();
    await call('externalCall');
    await agreed.check();
    await tap('lock-finish-external');
    assert.equal(latest().status,409);
    assert.equal(JSON.parse(latest().body).lock.can_recheck_external,true);
    assert.equal(await section.count(),0);
    await call('externalIdle');
    await tap('state');
    assert.equal(await section.count(),0);
    const retry=events.length;
    await tap('lock-recheck-external');
    assert.deepEqual(ops(retry),['recheck_external']);
    assert.equal(latest().status,200);
    const renewed=JSON.parse(latest().body).lock;
    assert.notEqual(renewed.external_review,exhausted.external_review);
    assert.equal(renewed.token,exhausted.token);
    assert(await summary.isVisible());
    assert(!await agreed.isChecked());
    const afterRecheck=events.length;
    let recoveringView;
    for (const background of [true,false]) {
      await reveal(background?{external_review:expired}:undefined);
      if (!background) recoveringView=latest().body;
      await fitsThemes();
      if (!background) await snapshot(process.env.HNC_EXTERNAL_SCREEN);
      const start=events.length;
      await agreed.check();
      await stop.evaluate(el=>el.click());
      assert.deepEqual(ops(start),[]); // Require a trusted button tap too.
      hold={op:'finish_external',until:new Promise(r=>{release=r;})};
      try {
        await Promise.all([page.waitForRequest(base+prefix+'lock'),stop.tap()]);
        assert.equal(await section.count(),0);
        assert(await button('state').isDisabled());
        if (background) await page.evaluate(()=>window.dispatchEvent(new Event('pagehide')));
      } finally { release(); hold=null; }
      await idle();
      assert.deepEqual(ops(start),['finish_external']);
      assert.deepEqual(latest().input,{op:'finish_external',token:background?expired:renewed.external_review});
      if (background) {
        assert(await limits.isHidden());
        assert.doesNotMatch(await pref.innerText(),/无法确认本机恢复是否已停止/);
      }
    }
    assert.equal(latest().status,200);
    const ended=JSON.parse(latest().body).lock;
    assert.equal(ended.state,'ended_external');
    assert(!ended.token && !ended.external_review);
    assert((await pref.innerText()).includes(ended.detail));
    assert.match(await pref.innerText(),/无法确认已解锁/);
    assert.equal(await panel.getByRole('button',{name:'刷新偏好',exact:true}).count(),1);
    await page.evaluate(()=>window.dispatchEvent(new Event('pagehide')));
    await tap('state');
    assert.equal(JSON.parse(latest().body).preference.recent_lock.state,'ended_external');
    assert.match(await limits.innerText(),/上次试用.*无法确认已解锁/);
    assert(events.slice(afterClear).every(e=>['state','recheck_external','finish_external'].includes(e.op) && e.lockWrites===2 && e.writes===0));
    // 模拟另一个页面还停留在恢复中。只重放它先前的画面，刷新记录和偏好均读取真实控制器。
    delayedPreference=recoveringView;
    await tap('state');
    const reads=events.length;
    await tap('lock-state');
    assert.deepEqual(JSON.parse(latest().body).lock,ended);
    assert((await limits.innerText()).includes(ended.detail),await limits.innerText());
    assert(await unavailable('lock-restore') && await unavailable('lock-finish-external'));
    await tap('state');
    assert.deepEqual(JSON.parse(latest().body).preference.recent_lock,ended);
    assert((await limits.innerText()).includes(ended.detail),await limits.innerText());
    assert.match(await limits.innerText(),/上次试用.*卡 2.*5G 频点/);
    assert.deepEqual(ops(reads),['state','state']);
    assert.doesNotMatch(await panel.innerHTML(),/[a-f0-9]{32}/);
    assert(events.slice(afterRecheck).every(e=>['state','finish_external'].includes(e.op) && e.lockWrites===2 && e.writes===0));
    console.log('PASS 撤销回执丢失且自动核对结束后，独立确认、专用凭据、失败重读、迟到回执隔离，结束本机恢复不写基带');
  }
}

// Each round has a fresh 90s Go process and isolated journal. The archive
// runner builds one overlay and reuses its binary for both rounds.
async function run() {
  for (const guided of [false,true]) {
    const start=Date.now();
    await runContract('Radio',source,(page,html,call)=>verify(page,html,call,guided));
    if (process.argv[2]==='--emit-contract-go') return;
    if (process.argv[2]==='--contract-bin') console.log(guided?'当前小区联测':'偏好、诊断和手动试用联测',(Date.now()-start)/1000,'s');
  }
}
run().catch(e=>{console.error(e);process.exitCode=1;});
