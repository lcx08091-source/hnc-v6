package main

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestFilterScopeInvalidBypassDoesNotExpand(t *testing.T) {
	for _, bad := range []string{
		`{"action":"bypass_once","mac":"not-a-device"}`,
		`{"action":"bypass_once"}`,
		`{"action":"bypass_once","mac":"aa:bb:cc:00:00:08","session_key":"aa:bb:cc:00:00:07|swcdn.apple.com"}`,
		`{"action":"bypass_once","session_key":"aa:bb:cc:00:00:07|"}`,
		`{"action":"resume_update","mac":"not-a-device","session_key":"aa:bb:cc:00:00:07|swcdn.apple.com"}`,
		`{"action":"pause_update","mac":"00:00:00:00:00:00","dst_host":"swcdn.apple.com"}`,
	} {
		s, mux, dir := newV6TestMux(t)
		t.Cleanup(s.dnsTK().Shutdown)
		filterStubConn(t, dir)
		post := func(payload string) int {
			return doV6JSONReq(t, mux, http.MethodPost, "/api/v6/update_leash", payload).Code
		}
		if code := post(`{"action":"pause_update","mac":"aa:bb:cc:00:00:07","dst_host":"swcdn.apple.com"}`); code != 200 {
			t.Fatal(code)
		}
		before := filterRead(t, connBlocksPath(dir))
		if code := post(bad); code != 400 || filterRead(t, connBlocksPath(dir)) != before {
			t.Errorf("unsafe selector %s returned %d, blocks %v", bad, code, readConnBlocks(dir).Items)
		}
	}
}

func TestFilterScopeUnknownSessionCannotPersistBypass(t *testing.T) {
	s, mux, dir := newV6TestMux(t)
	t.Cleanup(s.dnsTK().Shutdown)
	filterStubConn(t, dir)
	rec := doV6JSONReq(t, mux, http.MethodPost, "/api/v6/update_leash", `{"action":"bypass_once","session_key":"aa:bb:cc:00:00:07|swcdn.apple.com"}`)
	var result map[string]any
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &result) != nil || result["bypassed_sessions"] != float64(0) {
		t.Fatal("bypass matched nonexistent session", rec.Code, rec.Body.String())
	}
	eng := s.v6State().leash
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.bypassedSet) != 0 {
		t.Fatal("unbounded stale bypass", eng.bypassedSet)
	}
}

func TestFilterScopeResumeGroupedHost(t *testing.T) {
	s, mux, dir := newV6TestMux(t)
	t.Cleanup(s.dnsTK().Shutdown)
	filterStubConn(t, dir)
	for _, q := range []string{
		`{"action":"pause_update","mac":"aa:bb:cc:00:00:07","dst_host":"ios-ota.swcdn.apple.com"}`,
		`{"action":"resume_update","session_key":"aa:bb:cc:00:00:07|swcdn.apple.com"}`,
	} {
		rec := doV6JSONReq(t, mux, http.MethodPost, "/api/v6/update_leash", q)
		if rec.Code != 200 {
			t.Fatalf("request %d %s", rec.Code, rec.Body.String())
		}
	}
	if items := readConnBlocks(dir).Items; len(items) != 0 || filterRead(t, connBlocksDNS(dir)) != "" {
		t.Fatalf("resume succeeded but retained %v", items)
	}
}

func TestFilterScopeReassertManualPreventsRelease(t *testing.T) {
	for _, owner := range []string{ownerLeash, ownerLeak} {
		dir, s := filterEnv(t)
		filterStubConn(t, dir)
		const host = "swcdn.apple.com"
		var result actionResp
		if owner == ownerLeash {
			result, _ = s.changeUpdatePause(filterMAC, "domain", host, true)
		} else {
			var batch leakFilterBatch
			result = batch.apply(s, "block", "domain", host, "", "owned-id", []string{filterMAC})
		}
		if !result.OK {
			t.Fatal(result)
		}
		if r := actionConnBlockAdd(s, map[string]string{"mac": filterMAC, "kind": "domain", "value": host, "label": "手动"}); !r.OK {
			t.Fatal(r)
		}
		if owner == ownerLeash {
			result, _ = s.changeUpdatePause(filterMAC, "domain", host, false)
		} else {
			var batch leakFilterBatch
			result = batch.apply(s, "undo", "domain", host, "", "owned-id", []string{filterMAC})
		}
		items := readConnBlocks(dir).Items
		if result.OK || len(items) != 1 || items[0].Owner != "" || items[0].OwnerID != "" || items[0].Label != "手动" {
			t.Errorf("%s released a user-owned rule: %+v, %+v", owner, result, items)
		}
	}
}

func TestFilterScopeGlobalIPWaitsForRealClients(t *testing.T) {
	dir, s := filterEnv(t)
	filterStubConn(t, dir)
	p := map[string]string{"mac": allHotspotMAC, "kind": "ip", "value": "198.51.100.55"}
	for _, devices := range []string{`{}`, `{"02:5e:00:00:00:01":{"online":true,"ip":"192.168.55.80"}}`} {
		filterWrite(t, filepath.Join(dir, "data", "devices.json"), devices)
		r := actionConnBlockAdd(s, p)
		if !r.OK || r.Status != "pending_sync" || r.stepState("firewall") != "pending" || filterRead(t, connBlocksFlat(dir)) != "" {
			t.Errorf("no eligible client %s got %+v", devices, r)
		}
		if _, ok, pending := s.blocksForAPI(allHotspotMAC, time.Now()); !ok || !pending {
			t.Error("read side lost pending status")
		}
	}
	filterWrite(t, filepath.Join(dir, "data", "devices.json"), `{"aa:bb:cc:00:00:07":{"online":true,"ip":"192.168.55.88"}}`)
	s.connBlockRefresh()
	if got := filterRead(t, filepath.Join(dir, "run", "synced")); got != filterMAC+" 198.51.100.55\n" {
		t.Fatal("global did not reach the first real client", got)
	}
	if _, ok, pending := s.blocksForAPI(allHotspotMAC, time.Now()); !ok || pending {
		t.Fatal("verified status did not recover")
	}
}

func TestFilterScopeRetryOnlySameDelete(t *testing.T) {
	dir, s := filterEnv(t)
	filterStubConn(t, dir)
	p := map[string]string{"mac": filterMAC, "kind": "ip", "value": "198.51.100.55"}
	if r := actionConnBlockAdd(s, p); !r.OK {
		t.Fatal(r)
	}
	writeStub(t, dir, "connblock_sync.sh", "exit 14\n")
	assertFilter(t, actionConnBlockDel(s, p), false, "partial", "verified", "failed")
	filterStubConn(t, dir)
	missing := map[string]string{"mac": filterMAC, "kind": "ip", "value": "198.51.100.99"}
	if r := actionAppTimeLimitDel(s, map[string]string{"mac": filterMAC, "app_id": "another"}); r.OK || r.Error != "not found" {
		t.Errorf("unrelated missing app consumed retry %+v", r)
	}
	if r := actionConnBlockDel(s, missing); r.OK || r.Error != "not found" {
		t.Errorf("unrelated missing rule consumed retry %+v", r)
	}
	assertFilter(t, actionConnBlockDel(s, p), true, "verified", "verified", "verified")
}
