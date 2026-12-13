package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFilterMissingScriptIsNotSandbox(t *testing.T) {
	for _, q := range []struct{ path, payload string }{
		{"/api/leakguard/block-domain", `{"action":"block","dst_host":"filter-guard.evil.example","mac":"aa:bb:cc:00:00:07"}`},
		{"/api/v6/update_leash", `{"action":"pause_update","mac":"aa:bb:cc:00:00:07","dst_host":"swcdn.apple.com"}`},
	} {
		t.Run(q.path, func(t *testing.T) {
			s, mux, dir := newV6TestMux(t)
			t.Cleanup(s.dnsTK().Shutdown)
			rec := doV6JSONReq(t, mux, http.MethodPost, q.path, q.payload)
			var r actionResp
			if rec.Code != 500 || json.Unmarshal(rec.Body.Bytes(), &r) != nil {
				t.Fatalf("bad result %d %s", rec.Code, rec.Body.String())
			}
			assertFilter(t, r, false, "partial", "verified", "failed")
			filterStubConn(t, dir)
			rec = doV6JSONReq(t, mux, http.MethodPost, q.path, q.payload)
			if rec.Code != 200 || len(readConnBlocks(dir).Items) != 1 {
				t.Fatalf("retry %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestFilterLeashCannotReleaseManualRule(t *testing.T) {
	s, mux, dir := newV6TestMux(t)
	t.Cleanup(s.dnsTK().Shutdown)
	filterStubConn(t, dir)
	item := map[string]string{"mac": filterMAC, "kind": "domain", "value": "ios-ota.swcdn.apple.com", "label": "UpdateLeash 暂停更新"}
	if r := actionConnBlockAdd(s, item); !r.OK {
		t.Fatal(r)
	}
	before := filterRead(t, connBlocksPath(dir))
	for _, q := range []string{
		`{"action":"pause_update","mac":"aa:bb:cc:00:00:07","dst_host":"ios-ota.swcdn.apple.com"}`,
		`{"action":"resume_update","mac":"aa:bb:cc:00:00:07","dst_host":"ios-ota.swcdn.apple.com"}`,
		`{"action":"bypass_once","session_key":"aa:bb:cc:00:00:07|swcdn.apple.com"}`,
	} {
		rec := doV6JSONReq(t, mux, http.MethodPost, "/api/v6/update_leash", q)
		if rec.Code != 409 || filterRead(t, connBlocksPath(dir)) != before {
			t.Fatalf("other owner's rule changed: %s => %d %s", q, rec.Code, rec.Body.String())
		}
	}
}

func TestFilterLeakUndoOnlyReleasesOwnedMACs(t *testing.T) {
	s, mux, dir := newV6TestMux(t)
	t.Cleanup(s.dnsTK().Shutdown)
	filterStubConn(t, dir)
	const ip = "198.51.100.201"
	for _, mac := range []string{filterMAC, "aa:bb:cc:00:00:08"} {
		r := actionConnBlockAdd(s, map[string]string{"mac": mac, "kind": "ip", "value": ip})
		if !r.OK {
			t.Fatal(r)
		}
	}
	call := func(payload string) {
		t.Helper()
		rec := doV6JSONReq(t, mux, http.MethodPost, "/api/leakguard/block-domain", payload)
		if rec.Code != 200 {
			t.Fatalf("block: %d %s", rec.Code, rec.Body.String())
		}
		rec = doV6JSONReq(t, mux, http.MethodPost, "/api/leakguard/undo-block", "{}")
		if rec.Code != 200 {
			t.Fatalf("undo: %d %s", rec.Code, rec.Body.String())
		}
		for _, it := range readConnBlocks(dir).Items {
			if it.Kind != "ip" || it.Value != ip || it.Owner != "" {
				t.Fatalf("unexpected rule after undo: %+v", it)
			}
		}
		if got := len(readConnBlocks(dir).Items); got != 2 {
			t.Fatalf("manual rules lost: %d", got)
		}
	}
	call(`{"action":"block","mac":"aa:bb:cc:00:00:07","dst_host":"filter-guard.evil.example","also_ip":"198.51.100.201"}`)
	call(`{"action":"block","mac":"aa:bb:cc:00:00:09","dst_host":"filter-guard.evil.example","also_ip":"198.51.100.201"}`)
}

func TestFilterLeakBatchNoPartialWriteAtCap(t *testing.T) {
	s, mux, dir := newV6TestMux(t)
	t.Cleanup(s.dnsTK().Shutdown)
	f := connBlockFile{}
	for i := 0; i < connBlockMaxItems-1; i++ {
		f.Items = append(f.Items, connBlock{MAC: filterMAC, Kind: "domain", Value: fmt.Sprintf("test-%03d.test.example", i)})
	}
	b, _ := json.Marshal(f)
	filterWrite(t, connBlocksPath(dir), string(b))
	filterStubConn(t, dir)
	rec := doV6JSONReq(t, mux, http.MethodPost, "/api/leakguard/block-domain", `{"action":"block","mac":"aa:bb:cc:00:00:07","dst_host":"filter-guard.evil.example","also_ip":"198.51.100.201"}`)
	_, err := os.Stat(filepath.Join(dir, "run", "synced"))
	if rec.Code == 200 || !strings.Contains(rec.Body.String(), "too many") || filterRead(t, connBlocksPath(dir)) != string(b) || !os.IsNotExist(err) {
		t.Fatalf("partial batch at cap: %d %s", rec.Code, rec.Body.String())
	}
}
