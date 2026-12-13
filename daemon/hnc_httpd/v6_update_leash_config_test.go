package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testLeashPath = "/api/v6/update_leash"
const testLeashRepair = `{"action":"config","enabled":false,"grace_mb":321,"leash_kbps":4567}`

func TestLeashConfigRejectsCorruptionAndRecoversExplicitly(t *testing.T) {
	s, mux, dir := newV6TestMux(t)
	e := s.v6State().leash
	path := filepath.Join(dir, "data", "update_leash.json")
	e.mangleApplyFn = func(bool, string) error { return nil }
	e.removeNativeFn = func(string, uint32) error { return nil }
	n := 0
	e.applyDataplaneFn = func(string, uint32, int) error { n++; return nil }
	for _, bad := range []string{`{"enabled":true,"enabled":false}`, `{}`, `null`, `{"enabled":`, `{"enabled":true,"leash_kbps":0}`, `{"enabled":true,"grace_mb":null}`, `{"enabled":false,"grace_mb":200,"leash_kbps":1500,"other":true}`} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		e.ReloadFromDisk()
		e.ObserveFlows(time.Now(), []UpdateFlowInput{leashSample620()})
		got := doV6JSONReq(t, mux, "GET", testLeashPath, "")
		var status map[string]any
		if err := json.Unmarshal(got.Body.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
		if status["config_available"] != false || status["enabled"] != false || status["config_error"] == nil || n != 0 {
			t.Errorf("invalid config re-enabled: %q count=%d enabled=%v err=%v", bad, n, status["enabled"], status["config_error"])
		}
		req := doV6JSONReq(t, mux, "POST", testLeashPath, `{"leash_kbps":2000}`)
		b, err := os.ReadFile(path)
		if err != nil || req.Code != 409 || string(b) != bad {
			t.Errorf("partial write replaced corrupt config: %d %q %v", req.Code, b, err)
		}
	}
	orig := "{damaged"
	writeFileT(t, path, orig)
	e.ReloadFromDisk()
	req := doV6JSONReq(t, mux, "POST", testLeashPath, testLeashRepair)
	saved, err := os.ReadFile(path)
	if req.Code != 200 || err != nil || e.summary()["enabled"] != false || e.summary()["config_available"] != true || !strings.Contains(string(saved), "4567") {
		t.Fatalf("explicit repair failed: %d %v %s", req.Code, err, saved)
	}
	backups, _ := filepath.Glob(path + ".corrupt.*")
	if len(backups) != 1 {
		t.Fatalf("bad repair backup count: %d", len(backups))
	}
	for target, want := range map[string]string{path: string(saved), backups[0]: orig} {
		b, err := os.ReadFile(target)
		st, statErr := os.Stat(target)
		if err != nil || statErr != nil || string(b) != want || st.Mode().Perm() != 0600 {
			t.Errorf("unexpected permissions or content at %s", target)
		}
	}
	fresh := newUpdateLeashEngine(s)
	if got := fresh.summary(); got["grace_mb"] != 321 || got["leash_kbps"] != 4567 || got["enabled"] != false {
		t.Fatalf("lost repaired preferences: %v", got)
	}
}

func TestLeashConfigInputAndSymlink(t *testing.T) {
	s, mux, dir := newV6TestMux(t)
	e := s.v6State().leash
	path := filepath.Join(dir, "data", "update_leash.json")
	orig := `{"enabled":false}`
	writeFileT(t, path, orig)
	e.ReloadFromDisk()
	if e.summary()["enabled"] != false {
		t.Error("legacy off switch ignored")
	}
	for _, request := range []string{`{}`, `{"enabled":true,"enabled":false}`, `{"enabled":true}{"enabled":false}`, `{"grace_mb":null}`, `{"action":"config","mac":"02:01:02:03:04:05","enabled":true}`, `{"grace_mb":9}`, `{"leash_kbps":1000001}`, `{"ENABLED":true}`} {
		writeFileT(t, path, orig)
		rec := doV6JSONReq(t, mux, "POST", testLeashPath, request)
		if raw, _ := os.ReadFile(path); rec.Code != 400 || string(raw) != orig {
			t.Errorf("malformed request accepted: %s code=%d", request, rec.Code)
		}
	}
	for _, mode := range []string{"link", "oversize"} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "outside")
		switch mode {
		case "link":
			writeFileT(t, target, orig)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		case "oversize":
			writeFileT(t, path, strings.Repeat(" ", (128<<10)+1))
		}
		st, _ := os.Lstat(path)
		e.ReloadFromDisk()
		req := doV6JSONReq(t, mux, "POST", testLeashPath, testLeashRepair)
		after, e2 := os.Lstat(path)
		if req.Code < 400 || e2 != nil || !os.SameFile(st, after) || e.summary()["config_available"] != false {
			t.Errorf("unsafe %s changed: code=%d state=%s", mode, req.Code, fmt.Sprint(e.summary()["config_error"]))
		}
	}
}

func TestLeashConfigReplacementAndPreserveInactive(t *testing.T) {
	s, mux, dir := newV6TestMux(t)
	e := s.v6State().leash
	path := filepath.Join(dir, "data", "update_leash.json")
	old := `{"enabled":false,"grace_mb":432,"leash_kbps":1900}`
	writeFileT(t, path, old)
	previous, err := readLeashDisk(path)
	if err != nil {
		t.Fatal(err)
	}
	// 同内容、不同文件，模拟另一个配置写者更换了本轮验过的文件。
	writeFileT(t, path+".new", old)
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	if err := previous.commit(path, defaultUpdateLeashConfig()); err == nil {
		t.Fatal("stale snapshot replaced a new file")
	}
	w := doV6JSONReq(t, mux, "POST", testLeashPath, `{"leash_kbps":2200}`)
	if st := e.summary(); w.Code != 200 || st["enabled"] != false || st["grace_mb"] != 432 || st["leash_kbps"] != 2200 {
		t.Fatalf("partial update overwrote another writer: %d %+v", w.Code, st)
	}
	e.flowsHook = func() []UpdateFlowInput { t.Fatal("disabled sampler queried conntrack"); return nil }
	e.sampleLiveFlows()
}

func TestLeashConfigDisabledRetainsFailedCleanup(t *testing.T) {
	s, mux, dir := newV6TestMux(t)
	e := s.v6State().leash
	e.applyDataplaneFn = func(string, uint32, int) error { return nil }
	e.mangleApplyFn = func(bool, string) error { return nil }
	n := 0
	e.removeNativeFn = func(string, uint32) error {
		n++
		if n == 1 {
			return fmt.Errorf("class busy")
		}
		return nil
	}
	now := time.Now()
	e.ObserveFlows(now, []UpdateFlowInput{leashSample620()})
	w := doV6JSONReq(t, mux, "POST", testLeashPath, `{"enabled":false}`)
	path := filepath.Join(dir, "run", "update_leash_active.json")
	marker, _ := os.ReadFile(path)
	if w.Code != 200 || n != 1 || e.summary()["dataplane_status"] != "partial" || !strings.Contains(string(marker), `"pending_cleanup": true`) {
		t.Fatalf("lost cleanup: %d %d %s", w.Code, n, marker)
	}
	e.flowsHook = func() []UpdateFlowInput { t.Fatal("disabled sampler queried conntrack"); return nil }
	for _, offset := range []time.Duration{time.Minute, 2 * time.Minute} {
		e.ObserveFlows(now.Add(offset), e.sampleLiveFlows())
	}
	marker, _ = os.ReadFile(path)
	if n != 2 || e.summary()["dataplane_status"] != "idle" || !strings.Contains(string(marker), `"pending_cleanup": false`) {
		t.Fatalf("unconfirmed or repeated cleanup: %d %s", n, marker)
	}
}
