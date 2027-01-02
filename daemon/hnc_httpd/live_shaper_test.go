package main

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLiveSamplingOrder(t *testing.T) {
	s := listingServer620(t, "{}", time.Now())
	hub := s.CoreHub()
	defer s.closeCoreHub(hub)
	read := func(path string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		if path == "/api/vector_sync" {
			s.apiVectorSync(rec, req)
		} else {
			s.apiLive(rec, req)
		}
		var v map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != 200 {
			t.Fatalf("%s HTTP %d %v", path, rec.Code, err)
		}
		return v
	}
	cached := read("/api/vector_sync")
	instance, _ := cached["core_instance"].(string)
	before, _ := cached["generated_mono_ns"].(float64)
	for _, path := range []string{"/api/live", "/api/live?devices=1", "/api/live?devices_if_changed=none"} {
		live := read(path)
		at, _ := live["generated_mono_ns"].(float64)
		if instance == "" || live["core_instance"] != instance || at <= before {
			t.Errorf("%s 不能区分来自同一进程的实时读和早先的聚合缓存，标识=%v 时间=%v", path, live["core_instance"], at)
		}
		before = at
	}
	if replay := read("/api/vector_sync"); replay["seq"] != cached["seq"] || replay["generated_mono_ns"] != cached["generated_mono_ns"] {
		t.Fatal("重复读取给旧帧重新计时")
	}
	hub.RefreshSnapshotNow()
	fresh := read("/api/vector_sync")
	if at, _ := fresh["generated_mono_ns"].(float64); fresh["core_instance"] != instance || at <= before {
		t.Error("新聚合帧没有推进采样时间")
	}
}
