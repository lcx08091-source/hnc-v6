package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// HNC-05 回归: /api/vector_sync 必须带快照序号 / 生成时间 / 运行时长 / 当前刷新周期,
// 前端才能区分「等待 / 未接入 / 过期 / 正常 / 异常」, 而不是把缺失数据默认显示成正常。
func TestHNC05VectorSyncExposesFreshnessMetadata(t *testing.T) {
	s, _ := setupTestV6Server(t)
	hub := s.CoreHub()

	snap1 := hub.RefreshSnapshotNow()
	snap2 := hub.RefreshSnapshotNow()
	if snap1 == nil || snap2 == nil {
		t.Fatal("快照不应为 nil")
	}
	if snap2.Seq <= snap1.Seq {
		t.Fatalf("快照序号必须递增: %d -> %d", snap1.Seq, snap2.Seq)
	}
	if snap2.GeneratedAt <= 0 {
		t.Fatalf("必须带生成时间(墙钟秒), got %d", snap2.GeneratedAt)
	}
	if snap2.RefreshIntervalMs <= 0 {
		t.Fatalf("必须公布当前刷新周期(ms), got %d", snap2.RefreshIntervalMs)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/vector_sync", nil)
	s.apiVectorSync(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("apiVectorSync status=%d body=%s", rr.Code, rr.Body.String())
	}
	var decoded map[string]any
	if err := UnmarshalJSONv2(rr.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("UnmarshalJSONv2 failed: %v", err)
	}
	for _, k := range []string{"seq", "generated_at", "core_uptime_sec", "refresh_interval_ms", "bulkheads"} {
		if _, ok := decoded[k]; !ok {
			t.Fatalf("响应缺少 %s: %s", k, rr.Body.String())
		}
	}
	bh, _ := decoded["bulkheads"].(map[string]any)
	if len(bh) != 4 {
		t.Fatalf("应上报 4 个舱壁, got %d", len(bh))
	}
}
