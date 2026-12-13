package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func TestBlackboxRTTGapDoesNotRepeatPriorSpike(t *testing.T) {
	jb := NewJitterBlackbox(8, 8)
	now := time.Now().Add(-5 * time.Second)
	read := func(offset time.Duration, rtt float64) BlackboxFrame {
		frame, _ := jb.RecordSample(BlackboxTickInput{Now: now.Add(offset), RTTMs: rtt})
		return frame
	}
	read(0, 15)
	if spike := read(time.Second, 105); spike.SpikeReason != "rtt_spike" || spike.JitterMs < 22 {
		t.Fatalf("有效的延迟波动未记录 %+v", spike)
	}
	missing := read(2*time.Second, 0)
	if missing.SpikeReason != "" || missing.JitterMs != 0 || jb.LatestJitterMs() != 0 {
		t.Fatalf("探测中断不应复制前一帧延迟波动 %+v", missing)
	}
	if restart := read(3*time.Second, 15); restart.SpikeReason != "" || restart.JitterMs != 0 {
		t.Fatalf("恢复后首个样本不应跨越断点计算波动 %+v", restart)
	}
	frames, incidents := jb.Snapshot(8, false)
	if len(frames) != 4 || len(incidents) != 1 {
		t.Fatalf("断样影响了历史现场：帧=%d 事件=%d", len(frames), len(incidents))
	}
}

func TestBlackboxRTTDeduplicatesSlowProbe(t *testing.T) {
	jb := NewJitterBlackbox(16, 16)
	base := time.Now().Add(-4 * time.Second)
	sample := func(frame, rtt time.Time, ms float64) BlackboxFrame {
		fr, _ := jb.RecordSample(BlackboxTickInput{Now: frame, RTTMs: ms, rttSampledAtMs: rtt.UnixMilli()})
		return fr
	}
	first := sample(base, base, 20)
	duplicate := sample(base.Add(time.Second), base, 20)
	if first.JitterSampleOK || duplicate.JitterSampleOK {
		t.Fatal("首帧重复读取不能成为两个样本")
	}
	next := base.Add(2 * time.Second)
	spike := sample(next, next, 60)
	if !spike.JitterSampleOK || spike.JitterMs != 30 || spike.SpikeReason != "rtt_spike" {
		t.Fatalf("真实波动未触发 %+v", spike)
	}
	for i := 1; i <= 5; i++ {
		dupe := sample(next.Add(time.Duration(i)*200*time.Millisecond), next, 60)
		if !dupe.JitterSampleOK || dupe.JitterMs != 30 || dupe.JitterSampledAt != next.Unix() || dupe.SpikeReason != "" {
			t.Fatalf("重复轮询导致衰减或重复事件 %+v", dupe)
		}
	}
	if j, at := jb.latestJitter(next.Add(16 * time.Second)); j != 0 || at != 0 {
		t.Fatalf("旧抖动值不应继续参与动态调度 %v %d", j, at)
	}
	if j, at := jb.latestJitter(base); j != 0 || at != 0 {
		t.Fatalf("时钟回拨后不可使用未来值 %v %d", j, at)
	}
	later := next.Add(20 * time.Second)
	if after := sample(later, later, 15); after.JitterSampleOK || after.SpikeReason != "" {
		t.Fatalf("恢复后不应跨过长间隔计算抖动 %+v", after)
	}
	later = later.Add(time.Second)
	if zero := sample(later, later, 15); !zero.JitterSampleOK || zero.JitterMs != 0 {
		t.Fatalf("两次相等的真实延迟应报告零抖动 %+v", zero)
	}
	jb.Clear()
	if j, at := jb.latestJitter(later); j != 0 || at != 0 {
		t.Fatalf("清空后残留采样状态 %v %d", j, at)
	}
}

func TestBlackboxJitterAPIReportsFreshness(t *testing.T) {
	globalJitterBlackbox.Clear()
	t.Cleanup(globalJitterBlackbox.Clear)
	active := true
	s := &server{blackboxAutorateHook: func() (blackboxAutorateReading, bool) {
		return blackboxAutorateReading{RTTMs: 16}, active
	}}
	get := func() map[string]any {
		w := httptest.NewRecorder()
		s.apiV6BlackboxGet(w, httptest.NewRequest(http.MethodGet, "/api/v6/blackbox?incidents_only=1", nil))
		var value map[string]any
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &value) != nil {
			t.Fatalf("无效采样快照 %s", w.Body.String())
		}
		return value
	}
	now := time.Now()
	globalJitterBlackbox.RecordSample(BlackboxTickInput{Now: now.Add(-time.Second), RTTMs: 16})
	if got := get(); got["jitter_sample_ok"] != false {
		t.Fatalf("只有首个样本 %+v", got)
	}
	globalJitterBlackbox.RecordSample(BlackboxTickInput{Now: now, RTTMs: 16})
	if got := get(); got["jitter_sample_ok"] != true || got["latest_jitter_ms"] != 0.0 || got["jitter_sampled_at"] != float64(now.Unix()) {
		t.Fatalf("未报告真实零抖动 %+v", got)
	}
	active = false
	if got := get(); got["jitter_sample_ok"] != false || got["rtt_probe_active"] != false {
		t.Fatalf("接口不可见不应发布实时读数 %+v", got)
	}
}

func TestBlackboxJitterConcurrentReadClear(t *testing.T) {
	jb := NewJitterBlackbox(8, 8)
	if unsafe.Offsetof(jb.latestJitterAtMs)%8 != 0 {
		t.Fatal("新增原子采样时钟需 8 字节对齐")
	}
	now := time.Now()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 1000 {
				j, at := jb.latestJitter(now)
				if (at == 0 && j != 0) || j < 0 || j > 45 || at > now.UnixMilli() {
					t.Errorf("读到不一致的抖动状态 %f %d", j, at)
					return
				}
			}
		})
	}
	for i := range 500 {
		if i%17 == 0 {
			jb.Clear()
		}
		jb.RecordSample(BlackboxTickInput{Now: now.Add(time.Duration(i-500) * time.Millisecond), RTTMs: 15 + float64(i%2)*60})
		runtime.Gosched()
	}
	wg.Wait()
}
