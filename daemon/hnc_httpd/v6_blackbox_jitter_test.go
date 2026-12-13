package main

import (
	"encoding/json"
	"math"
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
	if unsafe.Offsetof(jb.latestJitterAtMs)%8 != 0 || unsafe.Offsetof(jb.jitterGeneration)%8 != 0 {
		t.Fatal("原子采样时钟与发布代次需 8 字节对齐")
	}
	// 每次清空后首帧不发布抖动。后续相邻 RTT 均相差 60 ms，第一次
	// 波动为 45 ms，与 60 的差随后每帧缩小到 3/4。用闭式解独立建表。
	const cycle = 17
	const frames = 1000
	now := time.Now()
	want := map[int64]float64{0: 0}
	var samples [frames]time.Time
	for i := range frames {
		offset := i - frames
		if i >= frames/2 {
			// 重用同一批毫秒时间戳，覆盖清空后时间戳相同的 ABA 情况。
			offset = i%cycle - cycle
		}
		samples[i] = now.Add(time.Duration(offset) * time.Millisecond)
		if k := i % cycle; k > 0 {
			want[samples[i].UnixMilli()] = 60 - 15*math.Pow(0.75, float64(k-1))
		}
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range frames {
				j, at := jb.latestJitter(now)
				if expected, ok := want[at]; !ok || j != expected {
					t.Errorf("抖动与时间戳不匹配，读到 %f %d，预期 %f，有效时间戳 %t", j, at, expected, ok)
					return
				}
				runtime.Gosched()
			}
		})
	}
	for i, stamp := range samples {
		if i%cycle == 0 {
			jb.Clear()
		}
		frame, incident := jb.RecordSample(BlackboxTickInput{Now: stamp, RTTMs: 15 + float64(i%2)*60})
		j, at := jb.latestJitter(now)
		if i%cycle == 0 {
			if j != 0 || at != 0 || frame.JitterSampleOK || frame.SpikeReason != "" || incident != nil {
				t.Errorf("清空后首帧 %d 残留抖动或事件 %+v", i, frame)
				break
			}
		} else {
			expected := want[stamp.UnixMilli()]
			if at != stamp.UnixMilli() || j != expected || !frame.JitterSampleOK || frame.JitterMs != math.Round(expected*100)/100 ||
				frame.SpikeReason != "rtt_spike" || (incident != nil) != (i%cycle == 1) {
				t.Errorf("帧 %d 抖动或事件不符，读到 %f %d，预期 %f %d，帧 %+v", i, j, at, expected, stamp.UnixMilli(), frame)
				break
			}
		}
		runtime.Gosched()
	}
	wg.Wait()
}
