package main

import (
	"testing"
	"time"
)

// 同一目标、同一设备与接口也可能跨越不同的实际队列、不同代次或不可读期。
// 这些帧不能拿来证明这一次流量命中，更不能用来证明旁路。
func TestEvidence620ContinuousWindow(t *testing.T) {
	for _, mode := range []string{"ceil", "return", "missing", "gone", "unreadable", "out-of-order"} {
		t.Run(mode, func(t *testing.T) {
			f := newEvidenceFixture()
			s := f.down["1:16"]
			if mode == "ceil" {
				s.CeilKbps = 3750
				f.down["1:16"] = s
				f.sample(t, "missing_rule", "htb_down_rate_mismatch")
			} else {
				f.sample(t, "idle", "baseline")
			}
			switch mode {
			case "return":
				s.CeilKbps = 3750
				f.down["1:16"] = s
				f.sample(t, "missing_rule", "htb_down_rate_mismatch")
			case "missing":
				delete(f.down, "1:16")
				f.now = f.now.Add(time.Second)
				_ = runDataplaneVerify(f.env, dpVerifyOptions{})
			case "gone":
				old := f.rules
				f.rules = `{"devices":{}}`
				f.now = f.now.Add(time.Second)
				if d := runDataplaneVerify(f.env, dpVerifyOptions{}).Devices; len(d) != 0 {
					t.Fatal(d)
				}
				f.rules = old
			case "unreadable":
				s.BytesUnavailable = true
				f.down["1:16"] = s
				f.now = f.now.Add(time.Second)
				_ = runDataplaneVerify(f.env, dpVerifyOptions{})
			case "out-of-order":
				now := f.now
				f.now = now.Add(-time.Second)
				_ = runDataplaneVerify(f.env, dpVerifyOptions{ResetBaseline: true})
				f.now = now
				s.SentBytes += 8000
				f.down["1:16"] = s
				if got := f.sample(t, "hit", ""); !got.DownObservedKbpsReady || got.DownObservedKbps != 32 {
					t.Fatalf("旧响应重置了新样本 %+v", got)
				}
				return
			}
			s.BytesUnavailable = false
			s.CeilKbps = 5000
			s.SentBytes += 8000
			f.down["1:16"] = s
			f.setBytes(1008000, 1000000)
			if d := f.sample(t, "idle", "baseline"); d.DownObservedKbpsReady || d.DownDeltaBytes != 0 || d.DevDeltaBytes != 0 {
				t.Fatalf("跨窗口复用了旧样本 %+v", d)
			}
			s.SentBytes += 32000
			f.down["1:16"] = s
			f.setBytes(1040000, 1000000)
			if d := f.sample(t, "hit", ""); d.DownObservedKbps != 128 || d.DevDeltaBytes != 32000 {
				t.Fatal("第二帧未恢复", d)
			}
		})
	}
}

func TestEvidence620CloseSamples(t *testing.T) {
	f := newEvidenceFixture()
	f.sample(t, "idle", "baseline")
	f.now = f.now.Add(10 * time.Millisecond)
	d := runDataplaneVerify(f.env, dpVerifyOptions{}).Devices[0]
	if d.DownObservedKbpsReady {
		t.Fatal("过短样本")
	}
	s := f.down["1:16"]
	s.SentBytes += 2010
	f.down["1:16"] = s
	f.setBytes(1002010, 1000000)
	d = f.sample(t, "hit", "")
	if d.DownObservedKbps != 8 || d.DevDeltaBytes != 2010 {
		t.Fatal("密集请求导致基线永久失效", d)
	}
}

// 两个查询并发完成。较早开始的查询即使最后到达，也不能覆盖后到的重置。
func TestEvidence620ConcurrentFrames(t *testing.T) {
	st := newDPVerifySnapshotStore()
	begin := time.Unix(1780000000, 0)
	observe := func(at int, value uint64, reset bool) (*dpVerifySnapshotStore, uint64, bool) {
		now := begin.Add(time.Duration(at) * time.Second)
		f := st.startFrame(now, reset)
		d, _, _, ready := f.observeAndDiff("wlan2|9", now, value, 0)
		return f, d, ready
	}
	base, _, _ := observe(0, 5000, false)
	st.commitFrame(base)
	result := make(chan *dpVerifySnapshotStore, 1)
	go func() {
		f, _, _ := observe(1, 10000, false)
		result <- f
	}()
	f, _, ok := observe(2, 16000, true)
	if ok {
		t.Fatal("未重置")
	}
	st.commitFrame(f)
	st.commitFrame(<-result)
	_, d, ok := observe(3, 19500, false)
	if !ok || d != 3500 {
		t.Fatalf("迟到的采样覆盖基线 d=%d ok=%t", d, ok)
	}
}
