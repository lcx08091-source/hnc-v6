package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/bytestats"
)

type guardianUsageFixture struct {
	s         *server
	e         *guardianHostEngine
	b         *fakeGuardianBPFSampler
	reads     atomic.Int32
	suspended time.Duration
	bootKnown bool
}

type guardianTrafficResponse struct {
	Available     bool
	History       string `json:"history_source"`
	HistoryReason string `json:"history_reason_code"`
	Limited       bool   `json:"history_limited"`
	From          int64  `json:"history_start"`
	Through       int64  `json:"history_through"`
	Reason        string `json:"reason_code"`
	Rate          string `json:"rate_source"`
	RateReason    string `json:"rate_reason_code"`
	Warm          bool   `json:"rate_warming_up"`
	Summary       struct {
		Total uint64 `json:"total_bytes"`
		Rx    int64  `json:"total_rx_bps"`
		Tx    int64  `json:"total_tx_bps"`
	}
	Apps []LocalAppTrafficRow
}

func newGuardianUsageFixture(t *testing.T) *guardianUsageFixture {
	t.Helper()
	s := &server{hncDir: t.TempDir(), jsonCache: newJSONFileCache()}
	e := s.guardianEngine()
	h := &guardianUsageFixture{s: s, e: e, b: &fakeGuardianBPFSampler{}, bootKnown: true}
	t.Cleanup(func() { s.guardianClose(); guardianRegistry.Delete(s) })
	start := time.Now()
	e.nowFn = func() time.Time {
		return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC).Add(time.Since(start) + h.suspended)
	}
	e.bootTimeNsFn = func() (int64, bool) { return int64(time.Hour + time.Since(start) + h.suspended), h.bootKnown }
	e.vpnActiveFn = func() bool { return false }
	e.procNetDir = filepath.Join(s.hncDir, "proc")
	writeFileT(t, filepath.Join(e.procNetDir, "tcp"), "header\n")
	e.packagesListPath = filepath.Join(s.hncDir, "packages.list")
	writeFileT(t, e.packagesListPath, "sample.mobile 10123 0\nsample.other 10124 0\n")
	e.bpfSamplerFactory = func() (guardianBPFSampler, error) { return nil, errors.New("未提供实时源") }
	e.netstatsStreamFn = func(context.Context, bool) (io.ReadCloser, error) { return nil, errors.New("未提供历史源") }
	return h
}

func (h *guardianUsageFixture) frame(rx, tx, ab uint64, hasAB bool) {
	bg := bytestats.ByteCounts{RxBytes: ab}
	h.b.setSnap(&bytestats.NetdDetailSnapshot{HasStatsAB: hasAB, StatsABTotalBytes: ab, HasCounterSetMap: true,
		ByUID: map[int]bytestats.NetdUIDDetail{10123: {Total: bytestats.ByteCounts{RxBytes: rx, TxBytes: tx}, BgAll: bg, BgMobile: bg}}})
	h.e.bpfSamplerFactory = func() (guardianBPFSampler, error) { return h.b, nil }
}

func (h *guardianUsageFixture) archive(header string, n uint64) {
	stamp := h.e.now().Unix() - 1800
	h.e.netstatsStreamFn = func(_ context.Context, full bool) (io.ReadCloser, error) {
		h.reads.Add(1)
		label := header
		if label == "" {
			label = "History since boot:"
			if full {
				label = "Complete history:"
			}
		}
		return io.NopCloser(strings.NewReader("UID stats:\n  " + label + "\n" + guardianTestBucket(10123, stamp, n))), nil
	}
}

func guardianTestBucket(uid int, stamp int64, n uint64) string {
	return fmt.Sprintf("  ident=[{type=MOBILE}] uid=%d set=DEFAULT tag=0x0\n    NetworkStatsHistory: bucketDuration=600\n      st=%d rb=%d rp=1 tb=0 tp=0\n", uid, stamp, n)
}

func (h *guardianUsageFixture) get(t *testing.T, period string) guardianTrafficResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	h.s.apiLocalAppsTraffic(rec, httptest.NewRequest("GET", "/api/local_apps/traffic?period="+period, nil))
	var r guardianTrafficResponse
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &r) != nil {
		t.Errorf("错误响应 %d %s", rec.Code, rec.Body.String())
	}
	return r
}

func TestGuardianUsageFailedSampling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newGuardianUsageFixture(t)
		h.archive("", 8192)
		h.frame(100, 100, 0, false)
		if !h.get(t, "today").Warm {
			t.Fatal("首帧未预热")
		}
		h.frame(8300, 2148, 0, false)
		synctest.Sleep(2500 * time.Millisecond)
		if r := h.get(t, "today"); r.Summary.Rx != 4100 || r.Summary.Tx != 1024 || r.Warm {
			t.Fatal(r)
		}
		h.b.mu.Lock()
		h.b.err = errors.New("无法采样")
		h.b.mu.Unlock()
		for range 5 {
			synctest.Sleep(2500 * time.Millisecond)
			r := h.get(t, "today")
			v := guardianVectorSyncSummary(h.s).(map[string]any)
			if !r.Available || r.Summary.Total != 8192 || r.Rate != "unavailable" || r.RateReason == "" || r.Summary.Rx != 0 || r.Summary.Tx != 0 ||
				len(r.Apps) != 1 || r.Apps[0].CurrentState != "unknown" || r.Apps[0].TotalBps != 0 || v["total_rx_bps"] != int64(0) || v["total_tx_bps"] != int64(0) {
				t.Fatalf("采样失效后仍有实时读数或丢失历史，响应 %+v，向量 %v", r, v)
			}
		}
		h.frame(100000, 50000, 0, false)
		h.b.mu.Lock()
		h.b.err = nil
		h.b.mu.Unlock()
		synctest.Sleep(2 * time.Second)
		if r := h.get(t, "today"); !r.Warm || r.Summary.Rx != 0 || r.Summary.Tx != 0 || r.RateReason != "" {
			t.Fatalf("恢复应重建基准 %+v", r)
		}
		synctest.Sleep(2 * time.Second)
		if r := h.get(t, "today"); r.Warm || r.Summary.Rx != 0 || r.Rate != "ebpf_uid_map" {
			t.Fatalf("连续帧真实零值 %+v", r)
		}
		synctest.Sleep(11 * time.Second)
		if h.b.closeCalls.Load() != 1 {
			t.Fatalf("租约清理次数 %d", h.b.closeCalls.Load())
		}
	})
}

func TestGuardianUsageLeaseBoundary(t *testing.T) {
	for _, ms := range []int{10250, 10500, 10750, 12250} {
		t.Run(fmt.Sprint(ms), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newGuardianUsageFixture(t)
				h.frame(100, 100, 0, false)
				h.get(t, "boot")
				synctest.Sleep(2500 * time.Millisecond)
				h.get(t, "boot")
				synctest.Sleep(6 * time.Second)
				h.frame(8300, 2148, 0, false)
				synctest.Sleep(time.Duration(ms-8500) * time.Millisecond)
				r := h.get(t, "boot")
				if ms < 10500 && (r.Warm || r.Summary.Rx != 4100) || ms >= 10500 && (!r.Warm || r.Summary.Rx != 0) {
					t.Fatal(r)
				}
			})
		})
	}
	synctest.Test(t, func(t *testing.T) {
		h := newGuardianUsageFixture(t)
		h.frame(100, 100, 0, false)
		h.get(t, "boot")
		h.frame(8300, 2148, 0, false)
		synctest.Sleep(2500 * time.Millisecond)
		h.get(t, "boot")
		// 只推进含挂起的开机时钟，租约尚未过期但已错过多次采样。
		h.suspended = 5 * time.Second
		v := guardianVectorSyncSummary(h.s).(map[string]any)
		r := h.get(t, "boot")
		if v["total_rx_bps"] != int64(0) || !r.Warm || r.Summary.Rx != 0 {
			t.Fatalf("休眠后未撤回陈旧速率 %v %+v", v, r)
		}
	})
}

func TestGuardianUsageHistoryCoverage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// 设备已运行一小时，进程仅启动两分钟。
		synctest.Sleep(time.Until(coreBootEpoch.Add(2 * time.Minute)))
		h := newGuardianUsageFixture(t)
		h.archive("History since boot:", 8192)
		for _, p := range []string{"today", "7d", "30d"} {
			r := h.get(t, p)
			if !r.Available || r.History == "netstats_full" || !r.Limited || r.Summary.Total != 8192 ||
				r.From != h.e.now().Unix()-1800 || r.Through != h.e.now().Unix()-1200 {
				t.Errorf("%s 开机段应明确受限 %+v", p, r)
			}
		}
		if r := h.get(t, "boot"); !r.Available || r.History != "netstats_boot" || r.Summary.Total != 8192 || r.Limited {
			t.Error(r)
		}
		h = newGuardianUsageFixture(t)
		h.archive("Complete history:", 8192)
		if r := h.get(t, "boot"); !r.Available || r.Summary.Total != 8192 {
			t.Errorf("服务启动前的设备用量被漏计 %+v", r)
		}
		h = newGuardianUsageFixture(t)
		h.bootKnown = false
		h.archive("Complete history:", 8192)
		if r := h.get(t, "boot"); r.Available || r.Reason != "netstats_boot_boundary_unknown" {
			t.Errorf("开机时间未知却给出完整统计 %+v", r)
		}
		h = newGuardianUsageFixture(t)
		h.archive("未识别的历史段:", 8192)
		if r := h.get(t, "today"); r.Available || r.Reason == "" {
			t.Errorf("历史段不明 %+v", r)
		}
		h = newGuardianUsageFixture(t)
		now := h.e.now().Unix()
		h.e.netstatsStreamFn = func(context.Context, bool) (io.ReadCloser, error) {
			raw := "UID stats:\n  Complete history:\n" + guardianTestBucket(10123, now-1800, 8192) + guardianTestBucket(10123, now-7200, 4096) +
				"  History since boot:\n" + guardianTestBucket(10123, now-1800, 8192)
			return io.NopCloser(strings.NewReader(raw)), nil
		}
		if r := h.get(t, "boot"); r.Summary.Total != 8192 {
			t.Errorf("双段开机查询 %+v", r)
		}
		if r := h.get(t, "7d"); r.Summary.Total != 12288 || r.History != "netstats_full" {
			t.Errorf("双段完整查询 %+v", r)
		}
	})
}

func TestGuardianUsageArchiveRotation(t *testing.T) {
	for _, p := range []string{"today", "7d", "30d", "boot"} {
		t.Run(p, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newGuardianUsageFixture(t)
				h.archive("", 24000)
				h.frame(30000, 0, 6000, true)
				if r := h.get(t, p); r.Summary.Total != 30000 {
					t.Fatal(r)
				}
				h.archive("", 30000)
				h.frame(30000, 0, 0, true)
				synctest.Sleep(2500 * time.Millisecond)
				ch := make(chan guardianTrafficResponse, 8)
				for range cap(ch) {
					go func() { ch <- h.get(t, p) }()
				}
				for range cap(ch) {
					if r := <-ch; r.Summary.Total != 30000 {
						t.Errorf("归档后少计 %+v", r)
					}
				}
				if h.reads.Load() != 2 {
					t.Errorf("首轮及归档刷新共应两次，实际 %d", h.reads.Load())
				}
			})
		})
	}
}

func TestGuardianUsageBracketsArchive(t *testing.T) {
	for _, mode := range []string{"归档在前", "归档在中间", "归档在后"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newGuardianUsageFixture(t)
				h.frame(30000, 0, 6000, true)
				h.archive("", 30000)
				switch mode {
				case "归档在前":
					h.frame(30000, 0, 0, true)
				case "归档在后":
					h.archive("", 24000)
				case "归档在中间":
					read := h.e.netstatsStreamFn
					h.e.netstatsStreamFn = func(ctx context.Context, full bool) (io.ReadCloser, error) {
						h.frame(30000, 0, 0, true)
						return read(ctx, full)
					}
				}
				for i, p := range []string{"boot", "boot", "boot", "boot&net=mobile"} {
					if i == 1 {
						h.archive("", 30000)
						h.frame(30000, 0, 0, true)
						synctest.Sleep(2500 * time.Millisecond)
					}
					if i == 2 {
						synctest.Sleep(16 * time.Second)
					}
					if r := h.get(t, p); r.Summary.Total != 30000 {
						t.Errorf("第 %d 次档案与增量重叠 %+v", i+1, r)
					}
				}
			})
		})
	}
}

func TestGuardianUsageStreamLimit(t *testing.T) {
	// 中间的空白逐块读取，只有两端的 UID 和总长度参与用例。
	line := strings.Repeat(" ", 16383) + "\n"
	for _, extra := range []int{0, 1, 160} {
		t.Run(fmt.Sprint(extra), func(t *testing.T) {
			h := newGuardianUsageFixture(t)
			stamp := h.e.now().Unix() - 1800
			pre := "UID stats:\n  Complete history:\n" + guardianTestBucket(10123, stamp, 8192)
			post := guardianTestBucket(10124, stamp, 4096)
			h.e.netstatsStreamFn = func(context.Context, bool) (io.ReadCloser, error) {
				if h.reads.Add(1) > 1 {
					return nil, errors.New("替身已撤下")
				}
				n := guardianMaxStreamBytes + extra - len(pre) - len(post)
				pieces := []io.Reader{strings.NewReader(pre)}
				for n >= len(line) {
					pieces = append(pieces, strings.NewReader(line))
					n -= len(line)
				}
				pieces = append(pieces, strings.NewReader(line[len(line)-n:]), strings.NewReader(post))
				return io.NopCloser(io.MultiReader(pieces...)), nil
			}
			r := h.get(t, "30d")
			got := h.get(t, "30d")
			if extra == 0 {
				if !r.Available || r.Summary.Total != 12288 || got.Summary.Total != 12288 || h.reads.Load() != 1 {
					t.Fatal(r, got)
				}
			} else if r.Available || r.Reason != "netstats_too_large" || got.Available || h.reads.Load() != 2 {
				t.Fatalf("超限结果不应成功或缓存 %+v，复读 %+v", r, got)
			}
		})
	}
}

func TestGuardianUsageWindowMoves(t *testing.T) {
	for _, p := range []string{"today", "7d", "30d"} {
		t.Run(p, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newGuardianUsageFixture(t)
				start := time.Now()
				startWall := time.Date(2026, 12, 21, 23, 59, 59, 0, time.Local)
				h.e.nowFn = func() time.Time { return startWall.Add(time.Since(start)) }
				stamp := startWall.Unix() - 600
				if p == "7d" {
					stamp = startWall.Unix() - 7*86400 - 599
				}
				if p == "30d" {
					stamp = startWall.Unix() - 30*86400 - 599
				}
				raw := "UID stats:\n  Complete history:\n" + guardianTestBucket(10123, stamp, 600)
				h.e.netstatsStreamFn = func(context.Context, bool) (io.ReadCloser, error) {
					h.reads.Add(1)
					return io.NopCloser(strings.NewReader(raw)), nil
				}
				h.frame(30000, 0, 0, true)
				before := h.get(t, p)
				synctest.Sleep(2 * time.Second)
				after := h.get(t, p)
				if before.Summary.Total == 0 || !after.Available || after.Summary.Total != 0 || h.reads.Load() != 1 {
					t.Fatalf("跨日或离开窗口后应能下降，之前 %d，之后 %d，读取 %d 次", before.Summary.Total, after.Summary.Total, h.reads.Load())
				}
			})
		})
	}
}

func TestGuardianUsageRecheckFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newGuardianUsageFixture(t)
		h.frame(30000, 0, 6000, true)
		h.archive("", 30000)
		read := h.e.netstatsStreamFn
		h.e.netstatsStreamFn = func(ctx context.Context, full bool) (io.ReadCloser, error) {
			// 两次历史读取期间都发生轮转，禁止无限重试或把不确定的叠加值写入开机下限。
			h.frame(30000, 0, uint64(5000-1000*h.reads.Load()), true)
			return read(ctx, full)
		}
		r := h.get(t, "boot")
		if h.reads.Load() != 2 || r.HistoryReason != "netstats_rotation_uncertain" || !r.Limited || r.Summary.Total > 30000 {
			t.Fatalf("连续轮转时未标出不确定性 %+v", r)
		}
		h.frame(30000, 0, 0, true)
		h.archive("", 30000)
		synctest.Sleep(2 * time.Second)
		r = h.get(t, "boot")
		if r.Summary.Total != 30000 || r.HistoryReason != "" || h.reads.Load() != 3 {
			t.Fatalf("重读后残留错误 %+v", r)
		}
	})
}

func TestGuardianUsageSmallOrMaskedRotation(t *testing.T) {
	for _, masked := range []bool{false, true} {
		t.Run(fmt.Sprint(masked), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newGuardianUsageFixture(t)
				h.frame(30000, 0, 1, true)
				h.b.mu.Lock()
				h.b.snap.StatsABytes = 1
				h.b.mu.Unlock()
				h.archive("", 29999)
				if r := h.get(t, "7d"); r.Summary.Total != 30000 {
					t.Fatal(r)
				}
				h.archive("", 30000)
				h.frame(30000, 0, 0, true)
				want := uint64(30000)
				if masked {
					// B 表新增 2 字节，掩盖了同 UID 同方向 A 表清零。
					h.frame(30002, 0, 2, true)
					h.b.mu.Lock()
					h.b.snap.StatsBBytes = 2
					h.b.mu.Unlock()
					want = 30002
				}
				synctest.Sleep(2500 * time.Millisecond)
				if r := h.get(t, "7d"); r.Summary.Total != want || h.reads.Load() != 2 {
					t.Fatalf("遗漏小额归档 %+v", r)
				}
			})
		})
	}
}

func TestGuardianUsageCoverageByNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newGuardianUsageFixture(t)
		now := h.e.now().Unix()
		early := now - 8*86400
		raw := "UID stats:\n  Complete history:\n" + strings.ReplaceAll(guardianTestBucket(10124, early, 4096)+guardianTestBucket(10124, now-1, 32), "MOBILE", "WIFI") +
			guardianTestBucket(10123, now-1800, 8192)
		h.e.netstatsStreamFn = func(context.Context, bool) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(raw)), nil }
		mobile, wifi := h.get(t, "7d&net=mobile"), h.get(t, "7d&net=wifi")
		if !mobile.Limited || mobile.From != now-1800 || mobile.Through != now-1200 || mobile.Summary.Total != 8192 {
			t.Errorf("蜂窝记录窗口不应被 Wi-Fi 延长 %+v", mobile)
		}
		if wifi.Limited || wifi.From != early || wifi.Through != now || wifi.Summary.Total != 32 {
			t.Errorf("完整 Wi-Fi 记录被误标 %+v", wifi)
		}
	})
}

// 快照刷新可能因省电而暂停。通过完整 HTTP 路径确认失效帧不会从预编码缓存复活。
func TestGuardianUsageVectorCache(t *testing.T) {
	DefaultDataplaneActor()
	for _, mode := range []string{"挂起", "采样失败", "持续续租", "提前停采后重启"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newGuardianUsageFixture(t)
				h.archive("", 8192)
				h.frame(100, 100, 0, false)
				h.get(t, "boot")
				h.frame(8300, 2148, 0, false)
				synctest.Sleep(2500 * time.Millisecond)
				hub := h.s.CoreHub()
				t.Cleanup(hub.Close)
				snap := hub.RefreshSnapshotNow()
				// 只观察已发布的这一代，避免异步刷新替换本次待检查的缓存。
				hub.loopActive.Store(true)
				defer hub.loopActive.Store(false)
				check := func(rx, tx int64, source string, active bool) {
					t.Helper()
					calls, deadline := h.b.sampleCalls.Load(), h.e.leaseUntilMonoNs.Load()
					rec := httptest.NewRecorder()
					h.s.apiVectorSync(rec, httptest.NewRequest("GET", "/api/vector_sync", nil))
					type summary struct {
						Source string `json:"rate_source"`
						Active bool   `json:"lease_active"`
						Rx     int64  `json:"total_rx_bps"`
						Tx     int64  `json:"total_tx_bps"`
					}
					var payload struct {
						Extensions, Modules map[string]summary
					}
					if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &payload) != nil {
						t.Fatalf("向量码 %d", rec.Code)
					}
					for _, section := range []map[string]summary{payload.Extensions, payload.Modules} {
						if got := section["host_guardian"]; got != (summary{source, active, rx, tx}) {
							t.Errorf("向量延迟刷新，得到 %+v，期望 %s %d/%d", got, source, rx, tx)
						}
					}
					if h.b.sampleCalls.Load() != calls || h.e.leaseUntilMonoNs.Load() != deadline || snap.Extensions["host_guardian"].(map[string]any)["total_rx_bps"] != int64(4100) {
						t.Fatal("向量请求触发了额外采样或改写不可变快照")
					}
				}
				check(4100, 1024, "ebpf_uid_map", true)
				switch mode {
				case "挂起":
					h.suspended = 10 * time.Second
				case "采样失败":
					h.b.mu.Lock()
					h.b.err = errors.New("采样失败")
					h.b.mu.Unlock()
					synctest.Sleep(2 * time.Second)
				case "持续续租":
					synctest.Sleep(2 * time.Second)
					h.get(t, "boot")
					// 正常采样和续租不必提前撤下上一帧，但不能延长其帧龄。
					check(4100, 1024, "ebpf_uid_map", true)
					synctest.Sleep(2 * time.Second)
				case "提前停采后重启":
					h.e.stopTrafficLeaseNow()
				}
				check(0, 0, "unavailable", mode == "持续续租" || mode == "采样失败")
				if mode == "采样失败" {
					h.b.mu.Lock()
					h.b.err = nil
					h.b.mu.Unlock()
					synctest.Sleep(2 * time.Second)
				}
				h.get(t, "boot")
				check(0, 0, "unavailable", true)
				// 新一代快照应恢复取值。旧快照在失效和恢复过程中均不能被改写。
				synctest.Sleep(2 * time.Second)
				h.frame(16500, 4196, 0, false)
				synctest.Sleep(2 * time.Second)
				hub.RefreshSnapshotNow()
				check(4100, 1024, "ebpf_uid_map", true)
			})
		})
	}
}

// 包表可能由其他页面先读，归档有效期与包表并不同步。换包不能把
// 仍在有效期内的旧归档写进新包下限；同一轮并发查询也只应刷新一次。
func TestGuardianUsageOwnerChangeBeforeCacheExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		synctest.Sleep(time.Until(coreBootEpoch.Add(time.Second)))
		h := newGuardianUsageFixture(t)
		h.archive("", 12000)
		if r := h.get(t, "7d"); len(r.Apps) != 1 || r.Summary.Total != 12000 || r.Apps[0].Package != "sample.mobile" {
			t.Fatal(r)
		}
		synctest.Sleep(10 * time.Second)
		if r := h.get(t, "boot"); r.Summary.Total != 12000 {
			t.Fatal(r)
		}
		writeFileT(t, h.e.packagesListPath, "sample.renewed 10123 0\nsample.other 10124 0\n")
		h.archive("", 80)
		synctest.Sleep(6 * time.Second)
		for _, period := range []string{"boot", "7d"} {
			ch := make(chan guardianTrafficResponse, 4)
			for range cap(ch) {
				go func() { ch <- h.get(t, period) }()
			}
			for range cap(ch) {
				r := <-ch
				if len(r.Apps) != 1 || r.Apps[0].Package != "sample.renewed" || r.Apps[0].TotalBytes != 80 || r.Summary.Total != 80 {
					t.Errorf("%s 把旧归档归到新包 %+v", period, r)
				}
			}
		}
		if reads := h.reads.Load(); reads != 4 {
			t.Errorf("开机和全历史各应读取两次，实际共 %d 次", reads)
		}
		// 同一 UID 的当前成员未变，其他应用更新不能清掉它的下限或重拉全历史。
		writeFileT(t, h.e.packagesListPath, "sample.extra 10124 0\nsample.renewed 10123 0\n")
		h.archive("", 40)
		synctest.Sleep(16 * time.Second)
		if r := h.get(t, "boot&net=mobile"); r.Summary.Total != 40 {
			t.Errorf("移动网络应取新归档 %+v", r)
		}
		if r := h.get(t, "boot"); r.Summary.Total != 80 {
			t.Errorf("无关安装重置了原包下限 %+v", r)
		}
		if r := h.get(t, "7d"); r.Summary.Total != 80 || h.reads.Load() != 5 {
			t.Errorf("无关安装重读了全历史，读取 %d 次 %+v", h.reads.Load(), r)
		}
	})
}

func TestGuardianUsageOwnerChangeDuringRead(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		t.Run(fmt.Sprintf("rotate=%v", rotate), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				synctest.Sleep(time.Until(coreBootEpoch.Add(time.Second)))
				h := newGuardianUsageFixture(t)
				h.archive("", 12000)
				if r := h.get(t, "7d"); r.Summary.Total != 12000 {
					t.Fatal(r)
				}
				synctest.Sleep(14 * time.Second)
				if rotate {
					h.frame(18000, 0, 6000, true)
				}
				writeFileT(t, h.e.packagesListPath, "sample.renewed 10123 0\n")
				read := h.e.netstatsStreamFn
				h.e.netstatsStreamFn = func(ctx context.Context, full bool) (io.ReadCloser, error) {
					if h.reads.Load() == 1 {
						// 首轮读取跨越包表刷新边界，读到的仍是换包前的归档。
						synctest.Sleep(1500 * time.Millisecond)
						if rotate {
							// 同一轮读取也可能遇到 A/B 归档，第二次读取应同时使用新包和新一轮计数。
							h.frame(80, 0, 0, true)
						}
						return read(ctx, full)
					}
					h.reads.Add(1)
					return io.NopCloser(strings.NewReader("UID stats:\n  History since boot:\n" + guardianTestBucket(10123, h.e.now().Unix()-1800, 80))), nil
				}
				for _, p := range []string{"boot", "boot&net=mobile"} {
					r := h.get(t, p)
					if len(r.Apps) != 1 || r.Apps[0].Package != "sample.renewed" || r.Summary.Total != 80 || r.HistoryReason != "" || h.reads.Load() != 3 {
						t.Fatalf("跨换包的旧结果被发布，读取 %d 次 %+v", h.reads.Load(), r)
					}
				}
			})
		})
	}
}

func TestGuardianUsagePendingAcrossMidnight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newGuardianUsageFixture(t)
		start := time.Now()
		midnight := time.Date(2026, 12, 22, 0, 0, 0, 0, time.Local)
		h.e.nowFn = func() time.Time { return midnight.Add(time.Since(start) - 2*time.Second) }
		raw := "UID stats:\n  Complete history:\n" + guardianTestBucket(10123, midnight.Unix()-86400, 8192) + guardianTestBucket(10123, midnight.Unix()-600, 1024)
		h.e.netstatsStreamFn = func(context.Context, bool) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(raw)), nil }
		h.frame(15360, 0, 6144, true)
		if r := h.get(t, "today"); !r.Available || r.Summary.Total != 15360 {
			t.Fatal(r)
		}
		synctest.Sleep(2500 * time.Millisecond)
		for _, net := range []string{"all", "mobile", "wifi"} {
			if r := h.get(t, "today&net="+net); !r.Available || r.Summary.Total != 0 || !r.Limited {
				t.Errorf("午夜后没有新增量 %s %+v", net, r)
			}
		}
		if r := h.get(t, "7d"); r.Summary.Total != 15360 {
			t.Errorf("跨日后周累计错误 %+v", r)
		}

		h.b.setSnap(&bytestats.NetdDetailSnapshot{HasStatsAB: true, StatsABTotalBytes: 6256, ByUID: map[int]bytestats.NetdUIDDetail{10123: {
			Total: bytestats.ByteCounts{RxBytes: 15464, TxBytes: 8},
			BgAll: bytestats.ByteCounts{RxBytes: 6184, TxBytes: 8}, BgMobile: bytestats.ByteCounts{RxBytes: 6184, TxBytes: 8},
			FgAll: bytestats.ByteCounts{RxBytes: 64}, FgWiFi: bytestats.ByteCounts{RxBytes: 64},
		}}})
		synctest.Sleep(2 * time.Second)
		for period, want := range map[string]uint64{"today": 112, "today&net=mobile": 48, "today&net=wifi": 64, "7d": 15472, "30d": 15472} {
			if r := h.get(t, period); r.Summary.Total != want {
				t.Errorf("按窗口和网络取增量 %s 得到 %d，期望 %d", period, r.Summary.Total, want)
			}
		}

		raw = "UID stats:\n  Complete history:\n" + guardianTestBucket(10123, midnight.Unix()-600, 15360) + guardianTestBucket(10123, midnight.Unix(), 112)
		h.frame(15504, 0, 32, true)
		synctest.Sleep(2 * time.Second)
		if day, week := h.get(t, "today"), h.get(t, "7d"); day.Summary.Total != 144 || week.Summary.Total != 15504 {
			t.Fatalf("归档轮换后仍在扣减上轮计数，今日 %d，近 7 日 %d", day.Summary.Total, week.Summary.Total)
		}
	})
}

func TestGuardianUsageMissingMidnightFrame(t *testing.T) {
	for _, tc := range []struct {
		name      string
		bucketAge int64
		bootAge   time.Duration
		want      uint64
	}{
		{"yesterday", 600, time.Hour, 0},
		{"spanning", 300, time.Hour, 100}, // 600 字节的可见桶中，60/360 属于今日。
		{"reboot", 600, 30 * time.Second, 6144},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newGuardianUsageFixture(t)
				start := time.Now()
				midnight := time.Date(2026, 12, 22, 0, 0, 0, 0, time.Local)
				h.e.nowFn = func() time.Time { return midnight.Add(time.Since(start) + time.Minute) }
				h.e.bootTimeNsFn = func() (int64, bool) { return int64(tc.bootAge + time.Since(start)), true }
				raw := "UID stats:\n  Complete history:\n" + guardianTestBucket(10123, midnight.Unix()-tc.bucketAge, 600)
				h.e.netstatsStreamFn = func(context.Context, bool) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(raw)), nil }
				h.frame(6744, 0, 6144, true)
				if r := h.get(t, "today"); !r.Available || !r.Limited || r.Summary.Total != tc.want {
					t.Errorf("午夜边界未核实，今日 %d，期望 %d，受限 %v", r.Summary.Total, tc.want, r.Limited)
				}
				h.frame(6872, 0, 6272, true)
				synctest.Sleep(2500 * time.Millisecond)
				if day, week := h.get(t, "today"), h.get(t, "7d"); day.Summary.Total != tc.want+128 || !day.Limited || week.Summary.Total != 6872 {
					t.Fatalf("边界缺失时的增量错误，今日 %d，近 7 日 %d", day.Summary.Total, week.Summary.Total)
				}
			})
		})
	}
}

func TestGuardianUsageMidnightRetainsBoundary(t *testing.T) {
	for _, mode := range []string{"continuous", "lease_expired", "other_map_archived"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newGuardianUsageFixture(t)
				start := time.Now()
				midnight := time.Date(2026, 12, 22, 0, 0, 0, 0, time.Local)
				h.e.nowFn = func() time.Time { return midnight.Add(time.Since(start) - 2*time.Second) }
				raw := "UID stats:\n  Complete history:\n" + guardianTestBucket(10123, midnight.Unix()-600, 9216)
				h.e.netstatsStreamFn = func(context.Context, bool) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(raw)), nil
				}
				frame := func(a, b uint64) {
					h.frame(9216+b, 0, b, true)
					h.b.mu.Lock()
					defer h.b.mu.Unlock()
					s := h.b.snap
					s.StatsABytes, s.StatsBBytes, s.StatsABTotalBytes = a, b, a+b
					other := bytestats.ByteCounts{RxBytes: a}
					s.ByUID[10124] = bytestats.NetdUIDDetail{
						Total: bytestats.ByteCounts{RxBytes: 512}, BgMobile: other, BgAll: other,
					}
				}
				frame(512, 6144)
				if day := h.get(t, "today"); day.Summary.Total != 15872 {
					t.Fatal(day)
				}
				synctest.Sleep(2500 * time.Millisecond)
				if day := h.get(t, "today"); day.Summary.Total != 0 || !day.Limited {
					t.Fatal(day)
				}
				frame(512, 6272)
				synctest.Sleep(2 * time.Second)
				if day := h.get(t, "today"); day.Summary.Total != 128 {
					t.Fatal(day)
				}
				switch mode {
				case "lease_expired":
					synctest.Sleep(11 * time.Second)
				case "other_map_archived":
					raw += guardianTestBucket(10124, midnight.Unix()-600, 512)
					frame(0, 6272)
					synctest.Sleep(2 * time.Second)
				}
				for p, want := range map[string]uint64{"today": 128, "today&net=mobile": 128, "7d": 16000} {
					r := h.get(t, p)
					if !r.Available || r.Summary.Total != want {
						t.Errorf("无新流量 %s 得到 %d，期望 %d", p, r.Summary.Total, want)
					}
				}
			})
		})
	}
}
