package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func shRaw620(ts int64) string {
	return fmt.Sprintf("{\"ts\":%d,\"mac\":\"AA:00:00:00:00:01\",\"rx\":0,\"tx\":0}\n", ts)
}

// 只替换系统来源。通过健康检查的真实汇总路径判断有流量时是否漏报。
func shRead620(t *testing.T, dir string, now time.Time, active bool) map[string]any {
	t.Helper()
	defer clockForget(dir)
	st := &shState{}
	env := shEnv{}
	if active {
		st.samples = []shSample{{T: now.Unix() - 90, HsOK: true, HsIface: "ap1", HsBytes: 1}}
		env.hotspotIface = func() string { return "ap1" }
		env.readNetDev = func() ([]byte, error) {
			return []byte(" ap1: 4096 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"), nil
		}
	}
	return statsHealth(dir, env, st, now)
}

func shCheck620(t *testing.T, h map[string]any, age any, status, reason string) {
	t.Helper()
	a, exists := h["last_stats_sample_age"]
	if !exists || a != age || h["stats_sample_status"] != status || h["stats_sample_reason"] != reason {
		t.Errorf("实际年龄 %v，状态 %v/%v，期望 %v %s/%s", a, h["stats_sample_status"], h["stats_sample_reason"], age, status, reason)
	}
}

func TestStatsHealth620RawSample(t *testing.T) {
	const ts int64 = 1790000000
	now := time.Unix(ts, 0)
	zero, old := shRaw620(ts), shRaw620(ts-3600)
	for _, tc := range []struct {
		name, body     string
		mtime          int64
		age            any
		status, reason string
		stale          bool
	}{
		{"rollup", old, ts, int64(3600), "stale", "stale", true},
		{"future_mtime", old, ts + 900, int64(3600), "stale", "stale", true},
		{"zero", old + zero, ts - 1800, int64(0), "ok", "ok", false},
		{"threshold", strings.TrimSpace(shRaw620(ts - 1200)), ts, int64(1200), "ok", "ok", false},
		{"empty", "", ts, nil, "pending", "empty", false},
		{"old_fixture", "{}\n", ts, nil, "invalid", "invalid_rows", false},
		{"invalid", "not JSON\n" + shRaw620(0) + strings.Replace(zero, "\"tx\":0", "\"tx\":-1", 1), ts, nil, "invalid", "invalid_rows", false},
		{"not_sampled", strings.Replace(zero, "{", "{\"sampled\":false,", 1), ts, nil, "invalid", "invalid_rows", false},
		{"future_ts", zero + shRaw620(ts+30), ts, nil, "clock_untrusted", "future_ts", false},
		{"partial", old + "{\"ts\":1", ts, int64(3600), "partial", "invalid_tail", true},
		{"older_damage", "{}\n" + zero, ts, int64(0), "ok", "ok", false},
		{"tail_budget", zero + strings.Repeat("!\n", 32768), ts, nil, "invalid", "invalid_rows", false},
		{"cut_line", "broken" + strings.TrimSpace(zero) + strings.Repeat(" ", 65536-len(strings.TrimSpace(zero))), ts, nil, "invalid", "invalid_rows", false},
		{"long_history", strings.Repeat("{}\n", 50000) + zero, ts, int64(0), "ok", "ok", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "data", "stats_raw.jsonl")
			writeFileT(t, path, tc.body)
			mtime := time.Unix(tc.mtime, 0)
			if err := os.Chtimes(path, mtime, mtime); err != nil {
				t.Fatal(err)
			}
			h := shRead620(t, dir, now, true)
			shCheck620(t, h, tc.age, tc.status, tc.reason)
			if ids := shIDs(h["issues"].([]shIssue)); strings.Contains(ids, "warn:stats_sample_stale") != tc.stale {
				t.Errorf("热点有流量时停采告警期望 %v，实际 %s", tc.stale, ids)
			}
			if tc.stale {
				offline := shRead620(t, dir, now, false)
				shCheck620(t, offline, tc.age, tc.status, tc.reason)
				if ids := shIDs(offline["issues"].([]shIssue)); strings.Contains(ids, "stats_sample_stale") {
					t.Errorf("离线时误报停采 %s", ids)
				}
			}
		})
	}
}

// ./bin/stats_sample.sh 同批混合本轮直接读数与五秒内的看门狗观测。
// 两台设备的写入顺序不能改变健康页的采样年龄或停采告警。
func TestStatsHealthMixedBatch(t *testing.T) {
	now := time.Date(2026, 11, 3, 0, 20, 4, 0, time.UTC)
	ts := now.Unix() - 1199
	direct := shRaw620(ts)
	observed := strings.Replace(shRaw620(ts-4), "00:01", "00:02", 1)
	partial := strings.Replace(observed, "{", `{"partial":true,`, 1)
	for _, tc := range []struct {
		name, raw      string
		age            any
		status, reason string
	}{
		{"direct_first", direct + observed, int64(1199), "ok", "ok"},
		{"direct_last", observed + direct, int64(1199), "ok", "ok"},
		{"future_before_tail", shRaw620(now.Unix()+1) + shRaw620(now.Unix()-3), nil, "clock_untrusted", "future_ts"},
		{"damaged_tail", direct + observed + "{", int64(1199), "partial", "invalid_tail"},
		{"damaged_between", direct + "{}\n" + observed, int64(1199), "partial", "invalid_tail"},
		{"partial_tail", direct + partial, int64(1199), "partial", "invalid_tail"},
		{"partial_latest", strings.Replace(direct, "{", `{"partial":true,`, 1) + observed, int64(1199), "partial", "invalid_tail"},
		{"earlier_damage", "{}\n" + direct + observed, int64(1199), "ok", "ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFileT(t, filepath.Join(dir, "data", "stats_raw.jsonl"), tc.raw)
			h := shRead620(t, dir, now, true)
			shCheck620(t, h, tc.age, tc.status, tc.reason)
			if strings.Contains(shIDs(h["issues"].([]shIssue)), "stats_sample_stale") {
				t.Error("同批有新样本却发出停采告警")
			}
		})
	}
}

func TestStatsHealth620ReadBoundary(t *testing.T) {
	now := time.Unix(1790000000, 0)
	dir := t.TempDir()
	path := filepath.Join(dir, "data", "stats_raw.jsonl")
	read := func() map[string]any { return shRead620(t, dir, now, false) }
	shCheck620(t, read(), nil, "pending", "missing")
	requireReadonlyFIFO620(t, path, func() {
		shCheck620(t, read(), nil, "unavailable", "unsafe_file")
	})
	remove := func(p string) {
		t.Helper()
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	remove(path)
	source := filepath.Join(dir, "other")
	writeFileT(t, source, shRaw620(now.Unix()))
	for _, link := range []func(string, string) error{os.Symlink, os.Link} {
		if err := link(source, path); err != nil {
			t.Fatal(err)
		}
		shCheck620(t, read(), nil, "unavailable", "unsafe_file")
		remove(path)
	}
	writeFileT(t, path, shRaw620(now.Unix()-11))
	lock := filepath.Join(dir, "run", "stats_raw.lock")
	if err := os.MkdirAll(lock+".d", 0700); err != nil {
		t.Fatal(err)
	}
	shCheck620(t, read(), nil, "busy", "locked")
	remove(lock + ".d")
	writeFileT(t, lock, "")
	for _, p := range []string{lock, path} {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			f.Close()
			t.Fatal(err)
		}
		shCheck620(t, read(), nil, "busy", "locked")
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		shCheck620(t, read(), int64(11), "ok", "ok")
	}
	shCheck620(t, shRead620(t, dir, time.Unix(1234, 0), true), nil, "clock_untrusted", "clock_insane")
	if err := os.Truncate(path, maxRawStatsBytes+1); err != nil {
		t.Fatal(err)
	}
	shCheck620(t, read(), nil, "invalid", "too_large")
}

// 检查时间固定在请求开始。等待外部命令时出现的新采样由下次检查接收。
func TestStatsHealth620ConcurrentSample(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1790000000, 0)
	path := filepath.Join(dir, "data", "stats_raw.jsonl")
	old := shRaw620(now.Unix() - 30)
	writeFileT(t, path, old)
	defer clockForget(dir)
	env := shEnv{iptForward: func() (string, error) {
		writeFileT(t, path, old+shRaw620(now.Unix()+2))
		return "", nil
	}}
	h := statsHealth(dir, env, &shState{}, now)
	shCheck620(t, h, int64(30), "ok", "ok")
	shCheck620(t, shRead620(t, dir, now.Add(5*time.Second), false), int64(3), "ok", "ok")
}
