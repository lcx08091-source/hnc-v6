package main

import (
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestParseScheduleCfg(t *testing.T) {
	c := parseScheduleCfg([]byte(`{"hotspot_time_enable":true,"hotspot_time_start":"22:00","hotspot_time_end":"07:30","hotspot_charging_only":false,"devices":{}}`))
	if !c.TimeOn || c.Start != 22*60 || c.End != 7*60+30 || c.ChargeOn {
		t.Fatalf("cfg = %+v", c)
	}
	if c := parseScheduleCfg([]byte(`{"hotspot_time_enable":true,"hotspot_time_start":"25:00","hotspot_time_end":"x"}`)); c.Start != -1 || c.End != -1 {
		t.Fatalf("非法时间应为 -1: %+v", c)
	}
	if c := parseScheduleCfg([]byte(`not json`)); c.TimeOn || c.ChargeOn {
		t.Fatalf("坏 JSON 应全关: %+v", c)
	}
}

func TestScheduleNextBoundary(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	c := scheduleCfg{TimeOn: true, Start: 22 * 60, End: 7 * 60}
	now := time.Date(2026, 10, 3, 21, 0, 0, 0, loc)
	if d := c.nextBoundary(now); d != time.Hour+2*time.Second {
		t.Fatalf("21:00 → 22:00:02, got %v", d)
	}
	now = time.Date(2026, 10, 3, 23, 0, 0, 0, loc) // 下一个是次日 07:00
	if d := c.nextBoundary(now); d != 8*time.Hour+2*time.Second {
		t.Fatalf("23:00 → 次日 07:00:02, got %v", d)
	}
	if d := (scheduleCfg{TimeOn: false, Start: 1, End: 2}).nextBoundary(now); d != -1 {
		t.Fatalf("未开启应为 -1, got %v", d)
	}
	// 跨过边界判定
	last := time.Date(2026, 10, 3, 21, 59, 0, 0, loc)
	if !crossedBoundary(c, last, time.Date(2026, 10, 3, 22, 0, 5, 0, loc)) {
		t.Fatal("21:59 → 22:00:05 应跨过开始边界")
	}
	if crossedBoundary(c, last, time.Date(2026, 10, 3, 21, 59, 50, 0, loc)) {
		t.Fatal("21:59 → 21:59:50 不应跨过")
	}
}

func TestSchedulerMaxSleepCharge(t *testing.T) {
	h := &hotspotScheduler{cfg: scheduleCfg{ChargeOn: true, Start: -1, End: -1}, cfgAt: time.Now()}
	// config() 会因 rules.json 不存在而重置为全关 → maxSleep = -1, 不约束
	if d := h.maxSleep(time.Now()); d != -1 {
		t.Fatalf("无 rules.json 时不应约束睡眠, got %v", d)
	}
}

func TestNetlinkHasLinkOrAddr(t *testing.T) {
	mk := func(typ uint16) []byte {
		b := make([]byte, syscall.NLMSG_HDRLEN)
		binary.NativeEndian.PutUint32(b[0:4], uint32(syscall.NLMSG_HDRLEN))
		binary.NativeEndian.PutUint16(b[4:6], typ)
		return b
	}
	if !netlinkHasLinkOrAddr(mk(syscall.RTM_NEWADDR)) || !netlinkHasLinkOrAddr(mk(syscall.RTM_DELLINK)) {
		t.Fatal("地址 / 网卡事件应唤醒")
	}
	if netlinkHasLinkOrAddr(mk(syscall.RTM_NEWROUTE)) {
		t.Fatal("路由事件不应唤醒")
	}
}

func TestOnlineMACs(t *testing.T) {
	now := int64(1_800_000_000)
	b := []byte(`{"aa:bb:cc:dd:ee:01":{"status":"allowed","last_seen":1799999990},
	"aa:bb:cc:dd:ee:02":{"status":"blocked","last_seen":1799999990},
	"aa:bb:cc:dd:ee:03":{"status":"allowed","last_seen":1799990000},
	"AA:BB:CC:DD:EE:04":{"online":true}}`)
	got := map[string]bool{}
	for _, m := range onlineMACs(b, now) {
		got[m] = true
	}
	if len(got) != 2 || !got["aa:bb:cc:dd:ee:01"] || !got["aa:bb:cc:dd:ee:04"] {
		t.Fatalf("online = %v", got)
	}
}

func TestClockSaneNow(t *testing.T) {
	if clockSaneNow(time.Unix(1_000_000_000, 0)) {
		t.Fatal("2001 年不可信")
	}
}

func TestSchedulerReadSafety620(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(root+"/data", 0700); err != nil {
		t.Fatal(err)
	}
	file := root + "/data/rules.json"
	if err := syscall.Mkfifo(file, 0600); err != nil {
		t.Fatal(err)
	}
	h := &hotspotScheduler{root: root}
	done := make(chan struct{})
	go func() { h.config(time.Now()); close(done) }()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		if w, err := os.OpenFile(file, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("unable to release blocked FIFO")
		}
		t.Error("FIFO blocked scheduler")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/data/other", []byte(`{"hotspot_charging_only":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root+"/data/other", file); err != nil {
		t.Fatal(err)
	}
	if h.config(time.Now()).ChargeOn {
		t.Error("followed a linked rules file")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	for i, v := range []string{"true ", "false"} {
		replacement := file + ".new"
		if err := os.WriteFile(replacement, []byte(`{"hotspot_charging_only":`+v+"}"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(replacement, now, now); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(replacement, file); err != nil {
			t.Fatal(err)
		}
		if h.config(now).ChargeOn != (i == 0) {
			t.Error("same-size, same-time atomic replacement ignored")
		}
	}
}

func TestSchedulerDualTrigger620(t *testing.T) {
	h := schedulerFixture620(t, `echo "$2" >> "$HNC_DIR/run/events"`)
	if err := os.WriteFile(h.root+"/data/rules.json", []byte(`{"hotspot_charging_only":true,"hotspot_time_enable":true,"hotspot_time_start":"08:00","hotspot_time_end":"23:00"}`), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 8, 0, 3, 0, time.UTC)
	h.config(now)
	h.lastRun = now.Add(-15 * time.Second)
	h.runIfDue(now)
	h.workers.Wait()
	if b, _ := os.ReadFile(h.root + "/run/events"); string(b) != "none\n" {
		t.Error("charging poll suppressed time boundary")
	}
}

func TestSchedulerBoundaryDST620(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("timezone data unavailable: %v", err)
	}
	c := scheduleCfg{TimeOn: true, Start: 8 * 60, End: 23 * 60}
	for _, now := range []time.Time{time.Date(2026, 3, 8, 0, 0, 0, 0, loc), time.Date(2026, 11, 1, 0, 0, 0, 0, loc)} {
		got := now.Add(c.nextBoundary(now))
		if got.Hour() != 8 || got.Minute() != 0 || got.Second() != 2 {
			t.Errorf("wrong civil boundary on %s: %s", now, got)
		}
	}
}

func schedulerFixture620(t *testing.T, body string) *hotspotScheduler {
	t.Helper()
	root := isolatedWatchdogRuntime(t)
	t.Setenv("HNC_DIR", root)
	for _, d := range []string{"data", "bin"} {
		if err := os.Mkdir(root+"/"+d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(root+"/data/rules.json", []byte(`{"hotspot_time_enable":true,"hotspot_time_start":"08:00","hotspot_time_end":"23:00"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/bin/hotspot_schedule.sh", []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	h := &hotspotScheduler{root: root, workers: new(sync.WaitGroup)}
	t.Cleanup(func() { stopWatchdogWorkers(h.workers) })
	return h
}

func TestSchedulerInFlightCancelled620(t *testing.T) {
	h := schedulerFixture620(t, `echo "$$ $1 $2" >> "$HNC_DIR/run/events"; exec sleep 30`)
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	token := "0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(h.root+"/run/hotspot.cancel", []byte(token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h.runIfDue(now)
	path := h.root + "/run/events"
	var record string
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		b, _ := os.ReadFile(path)
		if strings.HasSuffix(string(b), "\n") {
			record = string(b)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	fields := strings.Fields(record)
	if len(fields) != 3 || fields[1] != "--edge" || fields[2] != token {
		t.Fatalf("missing scheduler receipt: %q", record)
	}
	pid, err := strconv.Atoi(fields[0])
	if err != nil || pid <= 1 {
		t.Fatalf("bad process receipt")
	}
	h.runIfDue(now.Add(20 * time.Minute))
	stopWatchdogWorkers(h.workers)
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("worker %d still present", pid)
	}
	h.runIfDue(now.Add(40 * time.Minute))
	h.workers.Wait()
	if after, _ := os.ReadFile(path); string(after) != record {
		t.Error("overlapping or late scheduler command")
	}
}

func TestSchedulerRetryAndIdle620(t *testing.T) {
	h := schedulerFixture620(t, `echo "$2" >> "$HNC_DIR/run/events"; exit 1`)
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	for _, dt := range []time.Duration{0, 5 * time.Second, 59 * time.Second, 60 * time.Second, 125 * time.Second} {
		h.runIfDue(now.Add(dt))
		h.workers.Wait()
	}
	if after, _ := os.ReadFile(h.root + "/run/events"); string(after) != "none\nnone\n" {
		t.Errorf("unexpected retry cadence: %q", after)
	}
	if err := os.WriteFile(h.root+"/data/rules.json", []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	h.runIfDue(now.Add(3 * time.Hour))
	h.workers.Wait()
	if got := h.maxSleep(now.Add(3 * time.Hour)); got != -1 {
		t.Error("idle scheduler kept a wakeup")
	}
	if after, _ := os.ReadFile(h.root + "/run/events"); string(after) != "none\nnone\n" {
		t.Error("disabled scheduler started a process")
	}
}
