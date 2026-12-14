package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/capture"
	"hnc.io/dpid/output"
	"hnc.io/dpid/probe"
	"hnc.io/dpid/rebind"
)

type rebindHandle struct {
	*fakeCaptureHandle
	closes *atomic.Int32
}

func (h *rebindHandle) Close() { h.closes.Add(1) }

type manualAP struct {
	cfg                                       Config
	client                                    rebind.Runtime
	configPath                                string
	opens, closed, readers, maxReaders, index atomic.Int32
	deny                                      atomic.Bool
	revokeOnOpen                              atomic.Bool
}

func (a *manualAP) write(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func (a *manualAP) enable(t *testing.T, enable bool) {
	t.Helper()
	cfg := a.cfg
	cfg.DisableCapture = !enable
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.write(t, a.configPath, string(b))
}

func startManualAP(t *testing.T, active bool) *manualAP {
	t.Helper()
	cfg := fakeLiveAP(t)
	root := cfg.RunDir
	cfg.RunDir = filepath.Join(root, "run")
	cfg.Iface = "hncap620"
	cfg.RcvBufBytes = 4 << 20
	proc := filepath.Join(root, "proc")
	id := strconv.Itoa(os.Getpid())
	for _, d := range []string{cfg.RunDir, filepath.Join(root, "etc"), filepath.Join(root, "bin"), filepath.Join(proc, id)} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	actReader = activity.NewReader(cfg.RunDir)
	if !active {
		writeAPOff(t, cfg)
	}
	rebindCheckTickEvery = time.Hour
	a := &manualAP{cfg: cfg, configPath: filepath.Join(root, "etc", "dpi_config.json")}
	a.enable(t, true)
	a.write(t, filepath.Join(cfg.RunDir, pidFileName), id)
	bin := filepath.Join(root, "bin", "hnc_dpid")
	if err := os.WriteFile(bin, []byte("isolated executable identity"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bin, filepath.Join(proc, id, "exe")); err != nil {
		t.Fatal(err)
	}
	a.index.Store(52)
	ifaceByNameFn = func(name string) (*net.Interface, error) {
		if name != cfg.Iface {
			return nil, syscall.ENODEV
		}
		return &net.Interface{Name: name, Flags: net.FlagUp, Index: int(a.index.Load())}, nil
	}
	openCaptureFn = func(opts capture.Options) (captureRunner, error) {
		if a.deny.Load() {
			return nil, syscall.EPERM
		}
		if opts.Iface != cfg.Iface {
			return nil, syscall.ENODEV
		}
		if a.revokeOnOpen.Swap(false) {
			if err := os.WriteFile(a.configPath, []byte(`{"disable_capture":true}`), 0600); err != nil {
				return nil, err
			}
		}
		a.opens.Add(1)
		h := &fakeCaptureHandle{iface: opts.Iface, ifindex: int(a.index.Load()), runFn: func(ctx context.Context, _ func(capture.Event)) error {
			n := a.readers.Add(1)
			if n > a.maxReaders.Load() {
				a.maxReaders.Store(n)
			}
			defer a.readers.Add(-1)
			<-ctx.Done()
			return nil
		}}
		return &rebindHandle{h, &a.closed}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	wake := make(chan struct{}, 1)
	notify := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	m := newManualRebind(cfg.RunDir, a.configPath)
	m.rt.ProcRoot = proc
	m.rt.IfIndex = func(name string) int {
		if name == cfg.Iface {
			return int(a.index.Load())
		}
		return 0
	}
	if !startHotspotHintInotifyFull(ctx, cfg.RunDir, notify, nil, nil, m.notify) || !m.announce() {
		cancel()
		t.Fatal("inotify unavailable")
	}
	cfg.manual = m
	a.client = m.rt
	sw := output.NewWriter(filepath.Join(cfg.RunDir, stateFileName), "fixture")
	done := make(chan error, 1)
	// 不发包，不创建真实套接字。传入空 SHM 跟踪器，避免读取宿主 ARP。
	go func() {
		done <- runCapture(ctx, cfg, probe.Result{AFPacketAvailable: true, APIface: cfg.Iface}, sw, nil, nil, nil, nil, wake, nil)
	}()
	t.Cleanup(func() {
		cancel()
		if err := waitCaptureExit(t, done, 2*time.Second, "capture shutdown timeout"); err != nil {
			t.Error(err)
		}
		m.retire()
		if a.opens.Load() != a.closed.Load() || a.readers.Load() != 0 || a.maxReaders.Load() > 1 {
			t.Errorf("open=%d close=%d readers=%d max=%d", a.opens.Load(), a.closed.Load(), a.readers.Load(), a.maxReaders.Load())
		}
	})
	if active {
		a.waitForReader(t)
	}
	return a
}

// 先发布绑定回执，再进入 Run。与首次启动使用相同的时间上限。
func (a *manualAP) waitForReader(t *testing.T) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for a.readers.Load() == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if a.readers.Load() != 1 || a.maxReaders.Load() != 1 || a.opens.Load()-a.closed.Load() != 1 {
		t.Fatalf("expected one reader, opened=%d closed=%d readers=%d max=%d", a.opens.Load(), a.closed.Load(), a.readers.Load(), a.maxReaders.Load())
	}
}

func (a *manualAP) check(t *testing.T, target, want string) {
	t.Helper()
	if got := a.client.Send(context.Background(), rebind.NewID(), target); got != want {
		b, _ := os.ReadFile(filepath.Join(a.cfg.RunDir, stateFileName))
		if len(b) > 350 {
			b = b[:350]
		}
		t.Fatalf("target=%s got=%s want=%s state=%s", target, got, want, b)
	}
}

func TestManualRebindPreservesOldCaptureOnFailure(t *testing.T) {
	a := startManualAP(t, true)
	a.check(t, "hncap621", rebind.WrongIface)
	a.deny.Store(true)
	a.check(t, "auto", "open_failed")
	if a.opens.Load() != 1 || a.closed.Load() != 0 || a.readers.Load() != 1 {
		t.Fatal("initial capture disrupted")
	}
	a.deny.Store(false)
	a.index.Store(123)
	a.check(t, a.cfg.Iface, rebind.Bound)
	if a.opens.Load() != 2 || a.closed.Load() != 1 {
		t.Fatal("new attempt should use the pre-opened candidate")
	}
}

func TestManualRebindPrivacyRevocationAndRecovery(t *testing.T) {
	a := startManualAP(t, true)
	a.enable(t, false)
	a.check(t, "auto", rebind.Disabled)
	a.write(t, a.configPath, "{")
	a.check(t, "auto", "invalid_config")
	state := blockedCaptureState(t, a.cfg.RunDir)
	if state.BlindReason != "invalid_config" || state.CaptureStatus != "blind" || state.CaptureReason != "采集配置损坏，已暂停采集" {
		t.Fatalf("配置损坏未准确报告: %q, %q, %q", state.BlindReason, state.CaptureStatus, state.CaptureReason)
	}
	if a.readers.Load() != 0 || a.opens.Load() != a.closed.Load() {
		t.Fatal("capture still running after user revocation")
	}
	a.enable(t, true)
	a.check(t, "auto", rebind.Bound)
	a.waitForReader(t)
}

func blockedCaptureState(t *testing.T, dir string) output.State {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, stateFileName))
	if err != nil {
		t.Fatal(err)
	}
	var state output.State
	if err := json.Unmarshal(b, &state); err != nil {
		t.Fatal(err)
	}
	return state
}

// 模拟时间跨过多次 90 秒快照期限，读取实际发布的文件。状态心跳不应
// 重新启用采集，进程停止后也不能让已过期的快照看起来仍有效。
func TestManualRebindBlockedHeartbeat(t *testing.T) {
	for _, tc := range []struct {
		blocked, status string
		idle            bool
		every           time.Duration
	}{
		{rebind.Disabled, "disabled", false, 10 * time.Second},
		{rebind.Disabled, "disabled", true, 30 * time.Second},
		{"invalid_config", "blind", false, 10 * time.Second},
	} {
		t.Run(tc.blocked+"-"+tc.every.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir := t.TempDir()
				old := actReader
				actReader = activity.NewReader(dir)
				defer func() { actReader = old }()
				if tc.idle {
					putIdleActivity(t, dir, false)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				sw := output.NewWriter(filepath.Join(dir, stateFileName), "test")
				m := newManualRebind(dir, "")
				m.blocked = tc.blocked
				done := make(chan bool, 1)
				go func() { done <- m.prepare(ctx, Config{RunDir: dir}, sw) }()
				synctest.Wait()
				first := blockedCaptureState(t, dir)
				time.Sleep(tc.every - time.Second)
				// 无关联请求的重复目录通知既不能立刻写盘，也不能重置等待。
				m.notify()
				synctest.Wait()
				if got := blockedCaptureState(t, dir); got.GeneratedAt != first.GeneratedAt {
					t.Fatal("心跳早于约定间隔")
				}
				time.Sleep(time.Second)
				for elapsed := tc.every; elapsed <= 240*time.Second; elapsed += tc.every {
					synctest.Wait()
					state := blockedCaptureState(t, dir)
					got, _ := state.CaptureObservation(time.Now())
					if got != tc.status || state.CaptureStatus != got || state.GeneratedAt != time.Now().Unix() ||
						state.CaptureAvailable || state.StatsSampledAt != 0 || state.LastCaptureEventAt != 0 || state.Stats.Packets != 0 {
						t.Fatalf("阻塞 %s 后状态=%s, 快照年龄=%ds, 可采集=%t", elapsed, got, time.Now().Unix()-state.GeneratedAt, state.CaptureAvailable)
					}
					if tc.idle && elapsed%time.Minute == 0 {
						putIdleActivity(t, dir, false)
					}
					time.Sleep(tc.every)
				}
				synctest.Wait()
				cancel()
				if <-done {
					t.Fatal("已取消的等待恢复了采集")
				}
				time.Sleep(91 * time.Second)
				if got, _ := blockedCaptureState(t, dir).CaptureObservation(time.Now()); got != "stale" {
					t.Fatalf("停止后旧快照应过期，得到 %s", got)
				}
			})
		})
	}
}

func TestManualRebindBlockedWriteRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, stateFileName)
		// 令初次发布与第一次心跳都无法替换快照。
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		old := actReader
		actReader = activity.NewReader(dir)
		defer func() { actReader = old }()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		m := newManualRebind(dir, "")
		m.blocked = rebind.Disabled
		sw := output.NewWriter(path, "test")
		done := make(chan bool, 1)
		go func() { done <- m.prepare(ctx, Config{RunDir: dir}, sw) }()
		synctest.Wait()
		time.Sleep(11 * time.Second)
		synctest.Wait()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		putIdleActivity(t, dir, false)
		time.Sleep(9 * time.Second)
		synctest.Wait()
		recovered := blockedCaptureState(t, dir)
		if recovered.CaptureStatus != "disabled" || recovered.GeneratedAt != time.Now().Unix() {
			t.Fatal("写入恢复后未发布关闭状态")
		}
		time.Sleep(29 * time.Second)
		synctest.Wait()
		if blockedCaptureState(t, dir).GeneratedAt != recovered.GeneratedAt {
			t.Fatal("未随热点空闲切换到低频心跳")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if blockedCaptureState(t, dir).GeneratedAt != time.Now().Unix() {
			t.Fatal("空闲时未按时发布心跳")
		}
		cancel()
		if <-done {
			t.Fatal("恢复状态文件写入不应重启采集")
		}
	})
}

func TestManualRebindIdleDoesNotFabricateTraffic(t *testing.T) {
	a := startManualAP(t, false)
	a.check(t, "auto", rebind.Idle)
	if a.opens.Load() != 0 {
		t.Fatal("opened capture while hotspot was off")
	}
}

func TestManualRebindRepeatedRequestsSingleReader(t *testing.T) {
	a := startManualAP(t, true)
	for i := 1; i <= 16; i++ {
		a.index.Store(int32(60 + i))
		a.check(t, "auto", rebind.Bound)
		if n := a.opens.Load(); n != int32(1+i) {
			t.Fatalf("step %d new socket count %d", i, n)
		}
	}
}

func TestManualRebindDisableBetweenOpenAndHandoff(t *testing.T) {
	a := startManualAP(t, true)
	a.revokeOnOpen.Store(true)
	a.check(t, "auto", rebind.Disabled)
	if a.readers.Load() != 0 || a.closed.Load() != a.opens.Load() {
		t.Fatal("交接期间已关闭采集，仍持有句柄")
	}
	a.enable(t, true)
	a.check(t, "auto", rebind.Bound)
}

func TestManualRebindCLIInvalidAndOffline(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"etc", "run"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "etc", "dpi_config.json")
	for _, c := range []struct{ config, iface, want string }{
		{"{", "auto", "invalid_config"},
		{`{"run_dir":"/elsewhere"}`, "auto", "config_changed"},
		{fmt.Sprintf(`{"run_dir":%q}`, filepath.Join(dir, "run")), "auto", rebind.Unavailable},
		{fmt.Sprintf(`{"run_dir":%q}`, filepath.Join(dir, "run")), "", "invalid_request"},
		{fmt.Sprintf(`{"run_dir":%q,"disable_capture":true}`, filepath.Join(dir, "run")), "auto", rebind.Disabled},
	} {
		if err := os.WriteFile(path, []byte(c.config), 0600); err != nil {
			t.Fatal(err)
		}
		if got := requestManualRebind(path, c.iface, ""); got != c.want {
			t.Fatalf("%s: %s want %s", c.config, got, c.want)
		}
	}
}
