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
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("capture shutdown timeout")
		}
		m.retire()
		if a.opens.Load() != a.closed.Load() || a.readers.Load() != 0 || a.maxReaders.Load() > 1 {
			t.Errorf("open=%d close=%d readers=%d max=%d", a.opens.Load(), a.closed.Load(), a.readers.Load(), a.maxReaders.Load())
		}
	})
	if active {
		until := time.Now().Add(2 * time.Second)
		for a.readers.Load() != 1 && time.Now().Before(until) {
			time.Sleep(time.Millisecond)
		}
		if a.readers.Load() != 1 {
			t.Fatal("initial capture did not start")
		}
	}
	return a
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
	if a.readers.Load() != 0 || a.opens.Load() != a.closed.Load() {
		t.Fatal("capture still running after user revocation")
	}
	a.enable(t, true)
	a.check(t, "auto", rebind.Bound)
	if a.readers.Load() != 1 {
		t.Fatal("valid config did not recover")
	}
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
