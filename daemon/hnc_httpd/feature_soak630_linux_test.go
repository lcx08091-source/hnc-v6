//go:build linux && hnc_soak

package main

// Run alone. HNC_SOAK=6h go test -race -tags hnc_soak -timeout 6h15m -count=1 -v -run '^TestSoakFeatures630$' .
// Each complete 15-minute cycle uses the same three controllers and loops.
// USB and telephony use command fixtures. The RPS helper works only inside
// the private sysfs tree. GETs use in-process recorders, never a listener.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type featureSoakCommands struct{ apply, restore, timeout int }

// 保留真实时钟下经子进程返回超时的路径。加速测试只在命令边界注入同一回执。
func TestSoakFeatures630(t *testing.T) {
	runFeatureCycles(t, func(dir, marker string) int {
		rc, _ := execHelper(context.Background(), dir, "slow.sh", []string{marker}, true, 1, 128)
		return rc
	})
}

// 例：HNC_SOAK=24h go test -tags hnc_soak -run '^TestFeatureTimeline630$' -count=1 .
// 使用 Go 虚拟时钟驱动三个实际控制循环。不能据此宣称完成实时时长或功耗验证。
func TestFeatureTimeline630(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		runFeatureCycles(t, func(_, marker string) int {
			if err := os.WriteFile(marker, []byte("started"), 0600); err != nil {
				t.Error(err)
				return 1
			}
			time.Sleep(time.Second)
			return 124
		})
	})
}

func runFeatureCycles(t *testing.T, timeoutCommand func(dir, marker string) int) {
	const period = 15 * time.Minute
	duration, err := time.ParseDuration(os.Getenv("HNC_SOAK"))
	if runtime.GOOS != "linux" || err != nil || duration < period || duration > 24*time.Hour || duration%period != 0 {
		t.Fatal("run alone on Linux with HNC_SOAK set to a multiple of 15m, from 15m through 24h")
	}
	cycles := int(duration / period)
	r := newPerfRig(t)
	s, perf := r.s, r.s.hotspotPerf
	t.Setenv("HNC_SYS_NET", filepath.Join(r.dir, "kernel/sys/class/net"))
	f := &usbFixture{cable: usbDetached, idle: true, probe: "READY"}
	s.usbAuto = usbFake(t, r.dir, f).usbAuto
	helper := s.usbAuto.hw.helper
	s.usbAuto.hw.helper = func(ctx context.Context, verb string) string {
		out := helper(ctx, verb)
		// In the fourth insertion the callback times out but the link
		// actually comes up. The third has neither signal.
		if verb == "start" && (out == "REQUESTED" || f.counts().attempts%4 == 0) {
			f.mode(5, out)
		}
		return out
	}
	d := newTrialDevice(t)
	mobile := d.server()
	radio := mobile.radioTrial

	// 两种时钟均使用独立临时目录。只有真实时钟运行外部命令。
	// All access to the fault switch and command counters is under perf.mu.
	r.write("bin/slow.sh", "#!/bin/sh\necho started > \"$1\" || exit 1\nexec /bin/sleep 30")
	marker := filepath.Join(r.dir, "run/slow.started")
	var calls featureSoakCommands
	var timeoutNext bool
	perf.run = func(args ...string) int {
		switch args[0] {
		case "perf-apply":
			calls.apply++
		case "perf-restore":
			calls.restore++
			if timeoutNext {
				timeoutNext = false
				calls.timeout++
				start := time.Now()
				rc := timeoutCommand(r.dir, marker)
				elapsed := time.Since(start)
				t.Logf("private restore timeout rc=%d elapsed=%v", rc, elapsed)
				if rc != 124 || elapsed < time.Second || elapsed > 5*time.Second {
					t.Errorf("command deadline rc=%d elapsed=%v", rc, elapsed)
				}
				return rc
			}
		default:
			t.Errorf("unexpected helper %q", args[0])
			return 1
		}
		rc := r.run(args...)
		if rc != 0 {
			t.Errorf("private helper %s rc=%d", args[0], rc)
		}
		return rc
	}
	commands := func() featureSoakCommands {
		perf.mu.Lock()
		defer perf.mu.Unlock()
		return calls
	}
	temperature := func(c float64) {
		perf.mu.Lock()
		r.temp = c
		perf.mu.Unlock()
	}
	refresh := func() {
		t.Helper()
		perf.mu.Lock()
		defer perf.mu.Unlock()
		report := fmt.Sprintf(`{"iface":"wlan1","method":"tethering","authoritative":true,"ts":%d}`, time.Now().Unix())
		if err := writeFileAtomicWithPerm(filepath.Join(r.dir, "run/iface_detect.json"), []byte(report), 0600); err != nil {
			t.Fatal(err)
		}
	}
	checkPerf := func(state string) {
		t.Helper()
		r.status(state)
		perf.mu.Lock()
		defer perf.mu.Unlock()
		owned := state == "active" || state == "restore_pending"
		if perf.owned != owned || perf.hasRecords() != owned {
			t.Fatalf("state=%s owned=%t records=%t", state, perf.owned, perf.hasRecords())
		}
		if owned {
			r.expect(perfRX0, "70")
			r.expect(perfRX1, "70")
		} else {
			r.expect(perfRX0, "00000000,000000ff")
			r.expect(perfRX1, "3")
		}
		if state == "off" && (perf.mask != "" || perf.suspended || perf.restoreFailures != 0 || perf.baseline != nil || perf.blocked != (perfAP{})) {
			t.Fatal("off controller retained previous queue state")
		}
	}
	usb := func(enabled bool) {
		t.Helper()
		if err := s.setUSBAutoContext(t.Context(), enabled); err != nil {
			t.Fatal(err)
		}
		if st := s.usbAutoStatus(); st.Enabled != enabled || !st.Available || st.Active {
			t.Fatalf("USB toggle %t: %+v", enabled, st)
		}
	}
	checkRadio := func() bool {
		t.Helper()
		radio.mu.Lock()
		defer radio.mu.Unlock()
		if radio.trial != nil {
			if !radio.ownsRecord() || len(d.writes) != 1 || d.mask != 528385^radioNR || d.writes[0] != fmt.Sprintf("%b", 528385^radioNR) {
				t.Fatal("invalid temporary NR state or missing recovery record")
			}
			return false
		}
		if _, err := os.Lstat(radio.path()); !os.IsNotExist(err) || radio.loadFailed || radio.written != nil ||
			!radio.deadline.IsZero() || radio.token != "" || d.mask != 528385 || len(d.writes) != 2 ||
			d.writes[1] != fmt.Sprintf("%b", 528385) || d.settings != 0 {
			t.Fatal("NR recovery or journal cleanup not confirmed")
		}
		return true
	}

	// Compare actual scheduled samples with the initial process, then check
	// the stricter disabled and post-shutdown budgets across all cycles.
	var reads int
	started := time.Now()
	observe := func(label string) soakResource {
		t.Helper()
		// Avoid racing the directory walk with an atomic queue snapshot rename.
		perf.mu.Lock()
		m, err := soakMeasure(r.dir)
		perf.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s utc=%s elapsed=%v reads=%d USB=%+v RPS=%+v state=%s resources=%+v", label, time.Now().UTC().Format(time.RFC3339), time.Since(started).Round(time.Millisecond), reads, f.counts(), commands(), s.hotspotPerfStatus().State, m)
		return m
	}
	base := observe("start")
	budget := func(m soakResource, fd, g int) {
		t.Helper()
		if m.FDs > base.FDs+fd || m.Goroutines > base.Goroutines+g || m.Heap > base.Heap+(8<<20) || m.Disk > base.Disk+(2<<20) {
			t.Fatalf("resource growth base=%+v current=%+v", base, m)
		}
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var once sync.Once
	finish := func() { once.Do(func() { close(stop); wg.Wait() }) }
	defer finish()

	revisions := map[[2]bool]string{}
	readBatch := func(wantUSB, wantPerf bool) {
		t.Helper()
		var views [3]featureView
		var batch sync.WaitGroup
		for n := range views {
			batch.Go(func() {
				w := httptest.NewRecorder()
				s.apiHotspotFeatures(w, notifReq621("GET", "/api/hotspot_features", ""))
				cache := w.Header().Get("Cache-Control")
				if err := json.Unmarshal(w.Body.Bytes(), &views[n]); err != nil ||
					w.Code != 200 || cache != "no-store, no-cache, must-revalidate, max-age=0" {
					t.Errorf("invalid feature response HTTP %d cache=%q decode=%v", w.Code, cache, err)
				}
			})
		}
		batch.Wait()
		for _, v := range views {
			key := [2]bool{v.USB.Enabled, v.Perf.Enabled}
			if !v.OK || !v.Local || key != [2]bool{wantUSB, wantPerf} || len(v.Revision) != 64 ||
				v.USB.State == "" || v.Perf.State == "" || v.USB.Active != (v.USB.State == "verified") ||
				v.Perf.Active != (v.Perf.State == "active") {
				t.Fatalf("unexpected readback number %d: %+v", reads+1, v)
			}
			for other, rev := range revisions {
				if (other == key) != (rev == v.Revision) {
					t.Fatal("revision did not follow saved preferences")
				}
			}
			revisions[key] = v.Revision
			reads++
		}
	}

	for cycle := 1; cycle <= cycles; cycle++ {
		before, prior := f.counts(), commands()
		if before.attempts != (cycle-1)*28 || reads != (cycle-1)*2700 {
			t.Fatal("incorrect cycle boundary")
		}
		refresh()
		usb(true)
		r.toggle(true)
		checkPerf("active")
		// Only reset the mock's write log after checking the preceding
		// restore. The service, timers and persisted files survive intact.
		if cycle > 1 && !checkRadio() {
			t.Fatal("NR carried over from the previous cycle")
		}
		radio.mu.Lock()
		d.writes = d.writes[:0]
		radio.mu.Unlock()
		d.upstream("rmnet_data0")
		startTrial(t, mobile)
		begin := time.Now()
		if cycle == 1 {
			wg.Go(func() { s.usbAutoLoop(stop) })
			wg.Go(func() { s.hotspotPerfLoop(stop) })
			wg.Go(func() { mobile.radioTrialLoop(stop) })
		}
		t.Logf("cycle=%d/%d start=%s", cycle, cycles, begin.UTC().Format(time.RFC3339Nano))
		restored := false
		var idleUSB usbCounts
		var idlePerf featureSoakCommands
		for sec := 1; sec <= 900; sec++ {
			due := begin.Add(time.Duration(sec) * time.Second)
			time.Sleep(time.Until(due))
			if late := time.Since(due); late > 5*time.Second {
				t.Fatalf("cycle %d second %d missed by %v", cycle, sec, late)
			}
			if !restored {
				restored = checkRadio()
				if restored {
					elapsed := time.Since(begin)
					v := trialOp(t, mobile, "state", "", "restored")
					if elapsed < 59*time.Second || elapsed > 68*time.Second || !v.NRAllowed || !v.Known || v.Slot != 2 || v.CanRestore || v.CanKeep {
						t.Fatalf("NR restoration elapsed=%v status=%+v", elapsed, v)
					}
					t.Logf("cycle=%d NR restored after %v", cycle, elapsed)
				} else if sec >= 68 {
					t.Fatal("NR trial not restored by deadline")
				}
			}
			// Let the watchdog report actually expire after five minutes.
			if sec >= 360 && sec%60 == 0 {
				refresh()
			}
			if sec <= 840 {
				if sec%30 == 10 {
					if st := s.usbAutoStatus(); st.State != "armed" {
						t.Fatalf("second %d USB not armed: %+v", sec, st)
					}
					mode := [4]string{"UNCONFIRMED", "DENIED", "REQUESTED", "UNCONFIRMED"}[(sec/30+1)%4]
					f.mode(0, mode)
					f.plug(usbConnected)
				}
				if sec%30 == 0 {
					want := [4]string{"verified", "failed", "verified", "unconfirmed"}[(sec/30)%4]
					st := s.usbAutoStatus()
					if f.counts().attempts != before.attempts+sec/30 || st.State != want || st.Active != (want == "verified") {
						t.Fatalf("second %d USB %+v counts=%+v want=%s", sec, st, f.counts(), want)
					}
					f.plug(usbDetached)
					f.mode(0, "DENIED")
				}
			}
			switch sec {
			case 180, 540:
				temperature(43)
			case 220, 580:
				checkPerf("thermal")
				temperature(40)
			case 239, 599:
				checkPerf("thermal")
			case 240, 600:
				temperature(38)
			case 280, 400, 640, 735:
				checkPerf("active")
			case 350:
				checkPerf("waiting")
				t.Logf("cycle=%d stale AP, both original queues restored", cycle)
			case 678:
				r.write("data/hnc.paused", "1")
			case 698:
				checkPerf("waiting")
				if err := os.Remove(filepath.Join(r.dir, "data/hnc.paused")); err != nil {
					t.Fatal(err)
				}
			case 742:
				perf.mu.Lock()
				timeoutNext = true
				perf.mu.Unlock()
				if err := s.setHotspotPerf(false); err == nil {
					t.Fatal("restore timeout incorrectly accepted")
				}
				r.expect("run/slow.started", "started")
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}
				checkPerf("restore_pending")
			case 778:
				checkPerf("off")
			case 781:
				for range 3 {
					r.toggle(true)
					checkPerf("active")
					r.toggle(false)
					checkPerf("off")
				}
				r.toggle(true)
				checkPerf("active")
			case 810:
				for range 3 {
					usb(false)
					usb(true)
				}
			case 840:
				usb(false)
				r.toggle(false)
				checkPerf("off")
			case 845:
				idleUSB, idlePerf = f.counts(), commands()
			}
			readBatch(sec < 840, sec < 742 || sec >= 781 && sec < 840)
			if sec%60 == 0 {
				budget(observe(fmt.Sprintf("cycle=%d second=%d", cycle, sec)), 10, 12)
			}
			if t.Failed() {
				return
			}
		}
		current, now := f.counts(), commands()
		// One initial application, two thermal resumes, a fresh AP, an
		// unpause, three quick toggles and a final enable. One extra restore
		// is the timed-out command. Nothing runs in the disabled tail.
		if current != idleUSB || now != idlePerf || current.attempts-before.attempts != 28 ||
			current.probes-before.probes != 4 || now.apply-prior.apply != 9 ||
			now.restore-prior.restore != 10 || now.timeout-prior.timeout != 1 {
			t.Fatalf("unexpected activity USB before=%+v idle=%+v end=%+v RPS before=%+v idle=%+v end=%+v", before, idleUSB, current, prior, idlePerf, now)
		}
		r.expect("data/usb_enabled", "0")
		r.expect("data/perf_enabled", "0")
		checkPerf("off")
		if !restored || !checkRadio() || reads != cycle*2700 || time.Since(begin) < period {
			t.Fatal("incomplete cycle")
		}
		budget(observe(fmt.Sprintf("cycle=%d disabled", cycle)), 1, 5)
	}
	finish()
	checkPerf("off")
	if s.usbAutoStatus().Enabled || !checkRadio() || time.Since(started) < duration {
		t.Fatal("incorrect shutdown state")
	}
	budget(observe("closed"), 1, 1)
	t.Logf("completed cycles=%d actual=%v reads=%d USB attempts=%d NR restorations=%d", cycles, time.Since(started), reads, f.counts().attempts, cycles)
}
