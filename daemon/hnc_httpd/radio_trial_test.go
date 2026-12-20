package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// AOSP 协议边界模拟。仅替换 Android 命令和验收表，保留真实解析、文件、
// 状态机和恢复循环。不会在 Linux 主机执行任何电话命令。
type trialDevice struct {
	t                                       *testing.T
	dir                                     string
	sub, mask                               int
	disconnected, busy, locked, denyRestore bool
	mutate                                  func(key, out string) string
	onFirstWrite                            func()
	writes                                  []string
	settings                                int
}

func newTrialDevice(t *testing.T) *trialDevice {
	t.Helper()
	d := &trialDevice{t: t, dir: t.TempDir(), sub: 42, mask: 524288 + 4096 + 1}
	for _, dir := range []string{"run", "data"} {
		if err := os.Mkdir(filepath.Join(d.dir, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	d.upstream("rmnet_data0")
	return d
}

func (d *trialDevice) upstream(up string) {
	data := fmt.Sprintf(`{"iface":"wlan2","ts":%d,"upstream_class":"cell","upstream_source":"tethering","upstream":%q,"tether_upstream":%q}`, time.Now().Unix(), up, up)
	if err := os.WriteFile(filepath.Join(d.dir, "run", "iface_detect.json"), []byte(data), 0600); err != nil {
		d.t.Fatal(err)
	}
}

func (d *trialDevice) server() *server {
	c := newRadioTrialController(d.dir)
	c.run = d.command
	c.settings = true
	c.profiles = map[radioFirmware]radioPolicyCheck{
		{"test-model", "test-build", "test-baseband"}: func(_ context.Context, _ radioTrialCommand, slot int) bool { return !d.locked && slot == 2 },
	}
	return &server{radioTrial: c, hncDir: d.dir}
}

func (d *trialDevice) command(ctx context.Context, name string, args ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	k := name + " " + strings.Join(args, " ")
	var out string
	switch k {
	case "dumpsys telephony.registry":
		call, data := 0, 2
		if d.busy {
			call = 1
		}
		if d.disconnected {
			data = 0
		}
		out = fmt.Sprintf("Phone Id=0\n  mCallState=%d\n  mDataConnectionState=0\nPhone Id=1\n  mCallState=0\n  mDataConnectionState=%d\n  mPreciseDataConnectionStates={InterfaceName: rmnet_data0}\nmActiveDataSubId=%d\nlocal logs:\nmActiveDataSubId=1", call, data, d.sub)
	case "dumpsys tethering":
		out = "Tether state:\n  Upstream wanted: true\n  Current upstream interface(s): [rmnet_data0]"
	case "dumpsys isub":
		out = fmt.Sprintf(`Active modem count=2
Logical SIM slot 0: subId=8
Logical SIM slot 1: subId=%[1]d
defaultDataSubId=%[1]d
activeDataSubId=%[1]d
areAllSubscriptionsLoaded=true
Active subscriptions:
[SubscriptionInfoInternal: id=8 simSlotIndex=0 allowedNetworkTypesForReasons=user=4096]
[SubscriptionInfoInternal: id=%[1]d iccId=DO_NOT_SAVE simSlotIndex=1 allowedNetworkTypesForReasons=carrier=999,user=%[2]d,power=111 other=1]
All subscriptions:
Logical SIM slot 0: subId=%[1]d`, d.sub, d.mask)
	case "getprop ro.product.model":
		out = "test-model"
	case "getprop ro.build.fingerprint":
		out = "test-build"
	case "getprop gsm.version.baseband":
		out = "test-baseband"
	case "cmd phone help":
		out = `  get-allowed-network-types-for-users [-s SLOT_ID]
  set-allowed-network-types-for-users [-s SLOT_ID] [NETWORK_TYPES_BITMASK]
  is bitmask in binary format.`
	case "cmd phone get-allowed-network-types-for-users -s 0":
		out = "LTE|LTE_CA"
	case "cmd phone get-allowed-network-types-for-users -s 1":
		out = "LTE|LTE_CA"
		if d.mask&1 != 0 {
			out = "GPRS|" + out
		}
		if d.mask&524288 != 0 {
			out += "|NR"
		}
	case "am start -W -a android.settings.NETWORK_OPERATOR_SETTINGS -p com.android.settings",
		"am start -W -a android.settings.WIRELESS_SETTINGS -p com.android.settings":
		d.settings++
		out = "Status: ok"
	default:
		bits, ok := strings.CutPrefix(k, "cmd phone set-allowed-network-types-for-users -s 1 ")
		n, err := strconv.ParseInt(bits, 2, 64)
		if !ok || err != nil {
			panic("unexpected radio command " + k)
		}
		p := filepath.Join(d.dir, "data", "radio_trial.pending")
		info, err := os.Lstat(p)
		data, readErr := os.ReadFile(p)
		if err != nil || info.Mode().Perm() != 0600 || readErr != nil || strings.Contains(string(data), "DO_NOT_SAVE") || !strings.Contains(string(data), `"slot":2`) {
			panic("write without a private recovery record")
		}
		d.writes = append(d.writes, bits)
		if d.denyRestore && len(d.writes) > 1 {
			return "", context.DeadlineExceeded
		}
		d.mask = int(n)
		if len(d.writes) == 1 && d.onFirstWrite != nil {
			d.onFirstWrite()
		}
		out = "set-allowed-network-types-for-users completed"
	}
	if d.mutate != nil {
		out = d.mutate(k, out)
	}
	return out, nil
}

func trialOp(t *testing.T, s *server, op, token, state string) radioPreferenceStatus {
	t.Helper()
	v, err := s.radioPreference(t.Context(), op, token)
	if err != nil || v.State != state {
		t.Fatalf("%s expected %s, got %+v %v", op, state, v, err)
	}
	return v
}

func startTrial(t *testing.T, s *server) radioPreferenceStatus {
	t.Helper()
	r := trialOp(t, s, "state", "", "ready")
	if r.Slot != 2 || !r.Known || !r.NRAllowed || !r.CanTrial || r.Token == "" {
		t.Fatalf("bad offer %+v", r)
	}
	v := trialOp(t, s, "disable_nr", r.Token, "trial")
	if !v.CanKeep || !v.CanRestore || v.Token == r.Token || v.NRAllowed || v.Seconds < 1 || v.Seconds > 60 {
		t.Fatalf("bad trial %+v", v)
	}
	return v
}

func TestRadioTrialReadOnly(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"unqualified", "test-build", "future-build"},
		{"missing-binary-help", "is bitmask in binary format.", ""},
		{"ignored-option", "[-s SLOT_ID]", ""},
		{"raw-mismatch", "user=528385", "user=528384"},
		{"legacy-CA-bit", "user=528385", "user=790529"},
		{"unknown-RAT", "LTE_CA", "OTHER"},
		{"extra-call", "mCallState=0", "mCallState=2"},
		{"missing-call", "mCallState=0", ""},
		{"mapping-mismatch", "activeDataSubId=42", "activeDataSubId=8"},
		{"temporary-sub", "defaultDataSubId=42", "defaultDataSubId=8"},
		{"slot-repeat", "slot 0: subId=8", "slot 0: subId=42"},
		{"not-loaded", "Loaded=true", "Loaded=false"},
		{"incomplete", "local logs:", "DUMP TIMEOUT"},
		{"tether-off", "Upstream wanted: true", "Upstream wanted: false"},
		{"contradict-live-upstream", "[rmnet_data0]", "[wlan1]"},
		{"wrong-phone-link", "InterfaceName: rmnet_data0", "InterfaceName: rmnet_data1"},
		{"wifi", "", ""}, {"locked", "", ""}, {"no-data", "", ""}, {"no-profile", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newTrialDevice(t)
			s := d.server()
			switch tc.name {
			case "wifi":
				d.upstream("wlan0")
			case "locked":
				d.locked = true
			case "no-data":
				d.disconnected = true
			case "no-profile":
				s.radioTrial.profiles = nil
			default:
				d.mutate = func(_, o string) string { return strings.Replace(o, tc.from, tc.to, 1) }
			}
			v, err := s.radioPreference(t.Context(), "state", "")
			if err != nil || v.CanTrial || v.Token != "" || !v.CanSettings || v.State != "readonly" && v.State != "unavailable" {
				t.Fatalf("%+v %v", v, err)
			}
			if _, err := s.radioPreference(t.Context(), "disable_nr", "invalid"); err == nil || len(d.writes) != 0 || d.settings != 0 {
				t.Fatal("unexpected side effect")
			}
			if tc.name == "no-profile" {
				if !v.Known || !v.NRAllowed || v.Slot != 2 {
					t.Fatal("lost read-only preference")
				}
				d.mutate = func(k, o string) string {
					if strings.Contains(k, "NETWORK_OPERATOR_SETTINGS") {
						return "Error: unable to resolve Intent"
					}
					return o
				}
				trialOp(t, s, "settings", "", "settings")
				if d.settings != 2 {
					t.Fatal("missing settings fallback")
				}
			}
		})
	}
}

func TestRadioTrialRestoreKeepAndReplay(t *testing.T) {
	d := newTrialDevice(t)
	s := d.server()
	v := startTrial(t, s)
	current := trialOp(t, s, "state", "", "trial")
	if !current.Known || current.NRAllowed || !current.CanKeep || current.Token != v.Token || current.CanSettings {
		t.Fatalf("stale pending status %+v", current)
	}
	trialOp(t, s, "restore", v.Token, "restored")
	if !slices.Equal(d.writes, []string{"1000000000001", "10000001000000000001"}) {
		t.Fatalf("changed unrelated RAT or used wrong encoding %v", d.writes)
	}
	if _, err := s.radioPreference(t.Context(), "keep", v.Token); err == nil {
		t.Fatal("accepted stale token")
	}
	v = startTrial(t, s)
	trialOp(t, s, "keep", v.Token, "kept")
	if d.server().radioTrial.trial != nil || d.mask != 4097 {
		t.Fatal("kept target not durable")
	}
	r := trialOp(t, s, "state", "", "ready")
	v = trialOp(t, s, "allow_nr", r.Token, "trial")
	if !v.NRAllowed || d.mask != 528385 {
		t.Fatal("allow NR failed")
	}
	trialOp(t, s, "restore", v.Token, "restored")
	if d.mask != 4097 {
		t.Fatal("did not restore previous preference")
	}
}

func TestRadioTrialStale(t *testing.T) {
	d := newTrialDevice(t)
	s := d.server()
	for _, change := range []func(){func() { d.sub++ }, func() { d.mask = 528384 }, func() { s.radioTrial.offeredAt = time.Now().Add(-time.Minute) }, func() { d.busy = true }} {
		r := trialOp(t, s, "state", "", "ready")
		change()
		if _, err := s.radioPreference(t.Context(), "disable_nr", r.Token); err == nil || len(d.writes) > 0 {
			t.Fatal("accepted stale challenge")
		}
	}
}

func TestRadioTrialRejectPartialWrite(t *testing.T) {
	for _, mode := range []string{"failed-exit-zero", "no-change", "canceled", "disconnect", "restore-timeout"} {
		t.Run(mode, func(t *testing.T) {
			d := newTrialDevice(t)
			s := d.server()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d.onFirstWrite = func() {
				switch mode {
				case "failed-exit-zero":
					d.mutate = func(_, o string) string { return strings.Replace(o, "completed", "failed", 1) }
				case "no-change":
					d.mask = 528385
				case "canceled":
					cancel()
				case "disconnect":
					d.disconnected = true
				case "restore-timeout":
					d.disconnected = true
					d.denyRestore = true
				}
			}
			r := trialOp(t, s, "state", "", "ready")
			v, err := s.radioPreference(ctx, "disable_nr", r.Token)
			if err == nil || v.CanKeep {
				t.Fatalf("false success %+v", v)
			}
			if mode == "no-change" {
				if v.State != "recovering" || s.radioTrial.trial == nil || len(d.writes) != 1 {
					t.Fatal("cleared record before the pending setter could take effect")
				}
				return
			}
			if mode == "restore-timeout" {
				if v.State != "recovering" || s.radioTrial.trial == nil || v.Token != "" || v.CanRestore {
					t.Fatalf("lost recovery %+v", v)
				}
				d.mask = 528385 // 原恢复命令迟到
				v = trialOp(t, s, "state", "", "restored")
			}
			if d.mask != 528385 || s.radioTrial.trial != nil || v.State != "restored" {
				t.Fatalf("rollback %+v", v)
			}
		})
	}
}

func TestRadioTrialWatchdog(t *testing.T) {
	for _, mode := range []string{"expiry", "shutdown", "restart", "manual-edit", "call", "changed-sub", "connection-lost"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := newTrialDevice(t)
				s := d.server()
				startTrial(t, s)
				if mode == "restart" {
					s = d.server()
				}
				// 虚拟时间前进并不建立主协程写入与下一轮读取之间的 happens-before。
				// 在与命令读取同一把锁下变更模拟设备。
				update := func(change func()) {
					s.radioTrial.mu.Lock()
					defer s.radioTrial.mu.Unlock()
					change()
				}
				stop := make(chan struct{})
				go s.radioTrialLoop(stop)
				synctest.Wait()
				switch mode {
				case "shutdown":
					close(stop)
					synctest.Wait()
					if !s.radioTrial.stopping {
						t.Fatal("did not stop")
					}
				case "restart":
					if s.radioTrial.trial != nil {
						t.Fatal("restart continued trial")
					}
				case "manual-edit":
					update(func() { d.mask = 4096 })
					time.Sleep(6 * time.Second)
					synctest.Wait()
					trialOp(t, s, "state", "", "conflict")
					if len(d.writes) != 1 || d.mask != 4096 || s.radioTrial.trial != nil {
						t.Fatal("overwrote user preference")
					}
					close(stop)
					return
				case "expiry":
					time.Sleep(59 * time.Second)
					synctest.Wait()
					if d.mask != 4097 || trialOp(t, s, "state", "", "trial").Seconds != 1 {
						t.Fatal("premature expiry")
					}
					time.Sleep(time.Second)
				case "connection-lost":
					update(func() { d.disconnected = true })
					time.Sleep(6 * time.Second)
				case "call", "changed-sub":
					update(func() {
						if mode == "call" {
							d.busy = true
						} else {
							d.sub++
						}
					})
					time.Sleep(6 * time.Second)
					synctest.Wait()
					v := trialOp(t, s, "state", "", "recovering")
					if !v.CanRestore || v.CanKeep || !v.CanSettings || len(d.writes) != 1 || v.Known {
						t.Fatalf("unsafe recovery %+v", v)
					}
					trialOp(t, s, "settings", "", "settings")
					if s.radioTrial.trial == nil || len(d.writes) != 1 {
						t.Fatal("settings cleared pending recovery")
					}
					update(func() { d.sub, d.busy = 42, false })
					time.Sleep(6 * time.Second)
				}
				synctest.Wait()
				if mode != "shutdown" {
					trialOp(t, s, "state", "", "restored")
					close(stop)
				}
				if d.mask != 528385 || len(d.writes) != 2 || s.radioTrial.trial != nil {
					t.Fatalf("not rolled back: %v", d.writes)
				}
			})
		})
	}
}

func TestRadioTrialBadRecord(t *testing.T) {
	for _, mode := range []string{"corrupt", "permission", "symlink", "replaced"} {
		t.Run(mode, func(t *testing.T) {
			d := newTrialDevice(t)
			s := d.server()
			p := s.radioTrial.path()
			v := startTrial(t, s)
			var err error
			switch mode {
			case "permission":
				err = os.Chmod(p, 0644)
			case "corrupt":
				err = os.WriteFile(p, []byte("{}"), 0600)
			case "symlink", "replaced":
				if err = os.Rename(p, p+".old"); err != nil {
					t.Fatal(err)
				}
				err = os.Symlink(p+".old", p)
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode == "replaced" {
				trialOp(t, s, "restore", v.Token, "conflict")
			} else {
				s = d.server()
			}
			view, err := s.radioPreference(t.Context(), "state", "")
			if err != nil || !view.CanSettings || view.State != "conflict" || view.CanTrial || view.CanRestore || len(d.writes) != 1 {
				t.Fatalf("unexpected write or success %+v", view)
			}
			if _, err := os.Lstat(p); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// 落盘并不等于拿到 Android 的设置锁。模拟 fsync 期间用户切卡。
// 后续检查失败时不能把新卡的偏好误当作本次试用或回退目标。
func TestRadioTrialChangeWhileSaving(t *testing.T) {
	d := newTrialDevice(t)
	s := d.server()
	r := trialOp(t, s, "state", "", "ready")
	d.mutate = func(key, result string) string {
		if _, err := os.Stat(s.radioTrial.path()); err == nil && key == "dumpsys telephony.registry" {
			d.sub = 43
			return strings.Replace(result, "mActiveDataSubId=42", "mActiveDataSubId=43", 1)
		}
		return result
	}
	v, err := s.radioPreference(t.Context(), "disable_nr", r.Token)
	if err == nil || v.State != "conflict" || d.sub != 43 || len(d.writes) != 0 || d.server().radioTrial.trial != nil {
		t.Fatalf("switched subscription trial %+v, writes %v", v, d.writes)
	}
}

func TestRadioTrialConcurrentConsent(t *testing.T) {
	d := newTrialDevice(t)
	s := d.server()
	r := trialOp(t, s, "state", "", "ready")
	started, release := make(chan struct{}), make(chan struct{})
	d.onFirstWrite = func() {
		close(started)
		<-release
	}
	done := make(chan error, 1)
	ctx := t.Context()
	go func() {
		_, err := s.radioPreference(ctx, "disable_nr", r.Token)
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("trial exited before writing: %v", err)
	}
	_, second := s.radioPreference(ctx, "disable_nr", r.Token)
	close(release)
	if err := <-done; err != nil || second == nil || len(d.writes) != 1 {
		t.Fatalf("double submit: %v, %v, writes %v", err, second, d.writes)
	}
	v := trialOp(t, s, "state", "", "trial")
	trialOp(t, s, "restore", v.Token, "restored")
}

// The radio assessment already accepts ROMs that pad separators with spaces.
func TestRadioPreferenceWithSpacedRegistry(t *testing.T) {
	for _, tc := range []struct {
		name, tail string
		known      bool
	}{
		{"matching subscription", "", true},
		{"duplicate active", "\nmActiveDataSubId=8", false},
		{"truncated active", "\nmActiveDataSubId=", false},
		{"registration history", "\nregistrations: count=1\nmActiveDataSubId=8", true},
		{"duplicate slot", "\nPhone Id=0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newTrialDevice(t)
			s := d.server()
			s.radioTrial.profiles = nil
			d.mutate = func(k, out string) string {
				if k != "dumpsys telephony.registry" {
					return out
				}
				current, _, _ := strings.Cut(out, "\nlocal logs:")
				return strings.ReplaceAll(current, "=", " = ") + tc.tail + "\nlocal logs:\nmActiveDataSubId=8"
			}
			v, err := s.radioPreference(t.Context(), "state", "")
			if err != nil || v.Known != tc.known || (tc.known && (!v.NRAllowed || v.Slot != 2)) || v.CanTrial || !v.CanSettings || len(d.writes) != 0 {
				t.Fatalf("unexpected preference %+v %v", v, err)
			}
		})
	}
}
