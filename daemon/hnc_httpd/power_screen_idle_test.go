package main

import (
	"testing"
	"time"
)

func TestScreenProberHighScaleAOD(t *testing.T) {
	const panel = "/sys/class/backlight/panel0/brightness"
	f := &fakeScreen{files: map[string]string{panel: "3072"}, power: dumpsysPowerAwake, now: time.Unix(1700000000, 0)}
	p := f.prober()
	p.probe()
	f.files[panel], f.power = "256", dumpsysPowerDozing
	// 提前触发的探测不应抢跑命令，也不能让下一轮漏掉骤降。
	start := f.now
	f.now = start.Add(time.Second)
	p.probe()
	if f.calls != 1 {
		t.Fatalf("early recheck: %d calls", f.calls)
	}
	f.now = start.Add(activityProbeEvery)
	if on, ok, src := p.probe(); on || !ok || src != "power" || f.calls != 2 {
		t.Fatalf("high-scale AOD: %v %v %s calls=%d", on, ok, src, f.calls)
	}
}

func TestScreenProberConflictingBacklights(t *testing.T) {
	const panel = "/sys/class/backlight/panel0/brightness"
	const aux = "/sys/class/leds/lcd-backlight/brightness"
	f := &fakeScreen{files: map[string]string{panel: "512", aux: "512"}, power: dumpsysPowerAwake, now: time.Unix(1700000000, 0)}
	p := f.prober()
	p.probe()
	f.files[panel], f.power = "0", dumpsysPowerAsleep
	f.now = f.now.Add(activityProbeEvery)
	if on, ok, src := p.probe(); on || !ok || src != "power" {
		t.Fatalf("conflict: %v %v %s", on, ok, src)
	}
	f.power = ""
	f.now = f.now.Add(screenDumpsysEvery)
	if on, ok, src := p.probe(); on || ok || src != "none" {
		t.Fatalf("unresolved conflict: %v %v %s", on, ok, src)
	}
	calls := f.calls
	f.now = f.now.Add(activityProbeEvery)
	p.probe()
	if calls != f.calls {
		t.Fatalf("unresolved conflict retried too early: %d → %d", calls, f.calls)
	}
}

func TestScreenProberExpiredAwake(t *testing.T) {
	const panel = "/sys/class/backlight/panel0/brightness"
	for _, mode := range []string{"backlight", "power", "display"} {
		t.Run(mode, func(t *testing.T) {
			f := &fakeScreen{power: dumpsysPowerAwake, now: time.Unix(1700000000, 0)}
			if mode == "backlight" {
				f.files = map[string]string{panel: "700"}
			}
			if mode == "display" {
				f.power, f.display = "", dumpsysDisplayOn
			}
			p := f.prober()
			if on, ok, src := p.probe(); !on || !ok || src != mode {
				t.Fatalf("initial: %v %v %s", on, ok, src)
			}
			f.files, f.power, f.display = nil, "", ""
			f.now = f.now.Add(screenDumpsysEvery)
			if on, ok, src := p.probe(); on || ok || src != "none" {
				t.Fatalf("expired: %v %v %s", on, ok, src)
			}
			f.now = f.now.Add(screenDumpsysEvery)
			f.power = dumpsysPowerDozing
			if on, ok, src := p.probe(); on || !ok || src != "power" {
				t.Fatalf("recovery: %v %v %s", on, ok, src)
			}
		})
	}
}
