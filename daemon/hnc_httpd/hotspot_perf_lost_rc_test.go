package main

import (
	"os"
	"path/filepath"
	"testing"
)

func (r *perfRig) loseRecord(queue string) {
	r.t.Helper()
	if err := os.Remove(filepath.Join(r.dir, "run/tc_tuning/abc-123/if.wlan1.8/perf."+queue)); err != nil {
		r.t.Fatal(err)
	}
}

// Missing rollback records must not be confused with successful cleanup.
// Run the real helper only against the private kernel and installation.
func TestHotspotPerfLostQueueRecord(t *testing.T) {
	for _, mode := range []string{"while-active", "before-disable", "during-apply", "after-timeout", "new-interface", "user-change", "unchanged-original", "restart"} {
		t.Run(mode, func(t *testing.T) {
			r := newPerfRig(t)
			c := r.s.hotspotPerf
			if mode == "unchanged-original" {
				r.write(perfRX1, "00000070")
			}

			restores := 0
			c.run = func(args ...string) int {
				if args[0] == "perf-restore" {
					restores++
					if mode == "after-timeout" && restores == 1 {
						return 124
					}
				}
				rc := r.run(args...)
				if mode == "during-apply" && args[0] == "perf-apply" && rc == 0 {
					r.loseRecord("rx-1")
				}
				return rc
			}
			if mode == "during-apply" {
				r.write("data/perf_enabled", "1")
				r.tick()
			} else {
				r.toggle(true)
				if mode == "after-timeout" {
					if err := r.s.setHotspotPerf(false); err == nil {
						t.Fatal("timeout falsely confirmed")
					}
				}
				r.loseRecord("rx-1")
				switch mode {
				case "while-active":
					if got := r.s.hotspotPerfStatus(); got.Active {
						t.Errorf("still reported active with missing recovery evidence: %+v", got)
					}
					r.tick()
				case "before-disable":
					if err := r.s.setHotspotPerf(false); err == nil {
						t.Error("disabled while an unconfirmed target remained")
					}
				case "after-timeout":
					r.tick()
				case "new-interface":
					r.write(perfTestAP+"ifindex", "9")
					r.write(perfRX0, "a")
					r.toggle(false)
					r.status("off")
					r.expect(perfRX0, "a")
					r.expect(perfRX1, "70")
					return
				case "user-change":
					r.write(perfRX1, "4")
					r.tick()
					r.status("changed")
					r.expect(perfRX1, "4")
					r.expect(perfRX0, "00000000,000000ff")
					return
				case "unchanged-original":
					r.toggle(false)
					r.status("off")
					r.expect(perfRX1, "00000070")
					return
				case "restart":
					// A restarted controller may use extant records only. No
					// queue's old value can be inferred from another queue.
					r.write("data/perf_enabled", "0")
					r.restart()
					r.expect(perfRX0, "00000000,000000ff")
					r.expect(perfRX1, "70")
					r.s.hotspotPerf.run = func(...string) int { t.Fatal("tried to replay absent records after restart"); return 1 }
					r.tick()
					return
				}
			}
			r.status("restore_pending")
			r.expect(perfRX0, "00000000,000000ff")
			r.expect(perfRX1, "70")
			if c.hasRecords() {
				t.Fatal("helper did not clean the remaining genuine record")
			}
			attempts := restores
			for i := 0; i < 5; i++ {
				r.tick()
				r.status("restore_pending")
			}
			if restores != attempts {
				t.Fatalf("replayed with no records %d times", restores-attempts)
			}
			// No record and an explicit external change. Release the old
			// target without writing the in-memory original or reapplying.
			r.write(perfRX1, "4")
			r.tick()
			r.expect(perfRX1, "4")
			r.expect(perfRX0, "00000000,000000ff")
			if c.owned || restores != attempts {
				t.Fatalf("unnecessary recovery owned=%t calls=%d", c.owned, restores-attempts)
			}
			if mode == "during-apply" || mode == "while-active" {
				r.status("changed")
			} else {
				r.status("off")
			}
		})
	}
}

func TestHotspotPerfLostAllRecords(t *testing.T) {
	r := newPerfRig(t)
	r.toggle(true)
	r.loseRecord("rx-0")
	r.loseRecord("rx-1")
	r.s.hotspotPerf.run = func(...string) int {
		t.Fatal("started a command with no records at all")
		return 1
	}
	r.temp = 42
	r.tick()
	r.status("restore_pending")
	r.write(perfTestAP+"ifindex", "?")
	r.tick()
	r.status("restore_pending")
	r.write(perfTestAP+"ifindex", "9")
	r.tick()
	r.status("thermal")
	r.expect(perfRX0, "70")
	r.expect(perfRX1, "70")
}

func TestHotspotPerfLostLayeredRecord(t *testing.T) {
	r := newPerfRig(t)
	r.write(perfRX1, "70")
	if r.run("apply", "wlan1") != 0 {
		t.Fatal("TC setup")
	}
	r.expect(perfRX1, "0")
	r.toggle(true)
	r.loseRecord("rx-1")
	if err := r.s.setHotspotPerf(false); err == nil {
		t.Fatal("claimed to restore an unconfirmed TC layer")
	}
	r.status("restore_pending")
	r.expect(perfRX0, "0")
	r.expect(perfRX1, "70")
	// TC withdraws independently and the original system setting is now
	// in force. No need to write the old temporary zero value.
	if r.run("restore") != 0 {
		t.Fatal("TC cleanup")
	}
	r.tick()
	r.status("off")
	r.expect(perfRX0, "00000000,000000ff")
	r.expect(perfRX1, "70")
}
