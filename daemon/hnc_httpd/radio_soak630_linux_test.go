//go:build linux && hnc_soak

package main

// go test -race -tags hnc_soak -timeout 4m -count=1 -v -run '^TestRadioClock630$' .
// Real handlers, files, goroutine and wall clock. All telephone and
// modem calls stay inside the fixture. No background WebUI polling.
import (
	"os"
	"slices"
	"testing"
	"time"
)

func TestRadioClock630(t *testing.T) {
	for _, loss := range []bool{false, true} {
		name, family := "expiry", "nr_channel"
		if loss {
			name, family = "disconnect", "nr_pci"
		}
		t.Run(name, func(t *testing.T) {
			r := receiptRig(t)
			s := r.server()
			c, h := s.radioTrial, s.handler()
			offer := probeRig(t, h, 2, "qmi")
			sample := lockPost(t, h, readServingBody(offer), 200)
			if sample.State != "measured" || len(r.writes) != 0 {
				t.Fatal("unnamed or mutating read", sample.State)
			}
			start := time.Now()
			trial := lockPost(t, h, guidedBody(offer, sample, family, true), 200)
			if trial.State != "trial" || !trial.ReceiptOnly || !trial.ServiceMatch || trial.CanExtend || !c.ownsRecord() {
				t.Fatal("trial not verified or extendable", trial.State)
			}
			earliest, latest := 60*time.Second, 75*time.Second
			if loss {
				r.phone.links[1] = "DOWN"
				earliest, latest = 15*time.Second, 40*time.Second
			}
			stop, done := make(chan struct{}), make(chan struct{})
			go func() { defer close(done); s.radioTrialLoop(stop) }()
			defer func() {
				close(stop)
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Fatal("timer still running")
				}
			}()
			// Only inspect state in the fixture. Include time spent in
			// the two independent verification reads in the upper bound.
			time.Sleep(time.Until(start.Add(earliest - 2*time.Second)))
			c.mu.Lock()
			active := c.trial != nil && len(r.writes) == 1 && c.ownsRecord()
			c.mu.Unlock()
			if !active {
				t.Fatal("trial stopped early")
			}
			for {
				c.mu.Lock()
				finished := c.trial == nil
				c.mu.Unlock()
				if finished {
					break
				}
				if time.Since(start) > latest {
					t.Fatal("no autonomous withdrawal")
				}
				time.Sleep(250 * time.Millisecond)
			}
			elapsed := time.Since(start)
			result := lockPost(t, h, `{"op":"state"}`, 200)
			if elapsed < earliest || elapsed > latest || result.State != "unconfirmed" ||
				len(result.Notice) != 32 || result.Token != "" ||
				!slices.Equal(r.writes, []string{"apply:" + family + ":1", "restore:" + family + ":1"}) ||
				r.servingReads != 3 || !r.now.Same(r.stock) || len(r.phone.writes) != 0 {
				t.Fatal("unexpected duration, extra commands or false unlock", elapsed, result.State)
			}
			if st, err := os.Stat(c.path()); err != nil || st.Mode().Perm() != 0600 || st.Size() > 80 {
				t.Fatal("local uncertainty notice missing or overbroad", err)
			}
			t.Logf("fixture, wall elapsed=%v writes=%d serving=%d policy GETs=%d status=%s", elapsed, len(r.writes), r.servingReads, r.probes, result.State)
		})
	}
}
