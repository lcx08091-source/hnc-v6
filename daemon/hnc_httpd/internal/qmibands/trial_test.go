// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Only this test double satisfies bandSimulator. Simulate loss of a reply,
// delayed application, or interference independently from the observed data.
type policyLab struct {
	trialReading
	dir           string
	reads, writes int
	onRead        func(int)
	onSwap        func(int, trialSnapshot) error
}

func (m *policyLab) observe(ctx context.Context) (trialReading, error) {
	m.reads++
	if m.onRead != nil {
		m.onRead(m.reads)
	}
	return m.trialReading, ctx.Err()
}
func (m *policyLab) compareAndSwap(ctx context.Context, before, after trialSnapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !m.settled || !m.noExternalLock || !m.restorable || !m.frame.same(before) {
		return errTrialChanged
	}
	// A dispatch must never precede a durable, private, readable record.
	r, err := loadBandRecord(m.dir)
	if err != nil || (!r.intent.Original.same(before) && !r.intent.Original.same(after)) {
		return errBandJournal
	}
	m.writes++
	if m.onSwap != nil {
		return m.onSwap(m.writes, after)
	}
	m.frame = after
	return nil
}

func trialLab(t *testing.T) (*bandTrial, *policyLab, bandIntent) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s := trialFixture(t)
	sim := &policyLab{trialReading: trialReading{s, true, true, true}, dir: dir}
	return &bandTrial{dir: dir, sim: sim}, sim, bandIntent{s, 1, "sa", []int{78}}
}

func checkPending(t *testing.T, dir string, want bool) {
	t.Helper()
	path, err := bandRecordPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = os.Lstat(path)
	if want && err != nil || !want && !os.IsNotExist(err) {
		t.Fatal("pending", want, err)
	}
}

func TestTrialImmediateRecovery(t *testing.T) {
	for _, outcome := range []string{"success", "refused", "ack_only", "cancelled", "timeout_applied"} {
		t.Run(outcome, func(t *testing.T) {
			tx, m, b := trialLab(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			m.onSwap = func(n int, next trialSnapshot) error {
				if n == 1 {
					switch outcome {
					case "refused":
						return errRejected
					case "ack_only":
						return nil
					case "cancelled":
						cancel()
					case "timeout_applied":
						m.frame = next
						return context.DeadlineExceeded
					}
				}
				m.frame = next
				return nil
			}
			err := tx.exercise(ctx, b)
			if (err == nil) != (outcome == "success") || !m.frame.same(b.Original) {
				t.Fatal("unexpected result", err)
			}
			want := 2
			if outcome == "ack_only" || outcome == "refused" {
				want = 1
			}
			if m.writes != want {
				t.Fatal("incorrect dispatch count", m.writes)
			}
			checkPending(t, m.dir, false)
		})
	}
}

func TestTrialRecoveryAfterLateWrite(t *testing.T) {
	tx, m, b := trialLab(t)
	var late trialSnapshot
	m.onSwap = func(_ int, next trialSnapshot) error {
		late = next
		m.settled = false
		return context.DeadlineExceeded
	}
	err := tx.exercise(t.Context(), b)
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, errTrialPending) {
		t.Fatal(err)
	}
	checkPending(t, m.dir, true)
	// A newly started owner still sees the original state, but the request
	// has not finished. Neither clear the old record nor start a new trial.
	restarted := &bandTrial{dir: m.dir, sim: m}
	if !errors.Is(restarted.recover(t.Context()), errTrialPending) {
		t.Fatal("premature recovery")
	}
	m.settled = true
	if !errors.Is(restarted.exercise(t.Context(), b), errBandJournal) || m.writes != 1 {
		t.Fatal("overwrote pending trial")
	}
	m.frame = late
	m.onSwap = func(int, trialSnapshot) error { return nil }
	if !errors.Is(restarted.recover(t.Context()), errTrialChanged) || m.writes != 2 {
		t.Fatal("restore acknowledgment accepted")
	}
	checkPending(t, m.dir, true)
	m.onSwap = nil
	if err := restarted.recover(t.Context()); err != nil || !m.frame.same(b.Original) || m.writes != 3 {
		t.Fatal("restart recovery", err)
	}
	checkPending(t, m.dir, false)
}

func TestTrialInterference(t *testing.T) {
	for name, change := range map[string]func(*policyLab){
		"peer":              func(m *policyLab) { m.frame.Profiles[0].LTE[31] ^= 2 },
		"hidden":            func(m *policyLab) { m.frame.Profiles[1].SA[63] ^= 1 },
		"other_mode":        func(m *policyLab) { m.frame.Profiles[1].NSA[5] ^= 1 },
		"binding":           func(m *policyLab) { m.frame.Binding[1]++ },
		"in_place_hardware": func(m *policyLab) { m.frame.NR[0] = 2 },
		"hardware":          func(m *policyLab) { m.frame.NR = []int{78} },
		"external_lock":     func(m *policyLab) { m.noExternalLock = false },
		"unknown_duration":  func(m *policyLab) { m.restorable = false },
	} {
		t.Run(name, func(t *testing.T) {
			for _, at := range []int{1, 2, 3, 4, 5} {
				tx, m, b := trialLab(t)
				m.onRead = func(n int) {
					if n == at {
						change(m)
					}
				}
				err := tx.exercise(t.Context(), b)
				want := 1
				if at == 1 {
					want = 0
				}
				if at >= 4 {
					want = 2
				}
				if err == nil || m.writes != want {
					t.Fatal("missed interference at read", at, "writes", m.writes, err)
				}
				checkPending(t, m.dir, at != 1)
			}
		})
	}
}

func TestTrialDamagedOrForeignJournal(t *testing.T) {
	for _, kind := range []string{"symlink", "mode", "bit_flip", "replace", "truncate"} {
		t.Run(kind, func(t *testing.T) {
			tx, m, b := trialLab(t)
			m.onRead = func(n int) {
				if n != 2 {
					return
				}
				p := filepath.Join(m.dir, "band_trial.pending")
				data, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "symlink":
					dst := filepath.Join(m.dir, "other")
					if err = os.Rename(p, dst); err == nil {
						err = os.Symlink(dst, p)
					}
				case "mode":
					err = os.Chmod(p, 0644)
				case "bit_flip":
					data[len(data)/2] ^= 1
					err = os.WriteFile(p, data, 0600)
				case "replace":
					dst := filepath.Join(m.dir, "replacement")
					if err = os.WriteFile(dst, data, 0600); err == nil {
						err = os.Rename(dst, p)
					}
				case "truncate":
					err = os.Truncate(p, 5)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			err := tx.exercise(t.Context(), b)
			if !errors.Is(err, errBandJournal) || m.writes != 1 {
				t.Fatal("touched a damaged or replaced record", err)
			}
			if kind != "replace" && !errors.Is(tx.recover(t.Context()), errBandJournal) {
				t.Fatal("trusted a damaged journal")
			}
			checkPending(t, m.dir, true)
		})
	}
}

func TestTrialRecoverySerialized(t *testing.T) {
	tx, m, b := trialLab(t)
	next, err := b.target()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = saveBandRecord(m.dir, b); err != nil {
		t.Fatal(err)
	}
	m.frame = next
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			err := tx.recover(t.Context())
			if err != nil && !errors.Is(err, errBandJournal) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if m.writes != 1 || !m.frame.same(b.Original) {
		t.Fatal("duplicate recovery", m.writes)
	}
	checkPending(t, m.dir, false)
}

// A second overlapping exercise must not sit in a queue and replay after
// the first one restores the original masks.
func TestTrialNoQueuedReplay(t *testing.T) {
	tx, m, b := trialLab(t)
	tx.mu.Lock()
	done := make(chan error, 1)
	go func() { done <- tx.exercise(t.Context(), b) }()
	select {
	case err := <-done:
		tx.mu.Unlock()
		if !errors.Is(err, errBusy) || m.writes != 0 {
			t.Fatal("overlapping exercise", err, m.writes)
		}
	case <-time.After(time.Second):
		tx.mu.Unlock()
		err := <-done
		t.Fatal("queued a second trial", err, m.writes)
	}
}
