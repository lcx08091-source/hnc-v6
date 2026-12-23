// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"errors"
	"os"
	"testing"
)

// The original policy lab models only live policy changes.
func (*policyLab) mirrorsLegacyLTE() bool { return false }
func (*policyLab) check(ctx context.Context, _ trialSnapshot) (trialHealth, error) {
	return trialHealth{online: true, persistedOriginal: true}, ctx.Err()
}

// Simulate a separate data bearer and the policy that would survive a reboot.
// Neither is derived from the last successful GET.
type dropoutLab struct {
	*policyLab
	online    bool
	persisted trialSnapshot
}

func (s *dropoutLab) check(ctx context.Context, base trialSnapshot) (trialHealth, error) {
	return trialHealth{online: s.online, persistedOriginal: base.same(s.persisted)}, ctx.Err()
}

func (s *dropoutLab) compareAndSwap(ctx context.Context, before, after trialSnapshot) error {
	// Even an acknowledged live change cannot authorize replacing a third
	// durable image. Compare the independent state again at dispatch.
	if !s.persisted.same(before) && !s.persisted.same(after) {
		return errTrialChanged
	}
	return s.policyLab.compareAndSwap(ctx, before, after)
}

func TestTrialDropoutRecovery(t *testing.T) {
	for _, tc := range []struct {
		name             string
		lost, persistent bool
		want             trialRecovery
	}{
		{"outage recovers", true, false, trialRecovery{true, true}},
		{"outage remains", true, false, trialRecovery{true, false}},
		{"persistent trial recovers", false, true, trialRecovery{true, true}},
		{"only live policy recovers", false, true, trialRecovery{false, true}},
		{"both fail", true, true, trialRecovery{false, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, m, b := coexistLab(t, "sa")
			lab := &dropoutLab{m, true, b.Original.clone()}
			tx.sim = lab
			m.onSwap = func(n int, after trialSnapshot) error {
				m.frame = after
				if n == 1 {
					lab.online = !tc.lost
					if tc.persistent {
						lab.persisted = after.clone()
					}
				} else {
					lab.online = tc.want.network
					if tc.want.configuration {
						lab.persisted = after.clone()
					}
				}
				return nil
			}
			status, err := tx.rehearse(t.Context(), b)
			if status != tc.want || errors.Is(err, errTrialOffline) != tc.lost || errors.Is(err, errTrialPersistence) != tc.persistent || m.writes != 2 || !m.frame.same(b.Original) {
				t.Fatal(status, err, m.writes)
			}
			checkPending(t, tx.dir, !tc.want.configuration)
			if !tc.want.configuration {
				// A surviving mismatch cannot authorize a blind write or a success.
				if !errors.Is(tx.recover(t.Context()), errTrialPersistence) || m.writes != 2 {
					t.Fatal("overwrote a persistent change")
				}
				lab.persisted = b.Original.clone()
				lab.online = true
				if err := tx.recover(t.Context()); err != nil || m.writes != 2 {
					t.Fatal(err)
				}
				checkPending(t, tx.dir, false)
			}
		})
	}
}

func TestTrialDropoutPreflight(t *testing.T) {
	for _, offline := range []bool{false, true} {
		tx, m, b := trialLab(t)
		lab := &dropoutLab{m, !offline, b.Original.clone()}
		tx.sim = lab
		want := errTrialOffline
		if !offline {
			lab.persisted.Profiles[0].SA[0] ^= 1
			want = errTrialPersistence
		}
		if err := tx.exercise(t.Context(), b); !errors.Is(err, want) || m.writes != 0 {
			t.Fatal(err, m.writes)
		}
		checkPending(t, tx.dir, false)
	}
}

func TestTrialDropoutInterference(t *testing.T) {
	for _, loss := range []bool{false, true} {
		tx, m, b := coexistLab(t, "sa")
		lab := &dropoutLab{m, true, b.Original.clone()}
		tx.sim = lab
		path, err := bandRecordPath(tx.dir)
		if err != nil {
			t.Fatal(err)
		}
		m.onRead = func(n int) {
			if n != 2 {
				return
			}
			lab.online = false
			if loss {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			} else {
				// External update to a hidden field on the idle client.
				lab.persisted.Profiles[1-b.Client].Legacy[7] ^= 1
			}
		}
		want := errTrialChanged
		if loss {
			want = errBandJournal
		}
		out, err := tx.rehearse(t.Context(), b)
		if !errors.Is(err, errTrialOffline) || !errors.Is(err, want) || out.configuration || m.writes != 1 {
			t.Fatal(loss, out, err, m.writes)
		}
		restarted := &bandTrial{dir: m.dir, sim: lab}
		if err := restarted.recover(t.Context()); !errors.Is(err, want) || m.writes != 1 {
			t.Fatal("unverified restore", err, m.writes)
		}
		checkPending(t, tx.dir, !loss)
	}
}
