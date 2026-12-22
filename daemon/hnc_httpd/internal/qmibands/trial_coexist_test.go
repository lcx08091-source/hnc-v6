// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"errors"
	"testing"
)

// The GT7 summary confirmed presence, not actual mask values. Give each
// synthetic legacy field a distinct bit outside the DMS list: rebuilding it
// from the extended field or the other client would lose that bit.
func coexistLab(t *testing.T, family string) (*bandTrial, *policyLab, bandIntent) {
	t.Helper()
	tx, m, b := trialLab(t)
	hw, pair := bandTrialTLVs()
	for i := range pair {
		pair[i][0x15] = wire("9d000e0ae2010000")
		pair[i][0x15][7] = byte(1 << i)
	}
	base, err := captureBands(hw, pair, b.Original.Binding)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range base.Profiles {
		if !p.HasLegacy || p.Legacy != [8]byte{0x9d, 0, 0x0e, 0x0a, 0xe2, 1, 0, byte(1 << i)} {
			t.Fatal("legacy field lost during capture", i)
		}
	}
	b.Original, b.Family = base, family
	m.frame = base.clone()
	return tx, m, b
}

func TestTrialCoexistUnknownLock(t *testing.T) {
	// Neither an empty LTE list nor an NR ACK proves absence of a lock.
	// Exercise an otherwise eligible NR change so LTE rejection cannot mask
	// a missing lock check.
	tx, m, b := coexistLab(t, "sa")
	m.noExternalLock = false
	if err := tx.exercise(t.Context(), b); !errors.Is(err, errTrialUnsafe) || m.writes != 0 {
		t.Fatal("missing independent lock proof did not prevent dispatch", err, m.writes)
	}
	checkPending(t, m.dir, false)
}

func TestTrialCoexistRestore(t *testing.T) {
	for _, family := range []string{"sa", "nsa"} {
		t.Run(family, func(t *testing.T) {
			tx, m, b := coexistLab(t, family)
			m.onSwap = func(_ int, next trialSnapshot) error {
				for i, p := range next.Profiles {
					orig := b.Original.Profiles[i]
					if !p.HasLegacy || p.Legacy != orig.Legacy || p.LTE != orig.LTE {
						t.Fatal("NR operation rewrote an LTE field", i)
					}
				}
				m.frame = next
				return nil
			}
			if err := tx.exercise(t.Context(), b); err != nil || m.writes != 2 || !m.frame.same(b.Original) {
				t.Fatal("incomplete NR round trip with dual LTE fields", err, m.writes)
			}
			checkPending(t, m.dir, false)
		})
	}
}

func TestTrialCoexistDrift(t *testing.T) {
	for _, family := range []string{"sa", "nsa"} {
		for client := range 2 {
			tx, m, b := coexistLab(t, family)
			m.onRead = func(n int) {
				if n == 2 { // After simulated dispatch, before recovery.
					m.frame.Profiles[client].Legacy[7] ^= 0x80
				}
			}
			if err := tx.exercise(t.Context(), b); !errors.Is(err, errTrialChanged) || m.writes != 1 {
				t.Fatal("unreported legacy drift overwritten", family, client, err, m.writes)
			}
			checkPending(t, m.dir, true)
			restarted := &bandTrial{dir: m.dir, sim: m}
			if err := restarted.recover(t.Context()); !errors.Is(err, errTrialChanged) || m.writes != 1 {
				t.Fatal("restart overwrote external change", family, client, err, m.writes)
			}
			checkPending(t, m.dir, true)
			// Restore is eligible only once the conflicting bit reverts externally.
			m.frame.Profiles[client].Legacy[7] ^= 0x80
			if err := restarted.recover(t.Context()); err != nil || m.writes != 2 || !m.frame.same(b.Original) {
				t.Fatal("original fields not preserved across restart", family, client, err)
			}
			checkPending(t, m.dir, false)
		}
	}
}
