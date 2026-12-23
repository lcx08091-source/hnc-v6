// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
)

// A hypothetical modem with explicit extended-to-legacy GET mirroring.
// GT7 reported agreement on 15 bands, not this behavior. The simulated
// wire still receives only one extended field and the temporary flag.
type mirrorLab struct {
	*trialWireLab
	trial trialSnapshot
}

func (*mirrorLab) mirrorsLegacyLTE() bool { return true }

func (w *mirrorLab) compareAndSwap(ctx context.Context, before, after trialSnapshot) error {
	if err := w.trialWireLab.compareAndSwap(ctx, before, after); err != nil {
		return err
	}
	// Synthetic fixture's fixed common bands. This implementation deliberately
	// does not use the planner's changes, compareLTE or its band enumeration.
	const common uint64 = 0x000001e20a0e009d
	f := w.policies[w.client]
	old, low := binary.LittleEndian.Uint64(f[0x15]), binary.LittleEndian.Uint64(f[0x23])
	binary.LittleEndian.PutUint64(f[0x15], old&^common|low&common)
	if len(w.packets) == 1 {
		got, err := w.observe(ctx)
		if err != nil {
			return err
		}
		w.trial = got.frame
	}
	return nil
}

func mirrorFixture(t *testing.T, client int) (*bandTrial, *mirrorLab, bandIntent) {
	t.Helper()
	tx, _, b := trialLab(t)
	hw, pair := bandTrialTLVs()
	for i, p := range pair {
		// Disjoint high bits and an unsupported B2 cannot be regenerated from
		// the extended GET. Exercise both primary and secondary ownership.
		p[0x15] = wire("9f000e0ae2010000")
		p[0x15][7] = byte(0x80 >> i)
	}
	w := &mirrorLab{trialWireLab: &trialWireLab{hardware: hw, policies: pair, client: client, family: "lte"}}
	tx.sim = w
	base, err := w.observe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b.Original, b.Client, b.Family, b.Keep = base.frame, client, "lte", []int{66}
	return tx, w, b
}

func TestTrialMirrorExtendedOnly(t *testing.T) {
	for i := range 2 {
		for _, band := range []int{1, 66} {
			tx, w, b := mirrorFixture(t, i)
			b.Keep = []int{band}
			want := b.Original.clone()
			p := &want.Profiles[i]
			p.Legacy = [8]byte{0: 2, 7: byte(0x80 >> i)}
			p.LTE = [32]byte{31: byte(1 + i)}
			if band == 1 {
				p.Legacy[0] |= 1
				p.LTE[0] = 1
			} else {
				p.LTE[8] = 2
			}
			status, err := tx.rehearse(t.Context(), b)
			if err != nil || !status.configuration || !status.network || !w.trial.same(want) || len(w.packets) != 2 {
				t.Fatal(i, band, status, err)
			}
			for _, pkt := range w.packets {
				if pkt[11] != 0x24 || pkt[10] != 0 || len(pkt) != 46 {
					t.Fatal("unexpected legacy or persistent dispatch")
				}
			}
			restored, err := w.observe(t.Context())
			if err != nil || !restored.frame.same(b.Original) {
				t.Fatal("original policy not restored", err)
			}
			checkPending(t, tx.dir, false)
		}
	}
}

func TestTrialMirrorRequiresDistinctEvidence(t *testing.T) {
	for _, conflict := range []int{-1, 0, 1} {
		tx, w, b := mirrorFixture(t, 0)
		if conflict < 0 {
			// Identical GETs without explicit simulator semantics do not qualify.
			tx.sim = w.trialWireLab
		} else {
			w.policies[conflict][0x15][0] ^= 1
			b.Original.Profiles[conflict].Legacy[0] ^= 1
		}
		if err := tx.exercise(t.Context(), b); !errors.Is(err, errTrialUnsafe) || len(w.packets) != 0 {
			t.Fatal(conflict, err)
		}
		checkPending(t, tx.dir, false)
	}
}

func TestTrialMirrorRestart(t *testing.T) {
	tx, w, b := mirrorFixture(t, 1)
	want, err := b.simulatedTarget(true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := saveBandRecord(tx.dir, b); err != nil {
		t.Fatal(err)
	}
	if err := w.compareAndSwap(t.Context(), b.Original, want); err != nil {
		t.Fatal(err)
	}
	restarted := &bandTrial{dir: tx.dir, sim: w.trialWireLab}
	if !errors.Is(restarted.recover(t.Context()), errTrialUnsafe) || len(w.packets) != 1 {
		t.Fatal("missing mirror proof")
	}
	restarted.sim = w
	w.policies[1][0x15][7] ^= 1
	if !errors.Is(restarted.recover(t.Context()), errTrialChanged) || len(w.packets) != 1 {
		t.Fatal("foreign legacy change overwritten")
	}
	w.policies[1][0x15][7] ^= 1
	if err := restarted.recover(t.Context()); err != nil || len(w.packets) != 2 {
		t.Fatal(err)
	}
	checkPending(t, tx.dir, false)
}
