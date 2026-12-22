// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

var (
	errTrialChanged = errors.New("band policy or subscription changed")
	errTrialPending = errors.New("band policy has not settled")
)

// This is an offline transaction contract. The sole implementation is the
// test simulator. There is deliberately no adapter to QRTR, user-supplied
// packets, or Android services. A real GET alone cannot supply these proofs.
type bandSimulator interface {
	observe(context.Context) (trialReading, error)
	// Recheck ownership, authorization and the complete before image at
	// dispatch. Acknowledgment does not establish whether a change took effect.
	compareAndSwap(ctx context.Context, before, after trialSnapshot) error
}

type trialReading struct {
	frame          trialSnapshot
	settled        bool // no delayed effect outstanding, even following a timeout
	noExternalLock bool // unknown/empty lock replies do not establish this
	restorable     bool // original persistence semantics and eligibility verified
}

// One owner per private lab directory. No timer, polling loop or background
// process. A fresh owner can resume restoration, never replay the trial.
type bandTrial struct {
	mu  sync.Mutex
	dir string
	sim bandSimulator
}

func (t *bandTrial) current(ctx context.Context) (trialSnapshot, error) {
	if ctx.Err() != nil {
		return trialSnapshot{}, ctx.Err()
	}
	r, err := t.sim.observe(ctx)
	if err != nil {
		return trialSnapshot{}, err
	}
	if ctx.Err() != nil {
		return trialSnapshot{}, ctx.Err()
	}
	if !r.noExternalLock || !r.restorable {
		return trialSnapshot{}, errTrialUnsafe
	}
	if !r.settled {
		return trialSnapshot{}, errTrialPending
	}
	return r.frame, nil
}

// exercise briefly applies the proposed change in the simulator, checks the
// policy it reports, then restores immediately. This cannot prove RF camping.
func (t *bandTrial) exercise(ctx context.Context, b bandIntent) (result error) {
	if !t.mu.TryLock() {
		return errBusy
	}
	defer t.mu.Unlock()
	b.Original = b.Original.clone()
	b.Keep = slices.Clone(b.Keep)
	want, err := b.target()
	if err != nil {
		return err
	}
	now, err := t.current(ctx)
	if err != nil {
		return err
	}
	if !now.same(b.Original) {
		return errTrialChanged
	}
	record, err := saveBandRecord(t.dir, b)
	if err != nil {
		return err
	}

	// The simulator may have applied a request even when its caller timed
	// out. Always attempt reconciliation with an independent bounded context.
	defer func() {
		recovery, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if err := t.restore(recovery, record); err != nil {
			result = errors.Join(result, err)
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := t.sim.compareAndSwap(ctx, b.Original.clone(), want.clone()); err != nil {
		return err
	}
	got, err := t.current(ctx)
	if err != nil {
		return err
	}
	if !got.same(want) {
		return errTrialChanged
	}
	return nil
}

func (t *bandTrial) recover(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	record, err := loadBandRecord(t.dir)
	if err != nil {
		return err
	}
	return t.restore(ctx, record)
}

func (t *bandTrial) restore(ctx context.Context, record bandRecord) error {
	b := record.intent
	want, err := b.target()
	if err != nil {
		return err
	}
	got, err := t.current(ctx)
	if err != nil {
		return err
	}
	if got.same(want) {
		if !record.intact() {
			return errBandJournal
		}
		if err := t.sim.compareAndSwap(ctx, want.clone(), b.Original.clone()); err != nil {
			return err
		}
		got, err = t.current(ctx)
		if err != nil {
			return err
		}
	}
	// An already restored policy takes no write. Require two independent
	// settled reads of both full masks, including unreported bits.
	if !got.same(b.Original) {
		return errTrialChanged
	}
	again, err := t.current(ctx)
	if err != nil {
		return err
	}
	if !again.same(b.Original) {
		return errTrialChanged
	}
	return record.clear()
}
