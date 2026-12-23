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
	errTrialChanged     = errors.New("band policy or subscription changed")
	errTrialPending     = errors.New("band policy has not settled")
	errTrialOffline     = errors.New("data connectivity not verified")
	errTrialPersistence = errors.New("original persistent policy not verified")
)

// This is an offline transaction contract. The sole implementation is the
// test simulator. There is deliberately no adapter to QRTR, user-supplied
// packets, or Android services. A real GET alone cannot supply these proofs.
type bandSimulator interface {
	observe(context.Context) (trialReading, error)
	mirrorsLegacyLTE() bool
	// Read independent evidence for the original data path and the durable
	// policy. A matching live mask and a temporary request flag prove neither.
	check(context.Context, trialSnapshot) (trialHealth, error)
	// Recheck ownership, authorization and the complete before image at
	// dispatch. Acknowledgment does not establish whether a change took effect.
	compareAndSwap(ctx context.Context, before, after trialSnapshot) error
}

type trialHealth struct {
	online, persistedOriginal bool
}

// False means unverified. Connectivity loss alone must never re-arm a write
// after the original live and durable policies have been verified.
type trialRecovery struct {
	configuration, network bool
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

func (t *bandTrial) health(ctx context.Context, original trialSnapshot) (trialHealth, error) {
	if err := ctx.Err(); err != nil {
		return trialHealth{}, err
	}
	h, err := t.sim.check(ctx, original.clone())
	if err != nil || ctx.Err() != nil {
		return trialHealth{}, errors.Join(err, ctx.Err())
	}
	if !h.online {
		err = errTrialOffline
	}
	if !h.persistedOriginal {
		err = errors.Join(err, errTrialPersistence)
	}
	return h, err
}

func (t *bandTrial) exercise(ctx context.Context, b bandIntent) error {
	_, err := t.rehearse(ctx, b)
	return err
}

// Rehearsal has no observation delay. A loss of connectivity, a mismatched
// durable policy or an ambiguous write all take the same immediate exit.
func (t *bandTrial) rehearse(ctx context.Context, b bandIntent) (restored trialRecovery, result error) {
	if !t.mu.TryLock() {
		return restored, errBusy
	}
	defer t.mu.Unlock()
	b.Original = b.Original.clone()
	b.Keep = slices.Clone(b.Keep)
	want, err := b.simulatedTarget(t.sim.mirrorsLegacyLTE())
	if err != nil {
		return restored, err
	}
	now, err := t.current(ctx)
	if err != nil {
		return restored, err
	}
	if !now.same(b.Original) {
		return restored, errTrialChanged
	}
	if _, err := t.health(ctx, b.Original); err != nil {
		return restored, err
	}
	record, err := saveBandRecord(t.dir, b)
	if err != nil {
		return restored, err
	}
	defer func() {
		recovery, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		var err error
		restored, err = t.restore(recovery, record)
		if err != nil {
			result = errors.Join(result, err)
		}
	}()
	if err := ctx.Err(); err != nil {
		return restored, err
	}
	if err := t.sim.compareAndSwap(ctx, b.Original.clone(), want.clone()); err != nil {
		return restored, err
	}
	got, err := t.current(ctx)
	if err != nil {
		return restored, err
	}
	if !got.same(want) {
		return restored, errTrialChanged
	}
	_, err = t.health(ctx, b.Original)
	return restored, err
}

func (t *bandTrial) recover(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	record, err := loadBandRecord(t.dir)
	if err != nil {
		return err
	}
	_, err = t.restore(ctx, record)
	return err
}

func (t *bandTrial) restore(ctx context.Context, record bandRecord) (trialRecovery, error) {
	b := record.intent
	want, err := b.simulatedTarget(t.sim.mirrorsLegacyLTE())
	if err != nil {
		return trialRecovery{}, err
	}
	got, err := t.current(ctx)
	if err != nil {
		return trialRecovery{}, err
	}
	if got.same(want) {
		if !record.intact() {
			return trialRecovery{}, errBandJournal
		}
		if err := t.sim.compareAndSwap(ctx, want.clone(), b.Original.clone()); err != nil {
			return trialRecovery{}, err
		}
		got, err = t.current(ctx)
		if err != nil {
			return trialRecovery{}, err
		}
	}
	// An already restored policy takes no write. Require two independent
	// settled reads of both full masks, including unreported bits.
	if !got.same(b.Original) {
		return trialRecovery{}, errTrialChanged
	}
	again, err := t.current(ctx)
	if err != nil {
		return trialRecovery{}, err
	}
	if !again.same(b.Original) {
		return trialRecovery{}, errTrialChanged
	}
	h, err := t.health(ctx, b.Original)
	r := trialRecovery{configuration: h.persistedOriginal, network: h.online}
	if !r.configuration {
		return r, err
	}
	return r, errors.Join(err, record.clear())
}
