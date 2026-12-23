// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
)

// libqmi 1cad48593c8335b9b18992f97bf5320b110a112a
// data/qmi-service-nas.json, Set/Get System Selection Preference;
// src/libqmi-glib/qmi-enums-nas.h, QmiNasChangeDuration.
// This simulator only edits synthetic GET fields in memory. It has no socket
// or transport. The production exchange allowlist must continue rejecting SET.
type trialWireLab struct {
	hardware map[byte][]byte
	policies [2]map[byte][]byte
	client   int
	family   string
	packets  [][]byte
	misroute func() (int, byte)
}

// The lab uses a deterministic TLV order. Only the duration and one extended
// family are permitted. SET and GET do not use the same field numbers.
func (w *trialWireLab) encode(after trialSnapshot) []byte {
	p := after.Profiles[w.client]
	var mask []byte
	var tag byte
	switch w.family {
	case "lte":
		tag, mask = 0x24, p.LTE[:]
	case "sa":
		tag, mask = 0x2f, p.SA[:]
	case "nsa":
		tag, mask = 0x30, p.NSA[:]
	default:
		return nil
	}
	request := []byte{0, byte(len(w.packets) + 1), 0, 0x33, 0, byte(len(mask) + 7), 0,
		0x17, 1, 0, 0, tag, byte(len(mask)), 0}
	return append(request, mask...)
}

// Independently validate the complete lab frame. Reject omitted/permanent
// durations, duplicate fields and extra mode/PLMN settings. Parse masks as
// ordered little-endian uint64 words before returning the GET representation.
func decodeTrialPacket(b []byte) (byte, []byte, error) {
	if len(b) < 14 || b[0] != 0 || u16(b[1:]) == 0 || u16(b[3:]) != 0x33 || u16(b[5:]) != len(b)-7 ||
		b[7] != 0x17 || u16(b[8:]) != 1 || b[10] != 0 || u16(b[12:]) != len(b)-14 {
		return 0, nil, errMalformed
	}
	var field byte
	switch {
	case b[11] == 0x24 && len(b) == 14+4*8:
		field = 0x23
	case b[11] == 0x2f && len(b) == 14+8*8:
		field = 0x2c
	case b[11] == 0x30 && len(b) == 14+8*8:
		field = 0x2d
	default:
		return 0, nil, errMalformed
	}
	var out []byte
	for data := b[14:]; len(data) > 0; data = data[8:] {
		out = binary.LittleEndian.AppendUint64(out, binary.LittleEndian.Uint64(data))
	}
	return field, out, nil
}

// The unmodified wire lab provides a working data path and volatile writes
// only. The mirror and dropout fixtures model different modem behavior.
func (*trialWireLab) mirrorsLegacyLTE() bool { return false }
func (*trialWireLab) check(ctx context.Context, _ trialSnapshot) (trialHealth, error) {
	return trialHealth{online: true, persistedOriginal: true}, ctx.Err()
}

func (w *trialWireLab) observe(ctx context.Context) (trialReading, error) {
	if err := ctx.Err(); err != nil {
		return trialReading{}, err
	}
	s, err := captureBands(w.hardware, w.policies, [2]uint64{100, 200})
	// These are simulated proofs, NOT inferred from GET or a receipt.
	return trialReading{s, true, true, true}, err
}

func (w *trialWireLab) compareAndSwap(ctx context.Context, before, after trialSnapshot) error {
	r, err := w.observe(ctx)
	if err != nil || !r.frame.same(before) {
		return errTrialChanged
	}
	request := w.encode(after)
	tag, mask, err := decodeTrialPacket(request)
	if err != nil {
		return err
	}
	w.packets = append(w.packets, request)
	client := w.client
	if w.misroute != nil {
		client, tag = w.misroute()
	}
	w.policies[client][tag] = mask
	return nil // exercise must still check the complete GET snapshot
}

func TestTrialWireRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		family   string
		band     int
		get, set byte
	}{
		{"lte", 66, 0x23, 0x24}, {"sa", 78, 0x2c, 0x2f}, {"nsa", 78, 0x2d, 0x30},
	} {
		for client := range 2 {
			tx, _, b := trialLab(t)
			b.Client, b.Family, b.Keep = client, tc.family, []int{tc.band}
			hw, pair := bandTrialTLVs()
			original := bytes.Clone(pair[client][tc.get])
			w := &trialWireLab{hardware: hw, policies: pair, client: client, family: tc.family}
			tx.sim = w
			if err := tx.exercise(t.Context(), b); err != nil {
				t.Fatal(tc, client, err)
			}
			got, err := w.observe(t.Context())
			if err != nil || !got.frame.same(b.Original) || len(w.packets) != 2 {
				t.Fatal("restore failed", tc, client)
			}
			for i, p := range w.packets {
				if p[11] != tc.set || u16(p[1:]) != i+1 || p[10] != 0 {
					t.Fatal("wrong SET field, transaction or persistence", tc, i)
				}
			}
			if !bytes.Equal(w.packets[1][14:], original) {
				t.Fatal("restore did not retain the original raw mask")
			}
			if client == 1 && tc.family == "sa" && !bytes.Equal(w.packets[0], wire(
				"00010033004700170100002f4000"+
					"00000000008000000020000000000000"+
					"00000000000000000000000000000000"+
					"00000000000000000000000000000000"+
					"00000000000000000000000000000006")) {
				t.Fatal("n78 or one of two reserved regions changed")
			}
		}
	}
}

func TestTrialWireRejectsWrongFields(t *testing.T) {
	for _, family := range []string{"lte", "sa", "nsa"} {
		w := &trialWireLab{family: family}
		p := w.encode(trialFixture(t))
		for _, edit := range []struct {
			at int
			v  byte
		}{
			{3, 0x34}, {7, 0x11}, {10, 1}, {11, 0x23}, {11, 0x2c}, {11, 0x2d}, {11, 0x15}, {12, 8},
		} {
			bad := bytes.Clone(p)
			bad[edit.at] = edit.v
			if _, _, err := decodeTrialPacket(bad); err == nil {
				t.Fatal("accepted invalid request", family, edit)
			}
		}
		extra := append(bytes.Clone(p), p[11:]...)
		extra[5] = byte(len(extra) - 7)
		if _, _, err := decodeTrialPacket(extra); err == nil {
			t.Fatal("accepted two families")
		}
	}
	// Wrong but structurally valid family or client cannot pass readback.
	for _, wrong := range []struct {
		client int
		tag    byte
	}{{0, 0x2c}, {1, 0x2d}} {
		tx, _, b := trialLab(t)
		hw, pair := bandTrialTLVs()
		w := &trialWireLab{hardware: hw, policies: pair, client: b.Client, family: b.Family,
			misroute: func() (int, byte) { return wrong.client, wrong.tag }}
		tx.sim = w
		if tx.exercise(t.Context(), b) == nil || len(w.packets) != 1 {
			t.Fatal("trusted an unrelated receipt or overwrote a conflicting change")
		}
		checkPending(t, tx.dir, true)
	}
}
