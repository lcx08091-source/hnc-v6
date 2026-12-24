// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"encoding/binary"
	"time"
)

const (
	dsdService    uint32 = 0x2a
	getCurrentDDS uint16 = 0x004f
)

// readDDS reads the current data subscription as a cross-check on UIM.
// DSD numbers modem subscriptions from 1 (primary), NOT Android SIM slots.
// Missing service, explicit NOT_SUPPORTED and success with no optional
// fields yield 0/unknown. Never ignore a mismatching or malformed reply.
func readDDS(parent context.Context, open func() (transport, error), d, n endpoint) (int, string, error) {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return 0, "unknown", err
	}
	if d.port == 0 || n.port == 0 || d == n || d.node != n.node {
		return 0, "unknown", errAmbiguous
	}
	conn, err := open()
	if err != nil {
		return 0, "unknown", err
	}
	defer conn.close()
	peer, err := discover(ctx, conn, dsdService, d, n)
	if err == errMissing {
		return 0, "unknown", nil
	}
	if err != nil {
		return 0, "unknown", err
	}
	if peer.node != d.node || peer == d || peer == n {
		return 0, "unknown", errAmbiguous
	}

	// DSD GET_CURRENT_DDS takes no arguments. Do not bind or change DDS.
	var request [7]byte
	tx := newTransaction()
	binary.LittleEndian.PutUint16(request[1:], tx)
	binary.LittleEndian.PutUint16(request[3:], getCurrentDDS)
	if err := ctx.Err(); err != nil {
		return 0, "unknown", err
	}
	if err := conn.send(peer, request[:]); err != nil {
		return 0, "unknown", err
	}
	from, raw, err := receive(ctx, conn)
	if err != nil {
		return 0, "unknown", err
	}
	defer clear(raw)
	if from != peer {
		return 0, "unknown", errMalformed
	}
	fields, err := response(raw, getCurrentDDS, tx)
	if err != nil {
		// response validated the frame, TLVs and 4-byte result before
		// returning errRejected. Only accept that result TLV by itself.
		if err == errRejected && len(raw) == 14 && u16(raw[10:]) == 1 && u16(raw[12:]) == 94 {
			return 0, "unknown", nil
		}
		return 0, "unknown", err
	}
	if len(fields) == 1 { // Only the mandatory success result.
		return 0, "unknown", nil
	}
	// data_system_determination_v01: both optional enums are uint32le.
	// Older versions lack the switch type. Never assume permanent.
	if len(fields[0x10]) != 4 {
		return 0, "unknown", errMalformed
	}
	dds := binary.LittleEndian.Uint32(fields[0x10])
	if dds != 1 && dds != 2 {
		return 0, "unknown", errAmbiguous
	}
	kind := "unknown"
	if b, ok := fields[0x11]; ok {
		if len(b) != 4 {
			return 0, "unknown", errMalformed
		}
		switch binary.LittleEndian.Uint32(b) {
		case 0:
			kind = "permanent"
		case 1:
			kind = "temporary"
		default:
			return 0, "unknown", errMalformed
		}
	}
	return int(dds), kind, nil
}
