// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"encoding/binary"
	"time"
)

const (
	uimService       uint32 = 0x0b
	uimGetCardStatus uint16 = 0x002f
)

// readUIMSlots returns candidate UIM slots (1, 2 or 0 for an absent GW
// session) in primary, secondary order. This does not establish the Android
// logical slot, eSIM port or NAS write target. Keep it inside the short-lived
// QRTR worker with an independent process deadline, as for Inspect.
func readUIMSlots(parent context.Context, open func() (transport, error), d, n endpoint) ([2]int, error) {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return [2]int{}, err
	}
	if d.port == 0 || n.port == 0 || d == n || d.node != n.node {
		return [2]int{}, errAmbiguous
	}
	conn, err := open()
	if err != nil {
		return [2]int{}, err
	}
	defer conn.close()
	peer, err := discover(ctx, conn, uimService, d, n)
	if err != nil {
		return [2]int{}, err
	}
	if peer.node != d.node || peer == d || peer == n {
		return [2]int{}, errAmbiguous
	}

	// Only the empty GET_CARD_STATUS request. Never request slot identifiers.
	var request [7]byte
	tx := newTransaction()
	binary.LittleEndian.PutUint16(request[1:], tx)
	binary.LittleEndian.PutUint16(request[3:], uimGetCardStatus)
	if err := ctx.Err(); err != nil {
		return [2]int{}, err
	}
	if err := conn.send(peer, request[:]); err != nil {
		return [2]int{}, err
	}
	from, raw, err := receive(ctx, conn)
	if err != nil {
		return [2]int{}, err
	}
	defer clear(raw)
	if from != peer {
		return [2]int{}, errMalformed
	}
	fields, err := response(raw, uimGetCardStatus, tx)
	if err != nil {
		return [2]int{}, err
	}
	return parseUIMSlots(fields[0x10])
}

// libqmi data/qmi-service-uim.json, Card Status. The four session indices
// are GW primary, 1x primary, GW secondary, 1x secondary. Each GW index
// points to a specific card (high byte) and application (low byte), both
// zero-based. Skip all AIDs, PIN data and unselected applications.
func parseUIMSlots(b []byte) ([2]int, error) {
	const absent = 0xffff
	if len(b) < 9 || len(b) > maxDatagram {
		return [2]int{}, errMalformed
	}
	gw := [2]int{u16(b), u16(b[4:])}
	cards := int(b[8])
	b = b[9:]
	if cards > 2 || (gw[0] != absent && gw[0]>>8 == gw[1]>>8) {
		return [2]int{}, errAmbiguous
	}
	var slots [2]int
	for card := range cards {
		if len(b) < 6 {
			return [2]int{}, errMalformed
		}
		present, apps := b[0] == 1, int(b[5])
		b = b[6:]
		for app := range apps {
			// Six status bytes, an AID length + value, then seven PIN bytes.
			if len(b) < 14 || len(b) < 14+int(b[6]) {
				return [2]int{}, errMalformed
			}
			for i, session := range gw {
				if session != card<<8|app {
					continue
				}
				if !present || (b[0] != 1 && b[0] != 2) || b[1] != 7 {
					return [2]int{}, errAmbiguous
				}
				slots[i] = card + 1
			}
			b = b[14+int(b[6]):]
		}
	}
	if len(b) != 0 || gw[0] != absent && slots[0] == 0 || gw[1] != absent && slots[1] == 0 {
		return [2]int{}, errMalformed
	}
	return slots, nil
}
